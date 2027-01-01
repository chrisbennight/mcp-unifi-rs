//! Single-use human approval for confirmed writes.
//!
//! A confirmed write without a valid approval token creates a pending request
//! and returns the approvals dashboard address, plus an opaque token for the
//! calling host to keep. A named person approves or denies the exact request
//! on the dashboard, which `unifi-server` serves behind the operator's sign-in
//! proxy. The client then calls again with the same arguments and the token.
//! One admitted attempt uses the approval up, even if that attempt later fails
//! or its outcome is unknown.
//!
//! An approval is bound to the tool, its arguments (object key order does not
//! matter), and the caller identity the gateway verified. The page shows
//! every argument, and a credential only as present with its length.
//!
//! This follows the approval contract of mcp-gitea-rs so that agents see one
//! convention across servers. State lives in memory in one process with
//! bounded capacity; a restart drops every pending and approved request.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rmcp::{
    ErrorData as McpError,
    model::{CallToolRequestParams, CallToolResult, ContentBlock, Tool},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::{IdentityPrincipal, ToolSpec};

/// Live and recently finished requests kept at once, across every client.
const MAX_SESSIONS: usize = 256;
/// Labels and values of one request together, as shown.
const MAX_SUMMARY_BYTES: usize = 128 * 1024;
/// Labels and values of every held request together, as shown. This bounds the
/// memory held and the size of one approval page response.
const MAX_HELD_SUMMARY_BYTES: usize = 4 * 1024 * 1024;
const TOKEN_BYTES: usize = 32;
/// Length of an encoded approval token. Tool schemas use it as the bound.
const ENCODED_TOKEN_LEN: usize = 43;

/// Time limits for deciding a request and for using an approval.
#[derive(Clone, Copy, Debug)]
pub struct ApprovalLimits {
    pub pending_ttl: Duration,
    pub once_ttl: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    UnknownSession,
    Capacity,
    Pending,
    Denied,
    Expired,
    Consumed,
    RequestMismatch,
    AlreadyDecided,
    Entropy,
}

impl ApprovalError {
    fn reason(self) -> &'static str {
        match self {
            Self::UnknownSession => "unknownSession",
            Self::Capacity => "capacity",
            Self::Pending => "pending",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
            Self::RequestMismatch => "requestMismatch",
            Self::AlreadyDecided => "alreadyDecided",
            Self::Entropy => "entropyUnavailable",
        }
    }
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnknownSession => {
                "the approval token is unknown or has expired; no change was sent to UniFi; call again without approval_token to start over"
            }
            Self::Capacity => {
                "too many approval requests are waiting; no change was sent to UniFi; wait for existing requests to expire and try again"
            }
            Self::Pending => "human approval is still pending; no change was sent to UniFi",
            Self::Denied => "a person denied this request; no change was sent to UniFi",
            Self::Expired => {
                "the approval expired; no change was sent to UniFi; call again without approval_token to start over"
            }
            Self::Consumed => {
                "this single-use approval was already used; no change was sent to UniFi; call again without approval_token to start over"
            }
            Self::RequestMismatch => {
                "this approval belongs to a different tool, different arguments, or a different caller; no change was sent to UniFi; retry with the exact approved arguments or request fresh approval"
            }
            Self::AlreadyDecided => "this request is no longer waiting for a decision",
            Self::Entropy => {
                "the operating system could not generate an approval token; no change was sent to UniFi"
            }
        })
    }
}

impl std::error::Error for ApprovalError {}

/// Opaque credential kept by the calling host; only its SHA-256 digest is stored.
pub struct ApprovalToken(Zeroizing<String>);

impl ApprovalToken {
    /// Accepts only the exact encoded shape this server issues.
    fn parse(value: &str) -> Result<Self, ApprovalError> {
        if value.len() != ENCODED_TOKEN_LEN
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            || URL_SAFE_NO_PAD
                .decode(value)
                .map(Zeroizing::new)
                .map_or(true, |bytes| bytes.len() != TOKEN_BYTES)
        {
            return Err(ApprovalError::UnknownSession);
        }
        Ok(Self(Zeroizing::new(value.to_owned())))
    }

    fn expose(&self) -> &str {
        &self.0
    }

    fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

impl fmt::Debug for ApprovalToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalToken([REDACTED])")
    }
}

/// One line of the human-readable request summary. The text is checked and
/// escaped when the request is created, and is never shortened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SummaryLine {
    pub label: String,
    pub value: String,
}

impl SummaryLine {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }
}

/// A summary within the size limit, written the way the page shows it.
struct ShownSummary {
    lines: Vec<SummaryLine>,
    bytes: usize,
}

impl ShownSummary {
    /// Returns `None` when the whole summary is over the limit.
    fn new(summary: Vec<SummaryLine>) -> Option<Self> {
        let mut lines = Vec::with_capacity(summary.len());
        let mut bytes = 0;
        for line in summary {
            let line = SummaryLine {
                label: escape(&line.label),
                value: escape(&line.value),
            };
            bytes += line.label.len() + line.value.len();
            if bytes > MAX_SUMMARY_BYTES {
                return None;
            }
            lines.push(line);
        }
        Some(Self { lines, bytes })
    }
}

/// Write text so that nothing in it is invisible, reordered or ambiguous.
/// Printable ASCII stays as it is, except that a backslash is doubled. Every
/// other character, and a space at either end, becomes `\u{code}`. Because a
/// literal backslash is doubled, typed text can never look like an escape.
fn escape(text: &str) -> String {
    let first = text.len() - text.trim_start_matches(' ').len();
    let end = text.trim_end_matches(' ').len();
    let mut shown = String::with_capacity(text.len());
    for (index, character) in text.char_indices() {
        match character {
            '\\' => shown.push_str("\\\\"),
            ' ' if index >= first && index < end => shown.push(' '),
            '!'..='~' => shown.push(character),
            _ => shown.extend(character.escape_unicode()),
        }
    }
    shown
}

/// Public view of one request; never contains the token.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalView {
    pub request_id: String,
    pub tool: &'static str,
    pub state: ApprovalState,
    pub summary: Vec<SummaryLine>,
    pub decided_by: Option<String>,
    pub remaining_seconds: u64,
}

/// The approver's choice. Approve-once is the only kind of approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}

struct Session {
    request_id: String,
    tool: &'static str,
    fingerprint: [u8; 32],
    summary: Vec<SummaryLine>,
    summary_bytes: usize,
    deadline: Instant,
    state: ApprovalState,
    decided_by: Option<String>,
}

impl Session {
    fn refresh(&mut self, now: Instant) {
        if now >= self.deadline
            && matches!(self.state, ApprovalState::Pending | ApprovalState::Approved)
        {
            self.state = ApprovalState::Expired;
        }
    }

    fn view(&self, now: Instant) -> ApprovalView {
        let remaining = if matches!(self.state, ApprovalState::Pending | ApprovalState::Approved) {
            self.deadline.saturating_duration_since(now)
        } else {
            Duration::ZERO
        };
        ApprovalView {
            request_id: self.request_id.clone(),
            tool: self.tool,
            state: self.state,
            summary: self.summary.clone(),
            decided_by: self.decided_by.clone(),
            remaining_seconds: remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0),
        }
    }
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Bounded in-memory approval state for one process.
pub struct ApprovalStore {
    limits: ApprovalLimits,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    clock: Clock,
}

type SessionGuard<'a> = std::sync::MutexGuard<'a, HashMap<[u8; 32], Session>>;

impl ApprovalStore {
    #[must_use]
    pub fn new(limits: ApprovalLimits) -> Self {
        Self::with_clock(limits, Arc::new(Instant::now))
    }

    fn with_clock(limits: ApprovalLimits, clock: Clock) -> Self {
        Self {
            limits,
            sessions: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// Lock the store, then drop every request past its retention window, so
    /// no operation sees or keeps an expired entry.
    fn lock(&self) -> (SessionGuard<'_>, Instant) {
        // A panic while holding the lock cannot leave a session half-updated:
        // every mutation replaces whole fields after all checks pass.
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = (self.clock)();
        sessions.retain(|_, session| {
            session.refresh(now);
            self.retained(session, now)
        });
        (sessions, now)
    }

    /// Finished requests stay visible for one pending window so a retry can
    /// report why it was refused, then they are dropped.
    fn retained(&self, session: &Session, now: Instant) -> bool {
        now < session.deadline + self.limits.pending_ttl
    }

    fn request(
        &self,
        tool: &'static str,
        fingerprint: [u8; 32],
        summary: ShownSummary,
    ) -> Result<(ApprovalToken, ApprovalView), ApprovalError> {
        let token = ApprovalToken(Zeroizing::new(random_id()?));
        let request_id = random_id()?;
        let (mut sessions, now) = self.lock();
        let held: usize = sessions.values().map(|session| session.summary_bytes).sum();
        if sessions.len() >= MAX_SESSIONS || held + summary.bytes > MAX_HELD_SUMMARY_BYTES {
            return Err(ApprovalError::Capacity);
        }
        let session = Session {
            request_id,
            tool,
            fingerprint,
            summary: summary.lines,
            summary_bytes: summary.bytes,
            deadline: now + self.limits.pending_ttl,
            state: ApprovalState::Pending,
            decided_by: None,
        };
        let view = session.view(now);
        sessions.insert(token.digest(), session);
        Ok((token, view))
    }

    /// Admit one attempt. A matching approved request is used up here, before
    /// the caller sends the write, so a failed attempt still consumes
    /// it.
    fn admit(
        &self,
        token: &ApprovalToken,
        tool: &'static str,
        fingerprint: [u8; 32],
    ) -> Result<ApprovalView, (ApprovalError, Option<ApprovalView>)> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .get_mut(&token.digest())
            .ok_or((ApprovalError::UnknownSession, None))?;
        session.refresh(now);
        let matches = session.tool == tool && session.fingerprint == fingerprint;
        let refusal = match (&session.state, matches) {
            (ApprovalState::Approved, true) => None,
            (ApprovalState::Approved | ApprovalState::Pending, false) => {
                Some(ApprovalError::RequestMismatch)
            }
            (ApprovalState::Pending, true) => Some(ApprovalError::Pending),
            (ApprovalState::Denied, _) => Some(ApprovalError::Denied),
            (ApprovalState::Consumed, _) => Some(ApprovalError::Consumed),
            (ApprovalState::Expired, _) => Some(ApprovalError::Expired),
        };
        if let Some(error) = refusal {
            return Err((error, Some(session.view(now))));
        }
        session.state = ApprovalState::Consumed;
        // Like a denial, a used approval is kept only for the retention window.
        session.deadline = now;
        Ok(session.view(now))
    }

    /// Record the approver's decision on a pending request.
    ///
    /// # Errors
    ///
    /// Refuses an unknown request and one that is no longer pending.
    pub fn decide(
        &self,
        request_id: &str,
        approver: &str,
        decision: Decision,
    ) -> Result<ApprovalView, ApprovalError> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .values_mut()
            .find(|session| session.request_id == request_id)
            .ok_or(ApprovalError::UnknownSession)?;
        session.refresh(now);
        if session.state != ApprovalState::Pending {
            return Err(ApprovalError::AlreadyDecided);
        }
        session.decided_by = Some(approver.to_owned());
        match decision {
            Decision::Approve => {
                session.state = ApprovalState::Approved;
                session.deadline = now + self.limits.once_ttl;
            }
            Decision::Deny => {
                session.state = ApprovalState::Denied;
                session.deadline = now;
            }
        }
        Ok(session.view(now))
    }

    /// Every retained request, oldest deadline first.
    pub fn views(&self) -> Vec<ApprovalView> {
        let (mut sessions, now) = self.lock();
        let mut entries: Vec<_> = sessions
            .values_mut()
            .map(|session| (session.deadline, session.view(now)))
            .collect();
        entries.sort_by_key(|(deadline, _)| *deadline);
        entries.into_iter().map(|(_, view)| view).collect()
    }
}

fn random_id() -> Result<String, ApprovalError> {
    let mut bytes = Zeroizing::new([0_u8; TOKEN_BYTES]);
    getrandom::fill(bytes.as_mut()).map_err(|_| ApprovalError::Entropy)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes.as_ref()))
}

/// Digest of the tool name and its canonical binding. Object keys are sorted
/// recursively so equivalent JSON with a different key order binds the same
/// way.
fn fingerprint(tool: &str, binding: &Value) -> [u8; 32] {
    let canonical =
        serde_json::to_vec(&(tool, canonicalize(binding))).expect("JSON values always serialize");
    Sha256::digest(canonical).into()
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort_unstable();
            Value::Object(
                keys.into_iter()
                    .map(|key| (key.clone(), canonicalize(&object[key])))
                    .collect(),
            )
        }
        Value::Array(values) => Value::Array(values.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

/// Process-wide approval service shared by the MCP handler and the approval page.
pub struct ApprovalService {
    store: ApprovalStore,
    dashboard: Url,
}

impl ApprovalService {
    /// # Panics
    ///
    /// Panics if `public_url` cannot take a relative path, which a validated
    /// HTTP(S) origin always can.
    #[must_use]
    pub fn new(public_url: &Url, limits: ApprovalLimits) -> Self {
        Self::from_store(public_url, ApprovalStore::new(limits))
    }

    fn from_store(public_url: &Url, store: ApprovalStore) -> Self {
        let dashboard = public_url
            .join("approval")
            .expect("a validated origin accepts a relative path");
        Self { store, dashboard }
    }

    #[must_use]
    pub fn store(&self) -> &ApprovalStore {
        &self.store
    }

    /// Create a pending request for the exact tool and binding and return the
    /// refusal that carries the dashboard address and token. A summary too large
    /// to show creates no request. No write is sent.
    fn request(
        &self,
        tool: &'static str,
        binding: &Value,
        summary: Vec<SummaryLine>,
    ) -> CallToolResult {
        let Some(summary) = ShownSummary::new(summary) else {
            return approval_not_showable(tool);
        };
        match self
            .store
            .request(tool, fingerprint(tool, binding), summary)
        {
            Ok((token, view)) => {
                tracing::info!(
                    event = "human_approval",
                    kind = "requested",
                    request_id = %view.request_id,
                    tool,
                    "human approval requested"
                );
                self.refusal(
                    tool,
                    "required",
                    ApprovalError::Pending,
                    Some(&token),
                    Some(&view),
                )
            }
            Err(error) => self.refusal(tool, error.reason(), error, None, None),
        }
    }

    /// Admit one attempt with the client's token, consuming the approval. Any
    /// refusal returns the error result to send back instead of running.
    fn admit(
        &self,
        tool: &'static str,
        binding: &Value,
        token: &str,
    ) -> Result<(), Box<CallToolResult>> {
        let token = match ApprovalToken::parse(token) {
            Ok(token) => token,
            Err(error) => {
                return Err(Box::new(self.refusal(
                    tool,
                    error.reason(),
                    error,
                    None,
                    None,
                )));
            }
        };
        match self.store.admit(&token, tool, fingerprint(tool, binding)) {
            Ok(view) => {
                tracing::info!(
                    event = "human_approval",
                    kind = "admitted",
                    request_id = %view.request_id,
                    tool,
                    approver = view.decided_by.as_deref().unwrap_or_default(),
                    "human approval used for one attempt"
                );
                Ok(())
            }
            Err((error, view)) => {
                // Only a request that is still pending gets its token echoed,
                // so the client can retry after the person decides.
                let echo = (error == ApprovalError::Pending).then_some(&token);
                Err(Box::new(self.refusal(
                    tool,
                    error.reason(),
                    error,
                    echo,
                    view.as_ref(),
                )))
            }
        }
    }

    fn refusal(
        &self,
        tool: &'static str,
        reason: &'static str,
        error: ApprovalError,
        token: Option<&ApprovalToken>,
        view: Option<&ApprovalView>,
    ) -> CallToolResult {
        let mut approval = json!({ "reason": reason });
        if let Some(view) = view {
            // Only the dashboard address: a link to one request would let the
            // caller steer which request the approver looks at.
            if matches!(view.state, ApprovalState::Pending | ApprovalState::Approved) {
                approval["approvalUrl"] = Value::String(self.dashboard.to_string());
            }
            approval["session"] = json!({
                "state": view.state,
                "remainingSeconds": view.remaining_seconds,
            });
        }
        if let Some(token) = token {
            approval["approvalToken"] = Value::String(token.expose().to_owned());
        }
        let message = if reason == "required" {
            "human approval is required and no change was sent to UniFi. Ask a human approver to open approvalUrl, then retry this tool explicitly with the same arguments and approval_token set to approvalToken. Approving never starts the work by itself".to_owned()
        } else {
            error.to_string()
        };
        refusal_result(&json!({
            "error": {
                "code": "approval_required",
                "category": "approvalRequired",
                "tool": tool,
                "message": message,
            },
            "approval": approval,
        }))
    }
}

/// Refusal when the call is too large for the page to show in full.
fn approval_not_showable(tool: &'static str) -> CallToolResult {
    refusal_result(&json!({
        "error": {
            "code": "approval_not_showable",
            "tool": tool,
            "message": format!("this call cannot be shown in full to an approver because it is longer than {MAX_SUMMARY_BYTES} bytes; no approval was requested and no change was sent to UniFi. Split it into smaller changes"),
        }
    }))
}

fn refusal_result(payload: &Value) -> CallToolResult {
    let text = serde_json::to_string_pretty(payload).expect("JSON value must serialize");
    // Text only: structured content would have to match the tool's success
    // schema.
    CallToolResult::error(vec![ContentBlock::text(text)])
}

/// Argument fields that hold credentials, besides the controller's own `x_`
/// fields. The page shows that such a value is present and how long it is; the
/// approval still binds the exact value.
const HIDDEN_FIELDS: &[&str] = &[
    "openvpn_configuration",
    "passphrase",
    "password",
    "psk",
    "wireguard_client_configuration_file",
    "wireguard_client_preshared_key",
];

/// Add the `approval_token` argument to a published write tool.
pub(crate) fn accept_token(tool: &mut Tool) {
    let schema = Arc::make_mut(&mut tool.input_schema);
    if let Some(Value::Object(properties)) = schema.get_mut("properties") {
        properties.insert(
            TOKEN_ARGUMENT.to_owned(),
            json!({
                "type": "string",
                "minLength": ENCODED_TOKEN_LEN,
                "maxLength": ENCODED_TOKEN_LEN,
                "description": "Single-use token from an approval_required refusal. A confirmed call needs a named person's approval; after it, send this token with the same arguments. Omit it in a preview.",
            }),
        );
    }
}

const TOKEN_ARGUMENT: &str = "approval_token";

/// How a call of a write tool stands before it runs.
pub(crate) enum Check {
    /// Run this call, from which the token has been removed.
    Run(CallToolRequestParams),
    /// A confirmed call without a token: ask for approval of it.
    Ask(CallToolRequestParams),
    /// Return this refusal instead.
    Refuse(Box<CallToolResult>),
}

impl ApprovalService {
    /// Check one call of a write tool. A confirmed call with a valid approved
    /// token uses the approval up here, before anything is sent.
    pub(crate) fn check(
        &self,
        spec: &ToolSpec,
        params: &CallToolRequestParams,
        caller: Option<&IdentityPrincipal>,
    ) -> Result<Check, McpError> {
        let mut call = params.clone();
        let arguments = call.arguments.get_or_insert_default();
        let token = arguments.remove(TOKEN_ARGUMENT);
        let confirmed = arguments.get("confirm") == Some(&Value::Bool(true));
        Ok(match token {
            None if confirmed => Check::Ask(call),
            None => Check::Run(call),
            Some(_) if !confirmed => {
                return Err(McpError::invalid_params(
                    "a preview needs no approval; call it without approval_token",
                    None,
                ));
            }
            Some(token) => match self.admit(
                spec.name,
                &binding(&call, caller),
                token.as_str().unwrap_or_default(),
            ) {
                Ok(()) => Check::Run(call),
                Err(refusal) => Check::Refuse(refusal),
            },
        })
    }

    /// Create the pending request for a confirmed call.
    pub(crate) fn ask(
        &self,
        spec: &ToolSpec,
        console: &str,
        call: &CallToolRequestParams,
        caller: Option<&IdentityPrincipal>,
    ) -> CallToolResult {
        let mut lines = vec![
            SummaryLine::new("Console", console),
            SummaryLine::new(
                "Requested by",
                caller.map_or_else(
                    || "unverified caller".to_owned(),
                    |caller| format!("{} at {}", caller.subject, caller.issuer),
                ),
            ),
        ];
        for (name, value) in call.arguments.iter().flatten() {
            field_lines(name, name, value, &mut lines);
        }
        self.request(spec.name, &binding(call, caller), lines)
    }
}

/// What an approval covers besides the tool: the arguments and the caller.
fn binding(call: &CallToolRequestParams, caller: Option<&IdentityPrincipal>) -> Value {
    json!({
        "call": call.arguments,
        "caller": caller.map(|caller| json!({
            "issuer": caller.issuer,
            "subject": caller.subject,
        })),
    })
}

/// Lines showing one argument. An object, and a list of objects, is shown
/// field by field; any other value is shown as compact JSON. `label` is the
/// path as shown and `name` the field's own key.
fn field_lines(label: &str, name: &str, value: &Value, lines: &mut Vec<SummaryLine>) {
    match value {
        Value::String(text) if name == "contentBase64" => lines.push(SummaryLine::new(
            label,
            format!(
                "({} base64 characters, SHA-256 of that text {:x})",
                text.len(),
                Sha256::digest(text)
            ),
        )),
        Value::String(text) if name.starts_with("x_") || HIDDEN_FIELDS.contains(&name) => {
            lines.push(SummaryLine::new(
                label,
                format!("(hidden credential, {} characters)", text.chars().count()),
            ));
        }
        Value::Object(fields) if !fields.is_empty() => {
            for (field, value) in fields {
                field_lines(&format!("{label}.{field}"), field, value, lines);
            }
        }
        Value::Array(items) if items.iter().any(Value::is_object) => {
            for (index, item) in items.iter().enumerate() {
                field_lines(&format!("{label}[{index}]"), name, item, lines);
            }
        }
        _ => lines.push(SummaryLine::new(label, value.to_string())),
    }
}

#[cfg(test)]
mod tests;
