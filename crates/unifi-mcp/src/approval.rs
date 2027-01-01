//! Human approval for confirmed writes, once or for a period.
//!
//! A confirmed write without a valid approval token creates a pending request
//! and returns the approvals dashboard address, plus an opaque token for the
//! calling host to keep. A named person decides on the dashboard, which
//! `unifi-server` serves behind the operator's sign-in proxy. The client then
//! calls again with the token.
//!
//! Approve once covers the tool, its arguments (object key order does not
//! matter), and the caller identity the gateway verified. One admitted attempt
//! uses it up, even if that attempt later fails or its outcome is unknown.
//! Approval for a period covers every confirmed write by that caller with the
//! same token until the period ends, a person revokes it, or the client closes
//! it. The page shows every argument of the request, and a credential only as
//! present with its length.
//!
//! This follows the approval contracts of mcp-gitea-rs and, for periods,
//! mcp-infisical-rs, so that agents see one convention across servers. State
//! lives in memory in one process with bounded capacity; a restart drops every
//! pending and approved request.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rmcp::{
    ErrorData as McpError,
    model::{CallToolRequestParams, CallToolResult, ContentBlock, Tool, ToolAnnotations},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use unifi_api::SubmissionGuard;
use url::Url;
use zeroize::Zeroizing;

use crate::{IdentityPrincipal, ToolSpec};

const TOKEN_BYTES: usize = 32;
/// Length of an encoded approval token. Tool schemas use it as the bound.
const ENCODED_TOKEN_LEN: usize = 43;

/// Time limits for deciding a request, for using a single approval, and for
/// the longest period a person can choose, and the memory for held requests.
#[derive(Clone, Copy, Debug)]
pub struct ApprovalLimits {
    pub pending_ttl: Duration,
    pub once_ttl: Duration,
    pub max_duration: Duration,
    /// Memory of every held request together. This also bounds the size of
    /// one approval page response.
    pub max_held_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
    Revoked,
    Closed,
}

/// What the approver allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalMode {
    Once,
    Timed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    UnknownSession,
    Capacity,
    Pending,
    Denied,
    Expired,
    Consumed,
    Revoked,
    Closed,
    RequestMismatch,
    AlreadyDecided,
    NotActive,
    InvalidDuration,
    Entropy(getrandom::Error),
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
            Self::Revoked => "revoked",
            Self::Closed => "closed",
            Self::RequestMismatch => "requestMismatch",
            Self::AlreadyDecided => "alreadyDecided",
            Self::NotActive => "notActive",
            Self::InvalidDuration => "invalidDuration",
            Self::Entropy(_) => "entropyUnavailable",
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
            Self::Revoked => {
                "a person revoked this approval; no change was sent to UniFi; call again without approval_token to start over"
            }
            Self::Closed => {
                "the client closed this approval; no change was sent to UniFi; call again without approval_token to start over"
            }
            Self::RequestMismatch => {
                "this approval belongs to a different tool, different arguments, or a different caller; no change was sent to UniFi; retry with the exact approved arguments or request fresh approval"
            }
            Self::AlreadyDecided => "this request is no longer waiting for a decision",
            Self::NotActive => "this approval is no longer active",
            Self::InvalidDuration => "choose a period within the configured maximum",
            Self::Entropy(error) => {
                return write!(
                    formatter,
                    "the operating system could not generate an approval token: {error}; no change was sent to UniFi"
                );
            }
        })
    }
}

impl std::error::Error for ApprovalError {}

/// Opaque credential kept by the calling host; only its SHA-256 digest is stored.
#[derive(Debug)]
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

/// A summary written the way the page shows it, with the memory its request
/// holds.
struct ShownSummary {
    heading: SummaryLine,
    lines: Vec<SummaryLine>,
    bytes: usize,
}

impl ShownSummary {
    /// `bytes` is what the request holds besides the summary. Returns `None`
    /// when the request alone is over the limit.
    fn new(
        heading: &SummaryLine,
        summary: Vec<SummaryLine>,
        mut bytes: usize,
        max_held_bytes: usize,
    ) -> Option<Self> {
        let mut show = |line: &SummaryLine| {
            let line = SummaryLine {
                label: escape(&line.label),
                value: escape(&line.value),
            };
            bytes += size_of::<SummaryLine>() + line.label.len() + line.value.len();
            (bytes <= max_held_bytes).then_some(line)
        };
        let heading = show(heading)?;
        let mut lines = Vec::with_capacity(summary.len());
        for line in summary {
            lines.push(show(&line)?);
        }
        Some(Self {
            heading,
            lines,
            bytes,
        })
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
    pub mode: Option<ApprovalMode>,
    /// What will be done, and to what.
    pub heading: Box<SummaryLine>,
    pub summary: Vec<SummaryLine>,
    pub decided_by: Option<String>,
    pub remaining_seconds: u64,
}

/// The approver's choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    /// Every confirmed write by the same caller for this long.
    ApproveFor(Duration),
    Deny,
}

struct Session {
    request_id: String,
    tool: &'static str,
    fingerprint: [u8; 32],
    caller: Value,
    heading: SummaryLine,
    summary: Vec<SummaryLine>,
    bytes: usize,
    deadline: Instant,
    state: ApprovalState,
    mode: Option<ApprovalMode>,
    decided_by: Option<String>,
}

impl Session {
    fn live(&self) -> bool {
        matches!(self.state, ApprovalState::Pending | ApprovalState::Approved)
    }

    /// Finish now. The request stays visible for the retention window.
    fn finish(&mut self, state: ApprovalState, now: Instant) {
        self.state = state;
        self.deadline = now;
    }

    fn refresh(&mut self, now: Instant) {
        if now >= self.deadline && self.live() {
            self.state = ApprovalState::Expired;
        }
    }

    fn view(&self, now: Instant) -> ApprovalView {
        let remaining = if self.live() {
            self.deadline.saturating_duration_since(now)
        } else {
            Duration::ZERO
        };
        ApprovalView {
            request_id: self.request_id.clone(),
            tool: self.tool,
            state: self.state,
            mode: self.mode,
            heading: Box::new(self.heading.clone()),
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
        binding: &Value,
        summary: ShownSummary,
    ) -> Result<(ApprovalToken, ApprovalView), ApprovalError> {
        let token = ApprovalToken(Zeroizing::new(random_id()?));
        let request_id = random_id()?;
        let (mut sessions, now) = self.lock();
        let full = |sessions: &HashMap<[u8; 32], Session>| {
            let held: usize = sessions.values().map(|session| session.bytes).sum();
            held + summary.bytes > self.limits.max_held_bytes
        };
        if full(&sessions) {
            // Finished requests are kept only to explain a refused retry.
            sessions.retain(|_, session| session.live());
        }
        if full(&sessions) {
            return Err(ApprovalError::Capacity);
        }
        let session = Session {
            request_id,
            tool,
            fingerprint: fingerprint(tool, binding),
            caller: binding["caller"].clone(),
            heading: summary.heading,
            summary: summary.lines,
            bytes: summary.bytes,
            deadline: now + self.limits.pending_ttl,
            state: ApprovalState::Pending,
            mode: None,
            decided_by: None,
        };
        let view = session.view(now);
        sessions.insert(token.digest(), session);
        Ok((token, view))
    }

    /// Admit one attempt. A matching single approval is used up here, before
    /// the caller sends the write, so a failed attempt still consumes it. An
    /// approval for a period admits any attempt by the same caller.
    fn admit(
        &self,
        token: &ApprovalToken,
        tool: &'static str,
        binding: &Value,
    ) -> Result<ApprovalView, (ApprovalError, Option<ApprovalView>)> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .get_mut(&token.digest())
            .ok_or((ApprovalError::UnknownSession, None))?;
        session.refresh(now);
        let timed = session.mode == Some(ApprovalMode::Timed);
        let matches = if timed {
            session.caller == binding["caller"]
        } else {
            session.fingerprint == fingerprint(tool, binding)
        };
        let refusal = match (&session.state, matches) {
            (ApprovalState::Approved, true) => None,
            (ApprovalState::Approved | ApprovalState::Pending, false) => {
                Some(ApprovalError::RequestMismatch)
            }
            (ApprovalState::Pending, true) => Some(ApprovalError::Pending),
            (ApprovalState::Denied, _) => Some(ApprovalError::Denied),
            (ApprovalState::Consumed, _) => Some(ApprovalError::Consumed),
            (ApprovalState::Expired, _) => Some(ApprovalError::Expired),
            (ApprovalState::Revoked, _) => Some(ApprovalError::Revoked),
            (ApprovalState::Closed, _) => Some(ApprovalError::Closed),
        };
        if let Some(error) = refusal {
            return Err((error, Some(session.view(now))));
        }
        if !timed {
            session.finish(ApprovalState::Consumed, now);
        }
        Ok(session.view(now))
    }

    /// Whether an approval for a period is still in force.
    fn active(&self, digest: &[u8; 32]) -> bool {
        self.lock()
            .0
            .get(digest)
            .is_some_and(|session| session.state == ApprovalState::Approved)
    }

    /// The caller's own approval, and close it if asked. Looking never extends
    /// it.
    fn session(
        &self,
        token: &ApprovalToken,
        caller: &Value,
        close: bool,
    ) -> Result<ApprovalView, ApprovalError> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .get_mut(&token.digest())
            .filter(|session| session.caller == *caller)
            .ok_or(ApprovalError::UnknownSession)?;
        if close && session.live() {
            session.finish(ApprovalState::Closed, now);
        }
        Ok(session.view(now))
    }

    /// Withdraw an approval that is still active.
    ///
    /// # Errors
    ///
    /// Refuses an unknown request and one without an active approval.
    pub fn revoke(&self, request_id: &str) -> Result<ApprovalView, ApprovalError> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .values_mut()
            .find(|session| session.request_id == request_id)
            .ok_or(ApprovalError::UnknownSession)?;
        if session.state != ApprovalState::Approved {
            return Err(ApprovalError::NotActive);
        }
        session.finish(ApprovalState::Revoked, now);
        Ok(session.view(now))
    }

    /// Record the approver's decision on a pending request.
    ///
    /// # Errors
    ///
    /// Refuses an unknown request, one that is no longer pending, and a period
    /// outside the configured maximum.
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
        let (mode, duration) = match decision {
            Decision::Approve => (ApprovalMode::Once, self.limits.once_ttl),
            Decision::ApproveFor(duration) => {
                if duration.is_zero() || duration > self.limits.max_duration {
                    return Err(ApprovalError::InvalidDuration);
                }
                (ApprovalMode::Timed, duration)
            }
            Decision::Deny => {
                session.decided_by = Some(approver.to_owned());
                session.finish(ApprovalState::Denied, now);
                return Ok(session.view(now));
            }
        };
        session.decided_by = Some(approver.to_owned());
        session.state = ApprovalState::Approved;
        session.mode = Some(mode);
        session.deadline = now + duration;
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
    getrandom::fill(bytes.as_mut()).map_err(ApprovalError::Entropy)?;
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
        heading: &SummaryLine,
        summary: Vec<SummaryLine>,
    ) -> CallToolResult {
        let bytes = size_of::<([u8; 32], Session)>()
            + ENCODED_TOKEN_LEN
            + binding["caller"].to_string().len();
        let max_held_bytes = self.store.limits.max_held_bytes;
        let Some(summary) = ShownSummary::new(heading, summary, bytes, max_held_bytes) else {
            return approval_not_showable(tool, max_held_bytes);
        };
        match self.store.request(tool, binding, summary) {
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

    /// Admit one attempt with the client's token, using up a single approval. An
    /// approval for a period returns its digest, to check it again before each
    /// changing request. Any refusal returns the error result to send back
    /// instead of running.
    fn admit(
        &self,
        tool: &'static str,
        binding: &Value,
        token: &str,
    ) -> Result<Option<[u8; 32]>, Box<CallToolResult>> {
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
        match self.store.admit(&token, tool, binding) {
            Ok(view) => {
                tracing::info!(
                    event = "human_approval",
                    kind = "admitted",
                    request_id = %view.request_id,
                    tool,
                    approver = view.decided_by.as_deref().unwrap_or_default(),
                    mode = ?view.mode,
                    "human approval used for one attempt"
                );
                Ok((view.mode == Some(ApprovalMode::Timed)).then(|| token.digest()))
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
                "mode": view.mode,
                "remainingSeconds": view.remaining_seconds,
            });
        }
        if let Some(token) = token {
            approval["approvalToken"] = Value::String(token.expose().to_owned());
        }
        let message = if reason == "required" {
            "human approval is required and no change was sent to UniFi. Ask a human approver to open approvalUrl, then retry this tool explicitly with the same arguments and approval_token set to approvalToken. If the approver chose a period, that token also works for other confirmed calls until the period ends; approval_session shows how long is left. Approving never starts the work by itself".to_owned()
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
fn approval_not_showable(tool: &'static str, max_held_bytes: usize) -> CallToolResult {
    tracing::warn!(
        tool,
        max_held_bytes,
        "the call needs more than UNIFI_MCP_APPROVAL_MAX_HELD_BYTES and was not shown for approval"
    );
    refusal_result(&json!({
        "error": {
            "code": "approval_not_showable",
            "tool": tool,
            "message": format!("this call cannot be shown in full to an approver because it needs more than the {max_held_bytes} bytes of UNIFI_MCP_APPROVAL_MAX_HELD_BYTES; no approval was requested and no change was sent to UniFi. Split it into smaller changes"),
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
/// fields. The page shows that such a value is present and how long it is.
/// Approve once still covers only the exact value.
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
                "description": "Token from an approval_required refusal. A confirmed call needs a named person's approval; after it, send this token with the same arguments. If the person approved a period, send it with any confirmed call until the period ends.",
            }),
        );
    }
}

const TOKEN_ARGUMENT: &str = "approval_token";

/// Name of the tool with which a client inspects or closes its own approval.
pub(crate) const SESSION_TOOL: &str = "approval_session";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SessionInput {
    /// status (default) or close.
    #[serde(default)]
    action: SessionAction,
    /// Token from an `approval_required` refusal.
    approval_token: String,
}

#[derive(Default, PartialEq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
enum SessionAction {
    #[default]
    Status,
    Close,
}

/// The published `approval_session` tool.
pub(crate) fn session_tool() -> Tool {
    Tool::new(
        SESSION_TOOL,
        "Inspect or close human approval. Keep approval_token private.",
        Arc::new(crate::tools::schema_object::<SessionInput>()),
    )
    .with_title("Approval session")
    .with_annotations(
        ToolAnnotations::with_title("Approval session")
            .read_only(false)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    )
}

/// How a call of a write tool stands before it runs.
pub(crate) enum Check {
    /// Run this call, from which the token has been removed. The guard says
    /// whether an approval for a period is still in force.
    Run(CallToolRequestParams, Option<SubmissionGuard>),
    /// A confirmed call without a token: ask for approval of it.
    Ask(CallToolRequestParams),
    /// Return this refusal instead.
    Refuse(Box<CallToolResult>),
}

impl ApprovalService {
    /// Answer an `approval_session` call.
    pub(crate) fn session(
        &self,
        params: &CallToolRequestParams,
        caller: Option<&IdentityPrincipal>,
    ) -> Result<CallToolResult, McpError> {
        let input: SessionInput = crate::tools::parse(params)?;
        let close = input.action == SessionAction::Close;
        let Ok(view) = ApprovalToken::parse(&input.approval_token)
            .and_then(|token| self.store.session(&token, &caller_value(caller), close))
        else {
            return Err(McpError::invalid_params(
                "the approval token is unknown, has expired, or belongs to another caller",
                None,
            ));
        };
        if close {
            tracing::info!(
                event = "human_approval",
                kind = "closed",
                request_id = %view.request_id,
                state = ?view.state,
                "human approval closed by the client"
            );
        }
        Ok(CallToolResult::structured(json!({
            "state": view.state,
            "mode": view.mode,
            "remainingSeconds": view.remaining_seconds,
        })))
    }

    /// Check one call of a write tool. A confirmed call with a valid token
    /// uses a single approval up here, before anything is sent.
    pub(crate) fn check(
        self: &Arc<Self>,
        spec: &ToolSpec,
        params: &CallToolRequestParams,
        caller: Option<&IdentityPrincipal>,
    ) -> Result<Check, McpError> {
        let mut call = params.clone();
        let arguments = call.arguments.get_or_insert_default();
        let token = arguments.remove(TOKEN_ARGUMENT);
        let confirmed = arguments.get("confirm") == Some(&Value::Bool(true));
        Ok(match token {
            _ if !confirmed => Check::Run(call, None),
            None => {
                let schema = Value::Object(spec.catalog_tool().input_schema.as_ref().clone());
                let arguments = Value::Object(arguments.clone());
                if has_unpublished_list(&arguments, &[&schema], &schema) {
                    return Err(McpError::invalid_params(
                        "an argument is a list where the tool's schema has an object; send it as an object",
                        None,
                    ));
                }
                Check::Ask(call)
            }
            Some(token) => match self.admit(
                spec.name,
                &binding(&call, caller),
                token.as_str().unwrap_or_default(),
            ) {
                Ok(period) => {
                    let guard = period.map(|digest| {
                        let service = Arc::clone(self);
                        Arc::new(move || service.store.active(&digest)) as SubmissionGuard
                    });
                    Check::Run(call, guard)
                }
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
        let heading = heading(
            spec.approval_action,
            call.arguments.as_ref().unwrap_or(&Map::new()),
        );
        self.request(spec.name, &binding(call, caller), &heading, lines)
    }
}

/// What an approval covers besides the tool: the arguments and the caller.
fn binding(call: &CallToolRequestParams, caller: Option<&IdentityPrincipal>) -> Value {
    json!({
        "call": call.arguments,
        "caller": caller_value(caller),
    })
}

fn caller_value(caller: Option<&IdentityPrincipal>) -> Value {
    json!(caller.map(|caller| json!({
        "issuer": caller.issuer,
        "subject": caller.subject,
    })))
}

/// Whether `value` has a list where the published schema has none. The typed
/// inputs also accept an object as a bare list of its values, and the page
/// could not tell which of those is a credential.
fn has_unpublished_list(value: &Value, schemas: &[&Value], root: &Value) -> bool {
    let mut schemas = schemas.to_vec();
    let mut next = 0;
    while let Some(schema) = schemas.get(next).copied() {
        next += 1;
        let target = schema["$ref"]
            .as_str()
            .and_then(|path| root.pointer(path.trim_start_matches('#')));
        schemas.extend(target);
        for keyword in ["anyOf", "oneOf", "allOf"] {
            schemas.extend(schema[keyword].as_array().into_iter().flatten());
        }
    }
    match value {
        Value::Array(items) => {
            let inner: Vec<_> = schemas
                .iter()
                .filter_map(|schema| schema.get("items"))
                .collect();
            !schemas.iter().any(|schema| schema["type"] == "array")
                || items
                    .iter()
                    .any(|item| has_unpublished_list(item, &inner, root))
        }
        Value::Object(fields) => fields.iter().any(|(name, value)| {
            let inner: Vec<_> = schemas
                .iter()
                .filter_map(|schema| schema["properties"].get(name))
                .collect();
            has_unpublished_list(value, &inner, root)
        }),
        _ => false,
    }
}

/// Fields that say what a call acts on when they are not text at the top level.
const TARGET_FIELDS: &[&str] = &[
    "domain",
    "dst_port",
    "externalId",
    "fwd",
    "fwd_port",
    "kind",
    "mac",
    "name",
    "operation",
    "outputId",
    "port",
    "protocol",
    "service",
    "slot",
    "type",
];

/// What the call does and to what, for the top of its request. The target is
/// the text at the top level of the arguments, and the identifying fields one
/// level down. Everything else is left to the lines below.
fn heading(action: &str, arguments: &Map<String, Value>) -> SummaryLine {
    let mut action = action.to_owned();
    let mut target = Vec::new();
    for (name, value) in arguments {
        match value {
            _ if action.contains("{}") && matches!(name.as_str(), "operation" | "action") => {
                // The inputs also accept the word as an object's only key.
                let word = value
                    .as_str()
                    .or_else(|| value.as_object()?.keys().next().map(String::as_str))
                    .unwrap_or_default();
                let word = words(word);
                action = action.replace("{}", &(word[..1].to_uppercase() + &word[1..]));
            }
            Value::String(_) if name == "contentBase64" || is_credential(name) => {}
            Value::String(_) => target.push((words(name), value)),
            Value::Object(fields) => target.extend(
                fields
                    .iter()
                    .filter(|(field, _)| TARGET_FIELDS.contains(&field.as_str()))
                    .map(|(field, value)| (format!("{} {}", words(name), words(field)), value)),
            ),
            _ if TARGET_FIELDS.contains(&name.as_str()) => target.push((words(name), value)),
            _ => {}
        }
    }
    // The object that the action names comes first.
    target.sort_by_key(|(label, _)| !action.ends_with(label.as_str()));
    let target = target
        .into_iter()
        .filter(|(_, value)| value.is_string() || value.is_number())
        .map(|(label, value)| {
            // UniFi calls its own equipment devices, and the people's clients.
            let label = if label == "client" {
                "client device"
            } else {
                &label
            };
            let plain = |text: &&str| {
                !text.is_empty()
                    && text
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".:_-/".contains(c))
            };
            // Quotes keep text from the caller apart from the heading's words.
            let shown = value
                .as_str()
                .filter(plain)
                .map_or_else(|| value.to_string(), str::to_owned);
            if value.is_string() && action.ends_with(label) {
                shown
            } else {
                format!("{label} {shown}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    SummaryLine::new(action, target)
}

/// A field name or keyword as lower-case words.
fn words(name: &str) -> String {
    let mut words = String::new();
    for character in name.trim_start_matches('_').chars() {
        if character == '_' || character.is_ascii_uppercase() {
            words.push(' ');
        }
        if character != '_' {
            words.push(character.to_ascii_lowercase());
        }
    }
    words
}

fn is_credential(name: &str) -> bool {
    name.starts_with("x_") || HIDDEN_FIELDS.contains(&name)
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
        Value::String(text) if is_credential(name) => {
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
