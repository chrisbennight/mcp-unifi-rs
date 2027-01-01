use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use super::*;

const TOOL: &str = "test_gated_tool";

struct TestClock {
    start: Instant,
    offset_ms: Arc<AtomicU64>,
}

impl TestClock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            offset_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn clock(&self) -> Clock {
        let start = self.start;
        let offset = Arc::clone(&self.offset_ms);
        Arc::new(move || start + Duration::from_millis(offset.load(Ordering::SeqCst)))
    }

    fn advance(&self, duration: Duration) {
        self.offset_ms.fetch_add(
            u64::try_from(duration.as_millis()).unwrap(),
            Ordering::SeqCst,
        );
    }
}

fn limits() -> ApprovalLimits {
    ApprovalLimits {
        pending_ttl: Duration::from_mins(15),
        once_ttl: Duration::from_mins(5),
    }
}

fn service(clock: &TestClock) -> ApprovalService {
    ApprovalService::from_store(
        &Url::parse("https://approval.example.test/").unwrap(),
        ApprovalStore::with_clock(limits(), clock.clock()),
    )
}

fn binding() -> Value {
    json!({"id": "rule-1", "enabled": true})
}

fn payload(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true));
    assert!(result.structured_content.is_none());
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

fn request(service: &ApprovalService) -> (String, String) {
    let result = service.request(TOOL, &binding(), vec![SummaryLine::new("id", "rule-1")]);
    let payload = payload(&result);
    assert_eq!(payload["error"]["code"], "approval_required");
    assert_eq!(payload["error"]["category"], "approvalRequired");
    assert_eq!(payload["approval"]["reason"], "required");
    assert!(
        payload["error"]["message"]
            .as_str()
            .unwrap()
            .contains("retry this tool explicitly")
    );
    assert_eq!(payload["approval"]["session"]["state"], "pending");
    assert_eq!(payload["approval"]["session"]["remainingSeconds"], 900);
    let token = payload["approval"]["approvalToken"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        payload["approval"]["approvalUrl"],
        "https://approval.example.test/approval"
    );
    let fingerprint = ApprovalToken::parse(&token).unwrap().digest();
    let (sessions, _) = service.store().lock();
    (token, sessions[&fingerprint].request_id.clone())
}

#[allow(clippy::needless_pass_by_value)]
fn refusal_reason(result: Box<CallToolResult>) -> String {
    payload(&result)["approval"]["reason"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn unknown_or_malformed_tokens_are_refused_without_a_new_request() {
    let clock = TestClock::new();
    let service = service(&clock);
    for token in ["", "short", &"A".repeat(43), &"!".repeat(43)] {
        let refusal = service.admit(TOOL, &binding(), token).unwrap_err();
        let payload = payload(&refusal);
        assert_eq!(payload["approval"]["reason"], "unknownSession");
        assert!(payload["approval"].get("approvalToken").is_none());
    }
    assert!(service.store().views().is_empty());
}

#[test]
fn pending_retry_is_refused_and_returns_the_same_token() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = request(&service);
    let refusal = service.admit(TOOL, &binding(), &token).unwrap_err();
    let payload = payload(&refusal);
    assert_eq!(payload["approval"]["reason"], "pending");
    assert_eq!(payload["approval"]["approvalToken"], token);
    assert_eq!(service.store().views().len(), 1);
}

#[test]
fn approval_admits_exactly_one_attempt() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    let view = service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    assert_eq!(view.state, ApprovalState::Approved);
    assert_eq!(view.remaining_seconds, 300);
    // Equivalent arguments with a different key order bind the same way.
    service
        .admit(TOOL, &json!({"enabled": true, "id": "rule-1"}), &token)
        .unwrap();
    let refusal = payload(&service.admit(TOOL, &binding(), &token).unwrap_err());
    assert_eq!(refusal["approval"]["reason"], "consumed");
    assert_eq!(refusal["approval"]["session"]["state"], "consumed");
    assert!(refusal["approval"].get("approvalUrl").is_none());
    assert!(
        refusal["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already used")
    );
}

#[test]
fn remaining_time_rounds_partial_seconds_up() {
    let clock = TestClock::new();
    let service = service(&clock);
    request(&service);
    clock.advance(Duration::from_millis(500));
    assert_eq!(service.store().views()[0].remaining_seconds, 900);
    clock.advance(Duration::from_millis(500));
    assert_eq!(service.store().views()[0].remaining_seconds, 899);
}

#[test]
fn changed_arguments_or_tool_are_refused_without_consuming() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    let changed = json!({"id": "rule-2", "enabled": true});
    assert_eq!(
        refusal_reason(service.admit(TOOL, &changed, &token).unwrap_err()),
        "requestMismatch"
    );
    assert_eq!(
        refusal_reason(service.admit("other_tool", &binding(), &token).unwrap_err()),
        "requestMismatch"
    );
    service.admit(TOOL, &binding(), &token).unwrap();
}

#[test]
fn denied_requests_cannot_be_used_or_decided_again() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    let view = service
        .store()
        .decide(&id, "alice", Decision::Deny)
        .unwrap();
    assert_eq!(view.state, ApprovalState::Denied);
    assert_eq!(view.decided_by.as_deref(), Some("alice"));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "denied"
    );
    assert!(matches!(
        service.store().decide(&id, "alice", Decision::Approve),
        Err(ApprovalError::AlreadyDecided)
    ));
}

#[test]
fn pending_requests_expire_and_cannot_then_be_approved() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    clock.advance(Duration::from_mins(15));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "expired"
    );
    assert!(matches!(
        service.store().decide(&id, "alice", Decision::Approve),
        Err(ApprovalError::AlreadyDecided)
    ));
}

#[test]
fn approvals_must_be_used_within_the_once_window() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    clock.advance(Duration::from_secs(899));
    service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    clock.advance(Duration::from_secs(299));
    let (second_token, second_id) = request(&service);
    service
        .store()
        .decide(&second_id, "alice", Decision::Approve)
        .unwrap();
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "expired"
    );
    service.admit(TOOL, &binding(), &second_token).unwrap();
}

#[test]
fn finished_requests_are_dropped_after_the_retention_window() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = request(&service);
    clock.advance(Duration::from_mins(30));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "unknownSession"
    );
}

#[test]
fn used_approvals_are_kept_only_for_the_retention_window() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    service.admit(TOOL, &binding(), &token).unwrap();
    clock.advance(Duration::from_secs(899));
    assert_eq!(service.store().views().len(), 1);
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "unknownSession"
    );
    assert!(service.store().views().is_empty());
}

#[test]
fn capacity_is_bounded_and_refuses_new_requests() {
    let clock = TestClock::new();
    let service = service(&clock);
    for _ in 0..MAX_SESSIONS {
        request(&service);
    }
    let result = service.request(TOOL, &binding(), Vec::new());
    let payload = payload(&result);
    assert_eq!(payload["approval"]["reason"], "capacity");
    assert!(payload["approval"].get("approvalToken").is_none());
    assert_eq!(service.store().views().len(), MAX_SESSIONS);
}

#[test]
fn decisions_for_unknown_requests_are_refused() {
    let clock = TestClock::new();
    let service = service(&clock);
    assert!(matches!(
        service
            .store()
            .decide("missing", "alice", Decision::Approve),
        Err(ApprovalError::UnknownSession)
    ));
}

#[test]
fn summaries_are_bounded_as_shown_for_one_request_and_together() {
    let clock = TestClock::new();
    let service = service(&clock);
    let ask = |size: usize| {
        let lines = vec![SummaryLine::new("x", "a".repeat(size))];
        payload(&service.request(TOOL, &binding(), lines))
    };
    let refused = ask(MAX_SUMMARY_BYTES);
    assert_eq!(refused["error"]["code"], "approval_not_showable");
    assert!(refused.get("approval").is_none());
    assert!(service.store().views().is_empty());
    for _ in 0..MAX_HELD_SUMMARY_BYTES / MAX_SUMMARY_BYTES {
        assert_eq!(ask(MAX_SUMMARY_BYTES - 1)["approval"]["reason"], "required");
    }
    assert_eq!(ask(1)["approval"]["reason"], "capacity");
    // Text is released when its request is dropped.
    clock.advance(Duration::from_mins(30));
    assert_eq!(ask(1)["approval"]["reason"], "required");
}

#[test]
fn unusual_characters_are_shown_as_escapes_that_text_cannot_imitate() {
    for (text, shown) in [
        ("line\nbreak\ttab\0", r"line\u{a}break\u{9}tab\u{0}"),
        ("\u{7f}\u{85}", r"\u{7f}\u{85}"),
        (
            "a\u{202e}b\u{2066}c\u{200f}d\u{61c}",
            r"a\u{202e}b\u{2066}c\u{200f}d\u{61c}",
        ),
        (
            "a\u{200b}b\u{200d}c\u{2060}d\u{feff}e\u{ad}",
            r"a\u{200b}b\u{200d}c\u{2060}d\u{feff}e\u{ad}",
        ),
        ("a\u{2028}b\u{a0}c", r"a\u{2028}b\u{a0}c"),
        (
            "\u{430}pp \u{3164}\u{e0041}",
            r"\u{430}pp \u{3164}\u{e0041}",
        ),
        ("  two  words  ", r"\u{20}\u{20}two  words\u{20}\u{20}"),
        (" ", r"\u{20}"),
        (r"a\u{200b}b", r"a\\u{200b}b"),
    ] {
        assert_eq!(escape(text), shown, "{text:?}");
    }
    assert_ne!(escape("a\u{200b}b"), escape(r"a\u{200b}b"));
}

#[test]
fn token_debug_output_is_redacted() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = request(&service);
    let parsed = ApprovalToken::parse(&token).unwrap();
    assert_eq!(format!("{parsed:?}"), "ApprovalToken([REDACTED])");
}

#[test]
fn every_credential_a_write_accepts_is_hidden() {
    let value = json!({
        "configuration": {
            "x_passphrase": "s3cret", "x_server_key": "s3cret",
            "sae_psk": [{"psk": "s3cret", "mac": "shown"}],
            "private_preshared_keys": [{"password": "s3cret"}],
            "openvpn_configuration": "s3cret",
            "wireguard_client_configuration_file": "s3cret",
            "wireguard_client_preshared_key": "s3cret",
            "securityConfiguration": {"presharedKeys": [{"passphrase": "s3cret"}]},
        },
        "contentBase64": "s3cret",
    });
    let mut lines = Vec::new();
    field_lines("root", "root", &value, &mut lines);
    assert_eq!(lines.len(), 10);
    assert!(lines.iter().all(|line| !line.value.contains("s3cret")));
    assert!(lines.contains(&SummaryLine::new(
        "root.configuration.sae_psk[0].mac",
        "\"shown\""
    )));
    assert!(lines.contains(&SummaryLine::new(
        "root.configuration.x_passphrase",
        "(hidden credential, 6 characters)"
    )));
}
