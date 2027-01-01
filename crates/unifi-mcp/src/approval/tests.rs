use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use super::*;
use crate::registry::TOOL_REGISTRY;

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

const MAX_HELD_BYTES: usize = 4 * 1024 * 1024;

fn limits() -> ApprovalLimits {
    ApprovalLimits {
        pending_ttl: Duration::from_mins(15),
        once_ttl: Duration::from_mins(5),
        max_duration: Duration::from_hours(24),
        max_held_bytes: MAX_HELD_BYTES,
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
    let result = service.request(
        TOOL,
        &binding(),
        &SummaryLine::new("Delete rule", "rule-1"),
        vec![SummaryLine::new("id", "rule-1")],
    );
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

/// Ask for approval of a call shown with `size` bytes of text.
fn sized(service: &ApprovalService, size: usize) -> Value {
    let lines = vec![SummaryLine::new("x", "a".repeat(size))];
    payload(&service.request(TOOL, &binding(), &SummaryLine::new("", ""), lines))
}

#[test]
fn finished_requests_do_not_use_up_capacity() {
    let clock = TestClock::new();
    let service = service(&clock);
    for _ in 0..3 {
        assert_eq!(
            sized(&service, MAX_HELD_BYTES / 2)["approval"]["reason"],
            "required"
        );
        let id = service.store().views()[0].request_id.clone();
        service
            .store()
            .decide(&id, "alice", Decision::Deny)
            .unwrap();
    }
}

#[test]
fn small_requests_count_towards_the_held_memory() {
    let clock = TestClock::new();
    let service = service(&clock);
    let mut held = 0;
    while sized(&service, 1)["approval"]["reason"] == "required" {
        held += 1;
    }
    assert!(held > 256);
    assert!(held * size_of::<Session>() <= MAX_HELD_BYTES);
}

/// A binding with other arguments than [`binding`] and the given caller.
fn other_call(caller: &str) -> Value {
    json!({"call": {"id": "rule-2"}, "caller": caller})
}

fn timed_approval(service: &ApprovalService, duration: Duration) -> (String, String) {
    let first = json!({"call": {"id": "rule-1"}, "caller": "alice"});
    let refusal = payload(&service.request(TOOL, &first, &SummaryLine::new("", ""), Vec::new()));
    let token = refusal["approval"]["approvalToken"].as_str().unwrap();
    let id = service.store().views().last().unwrap().request_id.clone();
    let view = service
        .store()
        .decide(&id, "chris", Decision::ApproveFor(duration))
        .unwrap();
    assert_eq!(view.mode, Some(ApprovalMode::Timed));
    (token.to_owned(), id)
}

#[test]
fn a_timed_approval_covers_any_call_by_the_same_caller_until_it_ends() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = timed_approval(&service, Duration::from_hours(1));
    for tool in [TOOL, "other_tool", TOOL] {
        service.admit(tool, &other_call("alice"), &token).unwrap();
    }
    assert_eq!(
        refusal_reason(service.admit(TOOL, &other_call("bob"), &token).unwrap_err()),
        "requestMismatch"
    );
    // Use does not extend it.
    clock.advance(Duration::from_secs(3599));
    service.admit(TOOL, &other_call("alice"), &token).unwrap();
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        refusal_reason(
            service
                .admit(TOOL, &other_call("alice"), &token)
                .unwrap_err()
        ),
        "expired"
    );
}

#[test]
fn a_person_can_revoke_and_the_client_can_close_an_approval() {
    let clock = TestClock::new();
    let service = service(&clock);
    let store = service.store();
    let (token, id) = timed_approval(&service, Duration::from_hours(1));
    assert_eq!(store.revoke(&id).unwrap().state, ApprovalState::Revoked);
    assert_eq!(store.revoke(&id).unwrap_err(), ApprovalError::NotActive);
    assert_eq!(
        refusal_reason(
            service
                .admit(TOOL, &other_call("alice"), &token)
                .unwrap_err()
        ),
        "revoked"
    );

    clock.advance(Duration::from_mins(30));
    let (token, _) = timed_approval(&service, Duration::from_hours(1));
    let parsed = ApprovalToken::parse(&token).unwrap();
    assert_eq!(
        store.session(&parsed, &json!("bob"), true).unwrap_err(),
        ApprovalError::UnknownSession
    );
    let closed = store.session(&parsed, &json!("alice"), true).unwrap();
    assert_eq!(closed.state, ApprovalState::Closed);
    assert_eq!(
        refusal_reason(
            service
                .admit(TOOL, &other_call("alice"), &token)
                .unwrap_err()
        ),
        "closed"
    );
}

#[test]
fn a_period_must_be_within_the_configured_maximum() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (_, id) = request(&service);
    for duration in [
        Duration::ZERO,
        Duration::from_hours(24) + Duration::from_secs(1),
    ] {
        assert_eq!(
            service
                .store()
                .decide(&id, "chris", Decision::ApproveFor(duration))
                .unwrap_err(),
            ApprovalError::InvalidDuration
        );
    }
    let longest = Decision::ApproveFor(Duration::from_hours(24));
    service.store().decide(&id, "chris", longest).unwrap();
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
fn held_requests_are_bounded_only_together() {
    let clock = TestClock::new();
    let service = service(&clock);
    let refused = sized(&service, MAX_HELD_BYTES);
    assert_eq!(refused["error"]["code"], "approval_not_showable");
    assert!(refused.get("approval").is_none());
    assert!(service.store().views().is_empty());
    let large = sized(&service, MAX_HELD_BYTES - 4096);
    assert_eq!(large["approval"]["reason"], "required");
    let refused = sized(&service, 4096);
    assert_eq!(refused["approval"]["reason"], "capacity");
    assert!(refused["approval"].get("approvalToken").is_none());
    // Memory is released when its request is dropped.
    clock.advance(Duration::from_mins(30));
    assert_eq!(sized(&service, 4096)["approval"]["reason"], "required");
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
fn the_heading_says_what_is_done_and_to_what() {
    for (tool, arguments, action, target) in [
        (
            "guests_unauthorize",
            json!({"client": "02:00:00:00:00:01", "confirm": true}),
            "Remove guest access",
            "client device 02:00:00:00:00:01",
        ),
        (
            "clients_control",
            json!({"action": "block", "client": "02:00:00:00:00:01", "confirm": true}),
            "Block client device",
            "02:00:00:00:00:01",
        ),
        (
            "clients_control",
            json!({"action": {"unblock": null}, "client": "02:00:00:00:00:01"}),
            "Unblock client device",
            "02:00:00:00:00:01",
        ),
        (
            "devices_control",
            json!({"action": "portCycle", "device": "Rack \"A\"", "port": 5}),
            "Port cycle device",
            r#""Rack \"A\"", port 5"#,
        ),
        (
            "firewall_policies_configure",
            json!({
                "id": "7c1e",
                "operation": "update",
                "policy": {
                    "action": {"type": "BLOCK"},
                    "enabled": true,
                    "name": "Guest to LAN",
                    "source": {"zoneId": "guest"},
                },
            }),
            "Update firewall policy",
            r#"id 7c1e, policy name "Guest to LAN""#,
        ),
        (
            "protect_alarms_action",
            json!({"action": "webhook", "triggerId": "front-gate"}),
            "Run Protect alarm action",
            "webhook, trigger id front-gate",
        ),
        (
            "protect_devices_action",
            json!({"action": {"kind": "relayActivate", "outputId": "2"}, "deviceId": "relay-1"}),
            "Run action on Protect device",
            "action kind relayActivate, action output id 2, device id relay-1",
        ),
        (
            "port_forwards_configure",
            json!({
                "configuration": {"dst_port": "443", "fwd": "192.0.2.10"},
                "operation": "create",
            }),
            "Create port forward",
            "configuration dst port 443, configuration fwd 192.0.2.10",
        ),
        (
            "port_forwards_update",
            json!({"changes": {"enabled": false, "name": "Web"}, "portForward": "65ab"}),
            "Change port forward",
            "65ab, changes name Web",
        ),
        (
            "guests_authorize",
            json!({"client": "02:00:00:00:00:01", "timeLimitMinutes": 60}),
            "Allow guest access",
            "client device 02:00:00:00:00:01",
        ),
        (
            "acl_rules_ordering_configure",
            json!({"orderedAclRuleIds": ["a", "b"]}),
            "Reorder all ACL rules",
            "",
        ),
    ] {
        let spec = TOOL_REGISTRY.iter().find(|spec| spec.name == tool).unwrap();
        assert_eq!(
            heading(spec.approval_action, arguments.as_object().unwrap()),
            SummaryLine::new(action, target),
        );
    }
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
