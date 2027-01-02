//! Human approval of confirmed writes, against loopback fakes.

use std::{sync::Arc, time::Duration};

use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Value, json};
use unifi_api::{
    ControllerConfig, IntegrationClient, LegacyClient, LegacyConfig, ProtectClient, TlsMode,
};
use unifi_mcp::{
    IdentityPrincipal, ToolSurface, UnifiMcp,
    approval::{ApprovalLimits, ApprovalService, Decision},
    tools_for_surface,
};
use url::Url;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path_regex},
};
use zeroize::Zeroizing;

fn handler(server: &MockServer, surface: ToolSurface, approval: &Arc<ApprovalService>) -> UnifiMcp {
    let base_url = Url::parse(&server.uri()).expect("mock server uri");
    let config = ControllerConfig {
        name: "home".to_owned(),
        base_url: base_url.clone(),
        api_key: Zeroizing::new("test-key".to_owned()),
        tls: TlsMode::SystemRoots,
        timeout: Duration::from_secs(5),
    };
    let handler = match surface {
        ToolSurface::Protect => {
            let protect = ProtectClient::new(&config).expect("protect client");
            UnifiMcp::new_protect("home", Arc::new(protect), None)
        }
        ToolSurface::Network => {
            let legacy = LegacyClient::new(&LegacyConfig {
                name: "home".to_owned(),
                base_url,
                username: "svc-mcp".to_owned(),
                password: Zeroizing::new("test-password".to_owned()),
                tls: TlsMode::SystemRoots,
                timeout: Duration::from_secs(5),
            })
            .expect("legacy client");
            let integration = IntegrationClient::new(&config).expect("integration client");
            UnifiMcp::new(Arc::new(integration), Arc::new(legacy), "home", "default")
        }
    };
    handler.with_approval(Some(Arc::clone(approval)))
}

fn approvals() -> Arc<ApprovalService> {
    Arc::new(ApprovalService::new(
        &Url::parse("https://approval.example.test").expect("origin"),
        ApprovalLimits {
            pending_ttl: Duration::from_mins(15),
            once_ttl: Duration::from_mins(5),
            max_duration: Duration::from_hours(24),
            max_held_bytes: 4 * 1024 * 1024,
        },
    ))
}

fn caller(issuer: &str, subject: &str) -> IdentityPrincipal {
    IdentityPrincipal {
        issuer: issuer.to_owned(),
        subject: subject.to_owned(),
        program: None,
    }
}

fn call(name: &'static str, arguments: &Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name)
        .with_arguments(arguments.as_object().expect("arguments").clone())
}

fn refusal(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true));
    serde_json::from_str(&result.content[0].as_text().expect("text").text).expect("refusal")
}

async fn sent(server: &MockServer) -> usize {
    server.received_requests().await.expect("requests").len()
}

#[tokio::test]
async fn one_approval_sends_exactly_the_approved_write_once() {
    const TOOL: &str = "protect_alarms_action";
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let approval = approvals();
    let mcp = handler(&server, ToolSurface::Protect, &approval);
    let alice = caller("https://gateway.test", "alice");
    let write = |trigger: &str, token: Option<&str>| {
        let mut arguments = json!({"action": "webhook", "triggerId": trigger, "confirm": true});
        if let Some(token) = token {
            arguments["approval_token"] = json!(token);
        }
        call(TOOL, &arguments)
    };

    // A preview needs no approval, with or without a token, and a call its
    // preview refuses never asks.
    for preview in [
        json!({"action": "webhook", "triggerId": "door"}),
        json!({"action": "webhook", "triggerId": "door", "approval_token": "any"}),
    ] {
        let result = mcp.call(&call(TOOL, &preview), Some(&alice)).await;
        assert_ne!(result.expect("preview").is_error, Some(true));
    }
    let invalid = json!({"action": "webhook", "confirm": true});
    assert!(mcp.call(&call(TOOL, &invalid), Some(&alice)).await.is_err());
    assert!(approval.store().views().is_empty());

    let asked = mcp.call(&write("door", None), Some(&alice)).await;
    let asked = asked.expect("refusal");
    let trust = &asked.meta.as_ref().expect("meta").0["io.modelcontextprotocol/trust-annotations"];
    assert_eq!(trust["sensitive"], true);
    let asked = refusal(&asked);
    assert_eq!(asked["error"]["code"], "approval_required");
    assert_eq!(
        asked["approval"]["approvalUrl"],
        "https://approval.example.test/approval"
    );
    let token = asked["approval"]["approvalToken"].as_str().expect("token");
    let views = approval.store().views();
    let shown: Vec<_> = views[0]
        .summary
        .iter()
        .map(|line| (line.label.as_str(), line.value.as_str()))
        .collect();
    assert_eq!(
        shown,
        [
            ("Console", "home"),
            ("Requested by", "alice at https://gateway.test"),
            ("action", "\"webhook\""),
            ("confirm", "true"),
            ("triggerId", "\"door\""),
        ]
    );
    let pending = mcp.call(&write("door", Some(token)), Some(&alice)).await;
    assert_eq!(
        refusal(&pending.expect("refusal"))["approval"]["reason"],
        "pending"
    );

    approval
        .store()
        .decide(&views[0].request_id, "chris", Decision::Approve)
        .expect("approve");
    for (trigger, principal) in [
        ("garage", &alice),
        ("door", &caller("https://gateway.test", "bob")),
        ("door", &caller("https://other.test", "alice")),
    ] {
        let result = mcp
            .call(&write(trigger, Some(token)), Some(principal))
            .await;
        assert_eq!(
            refusal(&result.expect("refusal"))["approval"]["reason"],
            "requestMismatch"
        );
    }
    assert_eq!(sent(&server).await, 0);

    let result = mcp.call(&write("door", Some(token)), Some(&alice)).await;
    assert_ne!(result.expect("write").is_error, Some(true));
    assert_eq!(sent(&server).await, 1);
    let again = mcp.call(&write("door", Some(token)), Some(&alice)).await;
    assert_eq!(
        refusal(&again.expect("refusal"))["approval"]["reason"],
        "consumed"
    );
    assert_eq!(sent(&server).await, 1);
}

#[tokio::test]
async fn a_timed_approval_sends_different_writes_until_the_client_closes_it() {
    const TOOL: &str = "protect_alarms_action";
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let approval = approvals();
    let mcp = handler(&server, ToolSurface::Protect, &approval);
    let alice = caller("https://gateway.test", "alice");
    let mut arguments = json!({"action": "webhook", "triggerId": "door", "confirm": true});
    let asked = mcp.call(&call(TOOL, &arguments), Some(&alice)).await;
    let asked = refusal(&asked.expect("refusal"));
    let token = asked["approval"]["approvalToken"].as_str().expect("token");
    let period = Decision::ApproveFor(Duration::from_mins(30));
    let store = approval.store();
    store
        .decide(&store.views()[0].request_id, "chris", period)
        .expect("approve");

    arguments["approval_token"] = json!(token);
    for trigger in ["door", "garage"] {
        arguments["triggerId"] = json!(trigger);
        let result = mcp.call(&call(TOOL, &arguments), Some(&alice)).await;
        assert_ne!(result.expect("write").is_error, Some(true));
    }
    assert_eq!(sent(&server).await, 2);

    let session = json!({"approval_token": token});
    let result = mcp
        .call(&call("approval_session", &session), Some(&alice))
        .await
        .expect("status");
    let status = result.structured_content.expect("status");
    assert_eq!(status["state"], "approved");
    assert_eq!(status["mode"], "timed");
    let close = json!({"approval_token": token, "action": "close"});
    mcp.call(&call("approval_session", &close), Some(&alice))
        .await
        .expect("close");
    let after = mcp.call(&call(TOOL, &arguments), Some(&alice)).await;
    assert_eq!(
        refusal(&after.expect("refusal"))["approval"]["reason"],
        "closed"
    );
    assert_eq!(sent(&server).await, 2);
    let unknown = call("approval_session", &json!({"approval_token": "unknown"}));
    assert!(mcp.call(&unknown, Some(&alice)).await.is_err());
}

#[tokio::test]
async fn revoking_stops_a_write_that_is_still_reading() {
    let server = MockServer::start().await;
    let approval = approvals();
    let mcp = handler(&server, ToolSurface::Protect, &approval);
    let mut arguments = json!({"action": "webhook", "triggerId": "door", "confirm": true});
    let asked = mcp
        .call(&call("protect_alarms_action", &arguments), None)
        .await;
    let asked = refusal(&asked.expect("refusal"));
    let store = approval.store();
    let id = store.views()[0].request_id.clone();
    let period = Decision::ApproveFor(Duration::from_mins(30));
    store.decide(&id, "chris", period).expect("approve");

    let camera = json!({"id": "cam-1", "modelKey": "camera", "name": "Door", "state": "CONNECTED"});
    Mock::given(method("GET"))
        .and(path_regex("/cameras$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([camera])))
        .mount(&server)
        .await;
    let info = json!({"applicationVersion": "7.1.87"});
    Mock::given(method("GET"))
        .and(path_regex("/meta/info$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(info))
        .mount(&server)
        .await;
    let revoker = Arc::clone(&approval);
    Mock::given(method("GET"))
        .and(path_regex("/cameras/cam-1$"))
        .respond_with(move |_: &wiremock::Request| {
            revoker.store().revoke(&id).expect("revoke");
            ResponseTemplate::new(200).set_body_json(&camera)
        })
        .mount(&server)
        .await;
    arguments = json!({"camera": "cam-1", "confirm": true});
    arguments["approval_token"] = asked["approval"]["approvalToken"].clone();
    let result = mcp
        .call(&call("cameras_microphone_disable", &arguments), None)
        .await;
    let outcome = format!("{result:?}");
    assert!(outcome.contains("was not sent to UniFi"), "{outcome}");
    let requests = server.received_requests().await.expect("requests");
    assert!(requests.iter().all(|request| request.method == "GET"));
}

#[tokio::test]
async fn a_credential_cannot_reach_the_page_inside_a_list() {
    let server = MockServer::start().await;
    let approval = approvals();
    let mcp = handler(&server, ToolSurface::Network, &approval);
    let arguments = json!({
        "wlan": "wlan-1",
        "changes": [null, null, null, null, "s3cret-passphrase", null],
        "confirm": true,
    });
    let error = mcp
        .call(&call("wlans_update", &arguments), None)
        .await
        .expect_err("refused");
    assert!(error.message.contains("send it as an object"), "{error}");
    assert!(approval.store().views().is_empty());
}

#[tokio::test]
async fn a_network_write_asks_before_anything_is_sent() {
    let server = MockServer::start().await;
    let approval = approvals();
    let mcp = handler(&server, ToolSurface::Network, &approval);
    let arguments = json!({
        "operation": "delete",
        "id": "00000000-0000-4000-8000-000000000001",
        "confirm": true,
    });
    let asked = mcp
        .call(&call("dns_policies_configure", &arguments), None)
        .await;
    assert_eq!(
        refusal(&asked.expect("refusal"))["error"]["code"],
        "approval_required"
    );
    assert_eq!(approval.store().views().len(), 1);
    assert_eq!(sent(&server).await, 0);
}

#[tokio::test]
async fn every_write_tool_checks_approval_before_anything_is_sent() {
    let server = MockServer::start().await;
    let approval = approvals();
    let arguments = json!({"confirm": true, "approval_token": "A".repeat(43)});
    let mut writes = 0;
    for surface in [ToolSurface::Network, ToolSurface::Protect] {
        let mcp = handler(&server, surface, &approval);
        for spec in tools_for_surface(surface) {
            // A read has no such argument, so it refuses the call itself.
            if let Ok(result) = mcp.call(&call(spec.name, &arguments), None).await {
                assert_eq!(
                    refusal(&result)["approval"]["reason"],
                    "unknownSession",
                    "{}",
                    spec.name
                );
                writes += 1;
            }
        }
    }
    assert_eq!(writes, 38);
    assert_eq!(sent(&server).await, 0);
}
