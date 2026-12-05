//! `vpn.configure` against loopback fakes built from synthetic copies of real
//! controller VPN records.

use std::{sync::Arc, time::Duration};

use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use unifi_api::{ControllerConfig, IntegrationClient, LegacyClient, LegacyConfig, TlsMode};
use unifi_mcp::UnifiMcp;
use url::Url;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path, query_param},
};
use zeroize::Zeroizing;

const LEGACY: &str = "/proxy/network/api/s/default";
const PREFIX: &str = "/proxy/network/integration/v1";
const SITE_ID: &str = "9a3f0c62-3d11-4f9d-8b1a-7f4bb0d1c001";

fn fixture(name: &str) -> Value {
    let all: Value = serde_json::from_str(include_str!("fixtures/vpn-networkconf.json"))
        .expect("VPN fixture is JSON");
    all[name].clone()
}

/// The older record with every IKE and ESP field removed, so only the
/// generic `IPsec` fields remain.
fn generic_only() -> Value {
    let mut record = fixture("older_generic_ipsec");
    let object = record.as_object_mut().expect("object");
    object.retain(|field, _| !field.starts_with("ipsec_ike_") && !field.starts_with("ipsec_esp_"));
    assert!(object.contains_key("ipsec_encryption"));
    record
}

fn with(mut record: Value, changes: &Value) -> Value {
    for (field, value) in changes.as_object().expect("object") {
        record[field] = value.clone();
    }
    record
}

/// The `offset` query parameter of an official list request.
fn requested_offset(request: &wiremock::Request) -> u64 {
    request
        .url
        .query_pairs()
        .find(|(key, _)| key == "offset")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0)
}

fn ok_envelope(data: &Value) -> Value {
    json!({"meta": {"rc": "ok"}, "data": data})
}

fn handler_for(server: &MockServer, timeout: Duration) -> UnifiMcp {
    let base_url = Url::parse(&server.uri()).expect("mock server uri");
    let integration = IntegrationClient::new(&ControllerConfig {
        name: "home".to_owned(),
        base_url: base_url.clone(),
        api_key: Zeroizing::new("test-integration-key".to_owned()),
        tls: TlsMode::SystemRoots,
        timeout,
    })
    .expect("integration client");
    let legacy = LegacyClient::new(&LegacyConfig {
        name: "home".to_owned(),
        base_url,
        username: "svc-mcp".to_owned(),
        password: Zeroizing::new("test-legacy-password".to_owned()),
        tls: TlsMode::SystemRoots,
        timeout,
    })
    .expect("legacy client");
    UnifiMcp::new(Arc::new(integration), Arc::new(legacy), "home", "default")
}

fn configure(arguments: &Value) -> CallToolRequestParams {
    let mut params = CallToolRequestParams::default();
    params.name = "vpn.configure".to_owned().into();
    params.arguments = Some(arguments.as_object().expect("object").clone());
    params
}

async fn logged_in(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(json!({})),
        )
        .mount(server)
        .await;
}

/// The record before the write, then the record every later read returns.
async fn mount_record(server: &MockServer, before: &Value, after: &Value) {
    let id = before["_id"].as_str().expect("id");
    Mock::given(method("GET"))
        .and(path(format!("{LEGACY}/rest/networkconf/{id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([before]))))
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{LEGACY}/rest/networkconf/{id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([after]))))
        .mount(server)
        .await;
}

/// The official site and one page of an official VPN collection.
async fn mount_official(server: &MockServer, collection: &str, rows: &Value) {
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 100, "count": 1, "totalCount": 1,
            "data": [{"id": SITE_ID, "name": "Default", "internalReference": "default"}]
        })))
        .mount(server)
        .await;
    let count = rows.as_array().expect("rows").len();
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites/{SITE_ID}/vpn/{collection}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 200, "count": count, "totalCount": count, "data": rows
        })))
        .mount(server)
        .await;
}

fn tunnel(id: &str, origin: &str) -> Value {
    json!({"id": id, "name": "Tunnel", "type": "IPSEC", "metadata": {"origin": origin}})
}

/// Fails the test if any write reaches the record.
async fn forbid_writes(server: &MockServer) {
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(server)
        .await;
}

async fn call(server: &MockServer, arguments: &Value) -> Value {
    handler_for(server, Duration::from_secs(5))
        .call(&configure(arguments), None)
        .await
        .expect("vpn.configure result")
        .structured_content
        .expect("structured")
}

fn field<'a>(output: &'a Value, list: &str, name: &str) -> &'a Value {
    output[list]
        .as_array()
        .unwrap_or_else(|| panic!("{list} missing: {output}"))
        .iter()
        .find(|entry| entry["field"] == name)
        .unwrap_or_else(|| panic!("{name} missing from {list}: {output}"))
}

#[tokio::test]
async fn a_preview_shows_current_and_proposed_values_related_fields_and_effects_without_writing() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let record = fixture("ipsec_without_profile");
    mount_record(&server, &record, &record).await;
    mount_official(
        &server,
        "site-to-site-tunnels",
        &json!([tunnel(
            "0f1e2d3c-4b5a-4968-8778-695a4b3c2d11",
            "USER_DEFINED"
        )]),
    )
    .await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({
            "operation": "update",
            "id": record["_id"],
            "configuration": {
                "ipsec_ike_dh_group": 19,
                "x_ipsec_pre_shared_key": "synthetic-new-psk",
                "ipsec_pfs": true
            }
        }),
    )
    .await;

    assert_eq!(output["applied"], false, "{output}");
    let group = field(&output, "changes", "ipsec_ike_dh_group");
    assert_eq!(group["from"], 14);
    assert_eq!(group["to"], 19);
    // Secrets are returned faithfully; the result is marked sensitive.
    let key = field(&output, "changes", "x_ipsec_pre_shared_key");
    assert_eq!(key["from"], "synthetic-current-psk");
    assert_eq!(key["to"], "synthetic-new-psk");
    assert_eq!(output["unchanged"], json!(["ipsec_pfs"]));
    // The generic and ESP groups sit beside the named IKE group.
    assert_eq!(field(&output, "related", "ipsec_dh_group")["value"], 14);
    assert_eq!(field(&output, "related", "ipsec_esp_dh_group")["value"], 14);
    assert_eq!(output["origin"]["value"], "USER_DEFINED");
    assert_eq!(output["controllerGenerated"], false);
    let warnings = output["warnings"].to_string();
    assert!(warnings.contains("peer at the other end"), "{warnings}");
    assert!(!warnings.contains("origin is unknown"), "{warnings}");
    assert!(!warnings.contains("controller generated"), "{warnings}");
}

#[tokio::test]
async fn a_confirmed_write_sends_only_named_fields_and_classifies_the_readback() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_with_profile");
    // The controller kept the IKE value, derived the ESP value from it
    // instead of taking the requested one, ignored the subnet mode, and
    // changed the ESP hash on its own.
    let after = with(
        before.clone(),
        &json!({
            "ipsec_ike_encryption": "aes128",
            "ipsec_esp_encryption": "aes128",
            "ipsec_esp_hash": "sha1"
        }),
    );
    mount_record(&server, &before, &after).await;
    mount_official(&server, "site-to-site-tunnels", &json!([])).await;
    let requested = json!({
        "ipsec_ike_encryption": "aes128",
        "ipsec_esp_encryption": "aes192",
        "local_vpn_subnets_mode": "custom"
    });
    Mock::given(method("PUT"))
        .and(path(format!(
            "{LEGACY}/rest/networkconf/{}",
            before["_id"].as_str().expect("id")
        )))
        .and(body_json(&requested))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "meta": {"rc": "ok"}, "data": [], "controllerExtension": "vpn accepted"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({
            "operation": "update",
            "id": before["_id"],
            "configuration": requested,
            "confirm": true
        }),
    )
    .await;

    assert_eq!(output["applied"], true, "{output}");
    assert_eq!(output["responseStatus"], 200);
    assert!(
        output["responseBody"]
            .as_str()
            .expect("body")
            .contains("vpn accepted")
    );
    assert_eq!(
        field(&output, "fields", "ipsec_ike_encryption")["status"],
        "persisted"
    );
    let esp = field(&output, "fields", "ipsec_esp_encryption");
    assert_eq!(esp["status"], "coerced", "{output}");
    assert_eq!(esp["observed"], "aes128");
    assert_eq!(
        field(&output, "fields", "local_vpn_subnets_mode")["status"],
        "dropped"
    );
    assert_eq!(output["unexpectedChanges"], json!(["ipsec_esp_hash"]));
    assert_eq!(output["verified"], false);
    // The readback shows the related field's stored value too.
    assert_eq!(
        field(&output, "related", "ipsec_profile")["value"],
        "customized"
    );
    assert!(
        output["readbackScope"]
            .as_str()
            .expect("scope")
            .contains("not the settings in effect"),
        "{output}"
    );
}

#[tokio::test]
async fn a_record_without_ipsec_profile_accepts_ike_and_esp_fields() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    assert!(before.get("ipsec_profile").is_none());
    let requested = json!({"ipsec_ike_dh_group": 19, "ipsec_esp_dh_group": 19});
    let after = with(before.clone(), &requested);
    mount_record(&server, &before, &after).await;
    mount_official(&server, "site-to-site-tunnels", &json!([])).await;
    Mock::given(method("PUT"))
        .and(body_json(&requested))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested, "confirm": true}),
    )
    .await;

    assert_eq!(output["verified"], true, "{output}");
    assert_eq!(output["unexpectedChanges"], json!([]));
    // The generic group the caller left alone is shown after the write.
    assert_eq!(field(&output, "related", "ipsec_dh_group")["value"], 14);
}

#[tokio::test]
async fn an_older_record_with_only_generic_ipsec_fields_is_written_by_the_named_field() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = generic_only();
    let requested = json!({"ipsec_encryption": "aes128"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested}),
    )
    .await;

    // Without an external_id there is nothing to match, and the preview says so.
    assert_eq!(
        output["origin"]["unknownReason"],
        "the record has no external_id to match"
    );
    let change = field(&output, "changes", "ipsec_encryption");
    assert_eq!(change["from"], "aes256");
    assert_eq!(change["to"], "aes128");
    // The record holds no IKE or ESP encryption field, but its profile decides
    // whether the generic value applies, so the profile is shown beside it.
    assert_eq!(
        field(&output, "related", "ipsec_profile")["value"],
        "customized"
    );
    assert_eq!(
        output["related"].as_array().map(Vec::len),
        Some(1),
        "{output}"
    );
}

#[tokio::test]
async fn an_auto_wireguard_server_warns_that_advanced_changes_switch_it_to_manual() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let record = fixture("wireguard_server");
    mount_record(&server, &record, &record).await;
    mount_official(&server, "servers", &json!([])).await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({
            "operation": "update",
            "id": record["_id"],
            "configuration": {"local_port": 51821, "x_wireguard_private_key": "test-new-private-key"}
        }),
    )
    .await;

    let warnings = output["warnings"].to_string();
    assert!(warnings.contains("from Auto to Manual"), "{warnings}");
    assert_eq!(
        field(&output, "changes", "x_wireguard_private_key")["from"],
        "test-wireguard-private-key"
    );
    assert_eq!(
        output["origin"]["unknownReason"],
        "no official VPN server record has the id in external_id"
    );
}

#[tokio::test]
async fn a_derived_record_is_updated_with_a_warning() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    let requested = json!({"name": "Branch office (renamed)"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    mount_official(
        &server,
        "site-to-site-tunnels",
        &json!([
            tunnel("11111111-2222-4333-8444-555555555555", "USER_DEFINED"),
            {"id": "0f1e2d3c-4b5a-4968-8778-695a4b3c2d11", "name": "Magic", "type": "IPSEC",
             "metadata": {"origin": "DERIVED", "source": "SDWAN"}}
        ]),
    )
    .await;
    Mock::given(method("PUT"))
        .and(body_json(&requested))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested, "confirm": true}),
    )
    .await;

    assert_eq!(output["applied"], true, "{output}");
    assert_eq!(output["verified"], true, "{output}");
    assert_eq!(output["origin"]["value"], "DERIVED");
    assert_eq!(output["origin"]["source"], "SDWAN");
    assert_eq!(output["controllerGenerated"], true);
    let warnings = output["warnings"].to_string();
    assert!(
        warnings.contains("may change or replace this edit"),
        "{warnings}"
    );
    // A rename touches nothing the peer must match.
    assert!(!warnings.contains("peer at the other end"), "{warnings}");
}

#[tokio::test]
async fn an_sdwan_vpn_type_marks_the_record_controller_generated() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let record = with(
        fixture("ipsec_with_profile"),
        &json!({"vpn_type": "sdwan-hub-spoke-tunnel"}),
    );
    mount_record(&server, &record, &record).await;
    mount_official(&server, "site-to-site-tunnels", &json!([])).await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": record["_id"], "configuration": {"enabled": false}}),
    )
    .await;

    assert_eq!(output["controllerGenerated"], true, "{output}");
    let warnings = output["warnings"].to_string();
    assert!(warnings.contains("sdwan-hub-spoke-tunnel"), "{warnings}");
    assert!(warnings.contains("stops it carrying traffic"), "{warnings}");
}

#[tokio::test]
async fn a_failed_official_read_leaves_the_origin_unknown_and_does_not_block_the_update() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    let requested = json!({"ipsec_peer_ip": "198.51.100.21"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(503).set_body_string("official API unavailable"))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(body_json(&requested))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested, "confirm": true}),
    )
    .await;

    assert_eq!(output["applied"], true, "{output}");
    let reason = output["origin"]["unknownReason"].as_str().expect("reason");
    assert!(reason.contains("official API unavailable"), "{reason}");
    assert_eq!(output["controllerGenerated"], false);
    assert!(
        output["warnings"].to_string().contains("origin is unknown"),
        "{output}"
    );
}

#[tokio::test]
async fn an_unknown_configuration_key_is_rejected_before_any_controller_call() {
    let server = MockServer::start().await;
    let error = handler_for(&server, Duration::from_secs(5))
        .call(
            &configure(&json!({
                "operation": "update",
                "id": "6750a1b2c3d4e5f600000101",
                "configuration": {"ipsec_ike_dhgroup": 19}
            })),
            None,
        )
        .await
        .expect_err("unknown key");
    assert!(
        error.message.contains("ipsec_ike_dhgroup"),
        "{}",
        error.message
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn identity_and_vpn_type_fields_and_other_operations_are_not_accepted() {
    let server = MockServer::start().await;
    let handler = handler_for(&server, Duration::from_secs(5));
    for arguments in [
        json!({"operation": "update", "id": "a", "configuration": {"vpn_type": "openvpn-server"}}),
        json!({"operation": "update", "id": "a", "configuration": {"_id": "b"}}),
        json!({"operation": "update", "id": "a", "configuration": {"site_id": "b"}}),
        json!({"operation": "create", "configuration": {"name": "New"}}),
        json!({"operation": "update", "id": "a", "configuration": {}}),
        json!({"operation": "update", "configuration": {"name": "x"}}),
        json!({"operation": "update", "id": "a", "configuration": {"name": "x".repeat(1025)}}),
    ] {
        handler
            .call(&configure(&arguments), None)
            .await
            .expect_err(&arguments.to_string());
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn changing_purpose_to_a_non_vpn_value_is_refused_before_any_controller_call() {
    let server = MockServer::start().await;
    let error = handler_for(&server, Duration::from_secs(5))
        .call(
            &configure(&json!({
                "operation": "update",
                "id": "6750a1b2c3d4e5f600000101",
                "configuration": {"purpose": "corporate"}
            })),
            None,
        )
        .await
        .expect_err("non-VPN purpose");
    assert!(
        error.message.contains("networks.configure"),
        "{}",
        error.message
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn a_non_vpn_record_is_refused_without_a_write() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let lan = json!({"_id": "6750a1b2c3d4e5f600000301", "name": "LAN", "purpose": "corporate",
        "ip_subnet": "192.168.1.1/24", "site_id": "6750a1b2c3d4e5f600000001"});
    mount_record(&server, &lan, &lan).await;
    forbid_writes(&server).await;

    let error = handler_for(&server, Duration::from_secs(5))
        .call(
            &configure(&json!({
                "operation": "update",
                "id": lan["_id"],
                "configuration": {"name": "Renamed"},
                "confirm": true
            })),
            None,
        )
        .await
        .expect_err("non-VPN record");
    assert!(
        error.message.contains("purpose corporate"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn an_ambiguous_write_is_reported_and_never_resent() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let record = fixture("older_generic_ipsec");
    mount_record(&server, &record, &record).await;
    Mock::given(method("PUT"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(600))
                .set_body_json(ok_envelope(&json!([]))),
        )
        .expect(1)
        .mount(&server)
        .await;

    let error = handler_for(&server, Duration::from_millis(300))
        .call(
            &configure(&json!({
                "operation": "update",
                "id": record["_id"],
                "configuration": {"enabled": true},
                "confirm": true
            })),
            None,
        )
        .await
        .expect_err("ambiguous transport");
    assert!(
        error.message.contains("transport failure"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn an_explicit_null_is_rejected_before_any_controller_call() {
    let server = MockServer::start().await;
    let error = handler_for(&server, Duration::from_secs(5))
        .call(
            &configure(&json!({
                "operation": "update",
                "id": "6750a1b2c3d4e5f600000101",
                "configuration": {"name": "Branch", "ipsec_pfs": null}
            })),
            None,
        )
        .await
        .expect_err("null field");
    assert!(error.message.contains("ipsec_pfs"), "{}", error.message);
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn naming_ipsec_profile_shows_the_ike_and_esp_values_it_governs() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    let requested = json!({"ipsec_profile": "customized"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    mount_official(&server, "site-to-site-tunnels", &json!([])).await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested}),
    )
    .await;

    assert_eq!(
        field(&output, "related", "ipsec_ike_encryption")["value"],
        "aes128"
    );
    assert_eq!(field(&output, "related", "ipsec_esp_dh_group")["value"], 14);
}

#[tokio::test]
async fn a_confirmed_update_of_an_older_generic_only_record_persists_the_named_field() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = generic_only();
    let requested = json!({"ipsec_encryption": "aes128"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    Mock::given(method("PUT"))
        .and(body_json(&requested))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested, "confirm": true}),
    )
    .await;

    assert_eq!(output["verified"], true, "{output}");
    assert_eq!(
        field(&output, "fields", "ipsec_encryption")["status"],
        "persisted"
    );
}

#[tokio::test]
async fn a_persisted_purpose_change_is_reported_at_the_top_level() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("older_generic_ipsec");
    let requested = json!({"purpose": "vpn-client"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested, "confirm": true}),
    )
    .await;

    assert_eq!(output["purpose"], "vpn-client", "{output}");
}

#[tokio::test]
async fn the_origin_lookup_gets_no_time_the_call_does_not_have() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    mount_record(&server, &before, &before).await;
    mount_official(
        &server,
        "site-to-site-tunnels",
        &json!([tunnel(
            before["external_id"].as_str().expect("external id"),
            "USER_DEFINED"
        )]),
    )
    .await;
    forbid_writes(&server).await;

    let output = handler_for(&server, Duration::from_secs(5))
        .with_request_limits(4, Duration::from_millis(500))
        .call(
            &configure(&json!({"operation": "update", "id": before["_id"], "configuration": {"name": "Branch"}})),
            None,
        )
        .await
        .expect("preview")
        .structured_content
        .expect("structured");

    assert_eq!(
        output["origin"]["unknownReason"], "no time remained for the official API lookup",
        "{output}"
    );
}

#[tokio::test]
async fn a_match_on_an_earlier_page_survives_a_later_page_failure() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    mount_record(&server, &before, &before).await;
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 100, "count": 1, "totalCount": 1,
            "data": [{"id": SITE_ID, "name": "Default", "internalReference": "default"}]
        })))
        .mount(&server)
        .await;
    let tunnels = format!("{PREFIX}/sites/{SITE_ID}/vpn/site-to-site-tunnels");
    let derived = json!({"id": before["external_id"], "name": "Tunnel", "type": "IPSEC",
        "metadata": {"origin": "DERIVED", "source": "SDWAN"}});
    Mock::given(method("GET"))
        .and(path(tunnels.clone()))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 200, "count": 1, "totalCount": 400, "data": [derived]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(tunnels))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": {"name": "Branch"}}),
    )
    .await;

    assert_eq!(output["origin"]["value"], "DERIVED", "{output}");
    assert_eq!(output["controllerGenerated"], true);
}

#[tokio::test]
async fn the_origin_scan_never_requests_rows_past_its_ceiling() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    mount_record(&server, &before, &before).await;
    // Every page comes back shorter than requested, and nothing matches.
    let rows: Vec<Value> = (0..150)
        .map(|index| {
            tunnel(
                &format!("00000000-0000-4000-8000-{index:012}"),
                "USER_DEFINED",
            )
        })
        .collect();
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 100, "count": 1, "totalCount": 1,
            "data": [{"id": SITE_ID, "name": "Default", "internalReference": "default"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{PREFIX}/sites/{SITE_ID}/vpn/site-to-site-tunnels"
        )))
        .respond_with(move |request: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "offset": requested_offset(request), "limit": 200, "count": 150,
                "totalCount": 5000, "data": rows
            }))
        })
        .mount(&server)
        .await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": {"name": "Branch"}}),
    )
    .await;

    assert!(
        output["origin"]["unknownReason"]
            .as_str()
            .is_some_and(|reason| reason.contains("the scan stopped there")),
        "{output}"
    );
    for request in server.received_requests().await.expect("requests") {
        if !request.url.path().ends_with("/site-to-site-tunnels") {
            continue;
        }
        let number = |name: &str| -> u64 {
            request
                .url
                .query_pairs()
                .find(|(key, _)| key == name)
                .and_then(|(_, value)| value.parse().ok())
                .unwrap_or_else(|| panic!("{name} missing from {}", request.url))
        };
        assert!(
            number("offset") + number("limit") <= 1000,
            "request reaches past the ceiling: {}",
            request.url
        );
    }
}

#[tokio::test]
async fn rows_returned_beyond_the_request_are_not_searched() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    mount_record(&server, &before, &before).await;
    // The controller ignores the requested page size and returns 1100 rows
    // every time; the only match sits past the 1000-row ceiling.
    let mut rows: Vec<Value> = (0..1100)
        .map(|index| {
            tunnel(
                &format!("00000000-0000-4000-8000-{index:012}"),
                "USER_DEFINED",
            )
        })
        .collect();
    rows[1050] = tunnel(
        before["external_id"].as_str().expect("external id"),
        "DERIVED",
    );
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 100, "count": 1, "totalCount": 1,
            "data": [{"id": SITE_ID, "name": "Default", "internalReference": "default"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{PREFIX}/sites/{SITE_ID}/vpn/site-to-site-tunnels"
        )))
        .respond_with(move |request: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "offset": requested_offset(request), "limit": 200, "count": 1100,
                "totalCount": 5000, "data": rows
            }))
        })
        .mount(&server)
        .await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": {"name": "Branch"}}),
    )
    .await;

    assert!(output["origin"].get("value").is_none(), "{output}");
    assert!(
        output["origin"]["unknownReason"]
            .as_str()
            .is_some_and(|reason| reason.contains("the scan stopped there")),
        "{output}"
    );
}

#[tokio::test]
async fn a_failed_readback_shows_no_pre_write_values_as_read_back() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    let id = before["_id"].as_str().expect("id");
    Mock::given(method("GET"))
        .and(path(format!("{LEGACY}/rest/networkconf/{id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([before]))))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{LEGACY}/rest/networkconf/{id}")))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    mount_official(&server, "site-to-site-tunnels", &json!([])).await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": id, "configuration": {"ipsec_ike_dh_group": 19}, "confirm": true}),
    )
    .await;

    assert_eq!(output["applied"], true, "{output}");
    assert!(output.get("readbackError").is_some(), "{output}");
    assert!(output.get("related").is_none(), "{output}");
}

#[tokio::test]
async fn a_list_that_ignores_paging_stops_the_scan_with_the_reason() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    mount_record(&server, &before, &before).await;
    let rows: Vec<Value> = (0..200)
        .map(|index| {
            tunnel(
                &format!("00000000-0000-4000-8000-{index:012}"),
                "USER_DEFINED",
            )
        })
        .collect();
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 100, "count": 1, "totalCount": 1,
            "data": [{"id": SITE_ID, "name": "Default", "internalReference": "default"}]
        })))
        .mount(&server)
        .await;
    // Every request is answered with the first page.
    Mock::given(method("GET"))
        .and(path(format!(
            "{PREFIX}/sites/{SITE_ID}/vpn/site-to-site-tunnels"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 200, "count": 200, "totalCount": 5000, "data": rows
        })))
        .mount(&server)
        .await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": {"name": "Branch"}}),
    )
    .await;

    assert_eq!(
        output["origin"]["unknownReason"],
        "the official site-to-site tunnel list answered a request at offset 200 with offset 0; \
         the scan stopped after 200 records",
        "{output}"
    );
}

#[tokio::test]
async fn a_confirmed_update_reads_back_before_the_origin_lookup() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    let requested = json!({"name": "Branch"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    mount_official(&server, "site-to-site-tunnels", &json!([])).await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested, "confirm": true}),
    )
    .await;

    let requests = server.received_requests().await.expect("requests");
    let position = |wanted: &dyn Fn(&wiremock::Request) -> bool| {
        requests.iter().position(wanted).expect("request seen")
    };
    let write = position(&|request| request.method == wiremock::http::Method::PUT);
    let readback = requests
        .iter()
        .enumerate()
        .skip(write + 1)
        .find(|(_, request)| request.url.path().contains("/rest/networkconf/"))
        .map(|(index, _)| index)
        .expect("readback after the write");
    let lookup = position(&|request| request.url.path().ends_with("/site-to-site-tunnels"));
    assert!(
        readback < lookup,
        "readback {readback} came after lookup {lookup}"
    );
}

#[tokio::test]
async fn a_persisted_purpose_change_looks_up_the_origin_under_the_new_kind() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    let requested = json!({"purpose": "vpn-client"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    // The old tunnel is still listed as controller-generated.
    mount_official(
        &server,
        "site-to-site-tunnels",
        &json!([tunnel(
            before["external_id"].as_str().expect("external id"),
            "DERIVED"
        )]),
    )
    .await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested, "confirm": true}),
    )
    .await;

    assert_eq!(output["purpose"], "vpn-client", "{output}");
    assert_eq!(output["controllerGenerated"], false, "{output}");
    assert_eq!(
        output["origin"]["unknownReason"],
        "the official Network API lists no records of this VPN kind"
    );
}

#[tokio::test]
async fn a_positional_configuration_is_rejected_before_any_controller_call() {
    let server = MockServer::start().await;
    let error = handler_for(&server, Duration::from_secs(5))
        .call(
            &configure(&json!({
                "operation": "update",
                "id": "6750a1b2c3d4e5f600000101",
                "configuration": ["Branch", true]
            })),
            None,
        )
        .await
        .expect_err("positional configuration");
    assert!(
        error.message.contains("must be an object"),
        "{}",
        error.message
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn naming_ipsec_profile_on_an_older_record_shows_its_generic_values() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = generic_only();
    let requested = json!({"ipsec_profile": "azure_static"});
    mount_record(&server, &before, &with(before.clone(), &requested)).await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": requested}),
    )
    .await;

    assert_eq!(
        field(&output, "related", "ipsec_encryption")["value"],
        "aes256"
    );
    assert_eq!(field(&output, "related", "ipsec_hash")["value"], "sha1");
}

#[tokio::test]
async fn a_non_text_external_id_leaves_the_origin_unknown_and_allows_the_update() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = with(
        fixture("ipsec_without_profile"),
        &json!({"external_id": 42}),
    );
    mount_record(&server, &before, &before).await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": {"name": "Branch"}}),
    )
    .await;

    assert_eq!(
        output["origin"]["unknownReason"], "the record has no external_id to match",
        "{output}"
    );
    assert_eq!(field(&output, "changes", "name")["to"], "Branch");
}

#[tokio::test]
async fn an_empty_page_before_the_end_says_the_scan_stopped_early() {
    let server = MockServer::start().await;
    logged_in(&server).await;
    let before = fixture("ipsec_without_profile");
    mount_record(&server, &before, &before).await;
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 100, "count": 1, "totalCount": 1,
            "data": [{"id": SITE_ID, "name": "Default", "internalReference": "default"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{PREFIX}/sites/{SITE_ID}/vpn/site-to-site-tunnels"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset": 0, "limit": 200, "count": 0, "totalCount": 50, "data": []
        })))
        .mount(&server)
        .await;
    forbid_writes(&server).await;

    let output = call(
        &server,
        &json!({"operation": "update", "id": before["_id"], "configuration": {"name": "Branch"}}),
    )
    .await;

    assert_eq!(
        output["origin"]["unknownReason"],
        "the official site-to-site tunnel list returned an empty page after 0 of 50 records; \
         the scan stopped there",
        "{output}"
    );
}
