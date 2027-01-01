use std::{sync::Arc, time::Duration};

use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use unifi_api::{ControllerConfig, IntegrationClient, LegacyClient, LegacyConfig, TlsMode};
use unifi_mcp::UnifiMcp;
use url::Url;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path},
};
use zeroize::Zeroizing;

const PREFIX: &str = "/proxy/network/integration/v1";
const SITE_ID: &str = "9a3f0c62-3d11-4f9d-8b1a-7f4bb0d1c001";
const POLICY_ID: &str = "f435b097-683e-4bc4-8d3a-453c968a48fb";

fn handler_for(server: &MockServer) -> UnifiMcp {
    let base_url = Url::parse(&server.uri()).expect("mock URL");
    let integration = IntegrationClient::new(&ControllerConfig {
        name: "home".to_owned(),
        base_url: base_url.clone(),
        api_key: Zeroizing::new("test-key".to_owned()),
        tls: TlsMode::SystemRoots,
        timeout: Duration::from_secs(5),
    })
    .expect("integration client");
    let legacy = LegacyClient::new(&LegacyConfig {
        name: "home".to_owned(),
        base_url,
        username: "test-user".to_owned(),
        password: Zeroizing::new("test-password".to_owned()),
        tls: TlsMode::SystemRoots,
        timeout: Duration::from_secs(5),
    })
    .expect("legacy client");
    UnifiMcp::new(Arc::new(integration), Arc::new(legacy), "home", "default")
}

fn call(arguments: Value) -> CallToolRequestParams {
    let mut params = CallToolRequestParams::default();
    params.name = "firewall_policies_configure".into();
    params.arguments = Some(match arguments {
        Value::Object(map) => map,
        _ => panic!("object arguments"),
    });
    params
}

async fn mount_site(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "offset":0,"limit":100,"count":1,"totalCount":1,
            "data":[{"id":SITE_ID,"name":"Default","internalReference":"default"}]
        })))
        .mount(server)
        .await;
}

fn policy() -> Value {
    json!({"name":"Lab egress","description":"Full policy authoring",
        "enabled":true,"loggingEnabled":true,
        "action":{"type":"ALLOW","allowReturnTraffic":true},
        "source":{"zoneId":SITE_ID},"destination":{"zoneId":POLICY_ID},
        "ipProtocolScope":{"ipVersion":"IPV4_AND_IPV6"},
        "connectionStateFilter":["NEW","ESTABLISHED"],"ipsecFilter":"MATCH_NOT_ENCRYPTED"})
}

async fn preview(handler: &UnifiMcp, requested: Value) {
    let result = handler
        .call(
            &call(json!({"operation":"create","policy":requested})),
            None,
        )
        .await
        .expect("preview")
        .structured_content
        .expect("structured");
    assert_eq!(result["kind"], "firewallPolicies");
    assert_eq!(result["submitted"], false);
    assert_eq!(result["requested"], requested);
}

#[tokio::test]
async fn replacement_verification_detects_retained_optional_constraints() {
    for retained in ["none", "schedule", "source", "nestedPort", "icmpType"] {
        let server = MockServer::start().await;
        mount_site(&server).await;
        let mut requested = policy();
        if retained == "nestedPort" {
            requested["source"]["trafficFilter"] = json!({"type":"NETWORK","networkFilter":{"networkIds":[SITE_ID],"matchOpposite":false}});
        }
        if retained == "icmpType" {
            requested["ipProtocolScope"]["protocolFilter"] =
                json!({"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"icmp"}});
        }
        let mut observed = requested.clone();
        observed["id"] = json!(POLICY_ID);
        observed["controllerExtension"] = json!({"unknown":"retained"});
        match retained {
            "schedule" => {
                observed["schedule"] = json!({"mode":"EVERY_WEEK","repeatOnDays":["MONDAY"]});
            }
            "source" => {
                observed["source"]["trafficFilter"] = json!({"type":"NETWORK","networkFilter":{"networkIds":[SITE_ID],"matchOpposite":false}});
            }
            "nestedPort" => {
                observed["source"]["trafficFilter"]["portFilter"] = json!({"type":"PORTS","matchOpposite":false,"items":[{"type":"PORT_NUMBER","value":443}]});
            }
            "icmpType" => {
                observed["ipProtocolScope"]["protocolFilter"]["protocol"]["typenameFilter"] =
                    json!("ECHO_REQUEST");
            }
            _ => {}
        }
        let route = format!("{PREFIX}/sites/{SITE_ID}/firewall/policies/{POLICY_ID}");
        Mock::given(method("PUT"))
            .and(path(&route))
            .and(body_json(requested.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_json(&observed))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(&route))
            .respond_with(ResponseTemplate::new(200).set_body_json(&observed))
            .expect(2)
            .mount(&server)
            .await;
        let output = handler_for(&server)
            .call(
                &call(
                    json!({"operation":"update","id":POLICY_ID,"policy":requested,"confirm":true}),
                ),
                None,
            )
            .await
            .expect("accepted replacement")
            .structured_content
            .expect("structured");
        assert_eq!(output["submitted"], true);
        assert_eq!(output["verified"], retained == "none", "{retained}");
        assert_eq!(output["accepted"], observed);
        assert_eq!(output["after"], observed);
        server.verify().await;
    }
}

#[tokio::test]
async fn previews_cover_source_and_destination_filter_families_without_upstream_calls() {
    let server = MockServer::start().await;
    let handler = handler_for(&server);
    let ports = json!({"type":"PORTS","matchOpposite":false,"items":[
        {"type":"PORT_NUMBER","value":443},{"type":"PORT_NUMBER_RANGE","start":8000,"stop":8080}]});
    let reference_ports = json!({"type":"TRAFFIC_MATCHING_LIST","matchOpposite":true,"trafficMatchingListId":POLICY_ID});
    let shared = [
        json!({"type":"IPV6_IID","ipv6IidFilter":{"ipv6Iid":"::1234","matchOpposite":false}}),
        json!({"type":"IP_ADDRESS","ipAddressFilter":{"type":"IP_ADDRESSES","matchOpposite":true,"items":[
            {"type":"IP_ADDRESS","value":"192.0.2.1"},{"type":"IP_ADDRESS_RANGE","start":"192.0.2.3","stop":"192.0.2.5"},
            {"type":"SUBNET","value":"2001:db8::/64"}]}}),
        json!({"type":"IP_ADDRESS","ipAddressFilter":{"type":"TRAFFIC_MATCHING_LIST","matchOpposite":false,"trafficMatchingListId":POLICY_ID}}),
        json!({"type":"NETWORK","networkFilter":{"networkIds":[SITE_ID],"matchOpposite":true}}),
        json!({"type":"PORT","portFilter":reference_ports}),
        json!({"type":"REGION","regionFilter":{"regions":["US","XK"]}}),
        json!({"type":"SITE_TO_SITE_VPN_TUNNEL","siteToSiteVpnTunnelFilter":{"siteToSiteVpnTunnelId":POLICY_ID}}),
        json!({"type":"VPN_SERVER","vpnServerFilter":{"vpnServerIds":[POLICY_ID],"matchOpposite":false}}),
    ];
    for mut filter in shared {
        if filter["type"] != "PORT" {
            filter["portFilter"] = ports.clone();
        }
        for side in ["source", "destination"] {
            let mut requested = policy();
            requested[side]["trafficFilter"] = filter.clone();
            preview(&handler, requested).await;
        }
    }
    for filter in [
        json!({"type":"APPLICATION","applicationFilter":{"applicationIds":[42]},"portFilter":ports}),
        json!({"type":"APPLICATION_CATEGORY","applicationCategoryFilter":{"applicationCategoryIds":[7]},"portFilter":reference_ports}),
        json!({"type":"DOMAIN","domainFilter":{"type":"DOMAINS","domains":["example.com"]}}),
    ] {
        let mut requested = policy();
        requested["destination"]["trafficFilter"] = filter;
        preview(&handler, requested).await;
    }
    let mut requested = policy();
    requested["source"]["trafficFilter"] = json!({"type":"MAC_ADDRESS","macAddressFilter":{"macAddresses":["02:00:00:00:00:01"]},"portFilter":ports});
    preview(&handler, requested).await;
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn previews_cover_actions_protocols_and_all_schedule_modes() {
    let server = MockServer::start().await;
    let handler = handler_for(&server);
    let time = json!({"startTime":"08:00","stopTime":"17:30"});
    for schedule in [
        json!({"mode":"CUSTOM","repeatOnDays":["MONDAY","SUNDAY"],"startDate":"2026-10-01","stopDate":"2026-10-30","timeFilter":time}),
        json!({"mode":"EVERY_DAY","timeFilter":time}),
        json!({"mode":"EVERY_WEEK","repeatOnDays":["TUESDAY"]}),
        json!({"mode":"ONE_TIME_ONLY","date":"2026-10-02","timeFilter":time}),
    ] {
        let mut requested = policy();
        requested["schedule"] = schedule;
        preview(&handler, requested).await;
    }
    for action in [
        json!({"type":"ALLOW","allowReturnTraffic":false}),
        json!({"type":"BLOCK"}),
        json!({"type":"REJECT"}),
    ] {
        let mut requested = policy();
        requested["action"] = action;
        preview(&handler, requested).await;
    }
    for (version, protocol) in [
        (
            "IPV4",
            json!({"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"icmp","typenameFilter":"ECHO_REQUEST"}}),
        ),
        (
            "IPV6",
            json!({"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"icmpv6","typenameFilter":"NEIGHBOR_SOLICITATION"}}),
        ),
        (
            "IPV4_AND_IPV6",
            json!({"type":"NAMED_PROTOCOL","matchOpposite":true,"protocol":{"name":"tcp"}}),
        ),
        (
            "IPV4",
            json!({"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"ax.25"}}),
        ),
        (
            "IPV6",
            json!({"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"ipv6-frag"}}),
        ),
        (
            "IPV4_AND_IPV6",
            json!({"type":"PRESET","preset":{"name":"TCP_UDP"}}),
        ),
        (
            "IPV4_AND_IPV6",
            json!({"type":"PROTOCOL_NUMBER","matchOpposite":false,"protocolNumber":253}),
        ),
    ] {
        let mut requested = policy();
        requested["ipProtocolScope"] = json!({"ipVersion":version,"protocolFilter":protocol});
        preview(&handler, requested).await;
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
async fn create_and_replace_send_full_policies_and_preserve_additional_response_fields() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    let handler = handler_for(&server);
    let requested = policy();
    let mut accepted = requested.clone();
    accepted["id"] = json!(POLICY_ID);
    accepted["controllerExtension"] =
        json!({"credential":"fixture-controller-value","revision":9_007_199_254_740_993_u64});
    let route = format!("{PREFIX}/sites/{SITE_ID}/firewall/policies");
    for (verb, endpoint, status) in [
        ("POST", route.clone(), 201),
        ("PUT", format!("{route}/{POLICY_ID}"), 200),
    ] {
        Mock::given(method(verb))
            .and(path(endpoint))
            .and(body_json(requested.clone()))
            .respond_with(ResponseTemplate::new(status).set_body_json(accepted.clone()))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!("{route}/{POLICY_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(accepted.clone()))
        .expect(3)
        .mount(&server)
        .await;
    for (operation, id, status) in [("create", None, 201), ("update", Some(POLICY_ID), 200)] {
        let mut arguments = json!({"operation":operation,"policy":requested,"confirm":true});
        if let Some(id) = id {
            arguments["id"] = json!(id);
        }
        let result = handler
            .call(&call(arguments), None)
            .await
            .expect("accepted")
            .structured_content
            .expect("structured");
        assert_eq!(result["responseStatus"], status);
        assert_eq!(result["accepted"], accepted);
        assert_eq!(result["after"], accepted);
        assert_eq!(result["verified"], true);
    }
}

#[tokio::test]
async fn accepted_large_policy_survives_failed_readback_and_rejection_text_is_preserved() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    let route = format!("{PREFIX}/sites/{SITE_ID}/firewall/policies");
    let mut accepted = policy();
    accepted["id"] = json!(POLICY_ID);
    accepted["extension"] = json!(format!("{}accepted-policy-tail", "x".repeat(50_000)));
    Mock::given(method("POST"))
        .and(path(&route))
        .and(body_json(policy()))
        .respond_with(ResponseTemplate::new(201).set_body_json(accepted))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{route}/{POLICY_ID}")))
        .respond_with(
            ResponseTemplate::new(503).set_body_string("policy readback controller detail"),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    let handler = handler_for(&server);
    let result = handler
        .call(
            &call(json!({"operation":"create","policy":policy(),"confirm":true})),
            None,
        )
        .await
        .expect("accepted");
    let content = serde_json::to_value(result.content)
        .expect("content")
        .to_string();
    let output = result.structured_content.expect("structured");
    assert_eq!(output["responseStatus"], 201);
    assert_eq!(output["acceptedInContent"], true);
    assert!(content.contains("accepted-policy-tail"));
    assert!(
        output["readbackError"]
            .as_str()
            .expect("upstream text")
            .contains("policy readback controller detail")
    );
    let mut current = policy();
    current["id"] = json!(POLICY_ID);
    Mock::given(method("GET"))
        .and(path(format!("{route}/{POLICY_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(current))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{route}/{POLICY_ID}")))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_string("policy zone relationship rejected by controller"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let error = handler
        .call(
            &call(json!({"operation":"update","id":POLICY_ID,"policy":policy(),"confirm":true})),
            None,
        )
        .await
        .expect_err("upstream rejection");
    assert!(
        error
            .message
            .contains("policy zone relationship rejected by controller")
    );
}

#[tokio::test]
async fn unknown_fields_and_missing_required_nested_inputs_fail_before_upstream_calls() {
    let server = MockServer::start().await;
    let handler = handler_for(&server);
    let mut unknown = policy();
    unknown["source"]["arbitraryPath"] = json!("/unsupported");
    let mut incomplete = policy();
    incomplete["action"] = json!({"type":"ALLOW"});
    let conflict = call(json!({"operation":"update","id":POLICY_ID,
        "edit":{"description":"new","clear":["description"]}}));
    assert!(handler.call(&conflict, None).await.is_err());
    for requested in [unknown, incomplete] {
        assert!(
            handler
                .call(
                    &call(json!({"operation":"create","policy":requested,"confirm":true})),
                    None
                )
                .await
                .is_err()
        );
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

const V2: &str = "/proxy/network/v2/api/site/default/firewall-policies";

async fn native_login(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(server)
        .await;
}

async fn official(server: &MockServer, record: &Value) {
    Mock::given(method("GET"))
        .and(path(format!(
            "{PREFIX}/sites/{SITE_ID}/firewall/policies/{POLICY_ID}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(record))
        .mount(server)
        .await;
}

async fn native_rows(server: &MockServer, record: &Value, count: u64) {
    Mock::given(method("GET"))
        .and(path(V2))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([record])))
        .up_to_n_times(count)
        .expect(count)
        .mount(server)
        .await;
}

async fn configure(handler: &UnifiMcp, request: Value) -> Value {
    handler
        .call(&call(request), None)
        .await
        .unwrap()
        .structured_content
        .unwrap()
}

fn selection_pair(devices: bool) -> (Value, Value) {
    let macs: Vec<_> = (1..=46)
        .rev()
        .map(|i| format!("02:00:00:00:00:{i:02x}"))
        .collect();
    let mut record = policy();
    record.as_object_mut().unwrap().remove("ipsecFilter");
    record["index"] = json!(42);
    record["id"] = json!(POLICY_ID);
    record["source"]["trafficFilter"] = json!({"type":"MAC_ADDRESS","macAddressFilter":{"macAddresses":macs},"portFilter":{"type":"PORTS","items":[{"type":"PORT_NUMBER","value":443}],"matchOpposite":true}});
    let mut native = json!({"_id":"policy-object","index":42,"name":"Lab egress","enabled":true,"logging":true,"action":"ALLOW","create_allow_respond":true,
        "description":record["description"],"ip_version":"BOTH","protocol":"all","connection_state_type":"CUSTOM","connection_states":record["connectionStateFilter"],
        "source":{"matching_target_type":"SPECIFIC","zone_id":"native-zone","port_matching_type":"SPECIFIC","port":"443","match_opposite_ports":true,"extension":1},
        "destination":{"zone_id":"native-wan","matching_target":"ANY"},"schedule":{"mode":"ALWAYS"},"extension":{"nested":true}});
    let (mode, key) = if devices {
        ("CLIENT", "client_macs")
    } else {
        ("MAC", "macs")
    };
    native["source"]["matching_target"] = json!(mode);
    native["source"]["_class"] = json!(format!("SOURCE_{mode}"));
    native["source"][key] = json!(macs);
    (record, native)
}

#[tokio::test]
async fn mode_switch_retains_offline_members_ports_and_unrelated_properties_in_both_directions() {
    for (devices, mismatch) in [
        (false, "none"),
        (true, "none"),
        (false, "ipsec"),
        (false, "destination"),
    ] {
        let server = MockServer::start().await;
        mount_site(&server).await;
        native_login(&server).await;
        let (mut record, mut before) = selection_pair(devices);
        before["source"]["port"] = json!("443,80");
        record["source"]["trafficFilter"]["portFilter"]["items"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"PORT_NUMBER","value":80}));
        record["ipsecFilter"] = json!("MATCH_NOT_ENCRYPTED");
        if mismatch == "destination" {
            record["destination"]["trafficFilter"] = json!({"type":"IP_ADDRESS","ipAddressFilter":{"type":"IP_ADDRESSES","matchOpposite":false,
                "items":[{"type":"IP_ADDRESS","value":"192.0.2.1"}]}});
        }
        Mock::given(method("GET"))
            .and(path(format!(
                "{PREFIX}/sites/{SITE_ID}/firewall/policies/{POLICY_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(&record))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        record["source"]["trafficFilter"]["portFilter"]["items"]
            .as_array_mut()
            .unwrap()
            .reverse();
        if mismatch == "ipsec" {
            record.as_object_mut().unwrap().remove("ipsecFilter");
        }
        official(&server, &record).await;
        native_rows(&server, &before, 2).await;
        let (_, mut after) = selection_pair(!devices);
        let mut expected = after.clone();
        expected["source"]["port"] = json!("443,80");
        after["source"]["port"] = json!("80,443");
        after["match_ip_sec"] = json!(false);
        after.as_object_mut().unwrap().remove("schedule");
        after["destination"]["_class"] = json!("DESTINATION_ANY");
        expected["source"].as_object_mut().unwrap().remove("_class");
        Mock::given(method("PUT"))
            .and(path(format!("{V2}/policy-object")))
            .and(body_json(expected.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_json(after.clone()))
            .expect(u64::from(mismatch != "destination"))
            .mount(&server)
            .await;
        if mismatch != "destination" {
            native_rows(&server, &after, 1).await;
        }
        let mode = if devices { "macs" } else { "devices" };
        let handler = handler_for(&server);
        let mut request =
            json!({"operation":"update","id":POLICY_ID,"edit":{"source":{"mode":mode}}});
        let preview = configure(&handler, request.clone()).await;
        assert_eq!(preview["before"], before);
        if mismatch == "destination" {
            assert!(
                preview["consequence"]
                    .as_str()
                    .unwrap()
                    .contains("destination selectors disagree")
            );
            request["confirm"] = json!(true);
            assert!(handler.call(&call(request), None).await.is_err());
            continue;
        }
        assert!(
            preview["consequence"]
                .as_str()
                .unwrap()
                .contains("unencrypted-only")
        );
        assert_eq!(preview["requested"], expected);
        assert_eq!(preview["submitted"], false);
        request["confirm"] = json!(true);
        let applied = configure(&handler, request).await;
        assert_eq!(applied["after"], after);
        assert_eq!(applied["verified"], mismatch == "none", "{mismatch}");
    }
}

#[tokio::test]
async fn adding_a_device_stops_if_any_already_changed_to_devices() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    native_login(&server).await;
    let (mut record, stored) = selection_pair(true);
    record["source"]
        .as_object_mut()
        .unwrap()
        .remove("trafficFilter");
    official(&server, &record).await;
    native_rows(&server, &stored, 1).await;
    let request = call(json!({"operation":"update","id":POLICY_ID,"confirm":true,
        "edit":{"source":{"mode":"devices","members":{"operation":"add","macs":["02:00:00:00:00:ff"]}}}}));
    let error = handler_for(&server).call(&request, None).await.unwrap_err();
    assert!(error.message.contains("selection changed"));
}

#[tokio::test]
async fn partial_raw_mac_edits_use_public_ids_and_accept_equivalent_native_defaults() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    native_login(&server).await;
    let (mut record, mut native) = selection_pair(false);
    record["source"]["trafficFilter"]["portFilter"]["items"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"PORT_NUMBER","value":80}));
    native["source"]["port"] = json!("80,443");
    for key in ["schedule", "protocol", "ip_version"] {
        native.as_object_mut().unwrap().remove(key);
    }
    official(&server, &record).await;
    native_rows(&server, &native, 2).await;
    let handler = handler_for(&server);
    let edit = json!({"destination":{"zoneId":"new-zone","portFilter":{"type":"TRAFFIC_MATCHING_LIST","matchOpposite":false,"trafficMatchingListId":"public-list"}}});
    let preview = configure(
        &handler,
        json!({"operation":"update","id":POLICY_ID,"edit":edit}),
    )
    .await;
    assert_eq!(preview["consequence"], "update this raw MAC policy");
    assert_eq!(preview["requested"]["destination"]["zoneId"], "new-zone");
    assert_eq!(
        preview["requested"]["destination"]["trafficFilter"]["portFilter"],
        edit["destination"]["portFilter"]
    );
    let vpn = json!({"type":"VPN_SERVER","vpnServerFilter":{"vpnServerIds":[POLICY_ID],"matchOpposite":false}});
    let preview = configure(
        &handler,
        json!({"operation":"update","id":POLICY_ID,
        "edit":{"ipsecFilter":"MATCH_NOT_ENCRYPTED","destination":{"trafficFilter":vpn}}}),
    )
    .await;
    assert_eq!(preview["before"]["sourceSelection"]["mode"], "macs");
    assert_eq!(preview["requested"]["ipsecFilter"], "MATCH_NOT_ENCRYPTED");
    assert_eq!(preview["requested"]["destination"]["trafficFilter"], vpn);
    assert_eq!(preview["requested"]["source"], record["source"]);
}

#[tokio::test]
async fn device_creation_uses_one_native_post_with_verified_zone_mapping() {
    for (encrypted_only, echo_only) in [(false, false), (true, false), (false, true)] {
        check_device_creation(encrypted_only, echo_only).await;
    }
}

async fn check_device_creation(encrypted_only: bool, echo_only: bool) {
    let server = MockServer::start().await;
    mount_site(&server).await;
    native_login(&server).await;
    let zones = json!([{"id":"lan","name":"Inside"},{"id":"wan","name":"Outside"}]);
    Mock::given(method("GET"))
        .and(path(format!("{PREFIX}/sites/{SITE_ID}/firewall/zones")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"offset":0,"limit":200,"count":2,"totalCount":2,"data":zones}),
            ),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/v2/api/site/default/firewall-zones"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"_id":"aa","name":"Outside"},{"_id":"bb","name":"Inside"}])),
        )
        .mount(&server)
        .await;
    let members = json!(["02:00:00:00:00:01"]);
    let mut expected = json!({"name":"lab","action":"BLOCK","create_allow_respond":false,"enabled":true,"logging":false,"ip_version":"IPV4","protocol":"icmp","match_opposite_protocol":false,"schedule":{"mode":"ALWAYS"},"connection_state_type":"CUSTOM","connection_states":["NEW"],
        "source":{"zone_id":"bb","matching_target":"CLIENT","matching_target_type":"SPECIFIC","client_macs":members,"port_matching_type":"ANY"},
        "destination":{"zone_id":"aa","matching_target":"ANY","matching_target_type":"ANY","port_matching_type":"ANY"}});
    Mock::given(method("POST"))
        .and(path(V2))
        .and(body_json(expected.clone()))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"_id":"new"})))
        .expect(1)
        .mount(&server)
        .await;
    expected["_id"] = json!("new");
    expected["index"] = json!(10001);
    expected["match_ip_sec"] = json!(encrypted_only);
    expected["destination"]
        .as_object_mut()
        .unwrap()
        .remove("matching_target_type");
    if echo_only {
        expected["icmp_typename"] = json!("ECHO_REQUEST");
    }
    native_rows(&server, &expected, 1).await;
    let result=configure(&handler_for(&server),json!({"operation":"create","confirm":true,
        "edit":{"name":"lab","action":{"type":"BLOCK"},"connectionStateFilter":["NEW"],"enabled":true,
        "ipProtocolScope":{"ipVersion":"IPV4","protocolFilter":{"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"icmp"}}},
        "source":{"zoneId":"lan","mode":"devices","members":{"operation":"replace","macs":members}},
        "destination":{"zoneId":"wan","mode":"any"}}})).await;
    assert_eq!(result["verified"], !encrypted_only && !echo_only);
    assert_eq!(result["after"], expected);
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method == "POST")
            .count(),
        2
    );
}

#[tokio::test]
async fn cannot_clear_unverified_ipsec_restriction_alongside_rename() {
    for native_only in [false, true] {
        check_conflicting_ipsec_clear(native_only).await;
    }
}

async fn check_conflicting_ipsec_clear(native_only: bool) {
    let server = MockServer::start().await;
    mount_site(&server).await;
    native_login(&server).await;
    let (mut record, mut native) = selection_pair(true);
    if native_only {
        native["match_ip_sec"] = json!(true);
    } else {
        record["ipsecFilter"] = json!("MATCH_NOT_ENCRYPTED");
    }
    official(&server, &record).await;
    native_rows(&server, &native, 1).await;
    let request = call(json!({"operation":"update","id":POLICY_ID,"confirm":true,
        "edit":{"name":"renamed","clear":["ipsecFilter"]}}));
    let error = handler_for(&server).call(&request, None).await.unwrap_err();
    assert!(error.message.contains("IPsec"));
}

#[tokio::test]
async fn explicit_port_and_clear_edits_use_intent_even_if_public_state_already_matches() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    native_login(&server).await;
    let (mut record, mut native) = selection_pair(true);
    native["protocol"] = json!("tcp");
    native["match_opposite_protocol"] = json!(true);
    let ports =
        json!({"type":"PORTS","items":[{"type":"PORT_NUMBER","value":443}],"matchOpposite":false});
    record["destination"]["trafficFilter"] = json!({"type":"PORT","portFilter":ports});
    official(&server, &record).await;
    native_rows(&server, &native, 3).await;
    let preview = configure(
        &handler_for(&server),
        json!({"operation":"update","id":POLICY_ID,
        "edit":{"source":{"trafficFilter":{"type":"PORT","portFilter":ports}}}}),
    )
    .await;
    let source = &preview["requested"]["source"];
    assert_eq!(source["client_macs"], native["source"]["client_macs"]);
    assert_eq!(source["match_opposite_ports"], false);
    let departure = call(
        json!({"operation":"update","id":POLICY_ID,"confirm":true,"edit":{"source":{"mode":"any"}}}),
    );
    let error = handler_for(&server)
        .call(&departure, None)
        .await
        .unwrap_err();
    assert!(error.message.contains("disagree"));
    let result = configure(&handler_for(&server),json!({"operation":"update","id":POLICY_ID,
        "edit":{"source":{"clearPorts":true},"destination":{"portFilter":ports},"clear":["description"],"ipProtocolScope":{"ipVersion":"IPV4"}}})).await;
    let proposed = &result["requested"];
    assert_eq!(proposed["ip_version"], "IPV4");
    assert_eq!(proposed["protocol"], "tcp");
    assert_eq!(proposed["match_opposite_protocol"], true);
    assert_eq!(proposed["source"]["port_matching_type"], "ANY");
    assert!(proposed["source"].get("port").is_none());
    assert_eq!(proposed["destination"]["port"], "443");
    assert_eq!(proposed["destination"]["matching_target"], "ANY");
    assert!(proposed.get("description").is_none());
}

#[tokio::test]
async fn membership_ops_are_symmetric_and_keep_existing_ports_and_simultaneous_edits() {
    for devices in [true, false] {
        let server = MockServer::start().await;
        mount_site(&server).await;
        native_login(&server).await;
        let (record, before) = selection_pair(devices);
        official(&server, &record).await;
        native_rows(&server, &before, 3).await;
        let key = if devices { "client_macs" } else { "macs" };
        let handler = handler_for(&server);
        for (op, mac, count) in [
            ("add", "02:00:00:00:00:ff", 47),
            ("remove", "02:00:00:00:00:01", 45),
            ("replace", "02:00:00:00:00:fe", 1),
        ] {
            let preview = configure(
                &handler,
                json!({"operation":"update","id":POLICY_ID,
                "edit":{"name":"renamed","source":{"members":{"operation":op,"macs":[mac]}}}}),
            )
            .await;
            let wanted = &preview["requested"];
            assert_eq!(wanted["source"][key].as_array().unwrap().len(), count);
            assert_eq!(wanted["name"], "renamed");
            assert_eq!(wanted["source"]["port"], "443");
            assert_eq!(wanted["source"]["match_opposite_ports"], true);
        }
    }
}

#[tokio::test]
async fn missing_source_does_not_mean_any() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    official(&server, &json!({"id":POLICY_ID})).await;
    let mut request =
        call(json!({"id":POLICY_ID,"kind":"firewallPolicies","includeSourceSelection":true}));
    request.name = "network_policy_detail".into();
    assert!(handler_for(&server).call(&request, None).await.is_err());
}

#[tokio::test]
async fn raw_create_checks_native_mode_even_when_official_addresses_match() {
    for mismatch in [
        "none",
        "mode",
        "ports",
        "action",
        "enabled",
        "return",
        "protocol",
        "ipsec",
        "destination",
        "vpn",
        "vpn_app",
        "logging",
        "description",
    ] {
        let server = MockServer::start().await;
        mount_site(&server).await;
        native_login(&server).await;
        let (mut record, mut stored) = selection_pair(mismatch == "mode");
        if mismatch == "logging" {
            stored["logging"] = json!(false);
        }
        if mismatch == "description" {
            stored["description"] = json!("changed");
        }
        if mismatch == "protocol" {
            stored["protocol"] = json!("tcp");
        }
        if mismatch == "ipsec" {
            stored["match_ip_sec"] = json!(true);
        }
        if mismatch == "action" {
            stored["action"] = json!("BLOCK");
        }
        if mismatch == "enabled" {
            stored["enabled"] = json!(false);
        }
        if mismatch == "return" {
            stored["create_allow_respond"] = json!(false);
        }
        if mismatch != "ports" {
            let source = stored["source"].as_object_mut().unwrap();
            source.remove("port");
            source.remove("match_opposite_ports");
            source.insert("port_matching_type".into(), json!("ANY"));
        }
        let mut edit = policy();
        edit.as_object_mut().unwrap().remove("ipsecFilter");
        if matches!(mismatch, "vpn" | "vpn_app") {
            if mismatch == "vpn_app" {
                stored["destination"]["matching_target"] = json!("APP");
                stored["destination"]["app_ids"] = json!([42]);
            }
            let filter = json!({"type":"VPN_SERVER","vpnServerFilter":{"vpnServerIds":[POLICY_ID],"matchOpposite":false}});
            edit["destination"]["trafficFilter"] = filter.clone();
            record["destination"]["trafficFilter"] = filter;
        }
        if mismatch == "destination" {
            let filter = json!({"type":"IP_ADDRESS","ipAddressFilter":{"type":"IP_ADDRESSES","matchOpposite":false,
                "items":[{"type":"IP_ADDRESS","value":"192.0.2.1"}]}});
            edit["destination"]["trafficFilter"] = filter.clone();
            record["destination"]["trafficFilter"] = filter;
        }
        edit["source"]["mode"] = json!("macs");
        edit["source"]["members"] = json!({"operation":"replace","macs":record["source"]["trafficFilter"]["macAddressFilter"]["macAddresses"]});
        let source = &mut record["source"]["trafficFilter"];
        source.as_object_mut().unwrap().remove("portFilter");
        // Keep controller order opposite to the submitted sorted set.
        Mock::given(method("POST"))
            .and(path(format!("{PREFIX}/sites/{SITE_ID}/firewall/policies")))
            .respond_with(ResponseTemplate::new(201).set_body_json(record.clone()))
            .expect(1)
            .mount(&server)
            .await;
        official(&server, &record).await;
        native_rows(&server, &stored, 1).await;
        let result = configure(
            &handler_for(&server),
            json!({"operation":"create","confirm":true,"edit":edit}),
        )
        .await;
        assert_eq!(result["verified"], mismatch == "none", "{mismatch}");
    }
}

#[tokio::test]
async fn changing_ip_version_retains_protocol_and_detects_reordering() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    let mut record = policy();
    record["id"] = json!(POLICY_ID);
    record["index"] = json!(42);
    record["ipProtocolScope"] = json!({"ipVersion":"IPV4","protocolFilter":{"type":"NAMED_PROTOCOL","matchOpposite":false,"protocol":{"name":"tcp"}}});
    let route = format!("{PREFIX}/sites/{SITE_ID}/firewall/policies/{POLICY_ID}");
    Mock::given(method("GET"))
        .and(path(&route))
        .respond_with(ResponseTemplate::new(200).set_body_json(&record))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    record["ipProtocolScope"]["ipVersion"] = json!("IPV4_AND_IPV6");
    record["index"] = json!(43);
    official(&server, &record).await;
    Mock::given(method("PUT"))
        .and(path(&route))
        .respond_with(ResponseTemplate::new(200).set_body_json(&record))
        .expect(1)
        .mount(&server)
        .await;
    let result = configure(&handler_for(&server), json!({"operation":"update","id":POLICY_ID,"edit":{"ipProtocolScope":{"ipVersion":"IPV4_AND_IPV6"}},"confirm":true})).await;
    assert_eq!(
        result["requested"]["ipProtocolScope"],
        record["ipProtocolScope"]
    );
    assert_eq!(result["verified"], false);
}

#[tokio::test]
async fn network_edit_keeps_single_mac_binding_until_explicitly_cleared() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    let mut record = policy();
    record["id"] = json!(POLICY_ID);
    let mac = "02:00:00:00:00:01";
    record["source"]["trafficFilter"] = json!({"type":"NETWORK","networkFilter":{"networkIds":["old"],"matchOpposite":false},"macAddressFilter":mac});
    official(&server, &record).await;
    let handler = handler_for(&server);
    for clear in [false, true] {
        let source = json!({"trafficFilter":{"type":"NETWORK","networkFilter":{"networkIds":["new"],"matchOpposite":false}},"clearMacAddress":clear});
        let result = configure(
            &handler,
            json!({"operation":"update","id":POLICY_ID,"edit":{"source":source}}),
        )
        .await;
        let filter = &result["requested"]["source"]["trafficFilter"];
        assert_eq!(filter["networkFilter"]["networkIds"], json!(["new"]));
        assert_eq!(filter["macAddressFilter"], json!((!clear).then_some(mac)));
    }
}

#[tokio::test]
async fn leaving_devices_verifies_that_the_native_selection_was_removed() {
    for mismatch in ["retained", "none", "binding", "disabled", "full"] {
        let server = MockServer::start().await;
        mount_site(&server).await;
        native_login(&server).await;
        let (mut record, mut native) = selection_pair(mismatch != "full");
        let route = format!("{PREFIX}/sites/{SITE_ID}/firewall/policies/{POLICY_ID}");
        Mock::given(method("GET"))
            .and(path(&route))
            .respond_with(ResponseTemplate::new(200).set_body_json(&record))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        native_rows(&server, &native, 1).await;
        let source = &mut record["source"]["trafficFilter"];
        source["type"] = json!("PORT");
        source.as_object_mut().unwrap().remove("macAddressFilter");
        let mut edit = json!({"mode":"any"});
        if matches!(mismatch, "binding" | "disabled") {
            source["type"] = json!("NETWORK");
            source["networkFilter"] = json!({"networkIds":["network"],"matchOpposite":false});
            source["macAddressFilter"] = json!("02:00:00:00:00:01");
            edit = json!({"trafficFilter":source});
        }
        official(&server, &record).await;
        Mock::given(method("PUT"))
            .and(path(&route))
            .respond_with(ResponseTemplate::new(200).set_body_json(&record))
            .expect(1)
            .mount(&server)
            .await;
        if !matches!(mismatch, "retained" | "full") {
            native["source"]["matching_target"] = json!("ANY");
            native["source"]["matching_target_type"] = json!("ANY");
            native["source"]
                .as_object_mut()
                .unwrap()
                .remove("client_macs");
        }
        if matches!(mismatch, "binding" | "disabled") {
            native["source"]["matching_target"] = json!("NETWORK");
            native["source"]["matching_target_type"] = json!("SPECIFIC");
            native["source"]["network_ids"] = json!(["native-network"]);
            native["source"]["match_mac"] = json!(mismatch == "binding");
            native["source"]["mac"] = json!("02:00:00:00:00:02");
        }
        native_rows(&server, &native, 1).await;
        let mut request = json!({"operation":"update","id":POLICY_ID,"confirm":true});
        if mismatch == "full" {
            record.as_object_mut().unwrap().remove("id");
            record.as_object_mut().unwrap().remove("index");
            request["policy"] = record;
        } else {
            request["edit"] = json!({"source":edit});
        }
        let result = configure(&handler_for(&server), request).await;
        assert_eq!(result["verified"], mismatch == "none");
    }
}

#[tokio::test]
async fn explicit_changes_show_the_device_restriction_being_removed_and_keep_ports_until_cleared() {
    let server = MockServer::start().await;
    mount_site(&server).await;
    native_login(&server).await;
    let (record, native) = selection_pair(true);
    official(&server, &record).await;
    native_rows(&server, &native, 3).await;
    let handler = handler_for(&server);
    for (source, mode) in [
        (json!({"mode":"any"}), json!("PORT")),
        (json!({"mode":"any","clearPorts":true}), Value::Null),
        (
            json!({"trafficFilter":{"type":"DOMAIN","domainFilter":{"type":"DOMAINS","domains":["example.com"]}}}),
            json!("DOMAIN"),
        ),
    ] {
        let result=configure(&handler,json!({"operation":"update","id":POLICY_ID,"edit":{"source":source,"clear":["description"]}})).await;
        assert_eq!(result["before"]["sourceSelection"]["mode"], "devices");
        let proposed = &result["requested"];
        assert_eq!(proposed["source"]["trafficFilter"]["type"], mode);
        if !mode.is_null() {
            assert_eq!(
                proposed["source"]["trafficFilter"]["portFilter"],
                record["source"]["trafficFilter"]["portFilter"]
            );
        }
        assert_eq!(proposed["destination"], record["destination"]);
        assert!(proposed.get("description").is_none());
    }
}
