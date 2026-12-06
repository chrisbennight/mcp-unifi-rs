//! Wire-level tests for the legacy controller client against loopback fakes.

#![recursion_limit = "256"]

use std::time::Duration;

use image::{ExtendedColorType, codecs::jpeg::JpegEncoder};
use unifi_api::{
    ApiError, LegacyClient, LegacyConfig, TlsMode, models::WlanPatch, traffic::ActivityWindow,
};
use url::Url;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, header, method, path, query_param},
};
use zeroize::Zeroizing;

const USERNAME: &str = "automation";
const PASSWORD: &str = "test-legacy-password";

#[test]
fn present_empty_protect_storage_distribution_remains_known_empty() {
    let distribution = serde_json::from_value::<unifi_api::protect::ProtectStorageDistribution>(
        serde_json::json!({"resolutionDistributions": []}),
    )
    .expect("storage distribution");

    assert!(
        distribution
            .resolution_distributions
            .as_ref()
            .is_some_and(Vec::is_empty)
    );
    assert!(distribution.recording_type_distributions.is_none());
}

fn client_for(server: &MockServer) -> LegacyClient {
    let config = LegacyConfig {
        name: "test".to_owned(),
        base_url: Url::parse(&server.uri()).expect("mock server uri"),
        username: USERNAME.to_owned(),
        password: Zeroizing::new(PASSWORD.to_owned()),
        tls: TlsMode::SystemRoots,
        timeout: Duration::from_secs(5),
    };
    LegacyClient::new(&config).expect("client")
}

fn ok_envelope(data: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({"meta": {"rc": "ok"}, "data": data})
}

fn login_body() -> serde_json::Value {
    serde_json::json!({"username": USERNAME, "password": PASSWORD})
}

fn jpeg_fixture() -> Vec<u8> {
    let mut bytes = Vec::new();
    JpegEncoder::new(&mut bytes)
        .encode(&[0, 128, 255], 1, 1, ExtendedColorType::Rgb8)
        .expect("encode synthetic JPEG");
    bytes
}

#[tokio::test]
async fn read_refresh_failures_preserve_both_responses_for_every_transport() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    for (read, request_method, route) in [
        ("clients", "GET", "/proxy/network/api/s/default/stat/sta"),
        (
            "groups",
            "GET",
            "/proxy/network/v2/api/site/default/apgroups",
        ),
        ("dpi", "POST", "/proxy/network/api/s/default/stat/sitedpi"),
        ("bootstrap", "GET", "/proxy/protect/api/bootstrap"),
        ("events", "GET", "/proxy/protect/api/events"),
        (
            "thumbnail",
            "GET",
            "/proxy/protect/api/events/event-1/thumbnail",
        ),
        (
            "logs",
            "POST",
            "/proxy/network/v2/api/site/default/system-log/all",
        ),
    ] {
        let server = MockServer::start().await;
        let original = format!("{}original-{read}-tail", "o".repeat(60_000));
        let refresh = format!("{}refresh-{read}-tail", "r".repeat(60_000));
        let count = Arc::new(AtomicUsize::new(0));
        let logins = Arc::clone(&count);
        let refresh_body = refresh.clone();
        Mock::given(method("POST"))
            .and(path("/api/auth/login"))
            .respond_with(move |_: &wiremock::Request| {
                if logins.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(200)
                        .insert_header("set-cookie", "TOKEN=fixture-session; Path=/")
                        .set_body_json(serde_json::json!({}))
                } else {
                    ResponseTemplate::new(503).set_body_string(&refresh_body)
                }
            })
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method(request_method))
            .and(path(route))
            .respond_with(ResponseTemplate::new(401).set_body_string(&original))
            .expect(1)
            .mount(&server)
            .await;
        let client = client_for(&server);
        let result = match read {
            "clients" => client.active_clients("default").await.map(|_| ()),
            "groups" => client.ap_groups("default").await.map(|_| ()),
            "dpi" => client.dpi_by_application("default").await.map(|_| ()),
            "bootstrap" => client.protect_bootstrap().await.map(|_| ()),
            "events" => client.protect_events(1000, 2000, 1, None).await.map(|_| ()),
            "thumbnail" => client.protect_event_thumbnail("event-1").await.map(|_| ()),
            "logs" => client
                .system_log(
                    "default",
                    &unifi_api::system_log::SystemLogQuery::new(0, 2000, 10).expect("query"),
                )
                .await
                .map(|_| ()),
            _ => unreachable!("fixture read"),
        };
        let error = result.expect_err("both upstream failures");
        let text = error.to_string();
        assert!(matches!(error, ApiError::SessionRefresh { .. }));
        assert!(text.contains(&original), "{read}");
        assert!(text.contains(&refresh), "{read}");
        assert!(text.contains("HTTP 401"));
        assert!(text.contains("HTTP 503"));
        assert_eq!(server.received_requests().await.expect("requests").len(), 3);
        server.verify().await;
    }
}

#[tokio::test]
async fn a_legacy_decode_failure_keeps_the_controller_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/wlanconf"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            r#"{"meta":{"rc":"ok"},"data":"changed payload"}"#,
            "application/json",
        ))
        .mount(&server)
        .await;

    let error = client_for(&server)
        .wlans("default")
        .await
        .expect_err("incompatible response");
    assert!(error.to_string().contains("changed payload"), "{error}");
}

#[tokio::test]
async fn protect_event_thumbnail_returns_the_authenticated_jpeg() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=protect-session; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let jpeg = jpeg_fixture();
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/events/event-1/thumbnail"))
        .and(header("cookie", "TOKEN=protect-session"))
        .and(header("Accept", "image/jpeg"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jpeg.clone(), "image/jpeg"))
        .expect(1)
        .mount(&server)
        .await;

    assert_eq!(
        client_for(&server)
            .protect_event_thumbnail("event-1")
            .await
            .expect("event JPEG"),
        jpeg
    );
}

#[tokio::test]
async fn protect_event_thumbnail_preserves_controller_failure_details() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/events/event-1/thumbnail"))
        .respond_with(ResponseTemplate::new(404).set_body_raw("event media expired", "text/plain"))
        .mount(&server)
        .await;
    let error = client_for(&server)
        .protect_event_thumbnail("event-1")
        .await
        .expect_err("missing image");
    assert!(error.to_string().contains("event media expired"), "{error}");
}

#[tokio::test]
async fn unifi_os_sessions_carry_the_cookie_and_echo_csrf_on_mutations() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .and(body_json(login_body()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .insert_header("x-csrf-token", "csrf-1")
                .set_body_json(serde_json::json!({})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .and(header("cookie", "TOKEN=session-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"subsystem": "wlan", "status": "ok", "unmodelled": 3}]),
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/proxy/network/api/s/default/cmd/stamgr"))
        .and(header("cookie", "TOKEN=session-1"))
        .and(header("x-csrf-token", "csrf-1"))
        .and(body_json(
            serde_json::json!({"cmd": "kick-sta", "mac": "aa:bb:cc:dd:ee:ff"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let health = client.site_health("default").await.expect("health");
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].subsystem.as_deref(), Some("wlan"));
    assert_eq!(health[0].status.as_deref(), Some("ok"));

    // The MAC is normalized to the lowercase form the controller stores.
    client
        .kick_client("default", "AA:BB:CC:DD:EE:FF")
        .await
        .expect("kick");
}

#[tokio::test]
async fn protect_reads_attempt_fixed_routes_after_standalone_network_detection() {
    for (read,route,success) in [
        ("bootstrap","/proxy/protect/api/bootstrap",serde_json::json!({"cameras":[],"nvr":{"id":"nvr-1","modelKey":"nvr"},"extension":"retained"}).to_string().into_bytes()),
        ("events","/proxy/protect/api/events",serde_json::json!([{"id":"event-1","type":"motion","start":1}]).to_string().into_bytes()),
        ("thumbnail","/proxy/protect/api/events/event-1/thumbnail",jpeg_fixture()),
    ] {
        for rejected in [false,true] {
            let server=MockServer::start().await;
            Mock::given(method("POST")).and(path("/api/login"))
                .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
                .expect(1).mount(&server).await;
            let failure=format!("{}upstream-{read}-tail","x".repeat(60_000));
            let template=if rejected {ResponseTemplate::new(404).set_body_string(&failure)} else {
                ResponseTemplate::new(200).set_body_raw(success.clone(),if read=="thumbnail" {"image/jpeg"} else {"application/json"})
            };
            Mock::given(method("GET")).and(path(route)).respond_with(template)
                .expect(1).mount(&server).await;
            let client=client_for(&server);
            let result=match read {
                "bootstrap"=>client.protect_bootstrap().await.map(|record|{assert_eq!(record.raw["extension"],"retained");}),
                "events"=>client.protect_events(0,2_592_000_000,10,None).await.map(|page|{assert_eq!(page.events.len(),1);}),
                "thumbnail"=>client.protect_event_thumbnail("event-1").await.map(|bytes|assert_eq!(bytes,success)),
                _=>unreachable!("fixture read"),
            };
            if rejected {assert!(result.expect_err("original upstream failure").to_string().contains(&failure));}
            else {result.expect("fixed Protect endpoint");}
            assert_eq!(server.received_requests().await.expect("requests").len(),3);
            server.verify().await;
        }
    }
}

#[tokio::test]
async fn hourly_wan_reads_forward_long_windows_and_keep_the_original_response() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let body = r#" {"meta":{"rc":"ok","extension":"retained"},"data":[{"time":0,"wan-rx_bytes":1,"controllerExtension":"original"}]} "#;
    Mock::given(method("POST")).and(path("/proxy/network/api/s/default/stat/report/hourly.site"))
        .and(body_json(serde_json::json!({"attrs":["time","wan-tx_bytes","wan-rx_bytes"],"start":0,"end":2_592_000_000_u64})))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .expect(1).mount(&server).await;
    let (rows, response) = client_for(&server)
        .hourly_wan_report_with_response("default", 0, 2_592_000_000)
        .await
        .expect("long window");
    assert_eq!(rows.len(), 1);
    assert_eq!(response, body.as_bytes());
    assert_eq!(server.received_requests().await.expect("requests").len(), 2);
}

#[tokio::test]
async fn standalone_controllers_fall_back_to_the_legacy_login_route() {
    let server = MockServer::start().await;
    // No /api/auth/login mock: the probe receives the mock server's default
    // 404, which is exactly the standalone detection signal.
    Mock::given(method("POST"))
        .and(path("/api/login"))
        .and(body_json(login_body()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "unifises=abc; Path=/")
                .set_body_json(ok_envelope(&serde_json::json!([]))),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/s/default/stat/health"))
        .and(header("cookie", "unifises=abc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"subsystem": "www", "status": "ok"}]),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let health = client_for(&server)
        .site_health("default")
        .await
        .expect("health");
    assert_eq!(health[0].subsystem.as_deref(), Some("www"));
}

#[tokio::test]
async fn expired_sessions_reauthenticate_once_and_replay_the_request() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"subsystem": "wan", "status": "ok"}]),
        )))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}}),
        ))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"subsystem": "wan", "status": "ok"}]),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    client.site_health("default").await.expect("first read");
    let replayed = client.site_health("default").await.expect("replayed read");
    assert_eq!(replayed[0].subsystem.as_deref(), Some("wan"));
}

#[tokio::test]
async fn concurrent_expiry_observers_share_one_refresh_instead_of_stampeding() {
    let server = MockServer::start().await;
    // Two logins total: the initial session plus exactly one refresh, no
    // matter how many in-flight requests observe the same expiry.
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    // The delay holds both concurrent requests in flight until each has
    // received the same-generation expiry, forcing the stampede window.
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_delay(Duration::from_millis(200))
                .set_body_json(
                    serde_json::json!({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}}),
                ),
        )
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"subsystem": "wan", "status": "ok"}]),
        )))
        .expect(2)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let (first, second) =
        tokio::join!(client.site_health("default"), client.site_health("default"));
    first.expect("first concurrent read");
    second.expect("second concurrent read");
}

#[tokio::test]
async fn a_failed_initial_login_is_shared_with_immediate_followers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "600"))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let first = client
        .site_health("default")
        .await
        .expect_err("rate limited login");
    assert!(matches!(first, ApiError::RateLimited { .. }));
    // Inside the backoff window the follower shares the outcome; the login
    // mock's expectation of one call is the stampede guard.
    let second = client
        .site_health("default")
        .await
        .expect_err("shared login failure");
    assert!(matches!(second, ApiError::RateLimited { .. }));
}

#[tokio::test]
async fn login_error_retains_the_controller_message() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "meta": {"rc": "error", "msg": format!("bad credentials: {PASSWORD}")},
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("login rejected");
    let rendered = format!("{error} / {error:?}");
    assert!(rendered.contains(PASSWORD), "{rendered}");
}

#[tokio::test]
async fn bodies_without_an_envelope_retain_upstream_content() {
    // An unrecognized JSON envelope still carries controller detail.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "detail": format!("submitted \"{PASSWORD}\" was rejected"),
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("login rejected");
    let rendered = format!("{error} / {error:?}");
    assert!(rendered.contains(PASSWORD), "{rendered}");
    assert!(rendered.contains("submitted"), "{rendered}");

    let plain = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_string(format!("gateway error while proxying {PASSWORD}")),
        )
        .expect(1)
        .mount(&plain)
        .await;

    let error = client_for(&plain)
        .site_health("default")
        .await
        .expect_err("login failed");
    let rendered = format!("{error} / {error:?}");
    assert!(rendered.contains(PASSWORD), "{rendered}");
    assert!(rendered.contains("proxying"), "{rendered}");
}

#[tokio::test]
async fn a_failed_refresh_is_shared_across_concurrent_expiry_observers() {
    let server = MockServer::start().await;
    // Exactly two logins: the initial session and the one failed refresh;
    // the second observer receives the shared failure without logging in.
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "600"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_delay(Duration::from_millis(200))
                .set_body_json(
                    serde_json::json!({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}}),
                ),
        )
        .up_to_n_times(2)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let (first, second) =
        tokio::join!(client.site_health("default"), client.site_health("default"));
    for error in [first, second] {
        let ApiError::SessionRefresh { original, refresh } =
            error.expect_err("shared refresh failure")
        else {
            panic!("both responses must be retained");
        };
        assert!(original.to_string().contains("api.err.LoginRequired"));
        assert!(matches!(*refresh, ApiError::RateLimited { .. }));
    }
}

#[tokio::test]
async fn successful_http_rejection_retains_controller_message() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "meta": {"rc": "error", "msg": format!("denied for {PASSWORD}")},
            "data": [],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("rejected");
    let rendered = format!("{error} / {error:?}");
    assert!(rendered.contains(PASSWORD), "{rendered}");
}

#[tokio::test]
async fn a_2xx_login_carrying_a_rejection_envelope_is_not_a_session() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.Invalid"}, "data": []}),
        ))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("rejected login");
    let ApiError::Rejected { code, .. } = error else {
        panic!("expected Rejected, got {error:?}");
    };
    assert_eq!(code.as_str(), "api.err.Invalid");
}

#[tokio::test]
async fn a_2xx_login_rejection_without_a_code_is_still_not_a_session() {
    let server = MockServer::start().await;
    let upstream = serde_json::json!({"meta": {"rc": "error"}, "data": []});
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(upstream.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("rejected login");
    let ApiError::Rejected {
        status,
        code,
        message,
    } = error
    else {
        panic!("expected Rejected, got {error:?}");
    };
    assert_eq!(status, Some(200));
    assert_eq!(code.as_str(), "");
    assert_eq!(message.as_str(), upstream.to_string());
}

#[tokio::test]
async fn a_rate_limited_login_surfaces_immediately_and_is_never_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("rate limited login");
    assert!(matches!(error, ApiError::RateLimited { .. }));
}

#[tokio::test]
async fn a_transient_probe_failure_does_not_latch_console_detection() {
    let server = MockServer::start().await;
    // The first detection probe hits a transient 503; once it clears, the
    // unmatched probe route answers the mock server's default 404 and the
    // client must still detect the standalone console.
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "unifises=abc; Path=/")
                .set_body_json(ok_envelope(&serde_json::json!([]))),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/s/default/stat/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"subsystem": "www", "status": "ok"}]),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    client
        .site_health("default")
        .await
        .expect_err("transient probe failure surfaces");
    // Outlast the transient failure's shared backoff window.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let health = client
        .site_health("default")
        .await
        .expect("standalone detection after the transient clears");
    assert_eq!(health[0].subsystem.as_deref(), Some("www"));
}

#[tokio::test]
async fn mfa_rejections_preserve_the_controller_response() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(400).set_body_json(
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.Ubic2faTokenRequired"}}),
        ))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("mfa rejected");
    let rendered = error.to_string();
    let ApiError::Rejected {
        status,
        code,
        message,
    } = error
    else {
        panic!("expected Rejected, got {error:?}");
    };
    assert_eq!(status, Some(400));
    assert_eq!(code.as_str(), "api.err.Ubic2faTokenRequired");
    assert!(message.as_str().contains("api.err.Ubic2faTokenRequired"));
    assert!(message.as_str().contains("\"rc\":\"error\""));
    assert!(rendered.starts_with("controller rejected HTTP 400: "));
}

#[tokio::test]
async fn envelope_rejections_preserve_the_documented_codes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}),
        ))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .site_health("default")
        .await
        .expect_err("permission rejected");
    let ApiError::Rejected {
        status,
        code,
        message,
    } = error
    else {
        panic!("expected Rejected, got {error:?}");
    };
    assert_eq!(status, Some(200));
    assert_eq!(code.as_str(), "api.err.NoPermission");
    assert!(message.as_str().contains("api.err.NoPermission"));
    assert!(message.as_str().contains("\"rc\":\"error\""));
}

async fn logged_in_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .insert_header("x-csrf-token", "csrf-1")
                .set_body_json(serde_json::json!({})),
        )
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn snapshot_conversion_errors_keep_the_original_controller_envelope() {
    let server = logged_in_server().await;
    let marker = "controller-field-after-padding";
    for (endpoint, id) in [
        (
            "/proxy/network/api/s/default/rest/wlanconf/wlan-1",
            "wlan-1",
        ),
        ("/proxy/network/api/s/default/rest/portforward/pf-1", "pf-1"),
    ] {
        let body = ok_envelope(&serde_json::json!([{
            "_id": 42,
            "padding": "x".repeat(700),
            "unknown_controller_field": marker,
        }]));
        Mock::given(method("GET"))
            .and(path(endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .mount(&server)
            .await;

        let error = if id == "wlan-1" {
            client_for(&server)
                .wlan_snapshot("default", id)
                .await
                .expect_err("invalid wireless network")
        } else {
            client_for(&server)
                .port_forward_snapshot("default", id)
                .await
                .expect_err("invalid port forward")
        };
        let ApiError::DecodeResponse {
            response,
            diagnostic,
        } = error
        else {
            panic!("expected controller response, got {error:?}");
        };
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(response.as_str()).expect("response JSON"),
            body
        );
        assert!(response.as_str().contains(marker));
        assert!(diagnostic.as_str().contains("invalid type"), "{diagnostic}");
    }
}

#[tokio::test]
async fn empty_detail_rows_keep_the_accepted_controller_envelope() {
    let server = logged_in_server().await;
    for (endpoint, kind) in [
        ("/proxy/network/api/s/default/rest/wlanconf/wlan-1", "wlan"),
        (
            "/proxy/network/api/s/default/rest/portforward/pf-1",
            "port_forward",
        ),
    ] {
        let mut body = ok_envelope(&serde_json::json!([]));
        body["controllerDetail"] =
            serde_json::json!(format!("{}empty-detail-tail", "x".repeat(700)));
        Mock::given(method("GET"))
            .and(path(endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let errors = if kind == "wlan" {
            vec![
                client
                    .wlan("default", "wlan-1")
                    .await
                    .expect_err("missing WLAN"),
                client
                    .wlan_snapshot("default", "wlan-1")
                    .await
                    .expect_err("missing WLAN snapshot"),
            ]
        } else {
            vec![
                client
                    .port_forward_snapshot("default", "pf-1")
                    .await
                    .expect_err("missing port forward"),
            ]
        };
        for error in errors {
            let ApiError::DecodeResponse {
                response,
                diagnostic,
            } = error
            else {
                panic!("expected accepted response, got {error:?}");
            };
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(response.as_str())
                    .expect("response JSON"),
                body
            );
            assert!(response.as_str().contains("empty-detail-tail"));
            assert!(diagnostic.as_str().contains("no row"));
        }
    }
}

#[tokio::test]
async fn invalid_detail_identity_and_row_count_keep_the_controller_envelope() {
    for (endpoint, kind, requested_id) in [
        (
            "/proxy/network/api/s/default/rest/wlanconf/wlan-1",
            "wlan",
            "wlan-1",
        ),
        (
            "/proxy/network/api/s/default/rest/portforward/pf-1",
            "port_forward",
            "pf-1",
        ),
    ] {
        for (rows, diagnostic) in [
            (serde_json::json!([{"_id": "another-id"}]), "does not match"),
            (
                serde_json::json!([{"_id": requested_id}, {"_id": "another-id"}]),
                "2 rows",
            ),
        ] {
            let server = logged_in_server().await;
            let mut body = ok_envelope(&rows);
            body["controllerDetail"] = serde_json::json!(format!("{}detail-tail", "x".repeat(700)));
            Mock::given(method("GET"))
                .and(path(endpoint))
                .respond_with(ResponseTemplate::new(200).set_body_json(&body))
                .mount(&server)
                .await;
            let client = client_for(&server);
            let errors = if kind == "wlan" {
                vec![
                    client
                        .wlan("default", requested_id)
                        .await
                        .expect_err("invalid WLAN detail"),
                    client
                        .wlan_snapshot("default", requested_id)
                        .await
                        .expect_err("invalid WLAN snapshot"),
                ]
            } else {
                vec![
                    client
                        .port_forward_snapshot("default", requested_id)
                        .await
                        .expect_err("invalid port forward"),
                ]
            };
            for error in errors {
                let ApiError::DecodeResponse {
                    response,
                    diagnostic: actual,
                } = error
                else {
                    panic!("expected accepted response, got {error:?}");
                };
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(response.as_str())
                        .expect("response JSON"),
                    body
                );
                assert!(response.as_str().contains("detail-tail"));
                assert!(actual.as_str().contains(diagnostic), "{actual}");
            }
        }
    }
}

#[tokio::test]
async fn activity_validation_errors_keep_the_exact_controller_body() {
    const START: u64 = 1_789_200_000_000;
    let window = ActivityWindow::new(START, START + 3_600_000).expect("window");
    let server = logged_in_server().await;
    let report = serde_json::json!({
        "client_usage_by_app": [{
            "client": {"mac": "02:00:00:00:00:01", "name": format!("{}report-tail", "x".repeat(4096))},
            "usage_by_app": [{"application":1,"category":2,"bytes_received":"not-a-counter","bytes_transmitted":0}],
        }],
        "total_usage_by_app": [],
        "controller_extra": "original-report-field",
    });
    let report_body = report.to_string();
    Mock::given(method("GET"))
        .and(path("/proxy/network/v2/api/site/default/traffic"))
        .respond_with(ResponseTemplate::new(200).set_body_string(report_body.clone()))
        .mount(&server)
        .await;
    let graph = serde_json::json!([{
        "timestamp": START,
        "interval_seconds": 0,
        "padding": "x".repeat(700),
        "controller_extra": "original-graph-field",
    }]);
    let graph_body = graph.to_string();
    Mock::given(method("POST"))
        .and(path("/proxy/network/v2/api/site/default/app-traffic-rate"))
        .respond_with(ResponseTemplate::new(200).set_body_string(graph_body.clone()))
        .mount(&server)
        .await;

    for (error, expected_body, diagnostic_text) in [
        (
            client_for(&server)
                .activity("default", window)
                .await
                .expect_err("invalid counter schema"),
            report_body,
            "invalid type",
        ),
        (
            client_for(&server)
                .activity_buckets("default", window)
                .await
                .expect_err("graph bound"),
            graph_body,
            "activity graph has an invalid interval",
        ),
    ] {
        let ApiError::DecodeResponse {
            response,
            diagnostic,
        } = error
        else {
            panic!("expected controller response, got {error:?}");
        };
        assert_eq!(response.as_str(), expected_body);
        assert!(
            diagnostic.as_str().contains(diagnostic_text),
            "{diagnostic}"
        );
    }
}

#[tokio::test]
async fn activity_counter_errors_keep_the_exact_controller_body() {
    const START: u64 = 1_789_200_000_000;
    let window = ActivityWindow::new(START, START + 3_600_000).expect("window");
    let server = logged_in_server().await;
    let counter = serde_json::json!({
        "application": 1,
        "category": 2,
        "bytes_received": 10,
        "bytes_transmitted": 20,
    });
    let body = serde_json::json!({
        "client_usage_by_app": [{
            "client": {"mac": "02:00:00:00:00:01"},
            "usage_by_app": [counter.clone(), counter],
        }],
        "total_usage_by_app": [],
        "padding": "x".repeat(700),
        "z_controller_field": "original-activity-tail",
    })
    .to_string();
    Mock::given(method("GET"))
        .and(path("/proxy/network/v2/api/site/default/traffic"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
        .mount(&server)
        .await;

    let read = client_for(&server)
        .activity_with_response("default", window)
        .await
        .expect("typed report");
    let unifi_api::traffic::ActivityRead::Reported((report, response)) = read else {
        panic!("expected reported activity");
    };
    assert_eq!(response, body.as_bytes());
    let error = unifi_api::collection::activity_totals_with_response(&report, &response)
        .err()
        .expect("duplicate application counter");
    let ApiError::DecodeResponse {
        response,
        diagnostic,
    } = error
    else {
        panic!("expected controller response, got {error:?}");
    };
    assert_eq!(response.as_str(), body);
    assert!(
        diagnostic
            .as_str()
            .contains("duplicate application counters")
    );
}

#[tokio::test]
async fn resource_reads_decode_their_compact_projections() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/rest/portforward")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([{
                "_id": "pf1",
                "name": "web",
                "enabled": true,
                "fwd": "192.0.2.20",
                "fwd_port": "8080",
                "dst_port": "443",
                "proto": "tcp",
            }]))),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/rest/trafficrule")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"_id": "tr1", "description": "block tiktok", "enabled": true, "action": "BLOCK"}]),
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/rest/trafficroute")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"_id": "tro1", "description": "vpn egress", "enabled": false}]),
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/stat/rogueap")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"bssid": "aa:aa:aa:aa:aa:aa", "essid": "neighbor", "channel": 6, "rssi": -70}]),
        )))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{prefix}/stat/sitedpi")))
        .and(body_json(serde_json::json!({"type": "by_app"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"app": 133, "cat": 4, "rx_bytes": 1000, "tx_bytes": 2000}]),
        )))
        .mount(&server)
        .await;

    let client = client_for(&server);
    let forwards = client.port_forwards("default").await.expect("forwards");
    assert_eq!(forwards[0].fwd.as_deref(), Some("192.0.2.20"));
    let rules = client
        .traffic_rules("default")
        .await
        .expect("traffic rules");
    assert_eq!(rules[0].action.as_deref(), Some("BLOCK"));
    let routes = client
        .traffic_routes("default")
        .await
        .expect("traffic routes");
    assert_eq!(routes[0].enabled, Some(false));
    let rogues = client.rogue_aps("default").await.expect("rogues");
    assert_eq!(rogues[0].rssi, Some(-70));
    let dpi = client.dpi_by_application("default").await.expect("dpi");
    assert_eq!(dpi.applications[0].rx_bytes, 1000);
    assert_eq!(dpi.unrecognized_records, 0);
}

#[tokio::test]
async fn active_clients_decode_association_and_addressing_fields() {
    let server = logged_in_server().await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/stat/sta"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([
                {
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "hostname": "laptop",
                    "ip": "192.168.1.50",
                    "essid": "HomeNet",
                    "vlan": 10,
                    "ap_mac": "11:22:33:44:55:66",
                    "signal": -52,
                    "tx_bytes": 1024,
                    "rx_bytes": 2048,
                    "uptime": 3600,
                    "is_wired": false,
                    "use_fixedip": true,
                    "fixed_ip": "192.168.1.50",
                    "unmodelled_field": {"nested": true}
                },
            ]))),
        )
        .expect(1)
        .mount(&server)
        .await;

    let clients = client_for(&server)
        .active_clients("default")
        .await
        .expect("clients");
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].hostname.as_deref(), Some("laptop"));
    assert_eq!(clients[0].essid.as_deref(), Some("HomeNet"));
    assert_eq!(clients[0].vlan, Some(10));
    assert_eq!(clients[0].signal, Some(-52));
    assert_eq!(clients[0].is_wired, Some(false));
    assert_eq!(clients[0].fixed_ip.as_deref(), Some("192.168.1.50"));
}

#[tokio::test]
async fn network_and_wlan_configuration_reads_decode_compact_fields() {
    let server = logged_in_server().await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/networkconf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([
                {"_id": "net-1", "name": "LAN", "purpose": "corporate", "vlan": 10,
                 "ip_subnet": "192.168.10.1/24", "enabled": true, "dhcpd_enabled": true,
                 "dhcpd_start": "192.168.10.100", "dhcpd_stop": "192.168.10.200"},
            ]))),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/wlanconf"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([
                {"_id": "wlan-1", "name": "HomeNet", "enabled": true, "security": "wpapsk",
                 "x_passphrase": "wifi-secret-passphrase", "networkconf_id": "net-1",
                 "hide_ssid": false},
            ]))),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let networks = client.networks("default").await.expect("networks");
    assert_eq!(networks[0].vlan, Some(10));
    assert_eq!(networks[0].dhcpd_start.as_deref(), Some("192.168.10.100"));
    let wlans = client.wlans("default").await.expect("wlans");
    assert_eq!(wlans[0].name.as_deref(), Some("HomeNet"));
    assert_eq!(
        wlans[0].x_passphrase.as_deref(),
        Some("wifi-secret-passphrase")
    );
}

#[tokio::test]
async fn report_windows_are_validated_before_any_request() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("POST"))
        .and(path(format!("{prefix}/stat/report/hourly.site")))
        .and(body_json(serde_json::json!({
            "attrs": ["time", "wan-tx_bytes", "wan-rx_bytes"],
            "start": 1_755_200_000_000_u64,
            "end": 1_755_286_400_000_u64,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"time": 1_755_200_000_000_u64, "wan-tx_bytes": 1.5e9, "wan-rx_bytes": 2.5e9}]),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let samples = client
        .hourly_wan_report("default", 1_755_200_000_000, 1_755_286_400_000)
        .await
        .expect("report");
    assert_eq!(samples[0].wan_rx_bytes, Some(2.5e9));

    let inverted = client
        .hourly_wan_report("default", 2, 1)
        .await
        .expect_err("inverted window");
    assert!(matches!(inverted, ApiError::Config(_)));
}

#[tokio::test]
async fn device_commands_post_their_envelopes_with_csrf() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("POST"))
        .and(path(format!("{prefix}/cmd/devmgr")))
        .and(header("x-csrf-token", "csrf-1"))
        .and(body_json(
            serde_json::json!({"cmd": "restart", "mac": "aa:bb:cc:dd:ee:ff"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{prefix}/cmd/devmgr")))
        .and(body_json(
            serde_json::json!({"cmd": "set-locate", "mac": "aa:bb:cc:dd:ee:ff"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{prefix}/cmd/devmgr")))
        .and(body_json(
            serde_json::json!({"cmd": "unset-locate", "mac": "aa:bb:cc:dd:ee:ff"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    client
        .restart_device("default", "AA:BB:CC:DD:EE:FF")
        .await
        .expect("restart");
    client
        .locate_device("default", "aa:bb:cc:dd:ee:ff", true)
        .await
        .expect("locate on");
    client
        .locate_device("default", "aa:bb:cc:dd:ee:ff", false)
        .await
        .expect("locate off");
}

#[tokio::test]
async fn rate_limited_post_bodied_reads_retry_once_like_any_idempotent_read() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("POST"))
        .and(path(format!("{prefix}/stat/sitedpi")))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{prefix}/stat/sitedpi")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"app": 5, "cat": 4, "tx_bytes": 100, "rx_bytes": 0}]),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let applications = client_for(&server)
        .dpi_by_application("default")
        .await
        .expect("retried idempotent read");
    assert_eq!(applications.applications[0].app, 5);
}

#[tokio::test]
async fn a_wireless_update_sends_only_the_fields_it_was_given() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    // The body carries exactly the two set fields: an absent field means
    // "leave alone", so serializing it as null would clear configuration the
    // caller never mentioned.
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .and(header("x-csrf-token", "csrf-1"))
        .and(body_json(
            serde_json::json!({"enabled": false, "hide_ssid": true}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let patch = WlanPatch {
        enabled: Some(false),
        hide_ssid: Some(true),
        ..WlanPatch::default()
    };
    client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect("update");
}

#[tokio::test]
async fn a_wireless_update_carrying_a_passphrase_puts_it_on_the_wire() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .and(body_json(serde_json::json!({
            "security": "wpapsk",
            "x_passphrase": "new-wifi-secret",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .expect(1)
        .mount(&server)
        .await;

    let patch = WlanPatch {
        security: Some("wpapsk".to_owned()),
        x_passphrase: Some(Zeroizing::new("new-wifi-secret".to_owned())),
        ..WlanPatch::default()
    };
    // The value reaches the controller, because that is the write's purpose.
    client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect("update");
}

#[tokio::test]
async fn an_empty_wireless_update_is_refused_before_any_upstream_call() {
    // No mock is mounted: reaching the controller at all would fail the test,
    // which is the point. A write that cannot change anything must not count
    // as a mutation against the controller.
    let server = logged_in_server().await;
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &WlanPatch::default())
        .await
        .expect_err("empty patch");
    assert!(matches!(error, ApiError::Config(_)), "{error:?}");
}

#[tokio::test]
async fn a_rejected_wireless_update_surfaces_the_controller_refusal() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}),
        ))
        .expect(1)
        .mount(&server)
        .await;

    let patch = WlanPatch {
        enabled: Some(true),
        ..WlanPatch::default()
    };
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect_err("rejection");
    assert!(matches!(error, ApiError::Rejected { .. }), "{error:?}");
}

#[tokio::test]
async fn a_rate_limited_wireless_update_is_never_resent() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    // A resent write could apply twice, so a mutation gets no retry even
    // when the controller offers an immediate Retry-After.
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .expect(1)
        .mount(&server)
        .await;

    let patch = WlanPatch {
        enabled: Some(true),
        ..WlanPatch::default()
    };
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect_err("rate limited");
    assert!(matches!(error, ApiError::RateLimited { .. }), "{error:?}");
}

#[tokio::test]
async fn a_single_wireless_read_returns_the_row_and_names_a_missing_id() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([{
                "_id": "wlan-1",
                "name": "Home",
                "enabled": true,
                "security": "wpapsk",
                "x_passphrase": "current-secret",
                "hide_ssid": false,
            }]))),
        )
        .mount(&server)
        .await;
    // An `ok` envelope with no rows is how the controller reports an id that
    // matched nothing; its response must remain available to the caller.
    let empty_response = ok_envelope(&serde_json::json!([]));
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/rest/wlanconf/absent")))
        .respond_with(ResponseTemplate::new(200).set_body_json(&empty_response))
        .mount(&server)
        .await;

    let client = client_for(&server);
    let wlan = client.wlan("default", "wlan-1").await.expect("wlan");
    assert_eq!(wlan.id, "wlan-1");
    assert_eq!(wlan.name.as_deref(), Some("Home"));
    assert_eq!(wlan.x_passphrase.as_deref(), Some("current-secret"));

    let missing = client
        .wlan("default", "absent")
        .await
        .expect_err("absent id");
    let ApiError::DecodeResponse {
        response,
        diagnostic,
    } = missing
    else {
        panic!("expected accepted response, got {missing:?}");
    };
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(response.as_str()).expect("response JSON"),
        empty_response
    );
    assert!(diagnostic.as_str().contains("no row"));
}

#[tokio::test]
async fn wireless_rejection_retains_controller_message() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    let secret = "reflected-wifi-secret";
    // A controller can quote the submitted value in its rejection.
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "meta": {"rc": "error", "msg": format!("invalid passphrase {secret}")},
            "data": [],
        })))
        .mount(&server)
        .await;

    let patch = WlanPatch {
        x_passphrase: Some(Zeroizing::new(secret.to_owned())),
        ..WlanPatch::default()
    };
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect_err("rejection");
    let rendered = format!("{error:?} {error}");
    assert!(rendered.contains(secret), "{rendered}");
}

#[tokio::test]
async fn non_success_wireless_rejection_retains_controller_message() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    let secret = "another-wifi-secret";
    let end_marker = "legacy-error-tail";
    // The same reflection can arrive on the error-status path, which builds
    // its rejection through a different branch.
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "meta": {"rc": "error", "msg": format!("api.err.Invalid {secret} {}{end_marker}", "x".repeat(700))},
            "data": [],
        })))
        .mount(&server)
        .await;

    let patch = WlanPatch {
        x_passphrase: Some(Zeroizing::new(secret.to_owned())),
        ..WlanPatch::default()
    };
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect_err("rejection");
    let rendered = format!("{error:?} {error}");
    assert!(rendered.contains(secret), "{rendered}");
    assert!(rendered.contains(end_marker), "{rendered}");
}

#[tokio::test]
async fn overlapping_values_are_returned_unchanged() {
    let server = logged_in_server().await;
    let prefix = "/proxy/network/api/s/default";
    // The controller message contains overlapping configured values.
    let secret = format!("wifi-{PASSWORD}-suffix");
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "meta": {"rc": "error", "msg": format!("rejected {secret}")},
            "data": [],
        })))
        .mount(&server)
        .await;

    let patch = WlanPatch {
        x_passphrase: Some(Zeroizing::new(secret.clone())),
        ..WlanPatch::default()
    };
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect_err("rejection");
    let rendered = format!("{error:?} {error}");
    assert!(rendered.contains(&secret), "{rendered}");
}

#[tokio::test]
async fn a_mutation_never_resends_on_an_expiry_token_carried_in_message_text() {
    let server = MockServer::start().await;
    // The write is never resent even if the session is refreshed.
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let prefix = "/proxy/network/api/s/default";
    // Exactly one PUT is allowed. A passphrase set to the expiry token and
    // echoed back as the whole message must not be read as session expiry.
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}, "data": []}),
        ))
        .expect(1)
        .mount(&server)
        .await;

    let patch = WlanPatch {
        x_passphrase: Some(Zeroizing::new("api.err.LoginRequired".to_owned())),
        ..WlanPatch::default()
    };
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect_err("rejection, not a replay");
    assert!(matches!(error, ApiError::Rejected { .. }), "{error:?}");
}

#[tokio::test]
async fn a_mutation_is_not_resent_even_when_the_status_reports_the_session_gone() {
    let server = MockServer::start().await;
    // The session is still refreshed, so the caller's next attempt starts
    // clean; what must not happen is this write going out a second time.
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("PUT"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;

    let patch = WlanPatch {
        enabled: Some(true),
        ..WlanPatch::default()
    };
    let error = client_for(&server)
        .update_wlan("default", "wlan-1", &patch)
        .await
        .expect_err("surfaced rather than resent");
    assert!(
        matches!(error, ApiError::Status { status: 401, .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_read_still_reauthenticates_and_replays_after_the_same_signal() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let prefix = "/proxy/network/api/s/default";
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{prefix}/rest/wlanconf/wlan-1")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([{
                "_id": "wlan-1",
                "name": "Home",
            }]))),
        )
        .expect(1)
        .mount(&server)
        .await;

    let wlan = client_for(&server)
        .wlan("default", "wlan-1")
        .await
        .expect("replayed read");
    assert_eq!(wlan.id, "wlan-1");
}

#[tokio::test]
async fn failed_session_refresh_preserves_the_original_mutation_error() {
    for status in [200, 401] {
        let server = MockServer::start().await;
        let login_failure =
            r#"{"message":"fixture authentication failure","upstreamDetail":"login-specific"}"#;
        Mock::given(method("POST"))
            .and(path("/api/auth/login"))
            .respond_with(ResponseTemplate::new(403).set_body_string(login_failure))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/auth/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .with_priority(1)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        let original = r#" {"meta":{"rc":"error","msg":"api.err.LoginRequired"},"data":[],"unknownDetail":{"fixtureCredential":"mutation-fixture"}} "#;
        Mock::given(method("PUT"))
            .and(path("/proxy/network/api/s/default/rest/wlanconf/wlan-1"))
            .respond_with(ResponseTemplate::new(status).set_body_string(original))
            .expect(1)
            .mount(&server)
            .await;
        let client = client_for(&server);
        let patch = WlanPatch {
            enabled: Some(true),
            ..WlanPatch::default()
        };
        let error = client
            .update_wlan("default", "wlan-1", &patch)
            .await
            .expect_err("upstream rejection");
        match error {
            ApiError::Rejected { message, .. } if status == 200 => {
                assert_eq!(message.as_str(), original);
            }
            ApiError::Status {
                status: received,
                message,
            } if status == 401 => {
                assert_eq!(received, status);
                assert_eq!(message.as_str(), original);
            }
            other => panic!("original mutation error was replaced: {other:?}"),
        }
        // The refresh failure is retained for the next request, without
        // another login or any replay of the mutation.
        let error = client
            .site_health("default")
            .await
            .expect_err("shared login failure");
        assert!(error.to_string().contains(login_failure), "{error}");
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.method == "PUT")
                .count(),
            1
        );
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one full-shape fixture verifies the operational projection and original response"
)]
async fn protect_bootstrap_retains_details_alongside_the_inventory_projection() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .and(body_json(login_body()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=protect-session; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/bootstrap"))
        .and(header("cookie", "TOKEN=protect-session"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "authUser": {"email": "operator@example.invalid"},
            "cameras": [{
                "id": "cam-front", "modelKey": "camera", "guid": "camera-guid",
                "mac": "aa:bb:cc:dd:ee:ff", "name": "Front Door", "type": "UVC G5 Bullet",
                "marketName": "G5 Bullet", "state": "CONNECTED",
                "firmwareVersion": "4.72.44", "latestFirmwareVersion": "4.73.10",
                "hardwareRevision": "12", "connectedSince": 1000, "lastSeen": 2000,
                "lastDisconnect": 900, "uptime": 100_000, "isUpdating": false,
                "isDownloadingFW": true, "isRebooting": false, "isRestoring": false,
                "isAttemptingToConnect": false, "isRecording": true,
                "isMicEnabled": true, "micVolume": 80, "hasRecordings": true,
                "isPoorNetwork": false, "videoMode": "default", "is2K": true,
                "is4K": false, "isThirdPartyCamera": false, "isPairedWithAiPort": true,
                "recordingSettings": {"mode": "always"},
                "featureFlags": {
                    "isDoorbell": false, "hasMic": true, "hasSpeaker": true,
                    "hasWifi": true, "hasHdr": true, "hasPackageCamera": false,
                    "hasSmartDetect": true, "hasLedStatus": true,
                    "canOpticalZoom": false, "hasAutoICROnly": true, "isPtz": false,
                    "smartDetectTypes": ["person", "vehicle"],
                    "smartDetectAudioTypes": ["smoke"]
                },
                "wifiConnectionState": {
                    "signalQuality": 91, "signalStrength": -48, "phyRate": 866.7,
                    "txRate": 400.5, "channel": 44, "frequency": 5220,
                    "experience": "excellent", "connectivity": "full",
                    "ssid": "Studio Wi-Fi",
                    "bssid": "11:22:33:44:55:66", "apName": "private-ap"
                },
                "channels": [{"rtspAlias": "front-door-high"}]
            }],
            "nvr": {
                "id": "nvr-1", "modelKey": "nvr", "guid": "nvr-guid",
                "mac": "00:11:22:33:44:55", "name": "Recorder", "type": "UNVR",
                "marketName": "Network Video Recorder", "version": "7.1.87",
                "ucoreVersion": "4.1.13", "isDbAvailable": true,
                "isRecordingDisabled": false, "isRecordingMotionOnly": false,
                "disableAudio": false, "isRecycling": true, "corruptionState": "normal",
                "hardDriveState": "normal", "lastDriveSlowEvent": 1234,
                "cameraUtilization": 37,
                "maxCameraCapacity": {"4K": 15, "2K": 25, "HD": 50},
                "storageStats": {
                    "capacity": 7_776_000_000_u64, "remainingCapacity": 2_592_000_000_u64,
                    "utilization": 0.66,
                    "recordingSpace": {"total": 1_000_000, "used": 660_000, "available": 340_000},
                    "storageDistribution": {
                        "recordingTypeDistributions": [
                            {"recordingType": "detections", "size": 100, "percentage": 0.1},
                            {"recordingType": "continuous"}
                        ]
                    }
                },
                "hosts": ["private-host"],
                "systemInfo": {"ustorage": {"disks": [{"serial": "private-disk-serial"}]}}
            },
            "users": [{"email": "another-user@example.invalid"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let bootstrap = client_for(&server)
        .protect_bootstrap()
        .await
        .expect("bounded bootstrap");
    assert_eq!(bootstrap.cameras.len(), 1);
    let camera = &bootstrap.cameras[0];
    assert_eq!(camera.market_name.as_deref(), Some("G5 Bullet"));
    assert_eq!(camera.is_recording, Some(true));
    assert_eq!(
        camera
            .feature_flags
            .as_ref()
            .expect("features")
            .smart_detect_types,
        ["person", "vehicle"]
    );
    assert_eq!(
        bootstrap
            .nvr
            .max_camera_capacity
            .as_ref()
            .expect("capacity")
            .four_k,
        Some(15)
    );
    assert_eq!(
        bootstrap
            .nvr
            .storage_stats
            .as_ref()
            .expect("storage")
            .recording_space
            .as_ref()
            .expect("recording space")
            .available,
        Some(340_000)
    );
    let distributions = bootstrap
        .nvr
        .storage_stats
        .as_ref()
        .and_then(|storage| storage.storage_distribution.as_ref())
        .expect("storage distributions");
    let recording_types = distributions
        .recording_type_distributions
        .as_ref()
        .expect("recording type distributions");
    assert_eq!(
        recording_types[1].recording_type.as_deref(),
        Some("continuous")
    );
    assert_eq!(recording_types[1].size, None);
    assert!(distributions.resolution_distributions.is_none());

    assert_eq!(
        bootstrap.raw["authUser"]["email"],
        "operator@example.invalid"
    );
    assert_eq!(
        bootstrap.raw["users"][0]["email"],
        "another-user@example.invalid"
    );
    assert_eq!(
        bootstrap.raw["cameras"][0]["channels"][0]["rtspAlias"],
        "front-door-high"
    );
    assert_eq!(
        bootstrap.raw["cameras"][0]["wifiConnectionState"]["ssid"],
        "Studio Wi-Fi"
    );
    assert_eq!(
        bootstrap.raw["nvr"]["systemInfo"]["ustorage"]["disks"][0]["serial"],
        "private-disk-serial"
    );
}

#[tokio::test]
async fn protect_bootstrap_rejects_wrong_resource_discriminators() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/bootstrap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "cameras": [{"id": "cam-a", "modelKey": "nvr"}],
            "nvr": {"id": "nvr-a", "modelKey": "nvr"}
        })))
        .mount(&server)
        .await;

    let error = client_for(&server)
        .protect_bootstrap()
        .await
        .expect_err("wrong camera discriminator");
    assert!(matches!(error, ApiError::SchemaMismatch { .. }));
    assert!(error.to_string().contains("cameras.modelKey"));
}

#[tokio::test]
async fn protect_bootstrap_validation_keeps_the_exact_controller_body() {
    let server = logged_in_server().await;
    let body = serde_json::json!({
        "cameras": [{"id": "cam-a", "modelKey": "nvr"}],
        "nvr": {"id": "nvr-a", "modelKey": "nvr"},
        "padding": "x".repeat(700),
        "z_controller_field": "controller-bootstrap-tail",
    })
    .to_string();
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/bootstrap"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
        .mount(&server)
        .await;

    for error in [
        client_for(&server)
            .protect_bootstrap()
            .await
            .expect_err("invalid bootstrap camera"),
        client_for(&server)
            .protect_camera_inventory()
            .await
            .expect_err("invalid camera inventory"),
    ] {
        let ApiError::SchemaMismatch {
            path,
            response: Some(response),
            ..
        } = error
        else {
            panic!("expected controller response, got {error:?}");
        };
        assert_eq!(path.as_str(), "cameras.modelKey");
        assert_eq!(response.as_str(), body);
    }
}

#[tokio::test]
async fn protect_camera_inventory_does_not_depend_on_the_recorder_projection() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/bootstrap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "cameras": [{"id": "cam-a", "modelKey": "camera", "name": "Front"}],
            "nvr": "an unrelated recorder shape"
        })))
        .mount(&server)
        .await;

    let cameras = client_for(&server)
        .protect_camera_inventory()
        .await
        .expect("camera-only bootstrap projection");
    assert_eq!(cameras.len(), 1);
    assert_eq!(cameras[0].id, "cam-a");
}

#[tokio::test]
async fn protect_bootstrap_distinguishes_a_missing_camera_member_from_an_empty_inventory() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/bootstrap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "nvr": {"id": "nvr-a", "modelKey": "nvr"}
        })))
        .mount(&server)
        .await;

    let error = client_for(&server)
        .protect_bootstrap()
        .await
        .expect_err("missing cameras member");
    assert!(matches!(error, ApiError::SchemaMismatch { .. }));
}

#[tokio::test]
async fn protect_bootstrap_rejects_inventory_above_the_camera_ceiling() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    let cameras: Vec<serde_json::Value> = (0..=1000)
        .map(|index| serde_json::json!({"id": format!("cam-{index}"), "modelKey": "camera"}))
        .collect();
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/bootstrap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "cameras": cameras,
            "nvr": {"id": "nvr-a", "modelKey": "nvr"}
        })))
        .mount(&server)
        .await;

    let error = client_for(&server)
        .protect_bootstrap()
        .await
        .expect_err("inventory ceiling");
    assert!(matches!(error, ApiError::SchemaMismatch { .. }));
    assert!(error.to_string().contains("cameras"));
}

#[tokio::test]
async fn protect_events_page_without_a_scan_ceiling_uses_a_time_keyset() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .and(body_json(login_body()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=protect-session; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/events"))
        .and(header("cookie", "TOKEN=protect-session"))
        .and(query_param("start", "1000"))
        .and(query_param("end", "2000"))
        .and(query_param("limit", "3"))
        .and(query_param("offset", "0"))
        .and(query_param("orderDirection", "DESC"))
        .and(query_param("types", "motion"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "id": "event-3",
                "type": "smartDetectZone",
                "start": 1900,
                "end": 1950,
                "score": 91,
                "camera": "cam-front",
                "smartDetectTypes": ["person"],
                "metadata": {"detectedThumbnails": ["frame-1"]},
                "thumbnail": "thumbnail-ref-1"
            },
            {"id": "event-2", "type": "motion", "start": 1800,
             "camera": "cam-front"},
            {"id": "event-1", "type": "ring", "start": 1100,
             "camera": "cam-front"}
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/events"))
        .and(header("cookie", "TOKEN=protect-session"))
        .and(query_param("start", "1000"))
        .and(query_param("end", "1799"))
        .and(query_param("limit", "3"))
        .and(query_param("offset", "0"))
        .and(query_param("orderDirection", "DESC"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {"id": "event-1", "type": "ring", "start": 1100,
             "camera": "cam-front"},
            {"id": "event-before-window", "type": "motion", "start": 999}
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let first = client
        .protect_events(1000, 2000, 2, None)
        .await
        .expect("first page");
    assert_eq!(first.scanned_rows, 2);
    assert_eq!(first.events.len(), 2);
    assert_eq!(first.events[0].id, "event-3");
    assert_eq!(first.events[0].kind, "smartDetectZone");
    assert_eq!(first.events[0].camera.as_deref(), Some("cam-front"));
    assert_eq!(first.events[0].smart_detect_types, ["person"]);
    assert_eq!(first.events[0].details["type"], "smartDetectZone");
    assert_eq!(first.events[0].details["start"], 1900);
    assert_eq!(
        first.events[0].details["metadata"]["detectedThumbnails"][0],
        "frame-1"
    );
    assert_eq!(first.events[0].details["thumbnail"], "thumbnail-ref-1");
    let continuation = first.next.expect("continuation");
    assert_eq!(continuation.next_end, 1799);

    let second = client
        .protect_events(1000, 2000, 2, Some(&continuation))
        .await
        .expect("second page");
    assert_eq!(second.scanned_rows, 2);
    assert_eq!(second.events.len(), 1);
    assert_eq!(second.events[0].id, "event-1");
    assert!(second.next.is_none(), "the page crossed the window start");
}

#[tokio::test]
async fn an_inverted_protect_event_window_is_rejected_before_login() {
    let server = MockServer::start().await;
    let error = client_for(&server)
        .protect_events(2000, 1000, 10, None)
        .await
        .expect_err("inverted window");
    assert!(matches!(error, ApiError::Config(_)), "{error:?}");
    assert!(error.to_string().contains("start is after end"), "{error}");
}

#[tokio::test]
async fn protect_event_time_keyset_is_immune_to_newer_balanced_churn() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .and(body_json(login_body()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=protect-session; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/events"))
        .and(query_param("end", "2000"))
        .and(query_param("limit", "3"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {"id": "event-2", "type": "motion", "start": 1900},
            {"id": "event-1", "type": "motion", "start": 1800},
            {"id": "event-0", "type": "motion", "start": 1700}
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/events"))
        .and(query_param("end", "1799"))
        .and(query_param("limit", "3"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {"id": "event-0", "type": "motion", "start": 1700}
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let first = client
        .protect_events(1000, 2000, 2, None)
        .await
        .expect("first page");
    // Removing event-2 and inserting an event at 1850 cannot shift the next
    // request: its upper time key is already below both of them.
    let second = client
        .protect_events(1000, 2000, 2, first.next.as_ref())
        .await
        .expect("older page");
    assert_eq!(second.events.len(), 1);
    assert_eq!(second.events[0].id, "event-0");
    assert!(second.next.is_none());
}

#[tokio::test]
async fn protect_event_page_fails_loud_instead_of_splitting_one_timestamp() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=protect-session; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/protect/api/events"))
        .and(query_param("limit", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {"id": "event-3", "type": "motion", "start": 1900},
            {"id": "event-2", "type": "motion", "start": 1900},
            {"id": "event-1", "type": "motion", "start": 1900}
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let error = client_for(&server)
        .protect_events(1000, 2000, 2, None)
        .await
        .expect_err("equal timestamp boundary must not be split");
    assert!(
        error.to_string().contains("retry with a higher limit"),
        "{error}"
    );
}

#[tokio::test]
async fn invalid_protect_event_page_keeps_the_exact_controller_body() {
    for (events, expected_diagnostic) in [
        (
            serde_json::json!([{
                "id": "", "type": "motion", "start": 1900,
                "controller_extension": "x".repeat(700),
                "z_controller_field": "original-event-tail"
            }]),
            "invalid event id",
        ),
        (
            serde_json::json!([
                {"id": "event-3", "type": "motion", "start": 1900},
                {"id": "event-2", "type": "motion", "start": 1900},
                {"id": "event-1", "type": "motion", "start": 1900,
                 "controller_extension": "x".repeat(700),
                 "z_controller_field": "original-event-tail"}
            ]),
            "retry with a higher limit",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/auth/login"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("set-cookie", "TOKEN=protect-session; Path=/")
                    .set_body_json(serde_json::json!({})),
            )
            .mount(&server)
            .await;
        let body = events.to_string();
        Mock::given(method("GET"))
            .and(path("/proxy/protect/api/events"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
            .mount(&server)
            .await;

        let error = client_for(&server)
            .protect_events(1000, 2000, 2, None)
            .await
            .expect_err("invalid event page");
        let ApiError::DecodeResponse {
            response,
            diagnostic,
        } = error
        else {
            panic!("expected controller response, got {error:?}");
        };
        assert_eq!(response.as_str(), body);
        assert!(diagnostic.as_str().contains(expected_diagnostic));
    }
}

#[tokio::test]
async fn switch_port_report_reads_one_fixed_route_and_decodes_readings() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:01",
        ))
        .and(header("cookie", "TOKEN=session-1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([
                {"mac": "aa:bb:cc:dd:ee:02", "port_table": [{"port_idx": 9}]},
                {"mac": "aa:bb:cc:dd:ee:01", "type": "usw", "total_used_power": 3.5,
                 "port_table": [{"port_idx": 1, "sfp_rxpower": "-3.59", "poe_power": ""}]}
            ]))),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    // An upper-case MAC is canonicalized, and a row for another device is
    // never accepted as the answer.
    let report = client
        .switch_port_report("default", "AA:BB:CC:DD:EE:01")
        .await
        .expect("read")
        .expect("device present");
    assert_eq!(report.mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
    assert_eq!(report.total_used_power.value(), Some(3.5));
    assert_eq!(report.port_table.len(), 1);
    assert_eq!(report.port_table[0].sfp_rxpower.value(), Some(-3.59));
    assert_eq!(report.port_table[0].poe_power.value(), None);
}

#[tokio::test]
async fn switch_port_report_distinguishes_unknown_device_from_failure() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:01",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:02",
        ))
        .respond_with(ResponseTemplate::new(404).set_body_string("no such route"))
        .mount(&server)
        .await;

    let client = client_for(&server);
    assert!(
        client
            .switch_port_report("default", "aa:bb:cc:dd:ee:01")
            .await
            .expect("empty data is a successful answer")
            .is_none()
    );
    let error = client
        .switch_port_report("default", "aa:bb:cc:dd:ee:02")
        .await
        .expect_err("an unsupported route is an error");
    assert!(error.to_string().contains("no such route"), "{error}");
}

#[tokio::test]
async fn switch_port_report_refuses_a_malformed_mac_before_any_request() {
    let server = MockServer::start().await;
    // No mock is mounted: any request, including the login, would fail the
    // read with a different error than the validation message asserted below.
    let client = client_for(&server);
    for bad in [
        "",
        "aa:bb",
        "../../x",
        "aa:bb:cc:dd:ee:0g",
        "aabbccddee01",
        "aa:bb:cc:dd:ee:01/x",
    ] {
        let error = client
            .switch_port_report("default", bad)
            .await
            .expect_err("malformed mac");
        assert!(
            error.to_string().contains("six colon-separated"),
            "{bad}: {error}"
        );
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("recording")
            .is_empty()
    );
}

#[tokio::test]
async fn switch_port_report_reauthenticates_once_and_replays_its_own_request() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:01",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}}),
        ))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:01",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"mac": "aa:bb:cc:dd:ee:01", "port_table": [{"port_idx": 1}]}]),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let report = client_for(&server)
        .switch_port_report("default", "aa:bb:cc:dd:ee:01")
        .await
        .expect("read after one re-authentication")
        .expect("device present");
    assert_eq!(report.port_table.len(), 1);
}

#[tokio::test]
async fn switch_port_report_rejects_malformed_and_mismatched_replies() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .mount(&server)
        .await;
    // A port table that is not a list cannot be decoded.
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:01",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"mac": "aa:bb:cc:dd:ee:01", "port_table": "not a list"}]),
        )))
        .mount(&server)
        .await;
    // Rows that are present but belong to another device are a failure, not
    // the same outcome as an empty answer.
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:02",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"mac": "aa:bb:cc:dd:ee:99", "port_table": []}, {"port_table": []}]),
        )))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:03",
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"meta": {"rc": "ok"}})),
        )
        .mount(&server)
        .await;

    // The matching row is malformed while another device's row is valid: the
    // failure may carry the requested device's row but never the other's.
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/api/s/default/stat/device/aa:bb:cc:dd:ee:04",
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([
                {"mac": "aa:bb:cc:dd:ee:77", "port_table": []},
                {"mac": "aa:bb:cc:dd:ee:04", "port_table": "not a list"}
            ]))),
        )
        .mount(&server)
        .await;

    let client = client_for(&server);
    let error = client
        .switch_port_report("default", "aa:bb:cc:dd:ee:01")
        .await
        .expect_err("malformed port table");
    assert!(matches!(error, ApiError::DecodeResponse { .. }), "{error}");
    let error = client
        .switch_port_report("default", "aa:bb:cc:dd:ee:02")
        .await
        .expect_err("rows for another device");
    let text = error.to_string();
    assert!(
        text.contains("no record for the requested device"),
        "{text}"
    );
    assert!(
        !text.contains("ee:99"),
        "another device's record must not be returned: {text}"
    );
    let error = client
        .switch_port_report("default", "aa:bb:cc:dd:ee:04")
        .await
        .expect_err("malformed matching row");
    let text = error.to_string();
    assert!(matches!(error, ApiError::DecodeResponse { .. }), "{text}");
    // The record is withheld; only the decoder's diagnostic is reported.
    assert!(text.contains("withheld"), "{text}");
    assert!(
        !text.contains("ee:04") && !text.contains("ee:77"),
        "no device record may be returned: {text}"
    );
    // A reply with no data list is malformed, not an unknown device.
    let error = client
        .switch_port_report("default", "aa:bb:cc:dd:ee:03")
        .await
        .expect_err("no data list");
    assert!(error.to_string().contains("no data list"), "{error}");
}

async fn mount_login(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "TOKEN=session-1; Path=/")
                .set_body_json(serde_json::json!({})),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_vpn_snapshot_keeps_every_stored_property_and_a_matching_fingerprint() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    let record = serde_json::json!({
        "_id": "vpn-1", "name": "Branch", "purpose": "site-vpn", "vpn_type": "ipsec-vpn",
        "external_id": "0f1e2d3c-4b5a-4968-8778-695a4b3c2d11",
        "ipsec_dh_group": 14, "ipsec_ike_dh_group": 14,
        "x_ipsec_pre_shared_key": "synthetic-psk", "unmodeled_property": [1, 2]
    });
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/networkconf/vpn-1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([record]))),
        )
        .expect(2)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let (snapshot, fingerprint) = client
        .vpn_network_snapshot("default", "vpn-1")
        .await
        .expect("snapshot");
    assert_eq!(snapshot.purpose.as_deref(), Some("site-vpn"));
    assert_eq!(snapshot.vpn_type.as_deref(), Some("ipsec-vpn"));
    assert_eq!(
        snapshot.external_id.as_deref(),
        Some("0f1e2d3c-4b5a-4968-8778-695a4b3c2d11")
    );
    assert_eq!(serde_json::Value::Object(snapshot.fields.clone()), record);
    // The debug form never carries the stored key.
    assert!(!format!("{snapshot:?}").contains("synthetic-psk"));
    let (_, again) = client
        .vpn_network_snapshot("default", "vpn-1")
        .await
        .expect("second snapshot");
    assert!(fingerprint.changed_properties(&again).is_empty());
}

#[tokio::test]
async fn a_vpn_snapshot_for_a_different_record_returns_the_controller_body() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/networkconf/vpn-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(
            &serde_json::json!([{"_id": "vpn-2", "purpose": "site-vpn"}]),
        )))
        .mount(&server)
        .await;
    let error = client_for(&server)
        .vpn_network_snapshot("default", "vpn-1")
        .await
        .expect_err("id mismatch");
    assert!(error.to_string().contains("vpn-2"), "{error}");
}

#[tokio::test]
async fn a_vpn_update_sends_exactly_the_given_fields_once() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    let fields = serde_json::json!({"ipsec_ike_dh_group": 19, "x_ipsec_pre_shared_key": "new"});
    Mock::given(method("PUT"))
        .and(path("/proxy/network/api/s/default/rest/networkconf/vpn-1"))
        .and(body_json(&fields))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    let error = client_for(&server)
        .update_vpn_network("default", "vpn-1", fields.as_object().expect("object"))
        .await
        .expect_err("surfaced rather than resent");
    assert!(
        matches!(error, ApiError::Status { status: 401, .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_vpn_update_refuses_empty_and_identity_fields_without_a_request() {
    let server = MockServer::start().await;
    let client = client_for(&server);
    for fields in [
        serde_json::json!({}),
        serde_json::json!({"name": "x", "_id": "other"}),
        serde_json::json!({"site_id": "other"}),
        serde_json::json!({"vpn_type": "openvpn-server"}),
    ] {
        let error = client
            .update_vpn_network("default", "vpn-1", fields.as_object().expect("object"))
            .await
            .expect_err("refused");
        assert!(matches!(error, ApiError::Config(_)), "{error:?}");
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
async fn a_vpn_create_refuses_identity_fields_and_a_missing_kind_without_a_request() {
    let server = MockServer::start().await;
    let client = client_for(&server);
    for fields in [
        serde_json::json!({"purpose": "site-vpn"}),
        serde_json::json!({"vpn_type": "ipsec-vpn"}),
        serde_json::json!({"purpose": "site-vpn", "vpn_type": 1}),
        serde_json::json!({"purpose": "site-vpn", "vpn_type": "ipsec-vpn", "_id": "x"}),
        serde_json::json!({"purpose": "site-vpn", "vpn_type": "ipsec-vpn", "site_id": "x"}),
    ] {
        let error = client
            .create_vpn_network("default", fields.as_object().expect("object"))
            .await
            .expect_err("refused");
        assert!(matches!(error, ApiError::Config(_)), "{error:?}");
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
async fn a_vpn_create_posts_exactly_the_given_fields_once() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    let fields =
        serde_json::json!({"name": "Branch", "purpose": "site-vpn", "vpn_type": "ipsec-vpn"});
    Mock::given(method("POST"))
        .and(path("/proxy/network/api/s/default/rest/networkconf"))
        .and(body_json(&fields))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    let error = client_for(&server)
        .create_vpn_network("default", fields.as_object().expect("object"))
        .await
        .expect_err("surfaced rather than resent");
    assert!(
        matches!(error, ApiError::Status { status: 401, .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_vpn_lookup_reports_a_missing_record_as_none() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/networkconf/vpn-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_envelope(&serde_json::json!([]))))
        .mount(&server)
        .await;
    let client = client_for(&server);
    assert!(
        client
            .vpn_network_lookup("default", "vpn-1")
            .await
            .expect("lookup")
            .is_none()
    );
    // The snapshot of the same answer is still an error.
    client
        .vpn_network_snapshot("default", "vpn-1")
        .await
        .expect_err("no row");
}

#[tokio::test]
async fn a_vpn_lookup_without_a_data_list_is_not_an_absence() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/networkconf/vpn-1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"meta": {"rc": "ok"}})),
        )
        .mount(&server)
        .await;
    let error = client_for(&server)
        .vpn_network_lookup("default", "vpn-1")
        .await
        .expect_err("no evidence the record is gone");
    assert!(error.to_string().contains("no data list"), "{error}");
}

#[tokio::test]
async fn wireguard_users_accept_a_list_or_a_data_envelope_and_report_anything_else() {
    for (body, expected) in [
        (serde_json::json!([{"_id": "u1"}]), Ok(1)),
        (
            ok_envelope(&serde_json::json!([{"_id": "u1"}, {"_id": "u2"}])),
            Ok(2),
        ),
        (serde_json::json!({"meta": {"rc": "ok"}}), Err("not a list")),
        (serde_json::json!("users"), Err("not a list")),
        // A rejection envelope with an empty list is an error, not zero peers.
        (
            serde_json::json!({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}),
            Err("api.err.NoPermission"),
        ),
    ] {
        let server = MockServer::start().await;
        mount_login(&server).await;
        Mock::given(method("GET"))
            .and(path(
                "/proxy/network/v2/api/site/default/wireguard/srv-1/users",
            ))
            .and(query_param("networkId", "srv-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .expect(1)
            .mount(&server)
            .await;
        let result = client_for(&server)
            .wireguard_users("default", "srv-1")
            .await;
        match expected {
            Ok(count) => assert_eq!(result.expect("users").len(), count, "{body}"),
            Err(text) => {
                let error = result.expect_err("refused");
                assert!(error.to_string().contains(text), "{error}");
            }
        }
    }
}

#[tokio::test]
async fn an_expired_session_on_the_wireguard_user_read_is_refreshed() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/v2/api/site/default/wireguard/srv-1/users",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "meta": {"rc": "error", "msg": "api.err.LoginRequired"}, "data": []
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/v2/api/site/default/wireguard/srv-1/users",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([{"_id": "u1"}])))
        .mount(&server)
        .await;
    let users = client_for(&server)
        .wireguard_users("default", "srv-1")
        .await
        .expect("users after a refreshed session");
    assert_eq!(users.len(), 1);
}

#[tokio::test]
async fn a_traffic_route_inventory_needs_an_explicit_data_list() {
    for (body, expected) in [
        (ok_envelope(&serde_json::json!([])), Ok(0)),
        (
            ok_envelope(&serde_json::json!([{"_id": "r1", "network_id": "n1"}])),
            Ok(1),
        ),
        (
            serde_json::json!({"meta": {"rc": "ok"}}),
            Err("no data list"),
        ),
    ] {
        let server = MockServer::start().await;
        mount_login(&server).await;
        Mock::given(method("GET"))
            .and(path("/proxy/network/api/s/default/rest/trafficroute"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .mount(&server)
            .await;
        let result = client_for(&server).traffic_route_inventory("default").await;
        match expected {
            Ok(count) => assert_eq!(result.expect("routes").len(), count, "{body}"),
            Err(text) => {
                let error = result.expect_err("no inventory");
                assert!(error.to_string().contains(text), "{error}");
            }
        }
    }
}
