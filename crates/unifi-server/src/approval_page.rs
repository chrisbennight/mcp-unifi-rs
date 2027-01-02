//! Human approval page served at `/approval` behind the operator's sign-in
//! proxy.
//!
//! Every route requires all of: a request from a trusted proxy socket address,
//! the approval host, the separate proxy bearer, and a verified Authentik
//! username that is an approver. Decisions also require the
//! approval origin and the approver's anti-forgery (CSRF) token.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use unifi_mcp::approval::{ApprovalService, ApprovalView, Decision};
use zeroize::Zeroizing;

use crate::config::ApprovalSettings;

const CSRF_HEADER: &str = "x-csrf-token";
const USERNAME_HEADER: &str = "x-authentik-username";
const CSRF_TOKEN_BYTES: usize = 32;
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/// State for the approval routes.
pub struct ApprovalSite {
    service: Arc<ApprovalService>,
    proxy_bearer: Zeroizing<Vec<u8>>,
    trusted_proxy_ips: Vec<IpAddr>,
    origin: String,
    host: String,
    /// One random anti-forgery token per configured approver, made at
    /// startup.
    csrf_tokens: HashMap<String, Zeroizing<String>>,
    permits: Arc<Semaphore>,
    request_timeout: Duration,
    max_duration: Duration,
}

#[derive(Clone)]
struct Approver(String);

impl ApprovalSite {
    /// # Errors
    ///
    /// Fails when the operating system cannot supply random bytes for the
    /// anti-forgery tokens.
    pub fn new(
        service: Arc<ApprovalService>,
        settings: &ApprovalSettings,
        max_concurrent_requests: usize,
        request_timeout: Duration,
    ) -> Result<Arc<Self>, getrandom::Error> {
        let mut csrf_tokens = HashMap::with_capacity(settings.approver_users.len());
        for user in &settings.approver_users {
            let mut bytes = Zeroizing::new([0_u8; CSRF_TOKEN_BYTES]);
            getrandom::fill(bytes.as_mut())?;
            csrf_tokens.insert(
                user.clone(),
                Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())),
            );
        }
        let host = match settings.public_url.port() {
            Some(port) => format!(
                "{}:{port}",
                settings.public_url.host_str().unwrap_or_default()
            ),
            None => settings
                .public_url
                .host_str()
                .unwrap_or_default()
                .to_owned(),
        }
        .to_ascii_lowercase();
        Ok(Arc::new(Self {
            service,
            proxy_bearer: Zeroizing::new(settings.proxy_bearer.as_bytes().to_vec()),
            trusted_proxy_ips: settings.trusted_proxy_ips.clone(),
            origin: settings.public_url.origin().ascii_serialization(),
            host,
            csrf_tokens,
            permits: Arc::new(Semaphore::new(max_concurrent_requests)),
            request_timeout,
            max_duration: settings.max_duration,
        }))
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/approval", get(page))
            .route("/approval/app.js", get(script))
            .route("/approval/app.css", get(styles))
            .route("/approval/api", get(snapshot))
            .route("/approval/api/requests/{id}", post(decide))
            .layer(middleware::from_fn_with_state(
                Arc::clone(self),
                authenticate,
            ))
            .with_state(Arc::clone(self))
    }

    /// The signed-in approver, or why the request was refused.
    fn approver(&self, request: &Request) -> Result<Approver, String> {
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .ok_or("The sender address is unknown")?
            .0
            .ip()
            .to_canonical();
        if !self.trusted_proxy_ips.contains(&peer) {
            return Err(format!("{peer} is not a trusted sign-in proxy"));
        }
        let headers = request.headers();
        let host = single_header(headers, header::HOST.as_str())
            .ok_or("The request needs exactly one Host header")?
            .to_ascii_lowercase();
        if host != self.host {
            return Err(format!("{host} is not the approval host"));
        }
        let mut authorization = headers.get_all(header::AUTHORIZATION).iter();
        let bearer = authorization
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if authorization.next().is_some()
            || !bearer.is_some_and(|bearer| {
                bool::from(bearer.as_bytes().ct_eq(self.proxy_bearer.as_slice()))
            })
        {
            return Err("The sign-in proxy did not send its own credential".into());
        }
        let user = single_header(headers, USERNAME_HEADER)
            .ok_or("The sign-in proxy did not name exactly one user")?;
        if !self.csrf_tokens.contains_key(user) {
            return Err(format!("{user} is not an approver"));
        }
        Ok(Approver(user.to_owned()))
    }

    fn csrf_token(&self, user: &str) -> String {
        self.csrf_tokens
            .get(user)
            .map(|token| token.as_str().to_owned())
            .unwrap_or_default()
    }

    fn check_decision_request(&self, headers: &HeaderMap, user: &str) -> Result<(), &'static str> {
        if single_header(headers, header::ORIGIN.as_str()) != Some(self.origin.as_str()) {
            return Err("The request did not come from the approval page");
        }
        let valid = single_header(headers, CSRF_HEADER)
            .zip(self.csrf_tokens.get(user))
            .is_some_and(|(sent, expected)| bool::from(sent.as_bytes().ct_eq(expected.as_bytes())));
        if !valid {
            return Err("The page is out of date; refresh the approval page before deciding");
        }
        Ok(())
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

async fn authenticate(
    State(site): State<Arc<ApprovalSite>>,
    mut request: Request,
    next: Next,
) -> Response {
    let mut response = match site.approver(&request) {
        Ok(approver) => {
            if let Ok(_permit) = Arc::clone(&site.permits).try_acquire_owned() {
                request.extensions_mut().insert(approver);
                tokio::time::timeout(site.request_timeout, next.run(request))
                    .await
                    .unwrap_or_else(|_| {
                        let reason = "The request exceeded UNIFI_MCP_REQUEST_TIMEOUT_SECONDS";
                        tracing::warn!(reason, "approval page request failed");
                        refusal(StatusCode::REQUEST_TIMEOUT, reason)
                    })
            } else {
                let reason = "All UNIFI_MCP_MAX_CONCURRENT_REQUESTS request slots are in use; \
                              refresh in a moment";
                tracing::warn!(reason, "approval page request failed");
                refusal(StatusCode::SERVICE_UNAVAILABLE, reason)
            }
        }
        Err(reason) => {
            tracing::warn!(reason, "approval page request refused");
            refusal(StatusCode::FORBIDDEN, &reason)
        }
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn refusal(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], Body::from(body)).into_response()
}

async fn page() -> Response {
    asset(
        "text/html; charset=utf-8",
        include_str!("approval_page/index.html"),
    )
}

async fn script() -> Response {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("approval_page/app.js"),
    )
}

async fn styles() -> Response {
    asset(
        "text/css; charset=utf-8",
        include_str!("approval_page/app.css"),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    approver: String,
    csrf: String,
    max_duration_seconds: u64,
    requests: Vec<ApprovalView>,
}

async fn snapshot(
    State(site): State<Arc<ApprovalSite>>,
    Extension(approver): Extension<Approver>,
) -> Response {
    Json(Snapshot {
        csrf: site.csrf_token(&approver.0),
        approver: approver.0,
        max_duration_seconds: site.max_duration.as_secs(),
        requests: site.service.store().views(),
    })
    .into_response()
}

#[derive(Deserialize)]
#[serde(
    tag = "decision",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum DecisionBody {
    Approve,
    Timed { duration_seconds: u64 },
    Deny,
    Revoke,
}

async fn decide(
    State(site): State<Arc<ApprovalSite>>,
    Extension(approver): Extension<Approver>,
    Path(request_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<DecisionBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(reason) = site.check_decision_request(&headers, &approver.0) {
        return refusal(StatusCode::FORBIDDEN, reason);
    }
    let body = match body {
        Ok(Json(body)) => body,
        Err(error) => return refusal(error.status(), &error.body_text()),
    };
    let store = site.service.store();
    let decide = |decision| store.decide(&request_id, &approver.0, decision);
    let result = match body {
        DecisionBody::Approve => decide(Decision::Approve),
        DecisionBody::Timed { duration_seconds } => {
            decide(Decision::ApproveFor(Duration::from_secs(duration_seconds)))
        }
        DecisionBody::Deny => decide(Decision::Deny),
        DecisionBody::Revoke => store.revoke(&request_id),
    };
    match result {
        Ok(view) => {
            tracing::info!(
                event = "human_approval",
                kind = "decided",
                request_id = %view.request_id,
                tool = view.tool,
                state = ?view.state,
                mode = ?view.mode,
                remaining_seconds = view.remaining_seconds,
                approver = %approver.0,
                "human approval decided"
            );
            Json(view).into_response()
        }
        Err(error) => refusal(StatusCode::CONFLICT, &error.to_string()),
    }
}

#[cfg(test)]
mod tests;
