//! Independent transports with operator-configured authority.

use std::{env, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use rmcp::{
    RoleServer, ServiceExt,
    service::{RxJsonRpcMessage, TxJsonRpcMessage},
    transport::{
        Transport,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        },
    },
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use unifi_mcp::UnifiMcp;

use crate::auth::GatewayBearers;

/// Settings shared by stdio and independent HTTP.
#[derive(Debug)]
pub struct PortableSettings {
    pub max_body_bytes: usize,
    pub max_concurrent_requests: usize,
    pub request_timeout: Duration,
    pub event_scan_rows: usize,
    pub max_response_bytes: usize,
    pub log_level: String,
}

impl PortableSettings {
    /// Read independent transport settings without any gateway credentials.
    ///
    /// # Errors
    /// Rejects malformed values and limits below one.
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            max_body_bytes: number("UNIFI_MCP_MAX_BODY_BYTES", 1024 * 1024)?,
            max_concurrent_requests: number("UNIFI_MCP_MAX_CONCURRENT_REQUESTS", 32_u32)? as usize,
            request_timeout: Duration::from_secs(u64::from(number(
                "UNIFI_MCP_REQUEST_TIMEOUT_SECONDS",
                30_u32,
            )?)),
            event_scan_rows: number(
                "UNIFI_MCP_EVENT_SCAN_ROWS",
                unifi_mcp::DEFAULT_EVENT_SCAN_ROWS,
            )?,
            max_response_bytes: max_response_bytes_from_env()?,
            log_level: value("UNIFI_MCP_LOG_LEVEL", "info")?,
        })
    }

    #[must_use]
    pub fn apply(&self, handler: UnifiMcp) -> UnifiMcp {
        unifi_api::set_max_response_bytes(self.max_response_bytes);
        handler
            .with_local_transport()
            .with_request_limits(self.max_concurrent_requests, self.request_timeout)
            .with_event_scan_rows(self.event_scan_rows)
    }
}

/// Read the largest controller answer this process may hold in memory.
///
/// # Errors
/// Rejects a malformed value and a limit below one.
pub fn max_response_bytes_from_env() -> Result<usize> {
    number(
        "UNIFI_MCP_MAX_RESPONSE_BYTES",
        unifi_api::DEFAULT_MAX_RESPONSE_BYTES,
    )
}

fn value(name: &'static str, default: &str) -> Result<String> {
    match env::var(name) {
        Ok(value) => Ok(value),
        Err(env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(env::VarError::NotUnicode(_)) => bail!("{name} must be valid Unicode"),
    }
}

/// A positive number.
fn number<T>(name: &'static str, default: T) -> Result<T>
where
    T: Copy + std::fmt::Display + std::str::FromStr + PartialOrd + From<u8>,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let parsed = value(name, &default.to_string())?
        .parse::<T>()
        .with_context(|| format!("{name} must be an unsigned integer"))?;
    ensure!(parsed >= T::from(1), "{name} must be at least 1");
    Ok(parsed)
}

/// Direct HTTP uses a dedicated rotating bearer, never a controller API key.
#[derive(Clone)]
pub struct DirectHttpSettings {
    pub host: String,
    pub port: u16,
    pub bearers: Arc<GatewayBearers>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
}

impl DirectHttpSettings {
    /// Read listener and direct client credentials from the operator environment.
    ///
    /// # Errors
    /// Rejects absent or malformed bearer credentials and invalid listener settings.
    pub fn from_env() -> Result<Self> {
        let current = secret("UNIFI_MCP_HTTP_BEARER_CURRENT")?
            .context("UNIFI_MCP_HTTP_BEARER_CURRENT is required for HTTP")?;
        let previous = secret("UNIFI_MCP_HTTP_BEARER_PREVIOUS")?;
        let host = value("UNIFI_MCP_HOST", "127.0.0.1")?;
        let port = number("UNIFI_MCP_PORT", 8000_u16)?;
        let default_hosts =
            format!("localhost,localhost:{port},127.0.0.1,127.0.0.1:{port},[::1],[::1]:{port}");
        Ok(Self {
            host,
            port,
            bearers: Arc::new(GatewayBearers::from_protected(current, previous)?),
            allowed_hosts: csv(&value("UNIFI_MCP_ALLOWED_HOSTS", &default_hosts)?),
            allowed_origins: csv(&value("UNIFI_MCP_ALLOWED_ORIGINS", "")?),
        })
    }
}

fn secret(name: &'static str) -> Result<Option<zeroize::Zeroizing<String>>> {
    match env::var(name) {
        Ok(value) => Ok(Some(zeroize::Zeroizing::new(value))),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => bail!("{name} must be valid Unicode"),
    }
}

fn csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Build a direct, authenticated HTTP endpoint using current MCP request metadata.
pub fn build_direct_router(
    settings: &PortableSettings,
    http: &DirectHttpSettings,
    handler: UnifiMcp,
    cancellation: &CancellationToken,
) -> Router {
    let handler = settings.apply(handler);
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_cancellation_token(cancellation.child_token())
            .with_allowed_hosts(http.allowed_hosts.clone())
            .with_allowed_origins(http.allowed_origins.clone())
            .with_legacy_session_mode(false)
            .with_stateless_protocol_metadata_required(true)
            .with_max_request_body_bytes(settings.max_body_bytes)
            .with_json_response(true),
    );
    Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(
            http.clone(),
            require_direct_client,
        ))
        .layer(ConcurrencyLimitLayer::new(settings.max_concurrent_requests))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            settings.request_timeout,
        ))
        .route(
            "/healthz",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({"status":"ok", "version":env!("CARGO_PKG_VERSION")}))
            }),
        )
}

async fn require_direct_client(
    State(auth): State<DirectHttpSettings>,
    request: Request,
    next: Next,
) -> Response {
    if let Err((status, reason)) = check_direct_client(&auth, request.headers()) {
        tracing::warn!(reason, "direct client refused");
        let mut response = (status, reason).into_response();
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        return response;
    }
    next.run(request).await
}

fn check_direct_client(
    auth: &DirectHttpSettings,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let host = text(header::HOST).unwrap_or_default();
    if !auth
        .allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
    {
        return Err((
            StatusCode::FORBIDDEN,
            format!("host {host:?} is not in UNIFI_MCP_ALLOWED_HOSTS"),
        ));
    }
    if headers.contains_key(header::ORIGIN) {
        let origin = text(header::ORIGIN).unwrap_or_default();
        if !auth.allowed_origins.iter().any(|allowed| allowed == origin) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("origin {origin:?} is not in UNIFI_MCP_ALLOWED_ORIGINS"),
            ));
        }
    }
    let unauthorized = |reason: &str| Err((StatusCode::UNAUTHORIZED, reason.to_owned()));
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return unauthorized("the request needs exactly one Authorization header");
    }
    match text(header::AUTHORIZATION).and_then(|value| value.strip_prefix("Bearer ")) {
        None => unauthorized("the Authorization header is not a bearer credential"),
        Some(bearer) if !auth.bearers.accepts(bearer.as_bytes()) => {
            unauthorized("the bearer is not an accepted key")
        }
        Some(_) => Ok(()),
    }
}

/// Newline JSON transport that closes on malformed or oversized input.
/// Partial input survives cancellation of `receive`.
struct BoundedStdio<R: AsyncRead, W> {
    reader: BufReader<R>,
    pending: Vec<u8>,
    writer: Arc<Mutex<W>>,
    limit: usize,
}

impl<R, W> Transport<RoleServer> for BoundedStdio<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send + 'static,
{
    type Error = std::io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = std::io::Result<()>> + Send + 'static {
        let writer = Arc::clone(&self.writer);
        async move {
            let mut bytes = serde_json::to_vec(&item)?;
            bytes.push(b'\n');
            let mut writer = writer.lock().await;
            writer.write_all(&bytes).await?;
            writer.flush().await
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        loop {
            let available = match self.reader.fill_buf().await {
                Ok(bytes) if !bytes.is_empty() => bytes,
                Ok(_) => return None,
                Err(error) => {
                    tracing::warn!(%error, "stdio read failed; closing transport");
                    return None;
                }
            };
            let newline = available.iter().position(|byte| *byte == b'\n');
            let count = newline.map_or(available.len(), |index| index + 1);
            if self.pending.len() + count > self.limit {
                tracing::warn!(
                    limit = self.limit,
                    "stdio message is larger than UNIFI_MCP_MAX_BODY_BYTES; closing transport"
                );
                return None;
            }
            self.pending.extend_from_slice(&available[..count]);
            self.reader.consume(count);
            if newline.is_some() {
                let message = serde_json::from_slice(&self.pending);
                self.pending.clear();
                return message
                    .inspect_err(|error| {
                        tracing::warn!(%error, "invalid stdio message; closing transport");
                    })
                    .ok();
            }
        }
    }

    async fn close(&mut self) -> std::io::Result<()> {
        self.writer.lock().await.shutdown().await
    }
}

/// Serve newline-delimited MCP on a bounded byte stream (stdin/stdout in the binary).
///
/// # Errors
/// Reports startup or service failures.
pub async fn serve_stdio<R, W>(
    settings: &PortableSettings,
    handler: UnifiMcp,
    reader: R,
    writer: W,
    cancellation: CancellationToken,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let transport = BoundedStdio {
        reader: BufReader::new(reader),
        pending: Vec::new(),
        writer: Arc::new(Mutex::new(writer)),
        limit: settings.max_body_bytes,
    };
    let running = settings
        .apply(handler)
        .serve_with_ct(transport, cancellation)
        .await
        .context("stdio MCP startup failed")?;
    running.waiting().await.context("stdio MCP task failed")?;
    Ok(())
}
