//! Crate-private HTTP plumbing shared by both controller clients:
//! body reads, transport failures, segment-encoded URL assembly, and `Retry-After` extraction.

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use reqwest::{Method, RequestBuilder, Response, header::RETRY_AFTER};
use tokio::time::Instant;
use url::Url;

use crate::{ApiError, BoundedMessage};

/// The default for the largest controller answer held in memory.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

static MAX_RESPONSE_BYTES: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_RESPONSE_BYTES);

/// Set the largest controller answer every client of this process holds in
/// memory.
pub fn set_max_response_bytes(bytes: usize) {
    MAX_RESPONSE_BYTES.store(bytes, Ordering::Relaxed);
}

/// The largest controller answer held in memory.
#[must_use]
pub fn max_response_bytes() -> usize {
    MAX_RESPONSE_BYTES.load(Ordering::Relaxed)
}

/// Says whether a changing request may still be sent.
pub type SubmissionGuard = Arc<dyn Fn() -> bool + Send + Sync>;

tokio::task_local! {
    static SUBMISSION_GUARD: SubmissionGuard;
    static DEADLINE: Instant;
}

/// Run `future` and check `guard` immediately before each changing request it
/// sends. Reads and sign-in are not checked, and a request already sent cannot
/// be withdrawn.
pub async fn with_submission_guard<F: Future>(guard: SubmissionGuard, future: F) -> F::Output {
    SUBMISSION_GUARD.scope(guard, future).await
}

/// Run `future`, which the caller stops at `deadline`. A rate-limited read
/// whose `Retry-After` ends later returns the controller's answer at once
/// instead of sleeping until it is stopped.
pub async fn with_deadline<F: Future>(deadline: Instant, future: F) -> F::Output {
    DEADLINE.scope(deadline, future).await
}

/// Whether waiting `delay` for one retry ends within the controller timeout
/// and before the caller's deadline.
pub(crate) fn retry_fits(delay: Duration, timeout: Duration) -> bool {
    delay <= timeout
        && DEADLINE
            .try_with(|deadline| Instant::now() + delay < *deadline)
            .unwrap_or(true)
}

pub(crate) async fn send(request: RequestBuilder) -> Result<Response, ApiError> {
    let (client, request) = request.build_split();
    let request = request.map_err(|error| transport_failure(&error))?;
    if request.method() != Method::GET
        && SUBMISSION_GUARD.try_with(|guard| !guard()).unwrap_or(false)
    {
        return Err(ApiError::ApprovalEnded);
    }
    client
        .execute(request)
        .await
        .map_err(|error| transport_failure(&error))
}

/// A transport failure with every cause below it: `reqwest` itself prints only
/// "error sending request", not the refused connection or rejected certificate.
pub(crate) fn transport_failure(error: &reqwest::Error) -> ApiError {
    let mut message = error.to_string();
    let mut cause = std::error::Error::source(error);
    while let Some(next) = cause {
        message.push_str(": ");
        message.push_str(&next.to_string());
        cause = next.source();
    }
    tracing::warn!(error = %message, "controller request failed");
    ApiError::Transport(BoundedMessage::new(&message))
}

/// The whole body. A rejection is logged here with its status and body, because
/// every client reads it here. When its body breaks off, the error still carries
/// the status the controller had already sent.
pub(crate) async fn read_body(response: Response) -> Result<Vec<u8>, ApiError> {
    let status = response.status();
    let body = collect_body(response).await.map_err(|cause| {
        if status.is_success() {
            cause
        } else {
            ApiError::Status {
                status: status.as_u16(),
                message: BoundedMessage::new(&format!("the error body could not be read: {cause}")),
            }
        }
    })?;
    if !status.is_success() {
        tracing::warn!(
            status = status.as_u16(),
            body = %String::from_utf8_lossy(&body),
            "controller rejected a request"
        );
    }
    Ok(body)
}

async fn collect_body(mut response: Response) -> Result<Vec<u8>, ApiError> {
    let limit = max_response_bytes();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| transport_failure(&error))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > limit {
            let message = format!(
                "the answer from {} is larger than the {limit} bytes UNIFI_MCP_MAX_RESPONSE_BYTES allows, so it was not read to its end; ask for fewer rows or raise the setting",
                response.url()
            );
            tracing::warn!(error = %message, "controller answer not read to its end");
            return Err(ApiError::Transport(message.into()));
        }
    }
    Ok(body)
}

/// Retain the body of a rate-limit response along with its retry timing.
pub(crate) async fn rate_limited(response: Response) -> Result<ApiError, ApiError> {
    let retry_after = retry_after(&response);
    let message = match read_body(response).await {
        Ok(bytes) => BoundedMessage::from_controller_bytes(&bytes),
        // The body broke off; the status and the retry time already arrived.
        Err(ApiError::Status { message, .. }) => message,
        Err(error) => return Err(error),
    };
    Ok(ApiError::RateLimited {
        retry_after,
        message,
    })
}

/// Assemble a request URL from percent-encoded path segments. A segment that
/// is empty or a dot segment is rejected outright: those are never valid
/// controller identifiers and would otherwise be interpreted structurally by
/// the server. An identifier containing URL syntax stays one literal segment.
pub(crate) fn build_url(
    base: &Url,
    segments: &[&str],
    query: &[(&str, String)],
) -> Result<Url, ApiError> {
    let mut url = base.clone();
    {
        let mut parts = url
            .path_segments_mut()
            .map_err(|()| ApiError::Config("base URL cannot carry API paths".to_owned()))?;
        parts.pop_if_empty();
        for segment in segments {
            if segment.is_empty() || *segment == "." || *segment == ".." {
                return Err(ApiError::Config(format!(
                    "invalid path segment {segment:?}"
                )));
            }
            parts.push(segment);
        }
    }
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (name, value) in query {
            pairs.append_pair(name, value);
        }
        drop(pairs);
    }
    Ok(url)
}

/// `Retry-After` as a number of seconds or as an HTTP date. A date that has
/// already passed means no wait.
pub(crate) fn retry_after(response: &Response) -> Option<Duration> {
    let value = response.headers().get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(SystemTime::now()).unwrap_or_default())
}
