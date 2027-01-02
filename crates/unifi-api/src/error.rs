use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use thiserror::Error;

/// An upstream-derived message, kept complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedMessage(String);

impl BoundedMessage {
    #[must_use]
    pub fn new(raw: &str) -> Self {
        Self(raw.to_owned())
    }

    /// Preserve an accepted controller body. Non-UTF-8 bodies are encoded so
    /// their original bytes remain available to the caller.
    #[must_use]
    pub fn from_controller_bytes(bytes: &[u8]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(text) => Self(text.to_owned()),
            Err(_) => Self(format!(
                "non-UTF-8 controller response (base64): {}",
                STANDARD.encode(bytes)
            )),
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for BoundedMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<&str> for BoundedMessage {
    fn from(raw: &str) -> Self {
        Self::new(raw)
    }
}

impl From<String> for BoundedMessage {
    fn from(raw: String) -> Self {
        Self(raw)
    }
}

/// Pair a decoder failure with the controller's response body.
pub(crate) fn decode_failure(error: &impl std::fmt::Display, bytes: &[u8]) -> ApiError {
    ApiError::DecodeResponse {
        response: BoundedMessage::from_controller_bytes(bytes),
        diagnostic: BoundedMessage::new(&error.to_string()),
    }
}

/// A failure talking to a controller. Upstream-derived detail always travels
/// as a [`BoundedMessage`] with the complete response text.
#[derive(Debug, Clone, Error)]
pub enum ApiError {
    /// Locally produced configuration diagnostics; carries no upstream data.
    #[error("invalid controller configuration: {0}")]
    Config(String),
    /// The controller answered with a non-success status. `message` is
    /// the original response text.
    #[error("controller returned HTTP {status}: {message}")]
    Status {
        status: u16,
        message: BoundedMessage,
    },
    /// The controller rate limited the request and the client did not (or
    /// must not) retry it.
    #[error("controller returned HTTP 429{retry_suffix}: {message}", retry_suffix = retry_suffix(*retry_after))]
    RateLimited {
        retry_after: Option<Duration>,
        message: BoundedMessage,
    },
    /// The legacy controller API accepted the transport but rejected the
    /// operation with one of its `api.err.*` codes. `code` is the upstream
    /// token when present; `message` is the upstream response body.
    #[error("{status_prefix}{message}", status_prefix = rejection_status_prefix(*status))]
    Rejected {
        status: Option<u16>,
        code: BoundedMessage,
        message: BoundedMessage,
    },
    /// The approval for this call ended before this request was sent.
    #[error("the approval ended, so this request was not sent to UniFi")]
    ApprovalEnded,
    #[error("transport failure: {0}")]
    Transport(BoundedMessage),
    /// A read could not refresh its session, or neither sign-in address
    /// worked. Both original upstream failures remain available.
    #[error("original request: {original}; session refresh: {refresh}")]
    SessionRefresh {
        original: Box<ApiError>,
        refresh: Box<ApiError>,
    },
    /// A successful response was not syntactically valid JSON. The
    /// controller body remains available with the parser's message, which
    /// names the line and column.
    #[error("invalid JSON from {endpoint}: {reason}{response_suffix}", response_suffix = controller_response_suffix(response.as_ref()))]
    InvalidJson {
        endpoint: &'static str,
        reason: String,
        response: Option<BoundedMessage>,
    },
    /// Valid JSON did not match the endpoint's typed wire contract. The path
    /// identifies the mismatch and the controller body accompanies it
    /// when the mismatch happened during wire decoding.
    #[error("response from {endpoint} did not match its schema{response_suffix} at {path}", response_suffix = controller_response_suffix(response.as_ref()))]
    SchemaMismatch {
        endpoint: &'static str,
        path: BoundedMessage,
        response: Option<BoundedMessage>,
    },
    #[error("response decoding failed: {0}")]
    Decode(BoundedMessage),
    /// A decoded response failed a typed contract. Keep the complete body
    /// separately so a parser diagnostic cannot displace controller content.
    #[error("controller response: {response}; decode error: {diagnostic}")]
    DecodeResponse {
        response: BoundedMessage,
        diagnostic: BoundedMessage,
    },
}

impl ApiError {
    /// Name the success status of a body that is not JSON, so that an empty
    /// 200 and a 204 can be told apart.
    pub(crate) fn with_http_status(self, status: u16) -> Self {
        match self {
            Self::InvalidJson {
                endpoint,
                reason,
                response,
            } => Self::InvalidJson {
                endpoint,
                reason: format!("HTTP {status}: {reason}"),
                response,
            },
            other => other,
        }
    }

    pub(crate) fn with_refresh_failure(self, refresh: Self) -> Self {
        Self::SessionRefresh {
            original: Box::new(self),
            refresh: Box::new(refresh),
        }
    }

    /// Retain the controller body when a decoded value fails a typed
    /// response invariant after JSON parsing has succeeded.
    pub(crate) fn with_controller_response(self, bytes: &[u8]) -> Self {
        match self {
            Self::SchemaMismatch { endpoint, path, .. } => Self::SchemaMismatch {
                endpoint,
                path,
                response: Some(BoundedMessage::from_controller_bytes(bytes)),
            },
            Self::Decode(diagnostic) => Self::DecodeResponse {
                response: BoundedMessage::from_controller_bytes(bytes),
                diagnostic,
            },
            other => other,
        }
    }
}

fn retry_suffix(retry_after: Option<Duration>) -> String {
    retry_after.map_or_else(String::new, |delay| {
        format!(" (retry after {} seconds)", delay.as_secs())
    })
}

fn controller_response_suffix(response: Option<&BoundedMessage>) -> String {
    response.map_or_else(String::new, |body| format!("; controller response: {body}"))
}

fn rejection_status_prefix(status: Option<u16>) -> String {
    status.map_or_else(String::new, |status| {
        format!("controller rejected HTTP {status}: ")
    })
}

#[cfg(test)]
mod tests {
    use super::BoundedMessage;

    #[test]
    fn control_characters_are_preserved() {
        assert_eq!(BoundedMessage::new("a\u{7}b\r\nc").as_str(), "a\u{7}b\r\nc");
    }
}
