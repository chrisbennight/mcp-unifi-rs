use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm},
};
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

const MINIMUM_BEARER_BYTES: usize = 32;
/// The one caller name for every request that sends only the shared key.
const SHARED_KEY_CALLER: &str = "shared-key";
const CLOCK_SKEW_SECONDS: i64 = 30;

/// Current and optional previous gateway service credentials.
pub struct GatewayBearers {
    current: Zeroizing<String>,
    previous: Option<Zeroizing<String>>,
}

impl GatewayBearers {
    /// Construct a rotation set with minimum length.
    ///
    /// # Errors
    ///
    /// Returns an error for weak or whitespace-bearing values.
    pub fn new(current: String, previous: Option<String>) -> Result<Self, AuthConfigError> {
        Self::from_protected(Zeroizing::new(current), previous.map(Zeroizing::new))
    }

    /// Construct a rotation set from allocations protected during configuration loading.
    ///
    /// # Errors
    ///
    /// Returns an error for weak or whitespace-bearing values.
    pub fn from_protected(
        current: Zeroizing<String>,
        previous: Option<Zeroizing<String>>,
    ) -> Result<Self, AuthConfigError> {
        validate_bearer(&current)?;
        if let Some(previous) = previous.as_deref() {
            validate_bearer(previous)?;
        }
        Ok(Self { current, previous })
    }

    pub(crate) fn accepts(&self, supplied: &[u8]) -> bool {
        let current = constant_time_equal(supplied, self.current.as_bytes());
        let previous = self.previous.as_ref().map_or(Choice::from(0), |value| {
            constant_time_equal(supplied, value.as_bytes())
        });
        bool::from(current | previous)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthConfigError {
    #[error("gateway bearer must contain at least 32 bytes and no whitespace")]
    InvalidBearer,
    #[error("identity JWKS URL must use HTTPS or loopback/private HTTP")]
    UnsafeJwksUrl,
    #[error("identity issuer, actor, and timing bounds must be valid")]
    InvalidIdentitySettings,
    #[error("failed to construct the identity verification client: {0}")]
    IdentityClient(String),
    #[error("the approval page could not get random bytes: {0}")]
    ApprovalEntropy(getrandom::Error),
}

fn validate_bearer(value: &str) -> Result<(), AuthConfigError> {
    if value.len() < MINIMUM_BEARER_BYTES || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(AuthConfigError::InvalidBearer);
    }
    Ok(())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> Choice {
    if left.len() != right.len() {
        return Choice::from(0);
    }
    left.ct_eq(right)
}

#[derive(Debug, Clone)]
pub struct IdentityVerifierSettings {
    pub jwks_url: Url,
    pub issuer: String,
    pub actor: String,
    pub audience: String,
    pub request_timeout: Duration,
}

/// Fetches a key set over a redirect-free client.
struct KeyFetcher {
    url: Url,
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct ActorClaim {
    sub: String,
    /// Earlier actor. Only logged, so any shape is accepted.
    #[serde(default)]
    act: serde_json::Value,
}

/// Verified caller identity propagated by the gateway; the type lives in
/// `unifi_mcp` so the tool layer can read it from request extensions.
pub use unifi_mcp::IdentityPrincipal;

/// Why a token was refused. The text never contains the token.
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("{0}")]
    Invalid(String),
    #[error("signing key {key_id} is not available: {cause}")]
    KeyUnavailable { key_id: String, cause: String },
}

impl IdentityVerifierSettings {
    /// Reject unsafe URLs, malformed trust anchors, and a zero timeout. Shared by the settings load (fail closed at startup)
    /// and verifier construction, so both enforce one definition.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe URLs, empty issuers, padded or invalid
    /// actors, or a zero timeout.
    pub fn validate(&self) -> Result<(), AuthConfigError> {
        validate_jwks_url(&self.jwks_url)?;
        if self.issuer.trim().is_empty()
            || self.actor.trim() != self.actor
            || self.actor.is_empty()
            || self.audience.trim() != self.audience
            || self.audience.is_empty()
            || self.audience.chars().any(char::is_control)
            || self.actor.chars().any(char::is_control)
            || self.request_timeout.is_zero()
        {
            return Err(AuthConfigError::InvalidIdentitySettings);
        }
        Ok(())
    }
}

impl KeyFetcher {
    fn new(settings: &IdentityVerifierSettings) -> Result<Self, AuthConfigError> {
        settings.validate()?;
        let client = reqwest::Client::builder()
            .timeout(settings.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|error| AuthConfigError::IdentityClient(error_chain(&error)))?;
        Ok(Self {
            url: settings.jwks_url.clone(),
            client,
        })
    }

    async fn fetch_keys(&self) -> Result<JwkSet, String> {
        let response = self
            .client
            .get(self.url.clone())
            .send()
            .await
            .map_err(|error| error_chain(&error))?;
        let status = response.status();
        let body = response.bytes().await.map_err(|error| {
            format!(
                "{} returned {status}, but its body could not be read: {}",
                self.url,
                error_chain(&error)
            )
        })?;
        if !status.is_success() {
            return Err(format!(
                "{} returned {status}: {}",
                self.url,
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body)
            .map_err(|error| format!("{} returned an unreadable key set: {error}", self.url))
    }
}

/// An error with every cause below it.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[derive(Debug, Deserialize)]
struct AuthentikClaims {
    sub: String,
    act: ActorClaim,
}

/// How the background task keeps the Authentik key set current.
#[derive(Debug, Clone, Copy)]
struct AuthentikRefresh {
    /// Time between scheduled refreshes after a successful fetch.
    interval: Duration,
    /// Minimum time between the previous fetch attempt and an early refresh
    /// requested because a token named an unknown key.
    early_refresh_spacing: Duration,
    /// First retry delay after a failed fetch; it doubles up to `interval`.
    first_retry: Duration,
    /// Age after which a fetched key set is no longer trusted, so a key that
    /// Authentik has removed stops working even while refreshes are failing.
    max_key_age: Duration,
}

impl Default for AuthentikRefresh {
    fn default() -> Self {
        Self {
            interval: Duration::from_mins(5),
            early_refresh_spacing: Duration::from_secs(30),
            first_retry: Duration::from_secs(1),
            // Two missed refreshes are tolerated; after that the path refuses.
            max_key_age: Duration::from_mins(15),
        }
    }
}

/// A request for an early key refresh, shared by verifiers and the refresh task.
#[derive(Default)]
struct EarlyRefresh {
    requested: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl EarlyRefresh {
    /// Ask once; further misses before the next fetch starts are coalesced.
    fn request(&self) {
        if !self
            .requested
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.notify.notify_one();
        }
    }
}

/// The last fetched key set and when it was fetched, with the error of the
/// newest fetch when that one failed.
#[derive(Default)]
struct FetchedKeys {
    set: Option<(Arc<JwkSet>, tokio::time::Instant)>,
    failure: Option<String>,
}

/// Verifies Authentik access tokens exchanged by Tyk for this server.
///
/// Requests never fetch keys. A background task loads the Authentik key set at
/// startup, retries with backoff while it is unavailable, refreshes it on a
/// fixed interval, and performs at most one early refresh per spacing period
/// when a token names an unknown key. Verification uses only the cached set,
/// stops trusting it once it is older than the maximum key age, and accepts
/// only RS256 signatures from RSA keys.
#[derive(Clone)]
pub struct AuthentikVerifier {
    settings: Arc<IdentityVerifierSettings>,
    keys: tokio::sync::watch::Receiver<FetchedKeys>,
    early_refresh: Arc<EarlyRefresh>,
    max_key_age: Duration,
}

impl AuthentikVerifier {
    /// Validate the settings and start the background key refresh task, which
    /// stops when `cancellation` fires or every verifier clone is dropped.
    /// Call from within a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe key URL, an empty issuer, an invalid
    /// actor or audience, or a client construction failure.
    pub fn start(
        settings: IdentityVerifierSettings,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<Self, AuthConfigError> {
        Self::start_with_refresh(settings, AuthentikRefresh::default(), cancellation)
    }

    fn start_with_refresh(
        settings: IdentityVerifierSettings,
        refresh: AuthentikRefresh,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<Self, AuthConfigError> {
        let fetcher = KeyFetcher::new(&settings)?;
        let (sender, keys) = tokio::sync::watch::channel(FetchedKeys::default());
        let early_refresh = Arc::new(EarlyRefresh::default());
        tokio::spawn(refresh_authentik_keys(
            fetcher,
            sender,
            Arc::clone(&early_refresh),
            refresh,
            cancellation,
        ));
        Ok(Self {
            settings: Arc::new(settings),
            keys,
            early_refresh,
            max_key_age: refresh.max_key_age,
        })
    }

    fn cached_key(&self, key_id: &str) -> Result<jsonwebtoken::jwk::Jwk, IdentityError> {
        let keys = self.keys.borrow();
        let cause = match &keys.set {
            Some((set, fetched_at)) if fetched_at.elapsed() <= self.max_key_age => {
                match set.find(key_id) {
                    Some(key) => return Ok(key.clone()),
                    None => "the issuer's key set does not contain it",
                }
            }
            Some(_) => "the cached key set is too old",
            None => "no key set has been fetched",
        };
        Err(IdentityError::KeyUnavailable {
            key_id: key_id.to_owned(),
            cause: match &keys.failure {
                Some(failure) => format!("{cause}; the last key fetch failed: {failure}"),
                None => cause.to_owned(),
            },
        })
    }

    fn verify(&self, token: &str) -> Result<IdentityPrincipal, IdentityError> {
        let invalid = |reason: String| Err(IdentityError::Invalid(reason));
        let header = match decode_header(token) {
            Ok(header) => header,
            Err(error) => {
                return invalid(format!(
                    "the bearer is not an accepted shared key and not a readable token: {error}"
                ));
            }
        };
        if header.alg != Algorithm::RS256 {
            return invalid(format!("token algorithm is {:?}, not RS256", header.alg));
        }
        let Some(key_id) = header.kid else {
            return invalid("the token names no signing key".into());
        };
        let key = self.cached_key(&key_id).inspect_err(|_| {
            // Misses are coalesced into one early refresh, and the refresh
            // task enforces the spacing; the request itself never fetches.
            self.early_refresh.request();
        })?;
        if !matches!(key.algorithm, AlgorithmParameters::RSA(_))
            || key
                .common
                .key_algorithm
                .is_some_and(|algorithm| algorithm != KeyAlgorithm::RS256)
        {
            return invalid(format!("signing key {key_id} is not an RS256 key"));
        }
        let decoding = match DecodingKey::from_jwk(&key) {
            Ok(decoding) => decoding,
            Err(error) => return invalid(format!("signing key {key_id} is unusable: {error}")),
        };
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.settings.issuer.as_str()]);
        validation.set_audience(&[self.settings.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW_SECONDS.unsigned_abs();
        let claims = match decode::<AuthentikClaims>(token, &decoding, &validation) {
            Ok(token) => token.claims,
            Err(error) => return invalid(format!("token check failed: {error}")),
        };
        if claims.sub.is_empty() {
            return invalid("the token subject is empty".into());
        }
        if claims.act.sub != self.settings.actor {
            return invalid(format!(
                "token actor is {}, not {}",
                claims.act.sub, self.settings.actor
            ));
        }
        Ok(IdentityPrincipal {
            issuer: self.settings.issuer.clone(),
            subject: claims.sub,
            program: claims.act.act["sub"].as_str().map(str::to_owned),
        })
    }
}

/// Keep the Authentik key set current. A failed fetch keeps the previous set
/// and retries with doubling delays; it never affects the static bearer path.
async fn refresh_authentik_keys(
    fetcher: KeyFetcher,
    keys: tokio::sync::watch::Sender<FetchedKeys>,
    early_refresh: Arc<EarlyRefresh>,
    refresh: AuthentikRefresh,
    cancellation: tokio_util::sync::CancellationToken,
) {
    let mut retry = refresh.first_retry;
    let mut loaded = false;
    loop {
        let attempted_at = tokio::time::Instant::now();
        early_refresh
            .requested
            .store(false, std::sync::atomic::Ordering::Release);
        let result = tokio::select! {
            () = cancellation.cancelled() => return,
            () = keys.closed() => return,
            result = fetcher.fetch_keys() => result,
        };
        // Misses recorded before or during this fetch are answered by it; a
        // key that is still missing is requested again by its next request.
        early_refresh
            .requested
            .store(false, std::sync::atomic::Ordering::Release);
        let wait = match result {
            Ok(set) => {
                keys.send_replace(FetchedKeys {
                    set: Some((Arc::new(set), tokio::time::Instant::now())),
                    failure: None,
                });
                if !loaded {
                    tracing::info!("Authentik key set loaded");
                }
                loaded = true;
                retry = refresh.first_retry;
                refresh.interval
            }
            Err(error) => {
                tracing::warn!(
                    error,
                    "Authentik key set is unavailable; retrying in the background"
                );
                keys.send_modify(|keys| keys.failure = Some(error));
                loaded = false;
                let wait = retry;
                retry = retry.saturating_mul(2).min(refresh.interval);
                wait
            }
        };
        let scheduled = tokio::time::Instant::now() + wait;
        loop {
            tokio::select! {
                () = cancellation.cancelled() => return,
                () = keys.closed() => return,
                () = tokio::time::sleep_until(scheduled) => break,
                () = early_refresh.notify.notified() => {
                    // A wake-up stored before the last fetch finished is
                    // stale: that fetch already answered it. While fetches
                    // fail, the backoff retry alone decides the next attempt.
                    if !loaded
                        || !early_refresh
                            .requested
                            .load(std::sync::atomic::Ordering::Acquire)
                    {
                        continue;
                    }
                    // An early refresh never delays a sooner scheduled retry.
                    let early = (attempted_at + refresh.early_refresh_spacing).min(scheduled);
                    tokio::select! {
                        () = cancellation.cancelled() => return,
                        () = keys.closed() => return,
                        () = tokio::time::sleep_until(early) => break,
                    }
                }
            }
        }
    }
}

fn validate_jwks_url(url: &Url) -> Result<(), AuthConfigError> {
    if url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https" || url.scheme() == "http" && is_private_host(url))
    {
        Ok(())
    } else {
        Err(AuthConfigError::UnsafeJwksUrl)
    }
}

fn is_private_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback() || address.is_private(),
        Some(url::Host::Ipv6(address)) => address.is_loopback() || address.is_unique_local(),
        Some(url::Host::Domain(domain)) => domain == "localhost" || !domain.contains('.'),
        None => false,
    }
}

#[derive(Clone)]
pub struct IngressAuth {
    bearers: Arc<GatewayBearers>,
    allowed_hosts: Arc<[String]>,
    allowed_origins: Arc<[String]>,
    authentik: Option<AuthentikVerifier>,
}

impl IngressAuth {
    #[must_use]
    pub fn new(
        bearers: Arc<GatewayBearers>,
        allowed_hosts: Vec<String>,
        allowed_origins: Vec<String>,
    ) -> Self {
        Self {
            bearers,
            allowed_hosts: allowed_hosts.into(),
            allowed_origins: allowed_origins.into(),
            authentik: None,
        }
    }

    /// Also accept Authentik access tokens that do not match a static bearer.
    #[must_use]
    pub fn with_authentik(mut self, authentik: Option<AuthentikVerifier>) -> Self {
        self.authentik = authentik;
        self
    }
}

#[derive(Serialize)]
struct AuthFailure {
    error: &'static str,
    reason: String,
}

pub async fn require_gateway(
    State(auth): State<IngressAuth>,
    mut request: Request,
    next: Next,
) -> Response {
    match authenticate(&auth, request.headers()) {
        Ok(principal) => {
            tracing::info!(
                user = principal.subject,
                program = principal.program,
                "gateway login accepted"
            );
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(reason) => {
            tracing::warn!(reason, "gateway login refused");
            (
                StatusCode::UNAUTHORIZED,
                Json(AuthFailure {
                    error: "gateway authentication required",
                    reason,
                }),
            )
                .into_response()
        }
    }
}

fn authenticate(
    auth: &IngressAuth,
    headers: &axum::http::HeaderMap,
) -> Result<IdentityPrincipal, String> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_ascii_lowercase)
        .ok_or("the Host header is missing or unreadable")?;
    if !auth.allowed_hosts.iter().any(|allowed| allowed == &host) {
        return Err(format!("host {host} is not in UNIFI_MCP_ALLOWED_HOSTS"));
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = origin
            .to_str()
            .map_err(|error| format!("the Origin header is unreadable: {error}"))?;
        if !auth.allowed_origins.iter().any(|allowed| allowed == origin) {
            return Err(format!(
                "origin {origin} is not in UNIFI_MCP_ALLOWED_ORIGINS"
            ));
        }
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .ok_or("the Authorization header is missing")?
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or("the Authorization header is not a bearer credential")?;
    if !auth.bearers.accepts(bearer.as_bytes()) {
        let authentik = auth
            .authentik
            .as_ref()
            .ok_or("the bearer is not an accepted shared key, and token sign-in is not set up")?;
        return authentik.verify(bearer).map_err(|error| error.to_string());
    }
    Ok(IdentityPrincipal {
        // Configured issuers are never empty, so no token can name this caller.
        issuer: String::new(),
        subject: SHARED_KEY_CALLER.into(),
        program: None,
    })
}

#[cfg(test)]
#[path = "../tests/support/test_rsa.rs"]
mod test_rsa;

#[cfg(test)]
mod tests {
    use std::{
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use axum::http::{HeaderMap, HeaderValue, header};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use url::Url;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use tokio_util::sync::CancellationToken;

    use super::{
        AuthConfigError, AuthentikRefresh, AuthentikVerifier, GatewayBearers, IdentityError,
        IdentityVerifierSettings, IngressAuth, KeyFetcher, authenticate,
    };

    const CURRENT_BEARER: &str = "0123456789abcdef0123456789abcdef";
    const PREVIOUS_BEARER: &str = "fedcba9876543210fedcba9876543210";

    fn unix_timestamp() -> i64 {
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
        i64::try_from(elapsed.expect("timestamp").as_secs()).expect("timestamp range")
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    #[test]
    fn bearer_rotation_accepts_both_values() {
        let bearers = GatewayBearers::new(CURRENT_BEARER.into(), Some(PREVIOUS_BEARER.into()))
            .expect("valid");
        assert!(bearers.accepts(CURRENT_BEARER.as_bytes()));
        assert!(bearers.accepts(PREVIOUS_BEARER.as_bytes()));
        assert!(!bearers.accepts(b"wrong"));
        assert!(!bearers.accepts(&CURRENT_BEARER.as_bytes()[..31]));
    }

    #[test]
    fn weak_bearers_are_rejected() {
        assert_eq!(
            GatewayBearers::new("short".into(), None)
                .err()
                .expect("weak bearer"),
            AuthConfigError::InvalidBearer
        );
        for weak in [
            "1234567890123456789012345678901",
            "0123456789abcdef 123456789abcdef",
        ] {
            assert_eq!(
                GatewayBearers::new(weak.into(), None)
                    .err()
                    .expect("invalid bearer"),
                AuthConfigError::InvalidBearer
            );
        }
    }

    #[test]
    fn identity_verifier_url_and_timing_policy_is_exact() {
        let urls = [
            ("https://gateway.example.com/jwks", true),
            ("http://gateway:8080/jwks", true),
            ("http://localhost:8080/jwks", true),
            ("http://127.0.0.1:8080/jwks", true),
            ("http://10.0.0.4:8080/jwks", true),
            ("http://[::1]:8080/jwks", true),
            ("http://[fd00::1]:8080/jwks", true),
            ("http://gateway.example.com/jwks", false),
            ("ftp://gateway/jwks", false),
            ("https://user@gateway.example.com/jwks", false),
            ("https://gateway.example.com/jwks?key=1", false),
            ("https://gateway.example.com/jwks#fragment", false),
        ];
        for (raw_url, accepted) in urls {
            let result = IdentityVerifierSettings {
                jwks_url: Url::parse(raw_url).expect("URL"),
                ..authentik_settings("https://gateway.example.com/jwks", "unifi")
            }
            .validate();
            assert_eq!(result.is_ok(), accepted, "unexpected policy for {raw_url}");
        }

        for (issuer, request_timeout) in [
            ("", Duration::from_secs(2)),
            ("https://gateway.test", Duration::ZERO),
        ] {
            let settings = IdentityVerifierSettings {
                issuer: issuer.into(),
                request_timeout,
                ..authentik_settings("https://gateway.example.com/jwks", "unifi")
            };
            assert!(settings.validate().is_err());
        }

        for actor in [
            String::new(),
            " leading-space".into(),
            "trailing-space ".into(),
            "control\ncharacter".into(),
        ] {
            let settings = IdentityVerifierSettings {
                actor,
                ..authentik_settings("https://gateway.example.com/jwks", "unifi")
            };
            assert!(settings.validate().is_err());
        }
    }

    #[tokio::test]
    async fn a_failed_key_fetch_names_its_cause() {
        for (response, cause) in [
            (
                ResponseTemplate::new(503).set_body_string("issuer is restarting"),
                "issuer is restarting",
            ),
            (
                ResponseTemplate::new(200).set_body_string("no key set"),
                "unreadable key set",
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(response)
                .mount(&server)
                .await;
            let fetcher =
                KeyFetcher::new(&authentik_settings(&server.uri(), "unifi")).expect("fetcher");
            let error = fetcher.fetch_keys().await.expect_err("failed fetch");
            assert!(error.contains(cause), "{error}");
        }
    }

    #[test]
    fn ingress_auth_requires_exact_host_origin_and_bearer() {
        let auth = IngressAuth::new(
            Arc::new(
                GatewayBearers::new(CURRENT_BEARER.into(), Some(PREVIOUS_BEARER.into()))
                    .expect("bearers"),
            ),
            vec!["unifi-mcp:8000".into()],
            vec!["https://gateway.test".into()],
        );
        let mut valid = HeaderMap::new();
        valid.insert(header::HOST, HeaderValue::from_static("unifi-mcp:8000"));
        valid.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://gateway.test"),
        );
        valid.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {CURRENT_BEARER}")).expect("authorization"),
        );
        let principal = authenticate(&auth, &valid).expect("authenticated");
        assert_eq!(principal.issuer, "");
        assert_eq!(principal.subject, "shared-key");

        let mut previous = valid.clone();
        previous.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {PREVIOUS_BEARER}")).expect("authorization"),
        );
        assert!(authenticate(&auth, &previous).is_ok());

        for (header_name, value, reason) in [
            (header::HOST, "other:8000", "UNIFI_MCP_ALLOWED_HOSTS"),
            (
                header::ORIGIN,
                "https://other.test",
                "UNIFI_MCP_ALLOWED_ORIGINS",
            ),
            (
                header::AUTHORIZATION,
                "Bearer wrong",
                "not an accepted shared key",
            ),
            (
                header::AUTHORIZATION,
                CURRENT_BEARER,
                "not a bearer credential",
            ),
        ] {
            let mut invalid = valid.clone();
            invalid.insert(header_name, HeaderValue::from_static(value));
            let error = authenticate(&auth, &invalid).expect_err("refused");
            assert!(error.contains(reason), "{error}");
            assert!(!error.contains(CURRENT_BEARER), "{error}");
        }
        for missing in [header::HOST, header::AUTHORIZATION] {
            let mut invalid = valid.clone();
            invalid.remove(missing);
            assert!(authenticate(&auth, &invalid).is_err());
        }
    }

    const AUTHENTIK_ISSUER: &str = "https://auth.example.test/application/o/tyk-upstream-unifi/";
    const AUTHENTIK_AUDIENCE: &str = "http://unifi-mcp:8000/mcp";
    const AUTHENTIK_ACTOR: &str = "tyk-exchange";
    const AUTHENTIK_KEY_ID: &str = "authentik-rsa";

    use super::test_rsa::test_rsa_key;

    fn authentik_claims() -> serde_json::Value {
        let now = unix_timestamp();
        serde_json::json!({
            "iss": AUTHENTIK_ISSUER,
            "aud": [AUTHENTIK_AUDIENCE, "another-audience"],
            "sub": "authentik-subject",
            "iat": now,
            "exp": now + 240,
            "act": {"sub": AUTHENTIK_ACTOR, "act": {"sub": "program-client"}}
        })
    }

    fn authentik_token(claims: &serde_json::Value) -> String {
        authentik_token_with_header(claims, Algorithm::RS256, Some(AUTHENTIK_KEY_ID))
    }

    fn authentik_token_with_header(
        claims: &serde_json::Value,
        algorithm: Algorithm,
        key_id: Option<&str>,
    ) -> String {
        if algorithm == Algorithm::RS256 {
            return test_rsa_key().sign(claims, key_id);
        }
        let mut header = Header::new(algorithm);
        header.kid = key_id.map(str::to_owned);
        let key = match algorithm {
            Algorithm::HS256 => EncodingKey::from_secret(test_rsa_key().modulus.as_bytes()),
            Algorithm::EdDSA => {
                EncodingKey::from_ed_der(signing_key().to_pkcs8_der().expect("PKCS#8").as_bytes())
            }
            other => panic!("unsupported test algorithm {other:?}"),
        };
        encode(&header, claims, &key).expect("Authentik token")
    }

    fn authentik_settings(jwks_url: &str, audience: &str) -> IdentityVerifierSettings {
        IdentityVerifierSettings {
            jwks_url: Url::parse(jwks_url).expect("JWKS URL"),
            issuer: AUTHENTIK_ISSUER.into(),
            actor: AUTHENTIK_ACTOR.into(),
            audience: audience.into(),
            request_timeout: Duration::from_secs(2),
        }
    }

    fn authentik_jwks(rsa_key_id: &str) -> serde_json::Value {
        let rsa = test_rsa_key();
        serde_json::json!({
            "keys": [
                {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": rsa_key_id,
                    "n": rsa.modulus, "e": rsa.exponent},
                {"kty": "OKP", "crv": "Ed25519", "kid": "okp-key",
                    "x": URL_SAFE_NO_PAD.encode(signing_key().verifying_key().as_bytes())}
            ]
        })
    }

    fn quick_refresh(interval: Duration) -> AuthentikRefresh {
        AuthentikRefresh {
            interval,
            early_refresh_spacing: Duration::from_millis(300),
            first_retry: Duration::from_millis(50),
            max_key_age: Duration::from_hours(1),
        }
    }

    async fn fetch_count(server: &MockServer) -> usize {
        server.received_requests().await.unwrap_or_default().len()
    }

    async fn wait_for_fetch_count(server: &MockServer, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while fetch_count(server).await < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("expected key fetches");
    }

    async fn wait_for_fetches(server: &MockServer, count: usize) {
        wait_for_fetch_count(server, count).await;
        // Let the refresh task publish what it fetched.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    async fn authentik_verifier() -> (AuthentikVerifier, MockServer) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks/"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&format!("{}/jwks/", server.uri()), AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_hours(1)),
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        wait_for_fetches(&server, 1).await;
        (verifier, server)
    }

    #[tokio::test]
    async fn authentik_audience_must_be_exact_text() {
        let server = MockServer::start().await;
        for audience in [
            "",
            " http://unifi-mcp:8000/mcp",
            "http://unifi-mcp:8000/mcp\n",
        ] {
            assert!(matches!(
                AuthentikVerifier::start(
                    authentik_settings(&format!("{}/jwks/", server.uri()), audience),
                    CancellationToken::new()
                ),
                Err(AuthConfigError::InvalidIdentitySettings)
            ));
        }
        assert_eq!(fetch_count(&server).await, 0);
    }

    #[tokio::test]
    async fn authentik_keys_load_in_the_background_and_retry_after_failure() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .mount(&server)
            .await;
        let cancellation = CancellationToken::new();
        let started = tokio::time::Instant::now();
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&format!("{}/jwks/", server.uri()), AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_hours(1)),
            cancellation.clone(),
        )
        .expect("Authentik verifier");
        assert!(matches!(
            verifier.verify(&authentik_token(&authentik_claims())),
            Err(IdentityError::KeyUnavailable { .. })
        ));
        wait_for_fetch_count(&server, 3).await;
        // Two failed fetches wait 50 ms and then a doubled 100 ms; constant
        // 50 ms delays would reach the third fetch after about 100 ms.
        assert!(started.elapsed() >= Duration::from_millis(150));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            verifier
                .verify(&authentik_token(&authentik_claims()))
                .is_ok()
        );
        assert_eq!(fetch_count(&server).await, 3);

        // After cancellation the task stops: an unknown key no longer refreshes.
        cancellation.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let unknown =
            authentik_token_with_header(&authentik_claims(), Algorithm::RS256, Some("unknown"));
        assert!(verifier.verify(&unknown).is_err());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(fetch_count(&server).await, 3);
    }

    #[tokio::test]
    async fn requests_never_fetch_keys_and_unknown_keys_trigger_one_spaced_refresh() {
        let (verifier, server) = authentik_verifier().await;
        let rotated =
            authentik_token_with_header(&authentik_claims(), Algorithm::RS256, Some("rotated"));
        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(authentik_jwks("rotated")))
            .mount(&server)
            .await;
        for _ in 0..5 {
            assert!(matches!(
                verifier.verify(&rotated),
                Err(IdentityError::KeyUnavailable { .. })
            ));
        }
        // The early refresh waits out the spacing after the startup fetch.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fetch_count(&server).await, 0);
        wait_for_fetches(&server, 1).await;
        assert!(verifier.verify(&rotated).is_ok());

        let unknown = authentik_token_with_header(
            &authentik_claims(),
            Algorithm::RS256,
            Some("still-unknown"),
        );
        for _ in 0..5 {
            assert!(verifier.verify(&unknown).is_err());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fetch_count(&server).await, 1);
        wait_for_fetches(&server, 2).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(fetch_count(&server).await, 2);
    }

    #[tokio::test]
    async fn authentik_keys_refresh_on_the_fixed_interval() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .mount(&server)
            .await;
        let started = tokio::time::Instant::now();
        let _verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&format!("{}/jwks/", server.uri()), AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_millis(200)),
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        wait_for_fetch_count(&server, 3).await;
        // The second and third fetches each wait one full interval.
        assert!(started.elapsed() >= Duration::from_millis(400));
    }

    #[tokio::test]
    async fn authentik_keys_expire_when_refreshes_keep_failing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&format!("{}/jwks/", server.uri()), AUTHENTIK_AUDIENCE),
            AuthentikRefresh {
                interval: Duration::from_millis(200),
                early_refresh_spacing: Duration::from_millis(300),
                first_retry: Duration::from_millis(50),
                max_key_age: Duration::from_millis(400),
            },
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        wait_for_fetches(&server, 1).await;
        assert!(
            verifier
                .verify(&authentik_token(&authentik_claims()))
                .is_ok()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(matches!(
            verifier.verify(&authentik_token(&authentik_claims())),
            Err(IdentityError::KeyUnavailable { .. })
        ));
    }

    #[tokio::test]
    async fn misses_do_not_shorten_the_backoff_while_fetches_fail() {
        // Generating the key can outlast the retry delay, so do it first.
        test_rsa_key();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&format!("{}/jwks/", server.uri()), AUTHENTIK_AUDIENCE),
            AuthentikRefresh {
                interval: Duration::from_hours(1),
                early_refresh_spacing: Duration::from_millis(50),
                first_retry: Duration::from_millis(600),
                max_key_age: Duration::from_hours(1),
            },
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        wait_for_fetches(&server, 1).await;
        for _ in 0..5 {
            assert!(
                verifier
                    .verify(&authentik_token(&authentik_claims()))
                    .is_err()
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(fetch_count(&server).await, 1);
        wait_for_fetches(&server, 2).await;
    }

    #[tokio::test]
    async fn a_miss_answered_by_the_next_fetch_does_not_cause_another() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(authentik_jwks(AUTHENTIK_KEY_ID))
                    .set_delay(Duration::from_millis(200)),
            )
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&format!("{}/jwks/", server.uri()), AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_hours(1)),
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        // A miss while the startup fetch is still running is answered by it.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            verifier
                .verify(&authentik_token(&authentik_claims()))
                .is_err()
        );
        wait_for_fetches(&server, 1).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            verifier
                .verify(&authentik_token(&authentik_claims()))
                .is_ok()
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(fetch_count(&server).await, 1);
    }

    #[tokio::test]
    async fn authentik_token_is_verified_against_pinned_claims_and_cached_keys() {
        let (verifier, server) = authentik_verifier().await;
        for _ in 0..3 {
            let principal = verifier
                .verify(&authentik_token(&authentik_claims()))
                .expect("valid Authentik token");
            assert_eq!(principal.subject, "authentik-subject");
            assert_eq!(principal.program.as_deref(), Some("program-client"));
        }
        let mut direct = authentik_claims();
        direct["act"] = serde_json::json!({"sub": AUTHENTIK_ACTOR});
        let principal = verifier.verify(&authentik_token(&direct)).expect("direct");
        assert_eq!(principal.program, None);
        let mut single_audience = authentik_claims();
        single_audience["aud"] = AUTHENTIK_AUDIENCE.into();
        assert!(verifier.verify(&authentik_token(&single_audience)).is_ok());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        let now = unix_timestamp();
        let mut invalid = Vec::new();
        for (claim, value) in [
            (
                "iss",
                serde_json::json!("https://auth.example.test/application/o/other/"),
            ),
            (
                "iss",
                serde_json::json!(AUTHENTIK_ISSUER.trim_end_matches('/')),
            ),
            (
                "aud",
                serde_json::json!("http://unifi-protect-mcp:8000/mcp"),
            ),
            ("aud", serde_json::json!(["unifi"])),
            ("exp", serde_json::json!(now - 120)),
            ("nbf", serde_json::json!(now + 120)),
            ("sub", serde_json::json!("")),
            ("act", serde_json::json!({"sub": "tyk"})),
            (
                "act",
                serde_json::json!({"sub": "other", "act": {"sub": AUTHENTIK_ACTOR}}),
            ),
            ("act", serde_json::json!("tyk-exchange")),
        ] {
            let mut claims = authentik_claims();
            claims[claim] = value;
            invalid.push(authentik_token(&claims));
        }
        for missing in ["iss", "aud", "exp", "sub", "act"] {
            let mut claims = authentik_claims();
            claims.as_object_mut().expect("claims").remove(missing);
            invalid.push(authentik_token(&claims));
        }
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::HS256,
            Some(AUTHENTIK_KEY_ID),
        ));
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::EdDSA,
            Some("okp-key"),
        ));
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::RS256,
            None,
        ));
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::RS256,
            Some("okp-key"),
        ));
        for (index, token) in invalid.iter().enumerate() {
            let result = verifier.verify(token);
            assert!(
                matches!(result, Err(IdentityError::Invalid(_))),
                "token {index} should be refused as invalid: {result:?}"
            );
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn ingress_accepts_the_shared_key_or_an_authentik_token() {
        let (authentik, _authentik_server) = authentik_verifier().await;
        let bearers = Arc::new(GatewayBearers::new(CURRENT_BEARER.into(), None).expect("bearers"));
        let hosts = vec!["unifi-mcp:8000".into()];
        let without_authentik = IngressAuth::new(Arc::clone(&bearers), hosts.clone(), Vec::new());
        let with_authentik =
            IngressAuth::new(bearers, hosts, Vec::new()).with_authentik(Some(authentik));

        let mut static_path = HeaderMap::new();
        static_path.insert(header::HOST, HeaderValue::from_static("unifi-mcp:8000"));
        static_path.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {CURRENT_BEARER}")).expect("authorization"),
        );
        for auth in [&without_authentik, &with_authentik] {
            let principal = authenticate(auth, &static_path).expect("static path");
            assert_eq!(principal.subject, "shared-key");
        }

        let mut exchanged = HeaderMap::new();
        exchanged.insert(header::HOST, HeaderValue::from_static("unifi-mcp:8000"));
        exchanged.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", authentik_token(&authentik_claims())))
                .expect("authorization"),
        );
        let principal = authenticate(&with_authentik, &exchanged).expect("Authentik path");
        assert_eq!(principal.subject, "authentik-subject");
        assert!(authenticate(&without_authentik, &exchanged).is_err());

        let mut wrong_host = exchanged.clone();
        wrong_host.insert(header::HOST, HeaderValue::from_static("other:8000"));
        assert!(authenticate(&with_authentik, &wrong_host).is_err());

        let mut unknown_bearer = exchanged;
        unknown_bearer.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fedcba9876543210fedcba9876543210"),
        );
        assert!(authenticate(&with_authentik, &unknown_bearer).is_err());
    }
}
