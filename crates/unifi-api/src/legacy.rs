//! Client for the legacy controller API, used only for capabilities the
//! official Integration API lacks or reports through a different source.
//!
//! The legacy API authenticates with a cookie session from a dedicated local
//! administrator. Accounts with MFA are unsupported by the upstream login
//! route (`api.err.Ubic2faTokenRequired`); operators create a no-MFA local
//! admin for automation. `UniFi OS` consoles log in at `/api/auth/login` and
//! serve the API under `/proxy/network/api/s/{site}`, echoing an
//! `x-csrf-token` header that mutations must return; standalone controllers
//! log in at `/api/login` and serve `/api/s/{site}` without CSRF. The client
//! holds one session per controller and re-authenticates only when the
//! controller reports the session gone — login endpoints are aggressively
//! rate limited, so a 429 at login always surfaces and is never retried.

use std::time::{Duration, Instant};

use reqwest::{Method, Response, StatusCode, header};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;
use zeroize::Zeroizing;

mod collection;
mod system_log;
mod traffic;

use crate::{
    ApiError, BoundedMessage, TlsMode, http,
    models::{
        ActiveClient, DpiAvailability, DpiReport, HealthSubsystem, NetworkConf, PortForward,
        PortForwardPatch, RogueAp, SiteWanSample, TrafficRoute, TrafficRule, VpnNetworkRecord,
        WlanConf, WlanPatch,
    },
    protect::{
        ProtectBootstrap, ProtectEvent, ProtectEventContinuation, ProtectEventPage,
        ProtectLocalCamera,
    },
    switch_ports::SwitchPortReport,
};

/// Longest `Retry-After` honored before retrying an idempotent read once.
const MAXIMUM_RETRY_AFTER: Duration = Duration::from_secs(10);
const CSRF_HEADER: &str = "x-csrf-token";
/// Largest page a bounded Protect event read requests from the controller.
const MAXIMUM_RECORD_LIMIT: u32 = 1000;
/// One row is reserved for the lookahead that proves a time-keyset boundary
/// does not split simultaneous events.
pub const MAXIMUM_PROTECT_EVENT_PAGE_LIMIT: u32 = MAXIMUM_RECORD_LIMIT - 1;
/// Event ids are opaque identifiers, not display text. Refuse an implausible
/// wire value rather than letting one consume the bounded result budget.
const MAXIMUM_EVENT_IDENTIFIER_BYTES: usize = 256;
/// A larger inventory is refused rather than partially enriching the official
/// result or allowing a malformed bootstrap to consume unbounded work.
const MAXIMUM_PROTECT_CAMERAS: usize = 1000;
const MAXIMUM_PROTECT_DEVICE_IDENTIFIER_BYTES: usize = 256;
/// Supplying `types` is part of the time-bound contract. Protect currently
/// ignores `start` and `end` on this private route when the parameter is
/// absent, so the curated detection surface names the camera event families
/// selected by this historical detection workflow.
const PROTECT_DETECTION_TYPES: &[&str] = &[
    "motion",
    "ring",
    "smartDetectZone",
    "smartDetectLine",
    "smartAudioDetect",
    "smartDetectLoiterZone",
];
const LOGIN_REQUIRED_CODE: &str = "api.err.LoginRequired";

/// Fixed legacy sources used by Network diagnostics.
#[derive(Debug, Clone, Copy)]
pub enum LegacyDiagnosticSource {
    ActiveClients,
    SiteHealth,
    NetworkConfiguration,
    NeighborAccessPoints,
    DpiCounters,
}

/// Connection settings for one controller's legacy API session.
pub struct LegacyConfig {
    /// Operator-chosen controller name used in logs and tool responses.
    pub name: String,
    /// Console origin, such as `https://192.168.0.66`. API paths are
    /// appended by the client.
    pub base_url: Url,
    /// Dedicated local administrator without MFA.
    pub username: String,
    pub password: Zeroizing<String>,
    pub tls: TlsMode,
    /// Per-request timeout covering connect, write, and read.
    pub timeout: Duration,
}

/// Which console family the controller runs, resolved at first login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsoleKind {
    UnifiOs,
    Standalone,
}

/// Whether a request may receive the bounded rate-limit retry. Stated
/// explicitly at every call site because idempotence is a property of the
/// operation, not of its HTTP verb: several legacy reads travel as POST.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestClass {
    IdempotentRead,
    Mutation,
}

#[derive(Debug, Default)]
struct SessionState {
    kind: Option<ConsoleKind>,
    csrf: Option<String>,
    authenticated: bool,
    /// Incremented on every successful login. A caller that observes a
    /// login-required rejection re-authenticates only when the session is
    /// still at the generation it used; a stale observer adopts the newer
    /// session instead of stampeding the rate-limited login route.
    generation: u64,
    /// The outcome of the most recent failed login. Any caller needing a
    /// session inside the failure's backoff window receives this shared
    /// outcome instead of attempting another login against the
    /// lockout-sensitive route; a successful login clears it.
    failed_login: Option<FailedLogin>,
}

#[derive(Debug)]
struct FailedLogin {
    until: Instant,
    error: ApiError,
}

/// The legacy `{"meta":{"rc":...,"msg":...},"data":[...]}` envelope.
#[derive(Debug, Deserialize)]
struct LegacyMeta {
    rc: String,
    #[serde(default)]
    msg: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LegacyEnvelope<T> {
    meta: LegacyMeta,
    #[serde(default = "Vec::new")]
    data: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct ProtectCameraBootstrap {
    cameras: Vec<ProtectLocalCamera>,
}

/// Every property one controller record stores, held for comparison only.
///
/// Fingerprint consumers ask which property names differ between two readings.
/// Complete record readers expose the controller values separately. Comparison is on the
/// values themselves rather than a hash of them, so it cannot report two
/// different records as identical.
pub struct RecordFingerprint(serde_json::Map<String, serde_json::Value>);

impl std::fmt::Debug for RecordFingerprint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecordFingerprint")
            .field("properties", &self.0.len())
            .finish()
    }
}

impl RecordFingerprint {
    /// Take a fingerprint of a record held as its original JSON text.
    ///
    /// Each property is compared as the bytes the controller sent, so two
    /// readings with equivalent parsed values but different original JSON
    /// formatting still compare as different.
    pub(crate) fn from_raw_record(
        record: &std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>,
    ) -> Self {
        Self(
            record
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        serde_json::Value::String(value.get().to_owned()),
                    )
                })
                .collect(),
        )
    }

    /// The names of properties whose stored value differs between two
    /// readings, including one present in only one of them.
    #[must_use]
    pub fn changed_properties(&self, other: &Self) -> Vec<String> {
        let mut changed: Vec<String> = self
            .0
            .keys()
            .chain(other.0.keys())
            .filter(|property| self.0.get(*property) != other.0.get(*property))
            .cloned()
            .collect();
        changed.sort_unstable();
        changed.dedup();
        changed
    }
}

/// Client for one controller's legacy API.
pub struct LegacyClient {
    http: reqwest::Client,
    base: Url,
    username: String,
    password: Zeroizing<String>,
    session: Mutex<SessionState>,
}

impl LegacyClient {
    /// Build a client for one controller. No network traffic occurs until
    /// the first call needs a session.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] when the TLS material or base URL is
    /// unusable.
    pub fn new(config: &LegacyConfig) -> Result<Self, ApiError> {
        let mut builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .cookie_store(true)
            .use_rustls_tls();
        builder = match &config.tls {
            TlsMode::SystemRoots => builder,
            TlsMode::CustomCa(pem) => {
                let certificate = reqwest::Certificate::from_pem(pem)
                    .map_err(|error| ApiError::Config(format!("custom CA rejected: {error}")))?;
                builder.add_root_certificate(certificate)
            }
            TlsMode::Pinned(pins) => {
                builder.use_preconfigured_tls(crate::pinning::pinned_client_config(pins.clone()))
            }
            TlsMode::AcceptInvalid => builder.danger_accept_invalid_certs(true),
        };
        let http = builder
            .build()
            .map_err(|error| ApiError::Config(format!("client construction failed: {error}")))?;
        if config.base_url.cannot_be_a_base() {
            return Err(ApiError::Config(
                "base URL cannot carry API paths".to_owned(),
            ));
        }
        Ok(Self {
            http,
            base: config.base_url.clone(),
            username: config.username.clone(),
            password: config.password.clone(),
            session: Mutex::new(SessionState::default()),
        })
    }

    /// Per-site subsystem health from `stat/health`.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn site_health(&self, site: &str) -> Result<Vec<HealthSubsystem>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["stat", "health"],
            None,
        )
        .await
    }

    /// One device's per-port link, counter, `PoE`, and optical-module record
    /// from `stat/device/{mac}`. `Ok(None)` means the controller answered
    /// successfully with no device for that MAC; an unsupported route,
    /// rejected session, and malformed body are errors, never an empty result.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] when `mac` is not six colon-separated
    /// hexadecimal pairs, and an [`ApiError`] when the session, request, or
    /// decoding fails.
    pub async fn switch_port_report(
        &self,
        site: &str,
        mac: &str,
    ) -> Result<Option<SwitchPortReport>, ApiError> {
        let mac = canonical_device_mac(mac)?;
        let (rows, bytes): (Vec<serde_json::Value>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                &["stat", "device", &mac],
                None,
            )
            .await?;
        // The shared envelope treats a missing `data` member as an empty list.
        // For a device read that would pass off a malformed reply as "no such
        // device", so the list must actually be present.
        let has_data_list = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|envelope| envelope.get("data").map(serde_json::Value::is_array))
            == Some(true);
        if !has_data_list {
            return Err(crate::error::decode_failure(
                &"the response carried no data list",
                &bytes,
            ));
        }
        if rows.is_empty() {
            return Ok(None);
        }
        // The route addresses one device. Rows that are present but none of
        // them for the requested device mean the controller ignored the
        // selector or sent a different shape. That is a failure, and the
        // diagnostic reports only a count so another device's records are
        // never returned for a one-device read.
        let returned = rows.len();
        let Some(row) = rows.into_iter().find(|row| {
            row.get("mac")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|reported| reported.eq_ignore_ascii_case(&mac))
        }) else {
            return Err(crate::error::decode_failure(
                &"the response held no record for the requested device",
                format!("{returned} record(s) returned, none for the requested device").as_bytes(),
            ));
        };
        // Only the requested device's row is decoded. A device record carries
        // fields far beyond the diagnostic schema, so a decode failure reports
        // the decoder's diagnostic and withholds the record itself.
        serde_json::from_value::<SwitchPortReport>(row)
            .map(Some)
            .map_err(|error| ApiError::DecodeResponse {
                response: BoundedMessage::new("the device record is withheld"),
                diagnostic: BoundedMessage::new(&error.to_string()),
            })
    }

    /// Currently connected clients from `stat/sta`, with association,
    /// addressing, and usage fields.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn active_clients(&self, site: &str) -> Result<Vec<ActiveClient>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["stat", "sta"],
            None,
        )
        .await
    }

    /// Configured networks (VLANs, subnets, DHCP scopes) from
    /// `rest/networkconf`.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn networks(&self, site: &str) -> Result<Vec<NetworkConf>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["rest", "networkconf"],
            None,
        )
        .await
    }

    /// Configured wireless networks from `rest/wlanconf`. Rows carry secret
    /// passphrase material; callers must never log them.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn wlans(&self, site: &str) -> Result<Vec<WlanConf>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["rest", "wlanconf"],
            None,
        )
        .await
    }

    /// One wireless network by id, from `rest/wlanconf/{id}`. Used to read a
    /// resource back after writing it, so the caller can tell what the
    /// controller actually stored. Carries secret passphrase material.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails,
    /// including the accepted controller response when it contains no row.
    pub async fn wlan(&self, site: &str, id: &str) -> Result<WlanConf, ApiError> {
        let (rows, bytes): (Vec<WlanConf>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                &["rest", "wlanconf", id],
                None,
            )
            .await?;
        let row = legacy_detail_row(rows, &bytes, "wireless network")?;
        validate_legacy_detail_id(&row.id, id, &bytes, "wireless network")?;
        Ok(row)
    }

    /// One wireless network read once, as both the compact projection and
    /// a fingerprint of every property the controller stores.
    ///
    /// The projection covers a fraction of what a console keeps, so comparing
    /// two projections across a write cannot see a property outside that list
    /// being cleared; the fingerprint can. Both come from a single response,
    /// so the two views describe the same moment.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails,
    /// including the accepted controller response when it contains no row.
    pub async fn wlan_snapshot(
        &self,
        site: &str,
        id: &str,
    ) -> Result<(WlanConf, RecordFingerprint), ApiError> {
        let (rows, bytes): (Vec<serde_json::Map<String, serde_json::Value>>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                &["rest", "wlanconf", id],
                None,
            )
            .await?;
        let row = legacy_detail_row(rows, &bytes, "wireless network")?;
        let fingerprint = RecordFingerprint(row.clone());
        let conf: WlanConf = serde_json::from_value(serde_json::Value::Object(row))
            .map_err(|error| crate::error::decode_failure(&error, &bytes))?;
        validate_legacy_detail_id(&conf.id, id, &bytes, "wireless network")?;
        Ok((conf, fingerprint))
    }

    /// Apply a partial update to one wireless network. Only the fields the
    /// patch sets are sent. Returns the accepted HTTP status and complete
    /// controller envelope.
    ///
    /// This is a mutation: it is never retried after an ambiguous transport
    /// result, because a resend could apply the change twice. The controller
    /// acknowledges writes whose individual fields it discards, so the caller
    /// must read the resource back rather than treat success as persistence.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] for an empty patch, and an [`ApiError`]
    /// when the session or request fails or the controller rejects the write.
    pub async fn update_wlan(
        &self,
        site: &str,
        id: &str,
        patch: &WlanPatch,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        if patch.is_empty() {
            return Err(ApiError::Config(
                "wireless network update carries no fields".to_owned(),
            ));
        }
        let body = serde_json::to_value(patch).map_err(|_| {
            ApiError::Config("wireless network patch is not serializable".to_owned())
        })?;
        let (_, status, response) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::PUT,
                site,
                &["rest", "wlanconf", id],
                Some(body),
            )
            .await?;
        Ok((status, response))
    }

    /// One `rest/networkconf` record read once, as both the VPN-relevant
    /// projection with every stored property and a fingerprint of the same
    /// response, so a VPN update can be judged against one moment.
    ///
    /// The record is returned whatever its purpose; the caller decides
    /// whether it is a VPN record it may change. It carries pre-shared keys
    /// and private keys and must never be logged.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails,
    /// including the accepted controller response when it contains no row,
    /// several rows, or a row with a different id.
    pub async fn vpn_network_snapshot(
        &self,
        site: &str,
        id: &str,
    ) -> Result<(VpnNetworkRecord, RecordFingerprint), ApiError> {
        let (rows, bytes) = self.network_configuration_rows(site, id).await?;
        let row = legacy_detail_row(rows, &bytes, "network configuration")?;
        vpn_network_from_row(row, id, &bytes)
    }

    /// One `rest/networkconf` record, or `None` when the controller answers
    /// the detail read with an empty `data` list, which is how it reports a
    /// record that does not exist. Used to confirm a deletion and to read a new record
    /// back; see [`Self::vpn_network_snapshot`] for what the record holds.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails,
    /// including the accepted controller response when it contains several
    /// rows, a row with a different id, or no `data` list at all. A
    /// controller that reports a missing record with an HTTP error status
    /// returns that error.
    pub async fn vpn_network_lookup(
        &self,
        site: &str,
        id: &str,
    ) -> Result<Option<(VpnNetworkRecord, RecordFingerprint)>, ApiError> {
        let (rows, bytes) = self.network_configuration_rows(site, id).await?;
        if rows.is_empty() {
            // Only an explicit empty list says the record is gone; an
            // acknowledgement without a `data` list says nothing about it.
            if !lists_data(&bytes) {
                return Err(crate::error::decode_failure(
                    &"network configuration response contains no data list",
                    &bytes,
                ));
            }
            return Ok(None);
        }
        let row = legacy_detail_row(rows, &bytes, "network configuration")?;
        vpn_network_from_row(row, id, &bytes).map(Some)
    }

    async fn network_configuration_rows(
        &self,
        site: &str,
        id: &str,
    ) -> Result<(Vec<serde_json::Map<String, serde_json::Value>>, Vec<u8>), ApiError> {
        self.request_with_reauth_with_bytes(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["rest", "networkconf", id],
            None,
        )
        .await
    }

    /// Create one `rest/networkconf` record from exactly the given fields;
    /// no other property is filled in. Returns the accepted HTTP status and
    /// complete controller envelope, which carries the new record.
    ///
    /// This is a mutation: it is never retried after an ambiguous transport
    /// result, because a lost reply can hide a record that now exists.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] when the fields name the record's
    /// identity (`_id`, `site_id`) or lack a text `purpose` or `vpn_type`,
    /// and an [`ApiError`] when the session or request fails or the
    /// controller rejects the write.
    pub async fn create_vpn_network(
        &self,
        site: &str,
        fields: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        if let Some(field) = ["_id", "site_id"]
            .into_iter()
            .find(|field| fields.contains_key(*field))
        {
            return Err(ApiError::Config(format!(
                "network configuration create must not send {field}"
            )));
        }
        if let Some(field) = ["purpose", "vpn_type"]
            .into_iter()
            .find(|field| !fields.get(*field).is_some_and(serde_json::Value::is_string))
        {
            return Err(ApiError::Config(format!(
                "VPN network configuration create must name {field}"
            )));
        }
        let (_, status, response) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::POST,
                site,
                &["rest", "networkconf"],
                Some(serde_json::Value::Object(fields.clone())),
            )
            .await?;
        Ok((status, response))
    }

    /// Delete one `rest/networkconf` record. Returns the accepted HTTP status
    /// and complete controller envelope. Never retried after an ambiguous
    /// transport result; read the record back to learn whether it is gone.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or request fails or the
    /// controller refuses the deletion.
    pub async fn delete_vpn_network(
        &self,
        site: &str,
        id: &str,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let (_, status, response) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::DELETE,
                site,
                &["rest", "networkconf", id],
                None,
            )
            .await?;
        Ok((status, response))
    }

    /// Every `WireGuard` peer (the controller calls them users) of one
    /// `WireGuard` VPN server, as complete controller records, from the v2
    /// route the web interface uses. The response is bounded by the
    /// transport body limit and fails explicitly when it exceeds it.
    ///
    /// Peer records can carry pre-shared keys and must never be logged.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for session, transport, or controller
    /// failures, and a decode error carrying the response when it is not a
    /// list of records.
    pub async fn wireguard_users(
        &self,
        site: &str,
        server_id: &str,
    ) -> Result<Vec<serde_json::Value>, ApiError> {
        let generation = self.ensure_session().await?;
        match self.execute_wireguard_users(site, server_id).await {
            Err(error) if is_login_required(&error) => {
                self.refresh_session(generation)
                    .await
                    .map_err(|refresh| error.with_refresh_failure(refresh))?;
                self.execute_wireguard_users(site, server_id).await
            }
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if delay <= MAXIMUM_RETRY_AFTER => {
                tokio::time::sleep(delay).await;
                self.execute_wireguard_users(site, server_id).await
            }
            other => other,
        }
    }

    async fn execute_wireguard_users(
        &self,
        site: &str,
        server_id: &str,
    ) -> Result<Vec<serde_json::Value>, ApiError> {
        let kind =
            self.session.lock().await.kind.ok_or_else(|| {
                ApiError::Config("session used before console detection".to_owned())
            })?;
        let tail = ["wireguard", server_id, "users"];
        let mut segments: Vec<&str> = match kind {
            ConsoleKind::UnifiOs => vec!["proxy", "network", "v2", "api", "site", site],
            ConsoleKind::Standalone => vec!["v2", "api", "site", site],
        };
        segments.extend(tail);
        let url = http::build_url(
            &self.base,
            &segments,
            &[("networkId", server_id.to_owned())],
        )?;
        let (_, bytes) = self
            .execute_request_bytes(
                RequestClass::IdempotentRead,
                self.http
                    .get(url)
                    .header(reqwest::header::ACCEPT, "application/json"),
            )
            .await?;
        // A successful HTTP status can still carry a legacy rejection
        // envelope, including an expired session; it is an error, never an
        // empty list of peers.
        if let Some(rejected) = envelope_rejection(&bytes) {
            return Err(rejection(None, rejected.code.as_deref(), &bytes));
        }
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| crate::error::decode_failure(&error, &bytes))?;
        // The web interface's route answers with a bare list; a `data`
        // envelope is accepted too, and anything else is reported.
        match value {
            serde_json::Value::Array(rows) => Ok(rows),
            serde_json::Value::Object(mut envelope) => match envelope.remove("data") {
                Some(serde_json::Value::Array(rows)) => Ok(rows),
                _ => Err(crate::error::decode_failure(
                    &"WireGuard user response is not a list",
                    &bytes,
                )),
            },
            _ => Err(crate::error::decode_failure(
                &"WireGuard user response is not a list",
                &bytes,
            )),
        }
    }

    /// Apply a partial update to one `rest/networkconf` record. Exactly the
    /// given fields are sent, under the names given; no other property is
    /// filled in. Returns the accepted HTTP status and complete controller
    /// envelope.
    ///
    /// This is a mutation: it is never retried after an ambiguous transport
    /// result. The controller acknowledges writes whose individual fields it
    /// discards, so the caller must read the record back rather than treat
    /// success as persistence.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] for an empty update or one naming the
    /// record's identity (`_id`, `site_id`) or `vpn_type`, which an update
    /// must never send, and an [`ApiError`] when the session or request fails
    /// or the controller rejects the write.
    pub async fn update_vpn_network(
        &self,
        site: &str,
        id: &str,
        fields: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        if fields.is_empty() {
            return Err(ApiError::Config(
                "network configuration update carries no fields".to_owned(),
            ));
        }
        if let Some(field) = ["_id", "site_id", "vpn_type"]
            .into_iter()
            .find(|field| fields.contains_key(*field))
        {
            return Err(ApiError::Config(format!(
                "network configuration update must not send {field}"
            )));
        }
        let (_, status, response) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::PUT,
                site,
                &["rest", "networkconf", id],
                Some(serde_json::Value::Object(fields.clone())),
            )
            .await?;
        Ok((status, response))
    }

    /// One port forward read once, as both the modeled record and a
    /// fingerprint of every property the controller stores, so a write can be
    /// judged against the same moment on both views.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails,
    /// including the accepted controller response when it contains no row.
    pub async fn port_forward_snapshot(
        &self,
        site: &str,
        id: &str,
    ) -> Result<(PortForward, RecordFingerprint), ApiError> {
        let (rows, bytes): (Vec<serde_json::Map<String, serde_json::Value>>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                &["rest", "portforward", id],
                None,
            )
            .await?;
        let row = legacy_detail_row(rows, &bytes, "port forward")?;
        let fingerprint = RecordFingerprint(row.clone());
        let forward: PortForward = serde_json::from_value(serde_json::Value::Object(row))
            .map_err(|error| crate::error::decode_failure(&error, &bytes))?;
        validate_legacy_detail_id(&forward.id, id, &bytes, "port forward")?;
        Ok((forward, fingerprint))
    }

    /// Apply a partial update to one port forward. Only the fields the patch
    /// sets are sent. Returns the accepted HTTP status and complete controller
    /// envelope.
    ///
    /// This is a mutation: it is never retried after an ambiguous transport
    /// result. The controller acknowledges writes whose individual fields it
    /// discards, so the caller must read the resource back rather than treat
    /// success as persistence.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] for an empty patch, and an [`ApiError`]
    /// when the session or request fails or the controller rejects the write.
    pub async fn update_port_forward(
        &self,
        site: &str,
        id: &str,
        patch: &PortForwardPatch,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        if patch.is_empty() {
            return Err(ApiError::Config(
                "port forward update carries no fields".to_owned(),
            ));
        }
        let body = serde_json::to_value(patch)
            .map_err(|_| ApiError::Config("port forward patch is not serializable".to_owned()))?;
        let (_, status, response) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::PUT,
                site,
                &["rest", "portforward", id],
                Some(body),
            )
            .await?;
        Ok((status, response))
    }

    /// Complete port-forward collection envelope, including controller metadata.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn port_forward_records(&self, site: &str) -> Result<serde_json::Value, ApiError> {
        let (_, bytes): (Vec<serde_json::Value>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                &["rest", "portforward"],
                None,
            )
            .await?;
        legacy_record_envelope(&bytes)
    }

    /// Complete port-forward detail envelope, including controller metadata.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn port_forward_record(
        &self,
        site: &str,
        id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let (_, bytes): (Vec<serde_json::Value>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                &["rest", "portforward", id],
                None,
            )
            .await?;
        legacy_record_envelope(&bytes)
    }

    /// Create a port forward once and retain its complete acceptance envelope.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn create_port_forward(
        &self,
        site: &str,
        configuration: &serde_json::Value,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let (_, status, bytes) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::POST,
                site,
                &["rest", "portforward"],
                Some(configuration.clone()),
            )
            .await?;
        Ok((status, bytes))
    }

    /// Replace specified port-forward fields once and retain its full acceptance.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn configure_port_forward(
        &self,
        site: &str,
        id: &str,
        configuration: &serde_json::Value,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let (_, status, bytes) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::PUT,
                site,
                &["rest", "portforward", id],
                Some(configuration.clone()),
            )
            .await?;
        Ok((status, bytes))
    }

    /// Delete a port forward once and retain its complete acceptance envelope.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn delete_port_forward(
        &self,
        site: &str,
        id: &str,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let (_, status, bytes) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::DELETE,
                site,
                &["rest", "portforward", id],
                None,
            )
            .await?;
        Ok((status, bytes))
    }

    /// Complete legacy WLAN collection with controller envelope metadata.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn wlan_records(&self, site: &str) -> Result<serde_json::Value, ApiError> {
        self.read_record_envelope(site, &["rest", "wlanconf"]).await
    }

    /// Complete legacy WLAN detail with controller envelope metadata.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn wlan_record(&self, site: &str, id: &str) -> Result<serde_json::Value, ApiError> {
        self.read_record_envelope(site, &["rest", "wlanconf", id])
            .await
    }

    /// Complete legacy WLAN group inventory for configuration references.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn wlan_groups(&self, site: &str) -> Result<serde_json::Value, ApiError> {
        self.read_record_envelope(site, &["rest", "wlangroup"])
            .await
    }

    /// Complete legacy user group inventory for configuration references.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn user_groups(&self, site: &str) -> Result<serde_json::Value, ApiError> {
        self.read_record_envelope(site, &["rest", "usergroup"])
            .await
    }

    async fn read_record_envelope(
        &self,
        site: &str,
        tail: &[&str],
    ) -> Result<serde_json::Value, ApiError> {
        let (_, bytes): (Vec<serde_json::Value>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                tail,
                None,
            )
            .await?;
        legacy_record_envelope(&bytes)
    }

    /// Complete records and envelope metadata from one fixed diagnostic source.
    ///
    /// # Errors
    /// Returns the original controller failure or a decode error containing
    /// the complete accepted response when the envelope is invalid.
    pub async fn diagnostic_records(
        &self,
        site: &str,
        source: LegacyDiagnosticSource,
    ) -> Result<serde_json::Value, ApiError> {
        let (method, tail, body) = match source {
            LegacyDiagnosticSource::ActiveClients => (Method::GET, ["stat", "sta"], None),
            LegacyDiagnosticSource::SiteHealth => (Method::GET, ["stat", "health"], None),
            LegacyDiagnosticSource::NetworkConfiguration => {
                (Method::GET, ["rest", "networkconf"], None)
            }
            LegacyDiagnosticSource::NeighborAccessPoints => {
                (Method::GET, ["stat", "rogueap"], None)
            }
            LegacyDiagnosticSource::DpiCounters => (
                Method::POST,
                ["stat", "sitedpi"],
                Some(serde_json::json!({"type": "by_app"})),
            ),
        };
        let (_, bytes): (Vec<serde_json::Value>, Vec<u8>) = self
            .request_with_reauth_with_bytes(RequestClass::IdempotentRead, method, site, &tail, body)
            .await?;
        legacy_record_envelope(&bytes)
    }

    /// Create a legacy WLAN once and retain its complete acceptance envelope.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn create_wlan(
        &self,
        site: &str,
        configuration: &serde_json::Value,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let (_, status, bytes) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::POST,
                site,
                &["rest", "wlanconf"],
                Some(configuration.clone()),
            )
            .await?;
        Ok((status, bytes))
    }

    /// Update legacy WLAN fields once and retain its complete acceptance.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn configure_wlan(
        &self,
        site: &str,
        id: &str,
        configuration: &serde_json::Value,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let (_, status, bytes) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::PUT,
                site,
                &["rest", "wlanconf", id],
                Some(configuration.clone()),
            )
            .await?;
        Ok((status, bytes))
    }

    /// Delete a legacy WLAN once and retain its complete acceptance envelope.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn delete_wlan(&self, site: &str, id: &str) -> Result<(u16, Vec<u8>), ApiError> {
        let (_, status, bytes) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::DELETE,
                site,
                &["rest", "wlanconf", id],
                None,
            )
            .await?;
        Ok((status, bytes))
    }

    /// Complete AP group inventory from the controller's fixed v2 route.
    /// # Errors
    /// Returns an [`ApiError`] for session, transport, or controller failures.
    pub async fn ap_groups(&self, site: &str) -> Result<serde_json::Value, ApiError> {
        let generation = self.ensure_session().await?;
        match self.execute_ap_groups(site).await {
            Err(error) if is_login_required(&error) => {
                self.refresh_session(generation)
                    .await
                    .map_err(|refresh| error.with_refresh_failure(refresh))?;
                self.execute_ap_groups(site).await
            }
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if delay <= MAXIMUM_RETRY_AFTER => {
                tokio::time::sleep(delay).await;
                self.execute_ap_groups(site).await
            }
            other => other,
        }
    }

    async fn execute_ap_groups(&self, site: &str) -> Result<serde_json::Value, ApiError> {
        let kind =
            self.session.lock().await.kind.ok_or_else(|| {
                ApiError::Config("session used before console detection".to_owned())
            })?;
        let segments: &[&str] = match kind {
            ConsoleKind::UnifiOs => &["proxy", "network", "v2", "api", "site", site, "apgroups"],
            ConsoleKind::Standalone => &["v2", "api", "site", site, "apgroups"],
        };
        let url = http::build_url(&self.base, segments, &[])?;
        let (_, bytes) = self
            .execute_request_bytes(
                RequestClass::IdempotentRead,
                self.http
                    .get(url)
                    .header(reqwest::header::ACCEPT, "application/json"),
            )
            .await?;
        let groups: Vec<serde_json::Value> = serde_json::from_slice(&bytes)
            .map_err(|error| crate::error::decode_failure(&error, &bytes))?;
        Ok(serde_json::Value::Array(groups))
    }

    /// Disconnect one wireless client; it may reconnect immediately. Returns
    /// the accepted HTTP status and complete controller envelope. Never
    /// retried after an ambiguous transport result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or command fails.
    pub async fn kick_client(&self, site: &str, mac: &str) -> Result<(u16, Vec<u8>), ApiError> {
        self.station_command(site, "kick-sta", mac).await
    }

    /// Block one client from the network. Returns the accepted HTTP status and
    /// complete controller envelope. Never retried after an ambiguous result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or command fails.
    pub async fn block_client(&self, site: &str, mac: &str) -> Result<(u16, Vec<u8>), ApiError> {
        self.station_command(site, "block-sta", mac).await
    }

    /// Lift a client block. Returns the accepted HTTP status and complete
    /// controller envelope. Never retried after an ambiguous transport result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or command fails.
    pub async fn unblock_client(&self, site: &str, mac: &str) -> Result<(u16, Vec<u8>), ApiError> {
        self.station_command(site, "unblock-sta", mac).await
    }

    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn port_forwards(&self, site: &str) -> Result<Vec<PortForward>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["rest", "portforward"],
            None,
        )
        .await
    }

    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn traffic_rules(&self, site: &str) -> Result<Vec<TrafficRule>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["rest", "trafficrule"],
            None,
        )
        .await
    }

    /// Every traffic route, refusing a reply that carries no `data` list, so
    /// an acknowledgement without the inventory is never read as "no
    /// routes". Use this when an empty answer is evidence of absence.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails,
    /// including a decode error carrying the response when it has no `data`
    /// list.
    pub async fn traffic_route_inventory(&self, site: &str) -> Result<Vec<TrafficRoute>, ApiError> {
        let (routes, bytes): (Vec<TrafficRoute>, Vec<u8>) = self
            .request_with_reauth_with_bytes(
                RequestClass::IdempotentRead,
                Method::GET,
                site,
                &["rest", "trafficroute"],
                None,
            )
            .await?;
        if !lists_data(&bytes) {
            return Err(crate::error::decode_failure(
                &"traffic route response contains no data list",
                &bytes,
            ));
        }
        Ok(routes)
    }

    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn traffic_routes(&self, site: &str) -> Result<Vec<TrafficRoute>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["rest", "trafficroute"],
            None,
        )
        .await
    }

    /// One caller-pageable slice of historical Protect events, newest first.
    ///
    /// The official Protect integration API exposes only a live WebSocket;
    /// this bounded read uses the console's application route. It reuses the
    /// local cookie session and reauthentication rules as Network reads.
    /// The continuation is a time key rather than an upstream offset, so
    /// insertions and deletions among newer events cannot shift unread rows.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the range or continuation is invalid,
    /// a page would split an equal-timestamp group, or the session, request,
    /// or decoding fails.
    pub async fn protect_events(
        &self,
        start: u64,
        end: u64,
        limit: u32,
        continuation: Option<&ProtectEventContinuation>,
    ) -> Result<ProtectEventPage, ApiError> {
        if start > end {
            return Err(ApiError::Config(
                "Protect event start is after end".to_owned(),
            ));
        }
        if !(1..=MAXIMUM_PROTECT_EVENT_PAGE_LIMIT).contains(&limit) {
            return Err(ApiError::Config(format!(
                "Protect event page limit must be between 1 and {MAXIMUM_PROTECT_EVENT_PAGE_LIMIT}"
            )));
        }
        if continuation.is_some_and(|cursor| cursor.next_end < start || cursor.next_end > end) {
            return Err(ApiError::Config(
                "Protect event continuation is invalid".to_owned(),
            ));
        }

        let request_end = continuation.map_or(end, |cursor| cursor.next_end);
        let request_limit = limit + 1;
        let (events, bytes) = self
            .protect_events_with_reauth(start, request_end, request_limit)
            .await?;
        finish_protect_event_page(start, request_end, limit, events)
            .map_err(|error| error.with_controller_response(&bytes))
    }

    /// Fetch the JPEG thumbnail associated with a historical Protect event.
    /// The event id comes from [`Self::protect_events`].
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid ids, session or controller failures,
    /// or a response that exceeds the body bound or has another media type.
    pub async fn protect_event_thumbnail(&self, event_id: &str) -> Result<Vec<u8>, ApiError> {
        if event_id.is_empty()
            || event_id.len() > MAXIMUM_EVENT_IDENTIFIER_BYTES
            || matches!(event_id, "." | "..")
        {
            return Err(ApiError::Config(
                "event id must be a nonempty, non-dot id of at most 256 bytes".to_owned(),
            ));
        }
        let generation = self.ensure_session().await?;
        let first = self.execute_protect_event_thumbnail(event_id).await;
        match first {
            Err(error) if is_login_required(&error) => {
                self.refresh_session(generation)
                    .await
                    .map_err(|refresh| error.with_refresh_failure(refresh))?;
                self.execute_protect_event_thumbnail(event_id).await
            }
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if delay <= MAXIMUM_RETRY_AFTER => {
                tokio::time::sleep(delay).await;
                self.execute_protect_event_thumbnail(event_id).await
            }
            other => other,
        }
    }

    /// Read the local Protect bootstrap with typed camera and recorder fields
    /// for common views and the original bounded response for selected details.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or request fails, required camera or recorder fields cannot be
    /// decoded, or the camera count exceeds the hard inventory ceiling.
    pub async fn protect_bootstrap(&self) -> Result<ProtectBootstrap, ApiError> {
        self.protect_bootstrap_with_response()
            .await
            .map(|(bootstrap, _)| bootstrap)
    }

    /// Read the local Protect bootstrap with its complete accepted response.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or validation fails.
    pub async fn protect_bootstrap_with_response(
        &self,
    ) -> Result<(ProtectBootstrap, Vec<u8>), ApiError> {
        let (bootstrap, bytes) = self.protect_bootstrap_projection().await?;
        validate_protect_bootstrap(&bootstrap)
            .inspect_err(|_error| {
                warn!(
                    endpoint = "protect.bootstrap",
                    error_kind = "schema_mismatch",
                    "Protect response validation failed"
                );
            })
            .map_err(|error| error.with_controller_response(&bytes))?;
        Ok((bootstrap, bytes))
    }

    /// Read only the camera projection from the local Protect bootstrap.
    /// Recorder fields in the same response are deliberately not decoded, so
    /// camera identity remains available when recorder enrichment is not.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or request fails, the camera projection is invalid, or the
    /// camera count exceeds the hard inventory ceiling.
    pub async fn protect_camera_inventory(&self) -> Result<Vec<ProtectLocalCamera>, ApiError> {
        self.protect_camera_inventory_with_response()
            .await
            .map(|(cameras, _)| cameras)
    }

    /// Read the camera projection with its complete local Protect response.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or validation fails.
    pub async fn protect_camera_inventory_with_response(
        &self,
    ) -> Result<(Vec<ProtectLocalCamera>, Vec<u8>), ApiError> {
        let (bootstrap, bytes): (ProtectCameraBootstrap, Vec<u8>) =
            self.protect_bootstrap_projection().await?;
        validate_protect_cameras(&bootstrap.cameras)
            .inspect_err(|_error| {
                warn!(
                    endpoint = "protect.bootstrap",
                    error_kind = "schema_mismatch",
                    "Protect response validation failed"
                );
            })
            .map_err(|error| error.with_controller_response(&bytes))?;
        Ok((bootstrap.cameras, bytes))
    }

    async fn protect_bootstrap_projection<T: DeserializeOwned>(
        &self,
    ) -> Result<(T, Vec<u8>), ApiError> {
        let generation = self.ensure_session().await?;
        let first = self.execute_protect_bootstrap::<T>().await;
        match first {
            Err(error) if is_login_required(&error) => {
                self.refresh_session(generation)
                    .await
                    .map_err(|refresh| error.with_refresh_failure(refresh))?;
                self.execute_protect_bootstrap::<T>().await
            }
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if delay <= MAXIMUM_RETRY_AFTER => {
                tokio::time::sleep(delay).await;
                self.execute_protect_bootstrap::<T>().await
            }
            other => other,
        }
    }

    /// Site-wide deep-packet-inspection counters grouped by application.
    /// Endpoint absence and unrecognized responses are carried in the report's
    /// availability; session failures remain errors even with the same status.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or request fails.
    pub async fn dpi_by_application(&self, site: &str) -> Result<DpiReport, ApiError> {
        // Session failures must not be classified as endpoint capabilities.
        let generation = self.ensure_session().await?;
        match self.execute_dpi(site).await {
            Err(error) if is_login_required(&error) => {
                self.refresh_session(generation)
                    .await
                    .map_err(|refresh| error.with_refresh_failure(refresh))?;
                self.execute_dpi(site).await
            }
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if delay <= MAXIMUM_RETRY_AFTER => {
                tokio::time::sleep(delay).await;
                self.execute_dpi(site).await
            }
            other => other,
        }
    }

    async fn execute_dpi(&self, site: &str) -> Result<DpiReport, ApiError> {
        let body = serde_json::json!({ "type": "by_app" });
        let result = self
            .execute(
                RequestClass::IdempotentRead,
                Method::POST,
                site,
                &["stat", "sitedpi"],
                Some(&body),
            )
            .await;
        match result {
            Ok(records) => Ok(DpiReport::from_records(records)),
            Err(
                error @ ApiError::Status {
                    status: 404 | 405, ..
                },
            ) => Ok(DpiReport {
                availability: DpiAvailability::Unsupported,
                unsupported_response: Some(error),
                ..DpiReport::default()
            }),
            Err(error) => Err(error),
        }
    }

    /// Neighboring access points observed by the site's radios.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session, request, or decoding fails.
    pub async fn rogue_aps(&self, site: &str) -> Result<Vec<RogueAp>, ApiError> {
        self.request_with_reauth(
            RequestClass::IdempotentRead,
            Method::GET,
            site,
            &["stat", "rogueap"],
            None,
        )
        .await
    }

    /// Hourly WAN throughput samples for an ordered window in epoch milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] for an empty or inverted window, and an
    /// [`ApiError`] when the session, request, or decoding fails.
    pub async fn hourly_wan_report(
        &self,
        site: &str,
        start_ms: u64,
        end_ms: u64,
    ) -> Result<Vec<SiteWanSample>, ApiError> {
        self.hourly_wan_report_with_response(site, start_ms, end_ms)
            .await
            .map(|(rows, _)| rows)
    }

    /// Read WAN samples with the accepted response for caller-side validation.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid windows or controller failures.
    pub async fn hourly_wan_report_with_response(
        &self,
        site: &str,
        start_ms: u64,
        end_ms: u64,
    ) -> Result<(Vec<SiteWanSample>, Vec<u8>), ApiError> {
        if end_ms <= start_ms {
            return Err(ApiError::Config(
                "report window end must be after its start".to_owned(),
            ));
        }
        let body = serde_json::json!({
            "attrs": ["time", "wan-tx_bytes", "wan-rx_bytes"],
            "start": start_ms,
            "end": end_ms,
        });
        self.request_with_reauth_with_bytes(
            RequestClass::IdempotentRead,
            Method::POST,
            site,
            &["stat", "report", "hourly.site"],
            Some(body),
        )
        .await
    }

    /// Restart one device by MAC and return the accepted HTTP status and
    /// complete controller envelope.
    /// Never retried after an ambiguous transport result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or command fails.
    pub async fn restart_device(&self, site: &str, mac: &str) -> Result<(u16, Vec<u8>), ApiError> {
        self.device_command(site, "restart", mac).await
    }

    /// Toggle one device's locate LED and return the accepted HTTP status and
    /// complete controller envelope. Never retried after an ambiguous result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the session or command fails.
    pub async fn locate_device(
        &self,
        site: &str,
        mac: &str,
        on: bool,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let command = if on { "set-locate" } else { "unset-locate" };
        self.device_command(site, command, mac).await
    }

    async fn device_command(
        &self,
        site: &str,
        command: &str,
        mac: &str,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        // The controller stores MACs lowercase and rejects other casings.
        let body = serde_json::json!({ "cmd": command, "mac": mac.to_lowercase() });
        let (_, status, response) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::POST,
                site,
                &["cmd", "devmgr"],
                Some(body),
            )
            .await?;
        Ok((status, response))
    }

    async fn station_command(
        &self,
        site: &str,
        command: &str,
        mac: &str,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        // The controller stores MACs lowercase and rejects other casings.
        let body = serde_json::json!({ "cmd": command, "mac": mac.to_lowercase() });
        let (_, status, response) = self
            .request_with_reauth_with_status_bytes::<serde_json::Value>(
                RequestClass::Mutation,
                Method::POST,
                site,
                &["cmd", "stamgr"],
                Some(body),
            )
            .await?;
        Ok((status, response))
    }

    async fn protect_events_with_reauth(
        &self,
        start: u64,
        end: u64,
        limit: u32,
    ) -> Result<(Vec<ProtectEvent>, Vec<u8>), ApiError> {
        let generation = self.ensure_session().await?;
        let first = self.execute_protect_events(start, end, limit).await;
        match first {
            Err(error) if is_login_required(&error) => {
                self.refresh_session(generation)
                    .await
                    .map_err(|refresh| error.with_refresh_failure(refresh))?;
                self.execute_protect_events(start, end, limit).await
            }
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if delay <= MAXIMUM_RETRY_AFTER => {
                tokio::time::sleep(delay).await;
                self.execute_protect_events(start, end, limit).await
            }
            other => other,
        }
    }

    async fn execute_protect_events(
        &self,
        start: u64,
        end: u64,
        limit: u32,
    ) -> Result<(Vec<ProtectEvent>, Vec<u8>), ApiError> {
        let mut query = vec![
            ("start", start.to_string()),
            ("end", end.to_string()),
            ("limit", limit.to_string()),
            ("offset", "0".to_owned()),
            ("orderDirection", "DESC".to_owned()),
        ];
        query.extend(
            PROTECT_DETECTION_TYPES
                .iter()
                .map(|kind| ("types", (*kind).to_owned())),
        );
        let url = http::build_url(&self.base, &["proxy", "protect", "api", "events"], &query)?;
        let response = self
            .http
            .request(Method::GET, url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| {
                ApiError::Transport(BoundedMessage::new(&error.without_url().to_string()))
            })
            .inspect_err(|_error| {
                warn!(
                    endpoint = "protect.events",
                    error_kind = "transport",
                    "Protect request failed"
                );
            })?;
        self.decode_protect_response_with_bytes(response, "protect.events")
            .await
    }

    async fn execute_protect_event_thumbnail(&self, event_id: &str) -> Result<Vec<u8>, ApiError> {
        let url = http::build_url(
            &self.base,
            &["proxy", "protect", "api", "events", event_id, "thumbnail"],
            &[],
        )?;
        let response = self
            .http
            .request(Method::GET, url)
            .header(header::ACCEPT, "image/jpeg")
            .send()
            .await
            .map_err(|error| {
                ApiError::Transport(BoundedMessage::new(&error.without_url().to_string()))
            })?;
        self.capture_csrf(&response).await;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(http::rate_limited(response).await?);
        }
        if !status.is_success() {
            let bytes = http::read_bounded_body(response).await?;
            return Err(translate_failure(
                status.as_u16(),
                &bytes,
                RequestClass::IdempotentRead,
            ));
        }
        crate::protect::read_jpeg(response).await
    }

    async fn execute_protect_bootstrap<T: DeserializeOwned>(
        &self,
    ) -> Result<(T, Vec<u8>), ApiError> {
        let url = http::build_url(&self.base, &["proxy", "protect", "api", "bootstrap"], &[])?;
        let response = self
            .http
            .request(Method::GET, url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| {
                ApiError::Transport(BoundedMessage::new(&error.without_url().to_string()))
            })
            .inspect_err(|_error| {
                warn!(
                    endpoint = "protect.bootstrap",
                    error_kind = "transport",
                    "Protect request failed"
                );
            })?;
        self.decode_protect_response_with_bytes(response, "protect.bootstrap")
            .await
    }

    async fn decode_protect_response_with_bytes<T: DeserializeOwned>(
        &self,
        response: Response,
        endpoint: &'static str,
    ) -> Result<(T, Vec<u8>), ApiError> {
        self.capture_csrf(&response).await;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            warn!(
                endpoint,
                status = 429,
                error_kind = "rate_limited",
                "Protect request failed"
            );
            return Err(http::rate_limited(response).await?);
        }
        let status_code = status.as_u16();
        let bytes = http::read_bounded_body(response)
            .await
            .inspect_err(|error| log_protect_response_rejection(endpoint, status_code, error))?;
        if !status.is_success() {
            warn!(
                endpoint,
                status = status_code,
                response_bytes = bytes.len(),
                error_kind = "http_status",
                "Protect request failed"
            );
            return Err(translate_failure(
                status_code,
                &bytes,
                RequestClass::IdempotentRead,
            ));
        }
        debug!(
            endpoint,
            status = status_code,
            response_bytes = bytes.len(),
            "Protect response received"
        );
        let decoded = crate::protect::decode_json(endpoint, &bytes).inspect_err(|error| {
            crate::protect::log_decode_failure(endpoint, status_code, bytes.len(), error);
        })?;
        Ok((decoded, bytes))
    }

    /// Execute one request, re-authenticating exactly once when the
    /// controller reports the session gone. Only idempotent reads are reissued.
    async fn request_with_reauth<T: DeserializeOwned>(
        &self,
        class: RequestClass,
        method: Method,
        site: &str,
        tail: &[&str],
        body: Option<serde_json::Value>,
    ) -> Result<Vec<T>, ApiError> {
        self.request_with_reauth_with_bytes(class, method, site, tail, body)
            .await
            .map(|(rows, _)| rows)
    }

    async fn request_with_reauth_with_bytes<T: DeserializeOwned>(
        &self,
        class: RequestClass,
        method: Method,
        site: &str,
        tail: &[&str],
        body: Option<serde_json::Value>,
    ) -> Result<(Vec<T>, Vec<u8>), ApiError> {
        self.request_with_reauth_with_status_bytes(class, method, site, tail, body)
            .await
            .map(|(rows, _, bytes)| (rows, bytes))
    }

    async fn request_with_reauth_with_status_bytes<T: DeserializeOwned>(
        &self,
        class: RequestClass,
        method: Method,
        site: &str,
        tail: &[&str],
        body: Option<serde_json::Value>,
    ) -> Result<(Vec<T>, u16, Vec<u8>), ApiError> {
        let generation = self.ensure_session().await?;
        let first = self
            .execute_with_status_bytes(class, method.clone(), site, tail, body.as_ref())
            .await;
        match first {
            // Only a read is reissued. Session refresh records its failure for
            // subsequent calls, but must never replace the controller's
            // original mutation response. A rejected write is not replayed:
            // an expiry report does not prove the write had no effect.
            Err(error) if is_login_required(&error) => {
                let refresh = self.refresh_session(generation).await;
                if class == RequestClass::Mutation {
                    return Err(error);
                }
                refresh.map_err(|refresh| error.with_refresh_failure(refresh))?;
                self.execute_with_status_bytes(class, method, site, tail, body.as_ref())
                    .await
            }
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if class == RequestClass::IdempotentRead && delay <= MAXIMUM_RETRY_AFTER => {
                tokio::time::sleep(delay).await;
                self.execute_with_status_bytes(class, method, site, tail, body.as_ref())
                    .await
            }
            other => other,
        }
    }

    async fn execute<T: DeserializeOwned>(
        &self,
        class: RequestClass,
        method: Method,
        site: &str,
        tail: &[&str],
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<T>, ApiError> {
        self.execute_with_bytes(class, method, site, tail, body)
            .await
            .map(|(rows, _)| rows)
    }

    async fn execute_with_bytes<T: DeserializeOwned>(
        &self,
        class: RequestClass,
        method: Method,
        site: &str,
        tail: &[&str],
        body: Option<&serde_json::Value>,
    ) -> Result<(Vec<T>, Vec<u8>), ApiError> {
        self.execute_with_status_bytes(class, method, site, tail, body)
            .await
            .map(|(rows, _, bytes)| (rows, bytes))
    }

    async fn execute_with_status_bytes<T: DeserializeOwned>(
        &self,
        class: RequestClass,
        method: Method,
        site: &str,
        tail: &[&str],
        body: Option<&serde_json::Value>,
    ) -> Result<(Vec<T>, u16, Vec<u8>), ApiError> {
        let (status, bytes) = self.execute_bytes(class, method, site, tail, body).await?;
        let envelope: LegacyEnvelope<T> = serde_json::from_slice(&bytes)
            .map_err(|error| crate::error::decode_failure(&error, &bytes))?;
        if envelope.meta.rc == "ok" {
            Ok((envelope.data, status, bytes))
        } else {
            let raw = envelope.meta.msg.as_deref();
            // A mutation is never resent based on an error in its response body.
            Err(rejection(Some(status), raw, &bytes))
        }
    }

    async fn execute_bytes(
        &self,
        class: RequestClass,
        method: Method,
        site: &str,
        tail: &[&str],
        body: Option<&serde_json::Value>,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let (kind, csrf) = {
            let session = self.session.lock().await;
            let kind = session.kind.ok_or_else(|| {
                ApiError::Config("session used before console detection".to_owned())
            })?;
            (kind, session.csrf.clone())
        };
        let mut segments: Vec<&str> = match kind {
            ConsoleKind::UnifiOs => vec!["proxy", "network", "api", "s"],
            ConsoleKind::Standalone => vec!["api", "s"],
        };
        segments.push(site);
        segments.extend_from_slice(tail);
        let url = http::build_url(&self.base, &segments, &[])?;
        let mut request = self
            .http
            .request(method.clone(), url)
            .header(reqwest::header::ACCEPT, "application/json");
        if method != Method::GET
            && kind == ConsoleKind::UnifiOs
            && let Some(token) = csrf
        {
            request = request.header(CSRF_HEADER, token);
        }
        if let Some(payload) = body {
            request = request.json(payload);
        }
        self.execute_request_bytes(class, request).await
    }

    async fn execute_request_bytes(
        &self,
        class: RequestClass,
        request: reqwest::RequestBuilder,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let response = request.send().await.map_err(|error| {
            ApiError::Transport(BoundedMessage::new(&error.without_url().to_string()))
        })?;
        self.capture_csrf(&response).await;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(http::rate_limited(response).await?);
        }
        let bytes = http::read_bounded_body(response).await?;
        if !status.is_success() {
            return Err(translate_failure(status.as_u16(), &bytes, class));
        }
        Ok((status.as_u16(), bytes))
    }

    /// Ensure an authenticated session exists and return its generation. A
    /// caller arriving inside a failed login's backoff window receives that
    /// shared failure instead of attempting another login.
    async fn ensure_session(&self) -> Result<u64, ApiError> {
        let mut session = self.session.lock().await;
        if !session.authenticated {
            if let Some(shared) = shared_failure(&session) {
                return Err(shared);
            }
            if let Err(error) = self.login(&mut session).await {
                record_failure(&mut session, &error);
                return Err(error);
            }
        }
        Ok(session.generation)
    }

    /// Re-authenticate after a login-required rejection, but only when the
    /// session is still at the generation the caller used. An observer of a
    /// stale generation adopts the newer session, and any caller inside a
    /// failed login's backoff window shares that failure instead of issuing
    /// further logins against the rate-limited login route.
    async fn refresh_session(&self, observed_generation: u64) -> Result<(), ApiError> {
        let mut session = self.session.lock().await;
        if session.generation != observed_generation && session.authenticated {
            return Ok(());
        }
        if let Some(shared) = shared_failure(&session) {
            return Err(shared);
        }
        session.authenticated = false;
        match self.login(&mut session).await {
            Ok(()) => Ok(()),
            Err(error) => {
                record_failure(&mut session, &error);
                Err(error)
            }
        }
    }

    /// Log in, detecting the console family on first use: `UniFi OS`
    /// answers at `/api/auth/login`, while a standalone controller has no
    /// such route (404) and uses `/api/login`.
    async fn login(&self, session: &mut SessionState) -> Result<(), ApiError> {
        let kind = if let Some(kind) = session.kind {
            kind
        } else {
            let probe = self.send_login(&["api", "auth", "login"]).await?;
            let status = probe.status();
            if status == StatusCode::NOT_FOUND {
                drop(http::read_bounded_body(probe).await);
                session.kind = Some(ConsoleKind::Standalone);
                ConsoleKind::Standalone
            } else if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                // A transient response proves nothing about routing: surface
                // the failure without latching a kind, so the next attempt
                // re-probes instead of permanently misrouting a standalone
                // controller probed during an outage.
                return self.finish_login(session, probe).await;
            } else {
                // Any non-transient answer proves the UniFi OS login route
                // exists, including definitive rejections.
                session.kind = Some(ConsoleKind::UnifiOs);
                return self.finish_login(session, probe).await;
            }
        };
        let segments: &[&str] = match kind {
            ConsoleKind::UnifiOs => &["api", "auth", "login"],
            ConsoleKind::Standalone => &["api", "login"],
        };
        let response = self.send_login(segments).await?;
        self.finish_login(session, response).await
    }

    async fn send_login(&self, segments: &[&str]) -> Result<Response, ApiError> {
        let url = http::build_url(&self.base, segments, &[])?;
        self.http
            .request(Method::POST, url)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&serde_json::json!({
                "username": self.username,
                "password": self.password.as_str(),
            }))
            .send()
            .await
            .map_err(|error| {
                ApiError::Transport(BoundedMessage::new(&error.without_url().to_string()))
            })
    }

    async fn finish_login(
        &self,
        session: &mut SessionState,
        response: Response,
    ) -> Result<(), ApiError> {
        capture_csrf_into(session, &response);
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            // Hammering a rate-limited login triggers the controller's
            // account lockout; this always surfaces and is never retried.
            return Err(http::rate_limited(response).await?);
        }
        let bytes = http::read_bounded_body(response).await?;
        if !status.is_success() {
            return Err(translate_failure(
                status.as_u16(),
                &bytes,
                RequestClass::IdempotentRead,
            ));
        }
        // A login answered 2xx can still carry a rejection envelope; the
        // session is authenticated only when no such rejection is present,
        // whether or not the rejection names a code.
        if let Some(rejected) = envelope_rejection(&bytes) {
            return Err(rejection(
                Some(status.as_u16()),
                rejected.code.as_deref(),
                &bytes,
            ));
        }
        session.authenticated = true;
        session.generation += 1;
        session.failed_login = None;
        Ok(())
    }

    async fn capture_csrf(&self, response: &Response) {
        if let Some(token) = header_value(response, CSRF_HEADER) {
            let mut session = self.session.lock().await;
            session.csrf = Some(token);
        }
    }
}

fn legacy_record_envelope(bytes: &[u8]) -> Result<serde_json::Value, ApiError> {
    let envelope: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| crate::error::decode_failure(&error, bytes))?;
    if envelope
        .get("data")
        .and_then(serde_json::Value::as_array)
        .is_none()
    {
        return Err(crate::error::decode_failure(
            &"record envelope contains no data array",
            bytes,
        ));
    }
    Ok(envelope)
}

/// Whether a legacy envelope carries an explicit `data` list. The envelope
/// decoder treats a missing list as empty, which is not evidence that the
/// controller has no records.
fn lists_data(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|envelope| {
        envelope
            .get("data")
            .is_some_and(serde_json::Value::is_array)
    })
}

/// The VPN projection and fingerprint of one `rest/networkconf` row, after
/// checking that it is the requested record.
fn vpn_network_from_row(
    row: serde_json::Map<String, serde_json::Value>,
    id: &str,
    bytes: &[u8],
) -> Result<(VpnNetworkRecord, RecordFingerprint), ApiError> {
    let fingerprint = RecordFingerprint(row.clone());
    let mut record: VpnNetworkRecord =
        serde_json::from_value(serde_json::Value::Object(row.clone()))
            .map_err(|error| crate::error::decode_failure(&error, bytes))?;
    validate_legacy_detail_id(&record.id, id, bytes, "network configuration")?;
    record.fields = row;
    Ok((record, fingerprint))
}

fn legacy_detail_row<T>(rows: Vec<T>, bytes: &[u8], kind: &str) -> Result<T, ApiError> {
    if rows.len() != 1 {
        let diagnostic = if rows.is_empty() {
            format!("{kind} response contains no row for requested id")
        } else {
            format!(
                "{kind} response contains {} rows for requested id",
                rows.len()
            )
        };
        return Err(ApiError::DecodeResponse {
            response: BoundedMessage::from_controller_bytes(bytes),
            diagnostic: BoundedMessage::new(&diagnostic),
        });
    }
    Ok(rows.into_iter().next().expect("checked one row"))
}

fn validate_legacy_detail_id(
    actual: &str,
    requested: &str,
    bytes: &[u8],
    kind: &str,
) -> Result<(), ApiError> {
    if actual != requested {
        return Err(ApiError::DecodeResponse {
            response: BoundedMessage::from_controller_bytes(bytes),
            diagnostic: BoundedMessage::new(&format!(
                "{kind} response id does not match requested id"
            )),
        });
    }
    Ok(())
}

fn capture_csrf_into(session: &mut SessionState, response: &Response) {
    if let Some(token) = header_value(response, CSRF_HEADER) {
        session.csrf = Some(token);
    }
}

fn shared_failure(session: &SessionState) -> Option<ApiError> {
    session
        .failed_login
        .as_ref()
        .filter(|failure| Instant::now() < failure.until)
        .map(|failure| failure.error.clone())
}

fn record_failure(session: &mut SessionState, error: &ApiError) {
    session.failed_login = Some(FailedLogin {
        until: Instant::now() + backoff_window(error),
        error: error.clone(),
    });
}

/// How long a failed login's outcome is shared. Rate limiting honors the
/// controller's own delay within a bounded range; any other failure gets a
/// brief burst-collapse window so one transient error cannot poison the
/// client.
fn backoff_window(error: &ApiError) -> Duration {
    match error {
        ApiError::RateLimited {
            retry_after: Some(delay),
            ..
        } => (*delay).clamp(Duration::from_secs(1), Duration::from_mins(1)),
        ApiError::RateLimited {
            retry_after: None, ..
        } => Duration::from_secs(5),
        _ => Duration::from_secs(1),
    }
}

fn validate_protect_bootstrap(bootstrap: &ProtectBootstrap) -> Result<(), ApiError> {
    validate_protect_cameras(&bootstrap.cameras)?;
    if bootstrap.nvr.id.is_empty()
        || bootstrap.nvr.id.len() > MAXIMUM_PROTECT_DEVICE_IDENTIFIER_BYTES
    {
        return Err(ApiError::SchemaMismatch {
            endpoint: "protect.bootstrap",
            path: BoundedMessage::new("nvr.id"),
            response: None,
        });
    }
    if bootstrap.nvr.model_key != "nvr" {
        return Err(ApiError::SchemaMismatch {
            endpoint: "protect.bootstrap",
            path: BoundedMessage::new("nvr.modelKey"),
            response: None,
        });
    }
    Ok(())
}

fn validate_protect_cameras(cameras: &[ProtectLocalCamera]) -> Result<(), ApiError> {
    if cameras.len() > MAXIMUM_PROTECT_CAMERAS {
        return Err(ApiError::SchemaMismatch {
            endpoint: "protect.bootstrap",
            path: BoundedMessage::new("cameras"),
            response: None,
        });
    }
    let mut ids = std::collections::BTreeSet::new();
    for camera in cameras {
        if camera.id.is_empty() || camera.id.len() > MAXIMUM_PROTECT_DEVICE_IDENTIFIER_BYTES {
            return Err(ApiError::SchemaMismatch {
                endpoint: "protect.bootstrap",
                path: BoundedMessage::new("cameras.id"),
                response: None,
            });
        }
        if camera.model_key != "camera" {
            return Err(ApiError::SchemaMismatch {
                endpoint: "protect.bootstrap",
                path: BoundedMessage::new("cameras.modelKey"),
                response: None,
            });
        }
        if !ids.insert(&camera.id) {
            return Err(ApiError::SchemaMismatch {
                endpoint: "protect.bootstrap",
                path: BoundedMessage::new("duplicate cameras.id"),
                response: None,
            });
        }
    }
    Ok(())
}

fn protect_decode_error_kind(error: &ApiError) -> &'static str {
    match error {
        ApiError::InvalidJson { .. } => "invalid_json",
        ApiError::SchemaMismatch { .. } => "schema_mismatch",
        ApiError::ResponseTooLarge { .. } => "oversized_body",
        _ => "upstream_failure",
    }
}

fn log_protect_response_rejection(endpoint: &'static str, status: u16, error: &ApiError) {
    if let ApiError::ResponseTooLarge { limit } = error {
        warn!(
            endpoint,
            status,
            response_bytes_at_least = limit.saturating_add(1),
            error_kind = "oversized_body",
            "Protect response rejected"
        );
    } else {
        warn!(
            endpoint,
            status,
            error_kind = protect_decode_error_kind(error),
            "Protect response rejected"
        );
    }
}

fn header_value(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

impl ApiError {
    /// Whether the controller reported an expired or missing session. On a
    /// write this proves nothing about whether the write took effect, and on
    /// a read it proves nothing about the record.
    #[must_use]
    pub fn is_session_expiry(&self) -> bool {
        is_login_required(self)
    }
}

fn is_login_required(error: &ApiError) -> bool {
    matches!(error, ApiError::Rejected { code, .. } if code.as_str() == LOGIN_REQUIRED_CODE)
        || matches!(error, ApiError::Status { status: 401, .. })
}

/// Translate a non-success HTTP response while retaining its controller detail.
fn translate_failure(status: u16, bytes: &[u8], _class: RequestClass) -> ApiError {
    if status == 401 {
        return ApiError::Status {
            status,
            message: BoundedMessage::from_controller_bytes(bytes),
        };
    }
    match envelope_rejection(bytes) {
        Some(rejected) => rejection(Some(status), rejected.code.as_deref(), bytes),
        None => ApiError::Status {
            status,
            message: BoundedMessage::from_controller_bytes(bytes),
        },
    }
}

/// The `meta.msg` of a rejection envelope, when the body carries one.
/// A rejection envelope carried in a response body: `meta.rc` present and
/// not `ok`, with its optional `meta.msg`, since the controller can reject
/// without naming a code.
struct EnvelopeRejection {
    code: Option<String>,
}

fn envelope_rejection(bytes: &[u8]) -> Option<EnvelopeRejection> {
    let value = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let rc = value
        .get("meta")
        .and_then(|meta| meta.get("rc"))
        .and_then(serde_json::Value::as_str)?;
    if rc == "ok" {
        return None;
    }
    Some(EnvelopeRejection {
        code: value
            .get("meta")
            .and_then(|meta| meta.get("msg"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

/// Keep the controller's rejection body while retaining its code for session handling.
fn rejection(status: Option<u16>, code: Option<&str>, bytes: &[u8]) -> ApiError {
    ApiError::Rejected {
        status,
        code: BoundedMessage::new(code.unwrap_or_default()),
        message: BoundedMessage::from_controller_bytes(bytes),
    }
}

fn finish_protect_event_page(
    start: u64,
    end: u64,
    limit: u32,
    mut events: Vec<ProtectEvent>,
) -> Result<ProtectEventPage, ApiError> {
    if events
        .iter()
        .any(|event| event.id.is_empty() || event.id.len() > MAXIMUM_EVENT_IDENTIFIER_BYTES)
    {
        return Err(ApiError::Decode(BoundedMessage::new(
            "Protect event response contains an invalid event id",
        )));
    }
    if events.iter().any(|event| event.start > end) {
        return Err(ApiError::Decode(BoundedMessage::new(
            "Protect event response exceeded its requested end",
        )));
    }
    if events.windows(2).any(|pair| pair[0].start < pair[1].start) {
        return Err(ApiError::Decode(BoundedMessage::new(
            "Protect event response was not ordered newest first",
        )));
    }

    let page_limit = usize::try_from(limit)
        .map_err(|_| ApiError::Config("Protect event page limit overflowed".to_owned()))?;
    if events.len() > page_limit + 1 {
        return Err(ApiError::Decode(BoundedMessage::new(
            "Protect event response exceeded its requested limit",
        )));
    }
    let lookahead_start =
        (events.len() > page_limit).then(|| events.pop().expect("lookahead row exists").start);
    let scanned_rows = events.len();
    if let Some(first_older) = events.iter().position(|event| event.start < start) {
        events.truncate(first_older);
        return Ok(ProtectEventPage {
            events,
            scanned_rows,
            next: None,
        });
    }
    let Some(lookahead_start) = lookahead_start else {
        return Ok(ProtectEventPage {
            events,
            scanned_rows,
            next: None,
        });
    };
    if lookahead_start < start {
        return Ok(ProtectEventPage {
            events,
            scanned_rows,
            next: None,
        });
    }

    let boundary_start = events.last().map(|event| event.start).ok_or_else(|| {
        ApiError::Decode(BoundedMessage::new(
            "Protect event page could not establish a continuation",
        ))
    })?;
    let next_end = if boundary_start == lookahead_start {
        while events
            .last()
            .is_some_and(|event| event.start == boundary_start)
        {
            events.pop();
        }
        if events.is_empty() {
            return Err(ApiError::Decode(BoundedMessage::new(
                "Protect event page boundary exceeds the requested limit; retry with a higher limit",
            )));
        }
        boundary_start
    } else {
        let Some(next_end) = boundary_start.checked_sub(1) else {
            return Ok(ProtectEventPage {
                events,
                scanned_rows,
                next: None,
            });
        };
        next_end
    };
    Ok(ProtectEventPage {
        events,
        scanned_rows,
        next: Some(ProtectEventContinuation { next_end }),
    })
}

/// The lowercase colon-separated form of a device MAC. The value becomes a
/// request path segment, so anything else is refused before a request is made.
fn canonical_device_mac(mac: &str) -> Result<String, ApiError> {
    let groups: Vec<&str> = mac.split(':').collect();
    let valid = groups.len() == 6
        && groups
            .iter()
            .all(|group| group.len() == 2 && group.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if valid {
        Ok(mac.to_ascii_lowercase())
    } else {
        Err(ApiError::Config(
            "device MAC must be six colon-separated hexadecimal pairs".to_owned(),
        ))
    }
}
