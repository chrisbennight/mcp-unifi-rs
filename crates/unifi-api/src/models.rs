//! Typed request models and compact response projections for the controller APIs.
//!
//! Response projections accept unknown fields so controller extensions do not
//! break compact workflows. Complete record readers retain the selected source
//! fields independently. Request models encode the parameter sets advertised by
//! typed tools and are checked against the published API contracts.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ApiError;

/// One page of a paginated collection.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    pub offset: u64,
    pub limit: u64,
    /// Records in this page.
    pub count: u64,
    pub total_count: u64,
    pub data: Vec<T>,
}

/// Offset/limit coordinates for one page request.
#[derive(Debug, Clone, Copy)]
pub struct PageRequest {
    pub offset: u64,
    pub limit: u32,
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 100,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationInfo {
    pub application_version: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteSummary {
    pub id: String,
    pub name: Option<String>,
    pub internal_reference: Option<String>,
}

/// Read an optional field that only adds detail. A value of another type is
/// treated as absent here, so that it does not fail the whole record; the
/// complete record returned beside the typed fields still holds it.
pub(crate) fn value_or_absent<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    serde_json::Value::deserialize(deserializer).map(|value| serde_json::from_value(value).ok())
}

/// Connected client detail from the official Integration API.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientDetail {
    pub id: String,
    pub mac_address: Option<String>,
    pub access: Option<ClientAccess>,
    /// The client exactly as the controller reported it.
    #[serde(skip)]
    pub record: serde_json::Value,
}

/// Guest access is reported by the official API on a connected client.
#[derive(Debug, Clone, Deserialize)]
pub struct ClientAccess {
    #[serde(rename = "type")]
    pub kind: String,
    pub authorized: Option<bool>,
    #[serde(default, deserialize_with = "value_or_absent")]
    pub authorization: Option<GuestAuthorization>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestAuthorization {
    pub authorization_method: String,
    pub authorized_at: String,
    pub expires_at: String,
    pub data_usage_limit_m_bytes: Option<u64>,
    pub rx_rate_limit_kbps: Option<u64>,
    pub tx_rate_limit_kbps: Option<u64>,
    pub usage: Option<GuestAuthorizationUsage>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestAuthorizationUsage {
    pub bytes: u64,
    pub duration_sec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Optional limits the official guest authorization action accepts.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestAuthorizationLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_limit_minutes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_usage_limit_m_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limit_kbps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limit_kbps: Option<u64>,
}

/// Action responses identify both the granted and revoked authorization.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestActionResponse {
    pub action: String,
    pub granted_authorization: Option<GuestAuthorization>,
    pub revoked_authorization: Option<GuestAuthorization>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Voucher {
    /// Creation responses can be incomplete; the caller still receives every
    /// row so it can assess what the controller returned.
    pub id: Option<String>,
    pub code: Option<String>,
    pub name: Option<String>,
    pub created_at: Option<String>,
}

/// Request envelope for creating hotspot vouchers.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherCreate {
    pub name: String,
    /// Number of vouchers to generate.
    pub count: u32,
    pub time_limit_minutes: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized_guest_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_usage_limit_m_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limit_kbps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limit_kbps: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherCreateResponse {
    pub vouchers: Vec<Voucher>,
}

/// Actions the Integration API accepts on a device.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "action")]
pub enum DeviceAction {
    #[serde(rename = "RESTART")]
    Restart,
}

/// Actions the Integration API accepts on one switch port.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "action")]
pub enum PortAction {
    #[serde(rename = "POWER_CYCLE")]
    PowerCycle,
}

/// Actions the Integration API accepts on a client.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "action")]
pub enum ClientAction {
    #[serde(rename = "AUTHORIZE_GUEST_ACCESS")]
    AuthorizeGuestAccess {
        #[serde(flatten)]
        limits: GuestAuthorizationLimits,
    },
    #[serde(rename = "UNAUTHORIZE_GUEST_ACCESS")]
    UnauthorizeGuestAccess,
}

#[cfg(test)]
mod tests {
    use super::{
        ClientAction, DeviceAction, GuestAuthorizationLimits, Page, PortAction, SiteSummary,
        VoucherCreate,
    };

    #[test]
    fn response_models_tolerate_unknown_upstream_fields() {
        let page: Page<SiteSummary> = serde_json::from_value(serde_json::json!({
            "offset": 0,
            "limit": 25,
            "count": 1,
            "totalCount": 1,
            "futureEnvelopeField": true,
            "data": [{
                "id": "s1",
                "name": "Home",
                "futureSiteField": {"nested": [1, 2]},
            }],
        }))
        .expect("unknown fields are tolerated");
        assert_eq!(page.total_count, 1);
        assert_eq!(page.data[0].id, "s1");
        assert_eq!(page.data[0].internal_reference, None);
    }

    #[test]
    fn action_envelopes_serialize_to_the_exact_wire_shape() {
        assert_eq!(
            serde_json::to_value(DeviceAction::Restart).expect("serialize"),
            serde_json::json!({"action": "RESTART"})
        );
        assert_eq!(
            serde_json::to_value(PortAction::PowerCycle).expect("serialize"),
            serde_json::json!({"action": "POWER_CYCLE"})
        );
        assert_eq!(
            serde_json::to_value(ClientAction::AuthorizeGuestAccess {
                limits: GuestAuthorizationLimits::default(),
            })
            .expect("serialize"),
            serde_json::json!({"action": "AUTHORIZE_GUEST_ACCESS"})
        );
        assert_eq!(
            serde_json::to_value(ClientAction::UnauthorizeGuestAccess).expect("serialize"),
            serde_json::json!({"action": "UNAUTHORIZE_GUEST_ACCESS"})
        );
    }

    #[test]
    fn voucher_creation_serializes_camel_case_and_omits_absent_options() {
        let minimal = VoucherCreate {
            name: "guests".to_owned(),
            count: 2,
            time_limit_minutes: 1440,
            authorized_guest_limit: None,
            data_usage_limit_m_bytes: None,
            rx_rate_limit_kbps: None,
            tx_rate_limit_kbps: None,
        };
        assert_eq!(
            serde_json::to_value(&minimal).expect("serialize"),
            serde_json::json!({"name": "guests", "count": 2, "timeLimitMinutes": 1440})
        );

        let full = VoucherCreate {
            authorized_guest_limit: Some(1),
            data_usage_limit_m_bytes: Some(1024),
            rx_rate_limit_kbps: Some(100_000),
            tx_rate_limit_kbps: Some(2),
            ..minimal
        };
        assert_eq!(
            serde_json::to_value(&full).expect("serialize"),
            serde_json::json!({
                "name": "guests",
                "count": 2,
                "timeLimitMinutes": 1440,
                "authorizedGuestLimit": 1,
                "dataUsageLimitMBytes": 1024,
                "rxRateLimitKbps": 100_000,
                "txRateLimitKbps": 2,
            })
        );
    }
}

/// Port forward from the legacy `rest/portforward` read.
#[derive(Debug, Clone, Deserialize)]
pub struct PortForward {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub src: Option<String>,
    pub fwd: Option<String>,
    pub fwd_port: Option<String>,
    pub dst_port: Option<String>,
    pub proto: Option<String>,
}

/// A partial update to one port forward, sent to the legacy
/// `rest/portforward/{id}` route. Only the fields the caller set are
/// serialized, so an absent field is left alone rather than cleared. Field
/// names match [`PortForward`].
#[derive(Debug, Default, Clone, Serialize)]
pub struct PortForwardPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fwd_port: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
}

impl PortForwardPatch {
    /// Whether the patch would send no fields, which would be a mutation
    /// that cannot change anything.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.enabled.is_none()
            && self.src.is_none()
            && self.fwd.is_none()
            && self.fwd_port.is_none()
            && self.dst_port.is_none()
            && self.proto.is_none()
    }
}

/// One VPN record from the legacy `rest/networkconf/{id}` read: the few
/// properties a VPN update decides on, plus every property the controller
/// stores. Site-to-site tunnels, remote-user VPN servers, and VPN clients all
/// live in this collection beside LAN and WAN networks.
#[derive(Debug, Clone, Deserialize)]
pub struct VpnNetworkRecord {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(default, deserialize_with = "text_or_json")]
    pub name: Option<String>,
    /// `site-vpn`, `remote-user-vpn`, `vpn-client`, or a non-VPN purpose.
    #[serde(default, deserialize_with = "text_or_json")]
    pub purpose: Option<String>,
    /// Controller-reported VPN kind, such as `ipsec-vpn` or `wireguard-server`.
    #[serde(default, deserialize_with = "text_or_json")]
    pub vpn_type: Option<String>,
    /// The official Integration API id of the same tunnel or server, when the
    /// controller reports one.
    #[serde(default, deserialize_with = "text_or_json")]
    pub external_id: Option<String>,
    /// `auto` or `manual` on remote-user VPN servers.
    #[serde(default, deserialize_with = "text_or_json")]
    pub setting_preference: Option<String>,
    /// Every property of the record exactly as the controller reported it.
    #[serde(skip)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// A text property, or `None` when it is absent or null. These properties only
/// describe the record, so a value of another type is kept as its JSON text
/// and does not block an edit that does not depend on it.
fn text_or_json<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.map(|value| match value {
        serde_json::Value::String(text) => text,
        other => other.to_string(),
    }))
}

/// One configured wireless network from the legacy `rest/wlanconf` read.
/// `x_passphrase` is a controller configuration value.
#[derive(Debug, Clone, Deserialize)]
pub struct WlanConf {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    /// Security mode such as `wpapsk` or `open`.
    pub security: Option<String>,
    pub x_passphrase: Option<String>,
    /// Backing network id, resolvable against `rest/networkconf`.
    pub networkconf_id: Option<String>,
    pub hide_ssid: Option<bool>,
    pub radius_profile_id: Option<String>,
}

/// A partial update to one wireless network, sent to the legacy
/// `rest/wlanconf/{id}` route. Only the fields the caller set are serialized,
/// so an absent field is "leave alone" rather than "clear".
///
/// The controller merges rather than replaces, but it also accepts a write
/// and then silently discards individual fields, so a caller must confirm
/// persistence by reading the resource back instead of trusting the
/// acknowledgement. Field names match [`WlanConf`], so a value read from a
/// controller can be written back under the same name.
#[derive(Default, Clone, Serialize)]
pub struct WlanPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Security mode such as `wpapsk` or `open`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    /// Controller configuration value sent only when the caller supplies it.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "secret_field"
    )]
    pub x_passphrase: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hide_ssid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radius_profile_id: Option<String>,
}

/// Write the secret's inner value onto the wire. The zeroizing container has
/// no serializer of its own, and the request body is the one place the value
/// legitimately travels.
#[expect(
    clippy::ref_option,
    reason = "serde's serialize_with hook is called with a reference to the field itself"
)]
fn secret_field<S: serde::Serializer>(
    value: &Option<Zeroizing<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(secret) => serializer.serialize_str(secret.as_str()),
        None => serializer.serialize_none(),
    }
}

impl WlanPatch {
    /// Whether the patch would send no fields at all. An empty patch is a
    /// caller mistake: it would produce an upstream write that cannot change
    /// anything while still counting as a mutation.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.enabled.is_none()
            && self.security.is_none()
            && self.x_passphrase.is_none()
            && self.hide_ssid.is_none()
            && self.radius_profile_id.is_none()
    }
}

/// Per-application deep-packet-inspection counters from `stat/sitedpi`.
#[derive(Debug, Clone, Deserialize)]
pub struct DpiApplication {
    pub app: u32,
    pub cat: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// A recognized application, or the original record when it is not one.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum DpiApplicationRecord {
    Application(DpiApplication),
    Unrecognized(serde_json::Value),
}

/// Legacy controllers return either a table with `by_app` or flat rows.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum DpiRecord {
    Table { by_app: Vec<DpiApplicationRecord> },
    Flat(DpiApplicationRecord),
}

/// Usable counters and the original records that could not be interpreted.
#[derive(Debug, Default)]
pub struct DpiReport {
    pub applications: Vec<DpiApplication>,
    pub unrecognized_records: Vec<serde_json::Value>,
    pub availability: DpiAvailability,
    /// Original controller failure when HTTP 404 or 405 means this endpoint is unavailable.
    pub unsupported_response: Option<ApiError>,
}

/// Availability classified only from the DPI endpoint's own response.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DpiAvailability {
    #[default]
    Reported,
    Unsupported,
    Unrecognized,
}

impl DpiReport {
    pub(crate) fn from_records(records: Vec<DpiRecord>) -> Self {
        let mut report = Self::default();
        for record in records {
            match record {
                DpiRecord::Table { by_app } => {
                    for application in by_app {
                        report.add(application);
                    }
                }
                DpiRecord::Flat(application) => report.add(application),
            }
        }
        report
    }

    fn add(&mut self, record: DpiApplicationRecord) {
        match record {
            DpiApplicationRecord::Application(application) => self.applications.push(application),
            DpiApplicationRecord::Unrecognized(record) => self.unrecognized_records.push(record),
        }
    }
}

/// One hourly WAN throughput sample from the legacy site report.
#[derive(Debug, Clone, Deserialize)]
pub struct SiteWanSample {
    /// Epoch milliseconds for the hour bucket.
    pub time: Option<u64>,
    #[serde(rename = "wan-tx_bytes")]
    pub wan_tx_bytes: Option<f64>,
    #[serde(rename = "wan-rx_bytes")]
    pub wan_rx_bytes: Option<f64>,
}
