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

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSummary {
    pub id: String,
    pub name: Option<String>,
    pub model: Option<String>,
    pub mac_address: Option<String>,
    pub ip_address: Option<String>,
    pub state: Option<String>,
    pub firmware_version: Option<String>,
}

/// Compact detail for one adopted device, including port and radio tables.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceDetail {
    pub id: String,
    pub name: Option<String>,
    pub model: Option<String>,
    pub mac_address: Option<String>,
    pub ip_address: Option<String>,
    pub state: Option<String>,
    pub firmware_version: Option<String>,
    pub interfaces: Option<DeviceInterfaces>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInterfaces {
    #[serde(default)]
    pub ports: Vec<DevicePort>,
    #[serde(default)]
    pub radios: Vec<DeviceRadio>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePort {
    pub idx: Option<u32>,
    pub state: Option<String>,
    pub connector: Option<String>,
    pub speed_mbps: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRadio {
    pub wlan_standard: Option<String>,
    pub frequency_g_hz: Option<f64>,
    pub channel_width_m_hz: Option<u32>,
    pub channel: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatistics {
    pub uptime_sec: Option<u64>,
    pub cpu_utilization_pct: Option<f64>,
    pub memory_utilization_pct: Option<f64>,
    pub uplink: Option<UplinkStatistics>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UplinkStatistics {
    pub tx_rate_bps: Option<u64>,
    pub rx_rate_bps: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSummary {
    pub id: String,
    pub name: Option<String>,
    /// `WIRED`, `WIRELESS`, or a future controller-defined kind.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub mac_address: Option<String>,
    pub ip_address: Option<String>,
    pub connected_at: Option<String>,
    pub uplink_device_id: Option<String>,
}

/// Connected client detail from the official Integration API.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientDetail {
    pub id: String,
    pub mac_address: Option<String>,
    pub access: Option<ClientAccess>,
}

/// Guest access is reported by the official API on a connected client.
#[derive(Debug, Clone, Deserialize)]
pub struct ClientAccess {
    #[serde(rename = "type")]
    pub kind: String,
    pub authorized: Option<bool>,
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

/// One persisted hotspot voucher from the official list or detail endpoint.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherDetails {
    pub id: String,
    pub code: String,
    pub name: String,
    pub created_at: String,
    pub expired: bool,
    pub authorized_guest_count: u64,
    pub time_limit_minutes: u32,
    pub activated_at: Option<String>,
    pub expires_at: Option<String>,
    pub authorized_guest_limit: Option<u64>,
    pub data_usage_limit_m_bytes: Option<u64>,
    pub rx_rate_limit_kbps: Option<u64>,
    pub tx_rate_limit_kbps: Option<u64>,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallZone {
    pub id: String,
    pub name: Option<String>,
}

/// Zone-based firewall policy with its match semantics: the ordering
/// index, protocol scope, and the source and destination endpoints that say
/// what the policy governs.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicy {
    pub id: String,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub logging_enabled: Option<bool>,
    /// Earlier controllers report a string; current controllers report an
    /// object with a `type` discriminator and action settings.
    pub action: Option<serde_json::Value>,
    /// Evaluation order.
    pub index: Option<i64>,
    /// Which IP protocols the policy matches. The policy record names this
    /// `ipProtocolScope`.
    pub ip_protocol_scope: Option<serde_json::Value>,
    pub source: Option<PolicyEndpoint>,
    pub destination: Option<PolicyEndpoint>,
}

/// One side of a zone-based policy match.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEndpoint {
    pub zone_id: Option<String>,
    pub port: Option<String>,
}

/// One subsystem row from the legacy `stat/health` read. Legacy API fields
/// are `snake_case` on the wire, so no rename applies.
#[derive(Debug, Clone, Deserialize)]
pub struct HealthSubsystem {
    pub subsystem: Option<String>,
    pub status: Option<String>,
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
        ClientAction, DeviceAction, DeviceSummary, GuestAuthorizationLimits, Page, PortAction,
        VoucherCreate,
    };

    #[test]
    fn response_projections_tolerate_unknown_upstream_fields() {
        let page: Page<DeviceSummary> = serde_json::from_value(serde_json::json!({
            "offset": 0,
            "limit": 25,
            "count": 1,
            "totalCount": 1,
            "futureEnvelopeField": true,
            "data": [{
                "id": "d1",
                "name": "Office Switch",
                "macAddress": "aa:bb:cc:dd:ee:ff",
                "futureDeviceField": {"nested": [1, 2]},
            }],
        }))
        .expect("unknown fields are tolerated");
        assert_eq!(page.total_count, 1);
        assert_eq!(page.data[0].id, "d1");
        assert_eq!(
            page.data[0].mac_address.as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(page.data[0].model, None);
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

/// Traffic rule from the legacy `rest/trafficrule` read, with the match
/// fields that say what the rule governs.
#[derive(Debug, Clone, Deserialize)]
pub struct TrafficRule {
    #[serde(rename = "_id")]
    pub id: String,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    pub action: Option<String>,
    /// What the rule matches, such as `INTERNET`, `DOMAIN`, or `IP`.
    pub matching_target: Option<String>,
    pub network_id: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Traffic route from the legacy `rest/trafficroute` read, with the match
/// and target fields that say what the route steers where.
#[derive(Debug, Clone, Deserialize)]
pub struct TrafficRoute {
    #[serde(rename = "_id")]
    pub id: String,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    /// What the route matches, such as `INTERNET`, `DOMAIN`, or `IP`.
    pub matching_target: Option<String>,
    pub network_id: Option<String>,
    /// Egress interface the matched traffic is steered onto.
    pub interface: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// One currently connected client from the legacy `stat/sta` read. Legacy
/// API fields are `snake_case` on the wire, so no rename applies. Every
/// field is controller-reported and untrusted.
#[derive(Debug, Clone, Deserialize)]
pub struct ActiveClient {
    pub mac: Option<String>,
    /// Operator-assigned alias.
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub oui: Option<String>,
    pub ip: Option<String>,
    pub essid: Option<String>,
    pub vlan: Option<u16>,
    pub network: Option<String>,
    pub ap_mac: Option<String>,
    pub channel: Option<u16>,
    pub radio: Option<String>,
    /// Signal strength in dBm; wireless only.
    pub signal: Option<i32>,
    pub rssi: Option<i32>,
    pub tx_bytes: Option<u64>,
    pub rx_bytes: Option<u64>,
    #[serde(rename = "wired-tx_bytes")]
    pub wired_tx_bytes: Option<u64>,
    #[serde(rename = "wired-rx_bytes")]
    pub wired_rx_bytes: Option<u64>,
    /// Seconds since association.
    pub uptime: Option<u64>,
    /// Epoch seconds.
    pub last_seen: Option<u64>,
    pub is_wired: Option<bool>,
    pub use_fixedip: Option<bool>,
    pub fixed_ip: Option<String>,
}

/// One configured network from the legacy `rest/networkconf` read. Legacy
/// API fields are `snake_case` on the wire, so no rename applies.
#[derive(Debug, Clone, Deserialize)]
pub struct NetworkConf {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: Option<String>,
    /// `corporate`, `guest`, `wan`, `vlan-only`, or a future purpose.
    pub purpose: Option<String>,
    pub vlan: Option<u16>,
    pub ip_subnet: Option<String>,
    pub enabled: Option<bool>,
    pub dhcpd_enabled: Option<bool>,
    pub dhcpd_start: Option<String>,
    pub dhcpd_stop: Option<String>,
}

/// One VPN record from the legacy `rest/networkconf/{id}` read: the few
/// properties a VPN update decides on, plus every property the controller
/// stores. Site-to-site tunnels, remote-user VPN servers, and VPN clients all
/// live in this collection beside LAN and WAN networks.
///
/// `fields` holds controller configuration, including pre-shared keys and
/// private keys, so the [`Debug`] form lists only the record id and how many
/// properties it holds, and the structure must never be logged.
#[derive(Clone, Deserialize)]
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

impl std::fmt::Debug for VpnNetworkRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VpnNetworkRecord")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("vpn_type", &self.vpn_type)
            .field("properties", &self.fields.len())
            .finish_non_exhaustive()
    }
}

/// One configured wireless network from the legacy `rest/wlanconf` read.
/// `x_passphrase` is a controller configuration value.
/// and never log the structure.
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

/// Neighboring access point from the legacy `stat/rogueap` read.
#[derive(Debug, Clone, Deserialize)]
pub struct RogueAp {
    pub bssid: Option<String>,
    pub essid: Option<String>,
    pub channel: Option<u32>,
    pub rssi: Option<i32>,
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
