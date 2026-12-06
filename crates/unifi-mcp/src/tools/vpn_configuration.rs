//! Typed VPN configuration for `vpn.configure`, using the controller's own
//! `rest/networkconf` field names.
//!
//! Site-to-site tunnels, remote-user VPN servers, and VPN clients share one
//! controller collection with LAN and WAN networks, so the tool creates only
//! records with a VPN `purpose`, and reads each existing record first and
//! changes or deletes it only when its `purpose` is a VPN purpose. Values are
//! checked for type, shape, and size only; the controller decides which values
//! and combinations it accepts, and the readback reports what it stored.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Map, Value};
use unifi_api::{
    ApiError, NetworkPolicyCollection, RecordFingerprint, SiteInventoryKind,
    models::{PageRequest, VpnNetworkRecord},
};
use x25519_dalek::{PublicKey, StaticSecret};

use super::{
    CallToolRequestParams, CallToolResult, Deserialize, FieldOutcome, JsonSchema,
    MAXIMUM_POLICY_REQUEST_BYTES, McpError, NETWORK_ACTION_READBACK_BUDGET,
    NETWORK_ACTION_RESPONSE_RESERVE, PlannedChange, Serialize, UnifiMcp, api_error,
    legacy_configuration::validate_id, mutation, parse, structured,
    structured_with_accepted_response,
};
use unifi_api::BoundedMessage;

/// `purpose` values of the records this tool may change.
const VPN_PURPOSES: &[&str] = &["site-vpn", "remote-user-vpn", "vpn-client"];

/// Longest value of an ordinary text field, in bytes.
const MAXIMUM_TEXT_BYTES: usize = 1024;
/// Longest value of a field that holds a certificate, key file, or complete
/// client configuration file, in bytes.
const MAXIMUM_DOCUMENT_BYTES: usize = 64 * 1024;
/// Most entries in one list field.
const MAXIMUM_LIST_ENTRIES: usize = 256;

/// Fields that hold whole documents rather than short values.
const DOCUMENT_FIELDS: &[&str] = &[
    "openvpn_configuration",
    "wireguard_client_configuration_file",
    "x_openvpn_shared_secret_key",
    "x_auth_key",
    "x_ca_crt",
    "x_ca_key",
    "x_dh_key",
    "x_server_crt",
    "x_server_key",
    "x_shared_client_crt",
    "x_shared_client_key",
];

/// Official records scanned while looking for a record's origin. A larger
/// inventory leaves the origin unknown and says so.
const ORIGIN_SCAN_CEILING: u64 = 1000;

/// Official records requested per page during the origin lookup.
const ORIGIN_PAGE_ROWS: u64 = 200;
/// Time allowed for the optional origin lookup before the origin is reported
/// unknown, so it can never use up the time a write needs.
const ORIGIN_LOOKUP_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// Groups of `IPsec` fields that describe the same setting. The controller can
/// hold the generic field, the IKE field, and the ESP field at once and can
/// derive one from another, so naming one shows the others the record holds.
const RELATED_IPSEC_FIELDS: &[&[&str]] = &[
    &[
        "ipsec_encryption",
        "ipsec_ike_encryption",
        "ipsec_esp_encryption",
    ],
    &["ipsec_hash", "ipsec_ike_hash", "ipsec_esp_hash"],
    &["ipsec_dh_group", "ipsec_ike_dh_group", "ipsec_esp_dh_group"],
    &["ipsec_ike_lifetime", "ipsec_esp_lifetime"],
];

/// Official records scanned per collection while looking for records that
/// reference a VPN about to be deleted. A larger collection is reported as an
/// incomplete search.
const DEPENDENT_SCAN_CEILING: u64 = 1000;
/// Matching records listed per kind of dependent; the result gives the full
/// count when there are more.
const DEPENDENT_DISPLAY_LIMIT: usize = 50;
/// Time allowed for the dependent search before each unfinished part is
/// reported incomplete.
const DEPENDENT_LOOKUP_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// Length of a base64-encoded 32-byte `WireGuard` key.
const GENERATED_KEY_LENGTH: usize = 44;

/// `vpn_type` values whose records hold a `WireGuard` key pair of their own.
const WIREGUARD_TYPES: &[&str] = &["wireguard-server", "wireguard-client"];

/// What `vpn.configure` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) enum VpnConfigureOperation {
    /// Create one VPN record from the named fields. Needs `configuration`
    /// with `purpose` and `vpn_type`, and no `id`.
    Create,
    /// Change named fields of one existing VPN record. Needs `id` and
    /// `configuration`.
    Update,
    /// Delete one existing VPN record. Needs `id` and no `configuration`.
    Delete,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct VpnConfigureInput {
    operation: VpnConfigureOperation,
    /// The `_id` of the `rest/networkconf` record. Required for update and
    /// delete; not accepted for create.
    #[serde(default)]
    id: Option<String>,
    /// The fields to set, under the controller's own names. Only named
    /// fields are sent. Required for create and update; not accepted for
    /// delete.
    #[serde(default)]
    configuration: Option<VpnConfiguration>,
    /// Apply the change. Absent or false previews it without writing.
    #[serde(default)]
    confirm: bool,
}

/// VPN settings of one `rest/networkconf` record under the controller's own
/// names. Every field is optional and is sent only when named. `_id` and
/// `site_id` cannot be set, and `vpn_type` can be set only when creating.
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = without_null)]
pub(super) struct VpnConfiguration {
    // Shared settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    /// Only `site-vpn`, `remote-user-vpn`, or `vpn-client`; a VPN record cannot become a LAN or WAN network. Required for create.
    #[serde(skip_serializing_if = "Option::is_none")]
    purpose: Option<String>,
    /// The kind of VPN, such as `ipsec-vpn`, `wireguard-server`, or `openvpn-client`. Required for create; cannot be changed by update.
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_subnet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_stop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_dns_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_dns_1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_dns_2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_dns_3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_dns_4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_wins_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_wins_1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcpd_wins_2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    firewall_zone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface_mtu: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface_mtu_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mss_clamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mss_clamp_mss: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_distance: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    setting_preference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    radiusprofile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    require_mschapv2: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_binding_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_client_configuration_remote_ip_override: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_client_configuration_remote_ip_override_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_client_default_route: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_client_pull_dns: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_vpn_subnets_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_vpn_networkconf_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_vpn_subnets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_vpn_subnets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_vpn_dynamic_subnets_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_site_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_site_subnets: Option<Vec<String>>,
    // IPsec.
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_key_exchange: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_encryption: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_dh_group: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_ike_encryption: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_ike_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_ike_dh_group: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_ike_lifetime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_esp_encryption: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_esp_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_esp_dh_group: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_esp_lifetime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_pfs: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_dynamic_routing: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_separate_ikev2_networks: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_local_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_peer_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_local_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_local_identifier_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_remote_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_remote_identifier_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_tunnel_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipsec_tunnel_ip_enabled: Option<bool>,
    /// Pre-shared key for `IPsec` and L2TP. Sensitive input; returned in the result.
    #[serde(skip_serializing_if = "Option::is_none")]
    x_ipsec_pre_shared_key: Option<String>,
    // OpenVPN.
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_local_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_local_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_local_wan_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_remote_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_remote_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_remote_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_encryption_cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_compression_disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_configuration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_configuration_filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_openvpn_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_openvpn_shared_secret_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_auth_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_ca_crt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_ca_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_dh_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_server_crt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_server_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_shared_client_crt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_shared_client_key: Option<String>,
    // WireGuard.
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_interface_binding_mode_ip_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_local_wan_ip: Option<String>,
    /// Public key of this server or client. On create, derived from the private key when not named.
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_public_key: Option<String>,
    /// Server or client private key. Sensitive input; returned in the result. On create, generated by this server when neither it nor a client configuration file is named.
    #[serde(skip_serializing_if = "Option::is_none")]
    x_wireguard_private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_configuration_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_configuration_filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_peer_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_peer_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_peer_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_preshared_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_client_preshared_key_enabled: Option<bool>,
    // L2TP.
    #[serde(skip_serializing_if = "Option::is_none")]
    l2tp_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l2tp_local_wan_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l2tp_allow_weak_ciphers: Option<bool>,
    // PPTP client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pptpc_server_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pptpc_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_pptpc_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pptpc_require_mppe: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pptpc_route_distance: Option<i64>,
    // Identity (UID) VPN server.
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_vpn_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_policy_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_policy_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_public_gateway_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_traffic_rules_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_traffic_rules_allowed_ips_and_hostnames: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_vpn_custom_routing: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_vpn_default_dns_suffix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_vpn_masquerade_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_vpn_max_connection_time_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_vpn_sync_public_ip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid_workspace_url: Option<String>,
}

/// A field the caller did not name that describes the same setting as one it
/// did, with its value in the record.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct RelatedField {
    field: String,
    value: Value,
}

/// Where the record came from, according to the official Integration API.
#[derive(Debug, Clone, Default, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) struct VpnOrigin {
    /// The official record's `metadata.origin`, such as `USER_DEFINED` or
    /// `DERIVED`.
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    /// The official record's `metadata.source`, such as `SDWAN`, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    /// The official record whose id equals the record's `external_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    official_id: Option<String>,
    /// Why the origin is unknown. Absent when an official record matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    unknown_reason: Option<String>,
}

impl VpnOrigin {
    fn unknown(reason: impl Into<String>) -> Self {
        Self {
            unknown_reason: Some(reason.into()),
            ..Self::default()
        }
    }
}

/// A field this server adds to a create request, and why.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct ToolAddedField {
    field: String,
    reason: String,
}

/// A `WireGuard` key pair this server generated for a new record. The private
/// key exists nowhere else until the controller stores it, so it is returned
/// once, even when the write or its checks fail.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct GeneratedKeyPair {
    /// Base64 X25519 private key, as sent in `x_wireguard_private_key`.
    private_key: String,
    /// Base64 public key derived from it, as sent in `wireguard_public_key`.
    public_key: String,
}

/// One record that references the VPN record.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct DependentRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

/// The result of searching one kind of record for references to the VPN.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct DependentScan {
    /// True when every record of this kind was searched. When false, records
    /// that reference the VPN may exist beyond those listed.
    complete: bool,
    /// How many matching records the search found.
    match_count: usize,
    /// The first matching records, at most 50; `matchCount` gives the total.
    matches: Vec<DependentRecord>,
    /// Why the search is incomplete.
    #[serde(skip_serializing_if = "Option::is_none")]
    incomplete_reason: Option<String>,
}

impl DependentScan {
    fn found(matches: Vec<DependentRecord>) -> Self {
        Self {
            complete: true,
            match_count: matches.len(),
            matches: matches.into_iter().take(DEPENDENT_DISPLAY_LIMIT).collect(),
            incomplete_reason: None,
        }
    }

    fn incomplete(matches: Vec<DependentRecord>, reason: impl Into<String>) -> Self {
        Self {
            complete: false,
            incomplete_reason: Some(reason.into()),
            ..Self::found(matches)
        }
    }
}

/// Records that reference the VPN record and that the controller may leave
/// behind when it is deleted.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct VpnDependents {
    /// Peers of a `WireGuard` VPN server. Absent for other kinds of VPN.
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_peers: Option<DependentScan>,
    /// Official firewall zones whose networks include the VPN.
    firewall_zones: DependentScan,
    /// Official firewall policies that name the VPN's network.
    firewall_policies: DependentScan,
    /// Traffic routes that send traffic through the VPN.
    traffic_routes: DependentScan,
}

impl VpnDependents {
    fn scans(&self) -> impl Iterator<Item = (&'static str, &DependentScan)> {
        [
            ("WireGuard peers", self.wireguard_peers.as_ref()),
            ("firewall zones", Some(&self.firewall_zones)),
            ("firewall policies", Some(&self.firewall_policies)),
            ("traffic routes", Some(&self.traffic_routes)),
        ]
        .into_iter()
        .filter_map(|(label, scan)| scan.map(|scan| (label, scan)))
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct VpnConfigureOutput {
    operation: VpnConfigureOperation,
    /// The record's `_id`. For a create, the id the controller assigned,
    /// absent when the accepted response named none.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    /// The record's name, for a human reading the result.
    name: Option<String>,
    purpose: Option<String>,
    vpn_type: Option<String>,
    /// Whether the controller accepted the write.
    applied: bool,
    /// Where an existing record came from. Absent for a create.
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<VpnOrigin>,
    /// True when the controller generated the record, judged from its
    /// `vpn_type` or a `DERIVED` official origin. Absent for a create.
    #[serde(skip_serializing_if = "Option::is_none")]
    controller_generated: Option<bool>,
    /// The complete record a delete would remove. Delete preview only.
    #[serde(skip_serializing_if = "Option::is_none")]
    record: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_in_content: Option<bool>,
    /// Records that reference the VPN, which the controller may leave behind
    /// when it is deleted. Delete preview only.
    #[serde(skip_serializing_if = "Option::is_none")]
    dependents: Option<VpnDependents>,
    /// What would change, with current and proposed values. For a create,
    /// every field the request would carry. Preview only.
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<Vec<PlannedChange>>,
    /// Named fields that already hold the requested value. Preview only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unchanged: Vec<String>,
    /// Fields this server adds to a create request that the caller did not
    /// name: a generated or derived `WireGuard` key.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_added: Vec<ToolAddedField>,
    /// A `WireGuard` key pair this server generated, returned once.
    #[serde(skip_serializing_if = "Option::is_none")]
    generated_key: Option<GeneratedKeyPair>,
    /// Fields the caller did not name that describe the same setting as a
    /// named one: current values in a preview, read-back values after a write.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related: Vec<RelatedField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_body_in_content: Option<bool>,
    /// The failed create, when a generated key must still be returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    write_error: Option<String>,
    /// True when the failed create may still have taken effect.
    #[serde(skip_serializing_if = "Option::is_none")]
    write_outcome_unknown: Option<bool>,
    /// What the read-back found per field sent. Applied create or update only.
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<FieldOutcome>>,
    /// For an applied update, controller properties that moved without being
    /// requested. For an applied create, properties the controller stored
    /// that were not sent, such as defaults it filled in; `_id` and
    /// `site_id` are left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    unexpected_changes: Option<Vec<String>>,
    /// For an update, true when every requested field persisted and nothing
    /// else moved; for a create, true when every field sent persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    verified: Option<bool>,
    /// For a delete, true when the read-back found no record.
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_absent: Option<bool>,
    /// What the read-back can and cannot show. Applied create or update only.
    #[serde(skip_serializing_if = "Option::is_none")]
    readback_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    readback_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    readback_error_in_content: Option<bool>,
    /// Consequences worth knowing before confirming.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

impl VpnConfigureOutput {
    fn new(operation: VpnConfigureOperation, id: Option<String>) -> Self {
        Self {
            operation,
            id,
            name: None,
            purpose: None,
            vpn_type: None,
            applied: false,
            origin: None,
            controller_generated: None,
            record: None,
            record_in_content: None,
            dependents: None,
            changes: None,
            unchanged: Vec::new(),
            tool_added: Vec::new(),
            generated_key: None,
            related: Vec::new(),
            response_status: None,
            response_body: None,
            response_body_in_content: None,
            write_error: None,
            write_outcome_unknown: None,
            fields: None,
            unexpected_changes: None,
            verified: None,
            verified_absent: None,
            readback_scope: None,
            readback_error: None,
            readback_error_in_content: None,
            warnings: Vec::new(),
        }
    }

    fn describe(&mut self, record: &VpnNetworkRecord) {
        self.name.clone_from(&record.name);
        self.purpose.clone_from(&record.purpose);
        self.vpn_type.clone_from(&record.vpn_type);
    }
}

const READBACK_SCOPE: &str = "the read-back shows the settings the controller saved, not the \
     settings in effect: an established tunnel keeps its old settings until it renegotiates, \
     and this tool does not report tunnel status";

/// Remove `null` from every property of the configuration schema. A field is
/// optional because it can be left out, not because `null` can be sent, and
/// the tool refuses an explicit `null`.
fn without_null(schema: &mut schemars::Schema) {
    let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };
    for property in properties.values_mut() {
        let Some(property) = property.as_object_mut() else {
            continue;
        };
        if let Some(Value::Array(types)) = property.get_mut("type") {
            types.retain(|kind| kind != "null");
            if let [only] = types.as_slice() {
                let only = only.clone();
                property.insert("type".to_owned(), only);
            }
        }
        if let Some(Value::Array(options)) = property.get_mut("anyOf") {
            options.retain(|option| option.get("type") != Some(&Value::from("null")));
            if let [only] = options.as_slice()
                && let Some(only) = only.as_object().cloned()
            {
                property.remove("anyOf");
                property.extend(only);
            }
        }
    }
}

/// Refuse an explicit `null` in `configuration`. Deserialization would turn it
/// into an absent field, so the rest of the request would proceed while the
/// caller's named field silently vanished from the preview, write, and
/// readback.
fn reject_null_fields(params: &CallToolRequestParams) -> Result<(), McpError> {
    let configuration = params
        .arguments
        .as_ref()
        .and_then(|arguments| arguments.get("configuration"));
    // Only an object names its fields. Deserialization would also accept a
    // positional array and assign its values to fields the caller never named.
    if let Some(configuration) = configuration
        && !configuration.is_object()
    {
        return Err(McpError::invalid_params(
            "configuration must be an object that names each field to change",
            None,
        ));
    }
    let null_field = configuration
        .and_then(Value::as_object)
        .and_then(|configuration| {
            configuration
                .iter()
                .find(|(_, value)| value.is_null())
                .map(|(field, _)| field.clone())
        });
    match null_field {
        Some(field) => Err(McpError::invalid_params(
            format!(
                "configuration.{field} is null; name only fields to change, with a value \
                 (null cannot be sent)"
            ),
            None,
        )),
        None => Ok(()),
    }
}

/// The named fields as they will be sent, after checking type, shape, size,
/// and the VPN scope rule. Nothing here compares a value against a list of
/// allowed values except `purpose`, which may not leave the VPN purposes.
fn requested_fields(configuration: &VpnConfiguration) -> Result<Map<String, Value>, McpError> {
    let Value::Object(requested) = serde_json::to_value(configuration)
        .map_err(|error| McpError::invalid_params(error.to_string(), None))?
    else {
        return Err(McpError::internal_error(
            "VPN configuration did not serialize as an object",
            None,
        ));
    };
    if requested.is_empty() {
        return Err(McpError::invalid_params(
            "configuration names no field to change",
            None,
        ));
    }
    if let Some(purpose) = requested.get("purpose").and_then(Value::as_str)
        && !VPN_PURPOSES.contains(&purpose)
    {
        return Err(McpError::invalid_params(
            format!(
                "purpose can only be {}; LAN and WAN networks belong to networks.configure",
                VPN_PURPOSES.join(", ")
            ),
            None,
        ));
    }
    for (field, value) in &requested {
        let limit = if DOCUMENT_FIELDS.contains(&field.as_str()) {
            MAXIMUM_DOCUMENT_BYTES
        } else {
            MAXIMUM_TEXT_BYTES
        };
        match value {
            Value::String(text) if text.len() > limit => {
                return Err(McpError::invalid_params(
                    format!("{field} is longer than {limit} bytes"),
                    None,
                ));
            }
            Value::Array(entries) => {
                if entries.len() > MAXIMUM_LIST_ENTRIES {
                    return Err(McpError::invalid_params(
                        format!("{field} has more than {MAXIMUM_LIST_ENTRIES} entries"),
                        None,
                    ));
                }
                if entries
                    .iter()
                    .any(|entry| entry.as_str().is_some_and(|text| text.len() > limit))
                {
                    return Err(McpError::invalid_params(
                        format!("an entry of {field} is longer than {limit} bytes"),
                        None,
                    ));
                }
            }
            _ => {}
        }
    }
    check_request_size(&requested)?;
    Ok(requested)
}

/// Refuse a create whose body, with any key fields it will still gain, would
/// exceed the bound, so a body that previews within it is also sent within
/// it.
fn check_create_size(body: &Map<String, Value>, plan: KeyPlan) -> Result<(), McpError> {
    if plan != KeyPlan::Generate {
        return check_request_size(body);
    }
    let mut sized = body.clone();
    for field in ["x_wireguard_private_key", "wireguard_public_key"] {
        sized.insert(
            field.to_owned(),
            Value::String("A".repeat(GENERATED_KEY_LENGTH)),
        );
    }
    check_request_size(&sized)
}

/// Refuse a request body larger than the 1 MiB bound. A create checks again
/// after adding key fields, so the body actually sent stays within it.
fn check_request_size(body: &Map<String, Value>) -> Result<(), McpError> {
    if Value::Object(body.clone()).to_string().len() > MAXIMUM_POLICY_REQUEST_BYTES {
        return Err(McpError::invalid_params(
            "configuration exceeds the 1 MiB request bound",
            None,
        ));
    }
    Ok(())
}

/// Fields the record holds that describe the same setting as a named field,
/// excluding fields the caller named.
fn related_fields(
    requested: &Map<String, Value>,
    record: &Map<String, Value>,
) -> Vec<RelatedField> {
    let mut related: Vec<RelatedField> = Vec::new();
    let mut add = |field: &str| {
        if requested.contains_key(field) || related.iter().any(|entry| entry.field == field) {
            return;
        }
        if let Some(value) = record.get(field) {
            related.push(RelatedField {
                field: field.to_owned(),
                value: value.clone(),
            });
        }
    };
    for group in RELATED_IPSEC_FIELDS {
        if group.iter().any(|field| requested.contains_key(*field)) {
            for field in *group {
                add(field);
            }
        }
    }
    // The profile decides whether explicit proposal values apply, generic or
    // IKE and ESP, so it is shown beside any of them the caller names.
    if requested.keys().any(|field| is_proposal_field(field)) {
        add("ipsec_profile");
    }
    // Changing the profile changes whether those values apply, so every
    // proposal value the record holds is shown beside it.
    if requested.contains_key("ipsec_profile") {
        let mut explicit: Vec<&String> = record
            .keys()
            .filter(|field| is_proposal_field(field))
            .collect();
        explicit.sort();
        for field in explicit {
            add(field);
        }
    }
    related
}

/// An `IPsec` proposal value whose effect depends on `ipsec_profile`: the
/// generic encryption, hash, and Diffie-Hellman fields and every IKE and ESP
/// field.
fn is_proposal_field(field: &str) -> bool {
    matches!(field, "ipsec_encryption" | "ipsec_hash" | "ipsec_dh_group")
        || field.starts_with("ipsec_ike_")
        || field.starts_with("ipsec_esp_")
}

/// Why the controller generated this record, if it did.
fn controller_generated_reason(record: &VpnNetworkRecord, origin: &VpnOrigin) -> Option<String> {
    let vpn_type = record.vpn_type.as_deref().unwrap_or_default();
    if matches!(vpn_type, "auto" | "uid-server") || vpn_type.starts_with("sdwan-") {
        return Some(format!("its vpn_type is {vpn_type}"));
    }
    if origin.value.as_deref() == Some("DERIVED") {
        return Some("its official origin is DERIVED".to_owned());
    }
    None
}

/// Known consequences of the change for this kind of record. None of them
/// blocks the change.
fn warnings(
    record: &VpnNetworkRecord,
    origin: &VpnOrigin,
    generated: Option<&str>,
    changes: &[PlannedChange],
) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(reason) = generated {
        warnings.push(format!(
            "the controller generated this record ({reason}); it manages the record and may \
             change or replace this edit"
        ));
    } else if let Some(reason) = &origin.unknown_reason {
        warnings.push(format!(
            "the record's origin is unknown ({reason}); if the controller generated it, the \
             controller may change or replace this edit"
        ));
    }
    let changing = |field: &str| changes.iter().any(|change| change.field == field);
    let changes_beyond = |ignored: &[&str]| {
        changes
            .iter()
            .any(|change| !ignored.contains(&change.field.as_str()))
    };
    if changes
        .iter()
        .any(|change| change.field == "enabled" && change.to == Some(Value::Bool(false)))
    {
        warnings.push("disabling this VPN stops it carrying traffic".to_owned());
    }
    match record.purpose.as_deref() {
        Some("site-vpn") if changes_beyond(&["name"]) => warnings.push(
            "the peer at the other end of this site-to-site tunnel must be changed to match, \
             and the tunnel may drop until it is"
                .to_owned(),
        ),
        Some("remote-user-vpn")
            if record.setting_preference.as_deref() == Some("auto")
                && !changing("setting_preference")
                && changes_beyond(&["name", "enabled"]) =>
        {
            warnings.push(
                "this server uses Auto settings; changing its advanced settings switches it \
                 from Auto to Manual"
                    .to_owned(),
            );
        }
        _ => {}
    }
    warnings
}

/// Properties that moved without being asked for. Requests use the
/// controller's own property names, so no translation is needed.
fn unrequested_changes(
    before: &RecordFingerprint,
    after: &RecordFingerprint,
    requested: &Map<String, Value>,
) -> Vec<String> {
    before
        .changed_properties(after)
        .into_iter()
        .filter(|property| !requested.contains_key(property))
        .collect()
}

const fn operation_name(operation: VpnConfigureOperation) -> &'static str {
    match operation {
        VpnConfigureOperation::Create => "create",
        VpnConfigureOperation::Update => "update",
        VpnConfigureOperation::Delete => "delete",
    }
}

/// A short controller-reported text value, or nothing when it is absent or
/// implausibly long for a label.
fn short_text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|text| text.len() <= 256)
        .map(str::to_owned)
}

/// The `WireGuard` key fields this server adds to a create request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyPlan {
    /// The record holds no `WireGuard` key of its own, or the caller named
    /// every key field it needs.
    None,
    /// Generate a key pair and send both halves.
    Generate,
    /// Derive the public key from the caller's private key and send it.
    DerivePublic,
}

/// Which key fields a create adds. The controller does not generate a
/// `WireGuard` key and refuses a server without one, and its web interface
/// sends both halves, so a create that names no key gets a generated pair,
/// and a caller's private key gets its public key. A client configured from
/// a file carries its key inside the file, and a named public key is the
/// caller's choice, so nothing is added then.
fn key_plan(requested: &Map<String, Value>) -> KeyPlan {
    if !is_wireguard(requested) {
        return KeyPlan::None;
    }
    let named = |field: &str| requested.contains_key(field);
    // A named public key is the caller's chosen identity, so it is never
    // replaced by a generated one.
    if !named("x_wireguard_private_key")
        && !named("wireguard_public_key")
        && !named("wireguard_client_configuration_file")
    {
        KeyPlan::Generate
    } else if named("x_wireguard_private_key") && !named("wireguard_public_key") {
        KeyPlan::DerivePublic
    } else {
        KeyPlan::None
    }
}

/// Whether a create request is for a record with its own `WireGuard` key pair.
fn is_wireguard(requested: &Map<String, Value>) -> bool {
    requested
        .get("vpn_type")
        .and_then(Value::as_str)
        .is_some_and(|vpn_type| WIREGUARD_TYPES.contains(&vpn_type))
}

/// A new `WireGuard` key pair from the operating system's secure random
/// source, encoded as `WireGuard` tools encode keys. The private key is clamped
/// as `wg genkey` clamps it; the public key is the same either way.
fn generate_key_pair() -> GeneratedKeyPair {
    // The raw bytes are wiped when this function returns; the encoded key is
    // the value the caller receives.
    let mut bytes = zeroize::Zeroizing::new(StaticSecret::random().to_bytes());
    bytes[0] &= 0b1111_1000;
    bytes[31] &= 0b0111_1111;
    bytes[31] |= 0b0100_0000;
    let secret = StaticSecret::from(*bytes);
    GeneratedKeyPair {
        private_key: STANDARD.encode(secret.as_bytes()),
        public_key: STANDARD.encode(PublicKey::from(&secret).as_bytes()),
    }
}

/// The public key of a base64 `WireGuard` private key, or `None` when the text
/// is not 32 base64-encoded bytes. The controller decides whether it accepts
/// such a key; this server only cannot derive a public key from it.
fn public_key_for(private_key: &str) -> Option<String> {
    let bytes: [u8; 32] = STANDARD.decode(private_key).ok()?.try_into().ok()?;
    Some(STANDARD.encode(PublicKey::from(&StaticSecret::from(bytes)).as_bytes()))
}

/// Whether a failed write may still have taken effect. A client error
/// status, a rate limit, a local check, or a controller rejection without a
/// server error status means the controller did not apply it. A lost or
/// unreadable reply, a session expiry, or any server error status such as a
/// proxy's 504 that can follow a write that took effect, leaves the outcome
/// unknown, even when its body is a rejection envelope.
fn outcome_unknown(error: &ApiError) -> bool {
    // A session expiry is never replayed and says nothing about the write.
    if error.is_session_expiry() {
        return true;
    }
    match error {
        ApiError::Status { status, .. }
        | ApiError::Rejected {
            status: Some(status),
            ..
        } => *status >= 500,
        ApiError::Config(_) | ApiError::Rejected { .. } | ApiError::RateLimited { .. } => false,
        _ => true,
    }
}

/// The id the controller assigned in an accepted create envelope.
fn created_id(body: &[u8]) -> Option<String> {
    let envelope: Value = serde_json::from_slice(body).ok()?;
    let rows = envelope.get("data")?.as_array()?;
    match rows.as_slice() {
        [row] => row.get("_id")?.as_str().map(str::to_owned),
        _ => None,
    }
}

/// Properties that label a record rather than point at another one, so a
/// value there is never a reference.
const LABEL_PROPERTIES: &[&str] = &["id", "name", "description"];

/// Whether a JSON value holds `id` as text anywhere except in a label
/// property, ignoring case. Official records name networks in several places
/// (zone network lists, policy network filters), so the whole record is
/// searched, but a record whose own id, name, or description happens to equal
/// the VPN's id does not refer to it.
fn references(value: &Value, id: &str) -> bool {
    match value {
        Value::String(text) => text.eq_ignore_ascii_case(id),
        Value::Array(entries) => entries.iter().any(|entry| references(entry, id)),
        Value::Object(fields) => fields
            .iter()
            .filter(|(field, _)| !LABEL_PROPERTIES.contains(&field.as_str()))
            .any(|(_, entry)| references(entry, id)),
        _ => false,
    }
}

/// A short label for a record that references the VPN.
fn dependent_record(record: &Value) -> DependentRecord {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(dependent_label);
    DependentRecord {
        id: text(record.get("id").or_else(|| record.get("_id"))),
        name: text(record.get("name").or_else(|| record.get("description"))),
    }
}

/// Longest dependent label shown, in bytes, before it is cut.
const DEPENDENT_LABEL_BYTES: usize = 256;
/// Marks a dependent label cut to its display bound.
const TRUNCATION_MARKER: &str = "...[truncated]";

/// A dependent's id or name, cut at a character boundary with a visible
/// marker when it is longer than the display bound, so a long label still
/// identifies the record instead of disappearing.
fn dependent_label(text: &str) -> String {
    if text.len() <= DEPENDENT_LABEL_BYTES {
        return text.to_owned();
    }
    let mut end = DEPENDENT_LABEL_BYTES - TRUNCATION_MARKER.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{TRUNCATION_MARKER}", &text[..end])
}

/// Warnings for a delete: the traffic it stops, and the records the
/// controller may leave behind.
fn delete_warnings(record: &VpnNetworkRecord, dependents: Option<&VpnDependents>) -> Vec<String> {
    let mut warnings = vec!["deleting this VPN stops it carrying traffic".to_owned()];
    if record.purpose.as_deref() == Some("site-vpn") {
        warnings.push(
            "the peer at the other end keeps its side of this site-to-site tunnel; remove or \
             change it there too"
                .to_owned(),
        );
    }
    let Some(dependents) = dependents else {
        return warnings;
    };
    let found: Vec<String> = dependents
        .scans()
        .filter(|(_, scan)| scan.match_count > 0)
        .map(|(label, scan)| format!("{} {label}", scan.match_count))
        .collect();
    if !found.is_empty() {
        warnings.push(format!(
            "records reference this VPN ({}); the controller may leave them behind after the \
             deletion, and some cannot be removed afterwards, such as the peers of a deleted \
             WireGuard server and policy-based routes through a deleted VPN client; remove or \
             change them first, and remove WireGuard peers while the server still exists",
            found.join(", ")
        ));
    }
    let incomplete: Vec<&str> = dependents
        .scans()
        .filter(|(_, scan)| !scan.complete)
        .map(|(label, _)| label)
        .collect();
    if !incomplete.is_empty() {
        warnings.push(format!(
            "the search for records that reference this VPN is incomplete for {}; more may \
             exist than are listed, and the controller may leave them behind after the \
             deletion, so check them before deleting",
            incomplete.join(", ")
        ));
    }
    warnings
}

/// The result, with the deleted record, the accepted response, and a
/// readback error moved to labeled content when the structured result would
/// grow past its bound. A generated key always stays structured.
fn vpn_result(output: VpnConfigureOutput, is_error: bool) -> Result<CallToolResult, McpError> {
    let mut value = serde_json::to_value(output)
        .map_err(|_| McpError::internal_error("failed to serialize bounded result", None))?;
    let mut content = Vec::new();
    for (field, marker) in [
        ("record", "recordInContent"),
        ("responseBody", "responseBodyInContent"),
        ("readbackError", "readbackErrorInContent"),
    ] {
        if value.to_string().len() > super::STRUCTURED_CONTENT_TARGET_BYTES
            && let Value::Object(fields) = &mut value
            && let Some(part) = fields.remove(field)
        {
            fields.insert(marker.to_owned(), Value::Bool(true));
            let text = part
                .as_str()
                .map_or_else(|| part.to_string(), str::to_owned);
            content.push(rmcp::model::ContentBlock::text(format!("{field}: {text}")));
        }
    }
    let mut result = CallToolResult::structured(value);
    result.content.extend(content);
    if is_error {
        result.is_error = Some(true);
    }
    Ok(result)
}

/// Why a page of an official list cannot show that the search covered every
/// record: it starts at another offset, its counts disagree with what it
/// carries, or it carries a value that is not a record.
fn page_problem(page: &unifi_api::models::Page<Value>, offset: u64, label: &str) -> Option<String> {
    let carried = page.data.len() as u64;
    if page.offset != offset {
        Some(format!(
            "the official {label} list answered a request at offset {offset} with offset {}; \
             the search stopped after {offset} records",
            page.offset
        ))
    } else if page.count != carried || offset.saturating_add(carried) > page.total_count {
        Some(format!(
            "the official {label} list sent a page at offset {offset} that reports {} records \
             of {} but carries {carried}; the search stopped there",
            page.count, page.total_count
        ))
    } else if page.data.iter().any(|row| !row.is_object()) {
        Some(format!(
            "the official {label} list sent a value that is not a record at offset {offset}; \
             the search stopped there"
        ))
    } else {
        None
    }
}

/// One part of the dependent search within its budget, reported incomplete
/// when the budget is spent.
async fn bounded_scan(
    budget: std::time::Duration,
    scan: impl std::future::Future<Output = DependentScan>,
) -> DependentScan {
    if budget.is_zero() {
        return DependentScan::incomplete(Vec::new(), "no time remained for the search");
    }
    tokio::time::timeout(budget, scan)
        .await
        .unwrap_or_else(|_| DependentScan::incomplete(Vec::new(), "the search timed out"))
}

impl UnifiMcp {
    /// Preview or apply a create, update, or delete of one VPN record.
    pub(super) async fn vpn_configure(
        &self,
        params: &CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let started = tokio::time::Instant::now();
        reject_null_fields(params)?;
        let input = parse::<VpnConfigureInput>(params)?;
        let missing = |what: &str| {
            McpError::invalid_params(
                format!("{} requires {what}", operation_name(input.operation)),
                None,
            )
        };
        let refused = |what: &str| {
            McpError::invalid_params(
                format!("{} does not accept {what}", operation_name(input.operation)),
                None,
            )
        };
        match input.operation {
            VpnConfigureOperation::Create => {
                if input.id.is_some() {
                    return Err(refused("id; the controller assigns it"));
                }
                let configuration = input
                    .configuration
                    .ok_or_else(|| missing("configuration"))?;
                Box::pin(self.vpn_create(&configuration, input.confirm, started)).await
            }
            VpnConfigureOperation::Update => {
                let id = input.id.ok_or_else(|| missing("id"))?;
                let configuration = input
                    .configuration
                    .ok_or_else(|| missing("configuration"))?;
                Box::pin(self.vpn_update(id, &configuration, input.confirm, started)).await
            }
            VpnConfigureOperation::Delete => {
                if input.configuration.is_some() {
                    return Err(refused("configuration"));
                }
                let id = input.id.ok_or_else(|| missing("id"))?;
                // The delete preview runs several bounded searches at once,
                // which makes its future large; it lives on the heap.
                Box::pin(self.vpn_delete(id, input.confirm, started)).await
            }
        }
    }

    /// Read one existing record and refuse it unless it is a VPN record.
    async fn vpn_record(
        &self,
        id: &str,
    ) -> Result<(VpnNetworkRecord, RecordFingerprint), McpError> {
        validate_id(id)?;
        let (record, digest) = self
            .legacy()
            .vpn_network_snapshot(self.legacy_site(), id)
            .await
            .map_err(api_error)?;
        if !record
            .purpose
            .as_deref()
            .is_some_and(|purpose| VPN_PURPOSES.contains(&purpose))
        {
            return Err(McpError::invalid_params(
                format!(
                    "record {id} has purpose {}; vpn.configure only changes records whose purpose is {}",
                    record.purpose.as_deref().unwrap_or("(none)"),
                    VPN_PURPOSES.join(", ")
                ),
                None,
            ));
        }
        Ok((record, digest))
    }

    /// Time left for a readback, or zero when the call is near its deadline.
    fn readback_budget(&self, started: tokio::time::Instant) -> std::time::Duration {
        self.request_timeout()
            .saturating_sub(started.elapsed())
            .saturating_sub(NETWORK_ACTION_RESPONSE_RESERVE)
            .min(NETWORK_ACTION_READBACK_BUDGET)
    }

    /// Preview or create one VPN record. Exactly the named fields travel,
    /// plus a `WireGuard` key this server generates or derives; the readback
    /// reports each field sent.
    #[expect(
        clippy::too_many_lines,
        reason = "key handling, the single write, its failure cases, and the readback form one workflow"
    )]
    async fn vpn_create(
        &self,
        configuration: &VpnConfiguration,
        confirm: bool,
        started: tokio::time::Instant,
    ) -> Result<CallToolResult, McpError> {
        let mut body = requested_fields(configuration)?;
        for field in ["purpose", "vpn_type"] {
            if !body.contains_key(field) {
                return Err(McpError::invalid_params(
                    format!("create requires configuration.{field}"),
                    None,
                ));
            }
        }
        let plan = key_plan(&body);
        let mut output = VpnConfigureOutput::new(VpnConfigureOperation::Create, None);
        output.name = body.get("name").and_then(Value::as_str).map(str::to_owned);
        output.purpose = body
            .get("purpose")
            .and_then(Value::as_str)
            .map(str::to_owned);
        output.vpn_type = body
            .get("vpn_type")
            .and_then(Value::as_str)
            .map(str::to_owned);
        match plan {
            KeyPlan::None => {
                let named = |field: &str| body.contains_key(field);
                if is_wireguard(&body)
                    && named("wireguard_public_key")
                    && !named("x_wireguard_private_key")
                    && !named("wireguard_client_configuration_file")
                {
                    output.warnings.push(
                        "wireguard_public_key is named without x_wireguard_private_key, so this \
                         server generates no key pair; the controller may refuse a WireGuard \
                         server without a private key"
                            .to_owned(),
                    );
                }
            }
            KeyPlan::Generate => {
                output.tool_added = vec![
                    ToolAddedField {
                        field: "x_wireguard_private_key".to_owned(),
                        reason: "no private key or client configuration file was named, and \
                                 the controller does not generate one; this server generates \
                                 a key pair when the create is confirmed"
                            .to_owned(),
                    },
                    ToolAddedField {
                        field: "wireguard_public_key".to_owned(),
                        reason: "the public half of the generated key pair".to_owned(),
                    },
                ];
                output.warnings.push(
                    "this server generates the WireGuard key pair when the create is \
                     confirmed and returns it once in generatedKey; keep it, because it cannot \
                     be generated again"
                        .to_owned(),
                );
            }
            KeyPlan::DerivePublic => {
                let private_key = body
                    .get("x_wireguard_private_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match public_key_for(private_key) {
                    Some(public_key) => {
                        body.insert("wireguard_public_key".to_owned(), Value::String(public_key));
                        output.tool_added = vec![ToolAddedField {
                            field: "wireguard_public_key".to_owned(),
                            reason: "derived from the named x_wireguard_private_key".to_owned(),
                        }];
                    }
                    None => output.warnings.push(
                        "x_wireguard_private_key is not 32 base64-encoded bytes, so no \
                         wireguard_public_key was derived; the controller decides whether it \
                         accepts the key"
                            .to_owned(),
                    ),
                }
            }
        }
        if output.purpose.as_deref() == Some("site-vpn") {
            output.warnings.push(
                "the peer at the other end of this site-to-site tunnel must be configured to \
                 match before the tunnel can carry traffic"
                    .to_owned(),
            );
        }
        check_create_size(&body, plan)?;
        if !confirm {
            output.changes = Some(mutation::plan(&body, &Value::Object(Map::new())));
            return vpn_result(output, false);
        }

        // The create must answer before the call's own deadline, or a
        // generated key would be lost with the cancelled call; a create with
        // no time left is not sent at all.
        let send_budget = self
            .request_timeout()
            .saturating_sub(started.elapsed())
            .saturating_sub(NETWORK_ACTION_RESPONSE_RESERVE);
        if send_budget.is_zero() {
            return Err(McpError::internal_error(
                "no time remained to send the create; nothing was sent",
                None,
            ));
        }
        if plan == KeyPlan::Generate {
            let pair = generate_key_pair();
            body.insert(
                "x_wireguard_private_key".to_owned(),
                Value::String(pair.private_key.clone()),
            );
            body.insert(
                "wireguard_public_key".to_owned(),
                Value::String(pair.public_key.clone()),
            );
            output.generated_key = Some(pair);
            output
                .warnings
                .retain(|warning| !warning.contains("generatedKey"));
            output.warnings.push(
                "generatedKey holds the WireGuard key pair this server generated; it is \
                 returned only this once"
                    .to_owned(),
            );
        }
        check_request_size(&body)?;
        // One POST; never resent, because a lost reply can hide a record that
        // now exists.
        let sent = tokio::time::timeout(
            send_budget,
            self.legacy().create_vpn_network(self.legacy_site(), &body),
        )
        .await
        .unwrap_or_else(|_| {
            Err(ApiError::Transport(BoundedMessage::new(
                "no reply to the create before the request deadline",
            )))
        });
        let (status, response) = match sent {
            Ok(accepted) => accepted,
            Err(error) => {
                let unknown = outcome_unknown(&error);
                let lookup_first = if unknown {
                    format!(
                        "; the create may have taken effect: look for a VPN record named {} \
                         before trying again",
                        output.name.as_deref().unwrap_or("(unnamed)")
                    )
                } else {
                    String::new()
                };
                if output.generated_key.is_none() {
                    return Err(McpError::internal_error(
                        format!("{error}{lookup_first}"),
                        None,
                    ));
                }
                // The generated key exists nowhere else, so it is returned
                // even though the write failed.
                output.write_error = Some(error.to_string());
                output.write_outcome_unknown = Some(unknown);
                if unknown {
                    output.warnings.push(format!(
                        "the create may have taken effect{lookup_first}; if it did, the request \
                         carried the key in generatedKey, so read the record to see which key the \
                         controller stored before configuring a peer with it"
                    ));
                }
                return vpn_result(output, true);
            }
        };
        output.applied = true;
        output.response_status = Some(status);
        output.response_body = Some(BoundedMessage::from_controller_bytes(&response).to_string());
        output.readback_scope = Some(READBACK_SCOPE.to_owned());
        let Some(id) = created_id(&response) else {
            output.readback_error =
                Some("the accepted response names no single new record id".to_owned());
            return vpn_result(output, false);
        };
        if let Err(error) = validate_id(&id) {
            output.readback_error = Some(error.message.to_string());
            return vpn_result(output, false);
        }
        output.id = Some(id.clone());
        let budget = self.readback_budget(started);
        if budget.is_zero() {
            output.readback_error = Some("VPN readback skipped near request deadline".to_owned());
            return vpn_result(output, false);
        }
        match tokio::time::timeout(
            budget,
            self.legacy().vpn_network_lookup(self.legacy_site(), &id),
        )
        .await
        {
            Ok(Ok(Some((record, _)))) => {
                let after = Value::Object(record.fields.clone());
                let fields = mutation::verify(&body, &Value::Object(Map::new()), &after);
                // Every property the controller stored without being sent,
                // such as a default it filled in, apart from its identity.
                let mut unrequested: Vec<String> = record
                    .fields
                    .keys()
                    .filter(|field| {
                        !body.contains_key(*field) && !matches!(field.as_str(), "_id" | "site_id")
                    })
                    .cloned()
                    .collect();
                unrequested.sort();
                output.unexpected_changes = Some(unrequested);
                output.verified = Some(
                    fields
                        .iter()
                        .all(|outcome| outcome.status == mutation::FieldStatus::Persisted),
                );
                output.fields = Some(fields);
                output.describe(&record);
            }
            Ok(Ok(None)) => {
                output.readback_error =
                    Some("the controller returned no record for the new id".to_owned());
            }
            Ok(Err(error)) => output.readback_error = Some(error.to_string()),
            Err(_) => output.readback_error = Some("VPN readback timed out".to_owned()),
        }
        vpn_result(output, false)
    }

    /// Preview or apply a change to one VPN record.
    async fn vpn_update(
        &self,
        id: String,
        configuration: &VpnConfiguration,
        confirm: bool,
        started: tokio::time::Instant,
    ) -> Result<CallToolResult, McpError> {
        validate_id(&id)?;
        let requested = requested_fields(configuration)?;
        if requested.contains_key("vpn_type") {
            return Err(McpError::invalid_params(
                "update cannot change vpn_type; delete the record and create a new one",
                None,
            ));
        }
        let (record, before_digest) = self.vpn_record(&id).await?;
        let before = Value::Object(record.fields.clone());
        let changes = mutation::plan(&requested, &before);
        let mut output = VpnConfigureOutput::new(VpnConfigureOperation::Update, Some(id.clone()));
        output.describe(&record);
        output.related = related_fields(&requested, &record.fields);
        if !confirm {
            self.attach_origin(&mut output, &record, &changes, started)
                .await;
            output.unchanged = requested
                .keys()
                .filter(|field| !changes.iter().any(|change| &change.field == *field))
                .cloned()
                .collect();
            output.changes = Some(changes);
            return structured(output);
        }

        // Exactly the named fields travel; nothing unnamed is filled in.
        let (status, body) = self
            .legacy()
            .update_vpn_network(self.legacy_site(), &id, &requested)
            .await
            .map_err(api_error)?;
        output.response_status = Some(status);
        output.response_body = Some(BoundedMessage::from_controller_bytes(&body).to_string());
        output.applied = true;
        output.readback_scope = Some(READBACK_SCOPE.to_owned());
        let mut origin_record = record.clone();
        let budget = self.readback_budget(started);
        if budget.is_zero() {
            // Related values were read before the write; without a readback
            // there is nothing observed to show.
            output.related.clear();
            output.readback_error = Some("VPN readback skipped near request deadline".to_owned());
        } else {
            match tokio::time::timeout(
                budget,
                self.legacy().vpn_network_snapshot(self.legacy_site(), &id),
            )
            .await
            {
                Ok(Ok((after_record, after_digest))) => {
                    let after = Value::Object(after_record.fields.clone());
                    let fields = mutation::verify(&requested, &before, &after);
                    let unexpected = unrequested_changes(&before_digest, &after_digest, &requested);
                    output.verified = Some(
                        unexpected.is_empty()
                            && fields
                                .iter()
                                .all(|outcome| outcome.status == mutation::FieldStatus::Persisted),
                    );
                    output.related = related_fields(&requested, &after_record.fields);
                    // The origin describes the record as it now stands, so a
                    // persisted purpose change is looked up under its new kind.
                    output.describe(&after_record);
                    origin_record = after_record;
                    output.fields = Some(fields);
                    output.unexpected_changes = Some(unexpected);
                }
                Ok(Err(error)) => {
                    output.related.clear();
                    output.readback_error = Some(error.to_string());
                }
                Err(_) => {
                    output.related.clear();
                    output.readback_error = Some("VPN readback timed out".to_owned());
                }
            }
        }
        // The optional origin lookup runs only after the write and its
        // readback, with whatever time is left, so it never takes time the
        // verification needs.
        self.attach_origin(&mut output, &origin_record, &changes, started)
            .await;
        structured_with_accepted_response(output)
    }

    /// Preview or apply the deletion of one VPN record. The preview shows the
    /// record and the records that reference it; a confirmed delete reads
    /// the record back to confirm it is gone.
    async fn vpn_delete(
        &self,
        id: String,
        confirm: bool,
        started: tokio::time::Instant,
    ) -> Result<CallToolResult, McpError> {
        let (record, _) = self.vpn_record(&id).await?;
        let mut output = VpnConfigureOutput::new(VpnConfigureOperation::Delete, Some(id.clone()));
        output.describe(&record);
        if !confirm {
            let dependent_budget = self
                .request_timeout()
                .saturating_sub(started.elapsed())
                .saturating_sub(NETWORK_ACTION_RESPONSE_RESERVE)
                .min(DEPENDENT_LOOKUP_BUDGET);
            let ((), dependents) = tokio::join!(
                self.attach_origin(&mut output, &record, &[], started),
                self.vpn_dependents(&record, dependent_budget),
            );
            output
                .warnings
                .extend(delete_warnings(&record, Some(&dependents)));
            output.dependents = Some(dependents);
            output.record = Some(record.fields);
            return vpn_result(output, false);
        }

        // The official record that shows whether the controller generated
        // this VPN disappears with it, so its origin is looked up first. That
        // lookup can take seconds, so the record is read and its purpose
        // checked again immediately before the deletion.
        self.attach_origin(&mut output, &record, &[], started).await;
        let (record, _) = self.vpn_record(&id).await?;
        output.describe(&record);
        let (status, body) = self
            .legacy()
            .delete_vpn_network(self.legacy_site(), &id)
            .await
            .map_err(|error| {
                let lookup_first = if outcome_unknown(&error) {
                    "; the deletion may have taken effect: read the record before trying again"
                } else {
                    ""
                };
                McpError::internal_error(format!("{error}{lookup_first}"), None)
            })?;
        output.applied = true;
        output.response_status = Some(status);
        output.response_body = Some(BoundedMessage::from_controller_bytes(&body).to_string());
        let budget = self.readback_budget(started);
        if budget.is_zero() {
            output.readback_error = Some("VPN readback skipped near request deadline".to_owned());
        } else {
            match tokio::time::timeout(
                budget,
                self.legacy().vpn_network_lookup(self.legacy_site(), &id),
            )
            .await
            {
                // Only an explicit empty record list proves the deletion. An
                // error status, including a 404 that can come from session
                // setup rather than the record read, is reported as is.
                Ok(Ok(found)) => output.verified_absent = Some(found.is_none()),
                Ok(Err(error)) => output.readback_error = Some(error.to_string()),
                Err(_) => output.readback_error = Some("VPN readback timed out".to_owned()),
            }
        }
        output.warnings.extend(delete_warnings(&record, None));
        vpn_result(output, false)
    }

    /// Search every readable kind of record that can reference the VPN, each
    /// within the budget. A part that fails, times out, or reaches its scan
    /// ceiling is reported incomplete with the reason.
    async fn vpn_dependents(
        &self,
        record: &VpnNetworkRecord,
        budget: std::time::Duration,
    ) -> VpnDependents {
        let deadline = tokio::time::Instant::now() + budget;
        let (peers, zones, policies, routes) = tokio::join!(
            async {
                match (record.purpose.as_deref(), record.vpn_type.as_deref()) {
                    (_, Some("wireguard-server")) => {
                        Some(bounded_scan(budget, self.wireguard_peer_scan(&record.id)).await)
                    }
                    // A remote-user VPN server whose kind cannot be read may
                    // be a WireGuard server with peers, so the skipped search
                    // is reported rather than left out.
                    (Some("remote-user-vpn"), None) => Some(DependentScan::incomplete(
                        Vec::new(),
                        "the record has no readable vpn_type, so whether it has WireGuard \
                         peers is unknown",
                    )),
                    _ => None,
                }
            },
            self.official_reference_scan(
                record,
                NetworkPolicyCollection::FirewallZones,
                "firewall zone",
                deadline,
            ),
            self.official_reference_scan(
                record,
                NetworkPolicyCollection::FirewallPolicies,
                "firewall policy",
                deadline,
            ),
            bounded_scan(budget, self.traffic_route_scan(record)),
        );
        VpnDependents {
            wireguard_peers: peers,
            firewall_zones: zones,
            firewall_policies: policies,
            traffic_routes: routes,
        }
    }

    async fn wireguard_peer_scan(&self, server_id: &str) -> DependentScan {
        match self
            .legacy()
            .wireguard_users(self.legacy_site(), server_id)
            .await
        {
            Ok(peers) if peers.iter().all(Value::is_object) => {
                DependentScan::found(peers.iter().map(dependent_record).collect())
            }
            Ok(peers) => DependentScan::incomplete(
                peers
                    .iter()
                    .filter(|peer| peer.is_object())
                    .map(dependent_record)
                    .collect(),
                "the WireGuard peer list holds a value that is not a record",
            ),
            Err(error) => DependentScan::incomplete(
                Vec::new(),
                format!("the WireGuard peer read failed: {error}"),
            ),
        }
    }

    /// Traffic routes that send traffic through the VPN, named either by its
    /// record id or by its interface (`ifname`).
    async fn traffic_route_scan(&self, record: &VpnNetworkRecord) -> DependentScan {
        let network_id = record.id.as_str();
        let interface = record
            .fields
            .get("ifname")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty());
        match self
            .legacy()
            .traffic_route_inventory(self.legacy_site())
            .await
        {
            Ok(routes) => {
                // Without the VPN's interface name, a route that names an
                // interface and does not name this VPN's id cannot be tied to
                // this VPN or ruled out.
                let undecidable = interface.is_none()
                    && routes.iter().any(|route| {
                        route.interface.is_some() && route.network_id.as_deref() != Some(network_id)
                    });
                let matches = routes
                    .into_iter()
                    .filter(|route| {
                        route.network_id.as_deref() == Some(network_id)
                            || interface
                                .is_some_and(|name| route.interface.as_deref() == Some(name))
                    })
                    .map(|route| DependentRecord {
                        name: route.description.as_deref().map(dependent_label),
                        id: Some(dependent_label(&route.id)),
                    })
                    .collect();
                if undecidable {
                    DependentScan::incomplete(
                        matches,
                        "the record has no ifname, so routes that name an interface cannot \
                         be matched to it",
                    )
                } else {
                    DependentScan::found(matches)
                }
            }
            Err(error) => DependentScan::incomplete(
                Vec::new(),
                format!("the traffic route read failed: {error}"),
            ),
        }
    }

    /// Official records of one collection that name the VPN's official id
    /// (its `external_id`). Each page is searched as it arrives and each read
    /// must finish by the deadline, so matches already found are kept when a
    /// later page fails or runs out of time.
    async fn official_reference_scan(
        &self,
        record: &VpnNetworkRecord,
        collection: NetworkPolicyCollection,
        label: &str,
        deadline: tokio::time::Instant,
    ) -> DependentScan {
        let timed_out =
            |offset: u64| format!("the search timed out after {offset} official {label} records");
        let Some(external_id) = record.external_id.as_deref().filter(|id| !id.is_empty()) else {
            return DependentScan::incomplete(
                Vec::new(),
                format!(
                    "the record has no external_id, so official {label} records cannot be \
                     matched to it"
                ),
            );
        };
        let site_id = match tokio::time::timeout_at(deadline, self.site_id()).await {
            Ok(Ok(site_id)) => site_id.as_str().to_owned(),
            Ok(Err(error)) => {
                return DependentScan::incomplete(
                    Vec::new(),
                    format!("the official site could not be resolved: {}", error.message),
                );
            }
            Err(_) => return DependentScan::incomplete(Vec::new(), timed_out(0)),
        };
        let mut matches = Vec::new();
        let mut offset: u64 = 0;
        // Offset paging over a list that changes between pages can skip a
        // record, so a total that moves during the search makes it incomplete.
        let mut first_total: Option<u64> = None;
        loop {
            let remaining = DEPENDENT_SCAN_CEILING.saturating_sub(offset);
            if remaining == 0 {
                return DependentScan::incomplete(
                    matches,
                    format!(
                        "only the first {DEPENDENT_SCAN_CEILING} official {label} records were \
                         searched"
                    ),
                );
            }
            let request = PageRequest {
                offset,
                limit: u32::try_from(remaining.min(ORIGIN_PAGE_ROWS)).unwrap_or(1),
            };
            let page = match tokio::time::timeout_at(
                deadline,
                self.integration()
                    .network_policy_page(site_id.as_str(), collection, request, None),
            )
            .await
            {
                Ok(Ok((page, _))) => page,
                Ok(Err(error)) => {
                    return DependentScan::incomplete(
                        matches,
                        format!("the official {label} read failed after {offset} records: {error}"),
                    );
                }
                Err(_) => return DependentScan::incomplete(matches, timed_out(offset)),
            };
            if let Some(problem) = page_problem(&page, offset, label) {
                return DependentScan::incomplete(matches, problem);
            }
            let total = *first_total.get_or_insert(page.total_count);
            if page.total_count != total {
                return DependentScan::incomplete(
                    matches,
                    format!(
                        "the official {label} list changed from {total} to {} records during the \
                         search, so a record may have been skipped",
                        page.total_count
                    ),
                );
            }
            let fetched = (page.data.len() as u64).min(remaining.min(ORIGIN_PAGE_ROWS));
            matches.extend(
                page.data
                    .iter()
                    .take(usize::try_from(fetched).unwrap_or(0))
                    .filter(|row| references(row, external_id))
                    .map(dependent_record),
            );
            offset = offset.saturating_add(fetched);
            if offset >= page.total_count {
                return DependentScan::found(matches);
            }
            if fetched == 0 {
                return DependentScan::incomplete(
                    matches,
                    format!(
                        "the official {label} list returned an empty page after {offset} of {} \
                         records",
                        page.total_count
                    ),
                );
            }
        }
    }

    /// Look up the record's origin with at most its own budget and never more
    /// than the call has left before the response reserve, then set the
    /// origin, the controller-generated flag, and the warnings.
    async fn attach_origin(
        &self,
        output: &mut VpnConfigureOutput,
        record: &VpnNetworkRecord,
        changes: &[PlannedChange],
        started: tokio::time::Instant,
    ) {
        let origin_budget = self
            .request_timeout()
            .saturating_sub(started.elapsed())
            .saturating_sub(NETWORK_ACTION_RESPONSE_RESERVE)
            .min(ORIGIN_LOOKUP_BUDGET);
        let origin = if origin_budget.is_zero() {
            VpnOrigin::unknown("no time remained for the official API lookup")
        } else {
            match tokio::time::timeout(origin_budget, self.vpn_origin(record)).await {
                Ok(origin) => origin,
                Err(_) => VpnOrigin::unknown("the official API lookup timed out"),
            }
        };
        let generated = controller_generated_reason(record, &origin);
        output.warnings = warnings(record, &origin, generated.as_deref(), changes);
        output.controller_generated = Some(generated.is_some());
        output.origin = Some(origin);
    }

    /// The record's origin from the official Integration API record whose id
    /// equals its `external_id`. Any failure leaves the origin unknown with
    /// the reason; it never blocks the change.
    async fn vpn_origin(&self, record: &VpnNetworkRecord) -> VpnOrigin {
        let Some(external_id) = record.external_id.as_deref().filter(|id| !id.is_empty()) else {
            return VpnOrigin::unknown("the record has no external_id to match");
        };
        let (kind, label) = match record.purpose.as_deref() {
            Some("site-vpn") => (
                SiteInventoryKind::SiteToSiteVpnTunnels,
                "site-to-site tunnel",
            ),
            Some("remote-user-vpn") => (SiteInventoryKind::VpnServers, "VPN server"),
            _ => {
                return VpnOrigin::unknown(
                    "the official Network API lists no records of this VPN kind",
                );
            }
        };
        let site_id: String = match self.site_id().await {
            Ok(site_id) => site_id.as_str().to_owned(),
            Err(error) => {
                return VpnOrigin::unknown(format!(
                    "the official site could not be resolved: {}",
                    error.message
                ));
            }
        };
        // Each page is searched as it arrives, so a match is kept even if a
        // later page fails, and no page reaches past the scan ceiling.
        let mut offset: u64 = 0;
        let official = loop {
            let remaining = ORIGIN_SCAN_CEILING.saturating_sub(offset);
            if remaining == 0 {
                return VpnOrigin::unknown(format!(
                    "no match among the first {ORIGIN_SCAN_CEILING} official {label} records; \
                     the scan stopped there"
                ));
            }
            let request = PageRequest {
                offset,
                limit: u32::try_from(remaining.min(ORIGIN_PAGE_ROWS)).unwrap_or(1),
            };
            let page = match self
                .integration()
                .site_inventory(site_id.as_str(), kind, request, None)
                .await
            {
                Ok((page, _)) => page,
                Err(error) => {
                    return VpnOrigin::unknown(format!(
                        "the official {label} read failed after {offset} records: {error}"
                    ));
                }
            };
            // A page that does not start where it was asked to cannot be
            // placed in the scan, so the result says how far the scan got
            // rather than claiming it covered records it never saw.
            if page.offset != offset {
                return VpnOrigin::unknown(format!(
                    "the official {label} list answered a request at offset {offset} with \
                     offset {}; the scan stopped after {offset} records",
                    page.offset
                ));
            }
            // Rows past what was requested are beyond the ceiling and ignored.
            let fetched = (page.data.len() as u64).min(remaining.min(ORIGIN_PAGE_ROWS));
            if let Some(row) = page
                .data
                .into_iter()
                .take(usize::try_from(fetched).unwrap_or(0))
                .find(|row| {
                    row.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|official| official.eq_ignore_ascii_case(external_id))
                })
            {
                break row;
            }
            offset = offset.saturating_add(fetched);
            if offset >= page.total_count {
                return VpnOrigin::unknown(format!(
                    "no official {label} record has the id in external_id"
                ));
            }
            if fetched == 0 {
                return VpnOrigin::unknown(format!(
                    "the official {label} list returned an empty page after {offset} of {} \
                     records; the scan stopped there",
                    page.total_count
                ));
            }
        };
        let official = &official;
        let metadata = official.get("metadata");
        let value = short_text(metadata.and_then(|metadata| metadata.get("origin")));
        VpnOrigin {
            unknown_reason: value.is_none().then(|| {
                format!("the matching official {label} record reports no metadata.origin")
            }),
            value,
            source: short_text(metadata.and_then(|metadata| metadata.get("source"))),
            official_id: short_text(official.get("id")),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::{
        KeyPlan, VpnConfigureInput, check_create_size, check_request_size, generate_key_pair,
        key_plan, outcome_unknown, public_key_for, references,
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn fields(value: &Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    #[test]
    fn the_schema_requires_only_the_operation() {
        let schema = serde_json::to_value(schemars::schema_for!(VpnConfigureInput))
            .expect("schema serializes");
        assert_eq!(schema["required"], json!(["operation"]), "{schema}");
        let operations = schema.to_string();
        for operation in ["create", "update", "delete"] {
            assert!(operations.contains(operation), "{operation}: {schema}");
        }
    }

    #[test]
    fn no_configuration_field_advertises_null() {
        let schema = serde_json::to_value(schemars::schema_for!(super::VpnConfiguration))
            .expect("schema serializes");
        let properties = schema["properties"].as_object().expect("properties");
        assert!(properties.len() > 100, "{}", properties.len());
        for (field, property) in properties {
            assert!(
                !property.to_string().contains("\"null\""),
                "{field} allows null: {property}"
            );
        }
    }

    /// RFC 7748 section 6.1: Alice's private key and its public key.
    #[test]
    fn the_public_key_matches_the_rfc_7748_test_vector() {
        let private = STANDARD.encode([
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ]);
        let public = STANDARD.encode([
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ]);
        assert_eq!(public_key_for(&private), Some(public));
        assert_eq!(public_key_for("not a key"), None);
        assert_eq!(public_key_for(&STANDARD.encode([1_u8; 31])), None);
    }

    #[test]
    fn a_generated_pair_is_clamped_consistent_and_fresh() {
        let first = generate_key_pair();
        let second = generate_key_pair();
        assert_ne!(first.private_key, second.private_key);
        let bytes = STANDARD.decode(&first.private_key).expect("base64");
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[0] & 7, 0);
        assert_eq!(bytes[31] & 0xc0, 0x40);
        assert_eq!(public_key_for(&first.private_key), Some(first.public_key));
    }

    #[test]
    fn only_a_wireguard_create_without_a_key_or_file_generates_one() {
        let plan = |value: Value| key_plan(&fields(&value));
        assert_eq!(
            plan(json!({"vpn_type": "wireguard-server"})),
            KeyPlan::Generate
        );
        assert_eq!(
            plan(json!({"vpn_type": "wireguard-client"})),
            KeyPlan::Generate
        );
        assert_eq!(
            plan(
                json!({"vpn_type": "wireguard-client", "wireguard_client_configuration_file": "[Interface]"})
            ),
            KeyPlan::None
        );
        assert_eq!(
            plan(json!({"vpn_type": "wireguard-server", "x_wireguard_private_key": "k"})),
            KeyPlan::DerivePublic
        );
        assert_eq!(
            plan(
                json!({"vpn_type": "wireguard-server", "x_wireguard_private_key": "k",
                "wireguard_public_key": "p"})
            ),
            KeyPlan::None
        );
        // A named public key is the caller's identity and is never replaced.
        assert_eq!(
            plan(json!({"vpn_type": "wireguard-server", "wireguard_public_key": "p"})),
            KeyPlan::None
        );
        assert_eq!(plan(json!({"vpn_type": "ipsec-vpn"})), KeyPlan::None);
        assert_eq!(plan(json!({"vpn_type": "openvpn-server"})), KeyPlan::None);
    }

    #[test]
    fn a_server_error_status_leaves_a_write_outcome_unknown() {
        use unifi_api::{ApiError, BoundedMessage};
        let status = |status| ApiError::Status {
            status,
            message: BoundedMessage::new("upstream"),
        };
        assert!(outcome_unknown(&status(504)));
        assert!(outcome_unknown(&status(500)));
        assert!(!outcome_unknown(&status(400)));
        assert!(outcome_unknown(&ApiError::Transport(BoundedMessage::new(
            "reset"
        ))));
        // A session expiry on a write proves nothing, whatever its status.
        assert!(outcome_unknown(&ApiError::Rejected {
            status: Some(200),
            code: BoundedMessage::new("api.err.LoginRequired"),
            message: BoundedMessage::new("{}"),
        }));
        assert!(outcome_unknown(&status(401)));
        // A server error status stays unknown even with a rejection body.
        assert!(outcome_unknown(&ApiError::Rejected {
            status: Some(502),
            code: BoundedMessage::new("api.err.Internal"),
            message: BoundedMessage::new("{}"),
        }));
        assert!(!outcome_unknown(&ApiError::Rejected {
            status: Some(400),
            code: BoundedMessage::new("api.err.InvalidPayload"),
            message: BoundedMessage::new("{}"),
        }));
    }

    #[test]
    fn the_request_bound_covers_the_whole_body() {
        let mut body = Map::new();
        body.insert(
            "x_ca_crt".to_owned(),
            Value::String("c".repeat(super::MAXIMUM_POLICY_REQUEST_BYTES - 64)),
        );
        assert!(check_request_size(&body).is_ok());
        // A preview counts the key fields a confirmed create will add.
        assert!(check_create_size(&body, KeyPlan::None).is_ok());
        assert!(check_create_size(&body, KeyPlan::Generate).is_err());
        // Key fields added after the caller's configuration push it over.
        let pair = generate_key_pair();
        body.insert(
            "x_wireguard_private_key".to_owned(),
            Value::String(pair.private_key),
        );
        body.insert(
            "wireguard_public_key".to_owned(),
            Value::String(pair.public_key),
        );
        assert!(check_request_size(&body).is_err());
        assert_eq!(
            generate_key_pair().private_key.len(),
            super::GENERATED_KEY_LENGTH
        );
    }

    #[test]
    fn a_long_dependent_label_is_cut_with_a_visible_marker() {
        assert_eq!(super::dependent_label("short"), "short");
        let long = "é".repeat(200);
        let cut = super::dependent_label(&long);
        assert!(cut.len() <= super::DEPENDENT_LABEL_BYTES, "{}", cut.len());
        assert!(cut.ends_with(super::TRUNCATION_MARKER), "{cut}");
        assert!(cut.starts_with("éé"));
        let record =
            super::dependent_record(&json!({"id": "x".repeat(300), "name": "y".repeat(300)}));
        assert!(
            record
                .id
                .is_some_and(|id| id.ends_with(super::TRUNCATION_MARKER))
        );
        assert!(
            record
                .name
                .is_some_and(|name| name.ends_with(super::TRUNCATION_MARKER))
        );
    }

    #[test]
    fn a_reference_is_found_anywhere_in_a_record_ignoring_case() {
        let id = "0f1e2d3c-4b5a-4968-8778-695a4b3c2d11";
        let policy = json!({"id": "p", "source": {"trafficFilter": {"type": "NETWORK",
            "networkFilter": {"networkIds": ["0F1E2D3C-4B5A-4968-8778-695A4B3C2D11"]}}}});
        assert!(references(&policy, id));
        assert!(!references(
            &json!({"id": "p", "networkIds": ["other"]}),
            id
        ));
        // A record's own label equal to the id is not a reference.
        assert!(!references(
            &json!({"id": id, "name": id, "description": id, "networkIds": ["other"]}),
            id
        ));
    }
}
