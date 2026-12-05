//! Typed VPN configuration for `vpn.configure`, using the controller's own
//! `rest/networkconf` field names.
//!
//! Site-to-site tunnels, remote-user VPN servers, and VPN clients share one
//! controller collection with LAN and WAN networks, so the tool reads each
//! record first and changes only records whose `purpose` is a VPN purpose.
//! Values are checked for type, shape, and size only; the controller decides
//! which values and combinations it accepts, and the readback reports what
//! it stored.

use serde_json::{Map, Value};
use unifi_api::{
    RecordFingerprint, SiteInventoryKind,
    models::{PageRequest, VpnNetworkRecord},
};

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

/// What `vpn.configure` does. Only `update` exists so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) enum VpnConfigureOperation {
    /// Change named fields of one existing VPN record.
    Update,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct VpnConfigureInput {
    operation: VpnConfigureOperation,
    /// The `_id` of the `rest/networkconf` record.
    id: String,
    /// The fields to change, under the controller's own names. Only named
    /// fields are sent.
    configuration: VpnConfiguration,
    /// Apply the change. Absent or false previews it without writing.
    #[serde(default)]
    confirm: bool,
}

/// VPN settings of one `rest/networkconf` record under the controller's own
/// names. Every field is optional and is sent only when named. The record's
/// `_id`, `site_id`, and `vpn_type` cannot be changed.
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = without_null)]
pub(super) struct VpnConfiguration {
    // Shared settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    /// Only `site-vpn`, `remote-user-vpn`, or `vpn-client`; a VPN record cannot become a LAN or WAN network.
    #[serde(skip_serializing_if = "Option::is_none")]
    purpose: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_public_key: Option<String>,
    /// Server or client private key. Sensitive input; returned in the result.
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

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct VpnConfigureOutput {
    operation: VpnConfigureOperation,
    id: String,
    /// The record's name, for a human reading the result.
    name: Option<String>,
    purpose: Option<String>,
    vpn_type: Option<String>,
    /// Whether the controller was written to.
    applied: bool,
    origin: VpnOrigin,
    /// True when the controller generated the record, judged from its
    /// `vpn_type` or a `DERIVED` official origin.
    controller_generated: bool,
    /// What would change, with current and proposed values. Preview only.
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<Vec<PlannedChange>>,
    /// Named fields that already hold the requested value. Preview only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unchanged: Vec<String>,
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
    /// What the read-back found per requested field. Applied only.
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<FieldOutcome>>,
    /// Controller properties that moved without being requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    unexpected_changes: Option<Vec<String>>,
    /// True when every requested field persisted and nothing else moved.
    #[serde(skip_serializing_if = "Option::is_none")]
    verified: Option<bool>,
    /// What the read-back can and cannot show. Applied only.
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
    if Value::Object(requested.clone()).to_string().len() > MAXIMUM_POLICY_REQUEST_BYTES {
        return Err(McpError::invalid_params(
            "configuration exceeds the 1 MiB request bound",
            None,
        ));
    }
    Ok(requested)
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

/// A short controller-reported text value, or nothing when it is absent or
/// implausibly long for a label.
fn short_text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|text| text.len() <= 256)
        .map(str::to_owned)
}

impl UnifiMcp {
    /// Preview or apply a change to one VPN record.
    #[expect(
        clippy::too_many_lines,
        reason = "the scope check, preview, single write, and fingerprinted readback form one workflow"
    )]
    pub(super) async fn vpn_configure(
        &self,
        params: &CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let started = tokio::time::Instant::now();
        reject_null_fields(params)?;
        let input = parse::<VpnConfigureInput>(params)?;
        let VpnConfigureInput {
            id, configuration, ..
        } = input;
        validate_id(&id)?;
        let requested = requested_fields(&configuration)?;
        drop(configuration);

        let (record, before_digest) = self
            .legacy()
            .vpn_network_snapshot(self.legacy_site(), &id)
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
        let before = Value::Object(record.fields.clone());
        let changes = mutation::plan(&requested, &before);
        let mut output = VpnConfigureOutput {
            operation: input.operation,
            id,
            name: record.name.clone(),
            purpose: record.purpose.clone(),
            vpn_type: record.vpn_type.clone(),
            applied: false,
            origin: VpnOrigin::default(),
            controller_generated: false,
            changes: None,
            unchanged: Vec::new(),
            related: related_fields(&requested, &record.fields),
            response_status: None,
            response_body: None,
            response_body_in_content: None,
            fields: None,
            unexpected_changes: None,
            verified: None,
            readback_scope: None,
            readback_error: None,
            readback_error_in_content: None,
            warnings: Vec::new(),
        };
        if !input.confirm {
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
            .update_vpn_network(self.legacy_site(), &output.id, &requested)
            .await
            .map_err(api_error)?;
        output.response_status = Some(status);
        output.response_body = Some(BoundedMessage::from_controller_bytes(&body).to_string());
        output.applied = true;
        output.readback_scope = Some(READBACK_SCOPE.to_owned());
        let mut origin_record = record.clone();
        let budget = self
            .request_timeout()
            .saturating_sub(started.elapsed())
            .saturating_sub(NETWORK_ACTION_RESPONSE_RESERVE)
            .min(NETWORK_ACTION_READBACK_BUDGET);
        if budget.is_zero() {
            // Related values were read before the write; without a readback
            // there is nothing observed to show.
            output.related.clear();
            output.readback_error = Some("VPN readback skipped near request deadline".to_owned());
        } else {
            match tokio::time::timeout(
                budget,
                self.legacy()
                    .vpn_network_snapshot(self.legacy_site(), &output.id),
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
                    origin_record = after_record.clone();
                    output.name = after_record.name;
                    output.purpose = after_record.purpose;
                    output.vpn_type = after_record.vpn_type;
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
        output.controller_generated = generated.is_some();
        output.origin = origin;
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
    use super::VpnConfigureInput;

    #[test]
    fn the_schema_requires_the_record_id_and_configuration() {
        let schema = serde_json::to_value(schemars::schema_for!(VpnConfigureInput))
            .expect("schema serializes");
        let required = schema["required"].as_array().expect("required list");
        for field in ["operation", "id", "configuration"] {
            assert!(
                required.iter().any(|entry| entry == field),
                "{field} is not required: {schema}"
            );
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
}
