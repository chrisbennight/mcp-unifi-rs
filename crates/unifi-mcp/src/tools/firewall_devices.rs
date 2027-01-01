//! The Integration API can represent both devices and raw MACs as `MAC_ADDRESS`.
//! Use the native record when a replacement could erase that distinction.

use std::collections::BTreeSet;

use super::{
    BoundedMessage, CallToolResult, Deserialize, FIREWALL_UPDATE_READBACK_BUDGET,
    FIREWALL_UPDATE_RESPONSE_RESERVE, FirewallPoliciesUpdateInput, FirewallPoliciesUpdateOutput,
    FirewallPolicyChanges, JsonSchema, Map, McpError, NetworkPolicyCollection, RecordFingerprint,
    UnifiMcp, Value, api_error, bounded_policy_view, bounded_text, firewall_policy_warnings,
    firewall_update_result, is_client_address, json, legacy_configuration, mutation, normalize_mac,
    policy_view_from_record, unrequested_changes,
};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct DeviceEdit {
    operation: Operation,
    /// One unicast client MAC, for example 02:00:00:00:00:01.
    mac: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
enum Operation {
    Add,
    Remove,
}

impl DeviceEdit {
    fn apply(&self, wanted: &mut Value) -> Result<(Value, Value), McpError> {
        let members = wanted["source"]["client_macs"]
            .as_array_mut()
            .ok_or_else(unknown)?;
        let mac = normalize_mac(&self.mac);
        let position = members
            .iter()
            .position(|m| m.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&mac)));
        match (&self.operation, position) {
            (Operation::Add, None) => members.push(json!(mac)),
            (Operation::Remove, Some(i)) => {
                if members.len() == 1 {
                    return Err(McpError::invalid_params(
                        "cannot remove the last selected device",
                        None,
                    ));
                }
                members.remove(i);
            }
            _ => {}
        }
        Ok((
            json!({"mac":mac,"selected":position.is_some()}),
            json!({"mac":mac,"selected":matches!(self.operation, Operation::Add)}),
        ))
    }

    pub(super) fn validate(&self, changes: &FirewallPolicyChanges) -> Result<(), McpError> {
        if !is_client_address(&self.mac)
            || changes.enabled.is_some()
            || changes.logging_enabled.is_some()
        {
            return Err(McpError::invalid_params(
                "device requires one unicast MAC and cannot be combined with flag changes",
                None,
            ));
        }
        Ok(())
    }
}

fn unknown() -> McpError {
    McpError::invalid_params(
        "cannot uniquely verify the native policy and source selection",
        None,
    )
}

pub(super) fn addresses(value: &Value) -> Result<BTreeSet<String>, McpError> {
    let rows = value
        .as_array()
        .filter(|r| !r.is_empty())
        .ok_or_else(unknown)?;
    let set = rows
        .iter()
        .map(|row| {
            row.as_str()
                .filter(|mac| is_client_address(mac))
                .map(normalize_mac)
                .ok_or_else(unknown)
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if set.len() != rows.len() {
        return Err(unknown());
    }
    Ok(set)
}

pub(super) fn selection(source: &Value) -> Result<(&'static str, BTreeSet<String>), McpError> {
    if source["matching_target_type"] != "SPECIFIC" {
        return Err(unknown());
    }
    let empty =
        |key: &str| source[key].is_null() || source[key].as_array().is_some_and(Vec::is_empty);
    match source["matching_target"].as_str() {
        Some("CLIENT") if empty("macs") => Ok(("devices", addresses(&source["client_macs"])?)),
        Some("MAC") if empty("client_macs") => Ok(("macs", addresses(&source["macs"])?)),
        _ => Err(unknown()),
    }
}

fn report_readback(
    output: &mut FirewallPoliciesUpdateOutput,
    before: &Value,
    requested: &Map<String, Value>,
    wanted: &Value,
    mut after: Value,
) {
    output.after_response = Some(after.to_string());
    // Order is irrelevant, but any change to the selection mode must remain visible.
    if let Ok(("devices", observed)) = selection(&after["source"])
        && addresses(&wanted["source"]["client_macs"]).is_ok_and(|expected| expected == observed)
    {
        after["source"]["client_macs"] = wanted["source"]["client_macs"].clone();
    }
    let actual = after.as_object().expect("identified native record");
    let mut summary = policy_view_from_record(&output.policy.id, actual);
    summary.id.clone_from(&output.policy.id);
    summary.logging_enabled = after["logging"].as_bool();
    // Native zone ids differ from official ids. Keep official fields only
    // where the underlying settings survived the write.
    if after["source"] == wanted["source"] {
        summary.source_zone_id = output.policy.source_zone_id.take();
        summary.source_port = output.policy.source_port.take();
    }
    if after["destination"] == wanted["destination"] {
        summary.destination_zone_id = output.policy.destination_zone_id.take();
        summary.destination_port = output.policy.destination_port.take();
    }
    if after["protocol"] == wanted["protocol"] && after["ip_version"] == wanted["ip_version"] {
        summary.ip_protocol_scope = output.policy.ip_protocol_scope.take();
    }
    output.policy = bounded_policy_view(summary);
    output.verified = Some(after == *wanted);
    if !requested.contains_key("device") {
        let flags = json!({"enabled":after["enabled"], "loggingEnabled":after["logging"]});
        output.fields = Some(mutation::verify(requested, before, &flags));
        output.unexpected_changes = Some(unrequested_changes(
            &RecordFingerprint::from_properties(wanted.as_object().expect("native policy")),
            &RecordFingerprint::from_properties(actual),
            requested,
            &[("enabled", "enabled"), ("loggingEnabled", "logging")],
        ));
    }
}

impl UnifiMcp {
    // The two APIs use different ids. Require one matching name and ordering
    // index, then independently check every member before using the native id.
    pub(super) async fn native_policy(
        &self,
        record: &Map<String, Value>,
    ) -> Result<Value, McpError> {
        let filter = &record.get("source").ok_or_else(unknown)?["trafficFilter"];
        if filter["type"] != "MAC_ADDRESS" {
            return Err(unknown());
        }
        let expected = addresses(&filter["macAddressFilter"]["macAddresses"])?;
        let policy = self.match_native_policy(record).await?;
        if selection(&policy["source"])?.1 != expected {
            return Err(unknown());
        }
        Ok(policy)
    }

    pub(super) async fn match_native_policy(
        &self,
        record: &Map<String, Value>,
    ) -> Result<Value, McpError> {
        let name = record
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(unknown)?;
        let index = record
            .get("index")
            .and_then(Value::as_i64)
            .ok_or_else(unknown)?;
        let mut matching = self
            .legacy()
            .firewall_policies(self.legacy_site())
            .await
            .map_err(api_error)?
            .into_iter()
            .filter(|row| row["name"] == name && row["index"] == index);
        let policy = matching.next().ok_or_else(unknown)?;
        if matching.next().is_some() {
            return Err(unknown());
        }
        legacy_configuration::validate_id(policy["_id"].as_str().ok_or_else(unknown)?)?;
        Ok(policy)
    }

    pub(super) async fn guard_policy_replacement(&self, id: &str) -> Result<(), McpError> {
        let record = self
            .integration()
            .network_policy_detail(
                &self.site_id().await?,
                NetworkPolicyCollection::FirewallPolicies,
                id,
            )
            .await
            .map_err(api_error)?;
        if record["id"] != id || !record["source"].is_object() {
            return Err(unknown());
        }
        if record["source"]["trafficFilter"]["type"] == "MAC_ADDRESS"
            && self
                .native_policy(record.as_object().ok_or_else(unknown)?)
                .await?["source"]["matching_target"]
                == "CLIENT"
        {
            return Err(McpError::invalid_params(
                "replacement would erase selected devices, use firewall_policies_configure with edit to change modes explicitly",
                None,
            ));
        }
        Ok(())
    }

    pub(super) async fn source_selection(&self, record: &Value) -> Result<Value, McpError> {
        if !record["source"].is_object() {
            return Err(unknown());
        }
        let filter = &record["source"]["trafficFilter"];
        if filter["type"] != "MAC_ADDRESS" {
            let mode = if filter.is_null() {
                "ANY"
            } else {
                filter["type"].as_str().ok_or_else(unknown)?
            };
            return Ok(json!({"mode":mode,"trafficFilter":filter}));
        }
        let native = self
            .native_policy(record.as_object().ok_or_else(unknown)?)
            .await?;
        let (mode, macs) = selection(&native["source"])?;
        let clients = self
            .legacy()
            .active_clients(self.legacy_site())
            .await
            .map_err(api_error)?;
        let names: std::collections::BTreeMap<_, _> = clients
            .into_iter()
            .filter_map(|client| {
                let mac = normalize_mac(client.mac.as_deref()?);
                Some((
                    mac,
                    bounded_text(client.name.filter(|n| !n.is_empty()).or(client.hostname)?),
                ))
            })
            .collect();
        let members: Vec<_> = macs
            .iter()
            .map(|mac| json!({"mac":mac, "name":names.get(mac)}))
            .collect();
        Ok(json!({"mode":mode, "members":members}))
    }

    pub(super) async fn update_device_policy(
        &self,
        input: &FirewallPoliciesUpdateInput,
        record: &Map<String, Value>,
        policy: Value,
        started: tokio::time::Instant,
    ) -> Result<CallToolResult, McpError> {
        if policy["source"]["matching_target"] != "CLIENT" {
            return Err(McpError::invalid_params(
                "this policy uses raw MACs, not selected devices",
                None,
            ));
        }
        // Operators need to know which action will take effect immediately.
        let action = record
            .get("action")
            .and_then(|value| super::firewall_attribute_name(value, "type"))
            .ok_or_else(unknown)?;
        let enabled = record
            .get("enabled")
            .and_then(Value::as_bool)
            .ok_or_else(unknown)?;
        if policy["action"] != action || policy["enabled"] != enabled {
            return Err(McpError::invalid_params(
                "policy action or enabled state differs between reads, refresh before editing",
                None,
            ));
        }
        let id = policy["_id"].as_str().ok_or_else(unknown)?;
        let mut wanted = policy.clone();
        let mut requested = Map::new();
        let mut before = json!({});
        if let Some(edit) = &input.device {
            let (from, to) = edit.apply(&mut wanted)?;
            before["device"] = from;
            requested.insert("device".into(), to);
        } else {
            for (field, key, flag) in [
                ("enabled", "enabled", input.changes.enabled),
                ("loggingEnabled", "logging", input.changes.logging_enabled),
            ] {
                if let Some(value) = flag {
                    before[field] = policy[key].clone();
                    wanted[key] = json!(value);
                    requested.insert(field.into(), json!(value));
                }
            }
        }
        let warnings = input.changes.enabled.map_or_else(
            || vec!["Replacing this device policy can overwrite concurrent changes.".into()],
            |flag| firewall_policy_warnings(flag, record),
        );
        let mut output = FirewallPoliciesUpdateOutput {
            policy: bounded_policy_view(policy_view_from_record(&input.policy, record)),
            before_response: Some(policy.to_string()),
            before_response_in_content: None,
            response_status: None,
            response_body: None,
            response_body_in_content: None,
            after_response: None,
            after_response_in_content: None,
            applied: false,
            changes: Some(mutation::plan(&requested, &before)),
            fields: None,
            unexpected_changes: None,
            verified: None,
            readback_error: None,
            readback_error_in_content: None,
            warnings,
        };
        if !input.confirm.unwrap_or(false) || wanted == policy {
            return firewall_update_result(output);
        }
        let (status, body) = self
            .legacy()
            .replace_firewall_policy(self.legacy_site(), id, &wanted)
            .await
            .map_err(api_error)?;
        output.applied = true;
        output.changes = None;
        output.response_status = Some(status);
        output.response_body = Some(BoundedMessage::from_controller_bytes(&body).to_string());
        let budget = self
            .request_timeout()
            .saturating_sub(started.elapsed())
            .saturating_sub(FIREWALL_UPDATE_RESPONSE_RESERVE)
            .min(FIREWALL_UPDATE_READBACK_BUDGET);
        match tokio::time::timeout(budget, self.legacy().firewall_policies(self.legacy_site()))
            .await
        {
            Ok(Ok(rows)) => {
                if let Some(after) = rows.into_iter().find(|p| p["_id"] == id) {
                    report_readback(&mut output, &before, &requested, &wanted, after);
                } else {
                    output.readback_error = Some("policy missing from native readback".into());
                }
            }
            Ok(Err(error)) => output.readback_error = Some(error.to_string()),
            Err(_) => output.readback_error = Some("native policy readback timed out".into()),
        }
        firewall_update_result(output)
    }
}
