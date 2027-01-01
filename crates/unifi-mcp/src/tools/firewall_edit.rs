//! A typed edit overlays only explicit choices on a fresh policy. Devices and
//! raw MAC addresses share the official representation but need distinct writes.

use super::{
    CallToolResult, Deserialize, JsonSchema, MAXIMUM_POLICY_REQUEST_BYTES, McpError,
    NETWORK_POLICY_READBACK_BUDGET, NETWORK_POLICY_RESPONSE_RESERVE, NetworkPolicyCollection,
    NetworkPolicyKind, NetworkPolicyWriteOperation as Operation, NetworkPolicyWriteOutput,
    Serialize, UnifiMcp, Value, api_error, firewall_attribute_name,
    firewall_devices::{addresses, selection},
    firewall_policy_request::{
        Action, ConnectionState, DestinationTrafficFilter, IpProtocolScope, IpsecFilter,
        PortFilter, Schedule, SourceTrafficFilter,
    },
    json, legacy_configuration, network_policy_write_result, policy_write_plan,
    requested_json_matches,
};
use unifi_api::{BoundedMessage, firewall};

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Edit {
    name: Option<String>,
    description: Option<String>,
    action: Option<Action>,
    enabled: Option<bool>,
    logging_enabled: Option<bool>,
    ip_protocol_scope: Option<IpProtocolScope>,
    schedule: Option<Schedule>,
    ipsec_filter: Option<IpsecFilter>,
    connection_state_filter: Option<Vec<ConnectionState>>,
    /// Explicitly remove these optional restrictions or the description.
    #[serde(default)]
    clear: Vec<Clear>,
    source: Option<Endpoint<SourceTrafficFilter>>,
    destination: Option<Endpoint<DestinationTrafficFilter>>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
enum Clear {
    Description,
    ProtocolFilter,
    Schedule,
    IpsecFilter,
    ConnectionStateFilter,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Endpoint<T> {
    /// Official zone id. Required for creation.
    zone_id: Option<String>,
    /// Any clears the address restriction. Devices and macs are source-only
    /// and retain the current addresses when switching between them.
    mode: Option<Mode>,
    /// Select other modes with their complete typed filter. Omitted ports survive.
    traffic_filter: Option<T>,
    /// Change source membership by MAC, including offline devices.
    members: Option<Members>,
    port_filter: Option<PortFilter>,
    #[serde(default)]
    clear_ports: bool,
    /// Remove a single MAC binding from a network, IP or IPv6 IID source.
    #[serde(default)]
    clear_mac_address: bool,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "camelCase")]
enum Mode {
    Devices,
    Macs,
    Any,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Members {
    operation: Membership,
    macs: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Membership {
    Add,
    Remove,
    Replace,
}

fn invalid(message: &'static str) -> McpError {
    McpError::invalid_params(message, None)
}

fn encode<T: Serialize>(value: &T) -> Result<Value, McpError> {
    serde_json::to_value(value).map_err(|e| McpError::invalid_params(e.to_string(), None))
}

impl<T: Serialize> Endpoint<T> {
    fn validate(&self, source: bool) -> Result<(), McpError> {
        let filter = encode(&self.traffic_filter)?;
        if let Some(zone) = &self.zone_id {
            legacy_configuration::validate_id(zone)?;
        }
        if self.mode.is_some() && self.traffic_filter.is_some()
            || self.members.is_some()
                && (self.traffic_filter.is_some() || self.mode == Some(Mode::Any))
            || !source
                && (self.members.is_some() || matches!(self.mode, Some(Mode::Devices | Mode::Macs)))
        {
            return Err(invalid(
                "choose one selector, with devices, macs and members only on source",
            ));
        }
        if filter["type"] == "MAC_ADDRESS" {
            return Err(invalid(
                "use mode macs or devices and members to specify the selection",
            ));
        }
        if self.clear_mac_address && (!source || !filter["macAddressFilter"].is_null()) {
            return Err(invalid(
                "only clear a source MAC binding without a replacement",
            ));
        }
        if self.clear_ports && self.port_filter.is_some()
            || !filter["portFilter"].is_null() && (self.clear_ports || self.port_filter.is_some())
        {
            return Err(invalid("specify ports only once"));
        }
        if let Some(members) = &self.members {
            addresses(&json!(members.macs))
                .map_err(|_| invalid("members.macs requires distinct unicast MAC addresses"))?;
        }
        Ok(())
    }

    fn merge(&self, endpoint: &mut Value) -> Result<(), McpError> {
        if let Some(zone) = &self.zone_id {
            endpoint["zoneId"] = json!(zone);
        }
        let current = &endpoint["trafficFilter"];
        let mut filter = if self.traffic_filter.is_some() {
            let supplied = encode(&self.traffic_filter)?;
            if supplied["type"] == "PORT" && current.is_object() {
                let mut retained = current.clone();
                retained["portFilter"] = supplied["portFilter"].clone();
                retained
            } else {
                supplied
            }
        } else if self.mode == Some(Mode::Any) {
            Value::Null
        } else if self.mode.is_some() || self.members.is_some() {
            let mut macs = if current["type"] == "MAC_ADDRESS" {
                addresses(&current["macAddressFilter"]["macAddresses"])?
            } else {
                if self.mode.is_none() {
                    return Err(invalid("choose devices or macs before editing membership"));
                }
                std::collections::BTreeSet::new()
            };
            if let Some(members) = &self.members {
                let changes = addresses(&json!(members.macs))?;
                match members.operation {
                    Membership::Add => macs.extend(changes),
                    Membership::Remove => macs.retain(|mac| !changes.contains(mac)),
                    Membership::Replace => macs = changes,
                }
            }
            if macs.is_empty() {
                return Err(invalid(
                    "supply at least one member, or select any explicitly",
                ));
            }
            json!({"type":"MAC_ADDRESS","macAddressFilter":{"macAddresses":macs}})
        } else {
            current.clone()
        };
        if matches!(
            filter["type"].as_str(),
            Some("NETWORK" | "IP_ADDRESS" | "IPV6_IID")
        ) {
            if self.clear_mac_address {
                filter
                    .as_object_mut()
                    .expect("typed selector")
                    .remove("macAddressFilter");
            } else if filter["macAddressFilter"].is_null()
                && current["macAddressFilter"].is_string()
            {
                filter["macAddressFilter"] = current["macAddressFilter"].clone();
            }
        } else if self.clear_mac_address {
            return Err(invalid(
                "clearMacAddress requires a network, IP or IPv6 IID source",
            ));
        }
        if self.clear_ports {
            if let Some(obj) = filter.as_object_mut() {
                obj.remove("portFilter");
            }
            if filter["type"] == "PORT" {
                filter = Value::Null;
            }
        } else if let Some(ports) = &self.port_filter {
            filter["portFilter"] = encode(ports)?;
        } else if filter["portFilter"].is_null() && !current["portFilter"].is_null() {
            filter["portFilter"] = current["portFilter"].clone();
        }
        if !filter["portFilter"].is_null() && filter["type"].is_null() {
            filter["type"] = json!("PORT");
        }
        if filter.is_null() {
            endpoint
                .as_object_mut()
                .ok_or_else(|| invalid("invalid endpoint"))?
                .remove("trafficFilter");
        } else {
            endpoint["trafficFilter"] = filter;
        }
        Ok(())
    }
}

impl Edit {
    // The native record may differ from the earlier Integration snapshot.
    // Select writes by caller intent, including explicit clears, never by
    // equality to that snapshot. Unspecified references need no translation.
    fn native_fields(&self, wanted: &Value) -> Result<Value, McpError> {
        let fields = encode(self)?;
        let mut patch = json!({"source":{}, "destination":{}});
        for (key, value) in fields.as_object().expect("typed edit") {
            if !value.is_null() && !matches!(key.as_str(), "source" | "destination" | "clear") {
                patch[key] = value.clone();
            }
        }
        for field in &self.clear {
            if matches!(field, Clear::ProtocolFilter) {
                patch["ipProtocolScope"]["protocolFilter"] = Value::Null;
            } else {
                patch[encode(field)?.as_str().expect("typed field")] = Value::Null;
            }
        }
        for side in ["source", "destination"] {
            let edit = &fields[side];
            if !edit["zoneId"].is_null() {
                patch[side]["zoneId"] = wanted[side]["zoneId"].clone();
            }
            let filter = &wanted[side]["trafficFilter"];
            let selection = &mut patch[side]["trafficFilter"];
            let selector = &edit["trafficFilter"];
            if side == "source"
                || (!selector.is_null() && selector["type"] != "PORT")
                || !edit["mode"].is_null()
            {
                *selection = filter.clone();
                if let Some(obj) = selection.as_object_mut() {
                    obj.remove("portFilter");
                } else {
                    *selection = json!({"type":null});
                }
            }
            if !edit["portFilter"].is_null()
                || !edit["trafficFilter"]["portFilter"].is_null()
                || edit["clearPorts"] == true
            {
                selection["portFilter"] = filter["portFilter"].clone();
            }
        }
        Ok(patch)
    }

    fn validate(&self, create: bool) -> Result<(), McpError> {
        if create
            && (self.action.is_none()
                || self.enabled.is_none()
                || self.name.is_none()
                || self
                    .source
                    .as_ref()
                    .and_then(|s| s.zone_id.as_ref())
                    .is_none()
                || self
                    .destination
                    .as_ref()
                    .and_then(|d| d.zone_id.as_ref())
                    .is_none())
        {
            return Err(invalid(
                "creation requires name, action, enabled and both zone ids",
            ));
        }
        let fields = encode(self)?;
        if self.name.as_ref().is_some_and(|n| n.trim().is_empty())
            || fields.to_string().len() > MAXIMUM_POLICY_REQUEST_BYTES
        {
            return Err(invalid(
                "policy requires a nonempty name and a request within 1 MiB",
            ));
        }
        for field in &self.clear {
            let key = encode(field)?;
            let target = if matches!(field, Clear::ProtocolFilter) {
                &fields["ipProtocolScope"]
            } else {
                &fields
            };
            if !target[key.as_str().expect("typed property")].is_null() {
                return Err(invalid("a property cannot be set and cleared together"));
            }
        }
        if let Some(source) = &self.source {
            source.validate(true)?;
        }
        if let Some(destination) = &self.destination {
            destination.validate(false)?;
        }
        Ok(())
    }

    fn merge(&self, current: Option<&Value>) -> Result<Value, McpError> {
        let mut wanted=current.cloned().unwrap_or_else(|| json!({
            "source":{},"destination":{},"loggingEnabled":false,"ipProtocolScope":{"ipVersion":"IPV4_AND_IPV6"}
        }));
        let body = wanted
            .as_object_mut()
            .ok_or_else(|| invalid("invalid policy record"))?;
        for key in ["id", "index", "metadata"] {
            body.remove(key);
        }
        let mut fields = encode(self)?;
        if self.ip_protocol_scope.is_some()
            && fields["ipProtocolScope"]["protocolFilter"].is_null()
            && !self
                .clear
                .iter()
                .any(|f| matches!(f, Clear::ProtocolFilter))
            && let Some(filter) = current.and_then(|p| p.pointer("/ipProtocolScope/protocolFilter"))
        {
            fields["ipProtocolScope"]["protocolFilter"] = filter.clone();
        }
        for (key, value) in fields.as_object().expect("typed edit") {
            if !value.is_null() && !matches!(key.as_str(), "source" | "destination" | "clear") {
                body.insert(key.clone(), value.clone());
            }
        }
        for field in &self.clear {
            if matches!(field, Clear::ProtocolFilter) {
                if let Some(scope) = body
                    .get_mut("ipProtocolScope")
                    .and_then(Value::as_object_mut)
                {
                    scope.remove("protocolFilter");
                }
                continue;
            }
            let key = encode(field)?;
            let key = key.as_str().expect("typed property");
            body.remove(key);
        }
        if let Some(source) = &self.source {
            source.merge(&mut wanted["source"])?;
        }
        if let Some(destination) = &self.destination {
            destination.merge(&mut wanted["destination"])?;
        }
        Ok(wanted)
    }
}

impl UnifiMcp {
    pub(super) async fn official_policy(&self, id: &str) -> Result<Value, McpError> {
        self.integration()
            .network_policy_detail(
                &self.site_id().await?,
                NetworkPolicyCollection::FirewallPolicies,
                id,
            )
            .await
            .map_err(api_error)
    }

    pub(super) async fn edit_policy(
        &self,
        operation: Operation,
        id: Option<String>,
        edit: Edit,
        confirm: bool,
    ) -> Result<CallToolResult, McpError> {
        if !matches!(
            (operation, id.is_some()),
            (Operation::Create, false) | (Operation::Update, true)
        ) {
            return Err(invalid(
                "edit requires create without an id or update with an id",
            ));
        }
        edit.validate(id.is_none())?;
        let started = tokio::time::Instant::now();
        let current = if let Some(id) = &id {
            legacy_configuration::validate_id(id)?;
            let record = self.official_policy(id).await?;
            if record["id"] != *id
                || !record["source"].is_object()
                || !record["destination"].is_object()
            {
                return Err(invalid("missing or mismatched policy endpoints"));
            }
            Some(record)
        } else {
            None
        };
        let wanted = edit.merge(current.as_ref())?;
        let mode = edit.source.as_ref().and_then(|e| e.mode);
        let wants_mac = wanted["source"]["trafficFilter"]["type"] == "MAC_ADDRESS";
        let stored = match current.as_ref().and_then(Value::as_object) {
            Some(record) if record["source"]["trafficFilter"]["type"] == "MAC_ADDRESS" => {
                Some(self.native_policy(record).await?)
            }
            _ => None,
        };
        let selected = stored
            .as_ref()
            .is_some_and(|p| p["source"]["matching_target"] == "CLIENT");
        // A membership edit can preserve native extensions without mapping
        // any references. Other raw MAC edits use the official IDs directly.
        let members_only = stored.is_some()
            && edit.destination.is_none()
            && edit.ipsec_filter.is_none()
            && edit.clear.is_empty()
            && edit.source.as_ref().is_some_and(|s| {
                s.members.is_some()
                    && s.zone_id.is_none()
                    && s.port_filter.is_none()
                    && !s.clear_ports
            });
        let mut public_view = None;
        let (before, requested) = if wants_mac
            && (mode == Some(Mode::Devices) || selected || members_only)
        {
            let result = self
                .prepare_native(current.as_ref(), &wanted, &edit, stored)
                .await?;
            public_view = Some(wanted);
            result
        } else if let Some(stored) = stored {
            let mut before = current.expect("current MAC source");
            if !enforcement_matches(&before, &stored) || !firewall::controls_match(&before, &stored)
            {
                return Err(invalid(
                    "policy controls disagree across APIs, refresh before editing",
                ));
            }
            before["sourceSelection"] =
                json!({"mode":if selected {"devices"} else {"macs"}, "nativeId":stored["_id"]});
            (Some(before), wanted)
        } else {
            (current, wanted)
        };
        let mut plan = policy_write_plan(
            NetworkPolicyKind::FirewallPolicies,
            operation,
            id,
            Some(requested),
            confirm,
        )?;
        plan.before = before;
        plan.started = started;
        plan.native_public_view = public_view;
        self.network_policy_write(plan).await
    }

    async fn prepare_native(
        &self,
        current: Option<&Value>,
        wanted: &Value,
        edit: &Edit,
        stored: Option<Value>,
    ) -> Result<(Option<Value>, Value), McpError> {
        let mut desired = if current.is_some() {
            edit.native_fields(wanted)?
        } else {
            wanted.clone()
        };
        let resolved = self.resolve_policy_references(&mut desired).await?;
        let before = if let Some(record) = current {
            let map = record.as_object().expect("checked policy");
            let native = if let Some(prior) = stored {
                if resolved {
                    let fresh = self.native_policy(map).await?;
                    if prior["_id"] != fresh["_id"]
                        || prior["source"]["matching_target"] != fresh["source"]["matching_target"]
                    {
                        return Err(invalid(
                            "policy changed while resolving references, refresh before editing",
                        ));
                    }
                    fresh
                } else {
                    prior
                }
            } else {
                let fresh = self.match_native_policy(map).await?;
                if matches!(
                    fresh["source"]["matching_target"].as_str(),
                    Some("CLIENT" | "MAC")
                ) {
                    return Err(invalid("source selection changed, refresh before editing"));
                }
                fresh
            };
            if !enforcement_matches(record, &native) {
                return Err(invalid("policy state changed, refresh before editing"));
            }
            Some(native)
        } else {
            None
        };
        let devices = edit.source.as_ref().and_then(|s| s.mode).map_or_else(
            || {
                before
                    .as_ref()
                    .is_some_and(|p| p["source"]["matching_target"] == "CLIENT")
            },
            |mode| mode == Mode::Devices,
        );
        if let Some(prior) = &before
            && matches!(
                prior["source"]["matching_target"].as_str(),
                Some("CLIENT" | "MAC")
            )
            && edit.source.as_ref().is_none_or(|s| s.members.is_none())
        {
            let key = if prior["source"]["matching_target"] == "CLIENT" {
                "client_macs"
            } else {
                "macs"
            };
            desired["source"]["trafficFilter"]["macAddressFilter"]["macAddresses"] =
                prior["source"][key].clone();
        }
        let proposed = firewall::native_policy(before.as_ref(), current, &desired, devices)
            .map_err(invalid)?;
        Ok((before, proposed))
    }

    pub(super) async fn native_policy_write(
        &self,
        mut output: NetworkPolicyWriteOutput,
        confirm: bool,
        started: tokio::time::Instant,
        public_view: &Value,
    ) -> Result<CallToolResult, McpError> {
        let wanted = output.requested.as_ref().expect("edit body");
        output.consequence = if output.before.is_some()
            && wanted["destination"]["matching_target"] == "ANY"
            && public_view["destination"]["trafficFilter"]["type"]
                .as_str()
                .is_some_and(|kind| !matches!(kind, "PORT" | "ANY"))
        {
            if confirm {
                return Err(invalid("destination selectors disagree across APIs"));
            }
            "destination selectors disagree across APIs, confirmation is blocked"
        } else if public_view["ipsecFilter"] == "MATCH_NOT_ENCRYPTED" {
            "update this policy in place and retain the unencrypted-only IPsec restriction shown by Integration"
        } else if output.before.is_some() {
            "replace this policy in place, including the explicit selection changes shown in requested"
        } else {
            "create one policy directly in the selected mode"
        };
        if !confirm || output.before.as_ref() == Some(wanted) {
            return network_policy_write_result(output);
        }
        let current_id = output.before.as_ref().and_then(|p| p["_id"].as_str());
        if !matches!(
            (output.operation, current_id),
            (Operation::Update, Some(_)) | (Operation::Create, None)
        ) {
            return Err(invalid("native id does not match the operation"));
        }
        let (status, bytes) = if let Some(id) = current_id {
            self.legacy()
                .replace_firewall_policy(self.legacy_site(), id, wanted)
                .await
        } else {
            self.legacy()
                .create_firewall_policy(self.legacy_site(), wanted)
                .await
        }
        .map_err(api_error)?;
        output.submitted = true;
        output.response_status = Some(status);
        output.response_body = Some(BoundedMessage::from_controller_bytes(&bytes).to_string());
        let accepted = serde_json::from_slice::<Value>(&bytes).ok();
        let accepted_id = accepted.as_ref().and_then(|a| a["_id"].as_str());
        if let Some(id) = current_id.or(accepted_id) {
            let budget = self
                .request_timeout()
                .saturating_sub(started.elapsed())
                .saturating_sub(NETWORK_POLICY_RESPONSE_RESERVE)
                .min(NETWORK_POLICY_READBACK_BUDGET);
            let readback_started = tokio::time::Instant::now();
            match tokio::time::timeout(budget, self.legacy().firewall_policies(self.legacy_site()))
                .await
            {
                Ok(Ok(rows)) => {
                    if let Some(after) = rows.into_iter().find(|p| p["_id"] == id) {
                        output.verified = Some(
                            accepted_id.is_none_or(|accepted| accepted == id)
                                && native_matches(wanted, &after, current_id.is_some()),
                        );
                        output.after = Some(after);
                    } else {
                        output.readback_error = Some("native policy missing after write".into());
                    }
                }
                Ok(Err(error)) => output.readback_error = Some(error.to_string()),
                Err(_) => output.readback_error = Some("native policy readback timed out".into()),
            }
            // Native updates can retain restrictions visible only in Integration.
            if output.verified == Some(true)
                && let Some(public_id) = output.id.as_deref()
            {
                let read = self.official_policy(public_id);
                match tokio::time::timeout(budget.saturating_sub(readback_started.elapsed()), read)
                    .await
                {
                    Ok(Ok(record)) => {
                        output.verified = Some(
                            record["id"] == public_id
                                && record["index"] == wanted["index"]
                                && super::firewall_policy_request::matches(public_view, &record)
                                && output.after.as_ref().is_some_and(|native| {
                                    firewall::controls_match(&record, native)
                                }),
                        );
                    }
                    result => {
                        output.verified = None;
                        output.readback_error = Some(match result {
                            Ok(Err(error)) => error.message.into_owned(),
                            _ => "Integration policy readback timed out".into(),
                        });
                    }
                }
            }
        } else {
            output.readback_error = Some("no native id returned for created policy".into());
        }
        network_policy_write_result(output)
    }
}

pub(super) fn binding_matches(filter: &Value, native: &Value) -> bool {
    if !matches!(
        filter["type"].as_str(),
        Some("IP_ADDRESS" | "NETWORK" | "IPV6_IID")
    ) {
        return true;
    }
    let binding = filter["macAddressFilter"].as_str();
    match native["match_mac"].as_bool() {
        None => true,
        Some(false) => binding.is_none(),
        Some(true) => binding
            .zip(native["mac"].as_str())
            .is_some_and(|(expected, actual)| {
                super::normalize_mac(expected) == super::normalize_mac(actual)
            }),
    }
}

pub(super) fn enforcement_matches(record: &Value, native: &Value) -> bool {
    native["enabled"] == record["enabled"]
        && native["action"].as_str() == firewall_attribute_name(&record["action"], "type")
        && (native["action"] != "ALLOW"
            || (native["create_allow_respond"] == true)
                == (record["action"]["allowReturnTraffic"] == true))
}

fn native_matches(wanted: &Value, after: &Value, update: bool) -> bool {
    let Ok(expected) = selection(&wanted["source"]) else {
        return false;
    };
    if selection(&after["source"]).ok() != Some(expected.clone()) {
        return false;
    }
    let key = if expected.0 == "devices" {
        "client_macs"
    } else {
        "macs"
    };
    let mut actual = after.clone();
    // The controller derives the class from matching_target on mode changes.
    for side in ["source", "destination"] {
        if wanted[side]["matching_target"] == "ANY"
            && actual[side]["matching_target"] == "ANY"
            && wanted[side]["matching_target_type"] == "ANY"
            && actual[side].get("matching_target_type").is_none()
        {
            actual[side]["matching_target_type"] = json!("ANY");
        }
        if wanted[side]["port"].is_string()
            && actual[side]["port"].is_string()
            && firewall::port_values(&wanted[side]) == firewall::port_values(&actual[side])
        {
            actual[side]["port"] = wanted[side]["port"].clone();
        }
        if wanted[side].get("_class").is_none()
            && let Some(endpoint) = actual[side].as_object_mut()
        {
            endpoint.remove("_class");
        }
    }
    actual["source"][key] = wanted["source"][key].clone();
    // Protocol, port modes and connection states are explicit on create.
    // Also verify restrictions the controller can supply when omitted.
    let mut defaults = vec![("match_ip_sec", json!(false))];
    if wanted.get("schedule").is_none() || actual.get("schedule").is_none() {
        defaults.push(("schedule", json!({"mode":"ALWAYS"})));
    }
    if let Some(key) = firewall::icmp_field(wanted) {
        defaults.push((key, json!("ANY")));
    }
    for (field, default) in defaults {
        let expected = wanted.get(field);
        if expected.unwrap_or(&default) != actual.get(field).unwrap_or(&default) {
            return false;
        }
        if expected.is_none() {
            actual.as_object_mut().expect("native policy").remove(field);
        } else if actual.get(field).is_none() {
            actual[field] = default;
        }
    }
    if update {
        actual == *wanted
    } else {
        requested_json_matches(wanted, &actual)
    }
}

// Integration ids and native ids have different namespaces. Resolve only
// references the caller changes, using the authoritative name on both sides.
fn resolve(id: &mut Value, official: &[Value], native: &[Value]) -> Result<(), McpError> {
    let mismatch =
        || invalid("the reference has no unique name and id match across controller APIs");
    let name = official
        .iter()
        .find(|r| r["id"] == *id)
        .and_then(|r| r["name"].as_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(mismatch)?;
    let mut matches = native.iter().filter(|r| r["name"] == name);
    let native_id = matches
        .next()
        .and_then(|r| r["_id"].as_str())
        .ok_or_else(mismatch)?;
    if matches.next().is_some() || official.iter().filter(|r| r["name"] == name).count() != 1 {
        return Err(mismatch());
    }
    legacy_configuration::validate_id(native_id)?;
    *id = json!(native_id);
    Ok(())
}

impl UnifiMcp {
    async fn official_references(
        &self,
        kind: Option<NetworkPolicyCollection>,
    ) -> Result<Vec<Value>, McpError> {
        let site = self.site_id().await?;
        let page = super::PageRequest {
            offset: 0,
            limit: super::MAXIMUM_INTEGRATION_LIMIT,
        };
        let response = if let Some(kind) = kind {
            self.integration()
                .network_policy_page(&site, kind, page, None)
                .await
                .map_err(api_error)?
                .0
        } else {
            let (rows, body) = self
                .integration()
                .network_records(&site, page, None)
                .await
                .map_err(api_error)?;
            serde_json::from_value(rows)
                .map_err(|_| super::page_validation_error(&body, "invalid network inventory"))?
        };
        if response.offset != 0 || response.total_count != response.data.len() as u64 {
            return Err(invalid(
                "cannot map references from an incomplete inventory",
            ));
        }
        Ok(response.data)
    }

    async fn resolve_policy_references(&self, wanted: &mut Value) -> Result<bool, McpError> {
        let mut resolved = false;
        let changed_zones: Vec<_> = ["source", "destination"]
            .into_iter()
            .filter(|side| wanted[*side].get("zoneId").is_some())
            .collect();
        if !changed_zones.is_empty() {
            resolved = true;
            let official = self
                .official_references(Some(NetworkPolicyCollection::FirewallZones))
                .await?;
            let native = self
                .legacy()
                .firewall_zones(self.legacy_site())
                .await
                .map_err(api_error)?;
            for side in changed_zones {
                resolve(&mut wanted[side]["zoneId"], &official, &native)?;
            }
        }
        let networks = "/destination/trafficFilter/networkFilter/networkIds";
        if let Some(ids) = wanted.pointer_mut(networks).and_then(Value::as_array_mut) {
            resolved = true;
            let official = self.official_references(None).await?;
            let native: Vec<_> = self
                .legacy()
                .networks(self.legacy_site())
                .await
                .map_err(api_error)?
                .into_iter()
                .map(|n| json!({"_id":n.id,"name":n.name}))
                .collect();
            for id in ids {
                resolve(id, &official, &native)?;
            }
        }
        let groups = [
            "/source/trafficFilter/portFilter/trafficMatchingListId",
            "/destination/trafficFilter/portFilter/trafficMatchingListId",
            "/destination/trafficFilter/ipAddressFilter/trafficMatchingListId",
        ];
        let changed: Vec<_> = groups
            .into_iter()
            .filter(|key| wanted.pointer(key).is_some())
            .collect();
        if !changed.is_empty() {
            resolved = true;
            let official = self
                .official_references(Some(NetworkPolicyCollection::TrafficMatchingLists))
                .await?;
            let native = self
                .legacy()
                .firewall_groups(self.legacy_site())
                .await
                .map_err(api_error)?;
            for key in changed {
                resolve(
                    wanted.pointer_mut(key).expect("reference exists"),
                    &official,
                    &native,
                )?;
            }
        }
        Ok(resolved)
    }
}
