//! Native v2 policy representation for edits the Integration API cannot express.

use serde_json::{Value, json};

fn clear(value: &mut Value, keys: &[&str]) {
    if let Some(fields) = value.as_object_mut() {
        for key in keys {
            fields.remove(*key);
        }
    }
}

fn native_items(items: &Value) -> Result<Vec<String>, &'static str> {
    let entries = items
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or("empty address or port list")?;
    let literal = |value: &Value| match value {
        Value::Number(n) => Ok(n.to_string()),
        Value::String(s) if !s.is_empty() => Ok(s.clone()),
        _ => Err("invalid address or port item"),
    };
    entries
        .iter()
        .map(|entry| {
            if entry.get("value").is_some() {
                literal(&entry["value"])
            } else {
                Ok(format!(
                    "{}-{}",
                    literal(&entry["start"])?,
                    literal(&entry["stop"])?
                ))
            }
        })
        .collect()
}

fn ports(endpoint: &mut Value, next: &Value) -> Result<(), &'static str> {
    clear(endpoint, &["port", "port_group_id", "match_opposite_ports"]);
    endpoint["port_matching_type"] = match next["type"].as_str() {
        Some("PORTS") => {
            endpoint["port"] = json!(native_items(&next["items"])?.join(","));
            json!("SPECIFIC")
        }
        Some("TRAFFIC_MATCHING_LIST") => {
            endpoint["port_group_id"] = next["trafficMatchingListId"].clone();
            json!("OBJECT")
        }
        None if next.is_null() => json!("ANY"),
        _ => return Err("unknown native port restriction"),
    };
    if !next.is_null() {
        endpoint["match_opposite_ports"] = next["matchOpposite"].clone();
    }
    Ok(())
}

/// Compare literal selector values independent of array order.
#[must_use]
pub fn same_values(left: &Value, right: &Value) -> bool {
    if left == right {
        return true;
    }
    let (Some(left), Some(right)) = (left.as_array(), right.as_array()) else {
        return false;
    };
    let sorted = |items: &[Value]| {
        let mut values: Vec<_> = items.iter().map(Value::to_string).collect();
        values.sort_unstable();
        values
    };
    sorted(left) == sorted(right)
}

const DESTINATION_TARGETS: &[(&str, &str)] = &[
    ("PORT", "ANY"),
    ("IP_ADDRESS", "IP"),
    ("NETWORK", "NETWORK"),
    ("IPV6_IID", "IID"),
    ("REGION", "REGION"),
    ("DOMAIN", "WEB"),
    ("APPLICATION", "APP"),
    ("APPLICATION_CATEGORY", "APP_CATEGORY"),
];

fn destination_matches(filter: &Value, actual: &Value) -> bool {
    if matches!(
        filter["type"].as_str(),
        Some("SITE_TO_SITE_VPN_TUNNEL" | "VPN_SERVER")
    ) {
        // Integration verifies VPN identity. Reject contradictory native
        // selectors without guessing a native VPN representation.
        return actual["matching_target"].as_str().is_some_and(|target| {
            !target.trim().is_empty()
                && !matches!(target, "CLIENT" | "MAC" | "DEVICE")
                && !DESTINATION_TARGETS
                    .iter()
                    .any(|(_, known)| *known == target)
        });
    }
    let mut expected = json!({});
    destination(&mut expected, filter).is_ok()
        && expected.as_object().is_some_and(|fields| {
            fields.iter().all(|(key, value)| match key.as_str() {
                // Integration verifies the exact ids in its own namespace.
                "ip_group_id" | "network_ids" => true,
                "matching_target_type" if value == "ANY" && actual[key].is_null() => true,
                _ if value == false && actual[key].is_null() => true,
                _ => same_values(value, &actual[key]),
            })
        })
}

/// Check directly comparable traffic restrictions across both API views.
/// Integration verifies reference identities and Integration-only settings.
#[must_use]
pub fn controls_match(requested: &Value, native: &Value) -> bool {
    let mut expected = json!({});
    if protocol(&mut expected, &requested["ipProtocolScope"], true).is_err()
        || (requested["loggingEnabled"] == true) != (native["logging"] == true)
        || requested["description"].as_str().unwrap_or_default()
            != native["description"].as_str().unwrap_or_default()
        || expected["ip_version"] != native["ip_version"].as_str().unwrap_or("BOTH")
        || expected["protocol"] != native["protocol"].as_str().unwrap_or("all")
        || (expected["match_opposite_protocol"] == true)
            != (native["match_opposite_protocol"] == true)
        || (requested["ipsecFilter"] == "MATCH_ENCRYPTED") != (native["match_ip_sec"] == true)
    {
        return false;
    }
    if let Some(key) = icmp_field(&expected)
        && expected[key].as_str().unwrap_or("ANY") != native[key].as_str().unwrap_or("ANY")
    {
        return false;
    }
    let states = &requested["connectionStateFilter"];
    if states.is_null() {
        if native["connection_state_type"].as_str().unwrap_or("ALL") != "ALL" {
            return false;
        }
    } else if !same_values(states, &native["connection_states"])
        || native["connection_state_type"] != "CUSTOM"
    {
        return false;
    }
    if let Some(settings) = schedule(&requested["schedule"]).as_object()
        && settings.iter().any(|(key, value)| {
            let observed = &native["schedule"][key];
            !(same_values(value, observed) || observed.is_null() && value == "ALWAYS")
        })
    {
        return false;
    }
    if !destination_matches(
        &requested["destination"]["trafficFilter"],
        &native["destination"],
    ) {
        return false;
    }
    ["source", "destination"].into_iter().all(|side| {
        let filter = &requested[side]["trafficFilter"]["portFilter"];
        let mut expected = json!({});
        let actual = &native[side];
        ports(&mut expected, filter).is_ok()
            && actual["port_matching_type"].as_str().unwrap_or("ANY")
                == expected["port_matching_type"]
            && port_values(actual) == port_values(&expected)
            && (actual["match_opposite_ports"] == true)
                == (expected["match_opposite_ports"] == true)
    })
}

/// Native comma-separated port values in stable order for verification.
#[must_use]
pub fn port_values(endpoint: &Value) -> Vec<&str> {
    let mut ports: Vec<_> = endpoint["port"]
        .as_str()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .collect();
    ports.sort_unstable();
    ports
}

fn reset_target(endpoint: &mut Value, target: &str) {
    if endpoint["matching_target"] != target {
        clear(endpoint, &["_class"]);
    }
    clear(
        endpoint,
        &[
            "client_macs",
            "macs",
            "ips",
            "ip_group_id",
            "network_ids",
            "match_opposite_ips",
            "match_opposite_networks",
            "regions",
            "iid",
            "match_opposite_iid",
            "match_mac",
            "mac",
            "web_domains",
            "app_ids",
            "app_category_ids",
        ],
    );
    endpoint["matching_target"] = json!(target);
    endpoint["matching_target_type"] = json!(if target == "ANY" { "ANY" } else { "SPECIFIC" });
}

fn destination(endpoint: &mut Value, new: &Value) -> Result<(), &'static str> {
    let kind = new["type"].as_str().unwrap_or("PORT");
    let target = DESTINATION_TARGETS
        .iter()
        .find_map(|&(public, native)| (kind == public).then_some(native))
        .ok_or("this destination has no verified native equivalent for device policies")?;
    reset_target(endpoint, target);
    match target {
        "IP" => {
            let f = &new["ipAddressFilter"];
            endpoint["match_opposite_ips"] = f["matchOpposite"].clone();
            if f["type"] == "TRAFFIC_MATCHING_LIST" {
                endpoint["matching_target_type"] = json!("OBJECT");
                endpoint["ip_group_id"] = f["trafficMatchingListId"].clone();
            } else {
                endpoint["ips"] = json!(native_items(&f["items"])?);
            }
        }
        "NETWORK" => {
            let f = &new["networkFilter"];
            endpoint["network_ids"] = f["networkIds"].clone();
            endpoint["match_opposite_networks"] = f["matchOpposite"].clone();
        }
        "IID" => {
            endpoint["iid"] = new["ipv6IidFilter"]["ipv6Iid"].clone();
            endpoint["match_opposite_iid"] = new["ipv6IidFilter"]["matchOpposite"].clone();
        }
        "REGION" => endpoint["regions"] = new["regionFilter"]["regions"].clone(),
        "WEB" => endpoint["web_domains"] = new["domainFilter"]["domains"].clone(),
        "APP" => endpoint["app_ids"] = new["applicationFilter"]["applicationIds"].clone(),
        "APP_CATEGORY" => {
            endpoint["app_category_ids"] =
                new["applicationCategoryFilter"]["applicationCategoryIds"].clone();
        }
        _ => {}
    }
    Ok(())
}

fn schedule(input: &Value) -> Value {
    if input.is_null() {
        return json!({"mode":"ALWAYS"});
    }
    let mut out = json!({"mode":input["mode"],"time_all_day":input["timeFilter"].is_null()});
    for (key, field) in [
        ("date", "date"),
        ("startDate", "date_start"),
        ("stopDate", "date_end"),
    ] {
        if let Some(value) = input.get(key) {
            out[field] = value.clone();
        }
    }
    if let Some(days) = input["repeatOnDays"].as_array() {
        out["repeat_on_days"] = days
            .iter()
            .filter_map(Value::as_str)
            .map(|d| json!(d.chars().take(3).collect::<String>().to_ascii_lowercase()))
            .collect();
    }
    if let Some(time) = input.get("timeFilter") {
        out["time_range_start"] = time["startTime"].clone();
        out["time_range_end"] = time["stopTime"].clone();
    }
    out
}

/// The applicable optional subtype field for a native protocol.
#[must_use]
pub fn icmp_field(policy: &Value) -> Option<&'static str> {
    match policy["protocol"].as_str() {
        Some("icmp" | "1") => Some("icmp_typename"),
        Some("icmpv6" | "58") => Some("icmp_v6_typename"),
        _ => None,
    }
}

fn protocol(out: &mut Value, scope: &Value, full: bool) -> Result<(), &'static str> {
    if let Some(version) = scope.get("ipVersion") {
        out["ip_version"] = if version == "IPV4_AND_IPV6" {
            json!("BOTH")
        } else {
            version.clone()
        };
    }
    if !full && scope.get("protocolFilter").is_none() {
        return Ok(());
    }
    let filter = &scope["protocolFilter"];
    clear(out, &["icmp_typename", "icmp_v6_typename"]);
    out["protocol"] = match filter["type"].as_str() {
        Some("NAMED_PROTOCOL") => {
            let name = &filter["protocol"]["name"];
            if let Some(kind) = filter["protocol"].get("typenameFilter") {
                out[if name == "icmp" {
                    "icmp_typename"
                } else {
                    "icmp_v6_typename"
                }] = kind.clone();
            }
            name.clone()
        }
        Some("PRESET") => json!("tcp_udp"),
        Some("PROTOCOL_NUMBER") => json!(filter["protocolNumber"].to_string()),
        None if filter.is_null() => json!("all"),
        _ => return Err("unsupported protocol for native policy"),
    };
    out["match_opposite_protocol"] = json!(filter["matchOpposite"] == true);
    Ok(())
}

/// Apply explicit fields to a native MAC or device policy. On update an
/// absent field preserves native state, while null clears an optional field.
/// # Errors
/// Returns a diagnostic for combinations with no verified native representation.
pub fn native_policy(
    before: Option<&Value>,
    current: Option<&Value>,
    wanted: &Value,
    devices: bool,
) -> Result<Value, &'static str> {
    let prior = current.unwrap_or(&Value::Null);
    let mut out = before
        .cloned()
        .unwrap_or_else(|| json!({"source":{},"destination":{}}));
    let changed = |k: &str| before.is_none() || wanted.get(k).is_some();
    for (field, key) in [
        ("enabled", "enabled"),
        ("name", "name"),
        ("loggingEnabled", "logging"),
        ("description", "description"),
    ] {
        if changed(field) {
            if let Some(val) = wanted.get(field).filter(|v| !v.is_null()) {
                out[key] = val.clone();
            } else {
                clear(&mut out, &[key]);
            }
        }
    }
    if changed("action") {
        out["action"] = wanted["action"]["type"].clone();
        out["create_allow_respond"] = json!(wanted["action"]["allowReturnTraffic"] == true);
    }
    if changed("connectionStateFilter") {
        out["connection_state_type"] = json!(if wanted["connectionStateFilter"].is_null() {
            "ALL"
        } else {
            "CUSTOM"
        });
        out["connection_states"] = wanted
            .get("connectionStateFilter")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!([]));
    }
    if changed("ipsecFilter") {
        match wanted["ipsecFilter"].as_str() {
            Some("MATCH_ENCRYPTED") => out["match_ip_sec"] = json!(true),
            Some("MATCH_NOT_ENCRYPTED") => {
                return Err("unencrypted-only IPsec matching is not verified on the native route");
            }
            _ if (prior["ipsecFilter"] == "MATCH_ENCRYPTED") != (out["match_ip_sec"] == true)
                || prior["ipsecFilter"] == "MATCH_NOT_ENCRYPTED" =>
            {
                return Err("cannot verify the current native IPsec restriction to clear it");
            }
            _ => clear(&mut out, &["match_ip_sec"]),
        }
    }
    if changed("schedule") {
        out["schedule"] = schedule(&wanted["schedule"]);
    }
    if changed("ipProtocolScope") {
        protocol(&mut out, &wanted["ipProtocolScope"], before.is_none())?;
    }
    for side in ["source", "destination"] {
        let endpoint = &mut out[side];
        if wanted[side].get("zoneId").is_some() {
            endpoint["zone_id"] = wanted[side]["zoneId"].clone();
        }
        let new = &wanted[side]["trafficFilter"];
        if before.is_none() || new.get("portFilter").is_some() {
            ports(endpoint, &new["portFilter"])?;
        }
        if side == "source" {
            let (target, key) = if devices {
                ("CLIENT", "client_macs")
            } else {
                ("MAC", "macs")
            };
            let members = &new["macAddressFilter"]["macAddresses"];
            if matches!(endpoint["matching_target"].as_str(), Some("CLIENT" | "MAC")) {
                if endpoint["matching_target"] != target {
                    clear(endpoint, &["client_macs", "macs", "_class"]);
                    endpoint["matching_target"] = json!(target);
                }
            } else {
                reset_target(endpoint, target);
            }
            endpoint[key] = members.clone();
        } else if before.is_none() || new.get("type").is_some() {
            destination(endpoint, new)?;
        }
    }
    Ok(out)
}
