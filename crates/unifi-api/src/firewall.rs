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

fn ports(endpoint: &mut Value, prior: &Value, next: &Value) -> Result<(), &'static str> {
    let previous_id = endpoint["port_group_id"].clone();
    clear(endpoint, &["port", "port_group_id", "match_opposite_ports"]);
    endpoint["port_matching_type"] = match next["type"].as_str() {
        Some("PORTS") => {
            endpoint["port"] = json!(native_items(&next["items"])?.join(","));
            json!("SPECIFIC")
        }
        Some("TRAFFIC_MATCHING_LIST") => {
            endpoint["port_group_id"] =
                if prior["trafficMatchingListId"] == next["trafficMatchingListId"] {
                    previous_id
                } else {
                    next["trafficMatchingListId"].clone()
                };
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

/// Check native port restrictions against an Integration policy. List ids
/// belong to different namespaces, so Integration verifies the list identity.
#[must_use]
pub fn ports_match(requested: &Value, native: &Value) -> bool {
    ["source", "destination"].into_iter().all(|side| {
        let filter = &requested[side]["trafficFilter"]["portFilter"];
        let mut expected = json!({});
        let actual = &native[side];
        ports(&mut expected, &Value::Null, filter).is_ok()
            && actual["port_matching_type"].as_str().unwrap_or("ANY")
                == expected["port_matching_type"]
            && actual["port"].as_str().unwrap_or_default()
                == expected["port"].as_str().unwrap_or_default()
            && actual["port_group_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty())
                == (expected["port_matching_type"] == "OBJECT")
            && (actual["match_opposite_ports"] == true)
                == (expected["match_opposite_ports"] == true)
    })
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

fn destination(endpoint: &mut Value, old: &Value, new: &Value) -> Result<(), &'static str> {
    if old["type"] == new["type"]
        && old
            .as_object()
            .into_iter()
            .flatten()
            .all(|(k, v)| k == "portFilter" || new.get(k) == Some(v))
        && !endpoint["matching_target"].is_null()
    {
        return Ok(());
    }
    let target = match new["type"].as_str() {
        None | Some("PORT") => "ANY",
        Some("IP_ADDRESS") => "IP",
        Some("NETWORK") => "NETWORK",
        Some("IPV6_IID") => "IID",
        Some("REGION") => "REGION",
        Some("DOMAIN") => "WEB",
        Some("APPLICATION") => "APP",
        Some("APPLICATION_CATEGORY") => "APP_CATEGORY",
        _ => return Err("this destination has no verified native equivalent for device policies"),
    };
    let previous = endpoint.clone();
    reset_target(endpoint, target);
    match target {
        "IP" => {
            let f = &new["ipAddressFilter"];
            endpoint["match_opposite_ips"] = f["matchOpposite"].clone();
            if f["type"] == "TRAFFIC_MATCHING_LIST" {
                endpoint["matching_target_type"] = json!("OBJECT");
                endpoint["ip_group_id"] = if f["trafficMatchingListId"]
                    == old["ipAddressFilter"]["trafficMatchingListId"]
                {
                    previous["ip_group_id"].clone()
                } else {
                    f["trafficMatchingListId"].clone()
                };
            } else {
                endpoint["ips"] = json!(native_items(&f["items"])?);
            }
        }
        "NETWORK" => {
            let f = &new["networkFilter"];
            endpoint["network_ids"] = if f["networkIds"] == old["networkFilter"]["networkIds"] {
                previous["network_ids"].clone()
            } else {
                f["networkIds"].clone()
            };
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

fn protocol(out: &mut Value, scope: &Value) -> Result<(), &'static str> {
    out["ip_version"] = if scope["ipVersion"] == "IPV4_AND_IPV6" {
        json!("BOTH")
    } else {
        scope["ipVersion"].clone()
    };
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

/// Translate a typed, merged MAC or device policy into its native representation.
/// Resolved identifiers are required only for references changed by this edit.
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
    let changed = |k: &str| current.is_none() || prior[k] != wanted[k];
    for (field, key) in [
        ("enabled", "enabled"),
        ("name", "name"),
        ("loggingEnabled", "logging"),
        ("description", "description"),
    ] {
        if changed(field) {
            if let Some(val) = wanted.get(field) {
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
            .cloned()
            .unwrap_or_else(|| json!([]));
    }
    if changed("ipsecFilter") {
        match wanted["ipsecFilter"].as_str() {
            Some("MATCH_ENCRYPTED") => out["match_ip_sec"] = json!(true),
            Some("MATCH_NOT_ENCRYPTED") => {
                return Err("unencrypted-only IPsec matching is not verified on the native route");
            }
            _ if !prior["ipsecFilter"].is_null()
                && (prior["ipsecFilter"] != "MATCH_ENCRYPTED" || out["match_ip_sec"] != true) =>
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
        protocol(&mut out, &wanted["ipProtocolScope"])?;
    }
    for side in ["source", "destination"] {
        let endpoint = &mut out[side];
        if prior[side]["zoneId"] != wanted[side]["zoneId"] {
            endpoint["zone_id"] = wanted[side]["zoneId"].clone();
        }
        let old = &prior[side]["trafficFilter"];
        let new = &wanted[side]["trafficFilter"];
        if before.is_none() || old["portFilter"] != new["portFilter"] {
            ports(endpoint, &old["portFilter"], &new["portFilter"])?;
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
        } else if old != new || before.is_none() {
            destination(endpoint, old, new)?;
        }
    }
    Ok(out)
}
