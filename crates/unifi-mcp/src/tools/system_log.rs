//! Normalization for the Network application system-log API.

use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use unifi_api::{
    ApiError,
    system_log::{SystemLogQuery, SystemLogSeverity},
};

use super::{
    EventRow, EventSeverity, McpError, STRUCTURED_CONTENT_TARGET_BYTES, UnifiMcp, api_error,
    current_time_ms, parse, structured, text,
};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct EventsReadInput {
    /// Window start in epoch milliseconds.
    start_ms: u64,
    /// Window end in epoch milliseconds; must be at least startMs.
    end_ms: u64,
    /// Zero-based controller page, including pages beyond the reported total.
    #[serde(default)]
    page: u64,
    /// Positive rows in one upstream page. Defaults to 100.
    #[serde(default = "default_page_size")]
    #[schemars(range(min = 1))]
    page_size: usize,
    severity: Option<EventSeverity>,
}

const fn default_page_size() -> usize {
    100
}

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EventsReadOutput {
    requested_limit: usize,
    returned: usize,
    /// Complete original JSON page, including unknown metadata and fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<serde_json::Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_in_content: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_page: Option<u64>,
    /// A terminal first page contains fewer rows than the controller reports.
    pagination_incomplete: bool,
}

pub(super) async fn read(
    handler: &UnifiMcp,
    params: &CallToolRequestParams,
) -> Result<CallToolResult, McpError> {
    let input = parse::<EventsReadInput>(params)?;
    if input.page_size == 0 {
        return Err(McpError::invalid_params("pageSize must be positive", None));
    }
    let mut query = SystemLogQuery::new(input.start_ms, input.end_ms, input.page_size)
        .map_err(api_error)?
        .page(input.page);
    if let Some(severity) = input.severity {
        query = query.severity(match severity {
            EventSeverity::Low => SystemLogSeverity::Low,
            EventSeverity::Medium => SystemLogSeverity::Medium,
            EventSeverity::High => SystemLogSeverity::High,
            EventSeverity::VeryHigh => SystemLogSeverity::VeryHigh,
        });
    }
    let response = handler
        .legacy()
        .system_log_records(handler.legacy_site(), &query)
        .await
        .map_err(api_error)?;
    let total_pages = response["total_page_count"]
        .as_u64()
        .expect("validated page count");
    let next_page = input.page.checked_add(1).filter(|next| *next < total_pages);
    let pagination_incomplete = input.page == 0
        && next_page.is_none()
        && response["total_element_count"]
            .as_u64()
            .expect("validated element count")
            > response["data"].as_array().expect("validated data").len() as u64;
    let text = serde_json::to_string(&response)
        .map_err(|error| McpError::internal_error(error.to_string(), None))?;
    let large = text.len() > STRUCTURED_CONTENT_TARGET_BYTES;
    let mut result = structured(EventsReadOutput {
        requested_limit: input.page_size,
        returned: response["data"].as_array().expect("validated data").len(),
        response: (!large).then_some(response),
        response_in_content: large.then_some(true),
        next_page,
        pagination_incomplete,
    })?;
    if large {
        result
            .content
            .push(ContentBlock::text(format!("response: {text}")));
    }
    Ok(result)
}

pub(super) fn log_window(hours: u32) -> Result<(u64, u64), McpError> {
    let end = current_time_ms()?;
    Ok((end.saturating_sub(u64::from(hours) * 3_600_000), end))
}

pub(super) fn read_error(error: ApiError) -> McpError {
    api_error(error)
}

pub(super) fn event_row(record: Value) -> EventRow {
    EventRow {
        message: message(&record),
        record,
    }
}

/// Substitute only known entity names, in one pass. Inserted text is never
/// interpreted again.
fn message(record: &Value) -> Option<String> {
    let named = |value: &Value, key| {
        text(value, key)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    let template =
        named(record, "message_raw").or_else(|| text(record, "title_raw").map(str::to_owned))?;
    let mut rest = template.as_str();
    let mut output = String::new();
    while !rest.is_empty() {
        let (part, remaining) = if let Some(token) = rest.strip_prefix('{') {
            if let Some(end) = token.find('}') {
                let name = &token[..end];
                let entity = &record["parameters"][name];
                let replacement = [
                    "CLIENT",
                    "DEVICE",
                    "DEVICE_FROM",
                    "DEVICE_TO",
                    "WLAN",
                    "NETWORK",
                ]
                .contains(&name)
                .then(|| named(entity, "name").or_else(|| named(entity, "id")))
                .flatten();
                (
                    replacement.unwrap_or_else(|| rest[..end + 2].to_owned()),
                    &rest[end + 2..],
                )
            } else {
                (rest.to_owned(), "")
            }
        } else {
            let end = rest.find('{').unwrap_or(rest.len());
            (rest[..end].to_owned(), &rest[end..])
        };
        output.push_str(&part);
        rest = remaining;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_keep_the_controller_record_beside_the_rendered_message() {
        let record = serde_json::json!({
            "timestamp": "not a number",
            "key": "",
            "message_raw": "{CLIENT} connected",
            "parameters": {"CLIENT": {"id": "AA:BB", "name": "test client"}},
            "futureField": [1, null]
        });
        let row = event_row(record.clone());
        assert_eq!(row.message.as_deref(), Some("test client connected"));
        assert_eq!(row.record, record);
    }

    #[test]
    fn message_substitution_preserves_inserted_text_and_long_names() {
        let mut record = serde_json::json!({
            "message_raw": "{CLIENT} joined {WLAN}; {EXTENSION}",
            "parameters": {"CLIENT": {"name": "{WLAN}"}, "WLAN": {"name": "Guest"},
                "EXTENSION": {"name": "controller-field"}}
        });
        assert_eq!(
            message(&record).as_deref(),
            Some("{WLAN} joined Guest; {EXTENSION}")
        );
        record["parameters"]["CLIENT"]["name"] = "é".repeat(1000).into();
        let rendered = message(&record).unwrap();
        assert!(rendered.starts_with(&"é".repeat(1000)));
        assert!(rendered.ends_with("{EXTENSION}"));

        record["message_raw"] = "".into();
        record["title_raw"] = "{DEVICE}".into();
        record["parameters"]["DEVICE"] = serde_json::json!({"id": "device-id", "name": ""});
        assert_eq!(message(&record).as_deref(), Some("device-id"));
    }
}
