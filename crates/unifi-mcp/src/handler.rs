//! The MCP `ServerHandler`: registry-driven `tools/list` and dispatch.
//!
//! Stateless by construction: the transport builds requests against one
//! shared handler value whose only state is the upstream clients and a
//! cached site identity, so the gateway can dial the server per call.

use std::sync::Arc;

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, Implementation, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig,
    },
    service::RequestContext,
};
use tokio::sync::{OnceCell, Semaphore};
use unifi_api::{IntegrationClient, LegacyClient, ProtectClient, models::PageRequest};

use crate::{
    approval::{self, ApprovalService},
    registry::{ToolSurface, tools_for_surface},
};

/// How long a `tools/list` result stays fresh for clients that cache.
const CATALOG_TTL_MILLISECONDS: u64 = 300_000;

/// Page size for the site catalog scan.
const SITES_PAGE_LIMIT: u32 = 100;
/// Time kept back from the request deadline to write the answer.
const RESPONSE_RESERVE: std::time::Duration = std::time::Duration::from_millis(500);
/// Default system-log rows read by one event search.
pub const DEFAULT_EVENT_SCAN_ROWS: usize = 1000;

/// The server-wide MCP handler. Clones share the upstream clients and the
/// resolved site identity; no clone ever observes another caller's data.
#[derive(Clone)]
pub struct UnifiMcp {
    runtime: Arc<Runtime>,
    local_transport: bool,
    requests: Arc<Semaphore>,
    request_timeout: std::time::Duration,
    event_scan_rows: usize,
    approval: Option<Arc<ApprovalService>>,
}

enum Runtime {
    Network {
        integration: Arc<IntegrationClient>,
        legacy: Arc<LegacyClient>,
        controller_name: Arc<str>,
        legacy_site: Arc<str>,
        site_id: OnceCell<String>,
    },
    Protect {
        protect: Arc<ProtectClient>,
        protect_name: Arc<str>,
        protect_events: Option<Arc<LegacyClient>>,
    },
}

impl UnifiMcp {
    #[must_use]
    pub fn new(
        integration: Arc<IntegrationClient>,
        legacy: Arc<LegacyClient>,
        controller_name: &str,
        legacy_site: &str,
    ) -> Self {
        Self {
            local_transport: false,
            requests: Arc::new(Semaphore::new(32)),
            request_timeout: std::time::Duration::from_secs(30),
            event_scan_rows: DEFAULT_EVENT_SCAN_ROWS,
            approval: None,
            runtime: Arc::new(Runtime::Network {
                integration,
                legacy,
                controller_name: controller_name.into(),
                legacy_site: legacy_site.into(),
                site_id: OnceCell::new(),
            }),
        }
    }

    /// Construct the separate Protect-only runtime.
    #[must_use]
    pub fn new_protect(
        name: &str,
        protect: Arc<ProtectClient>,
        protect_events: Option<Arc<LegacyClient>>,
    ) -> Self {
        Self {
            local_transport: false,
            requests: Arc::new(Semaphore::new(32)),
            request_timeout: std::time::Duration::from_secs(30),
            event_scan_rows: DEFAULT_EVENT_SCAN_ROWS,
            approval: None,
            runtime: Arc::new(Runtime::Protect {
                protect,
                protect_name: name.into(),
                protect_events,
            }),
        }
    }

    /// Mark a stdio or direct HTTP transport, which supplies its own ingress
    /// authentication without a gateway identity extension.
    #[must_use]
    pub fn with_local_transport(mut self) -> Self {
        self.local_transport = true;
        self
    }

    /// Require a named person's approval for confirmed writes.
    #[must_use]
    pub fn with_approval(mut self, approval: Option<Arc<ApprovalService>>) -> Self {
        self.approval = approval;
        self
    }

    pub(crate) fn approval(&self) -> Option<&Arc<ApprovalService>> {
        self.approval.as_ref()
    }

    pub(crate) fn request_timeout(&self) -> std::time::Duration {
        self.request_timeout
    }

    /// Time left in the request for a check after a write, or zero when the
    /// deadline is near.
    pub(crate) fn readback_budget(&self, started: tokio::time::Instant) -> std::time::Duration {
        self.request_timeout
            .saturating_sub(started.elapsed())
            .saturating_sub(RESPONSE_RESERVE)
    }

    /// Set how many of the newest system-log rows one event search reads.
    #[must_use]
    pub fn with_event_scan_rows(mut self, rows: usize) -> Self {
        self.event_scan_rows = rows;
        self
    }

    pub(crate) fn event_scan_rows(&self) -> usize {
        self.event_scan_rows
    }

    /// Bound concurrent tool execution and total time, including stdio calls.
    #[must_use]
    pub fn with_request_limits(mut self, concurrency: usize, timeout: std::time::Duration) -> Self {
        self.requests = Arc::new(Semaphore::new(concurrency));
        self.request_timeout = timeout;
        self
    }

    pub(crate) fn integration(&self) -> &IntegrationClient {
        match self.runtime.as_ref() {
            Runtime::Network { integration, .. } => integration,
            Runtime::Protect { .. } => unreachable!("Protect dispatch cannot reach Network tools"),
        }
    }

    pub(crate) fn legacy(&self) -> &LegacyClient {
        match self.runtime.as_ref() {
            Runtime::Network { legacy, .. } => legacy,
            Runtime::Protect { .. } => unreachable!("Protect dispatch cannot reach Network tools"),
        }
    }

    pub(crate) fn controller_name(&self) -> &str {
        match self.runtime.as_ref() {
            Runtime::Network {
                controller_name, ..
            } => controller_name,
            Runtime::Protect { .. } => unreachable!("Protect dispatch cannot reach Network tools"),
        }
    }

    pub(crate) fn legacy_site(&self) -> &str {
        match self.runtime.as_ref() {
            Runtime::Network { legacy_site, .. } => legacy_site,
            Runtime::Protect { .. } => unreachable!("Protect dispatch cannot reach Network tools"),
        }
    }

    #[must_use]
    pub fn surface(&self) -> ToolSurface {
        match self.runtime.as_ref() {
            Runtime::Network { .. } => ToolSurface::Network,
            Runtime::Protect { .. } => ToolSurface::Protect,
        }
    }

    /// The configured Protect console name.
    pub(crate) fn protect_name(&self) -> &str {
        match self.runtime.as_ref() {
            Runtime::Protect { protect_name, .. } => protect_name,
            Runtime::Network { .. } => unreachable!("Network dispatch cannot reach Protect tools"),
        }
    }

    pub(crate) fn protect(&self) -> &ProtectClient {
        match self.runtime.as_ref() {
            Runtime::Protect { protect, .. } => protect,
            Runtime::Network { .. } => unreachable!("Network dispatch cannot reach Protect tools"),
        }
    }

    pub(crate) fn protect_events(&self) -> Result<&LegacyClient, McpError> {
        match self.runtime.as_ref() {
            Runtime::Protect { protect_events, .. } => protect_events.as_deref().ok_or_else(|| {
                McpError::invalid_params(
                    "no local Protect session is configured on this server, so \
                     historical detections cannot be read; configure the \
                     dedicated Protect username and password",
                    None,
                )
            }),
            Runtime::Network { .. } => unreachable!("Network dispatch cannot reach Protect tools"),
        }
    }

    /// The optional local Protect session used for historical events and,
    /// when supported, richer inventory. Its absence is a valid public-only
    /// configuration.
    pub(crate) fn protect_local(&self) -> Option<&LegacyClient> {
        match self.runtime.as_ref() {
            Runtime::Protect { protect_events, .. } => protect_events.as_deref(),
            Runtime::Network { .. } => unreachable!("Network dispatch cannot reach Protect tools"),
        }
    }

    /// Resolve and cache the Integration API site id: the site whose internal
    /// reference matches the configured legacy site name, scanning the
    /// paginated catalog to its end, or the sole site when exactly one exists.
    /// Only success is cached, so a controller outage is retried per call.
    pub(crate) async fn site_id(&self) -> Result<String, McpError> {
        let Runtime::Network {
            integration,
            legacy_site,
            site_id,
            ..
        } = self.runtime.as_ref()
        else {
            unreachable!("Protect dispatch cannot resolve a Network site")
        };
        let resolved = site_id
            .get_or_try_init(|| async {
                let (sites, error) = crate::tools::paged_gather(|offset| {
                    integration.sites(PageRequest {
                        offset,
                        limit: SITES_PAGE_LIMIT,
                    })
                })
                .await;
                let configured = sites
                    .iter()
                    .find(|site| site.internal_reference.as_deref() == Some(legacy_site.as_ref()));
                if let (Some(_), Some(error)) = (configured, &error) {
                    tracing::warn!(error = %error.message, "the site list ended early after the configured site was found");
                }
                match (configured, error, sites.as_slice()) {
                    (Some(site), ..) | (None, None, [site]) => Ok(site.id.clone()),
                    (None, Some(error), _) => Err(error),
                    (None, None, _) => Err(McpError::internal_error(
                        "configured site was not found on the controller",
                        None,
                    )),
                }
            })
            .await?;
        Ok(resolved.clone())
    }
}

impl ServerHandler for UnifiMcp {
    fn supported_protocol_versions(
        &self,
    ) -> std::borrow::Cow<'static, [rmcp::model::ProtocolVersion]> {
        if self.local_transport {
            std::borrow::Cow::Owned(vec![rmcp::model::ProtocolVersion::V_2026_07_28])
        } else {
            std::borrow::Cow::Borrowed(rmcp::model::ProtocolVersion::KNOWN_VERSIONS)
        }
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                self.surface().server_name(),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(match self.surface() {
                ToolSurface::Network => "Curated operational interface for a UniFi Network controller; tools/list is the authoritative catalog.",
                ToolSurface::Protect => "Curated operational interface for a UniFi Protect console; tools/list is the authoritative catalog.",
            })
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, McpError>> + Send {
        // Registry order is the stable catalog order, so client and prompt
        // caches stay byte-identical between calls.
        std::future::ready(Ok(ListToolsResult::with_all_items(
            tools_for_surface(self.surface())
                .map(|spec| {
                    let mut tool = spec.catalog_tool();
                    if self.approval.is_some() && spec.kind.requires_write_access() {
                        approval::accept_token(&mut tool);
                    }
                    tool
                })
                .chain(self.approval.is_some().then(approval::session_tool))
                .collect(),
        )
        .with_ttl_ms(CATALOG_TTL_MILLISECONDS)))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // The ingress middleware attaches the verified principal to the HTTP
        // request; the transport carries those parts into the call context.
        let principal = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<crate::IdentityPrincipal>())
            .cloned();
        if !self.local_transport && principal.is_none() {
            return Err(McpError::invalid_request(
                "verified caller identity required",
                None,
            ));
        }
        let _permit = self.requests.try_acquire().map_err(|_| {
            McpError::internal_error("all UNIFI_MCP_MAX_CONCURRENT_REQUESTS request slots are in use; no tool action was started", None)
        }).inspect_err(|error| tracing::warn!(tool = %request.name, error = %error.message, "tool call failed"))?;
        let deadline = tokio::time::Instant::now() + self.request_timeout;
        let call = unifi_api::with_deadline(
            deadline - RESPONSE_RESERVE,
            Box::pin(self.call(&request, principal.as_ref())),
        );
        tokio::time::timeout_at(deadline, call)
            .await.unwrap_or_else(|_| Err(McpError::internal_error("request exceeded UNIFI_MCP_REQUEST_TIMEOUT_SECONDS; a confirmed mutation may have taken effect; inspect controller state before another action", None)))
            .inspect_err(|error| tracing::warn!(tool = %request.name, error = %error.message, "tool call failed"))
            .inspect(|result| {
                // A readback error too large for the structured result is text.
                for text in result.content.iter().filter_map(|block| block.as_text()) {
                    if let Some(error) = text.text.strip_prefix("readbackError: ") {
                        tracing::warn!(tool = %request.name, error, "part of the tool call failed");
                    }
                }
                let Some(output) = &result.structured_content else { return };
                for field in ["readbackError", "readbackErrors", "readbackStopReason", "readError", "readErrors"] {
                    if let Some(error) = output.get(field) {
                        tracing::warn!(tool = %request.name, error = %error, "part of the tool call failed");
                    }
                }
            })
            .map(CallToolResponse::from)
    }
}
