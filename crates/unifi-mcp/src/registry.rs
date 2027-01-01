//! The executable tool registry: the single source of `tools/list`, MCP
//! behavior annotations, gateway classification data, and dispatch. A tool
//! exists only by being registered here with a [`ToolKind`] variant, and the
//! dispatcher matches that enum exhaustively, so the catalog, annotations,
//! manifest, and handlers can never disagree.

/// The one console family served by a process.
///
/// Network and Protect are separate trust and deployment boundaries. A
/// process advertises exactly one surface, never a union assembled from
/// whichever credentials happened to be present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolSurface {
    Network,
    Protect,
}

impl ToolSurface {
    #[must_use]
    pub const fn server_name(self) -> &'static str {
        match self {
            Self::Network => "unifi",
            Self::Protect => "unifi-protect",
        }
    }
}

/// Dispatch identity for every registered tool. Adding a variant without a
/// handler arm or a registry entry fails compilation or the registry test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    NetworkOverview,
    ClientsSearch,
    ClientsContext,
    DevicesSearch,
    DevicesStatus,
    DevicesPorts,
    PendingDevicesList,
    DevicesAdopt,
    DevicesRemove,
    FirewallRead,
    NetworksRead,
    NetworksList,
    NetworksStatus,
    NetworksConfigure,
    RadiusProfilesList,
    NetworkSourceRead,
    NetworkInventoryList,
    NetworkInventoryDetail,
    NetworkSwitchingDetail,
    NetworkPolicyList,
    NetworkPolicyDetail,
    AclRulesConfigure,
    AclRulesOrderingRead,
    FirewallPoliciesOrderingRead,
    AclRulesOrderingConfigure,
    FirewallPoliciesOrderingConfigure,
    DnsPoliciesConfigure,
    FirewallZonesConfigure,
    FirewallPoliciesConfigure,
    TrafficListsConfigure,
    WifiBroadcastsList,
    WifiBroadcastsStatus,
    WifiBroadcastsConfigure,
    CamerasSearch,
    CamerasStatus,
    ProtectDevicesList,
    ProtectDevicesStatus,
    ProtectDevicesAction,
    ProtectDevicesSettingsUpdate,
    ProtectArmProfilesList,
    ProtectArmProfilesConfigure,
    ProtectAlarmsAction,
    ProtectUsersList,
    ProtectUsersStatus,
    CamerasPosTransaction,
    ProtectViewersList,
    ProtectViewersStatus,
    ProtectViewersSettingsUpdate,
    ProtectLiveviewsList,
    ProtectLiveviewsStatus,
    ProtectLiveviewsConfigure,
    CamerasSettingsRead,
    CamerasSettingsUpdate,
    CamerasSnapshot,
    CamerasPtzControl,
    CamerasMicrophoneDisable,
    ProtectAssetsList,
    ProtectAssetsUpload,
    CamerasStreamsList,
    CamerasStreamsUpdate,
    CamerasTalkbackStart,
    ProtectOverview,
    ProtectEvents,
    ProtectUpdates,
    ProtectEventThumbnail,
    WifiDiagnose,
    EventsSearch,
    EventsRead,
    StatsQuery,
    TrafficRead,
    WlansUpdate,
    VpnConfigure,
    WlansList,
    WlansStatus,
    WlansConfigure,
    WlanGroupsList,
    ClientsControl,
    DevicesControl,
    GuestsStatus,
    GuestsAuthorize,
    GuestsUnauthorize,
    PortForwardsUpdate,
    PortForwardsList,
    PortForwardsStatus,
    PortForwardsConfigure,
    FirewallPoliciesUpdate,
    FirewallPoliciesDelete,
    VouchersSearch,
    VouchersStatus,
    VouchersRevoke,
    VouchersRevokeMatching,
    VouchersCreate,
}

impl ToolKind {
    /// Explicit authorization classification, independent of advisory annotations.
    #[must_use]
    pub const fn requires_write_access(self) -> bool {
        match self {
            Self::WlansUpdate
            | Self::VpnConfigure
            | Self::WlansConfigure
            | Self::NetworksConfigure
            | Self::WifiBroadcastsConfigure
            | Self::ClientsControl
            | Self::DevicesControl
            | Self::DevicesAdopt
            | Self::DevicesRemove
            | Self::AclRulesConfigure
            | Self::AclRulesOrderingConfigure
            | Self::FirewallPoliciesOrderingConfigure
            | Self::DnsPoliciesConfigure
            | Self::FirewallZonesConfigure
            | Self::FirewallPoliciesConfigure
            | Self::TrafficListsConfigure
            | Self::GuestsAuthorize
            | Self::GuestsUnauthorize
            | Self::PortForwardsUpdate
            | Self::PortForwardsConfigure
            | Self::FirewallPoliciesUpdate
            | Self::FirewallPoliciesDelete
            | Self::VouchersRevoke
            | Self::VouchersRevokeMatching
            | Self::CamerasPtzControl
            | Self::CamerasMicrophoneDisable
            | Self::ProtectAssetsUpload
            | Self::CamerasSettingsUpdate
            | Self::CamerasStreamsUpdate
            | Self::CamerasTalkbackStart
            | Self::CamerasPosTransaction
            | Self::ProtectDevicesAction
            | Self::ProtectDevicesSettingsUpdate
            | Self::ProtectArmProfilesConfigure
            | Self::ProtectAlarmsAction
            | Self::ProtectViewersSettingsUpdate
            | Self::ProtectLiveviewsConfigure
            | Self::VouchersCreate => true,
            Self::NetworkOverview
            | Self::ClientsSearch
            | Self::ClientsContext
            | Self::DevicesSearch
            | Self::DevicesStatus
            | Self::DevicesPorts
            | Self::PendingDevicesList
            | Self::GuestsStatus
            | Self::FirewallRead
            | Self::NetworksRead
            | Self::NetworksList
            | Self::NetworksStatus
            | Self::PortForwardsList
            | Self::WlansList
            | Self::WlansStatus
            | Self::WlanGroupsList
            | Self::PortForwardsStatus
            | Self::RadiusProfilesList
            | Self::NetworkSourceRead
            | Self::NetworkInventoryList
            | Self::NetworkInventoryDetail
            | Self::NetworkSwitchingDetail
            | Self::NetworkPolicyList
            | Self::NetworkPolicyDetail
            | Self::AclRulesOrderingRead
            | Self::FirewallPoliciesOrderingRead
            | Self::WifiBroadcastsList
            | Self::WifiBroadcastsStatus
            | Self::CamerasSearch
            | Self::CamerasStatus
            | Self::ProtectDevicesList
            | Self::ProtectDevicesStatus
            | Self::ProtectArmProfilesList
            | Self::ProtectUsersList
            | Self::ProtectUsersStatus
            | Self::ProtectViewersList
            | Self::ProtectViewersStatus
            | Self::ProtectLiveviewsList
            | Self::ProtectLiveviewsStatus
            | Self::CamerasSettingsRead
            | Self::CamerasSnapshot
            | Self::ProtectAssetsList
            | Self::CamerasStreamsList
            | Self::ProtectOverview
            | Self::ProtectEvents
            | Self::ProtectUpdates
            | Self::ProtectEventThumbnail
            | Self::WifiDiagnose
            | Self::EventsSearch
            | Self::EventsRead
            | Self::StatsQuery
            | Self::TrafficRead
            | Self::VouchersSearch
            | Self::VouchersStatus => false,
        }
    }

    #[must_use]
    pub const fn surface(self) -> ToolSurface {
        match self {
            Self::CamerasSearch
            | Self::CamerasStatus
            | Self::ProtectDevicesList
            | Self::ProtectDevicesStatus
            | Self::ProtectDevicesAction
            | Self::ProtectDevicesSettingsUpdate
            | Self::ProtectArmProfilesList
            | Self::ProtectArmProfilesConfigure
            | Self::ProtectAlarmsAction
            | Self::ProtectUsersList
            | Self::ProtectUsersStatus
            | Self::ProtectViewersList
            | Self::ProtectViewersStatus
            | Self::ProtectViewersSettingsUpdate
            | Self::ProtectLiveviewsList
            | Self::ProtectLiveviewsStatus
            | Self::ProtectLiveviewsConfigure
            | Self::CamerasSettingsRead
            | Self::CamerasSettingsUpdate
            | Self::CamerasSnapshot
            | Self::CamerasPtzControl
            | Self::CamerasMicrophoneDisable
            | Self::ProtectAssetsList
            | Self::ProtectAssetsUpload
            | Self::CamerasStreamsList
            | Self::CamerasStreamsUpdate
            | Self::CamerasTalkbackStart
            | Self::CamerasPosTransaction
            | Self::ProtectOverview
            | Self::ProtectEvents
            | Self::ProtectUpdates
            | Self::ProtectEventThumbnail => ToolSurface::Protect,
            Self::NetworkOverview
            | Self::ClientsSearch
            | Self::ClientsContext
            | Self::DevicesSearch
            | Self::DevicesStatus
            | Self::DevicesPorts
            | Self::PendingDevicesList
            | Self::DevicesAdopt
            | Self::DevicesRemove
            | Self::FirewallRead
            | Self::NetworksRead
            | Self::NetworksList
            | Self::NetworksStatus
            | Self::NetworksConfigure
            | Self::WifiBroadcastsConfigure
            | Self::RadiusProfilesList
            | Self::NetworkSourceRead
            | Self::NetworkInventoryList
            | Self::NetworkInventoryDetail
            | Self::NetworkSwitchingDetail
            | Self::NetworkPolicyList
            | Self::NetworkPolicyDetail
            | Self::AclRulesConfigure
            | Self::AclRulesOrderingRead
            | Self::FirewallPoliciesOrderingRead
            | Self::AclRulesOrderingConfigure
            | Self::FirewallPoliciesOrderingConfigure
            | Self::DnsPoliciesConfigure
            | Self::FirewallZonesConfigure
            | Self::FirewallPoliciesConfigure
            | Self::TrafficListsConfigure
            | Self::WifiBroadcastsList
            | Self::WifiBroadcastsStatus
            | Self::WifiDiagnose
            | Self::EventsSearch
            | Self::EventsRead
            | Self::StatsQuery
            | Self::TrafficRead
            | Self::WlansUpdate
            | Self::VpnConfigure
            | Self::WlansList
            | Self::WlansStatus
            | Self::WlansConfigure
            | Self::WlanGroupsList
            | Self::ClientsControl
            | Self::DevicesControl
            | Self::GuestsStatus
            | Self::GuestsAuthorize
            | Self::GuestsUnauthorize
            | Self::PortForwardsUpdate
            | Self::PortForwardsList
            | Self::PortForwardsStatus
            | Self::PortForwardsConfigure
            | Self::FirewallPoliciesUpdate
            | Self::FirewallPoliciesDelete
            | Self::VouchersSearch
            | Self::VouchersStatus
            | Self::VouchersRevoke
            | Self::VouchersRevokeMatching
            | Self::VouchersCreate => ToolSurface::Network,
        }
    }
}

/// MCP behavior hints and gateway trust labels for one tool.
#[expect(
    clippy::struct_excessive_bools,
    reason = "MCP defines four independent boolean behavior hints, an input sensitivity flag, and two boolean result trust labels"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolBehavior {
    pub(crate) read_only: bool,
    pub(crate) destructive: bool,
    pub(crate) idempotent: bool,
    pub(crate) open_world: bool,
    pub(crate) outcome: &'static str,
    pub(crate) requires_review: bool,
    pub(crate) input_sensitive: bool,
    pub(crate) result_sensitive: bool,
    pub(crate) result_untrusted: bool,
}

impl ToolBehavior {
    /// Mark results sensitive: bounded configuration data whose disclosure
    /// still matters, labeled so the gateway can treat it accordingly.
    pub(crate) const fn result_sensitive(mut self) -> Self {
        self.result_sensitive = true;
        self
    }

    /// A write. The annotations describe a confirmed call, not the preview
    /// default. `idempotent` is stated per tool because it is a property of
    /// the operation: applying the same configuration twice leaves the same
    /// state, while disconnecting a client twice disconnects it twice, and a
    /// caller deciding whether a retry is safe reads this.
    pub(crate) const fn write(idempotent: bool) -> Self {
        Self {
            read_only: false,
            destructive: true,
            idempotent,
            open_world: false,
            outcome: "impactful",
            requires_review: true,
            input_sensitive: false,
            result_sensitive: false,
            result_untrusted: true,
        }
    }

    /// Mark inputs sensitive: the caller can supply secret material.
    pub(crate) const fn input_sensitive(mut self) -> Self {
        self.input_sensitive = true;
        self
    }

    /// A bounded idempotent read. Controller-reported names and counters are
    /// attacker-influenceable, so every result stays untrusted.
    pub(crate) const fn read() -> Self {
        Self {
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            outcome: "benign",
            requires_review: false,
            input_sensitive: false,
            result_sensitive: false,
            result_untrusted: true,
        }
    }
}

/// One registered tool with its gateway-owned risk classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolSpec {
    pub name: &'static str,
    /// Gateway-owned risk label projected into the manifest scaffold.
    pub risk: &'static str,
    pub(crate) behavior: ToolBehavior,
    pub(crate) description: &'static str,
    /// What a write does, in words for the approval page. `{}` stands for the
    /// call's own `operation` or `action`. Empty for a read.
    pub(crate) approval_action: &'static str,
    pub(crate) kind: ToolKind,
}

/// A read whose bounded output carries network configuration worth treating
/// as sensitive because the returned values can include credentials.
const fn sensitive_read_spec(
    kind: ToolKind,
    name: &'static str,
    description: &'static str,
) -> ToolSpec {
    ToolSpec {
        name,
        risk: "low",
        behavior: ToolBehavior::read().result_sensitive(),
        description,
        approval_action: "",
        kind,
    }
}

/// A read that returns redeemable guest credentials. The gateway uses the
/// classification and sensitivity label to decide who may invoke it.
const fn credential_read_spec(
    kind: ToolKind,
    name: &'static str,
    description: &'static str,
) -> ToolSpec {
    ToolSpec {
        name,
        risk: "high",
        behavior: ToolBehavior::read().result_sensitive(),
        description,
        approval_action: "",
        kind,
    }
}

/// A configuration write, classified high risk so the gateway gates it
/// separately from the read surface.
const fn write_spec(
    kind: ToolKind,
    name: &'static str,
    approval_action: &'static str,
    description: &'static str,
    behavior: ToolBehavior,
) -> ToolSpec {
    ToolSpec {
        name,
        risk: "high",
        behavior,
        description,
        approval_action,
        kind,
    }
}

const fn read_spec(kind: ToolKind, name: &'static str, description: &'static str) -> ToolSpec {
    ToolSpec {
        name,
        risk: "low",
        behavior: ToolBehavior::read(),
        description,
        approval_action: "",
        kind,
    }
}

/// Every tool this server serves, in the stable catalog order.
pub const TOOL_REGISTRY: &[ToolSpec] = &[
    read_spec(
        ToolKind::NetworkOverview,
        "network_overview",
        "One bounded controller snapshot: application version, per-subsystem \
         health, 24-hour system-log totals, and device and client totals. Cheap enough \
         for monitoring loops; never returns raw controller records.",
    ),
    read_spec(
        ToolKind::ClientsSearch,
        "clients_search",
        "Find currently connected clients by name, hostname, MAC, IP, SSID, \
         VLAN, or wired/wireless, with pagination and a concise or full \
         detail level. Returns semantic fields such as hostnames and access \
         point names, never raw controller records.",
    ),
    read_spec(
        ToolKind::ClientsContext,
        "clients_context",
        "One connected client end to end: identity, connection and access \
         point, signal, addressing including fixed-IP, usage, and its recent \
         controller events, selected by MAC, name, or hostname.",
    ),
    read_spec(
        ToolKind::DevicesSearch,
        "devices_search",
        "Find adopted devices by name, model, MAC, or IP, optionally filtered \
         by state, with pagination. Returns the bounded inventory row per \
         device, never the raw controller record.",
    ),
    read_spec(
        ToolKind::DevicesStatus,
        "devices_status",
        "One device's bounded status: identity, state, firmware, uptime, CPU \
         and memory utilization, uplink rates, and summarized port and radio \
         tables, selected by id, MAC, or name. Per-port counters, PoE power, \
         and optical module readings come from devices_ports.",
    ),
    read_spec(
        ToolKind::DevicesPorts,
        "devices_ports",
        "One switch or gateway's per-port diagnostics, selected by id, MAC, or \
         name: link state and speed, error and drop counters, PoE watts, volts \
         and amps with the device's PoE budget and draw, and optical module \
         identity with receive and transmit power, temperature, voltage, bias \
         current and fault flags. Values a device or module does not report \
         are omitted, never zero; some modules report presence only. Counters \
         are cumulative since the device last reset. Filter with onlyProblems \
         or sfpOnly. Requires the local session credential.",
    ),
    sensitive_read_spec(
        ToolKind::PendingDevicesList,
        "devices_pending_list",
        "Page through complete controller records for devices pending adoption, with the documented filter query and a continuation offset.",
    ),
    sensitive_read_spec(
        ToolKind::FirewallRead,
        "firewall_read",
        "The normalized firewall audit view: zone-based zones and policies \
         with their match semantics, plus port forwards, traffic rules, and \
         traffic routes. An unsupported zone API returns the original \
         controller rejection. Port forwards, traffic rules and traffic routes \
         remain readable on either generation. Narrow with section, and continue a \
         truncated zone or policy section with sectionOffset.",
    ),
    sensitive_read_spec(
        ToolKind::CamerasSearch,
        "cameras_search",
        "Cameras on the Protect console by id, name, reported state, hardware \
         model, or functional class. Public inventory is enriched with bounded \
         local device, connection, recording, audio, and feature state when a \
         local session is configured. Paged and bounded. Hardware-model and \
         class filters fail explicitly when their source is unavailable. A \
         missing Protect integration API returns the original controller error.",
    ),
    sensitive_read_spec(
        ToolKind::CamerasStatus,
        "cameras_status",
        "One camera on the Protect console, selected by id or exact reported \
         display name. Public identity and state remain authoritative; bounded \
         local enrichment supplies hardware, connection, firmware, recording, \
         audio, and feature facts. Request includeDetails for the complete local
         camera record or detailFields for selected original fields. Use
         cameras_snapshot to fetch an image.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectDevicesList,
        "protect_devices_list",
        "Page through full controller records for one documented non-camera Protect device family: lights, sensors, chimes, sirens, fobs, relays, speakers, bridges, link stations, or alarm hubs. Choose kind, offset, and limit.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectDevicesStatus,
        "protect_devices_status",
        "Read the complete controller record for one non-camera Protect device by documented family and exact id.",
    ),
    write_spec(
        ToolKind::ProtectDevicesAction,
        "protect_devices_action",
        "Run action on Protect device",
        "Preview or invoke a documented siren, relay, speaker, or alarm-hub action by exact device id; return the accepted status and any controller body.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::ProtectDevicesSettingsUpdate,
        "protect_devices_settings_update",
        "Change Protect device settings",
        "Preview or patch documented settings for one non-camera Protect device by exact family and id, including sensors and chimes. Returns the accepted controller body and complete readback.",
        ToolBehavior::write(true)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::ProtectArmProfilesList,
        "protect_arm_profiles_list",
        "Page through complete arm-profile records reported by Protect, including schedules, automations, and current configuration fields.",
    ),
    write_spec(
        ToolKind::ProtectArmProfilesConfigure,
        "protect_arm_profiles_configure",
        "{} Protect arm profile",
        "Preview or create, update, delete, or select a documented Protect arm profile. Returns the controller's accepted status and complete bounded response body.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::ProtectAlarmsAction,
        "protect_alarms_action",
        "Run Protect alarm action",
        "Preview or enable or disable the arm alarm, or trigger an alarm-manager webhook by its exact trigger id. Returns the controller's accepted status and complete bounded response body.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::ProtectUsersList,
        "protect_users_list",
        "Page through complete Protect or UniFi Identity user records from the documented user family. Choose kind, offset, and limit.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectUsersStatus,
        "protect_users_status",
        "Read the complete Protect or UniFi Identity user record by documented family and exact id.",
    ),
    write_spec(
        ToolKind::CamerasPosTransaction,
        "cameras_pos_transaction",
        "Send point-of-sale transaction to camera",
        "Preview or submit one documented Protect point-of-sale transaction for a camera id. Returns the complete accepted event result, including created and eventId when reported.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::ProtectViewersList,
        "protect_viewers_list",
        "Page through complete Protect viewer device records, including assigned live view and stream limit.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectViewersStatus,
        "protect_viewers_status",
        "Read the complete Protect viewer device record by exact id.",
    ),
    write_spec(
        ToolKind::ProtectViewersSettingsUpdate,
        "protect_viewers_settings_update",
        "Change Protect viewer settings",
        "Preview or patch a Protect viewer's name and assigned live view by exact id, then read back the complete record.",
        ToolBehavior::write(true)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::ProtectLiveviewsList,
        "protect_liveviews_list",
        "Page through complete Protect live-view layouts and camera assignments.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectLiveviewsStatus,
        "protect_liveviews_status",
        "Read one complete Protect live-view layout and camera assignment by exact id.",
    ),
    write_spec(
        ToolKind::ProtectLiveviewsConfigure,
        "protect_liveviews_configure",
        "{} Protect live view",
        "Preview or create a Protect live view, or patch an existing one by exact id. Changes name, scope, owner, layout, and camera slots; returns the full accepted result and read-back.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::CamerasSettingsRead,
        "cameras_settings_read",
        "Read one complete Protect camera record, including LCD message and settings, by id or exact name. Large records move to labeled content.",
    ),
    write_spec(
        ToolKind::CamerasSettingsUpdate,
        "cameras_settings_update",
        "Change camera settings",
        "Preview or patch one Protect camera's documented settings, including typed doorbell LCD messages, by id or exact name. Returns complete accepted and read-back records.",
        ToolBehavior::write(true).result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::CamerasSnapshot,
        "cameras_snapshot",
        "Fetch one bounded JPEG snapshot from a Protect camera, selected by id or exact reported name. Choose the main or package camera channel and optional high quality. Returns the image as MCP image content with concise metadata.",
    ),
    write_spec(
        ToolKind::CamerasPtzControl,
        "cameras_ptz_control",
        "Move camera",
        "Preview or run a Protect PTZ action for one camera: go to a preset (including home), start a patrol slot, or stop the patrol. Confirmed patrol actions read the active slot back; preset movement reports acceptance because the API exposes no position readback.",
        ToolBehavior::write(false).result_sensitive(),
    ),
    write_spec(
        ToolKind::CamerasMicrophoneDisable,
        "cameras_microphone_disable",
        "Turn off camera microphone permanently",
        "Preview or permanently disable one Protect camera microphone by id or exact name. A confirmed call returns the full accepted controller body and complete camera readback. The microphone can be restored only by resetting the camera.",
        ToolBehavior::write(true).result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::ProtectAssetsList,
        "protect_assets_list",
        "Page through complete Protect animation asset records, including controller file names and paths.",
    ),
    write_spec(
        ToolKind::ProtectAssetsUpload,
        "protect_assets_upload",
        "Upload file to Protect",
        "Preview or upload one bounded image or audio asset to Protect's fixed animations route. Returns the complete accepted record and readback when available.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    credential_read_spec(
        ToolKind::CamerasStreamsList,
        "cameras_streams_list",
        "List the existing RTSPS stream URLs for one Protect camera. URLs grant access to the camera feed and are sensitive results.",
    ),
    write_spec(
        ToolKind::CamerasStreamsUpdate,
        "cameras_streams_update",
        "{} camera streams",
        "Preview or create/remove selected RTSPS stream qualities for one Protect camera. A confirmed create returns the stream URLs; readback reports whether the requested qualities persisted.",
        ToolBehavior::write(false).result_sensitive(),
    ),
    write_spec(
        ToolKind::CamerasTalkbackStart,
        "cameras_talkback_start",
        "Start talking through camera speaker",
        "Preview or create one Protect camera talkback session. A confirmed call returns the RTP handle and audio configuration for the caller to use.",
        ToolBehavior::write(false).result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::ProtectOverview,
        "protect_overview",
        "One Protect console snapshot: the application version, how many \
         cameras are in each reported state, the official single recorder, \
         and explicit public/local capability status. A configured local \
         session supplies recording, hardware, health, capacity, and aggregate \
         storage facts; unavailable facts remain absent. The place to start on \
         a camera question. Request detailFields to inspect selected fields
         from the original local bootstrap response. Select view applicationInfo or recorder
         to read the complete official controller record without a local session.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectEvents,
        "protect_events",
        "Search historical Protect detections in a bounded window, filtered \
         by camera or detection kind, newest first with pagination. Returns \
         compact event facts, or the controller's complete event records when includeDetails is true. Use protect_event_thumbnail to fetch an event image.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectEventThumbnail,
        "protect_event_thumbnail",
        "Fetch the bounded JPEG thumbnail for one historical Protect event by its id from protect_events. Returns MCP image content and concise event metadata.",
    ),
    sensitive_read_spec(
        ToolKind::ProtectUpdates,
        "protect_updates",
        "Observe official device changes or event updates for a bounded window. Returns complete text or binary messages and explicit window, count, byte limit, close, failure, or unsupported status. Large results retain their messages in MCP content. A quiet window does not mean an unsupported API; later calls start a new live observation without a replay cursor.",
    ),
    read_spec(
        ToolKind::WifiDiagnose,
        "wifi_diagnose",
        "One bounded wireless health snapshot: per-access-point radios and \
         client load, the weakest-signal clients with their access points, \
         and neighboring rogue access points. The place to start on \
         slow-wifi questions.",
    ),
    read_spec(
        ToolKind::EventsSearch,
        "events_search",
        "Search Network system logs in one bounded \
         window, filtered by time, severity, category, or client MAC, newest first \
         with pagination.",
    ),
    sensitive_read_spec(
        ToolKind::EventsRead,
        "events_read",
        "Read a complete Network system-log page with fixed startMs/endMs, controller page and positive pageSize (default 100). Returns every original record and metadata field, including unknown parameters. Follow nextPage for additional pages; large pages remain in labeled MCP content. Use events_search for compact filtered summaries.",
    ),
    read_spec(
        ToolKind::StatsQuery,
        "stats_query",
        "Internet usage over a bounded window: clientWanHistory attributes download/upload bytes to clients; \
         dpiApplications ranks applications with names and stable IDs; wanHourly reads site WAN counters. \
         Use fixed startMs/endMs for comparable reports and client pagination. Activity reports include \
         observed site graph timestamps, collection limitations, and signed differences from WAN totals.",
    ),
    sensitive_read_spec(
        ToolKind::TrafficRead,
        "traffic_read",
        "Read one complete Network traffic source: activity counters, activity graph, or hourly WAN report. Use source activity, graph, or wan and fixed startMs/endMs or positive hours. Returns every original JSON field, including unknown extensions. Reports unsupported or unrecognized sources explicitly; large data remains in MCP content. Use stats_query for compact attribution and accounting summaries.",
    ),
    sensitive_read_spec(
        ToolKind::NetworksRead,
        "networks_read",
        "Configured networks and wireless networks: VLANs, subnets, DHCP \
         scopes, SSIDs, security modes, RADIUS profile ids, and controller-reported passphrases. \
         The result is sensitive and the gateway decides who can read it.",
    ),
    sensitive_read_spec(
        ToolKind::NetworksList,
        "networks_list",
        "Page through complete official network records and controller page metadata. Supports the documented filter query and nextOffset continuation.",
    ),
    sensitive_read_spec(
        ToolKind::NetworksStatus,
        "networks_status",
        "Read a complete official network configuration by id. includeReferences adds the controller's complete reference report.",
    ),
    write_spec(
        ToolKind::NetworksConfigure,
        "networks_configure",
        "{} network",
        "Preview or create, replace, or delete a gateway, switch, or unmanaged network. Typed configuration includes DHCP, IPv6, outbound NAT, isolation, and zone membership. Deletion supports the controller's force option. Returns the full accepted status and body with bounded readback.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::RadiusProfilesList,
        "radius_profiles_list",
        "Page through the official Network API's RADIUS profiles for this site, with its documented filter. Returns complete profile fields and original page metadata. Large values remain available in MCP content. Continue with nextOffset.",
    ),
    sensitive_read_spec(
        ToolKind::NetworkSourceRead,
        "network_source_read",
        "Page through complete legacy active clients, site health, network configuration, neighboring access points, or DPI counters with source, offset and limit. Returns every selected controller field and complete envelope metadata. Paging is local; each call fetches a new response. Large fields remain in labeled MCP content.",
    ),
    sensitive_read_spec(
        ToolKind::NetworkInventoryList,
        "network_inventory_list",
        "Page through sites, connected clients, adopted devices, countries, DPI applications/categories, device tags, LAGs, MC-LAG domains, switch stacks, WAN interfaces, VPN servers, or site-to-site VPN tunnels. Returns complete controller records and original page metadata with a continuation offset. Supports documented list filters.",
    ),
    sensitive_read_spec(
        ToolKind::NetworkInventoryDetail,
        "network_inventory_detail",
        "Read complete Network application information with kind applicationInfo, or a connected client, adopted device, or latest device statistics record with kind client, device, or deviceStatistics and its official id. Returns all controller fields, including interfaces and unknown extensions; large records remain available in MCP content.",
    ),
    sensitive_read_spec(
        ToolKind::NetworkSwitchingDetail,
        "network_switching_detail",
        "Read one complete LAG, MC-LAG domain, or switch stack record by its official id.",
    ),
    sensitive_read_spec(
        ToolKind::NetworkPolicyList,
        "network_policy_list",
        "Page through complete ACL rule, firewall zone, firewall policy, DNS policy, or traffic matching list records using a typed family selector and the documented filter query.",
    ),
    sensitive_read_spec(
        ToolKind::NetworkPolicyDetail,
        "network_policy_detail",
        "Read one complete ACL rule, firewall zone, firewall policy, DNS policy, or traffic matching list by its official id and typed family selector. For firewallPolicies, includeSourceSelection distinguishes selected devices from raw MAC addresses and adds active client names.",
    ),
    write_spec(
        ToolKind::AclRulesConfigure,
        "acl_rules_configure",
        "{} ACL rule",
        "Preview or create, replace, or delete a typed IPv4 or MAC access control rule. Returns the accepted controller record or status and body, with bounded readback.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::AclRulesOrderingRead,
        "acl_rules_ordering_read",
        "Read the complete ACL rule priority ordering for the selected site.",
    ),
    write_spec(
        ToolKind::AclRulesOrderingConfigure,
        "acl_rules_ordering_configure",
        "Reorder all ACL rules",
        "Preview or replace the selected site's complete ACL rule priority ordering. Returns the accepted controller record and bounded readback.",
        ToolBehavior::write(true)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::FirewallPoliciesOrderingRead,
        "firewall_policies_ordering_read",
        "Read the complete user-defined firewall policy ordering before and after system-defined policies.",
    ),
    write_spec(
        ToolKind::FirewallPoliciesOrderingConfigure,
        "firewall_policies_ordering_configure",
        "Reorder all custom firewall policies",
        "Preview or replace user-defined firewall policy ordering before and after system-defined policies. Returns the complete accepted record and bounded readback.",
        ToolBehavior::write(true)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::FirewallZonesConfigure,
        "firewall_zones_configure",
        "{} firewall zone",
        "Preview or create, replace, or delete a custom firewall zone with its name and network membership. Returns complete accepted controller data and bounded readback. Read zones through network_policy_list and network_policy_detail with kind firewallZones.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::FirewallPoliciesConfigure,
        "firewall_policies_configure",
        "{} firewall policy",
        "Preview or create, edit, replace, or delete a zone-based firewall policy. Use edit for partial settings and explicit source.mode devices, macs or any. Switching between devices and macs retains all members unless members is supplied. Use trafficFilter for other selectors and portFilter for port-only edits. Use policy for full replacement. Read current selection via network_policy_detail with includeSourceSelection.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::DnsPoliciesConfigure,
        "dns_policies_configure",
        "{} DNS policy",
        "Preview or create, replace, or delete a DNS policy. Supports every documented A, AAAA, CNAME, MX, SRV, TXT, and forwarding variant. Returns the accepted controller record or status and body, with bounded readback.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::TrafficListsConfigure,
        "traffic_matching_lists_configure",
        "{} traffic matching list",
        "Preview or create, replace, or delete an IPv4 address, IPv6 address, or port matching list with its documented item variants. Returns the accepted controller record or status and body, with bounded readback.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::WifiBroadcastsConfigure,
        "wifi_broadcasts_configure",
        "{} Wi-Fi broadcast",
        "Preview or create, replace, or delete a typed official Wi-Fi broadcast. Supports standard and IoT configurations, personal and enterprise security, RADIUS, multiple keys, network and device assignment, multicast controls, and blackout schedules. Deletion exposes force. Returns complete accepted status and body with bounded readback.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::WifiBroadcastsList,
        "wifi_broadcasts_list",
        "Page through Wi-Fi broadcasts from the official Network API with the documented filter query. Returns every controller field, additional page metadata, and a continuation offset. Large records remain available in labeled MCP content.",
    ),
    sensitive_read_spec(
        ToolKind::WifiBroadcastsStatus,
        "wifi_broadcasts_status",
        "Read one Wi-Fi broadcast by its official id, returning the complete controller record including security and network configuration fields.",
    ),
    sensitive_read_spec(
        ToolKind::WlansList,
        "wlans_list",
        "Page complete legacy WLAN records and controller envelope metadata. Secret configuration fields remain available. Oversized collection reads fail explicitly at the transport bound.",
    ),
    sensitive_read_spec(
        ToolKind::WlansStatus,
        "wlans_status",
        "Read a complete legacy WLAN detail envelope by id, including controller fields outside the compact network view. Large records move to labeled MCP content with explicit markers.",
    ),
    sensitive_read_spec(
        ToolKind::WlanGroupsList,
        "wlans_groups_list",
        "Page user groups, WLAN groups, or AP groups for legacy WLAN configuration references. Returns full controller fields and envelope metadata where present.",
    ),
    write_spec(
        ToolKind::WlansConfigure,
        "wlans_configure",
        "{} wireless network",
        "Preview or create, update, or delete a legacy WLAN with typed controller settings. Supports security and WPA3, per-device and private keys, RADIUS, radio behavior, MAC filtering, schedules, and group references. Confirmation submits once and retains full acceptance and bounded observation. The controller decides valid combinations and mutability.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::WlansUpdate,
        "wlans_update",
        "Change wireless network",
        "Change one wireless network by id: rename, enable or disable, hide, \
         set the security mode, RADIUS profile id, or passphrase. Previews the change \
         and its consequences unless confirm is true; a confirmed change is \
         read back and each field reported as persisted, dropped, or \
         coerced.",
        // Applying the same settings twice leaves the same state. The input
        // can carry a passphrase and the result reports configuration.
        ToolBehavior::write(true)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::VpnConfigure,
        "vpn_configure",
        "{} VPN",
        "Preview or create, update, or delete one VPN record (site-to-site \
         tunnel, remote-user VPN server, or VPN client of any type) in \
         rest/networkconf, with typed IPsec, OpenVPN, WireGuard, L2TP, PPTP, \
         and shared settings under the controller's own field names. Only \
         named fields are sent; a new WireGuard server or client that names \
         no key or configuration file gets a key pair generated here and \
         returned once. The preview shows proposed values, side effects, \
         whether the controller generated the record, and, for a delete, the \
         record and the peers, firewall policies, and traffic routes that \
         reference it. \
         A confirmed change is read back and each field reported as \
         persisted, dropped, or coerced, or the deletion confirmed; the \
         readback shows saved settings, not tunnel status.",
        // Creating twice creates two records, so a retry is not safe. The
        // input can carry pre-shared and private keys, and the result returns
        // the stored values and any generated private key.
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::ClientsControl,
        "clients_control",
        "{} client device",
        "Block, unblock, or disconnect one client by MAC address. Previews \
         the action and its consequences unless confirm is true; a confirmed \
         action returns the accepted controller response and reports whether \
         the client is in the connected list before and after, or its readback error.",
        // Not idempotent: each disconnect disconnects the client again, so a
        // caller must not treat a repeat as harmless.
        ToolBehavior::write(false).result_sensitive(),
    ),
    write_spec(
        ToolKind::DevicesControl,
        "devices_control",
        "{} device",
        "Restart one adopted device, flash or stop its locate LED, or \
         power-cycle one of its switch ports. Previews the action and its \
         consequences unless confirm is true; a confirmed action returns the \
         accepted controller response and observed state or readback error.",
        // Not idempotent: each restart restarts, each port cycle cycles.
        ToolBehavior::write(false).result_sensitive(),
    ),
    write_spec(
        ToolKind::DevicesAdopt,
        "devices_adopt",
        "Adopt device",
        "Preview or adopt a pending device by its MAC address, with the documented ignoreDeviceLimit choice. Return the complete accepted controller record and observable readback.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::DevicesRemove,
        "devices_remove",
        "Remove device (resets to factory settings if online)",
        "Preview or remove an adopted device by id. An online device is factory-reset. Return the accepted HTTP status and complete controller body, then report observed absence or readback failure.",
        ToolBehavior::write(false).result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::GuestsStatus,
        "guests_status",
        "Read one connected guest's current authorization state, grant limits, expiration, and method by MAC address.",
    ),
    write_spec(
        ToolKind::GuestsAuthorize,
        "guests_authorize",
        "Allow guest access",
        "Preview or authorize one guest by MAC address, with optional time, data, and rate limits. Reauthorization replaces the active grant and resets traffic counters. Confirmed calls return the action grant and check current guest access.",
        ToolBehavior::write(false).result_sensitive(),
    ),
    write_spec(
        ToolKind::GuestsUnauthorize,
        "guests_unauthorize",
        "Remove guest access",
        "Preview or revoke one connected guest's access by MAC address. A confirmed action disconnects the client, returns the revoked grant, and checks the reported access state when still readable.",
        ToolBehavior::write(false).result_sensitive(),
    ),
    sensitive_read_spec(
        ToolKind::PortForwardsList,
        "port_forwards_list",
        "Page complete legacy port-forward records and controller envelope metadata. Collection reads are bounded by the transport body limit; offset and limit select records without changing their fields.",
    ),
    sensitive_read_spec(
        ToolKind::PortForwardsStatus,
        "port_forwards_status",
        "Read the complete legacy port-forward detail envelope by id, including unmodeled controller fields. Large envelopes are returned in labeled content with explicit markers.",
    ),
    write_spec(
        ToolKind::PortForwardsConfigure,
        "port_forwards_configure",
        "{} port forward",
        "Preview or create, update, or delete a legacy port forward. Accepts typed controller fields including interface, destination address, logging, and record attributes. Confirmation submits once and returns the complete acceptance envelope plus bounded observation. The controller decides valid configuration and mutability.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::PortForwardsUpdate,
        "port_forwards_update",
        "Change port forward",
        "Update one port forward by id, as firewall_read \
         reports it. Previews the change and its consequences unless confirm \
         is true; a confirmed change is read back and each field reported as \
         persisted, dropped, or coerced. Source, target, ports, and protocol \
         can be changed along with name and enabled state.",
        // Applying the same settings twice leaves the same state. The result
        // reports which internal host a rule exposes.
        ToolBehavior::write(true).result_sensitive(),
    ),
    write_spec(
        ToolKind::FirewallPoliciesUpdate,
        "firewall_policies_update",
        "Change firewall policy",
        "Change enabled and/or loggingEnabled, or add or remove one selected source device by MAC on a zone-based firewall policy. \
         Previews unless confirm is true and checks persistence by reading back. \
         Logging-only changes use PATCH. Other changes resend the whole policy and can overwrite a concurrent edit. Use \
         firewall_policies_configure for full policy authoring.",
        // Setting a policy to the state it already holds leaves the same
        // state. The result reports the zones and ports a policy governs.
        ToolBehavior::write(true).result_sensitive(),
    ),
    write_spec(
        ToolKind::FirewallPoliciesDelete,
        "firewall_policies_delete",
        "Delete firewall policy",
        "Preview or delete one zone-based firewall policy by id. A confirmed deletion is sent once and checks whether the policy is absent afterward.",
        ToolBehavior::write(true).result_sensitive(),
    ),
    credential_read_spec(
        ToolKind::VouchersSearch,
        "vouchers_search",
        "Page through hotspot vouchers with redeemable codes, expiration state, usage and limits. Returns the controller's total count and next offset; narrow each page with limit.",
    ),
    credential_read_spec(
        ToolKind::VouchersStatus,
        "vouchers_status",
        "Read one hotspot voucher by id, including its redeemable code, expiration, usage and limits.",
    ),
    write_spec(
        ToolKind::VouchersRevoke,
        "vouchers_revoke",
        "Revoke hotspot voucher",
        "Preview or revoke one hotspot voucher by id. A confirmed revocation reads back the id and reports whether it disappeared from the controller.",
        ToolBehavior::write(true).result_sensitive(),
    ),
    write_spec(
        ToolKind::VouchersRevokeMatching,
        "vouchers_revoke_matching",
        "Revoke all matching hotspot vouchers",
        "Preview a bounded page or revoke all hotspot vouchers matching the documented controller filter. Confirmation applies to every filter match, independent of preview pagination. Returns complete accepted status/body and bounded observation of remaining matches. Repeated filters can include newly created vouchers.",
        ToolBehavior::write(false)
            .input_sensitive()
            .result_sensitive(),
    ),
    write_spec(
        ToolKind::VouchersCreate,
        "vouchers_create",
        "Create hotspot vouchers",
        "Mint hotspot vouchers for the guest network. Previews the batch and \
         its consequences unless confirm is true. A confirmed call returns the \
         created codes and reads each identified voucher back to verify its code. \
         Codes remain available through vouchers_search and vouchers_status.",
        // Not idempotent: each call mints another batch. The result carries
        // credentials, which is why it exists.
        ToolBehavior::write(false).result_sensitive(),
    ),
];

/// Registered tools for one deployable console surface, preserving registry
/// order so catalog and manifest output remain deterministic.
pub fn tools_for_surface(surface: ToolSurface) -> impl Iterator<Item = &'static ToolSpec> {
    TOOL_REGISTRY
        .iter()
        .filter(move |spec| spec.kind.surface() == surface)
}

#[cfg(test)]
mod tests {
    use super::{TOOL_REGISTRY, ToolKind, ToolSurface, tools_for_surface};

    /// Every dispatchable kind, kept next to the enum so a new variant fails
    /// this list's exhaustive match below before it can ship unregistered.
    const ALL_KINDS: &[ToolKind] = &[
        ToolKind::NetworkOverview,
        ToolKind::ClientsSearch,
        ToolKind::ClientsContext,
        ToolKind::DevicesSearch,
        ToolKind::DevicesStatus,
        ToolKind::DevicesPorts,
        ToolKind::PendingDevicesList,
        ToolKind::DevicesAdopt,
        ToolKind::DevicesRemove,
        ToolKind::FirewallRead,
        ToolKind::NetworksRead,
        ToolKind::NetworksList,
        ToolKind::NetworksStatus,
        ToolKind::NetworksConfigure,
        ToolKind::WifiBroadcastsConfigure,
        ToolKind::RadiusProfilesList,
        ToolKind::NetworkSourceRead,
        ToolKind::NetworkInventoryList,
        ToolKind::NetworkInventoryDetail,
        ToolKind::NetworkSwitchingDetail,
        ToolKind::NetworkPolicyList,
        ToolKind::NetworkPolicyDetail,
        ToolKind::AclRulesConfigure,
        ToolKind::AclRulesOrderingRead,
        ToolKind::AclRulesOrderingConfigure,
        ToolKind::FirewallPoliciesOrderingRead,
        ToolKind::FirewallPoliciesOrderingConfigure,
        ToolKind::DnsPoliciesConfigure,
        ToolKind::FirewallZonesConfigure,
        ToolKind::FirewallPoliciesConfigure,
        ToolKind::TrafficListsConfigure,
        ToolKind::WifiBroadcastsList,
        ToolKind::WifiBroadcastsStatus,
        ToolKind::CamerasSearch,
        ToolKind::CamerasStatus,
        ToolKind::ProtectDevicesList,
        ToolKind::ProtectDevicesStatus,
        ToolKind::ProtectDevicesAction,
        ToolKind::ProtectDevicesSettingsUpdate,
        ToolKind::ProtectArmProfilesList,
        ToolKind::ProtectArmProfilesConfigure,
        ToolKind::ProtectAlarmsAction,
        ToolKind::ProtectUsersList,
        ToolKind::ProtectUsersStatus,
        ToolKind::CamerasPosTransaction,
        ToolKind::ProtectViewersList,
        ToolKind::ProtectViewersStatus,
        ToolKind::ProtectViewersSettingsUpdate,
        ToolKind::ProtectLiveviewsList,
        ToolKind::ProtectLiveviewsStatus,
        ToolKind::ProtectLiveviewsConfigure,
        ToolKind::CamerasSettingsRead,
        ToolKind::CamerasSettingsUpdate,
        ToolKind::CamerasSnapshot,
        ToolKind::CamerasPtzControl,
        ToolKind::CamerasMicrophoneDisable,
        ToolKind::ProtectAssetsList,
        ToolKind::ProtectAssetsUpload,
        ToolKind::CamerasStreamsList,
        ToolKind::CamerasStreamsUpdate,
        ToolKind::CamerasTalkbackStart,
        ToolKind::ProtectOverview,
        ToolKind::ProtectEvents,
        ToolKind::ProtectUpdates,
        ToolKind::ProtectEventThumbnail,
        ToolKind::WifiDiagnose,
        ToolKind::EventsSearch,
        ToolKind::EventsRead,
        ToolKind::StatsQuery,
        ToolKind::TrafficRead,
        ToolKind::WlansUpdate,
        ToolKind::VpnConfigure,
        ToolKind::WlansList,
        ToolKind::WlansStatus,
        ToolKind::WlansConfigure,
        ToolKind::WlanGroupsList,
        ToolKind::ClientsControl,
        ToolKind::DevicesControl,
        ToolKind::GuestsStatus,
        ToolKind::GuestsAuthorize,
        ToolKind::GuestsUnauthorize,
        ToolKind::PortForwardsUpdate,
        ToolKind::PortForwardsList,
        ToolKind::PortForwardsStatus,
        ToolKind::PortForwardsConfigure,
        ToolKind::FirewallPoliciesUpdate,
        ToolKind::FirewallPoliciesDelete,
        ToolKind::VouchersSearch,
        ToolKind::VouchersStatus,
        ToolKind::VouchersRevoke,
        ToolKind::VouchersRevokeMatching,
        ToolKind::VouchersCreate,
    ];

    #[test]
    fn pos_transaction_classifies_the_write_and_both_data_directions() {
        let spec = TOOL_REGISTRY
            .iter()
            .find(|spec| spec.kind == ToolKind::CamerasPosTransaction)
            .expect("POS transaction tool");
        assert_eq!(spec.risk, "high");
        assert!(spec.behavior.destructive);
        assert!(!spec.behavior.idempotent);
        assert!(spec.behavior.input_sensitive);
        assert!(spec.behavior.result_sensitive);
    }

    #[test]
    fn vpn_configuration_marks_keys_sensitive_in_both_directions() {
        let spec = TOOL_REGISTRY
            .iter()
            .find(|spec| spec.kind == ToolKind::VpnConfigure)
            .expect("VPN configuration tool");
        assert_eq!(spec.name, "vpn_configure");
        assert_eq!(spec.risk, "high");
        assert!(spec.kind.requires_write_access());
        assert_eq!(spec.kind.surface(), ToolSurface::Network);
        assert!(spec.behavior.input_sensitive);
        assert!(spec.behavior.result_sensitive);
        // Create and delete make a retry unsafe and a confirmed call
        // destructive.
        assert!(spec.behavior.destructive);
        assert!(!spec.behavior.idempotent);
    }

    #[test]
    fn viewer_settings_classifies_the_write_and_both_data_directions() {
        let spec = TOOL_REGISTRY
            .iter()
            .find(|spec| spec.kind == ToolKind::ProtectViewersSettingsUpdate)
            .expect("viewer settings tool");
        assert_eq!(spec.risk, "high");
        assert!(spec.kind.requires_write_access());
        assert!(spec.behavior.input_sensitive);
        assert!(spec.behavior.result_sensitive);
    }

    #[test]
    fn liveview_configuration_classifies_creation_and_sensitive_data() {
        let spec = TOOL_REGISTRY
            .iter()
            .find(|spec| spec.kind == ToolKind::ProtectLiveviewsConfigure)
            .expect("live-view configuration tool");
        assert_eq!(spec.risk, "high");
        assert!(spec.kind.requires_write_access());
        assert!(!spec.behavior.idempotent);
        assert!(spec.behavior.input_sensitive);
        assert!(spec.behavior.result_sensitive);
    }

    #[test]
    fn protect_device_action_classifies_side_effects_and_sensitive_data() {
        let spec = TOOL_REGISTRY
            .iter()
            .find(|spec| spec.kind == ToolKind::ProtectDevicesAction)
            .expect("Protect device action tool");
        assert_eq!(spec.risk, "high");
        assert!(spec.kind.requires_write_access());
        assert!(!spec.behavior.idempotent);
        assert!(spec.behavior.input_sensitive);
        assert!(spec.behavior.result_sensitive);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the exhaustive registry assertion lists every tool kind"
    )]
    fn every_kind_is_registered_exactly_once_with_a_unique_name() {
        for kind in ALL_KINDS {
            // Exhaustiveness anchor: a new variant must be added here or the
            // compiler flags this match.
            match kind {
                ToolKind::NetworkOverview
                | ToolKind::ClientsSearch
                | ToolKind::ClientsContext
                | ToolKind::DevicesSearch
                | ToolKind::DevicesStatus
                | ToolKind::DevicesPorts
                | ToolKind::PendingDevicesList
                | ToolKind::DevicesAdopt
                | ToolKind::DevicesRemove
                | ToolKind::FirewallRead
                | ToolKind::NetworksRead
                | ToolKind::NetworksList
                | ToolKind::NetworksStatus
                | ToolKind::NetworksConfigure
                | ToolKind::WifiBroadcastsConfigure
                | ToolKind::RadiusProfilesList
                | ToolKind::NetworkSourceRead
                | ToolKind::NetworkInventoryList
                | ToolKind::NetworkInventoryDetail
                | ToolKind::NetworkSwitchingDetail
                | ToolKind::NetworkPolicyList
                | ToolKind::NetworkPolicyDetail
                | ToolKind::AclRulesConfigure
                | ToolKind::AclRulesOrderingRead
                | ToolKind::FirewallPoliciesOrderingRead
                | ToolKind::AclRulesOrderingConfigure
                | ToolKind::FirewallPoliciesOrderingConfigure
                | ToolKind::DnsPoliciesConfigure
                | ToolKind::FirewallZonesConfigure
                | ToolKind::FirewallPoliciesConfigure
                | ToolKind::TrafficListsConfigure
                | ToolKind::WifiBroadcastsList
                | ToolKind::WifiBroadcastsStatus
                | ToolKind::CamerasSearch
                | ToolKind::CamerasStatus
                | ToolKind::ProtectDevicesList
                | ToolKind::ProtectDevicesStatus
                | ToolKind::ProtectDevicesAction
                | ToolKind::ProtectDevicesSettingsUpdate
                | ToolKind::ProtectArmProfilesList
                | ToolKind::ProtectArmProfilesConfigure
                | ToolKind::ProtectAlarmsAction
                | ToolKind::ProtectUsersList
                | ToolKind::ProtectUsersStatus
                | ToolKind::CamerasPosTransaction
                | ToolKind::ProtectViewersList
                | ToolKind::ProtectViewersStatus
                | ToolKind::ProtectViewersSettingsUpdate
                | ToolKind::ProtectLiveviewsList
                | ToolKind::ProtectLiveviewsStatus
                | ToolKind::ProtectLiveviewsConfigure
                | ToolKind::CamerasSettingsRead
                | ToolKind::CamerasSettingsUpdate
                | ToolKind::CamerasSnapshot
                | ToolKind::CamerasPtzControl
                | ToolKind::CamerasMicrophoneDisable
                | ToolKind::ProtectAssetsList
                | ToolKind::ProtectAssetsUpload
                | ToolKind::CamerasStreamsList
                | ToolKind::CamerasStreamsUpdate
                | ToolKind::CamerasTalkbackStart
                | ToolKind::ProtectOverview
                | ToolKind::ProtectEvents
                | ToolKind::ProtectUpdates
                | ToolKind::ProtectEventThumbnail
                | ToolKind::WifiDiagnose
                | ToolKind::EventsSearch
                | ToolKind::EventsRead
                | ToolKind::StatsQuery
                | ToolKind::TrafficRead
                | ToolKind::WlansUpdate
                | ToolKind::VpnConfigure
                | ToolKind::WlansList
                | ToolKind::WlansStatus
                | ToolKind::WlansConfigure
                | ToolKind::WlanGroupsList
                | ToolKind::ClientsControl
                | ToolKind::DevicesControl
                | ToolKind::GuestsStatus
                | ToolKind::GuestsAuthorize
                | ToolKind::GuestsUnauthorize
                | ToolKind::PortForwardsUpdate
                | ToolKind::PortForwardsList
                | ToolKind::PortForwardsStatus
                | ToolKind::PortForwardsConfigure
                | ToolKind::FirewallPoliciesUpdate
                | ToolKind::FirewallPoliciesDelete
                | ToolKind::VouchersSearch
                | ToolKind::VouchersStatus
                | ToolKind::VouchersRevoke
                | ToolKind::VouchersRevokeMatching
                | ToolKind::VouchersCreate => {}
            }
            assert_eq!(
                TOOL_REGISTRY
                    .iter()
                    .filter(|spec| spec.kind == *kind)
                    .count(),
                1,
                "{kind:?}"
            );
        }
        assert_eq!(TOOL_REGISTRY.len(), ALL_KINDS.len());
        let mut names: Vec<&str> = TOOL_REGISTRY.iter().map(|spec| spec.name).collect();
        // `dedup` only drops neighbors, so sort first to catch any repeat.
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TOOL_REGISTRY.len());
    }

    #[test]
    fn every_published_tool_name_is_portable() {
        // Some MCP clients, such as Google Antigravity, accept only tool names
        // matching ^[a-zA-Z0-9_-]{1,64}$. The registry holds both the Network
        // and Protect tool sets, so this covers every published name.
        for spec in TOOL_REGISTRY {
            assert!(
                (1..=64).contains(&spec.name.len())
                    && spec
                        .name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'),
                "tool name {:?} must match ^[a-zA-Z0-9_-]{{1,64}}$",
                spec.name
            );
        }
    }

    #[test]
    fn runtime_surfaces_are_disjoint_and_cover_the_registry() {
        let network: Vec<_> = tools_for_surface(ToolSurface::Network)
            .map(|spec| spec.name)
            .collect();
        let protect: Vec<_> = tools_for_surface(ToolSurface::Protect)
            .map(|spec| spec.name)
            .collect();
        assert_eq!(network.len() + protect.len(), TOOL_REGISTRY.len());
        assert!(network.iter().all(|name| !protect.contains(name)));
        assert_eq!(
            protect,
            [
                "cameras_search",
                "cameras_status",
                "protect_devices_list",
                "protect_devices_status",
                "protect_devices_action",
                "protect_devices_settings_update",
                "protect_arm_profiles_list",
                "protect_arm_profiles_configure",
                "protect_alarms_action",
                "protect_users_list",
                "protect_users_status",
                "cameras_pos_transaction",
                "protect_viewers_list",
                "protect_viewers_status",
                "protect_viewers_settings_update",
                "protect_liveviews_list",
                "protect_liveviews_status",
                "protect_liveviews_configure",
                "cameras_settings_read",
                "cameras_settings_update",
                "cameras_snapshot",
                "cameras_ptz_control",
                "cameras_microphone_disable",
                "protect_assets_list",
                "protect_assets_upload",
                "cameras_streams_list",
                "cameras_streams_update",
                "cameras_talkback_start",
                "protect_overview",
                "protect_events",
                "protect_event_thumbnail",
                "protect_updates"
            ]
        );
    }
}
