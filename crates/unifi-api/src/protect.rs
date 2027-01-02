//! Bounded client for a `UniFi` Protect console's official integration API.
//!
//! This client uses the configured Protect origin, TLS policy and API key.
//! Protect and Network use separate application clients with shared bounded
//! HTTP transport and retry behavior.
//!
//! Typed camera and recorder fields support the common operational views. The
//! bounded local bootstrap also retains its original response so callers can
//! request details that those views do not yet model.

use reqwest::{Method, RequestBuilder, Response, StatusCode, header, multipart};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, error::Category};
use tracing::{debug, warn};
use url::Url;
use zeroize::Zeroizing;

use crate::{ApiError, BoundedMessage, ControllerConfig, TlsMode, http};

mod subscription;
pub use subscription::{
    ProtectSubscriptionBatch, ProtectSubscriptionEnd, ProtectSubscriptionMessage,
    ProtectSubscriptionSource,
};

/// Path prefix every request lives under on the console origin.
const PREFIX: [&str; 4] = ["proxy", "protect", "integration", "v1"];

/// Documented non-camera device families in the Protect integration API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectDeviceFamily {
    Light,
    Sensor,
    Chime,
    Siren,
    Fob,
    Relay,
    Speaker,
    Bridge,
    LinkStation,
    AlarmHub,
}

impl ProtectDeviceFamily {
    const fn path(self) -> &'static str {
        match self {
            Self::Light => "lights",
            Self::Sensor => "sensors",
            Self::Chime => "chimes",
            Self::Siren => "sirens",
            Self::Fob => "fobs",
            Self::Relay => "relays",
            Self::Speaker => "speakers",
            Self::Bridge => "bridges",
            Self::LinkStation => "link-stations",
            Self::AlarmHub => "alarm-hubs",
        }
    }
}

/// Fixed action routes documented for Protect devices.
#[derive(Debug, Clone, Copy)]
pub enum ProtectDeviceActionRoute<'a> {
    SirenPlay,
    SirenStop,
    SirenTestSound,
    RelayActivate { output_id: &'a str },
    SpeakerTestSound,
    AlarmHubTrigger { output_id: &'a str },
}

/// Fixed arm-profile and alarm routes documented by the Protect API.
#[derive(Debug, Clone, Copy)]
pub enum ProtectArmRoute<'a> {
    Create,
    Update { profile_id: &'a str },
    Delete { profile_id: &'a str },
    Select,
    Enable,
    Disable,
    Webhook { trigger_id: &'a str },
}

/// The accepted status and body returned by one Protect device action.
#[derive(Debug, Clone)]
pub struct ProtectActionResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Documented Protect and `UniFi` Identity user resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectUserFamily {
    User,
    IdentityUser,
}

impl ProtectUserFamily {
    const fn path(self) -> &'static str {
        match self {
            Self::User => "users",
            Self::IdentityUser => "ulp-users",
        }
    }
}

/// What the console reported about its Protect application.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectInfo {
    pub application_version: String,
}

/// One camera from the official Integration API.
///
/// `modelKey` is the resource discriminator (`camera`), not a hardware model.
/// Optional fields are tolerated extensions and never required for
/// compatibility with the documented contract.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectCamera {
    pub id: String,
    pub model_key: String,
    #[serde(deserialize_with = "crate::models::value_or_absent")]
    pub name: Option<String>,
    pub state: String,
    /// Optional product type reported by some Integration API releases.
    #[serde(rename = "type")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub device_type: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub guid: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub mac: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_mic_enabled: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub mic_volume: Option<u8>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub osd_settings: Option<ProtectOsdSettings>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub led_settings: Option<ProtectLedSettings>,
    pub lcd_message: Option<Value>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub video_mode: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub hdr_type: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub smart_detect_settings: Option<ProtectSmartDetectSettings>,
    /// Distinguishes an idle patrol from a console that did not report the
    /// field, so readback never claims a stopped patrol without evidence.
    #[serde(default, deserialize_with = "patrol_state")]
    pub active_patrol_slot: ProtectPatrolState,
}

/// Camera overlay settings from the official Protect API.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProtectOsdSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_name_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_date_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_logo_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_debug_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_location: Option<String>,
}

/// Camera LED settings from the official Protect API.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProtectLedSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub welcome_led: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flood_led: Option<bool>,
}

/// Smart detection categories the camera is configured to report.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProtectSmartDetectSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_types: Option<Vec<String>>,
}

/// Bounded, typed subset of the official camera settings PATCH body.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectCameraSettingsPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub osd_settings: Option<ProtectOsdSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub led_settings: Option<ProtectLedSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lcd_message: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mic_volume: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hdr_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smart_detect_settings: Option<ProtectSmartDetectSettings>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProtectPatrolState {
    #[default]
    Unreported,
    Stopped,
    Running(u8),
}

fn patrol_state<'de, D>(deserializer: D) -> Result<ProtectPatrolState, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(match serde_json::from_value::<Option<u8>>(value) {
        Ok(Some(slot)) => ProtectPatrolState::Running(slot),
        Ok(None) => ProtectPatrolState::Stopped,
        Err(_) => ProtectPatrolState::Unreported,
    })
}

/// One official PTZ action. The API accepts preset -1 as home and patrol
/// slots 0-4; other preset slots are controller-defined.
#[derive(Debug, Clone, Copy)]
pub enum ProtectPtzCommand {
    GotoPreset(i32),
    StartPatrol(u8),
    StopPatrol,
}

/// One quality accepted by the official camera RTSPS stream endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtectStreamQuality {
    High,
    Medium,
    Low,
    Package,
}

impl ProtectStreamQuality {
    const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Package => "package",
        }
    }
}

/// Existing or newly created stream handles. The URLs grant camera feed access;
/// complete values are returned and the gateway controls disclosure.
#[derive(Deserialize, Serialize)]
pub struct ProtectStreamUrls {
    pub high: Option<String>,
    pub medium: Option<String>,
    pub low: Option<String>,
    pub package: Option<String>,
}

/// Audio parameters and transport handle for one talkback session.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectTalkbackSession {
    pub url: String,
    pub codec: String,
    pub sampling_rate: u32,
    pub bits_per_sample: u16,
}

/// The recorder as the official Integration API reports it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectNvr {
    pub id: String,
    pub model_key: String,
    #[serde(deserialize_with = "required_nullable")]
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub device_type: Option<String>,
    pub guid: Option<String>,
    pub mac: Option<String>,
}

/// Local-session snapshot used to enrich the official inventory.
#[derive(Debug, Clone)]
pub struct ProtectBootstrap {
    pub cameras: Vec<ProtectLocalCamera>,
    pub nvr: ProtectLocalNvr,
    pub raw: serde_json::Value,
}

impl<'de> Deserialize<'de> for ProtectBootstrap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Projection {
            cameras: Vec<ProtectLocalCamera>,
            nvr: ProtectLocalNvr,
        }

        let raw = serde_json::Value::deserialize(deserializer)?;
        let projection: Projection =
            serde_json::from_value(raw.clone()).map_err(serde::de::Error::custom)?;
        Ok(Self {
            cameras: projection.cameras,
            nvr: projection.nvr,
            raw,
        })
    }
}

/// Operational camera fields available from the authenticated local session.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectLocalCamera {
    pub id: String,
    pub model_key: String,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub guid: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub mac: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub name: Option<String>,
    #[serde(rename = "type")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub device_type: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub market_name: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub state: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub firmware_version: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub latest_firmware_version: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub hardware_revision: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub connected_since: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub last_seen: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub last_disconnect: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub uptime: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_updating: Option<bool>,
    #[serde(rename = "isDownloadingFW")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_downloading_fw: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_rebooting: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_restoring: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_attempting_to_connect: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_recording: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_mic_enabled: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub mic_volume: Option<u8>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_recordings: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_poor_network: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub video_mode: Option<String>,
    #[serde(rename = "is2K")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_2k: Option<bool>,
    #[serde(rename = "is4K")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_4k: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_third_party_camera: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_paired_with_ai_port: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub recording_settings: Option<ProtectRecordingSettings>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub feature_flags: Option<ProtectCameraFeatureFlags>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub wired_connection_state: Option<ProtectWiredConnectionState>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub wifi_connection_state: Option<ProtectWifiConnectionState>,
}

/// Effective configured recording mode from the local camera record.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectRecordingSettings {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub mode: Option<String>,
}

/// Stable capability flags used to classify a camera without conflating its
/// resource type or product code with its functional class.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectCameraFeatureFlags {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_doorbell: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_mic: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_speaker: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_wifi: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_hdr: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_package_camera: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_smart_detect: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_led_status: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub can_optical_zoom: Option<bool>,
    #[serde(rename = "hasAutoICROnly")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub has_auto_icr_only: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_ptz: Option<bool>,
    #[serde(default)]
    pub smart_detect_types: Vec<String>,
    #[serde(default)]
    pub smart_detect_audio_types: Vec<String>,
}

/// Wired link facts reported by the local Protect application.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectWiredConnectionState {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub phy_rate: Option<f64>,
}

/// Wi-Fi link facts reported by the local Protect application.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectWifiConnectionState {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub signal_quality: Option<i32>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub signal_strength: Option<i32>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub phy_rate: Option<f64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub tx_rate: Option<f64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub channel: Option<u16>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub frequency: Option<u32>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub experience: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub connectivity: Option<String>,
}

/// Operational recorder fields available from the authenticated local session.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectLocalNvr {
    pub id: String,
    pub model_key: String,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub guid: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub mac: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub name: Option<String>,
    #[serde(rename = "type")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub device_type: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub market_name: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub version: Option<String>,
    #[serde(rename = "ucoreVersion")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub ucore_version: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_db_available: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_recording_disabled: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_recording_motion_only: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub disable_audio: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub is_recycling: Option<bool>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub corruption_state: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub hard_drive_state: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub last_drive_slow_event: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub camera_utilization: Option<u16>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub max_camera_capacity: Option<ProtectCameraCapacity>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub storage_stats: Option<ProtectStorageStats>,
}

/// Camera capacity by resolution class, as the local NVR record reports it.
#[derive(Debug, Clone, Deserialize)]
pub struct ProtectCameraCapacity {
    #[serde(rename = "4K")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub four_k: Option<u16>,
    #[serde(rename = "2K")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub two_k: Option<u16>,
    #[serde(rename = "HD")]
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub hd: Option<u16>,
}

/// Aggregate recording capacity from the local Protect application.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectStorageStats {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub capacity: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub remaining_capacity: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub utilization: Option<f64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub recording_space: Option<ProtectStorageSpace>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub storage_distribution: Option<ProtectStorageDistribution>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectStorageSpace {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub total: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub used: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub available: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectStorageDistribution {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub recording_type_distributions: Option<Vec<ProtectRecordingTypeDistribution>>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub resolution_distributions: Option<Vec<ProtectResolutionDistribution>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectRecordingTypeDistribution {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub recording_type: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub size: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub percentage: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectResolutionDistribution {
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub resolution: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub size: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    pub percentage: Option<f64>,
}

/// One historical Protect event from the console's application API.
///
/// The paged list carries compact event facts. Event thumbnails are available
/// separately by id so image bytes do not expand every search result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectEvent {
    pub id: String,
    pub kind: String,
    pub start: u64,
    pub end: Option<u64>,
    pub score: Option<u32>,
    pub camera: Option<String>,
    pub smart_detect_types: Vec<String>,
    /// The complete event object as the controller returned it. Search views
    /// select this only when a caller asks for event details.
    pub details: serde_json::Map<String, serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtectEventFields {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    start: u64,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    end: Option<u64>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    score: Option<u32>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    camera: Option<String>,
    #[serde(default, deserialize_with = "crate::models::value_or_absent")]
    smart_detect_types: Option<Vec<String>>,
}

impl<'de> Deserialize<'de> for ProtectEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let details = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        let fields: ProtectEventFields =
            serde_json::from_value(serde_json::Value::Object(details.clone()))
                .map_err(serde::de::Error::custom)?;
        Ok(Self {
            id: fields.id,
            kind: fields.kind,
            start: fields.start,
            end: fields.end,
            score: fields.score,
            camera: fields.camera,
            smart_detect_types: fields.smart_detect_types.unwrap_or_default(),
            details,
        })
    }
}

/// Stable time key used to resume an event scan without depending on the
/// mutable offsets of the console's newest-first list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectEventContinuation {
    /// Inclusive upper bound for the next request. Every row already returned
    /// has a strictly newer `start`, so insertions or deletions before this
    /// key cannot move an unread row.
    pub next_end: u64,
}

/// One bounded page from the historical Protect application route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectEventPage {
    /// Rows inside the requested time window, newest first.
    pub events: Vec<ProtectEvent>,
    /// Raw upstream rows consumed by this page, excluding its lookahead row.
    pub scanned_rows: usize,
    /// Present until the upstream list is exhausted or has moved older than
    /// the requested window.
    pub next: Option<ProtectEventContinuation>,
}

/// Whether this console offers the official Protect integration API.
///
/// The distinction is the point. A console that does not expose the API is a
/// different answer from a console that exposes it and has no cameras, and a
/// caller that cannot tell them apart will report an unmonitored house as an
/// empty one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectAvailability {
    /// The integration API answered, and reported this application version.
    Available { application_version: String },
    /// The console answered, but has no integration API at this path.
    Unsupported {
        status: u16,
        response: BoundedMessage,
    },
}

/// Client for one Protect console's official integration API.
///
/// Paths live under `/proxy/protect/integration/v1`; every request carries the
/// console's API key. Request URLs are assembled from individual path
/// segments, so an identifier containing URL syntax stays one literal segment
/// rather than re-routing the request.
pub struct ProtectClient {
    http: reqwest::Client,
    base: Url,
    api_key: Zeroizing<String>,
    /// Longest `Retry-After` waited out before retrying a read once.
    timeout: std::time::Duration,
}

impl ProtectClient {
    /// Build a client for one Protect console.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Config`] when the TLS material or base URL is
    /// unusable.
    pub fn new(config: &ControllerConfig) -> Result<Self, ApiError> {
        let mut builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .use_rustls_tls();
        builder = match &config.tls {
            TlsMode::SystemRoots => builder,
            TlsMode::CustomCa(pem) => {
                let certificate = reqwest::Certificate::from_pem(pem)
                    .map_err(|error| ApiError::Config(format!("custom CA rejected: {error}")))?;
                builder.add_root_certificate(certificate)
            }
            TlsMode::Pinned(pins) => {
                builder.use_preconfigured_tls(crate::pinning::pinned_client_config(pins.clone()))
            }
            TlsMode::AcceptInvalid => builder.danger_accept_invalid_certs(true),
        };
        let http = builder
            .build()
            .map_err(|error| ApiError::Config(format!("client construction failed: {error}")))?;
        if config.base_url.cannot_be_a_base() {
            return Err(ApiError::Config(
                "base URL cannot carry API paths".to_owned(),
            ));
        }
        Ok(Self {
            http,
            base: config.base_url.clone(),
            api_key: config.api_key.clone(),
            timeout: config.timeout,
        })
    }

    /// What the console reports about its Protect application.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn info(&self) -> Result<ProtectInfo, ApiError> {
        let info: ProtectInfo = self.get_json(&["meta", "info"]).await?;
        debug!(
            endpoint = "meta.info",
            application_version = %info.application_version,
            "Protect application identified"
        );
        Ok(info)
    }

    /// Complete application information from the official API.
    /// # Errors
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn info_record(&self) -> Result<serde_json::Value, ApiError> {
        self.get_json(&["meta", "info"]).await
    }

    /// Complete recorder information from the official API, which returns one object.
    /// # Errors
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn nvr_record(&self) -> Result<serde_json::Value, ApiError> {
        self.get_json(&["nvrs"]).await
    }

    /// Every camera the console knows about.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn cameras(&self) -> Result<Vec<ProtectCamera>, ApiError> {
        self.cameras_with_response()
            .await
            .map(|(cameras, _)| cameras)
    }

    /// Read cameras with the accepted response for inventory reconciliation.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn cameras_with_response(&self) -> Result<(Vec<ProtectCamera>, Vec<u8>), ApiError> {
        self.get_json_validated_with_response(&["cameras"], |cameras: &Vec<ProtectCamera>| {
            let mut ids = std::collections::BTreeSet::new();
            for camera in cameras {
                validate_model_key("cameras", &camera.model_key, "camera")?;
                validate_identifier("cameras", &camera.id)?;
                if !ids.insert(&camera.id) {
                    return Err(ApiError::SchemaMismatch {
                        endpoint: "cameras",
                        path: BoundedMessage::new("duplicate id"),
                        response: None,
                    });
                }
            }
            Ok(())
        })
        .await
    }

    /// One camera by its console id.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn camera(&self, camera_id: &str) -> Result<ProtectCamera, ApiError> {
        self.get_json_validated(&["cameras", camera_id], |camera: &ProtectCamera| {
            validate_model_key("cameras.by_id", &camera.model_key, "camera")?;
            validate_identifier("cameras.by_id", &camera.id)
        })
        .await
    }

    /// Read one camera as both a validated model and the complete JSON record.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or bounded response fails.
    pub async fn camera_with_response(
        &self,
        camera_id: &str,
    ) -> Result<(ProtectCamera, Value), ApiError> {
        validate_identifier("cameras.by_id", camera_id)?;
        let (camera, bytes) = self
            .get_json_validated_with_response(&["cameras", camera_id], |camera: &ProtectCamera| {
                validate_model_key("cameras.by_id", &camera.model_key, "camera")?;
                validate_identifier("cameras.by_id", &camera.id)?;
                if camera.id != camera_id {
                    return Err(ApiError::SchemaMismatch {
                        endpoint: "cameras.by_id",
                        path: BoundedMessage::new("id"),
                        response: None,
                    });
                }
                Ok(())
            })
            .await?;
        let complete = decode_json("cameras.by_id", &bytes)?;
        Ok((camera, complete))
    }

    /// Read one complete camera record for a workflow that returns the
    /// controller's fields without narrowing them to the inventory model.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or bounded response fails.
    pub async fn camera_raw(&self, camera_id: &str) -> Result<Value, ApiError> {
        validate_identifier("cameras.by_id", camera_id)?;
        self.get_json_validated(&["cameras", camera_id], |camera: &Value| {
            validate_resource_record("cameras.by_id", camera, Some(camera_id))
        })
        .await
    }

    /// Permanently disable one camera microphone with a single POST. The
    /// accepted controller body is retained in full within the transport bound.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for an invalid id or an upstream failure.
    pub async fn camera_disable_mic(
        &self,
        camera_id: &str,
    ) -> Result<ProtectActionResponse, ApiError> {
        validate_identifier("cameras.microphone.disable", camera_id)?;
        let response = self
            .send(
                self.request(
                    Method::POST,
                    &["cameras", camera_id, "disable-mic-permanently"],
                )?,
                "cameras.microphone.disable",
            )
            .await?;
        let status = response.status().as_u16();
        let body = http::read_body(response).await.inspect_err(|error| {
            log_response_rejection("cameras.microphone.disable", status, error);
        })?;
        Ok(ProtectActionResponse { status, body })
    }

    /// List all animation assets from Protect's fixed device-file family.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for an upstream or bounded-response failure.
    pub async fn animation_assets(&self) -> Result<Vec<Value>, ApiError> {
        self.get_json(&["files", "animations"]).await
    }

    /// Upload one animation asset as a multipart file without retrying an
    /// ambiguous POST. The controller's complete JSON result is retained.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for an invalid media type or upstream failure.
    pub async fn animation_asset_upload(
        &self,
        file_name: &str,
        mime_type: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, ApiError> {
        let part = multipart::Part::bytes(bytes)
            .file_name(file_name.to_owned())
            .mime_str(mime_type)
            .map_err(|error| ApiError::Config(error.to_string()))?;
        let form = multipart::Form::new().part("file", part);
        let request = self
            .request(Method::POST, &["files", "animations"])?
            .multipart(form);
        self.send_json_once(request, "protect.assets.upload").await
    }

    /// Read one documented non-camera device family without discarding fields
    /// that differ across Protect models or application releases.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn devices(&self, family: ProtectDeviceFamily) -> Result<Vec<Value>, ApiError> {
        self.get_json_validated(&[family.path()], |devices: &Vec<Value>| {
            for device in devices {
                validate_resource_record("protect.devices", device, None)?;
            }
            Ok(())
        })
        .await
    }

    /// Read a specific non-camera device and retain all controller fields.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn device(
        &self,
        family: ProtectDeviceFamily,
        device_id: &str,
    ) -> Result<Value, ApiError> {
        validate_identifier("protect.devices.by_id", device_id)?;
        self.get_json_validated(&[family.path(), device_id], |device: &Value| {
            validate_resource_record("protect.devices.by_id", device, Some(device_id))
        })
        .await
    }

    /// Patch documented settings for one non-camera device exactly once.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid identifiers, transport failure,
    /// controller rejection, or a response beyond the transport byte budget.
    pub async fn device_settings_patch(
        &self,
        family: ProtectDeviceFamily,
        device_id: &str,
        changes: &Value,
    ) -> Result<ProtectActionResponse, ApiError> {
        validate_identifier("protect.devices.settings.update", device_id)?;
        let response = self
            .send(
                self.request(Method::PATCH, &[family.path(), device_id])?
                    .json(changes),
                "protect.devices.settings.update",
            )
            .await?;
        let status = response.status().as_u16();
        let body = http::read_body(response).await.inspect_err(|error| {
            log_response_rejection("protect.devices.settings.update", status, error);
        })?;
        Ok(ProtectActionResponse { status, body })
    }

    /// Invoke one documented device action exactly once.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid identifiers, transport failure,
    /// controller rejection, or a response beyond the transport byte budget.
    pub async fn device_action(
        &self,
        device_id: &str,
        route: ProtectDeviceActionRoute<'_>,
        body: Option<&Value>,
    ) -> Result<ProtectActionResponse, ApiError> {
        validate_identifier("protect.devices.action", device_id)?;
        let (segments, endpoint): (Vec<&str>, &'static str) = match route {
            ProtectDeviceActionRoute::SirenPlay => {
                (vec!["sirens", device_id, "play"], "protect.sirens.play")
            }
            ProtectDeviceActionRoute::SirenStop => {
                (vec!["sirens", device_id, "stop"], "protect.sirens.stop")
            }
            ProtectDeviceActionRoute::SirenTestSound => (
                vec!["sirens", device_id, "test-sound"],
                "protect.sirens.test_sound",
            ),
            ProtectDeviceActionRoute::RelayActivate { output_id } => {
                validate_identifier("protect.relays.activate", output_id)?;
                (
                    vec!["relays", device_id, "outputs", output_id, "activate"],
                    "protect.relays.activate",
                )
            }
            ProtectDeviceActionRoute::SpeakerTestSound => (
                vec!["speakers", device_id, "test-sound"],
                "protect.speakers.test_sound",
            ),
            ProtectDeviceActionRoute::AlarmHubTrigger { output_id } => {
                validate_identifier("protect.alarm_hubs.trigger", output_id)?;
                (
                    vec!["alarm-hubs", device_id, "outputs", output_id, "trigger"],
                    "protect.alarm_hubs.trigger",
                )
            }
        };
        let mut request = self.request(Method::POST, &segments)?;
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = self.send(request, endpoint).await?;
        let status = response.status().as_u16();
        let body = http::read_body(response)
            .await
            .inspect_err(|error| log_response_rejection(endpoint, status, error))?;
        Ok(ProtectActionResponse { status, body })
    }

    /// Read every arm-profile record without discarding controller fields.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn arm_profiles(&self) -> Result<Vec<Value>, ApiError> {
        self.get_json(&["arm-profiles"]).await
    }

    /// Invoke one documented arm-profile or alarm operation exactly once.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid identifiers, transport failure,
    /// controller rejection, or a response beyond the transport byte budget.
    pub async fn arm_operation(
        &self,
        route: ProtectArmRoute<'_>,
        body: Option<&Value>,
    ) -> Result<ProtectActionResponse, ApiError> {
        let (method, segments, endpoint): (Method, Vec<&str>, &'static str) = match route {
            ProtectArmRoute::Create => (Method::POST, vec!["arm-profiles"], "protect.arm.create"),
            ProtectArmRoute::Update { profile_id } => {
                validate_identifier("protect.arm.update", profile_id)?;
                (
                    Method::PATCH,
                    vec!["arm-profiles", profile_id],
                    "protect.arm.update",
                )
            }
            ProtectArmRoute::Delete { profile_id } => {
                validate_identifier("protect.arm.delete", profile_id)?;
                (
                    Method::DELETE,
                    vec!["arm-profiles", profile_id],
                    "protect.arm.delete",
                )
            }
            ProtectArmRoute::Select => (
                Method::PATCH,
                vec!["arm-profiles", "settings"],
                "protect.arm.select",
            ),
            ProtectArmRoute::Enable => (
                Method::POST,
                vec!["arm-profiles", "enable"],
                "protect.arm.enable",
            ),
            ProtectArmRoute::Disable => (
                Method::POST,
                vec!["arm-profiles", "disable"],
                "protect.arm.disable",
            ),
            ProtectArmRoute::Webhook { trigger_id } => {
                validate_identifier("protect.arm.webhook", trigger_id)?;
                (
                    Method::POST,
                    vec!["alarm-manager", "webhook", trigger_id],
                    "protect.arm.webhook",
                )
            }
        };
        let mut request = self.request(method, &segments)?;
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = self.send(request, endpoint).await?;
        let status = response.status().as_u16();
        let body = http::read_body(response)
            .await
            .inspect_err(|error| log_response_rejection(endpoint, status, error))?;
        Ok(ProtectActionResponse { status, body })
    }

    /// Read complete records from one documented Protect user family.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn users(&self, family: ProtectUserFamily) -> Result<Vec<Value>, ApiError> {
        self.get_json_validated(&[family.path()], |users: &Vec<Value>| {
            for user in users {
                validate_resource_record("protect.users", user, None)?;
            }
            Ok(())
        })
        .await
    }

    /// Read one Protect user record without discarding controller fields.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn user(&self, family: ProtectUserFamily, user_id: &str) -> Result<Value, ApiError> {
        validate_identifier("protect.users.by_id", user_id)?;
        self.get_json_validated(&[family.path(), user_id], |user: &Value| {
            validate_resource_record("protect.users.by_id", user, Some(user_id))
        })
        .await
    }

    /// Submit one camera POS transaction without retrying an ambiguous write.
    /// The caller validates and constructs the documented request before use.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] with the controller response when the request
    /// fails or the accepted result does not contain its documented fields.
    pub async fn camera_pos_transaction(
        &self,
        camera_id: &str,
        transaction: &Value,
    ) -> Result<Value, ApiError> {
        validate_identifier("protect.pos.transactions", camera_id)?;
        let request = self
            .request(Method::POST, &["pos", "cameras", camera_id, "transactions"])?
            .json(transaction);
        let (result, bytes): (Value, Vec<u8>) = self
            .send_json_once_with_response(request, "protect.pos.transactions")
            .await?;
        if result.get("created").and_then(Value::as_bool).is_none() {
            return Err(ApiError::SchemaMismatch {
                endpoint: "protect.pos.transactions",
                path: BoundedMessage::new("created"),
                response: None,
            }
            .with_controller_response(&bytes));
        }
        if result
            .get("eventId")
            .is_some_and(|value| !value.is_string())
        {
            return Err(ApiError::SchemaMismatch {
                endpoint: "protect.pos.transactions",
                path: BoundedMessage::new("eventId"),
                response: None,
            }
            .with_controller_response(&bytes));
        }
        Ok(result)
    }

    /// Read complete Protect viewer device records.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, or accepted response failures.
    pub async fn viewers(&self) -> Result<Vec<Value>, ApiError> {
        self.get_json_validated(&["viewers"], |viewers: &Vec<Value>| {
            for viewer in viewers {
                validate_resource_record("protect.viewers", viewer, None)?;
            }
            Ok(())
        })
        .await
    }

    /// Read one complete Protect viewer device record by id.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, or accepted response failures.
    pub async fn viewer(&self, viewer_id: &str) -> Result<Value, ApiError> {
        validate_identifier("protect.viewers.by_id", viewer_id)?;
        self.get_json_validated(&["viewers", viewer_id], |viewer: &Value| {
            validate_resource_record("protect.viewers.by_id", viewer, Some(viewer_id))
        })
        .await
    }

    /// Patch one viewer's documented settings once and return its complete response.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, or JSON decoding failures.
    pub async fn viewer_settings_patch(
        &self,
        viewer_id: &str,
        changes: &Value,
    ) -> Result<Value, ApiError> {
        validate_identifier("protect.viewers.patch", viewer_id)?;
        let request = self
            .request(Method::PATCH, &["viewers", viewer_id])?
            .json(changes);
        self.send_json_once(request, "protect.viewers.patch").await
    }

    /// Read complete Protect live-view configuration records.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, or accepted response failures.
    pub async fn liveviews(&self) -> Result<Vec<Value>, ApiError> {
        self.get_json_validated(&["liveviews"], |liveviews: &Vec<Value>| {
            for liveview in liveviews {
                validate_resource_record("protect.liveviews", liveview, None)?;
            }
            Ok(())
        })
        .await
    }

    /// Read one complete Protect live-view configuration record by id.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, or accepted response failures.
    pub async fn liveview(&self, liveview_id: &str) -> Result<Value, ApiError> {
        validate_identifier("protect.liveviews.by_id", liveview_id)?;
        self.get_json_validated(&["liveviews", liveview_id], |liveview: &Value| {
            validate_resource_record("protect.liveviews.by_id", liveview, Some(liveview_id))
        })
        .await
    }

    /// Create one live view and return the complete accepted controller result.
    /// The POST is never retried after an ambiguous transport result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, or response decoding failures.
    pub async fn liveview_create(&self, configuration: &Value) -> Result<Value, ApiError> {
        let request = self
            .request(Method::POST, &["liveviews"])?
            .json(configuration);
        self.send_json_once(request, "protect.liveviews.create")
            .await
    }

    /// Patch one live view and return the complete accepted controller result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, or JSON decoding failures.
    pub async fn liveview_patch(
        &self,
        liveview_id: &str,
        changes: &Value,
    ) -> Result<Value, ApiError> {
        validate_identifier("protect.liveviews.patch", liveview_id)?;
        let request = self
            .request(Method::PATCH, &["liveviews", liveview_id])?
            .json(changes);
        self.send_json_once(request, "protect.liveviews.patch")
            .await
    }

    /// Patch one camera's documented settings once. The caller reads back
    /// the camera to check which fields the console persisted.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the controller rejects or cannot decode
    /// the action response.
    pub async fn camera_settings_patch(
        &self,
        camera_id: &str,
        patch: &ProtectCameraSettingsPatch,
    ) -> Result<ProtectCamera, ApiError> {
        self.camera_settings_patch_with_response(camera_id, patch)
            .await
            .map(|(camera, _)| camera)
    }

    /// Patch one camera and retain its complete accepted JSON record.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the controller rejects or cannot decode
    /// the action response.
    pub async fn camera_settings_patch_with_response(
        &self,
        camera_id: &str,
        patch: &ProtectCameraSettingsPatch,
    ) -> Result<(ProtectCamera, Value), ApiError> {
        validate_identifier("cameras.settings.update", camera_id)?;
        let request = self
            .request(Method::PATCH, &["cameras", camera_id])?
            .json(patch);
        let (camera, bytes): (ProtectCamera, Vec<u8>) = self
            .send_json_once_with_response(request, "cameras.settings.update")
            .await?;
        validate_model_key("cameras.settings.update", &camera.model_key, "camera")
            .map_err(|error| error.with_controller_response(&bytes))?;
        if camera.id != camera_id {
            return Err(ApiError::SchemaMismatch {
                endpoint: "cameras.settings.update",
                path: BoundedMessage::new("id"),
                response: None,
            }
            .with_controller_response(&bytes));
        }
        let complete = decode_json("cameras.settings.update", &bytes)?;
        Ok((camera, complete))
    }

    /// Execute one PTZ action and return the accepted status and complete
    /// bounded body. POST is never retried after an ambiguous result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid slots or a rejected request.
    pub async fn camera_ptz(
        &self,
        camera_id: &str,
        command: ProtectPtzCommand,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        validate_identifier("cameras.ptz", camera_id)?;
        let slot = match command {
            ProtectPtzCommand::GotoPreset(value) if value < -1 => {
                return Err(ApiError::Config(
                    "preset slot must be -1 or greater".to_owned(),
                ));
            }
            ProtectPtzCommand::StartPatrol(value) if value > 4 => {
                return Err(ApiError::Config("patrol slot must be 0-4".to_owned()));
            }
            ProtectPtzCommand::GotoPreset(value) => value.to_string(),
            ProtectPtzCommand::StartPatrol(value) => value.to_string(),
            ProtectPtzCommand::StopPatrol => String::new(),
        };
        let mut segments = vec!["cameras", camera_id, "ptz"];
        match command {
            ProtectPtzCommand::GotoPreset(_) => segments.extend(["goto", slot.as_str()]),
            ProtectPtzCommand::StartPatrol(_) => {
                segments.extend(["patrol", "start", slot.as_str()]);
            }
            ProtectPtzCommand::StopPatrol => segments.extend(["patrol", "stop"]),
        }
        let response = self
            .send(self.request(Method::POST, &segments)?, "cameras.ptz")
            .await?;
        let status = response.status().as_u16();
        let body = http::read_body(response).await?;
        Ok((status, body))
    }

    /// Get the existing RTSPS stream handles for one camera.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or bounded response fails.
    pub async fn camera_streams(&self, camera_id: &str) -> Result<ProtectStreamUrls, ApiError> {
        validate_identifier("cameras.streams", camera_id)?;
        self.get_json(&["cameras", camera_id, "rtsps-stream"]).await
    }

    /// Create RTSPS stream handles for selected camera qualities. This write
    /// is never retried after an ambiguous transport result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid qualities or an upstream failure.
    pub async fn camera_streams_create(
        &self,
        camera_id: &str,
        qualities: &[ProtectStreamQuality],
    ) -> Result<(ProtectStreamUrls, u16, Vec<u8>), ApiError> {
        validate_identifier("cameras.streams.create", camera_id)?;
        validate_stream_qualities(qualities)?;
        let request = self
            .request(Method::POST, &["cameras", camera_id, "rtsps-stream"])?
            .json(&serde_json::json!({"qualities": qualities}));
        self.send_json_once_with_status_response(request, "cameras.streams.create")
            .await
    }

    /// Remove RTSPS stream handles for selected camera qualities. The accepted
    /// status and complete bounded body are returned. This write is never
    /// retried after an ambiguous transport result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for invalid qualities or an upstream failure.
    pub async fn camera_streams_delete(
        &self,
        camera_id: &str,
        qualities: &[ProtectStreamQuality],
    ) -> Result<(u16, Vec<u8>), ApiError> {
        validate_identifier("cameras.streams.delete", camera_id)?;
        validate_stream_qualities(qualities)?;
        let query: Vec<(&str, String)> = qualities
            .iter()
            .map(|quality| ("qualities", quality.as_str().to_owned()))
            .collect();
        let request = self.request_with_query(
            Method::DELETE,
            &["cameras", camera_id, "rtsps-stream"],
            &query,
        )?;
        let response = self.send(request, "cameras.streams.delete").await?;
        let status = response.status().as_u16();
        let body = http::read_body(response).await?;
        Ok((status, body))
    }

    /// Create a talkback session and return its audio parameters and handle.
    /// This write is never retried after an ambiguous transport result.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or bounded response fails.
    pub async fn camera_talkback_session(
        &self,
        camera_id: &str,
    ) -> Result<(ProtectTalkbackSession, u16, Vec<u8>), ApiError> {
        validate_identifier("cameras.talkback", camera_id)?;
        let request = self.request(Method::POST, &["cameras", camera_id, "talkback-session"])?;
        self.send_json_once_with_status_response(request, "cameras.talkback")
            .await
    }

    /// A bounded JPEG snapshot from the official camera endpoint.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for transport, status, format, or size failures.
    pub async fn camera_snapshot(
        &self,
        camera_id: &str,
        channel: &str,
        high_quality: bool,
    ) -> Result<Vec<u8>, ApiError> {
        let mut segments = PREFIX.to_vec();
        segments.extend(["cameras", camera_id, "snapshot"]);
        let url = http::build_url(
            &self.base,
            &segments,
            &[
                ("channel", channel.to_owned()),
                ("highQuality", high_quality.to_string()),
            ],
        )?;
        let request = self
            .http
            .get(url)
            .header("X-API-Key", self.api_key.as_str())
            .header(header::ACCEPT, "image/jpeg");
        let response = self.send(request, "cameras.snapshot").await?;
        read_jpeg(response).await
    }

    /// The recorder this console runs. The official endpoint returns one
    /// object, not a collection.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn nvr(&self) -> Result<ProtectNvr, ApiError> {
        self.nvr_with_response().await.map(|(nvr, _)| nvr)
    }

    /// Read the recorder with its accepted response for inventory reconciliation.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the request or decoding fails.
    pub async fn nvr_with_response(&self) -> Result<(ProtectNvr, Vec<u8>), ApiError> {
        self.get_json_validated_with_response(&["nvrs"], |nvr: &ProtectNvr| {
            validate_model_key("nvrs", &nvr.model_key, "nvr")?;
            validate_identifier("nvrs", &nvr.id)
        })
        .await
    }

    /// Whether this console offers the integration API, and at what version.
    ///
    /// A `404` is the console answering that nothing lives at this path, which
    /// is a capability answer rather than a failure. Every other error is a
    /// real failure and propagates: a console that is unreachable, or that
    /// rejects the credential, must not be reported as one without cameras.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] when the probe fails for any reason other than
    /// the API being absent.
    pub async fn availability(&self) -> Result<ProtectAvailability, ApiError> {
        match self.info().await {
            Ok(info) => Ok(ProtectAvailability::Available {
                application_version: info.application_version,
            }),
            Err(ApiError::Status {
                status: 404,
                message,
            }) => Ok(ProtectAvailability::Unsupported {
                status: 404,
                response: message,
            }),
            Err(error) => Err(error),
        }
    }

    /// GET with one bounded retry when the console rate limits and names an
    /// acceptable `Retry-After`.
    ///
    /// Every Protect read here is idempotent, so a short named delay is worth
    /// waiting out rather than handing the caller an error it can do nothing
    /// useful with. A longer delay is surfaced instead of slept through.
    async fn get_json<T: DeserializeOwned>(&self, segments: &[&str]) -> Result<T, ApiError> {
        self.get_json_validated(segments, |_| Ok(())).await
    }

    async fn get_json_validated<T, F>(&self, segments: &[&str], validate: F) -> Result<T, ApiError>
    where
        T: DeserializeOwned,
        F: FnOnce(&T) -> Result<(), ApiError>,
    {
        self.get_json_validated_with_response(segments, validate)
            .await
            .map(|(value, _)| value)
    }

    async fn get_json_validated_with_response<T, F>(
        &self,
        segments: &[&str],
        validate: F,
    ) -> Result<(T, Vec<u8>), ApiError>
    where
        T: DeserializeOwned,
        F: FnOnce(&T) -> Result<(), ApiError>,
    {
        let endpoint = endpoint_name(segments);
        let first = self
            .send(self.request(Method::GET, segments)?, endpoint)
            .await;
        let response = match first {
            Ok(response) => response,
            Err(ApiError::RateLimited {
                retry_after: Some(delay),
                ..
            }) if crate::http::retry_fits(delay, self.timeout) => {
                tokio::time::sleep(delay).await;
                self.send(self.request(Method::GET, segments)?, endpoint)
                    .await
                    .inspect_err(|error| log_request_error(endpoint, error))?
            }
            Err(error) => {
                log_request_error(endpoint, &error);
                return Err(error);
            }
        };
        let status = response.status().as_u16();
        let bytes = http::read_body(response)
            .await
            .inspect_err(|error| log_response_rejection(endpoint, status, error))?;
        debug!(
            endpoint,
            status,
            response_bytes = bytes.len(),
            "Protect response received"
        );
        let value = decode_json(endpoint, &bytes)
            .map_err(|error| error.with_http_status(status))
            .and_then(|value| {
                validate(&value).map_err(|error| error.with_controller_response(&bytes))?;
                Ok(value)
            })
            .inspect_err(|error| {
                log_decode_failure(endpoint, status, bytes.len(), error);
            })?;
        Ok((value, bytes))
    }

    async fn send_json_once<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        endpoint: &'static str,
    ) -> Result<T, ApiError> {
        self.send_json_once_with_response(request, endpoint)
            .await
            .map(|(value, _)| value)
    }

    async fn send_json_once_with_response<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        endpoint: &'static str,
    ) -> Result<(T, Vec<u8>), ApiError> {
        self.send_json_once_with_status_response(request, endpoint)
            .await
            .map(|(value, _, bytes)| (value, bytes))
    }

    async fn send_json_once_with_status_response<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        endpoint: &'static str,
    ) -> Result<(T, u16, Vec<u8>), ApiError> {
        let response = self.send(request, endpoint).await?;
        let status = response.status().as_u16();
        let bytes = http::read_body(response)
            .await
            .inspect_err(|error| log_response_rejection(endpoint, status, error))?;
        debug!(
            endpoint,
            status,
            response_bytes = bytes.len(),
            "Protect response received"
        );
        let value = decode_json(endpoint, &bytes)
            .map_err(|error| error.with_http_status(status))
            .inspect_err(|error| {
                log_decode_failure(endpoint, status, bytes.len(), error);
            })?;
        Ok((value, status, bytes))
    }

    fn request(&self, method: Method, segments: &[&str]) -> Result<RequestBuilder, ApiError> {
        self.request_with_query(method, segments, &[])
    }

    fn request_with_query(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<RequestBuilder, ApiError> {
        let mut all: Vec<&str> = PREFIX.to_vec();
        all.extend_from_slice(segments);
        let url = http::build_url(&self.base, &all, query)?;
        Ok(self
            .http
            .request(method, url)
            .header("X-API-Key", self.api_key.as_str())
            .header(reqwest::header::ACCEPT, "application/json"))
    }

    async fn send(
        &self,
        request: RequestBuilder,
        endpoint: &'static str,
    ) -> Result<Response, ApiError> {
        let response = http::send(request).await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            warn!(
                endpoint,
                status = 429,
                error_kind = "rate_limited",
                "Protect request failed"
            );
            return Err(http::rate_limited(response).await?);
        }
        let status_code = status.as_u16();
        let bytes = http::read_body(response)
            .await
            .inspect_err(|error| log_response_rejection(endpoint, status_code, error))?;
        warn!(
            endpoint,
            status = status_code,
            response_bytes = bytes.len(),
            error_kind = "http_status",
            "Protect request failed"
        );
        Err(ApiError::Status {
            status: status_code,
            message: BoundedMessage::from_controller_bytes(&bytes),
        })
    }
}

/// Accept a bounded JPEG and retain textual controller detail when it sends
/// another media type instead of an image.
pub(crate) async fn read_jpeg(response: Response) -> Result<Vec<u8>, ApiError> {
    let jpeg = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("image/jpeg"))
        });
    let bytes = http::read_body(response).await?;
    if !jpeg {
        return if bytes.is_empty() {
            Err(ApiError::Decode(BoundedMessage::new(
                "image response was not a JPEG",
            )))
        } else {
            Err(ApiError::DecodeResponse {
                response: BoundedMessage::from_controller_bytes(&bytes),
                diagnostic: BoundedMessage::new("image response was not a JPEG"),
            })
        };
    }
    Ok(bytes)
}

fn endpoint_name(segments: &[&str]) -> &'static str {
    match segments {
        ["meta", "info"] => "meta.info",
        ["cameras"] => "cameras",
        ["cameras", _] => "cameras.by_id",
        ["nvrs"] => "nvrs",
        [path] if is_device_path(path) => "protect.devices",
        [path, _] if is_device_path(path) => "protect.devices.by_id",
        ["users" | "ulp-users"] => "protect.users",
        ["users" | "ulp-users", _] => "protect.users.by_id",
        ["pos", "cameras", _, "transactions"] => "protect.pos.transactions",
        ["viewers"] => "protect.viewers",
        ["viewers", _] => "protect.viewers.by_id",
        ["liveviews"] => "protect.liveviews",
        ["liveviews", _] => "protect.liveviews.by_id",
        _ => "protect.integration",
    }
}

fn is_device_path(path: &str) -> bool {
    matches!(
        path,
        "lights"
            | "sensors"
            | "chimes"
            | "sirens"
            | "fobs"
            | "relays"
            | "speakers"
            | "bridges"
            | "link-stations"
            | "alarm-hubs"
    )
}

pub(crate) fn decode_json<T: DeserializeOwned>(
    endpoint: &'static str,
    bytes: &[u8],
) -> Result<T, ApiError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let decoded = serde_path_to_error::deserialize(&mut deserializer).map_err(|error| {
        let path = error.path().to_string();
        let inner = error.inner();
        match inner.classify() {
            Category::Syntax | Category::Eof => ApiError::InvalidJson {
                endpoint,
                reason: inner.to_string(),
                response: Some(BoundedMessage::from_controller_bytes(bytes)),
            },
            Category::Data | Category::Io => ApiError::SchemaMismatch {
                endpoint,
                path: BoundedMessage::new(&format!("{path}: {inner}")),
                response: Some(BoundedMessage::from_controller_bytes(bytes)),
            },
        }
    })?;
    deserializer.end().map_err(|error| ApiError::InvalidJson {
        endpoint,
        reason: error.to_string(),
        response: Some(BoundedMessage::from_controller_bytes(bytes)),
    })?;
    Ok(decoded)
}

fn validate_model_key(
    endpoint: &'static str,
    actual: &str,
    expected: &str,
) -> Result<(), ApiError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ApiError::SchemaMismatch {
            endpoint,
            path: BoundedMessage::new("modelKey"),
            response: None,
        })
    }
}

fn validate_identifier(endpoint: &'static str, id: &str) -> Result<(), ApiError> {
    if id.is_empty() {
        Err(ApiError::SchemaMismatch {
            endpoint,
            path: BoundedMessage::new("id"),
            response: None,
        })
    } else {
        Ok(())
    }
}

fn validate_resource_record(
    endpoint: &'static str,
    record: &Value,
    requested_id: Option<&str>,
) -> Result<(), ApiError> {
    let id = record
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::SchemaMismatch {
            endpoint,
            path: BoundedMessage::new("id"),
            response: None,
        })?;
    validate_identifier(endpoint, id)?;
    if requested_id.is_some_and(|requested| id != requested) {
        return Err(ApiError::SchemaMismatch {
            endpoint,
            path: BoundedMessage::new("id"),
            response: None,
        });
    }
    Ok(())
}

fn validate_stream_qualities(qualities: &[ProtectStreamQuality]) -> Result<(), ApiError> {
    if qualities.is_empty() || qualities.len() > 4 {
        return Err(ApiError::Config(
            "select one to four stream qualities".to_owned(),
        ));
    }
    let mut seen = [false; 4];
    for quality in qualities {
        let index = match quality {
            ProtectStreamQuality::High => 0,
            ProtectStreamQuality::Medium => 1,
            ProtectStreamQuality::Low => 2,
            ProtectStreamQuality::Package => 3,
        };
        if seen[index] {
            return Err(ApiError::Config(
                "stream qualities must be distinct".to_owned(),
            ));
        }
        seen[index] = true;
    }
    Ok(())
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

fn log_request_error(endpoint: &'static str, error: &ApiError) {
    match error {
        ApiError::Status { .. } | ApiError::RateLimited { .. } => {}
        _ => warn!(
            endpoint,
            error_kind = error_kind(error),
            error = %error,
            "Protect request failed"
        ),
    }
}

fn log_response_rejection(endpoint: &'static str, status: u16, error: &ApiError) {
    warn!(
        endpoint,
        status,
        error_kind = error_kind(error),
        error = %error,
        "Protect response rejected"
    );
}

fn error_kind(error: &ApiError) -> &'static str {
    match error {
        ApiError::InvalidJson { .. } => "invalid_json",
        ApiError::SchemaMismatch { .. } => "schema_mismatch",
        _ => "upstream_failure",
    }
}

pub(crate) fn log_decode_failure(
    endpoint: &'static str,
    status: u16,
    response_bytes: usize,
    error: &ApiError,
) {
    warn!(
        endpoint,
        status,
        response_bytes,
        error_kind = error_kind(error),
        error = %error,
        "Protect response decoding failed"
    );
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber, subscriber::with_default};

    use super::{ProtectCamera, decode_json, log_decode_failure};

    #[derive(Default)]
    struct CapturedFields(Arc<Mutex<Vec<(String, String)>>>);

    impl Visit for CapturedFields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0
                .lock()
                .expect("fields lock")
                .push((field.name().to_owned(), format!("{value:?}")));
        }

        fn record_u64(&mut self, field: &Field, value: u64) {
            self.0
                .lock()
                .expect("fields lock")
                .push((field.name().to_owned(), value.to_string()));
        }
    }

    #[derive(Clone)]
    struct CaptureSubscriber(Arc<Mutex<Vec<(String, String)>>>);

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            event.record(&mut CapturedFields(Arc::clone(&self.0)));
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}
    }

    #[test]
    fn schema_failure_log_names_the_field_the_cause_and_the_response() {
        let fields = Arc::new(Mutex::new(Vec::new()));
        let subscriber = CaptureSubscriber(Arc::clone(&fields));
        let error = decode_json::<Vec<ProtectCamera>>(
            "cameras",
            br#"[{"id":"cam-sensitive","modelKey":"camera","name":"Porch","state":987654321}]"#,
        )
        .expect_err("wrong-typed state");

        with_default(subscriber, || {
            log_decode_failure("cameras", 200, 123, &error);
        });

        let rendered = format!("{:?}", fields.lock().expect("fields lock"));
        assert!(rendered.contains("[0].state"));
        assert!(rendered.contains("response_bytes"));
        assert!(rendered.contains("123"));
        assert!(rendered.contains("expected a string"));
        assert!(rendered.contains("cam-sensitive"));
    }
}
