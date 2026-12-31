//! Strongly typed serde structs and enums for Vitrine RMM Wire Protocol v3.
//!
//! Field names match `backend/src/services/agent/socketHub.ts`,
//! `backend/src/services/agent/checkinProcessor.ts`,
//! `backend/src/services/media/mediaHub.ts`,
//! `backend/src/services/consent/index.ts`, and
//! `backend/src/routes/v3Routes.ts`.
//!
//! Strictly supports only `h264`, `vp9`, and `av1` video codecs (plus `jpeg`
//! for VMF1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Wire Protocol version advertised in `hello`, `welcome`, and `checkin`.
pub const PROTOCOL_VERSION: u32 = 3;

/// Database/protocol application schema version kept in lockstep with backend.
pub const APP_SCHEMA_VERSION: u32 = 24;

/// Strictly allowed video codecs for Wire Protocol v3 (`h264`, `vp9`, `av1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodec {
    H264,
    Vp9,
    Av1,
}

/// Strictly allowed media stream codecs (`jpeg`, `h264`, `vp9`, `av1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaStreamCodec {
    Jpeg,
    H264,
    Vp9,
    Av1,
}

/// Entry in `videoEncoders` / `videoDecoders` reported in `hello` and `checkin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoCodecEntry {
    pub codec: VideoCodec,
    pub hw: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

/// Agent -> Server `hello` handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tray_version: Option<String>,
    pub protocol_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub video_encoders: Vec<VideoCodecEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub video_decoders: Vec<VideoCodecEntry>,
}

/// Server -> Agent `welcome` handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WelcomeMessage {
    pub device_id: String,
    pub server_version: String,
    pub protocol_version: u32,
    #[serde(default)]
    pub supported_protocol_versions: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_supported_agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_sec: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAlert {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    pub event_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_created: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpNeighbor {
    pub ip: String,
    pub mac: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledSoftwareEntry {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_uninstall_string: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silent_uninstall_supported: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_patchable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsReleaseInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
}

/// Full telemetry check-in payload matching `AgentCheckinPayload` in `checkinProcessor.ts`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckinPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_used_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_usage: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_total_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_usage: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edr_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub av_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitlocker_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitlocker_encrypted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitlocker_recovery_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged_in_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_login_screen: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_elevated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uac_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm_enrolled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_log_alerts: Option<Vec<EventLogAlert>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_pending: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_reasons: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_product_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_details: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub av_products: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oem_drivers: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_rx_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_tx_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_details: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_encoders: Option<Vec<VideoCodecEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_decoders: Option<Vec<VideoCodecEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tray_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ota_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ota_rollback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arp_neighbors: Option<Vec<ArpNeighbor>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_software: Option<Vec<InstalledSoftwareEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_release: Option<OsReleaseInfo>,
}

/// OTA update advertisement included in `CheckinAck`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtaUpdateAnnouncement {
    pub available: bool,
    pub target_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Dispatched agent task descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentTask {
    pub id: String,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_type: Option<String>,
    #[serde(default)]
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<String>,
}

impl AgentTask {
    #[must_use]
    pub fn effective_type(&self) -> &str {
        self.task_type
            .as_deref()
            .or(self.r#type.as_deref())
            .unwrap_or("")
    }
}

/// Server -> Agent `task` push wrapper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskMessage {
    pub task: AgentTask,
}

/// Agent -> Server `task_result` payload (WSS and HTTP `/api/agent/tasks/:id/result`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskResultMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Server -> Agent `checkin_ack` (and HTTP `POST /api/agent/checkin` response).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckinAck {
    pub success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(default)]
    pub supported_protocol_versions: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tray_config: Option<Value>,
    #[serde(default)]
    pub tasks: Vec<AgentTask>,
    #[serde(default)]
    pub unread_chats: Vec<ChatMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ota_update: Option<OtaUpdateAnnouncement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_signing_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_offboard: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Server -> Agent `rpc_exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcExecRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
}

impl RpcExecRequest {
    #[must_use]
    pub fn effective_req_id(&self) -> &str {
        self.req_id
            .as_deref()
            .or(self.request_id.as_deref())
            .unwrap_or("")
    }
}

/// Agent -> Server `rpc_response`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcResponseMessage {
    pub req_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

/// Chat attachment metadata matching `ChatAttachmentMeta` in `socketHub.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatAttachmentMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Bidirectional `chat` message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub sender: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<ChatAttachmentMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatAckMessage {
    pub success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Bidirectional `chat_typing` / `typing_*` state message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatTypingMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_typing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Agent -> Server `chat_typing_preview` live preview payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatTypingPreviewMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub sender: String,
    pub text: String,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts: Option<u64>,
}

/// Alias for local/IPC typing indicator state (`typing_*`).
pub type TypingPreviewState = ChatTypingPreviewMessage;

/// Interactive banner notice / reboot prompt task payload (`v3Routes.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BannerNoticePayload {
    pub notice_id: String,
    pub banner_type: String,
    pub title: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_url_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_url_target: Option<String>,
    #[serde(default)]
    pub allow_acknowledge: bool,
    #[serde(default)]
    pub allow_dismiss: bool,
    #[serde(default)]
    pub allow_snooze: bool,
    #[serde(default)]
    pub snooze_intervals_min: Vec<u32>,
    #[serde(default)]
    pub allow_reboot_now: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub countdown_sec: Option<u32>,
}

/// Endpoint banner response sent to `POST /api/agent/banner-ack` (`banner_*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BannerAckPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub notice_id: String,
    pub banner_type: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snooze_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged_by: Option<String>,
}

/// Server -> Agent `remote_consent_prompt` (`consent/index.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteConsentPromptMessage {
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technician: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_when_locked: Option<bool>,
}

/// Server -> Agent `remote_consent_dismiss`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteConsentDismissMessage {
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Agent -> Server `consent_response`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentResponseMessage {
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responded_by: Option<String>,
}

/// Server -> Agent `media_start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaStartMessage {
    pub session_id: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<MediaStreamCodec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_remote_cursor: Option<bool>,
}

/// Server -> Agent `media_stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaStopMessage {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Server -> Agent `media_input`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaInputMessage {
    pub session_id: String,
    pub event: String,
    #[serde(default)]
    pub x: f64,
    #[serde(default)]
    pub y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_y: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default)]
    pub ctrl: bool,
    #[serde(default)]
    pub shift: bool,
    #[serde(default)]
    pub alt: bool,
    #[serde(default)]
    pub meta: bool,
}

/// Server -> Agent `media_clipboard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaClipboardMessage {
    pub session_id: String,
    pub text: String,
}

/// Agent -> Server JSON fallback `media_frame`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaFrameMessage {
    pub session_id: String,
    pub width: u16,
    pub height: u16,
    pub jpeg_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GhostWindowInfo {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimized: Option<bool>,
}

/// Agent -> Server `media_status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaStatusMessage {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghost_desktop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<Vec<GhostWindowInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub displays: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_monitor_index: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetQualityMessage {
    pub session_id: String,
    pub fps: u32,
    pub max_width: u32,
    pub quality: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetCodecMessage {
    pub session_id: String,
    pub codec: MediaStreamCodec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestKeyframeMessage {
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectMonitorMessage {
    pub session_id: String,
    pub monitor_index: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetCursorOptionsMessage {
    pub session_id: String,
    pub show_remote_cursor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HoldThemePayload {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play_audio: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_video: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_brand_logo: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_message_overlay: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand_logo_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetPrivacyModeMessage {
    pub session_id: String,
    pub block_input: bool,
    pub blank_screen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_theme: Option<HoldThemePayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendSasMessage {
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendComboMessage {
    pub session_id: String,
    pub combo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GhostLaunchMessage {
    pub session_id: String,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GhostWindowActionMessage {
    pub session_id: String,
    pub window_id: String,
}

/// Server -> Agent `pty_open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyOpenMessage {
    pub pty_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    pub cols: u16,
    pub rows: u16,
}

/// Agent -> Server `pty_ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyReadyMessage {
    pub pty_id: String,
    pub protocol: String,
}

/// Server -> Agent `pty_input`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyInputMessage {
    pub pty_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// Agent -> Server `pty_output`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyOutputMessage {
    pub pty_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// Server -> Agent `pty_resize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyResizeMessage {
    pub pty_id: String,
    pub cols: u16,
    pub rows: u16,
}

/// Server -> Agent `pty_close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyCloseMessage {
    pub pty_id: String,
}

/// Agent -> Server `pty_exit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyExitMessage {
    pub pty_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Native filesystem & VFT1 control messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeFileItem {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub is_directory: bool,
    pub modified: String,
    pub permissions: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsListResponse {
    pub req_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<NativeFileItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsOpRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub op: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsOpResponse {
    pub req_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stat: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtOpenWriteMessage {
    pub transfer_id: String,
    pub path: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtOpenReadMessage {
    pub transfer_id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_credits: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtAckMessage {
    pub transfer_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtCreditMessage {
    pub transfer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtMetaMessage {
    pub transfer_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtFinishMessage {
    pub transfer_id: String,
    pub total_bytes: u64,
    pub total_chunks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtCompleteMessage {
    pub transfer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_written: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtCancelMessage {
    pub transfer_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtErrorMessage {
    pub transfer_id: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingPongMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayConfigMessage {
    pub tray_config: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Wrapper for WSS `telemetry` / `checkin` envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryEnvelope {
    pub payload: CheckinPayload,
}

/// Tagged Agent -> Server JSON messages over WSS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AgentToServerMessage {
    #[serde(rename = "hello")]
    Hello(HelloMessage),
    #[serde(rename = "telemetry")]
    Telemetry(Box<TelemetryEnvelope>),
    #[serde(rename = "checkin")]
    Checkin(Box<CheckinPayload>),
    #[serde(rename = "task_result")]
    TaskResult(TaskResultMessage),
    #[serde(rename = "rpc_response")]
    RpcResponse(RpcResponseMessage),
    #[serde(rename = "chat")]
    Chat(ChatMessage),
    #[serde(rename = "chat_typing")]
    ChatTyping(ChatTypingMessage),
    #[serde(rename = "chat_typing_preview")]
    ChatTypingPreview(ChatTypingPreviewMessage),
    #[serde(rename = "consent_response")]
    ConsentResponse(ConsentResponseMessage),
    #[serde(rename = "banner_ack")]
    BannerAck(BannerAckPayload),
    #[serde(rename = "media_frame")]
    MediaFrame(MediaFrameMessage),
    #[serde(rename = "media_status")]
    MediaStatus(MediaStatusMessage),
    #[serde(rename = "pty_ready")]
    PtyReady(PtyReadyMessage),
    #[serde(rename = "pty_output")]
    PtyOutput(PtyOutputMessage),
    #[serde(rename = "pty_exit")]
    PtyExit(PtyExitMessage),
    #[serde(rename = "fs_list_res")]
    FsListRes(FsListResponse),
    #[serde(rename = "fs_op_res")]
    FsOpRes(FsOpResponse),
    #[serde(rename = "ft_ack")]
    FtAck(FtAckMessage),
    #[serde(rename = "ft_credit")]
    FtCredit(FtCreditMessage),
    #[serde(rename = "ft_meta")]
    FtMeta(FtMetaMessage),
    #[serde(rename = "ft_complete")]
    FtComplete(FtCompleteMessage),
    #[serde(rename = "ft_error")]
    FtError(FtErrorMessage),
    #[serde(rename = "ping")]
    Ping(PingPongMessage),
    #[serde(rename = "pong")]
    Pong(PingPongMessage),
}

/// Tagged Server -> Agent JSON messages over WSS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerToAgentMessage {
    #[serde(rename = "welcome")]
    Welcome(WelcomeMessage),
    #[serde(rename = "checkin_ack")]
    CheckinAck(Box<CheckinAck>),
    #[serde(rename = "task")]
    Task(TaskMessage),
    #[serde(rename = "rpc_exec")]
    RpcExec(RpcExecRequest),
    #[serde(rename = "tray_config")]
    TrayConfig(TrayConfigMessage),
    #[serde(rename = "chat")]
    Chat(ChatMessage),
    #[serde(rename = "chat_ack")]
    ChatAck(ChatAckMessage),
    #[serde(rename = "chat_typing")]
    ChatTyping(ChatTypingMessage),
    #[serde(rename = "remote_consent_prompt")]
    RemoteConsentPrompt(RemoteConsentPromptMessage),
    #[serde(rename = "remote_consent_dismiss")]
    RemoteConsentDismiss(RemoteConsentDismissMessage),
    #[serde(rename = "banner_notice")]
    BannerNotice(BannerNoticePayload),
    #[serde(rename = "media_start")]
    MediaStart(MediaStartMessage),
    #[serde(rename = "media_stop")]
    MediaStop(MediaStopMessage),
    #[serde(rename = "media_input")]
    MediaInput(MediaInputMessage),
    #[serde(rename = "media_clipboard")]
    MediaClipboard(MediaClipboardMessage),
    #[serde(rename = "set_quality")]
    SetQuality(SetQualityMessage),
    #[serde(rename = "set_codec")]
    SetCodec(SetCodecMessage),
    #[serde(rename = "request_keyframe")]
    RequestKeyframe(RequestKeyframeMessage),
    #[serde(rename = "select_monitor")]
    SelectMonitor(SelectMonitorMessage),
    #[serde(rename = "set_cursor_options")]
    SetCursorOptions(SetCursorOptionsMessage),
    #[serde(rename = "set_privacy_mode")]
    SetPrivacyMode(SetPrivacyModeMessage),
    #[serde(rename = "send_sas")]
    SendSas(SendSasMessage),
    #[serde(rename = "send_combo")]
    SendCombo(SendComboMessage),
    #[serde(rename = "ghost_launch")]
    GhostLaunch(GhostLaunchMessage),
    #[serde(rename = "ghost_focus_window")]
    GhostFocusWindow(GhostWindowActionMessage),
    #[serde(rename = "ghost_close_window")]
    GhostCloseWindow(GhostWindowActionMessage),
    #[serde(rename = "pty_open")]
    PtyOpen(PtyOpenMessage),
    #[serde(rename = "pty_input")]
    PtyInput(PtyInputMessage),
    #[serde(rename = "pty_resize")]
    PtyResize(PtyResizeMessage),
    #[serde(rename = "pty_close")]
    PtyClose(PtyCloseMessage),
    #[serde(rename = "fs_list")]
    FsList(FsListRequest),
    #[serde(rename = "fs_op")]
    FsOp(FsOpRequest),
    #[serde(rename = "ft_open_write")]
    FtOpenWrite(FtOpenWriteMessage),
    #[serde(rename = "ft_open_read")]
    FtOpenRead(FtOpenReadMessage),
    #[serde(rename = "ft_credit")]
    FtCredit(FtCreditMessage),
    #[serde(rename = "ft_finish")]
    FtFinish(FtFinishMessage),
    #[serde(rename = "ft_cancel")]
    FtCancel(FtCancelMessage),
    #[serde(rename = "ping")]
    Ping(PingPongMessage),
    #[serde(rename = "pong")]
    Pong(PingPongMessage),
    #[serde(rename = "error")]
    Error(ErrorMessage),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_roundtrip_and_strict_video_codecs() {
        let msg = AgentToServerMessage::Hello(HelloMessage {
            variant: Some("windows-native".into()),
            agent_variant: None,
            os_type: Some("windows".into()),
            version: Some("3.7.0".into()),
            tray_version: Some("3.7.0".into()),
            protocol_version: PROTOCOL_VERSION,
            cpu_cores: Some(8),
            capabilities: vec!["vft1".into(), "h264".into(), "hw_av1".into()],
            video_encoders: vec![
                VideoCodecEntry {
                    codec: VideoCodec::H264,
                    hw: true,
                    backend: Some("mf".into()),
                },
                VideoCodecEntry {
                    codec: VideoCodec::Av1,
                    hw: true,
                    backend: Some("nvenc".into()),
                },
            ],
            video_decoders: vec![VideoCodecEntry {
                codec: VideoCodec::Vp9,
                hw: false,
                backend: None,
            }],
        });

        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"hello\""));
        assert!(json.contains("\"videoEncoders\""));
        assert!(json.contains("\"videoDecoders\""));
        assert!(json.contains("\"protocolVersion\":3"));

        let parsed: AgentToServerMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, msg);

        // Disallowed codecs must fail serde deserialization
        assert!(serde_json::from_str::<VideoCodec>("\"hevc\"").is_err());
        assert!(serde_json::from_str::<VideoCodec>("\"h265\"").is_err());
        assert!(serde_json::from_str::<VideoCodec>("\"vp8\"").is_err());
    }

    #[test]
    fn server_messages_deserialize_exact_backend_shapes() {
        let rpc_json = r#"{"type":"rpc_exec","reqId":"rpc-1","requestId":"rpc-1","command":"whoami","shell":"powershell","runAs":"system","timeoutSec":15,"timeoutMs":15000}"#;
        let rpc: ServerToAgentMessage = serde_json::from_str(rpc_json).unwrap();
        match rpc {
            ServerToAgentMessage::RpcExec(r) => {
                assert_eq!(r.effective_req_id(), "rpc-1");
                assert_eq!(r.command, "whoami");
                assert_eq!(r.shell.as_deref(), Some("powershell"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let consent_json = r#"{"type":"remote_consent_prompt","requestId":"cns-1","deviceId":"dev-1","technician":"alice","brandName":"Vitrine RMM","mode":"screen","timeoutSec":30,"timeoutAction":"deny","skipWhenLocked":true}"#;
        let consent: ServerToAgentMessage = serde_json::from_str(consent_json).unwrap();
        assert!(matches!(
            consent,
            ServerToAgentMessage::RemoteConsentPrompt(_)
        ));

        let pty_json = r#"{"type":"pty_open","ptyId":"pty-1","shell":"bash","runAs":"system","cols":120,"rows":34}"#;
        let pty: ServerToAgentMessage = serde_json::from_str(pty_json).unwrap();
        assert!(matches!(pty, ServerToAgentMessage::PtyOpen(_)));

        let media_json = r#"{"type":"media_start","sessionId":"ms-1","mode":"interactive","fps":15,"maxWidth":1920,"quality":75,"codec":"jpeg","showRemoteCursor":true}"#;
        let media: ServerToAgentMessage = serde_json::from_str(media_json).unwrap();
        assert!(matches!(media, ServerToAgentMessage::MediaStart(_)));
    }
}
