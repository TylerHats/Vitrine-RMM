//! Tray configuration parsing (`companion-config.json` / `RT_RCDATA` ID 101),
//! dynamic menu entries, same-origin icon URL validation, and agent connection status.

use serde::{Deserialize, Serialize};
use vitrine_win_common::path_util::sanitize_identifier;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentConnState {
    Online,
    Connecting,
    Offline,
}

impl AgentConnState {
    #[must_use]
    pub const fn status_suffix(self) -> &'static str {
        match self {
            Self::Online => " Online",
            Self::Connecting => " Connecting...",
            Self::Offline => " Offline",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Online => "Online",
            Self::Connecting => "Connecting",
            Self::Offline => "Offline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentStatusSnapshot {
    pub state: AgentConnState,
    pub last_checkin_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuEntry {
    #[serde(default)]
    pub label: String,
    #[serde(rename = "type", default)]
    pub entry_type: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct TrayConfig {
    pub brand_name: String,
    pub service_name: String,
    pub theme_mode: String,
    pub tray_enabled: bool,
    pub allow_self_signed: bool,
    pub tooltip: String,
    pub support_url: String,
    pub support_phone: String,
    pub support_email: String,
    pub icon_url: String,
    pub embedded_icon_url: String,
    pub server_url: String,
    pub menu_items: Vec<TrayMenuEntry>,
}

impl Default for TrayConfig {
    fn default() -> Self {
        Self {
            brand_name: "Vitrine RMM".to_string(),
            service_name: "VitrineAgent".to_string(),
            theme_mode: "system".to_string(),
            tray_enabled: true,
            allow_self_signed: false,
            tooltip: "Vitrine RMM Support".to_string(),
            support_url: String::new(),
            support_phone: String::new(),
            support_email: String::new(),
            icon_url: String::new(),
            embedded_icon_url: String::new(),
            server_url: String::new(),
            menu_items: default_menu_items(),
        }
    }
}

#[must_use]
pub fn default_menu_items() -> Vec<TrayMenuEntry> {
    vec![
        TrayMenuEntry {
            label: "Message IT Support".to_string(),
            entry_type: "message_support".to_string(),
            target: String::new(),
            enabled: true,
        },
        TrayMenuEntry {
            label: "Endpoint Status".to_string(),
            entry_type: "endpoint_status".to_string(),
            target: String::new(),
            enabled: true,
        },
    ]
}

fn json_str(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .unwrap_or_default()
}

fn json_bool(v: &serde_json::Value, key: &str, default: bool) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(default)
}

/// Parses `companion-config.json` / `tray-config.json` into a [`TrayConfig`].
#[must_use]
pub fn parse_tray_config(raw: &str) -> TrayConfig {
    let mut cfg = TrayConfig::default();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return cfg;
    };
    if !val.is_object() {
        return cfg;
    }

    let b = json_str(&val, "BrandName");
    if !b.is_empty() {
        cfg.brand_name = b;
    }

    let s = sanitize_identifier(&json_str(&val, "ServiceName"), "", 40);
    if !s.is_empty() {
        cfg.service_name = s;
    }

    let mut tm = json_str(&val, "ThemeMode");
    if tm.is_empty() {
        tm = json_str(&val, "trayThemeMode");
    }
    if !tm.trim().is_empty() {
        cfg.theme_mode = tm.trim().to_ascii_lowercase();
    }

    cfg.tray_enabled = json_bool(&val, "TrayEnabled", true);
    cfg.allow_self_signed = json_bool(&val, "AllowSelfSignedTls", false);

    let tip = json_str(&val, "Tooltip");
    cfg.tooltip = if tip.is_empty() {
        format!("{} Support", cfg.brand_name)
    } else {
        tip
    };

    cfg.support_url = json_str(&val, "SupportUrl");
    cfg.support_phone = json_str(&val, "SupportPhone");
    cfg.support_email = json_str(&val, "SupportEmail");
    cfg.icon_url = json_str(&val, "IconUrl");
    cfg.embedded_icon_url = json_str(&val, "EmbeddedIconUrl");
    cfg.server_url = json_str(&val, "VitrineServerUrl");

    if let Some(arr) = val.get("MenuItems").and_then(|x| x.as_array()) {
        let mut items = Vec::new();
        for item in arr {
            if let Ok(entry) = serde_json::from_value::<TrayMenuEntry>(item.clone()) {
                if entry.enabled && (!entry.label.is_empty() || entry.entry_type == "separator") {
                    items.push(entry);
                }
            }
        }
        if !items.is_empty() {
            cfg.menu_items = items;
        }
    }

    cfg
}

/// Validates that a custom tray icon URL is same-origin relative to `server_url`
/// and free of path traversal (`..` or `\`).
#[must_use]
pub fn resolve_same_origin_icon_url(icon_url: &str, server_url: &str) -> Option<String> {
    if icon_url.is_empty() || server_url.is_empty() {
        return None;
    }
    if icon_url.contains("..") || icon_url.contains('\\') {
        return None;
    }
    let base = server_url.trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    if icon_url.starts_with('/') && !icon_url.starts_with("//") {
        return Some(format!("{base}{icon_url}"));
    }
    if (icon_url.starts_with("http://") || icon_url.starts_with("https://"))
        && icon_url.starts_with(&format!("{base}/"))
    {
        return Some(icon_url.to_string());
    }
    None
}

/// Evaluates the live agent connection state from `agent-status.json` and SCM state,
/// matching `queryAgentStatus` in `vitrine-tray.cpp`.
#[must_use]
pub fn evaluate_agent_status(
    status_json: Option<&str>,
    has_identity_file: bool,
    is_quicksupport: bool,
    service_found: bool,
    service_running: bool,
    now_epoch_sec: i64,
) -> AgentStatusSnapshot {
    let parsed = status_json.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let last_checkin_epoch = parsed
        .as_ref()
        .and_then(|v| v.get("lastCheckinEpoch"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);

    if !is_quicksupport && service_found && !service_running {
        return AgentStatusSnapshot {
            state: AgentConnState::Offline,
            last_checkin_epoch,
        };
    }

    if let Some(st) = parsed {
        let online = st.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
        let interval_sec = st
            .get("intervalSec")
            .and_then(|v| v.as_i64())
            .unwrap_or(25)
            .max(10);
        let max_stale = (interval_sec * 3 + 15).max(90);
        let age = now_epoch_sec - last_checkin_epoch;
        let state = if online && last_checkin_epoch > 0 && (-300..=max_stale).contains(&age) {
            AgentConnState::Online
        } else {
            AgentConnState::Offline
        };
        return AgentStatusSnapshot {
            state,
            last_checkin_epoch,
        };
    }

    let state = if has_identity_file && (is_quicksupport || service_running || !service_found) {
        AgentConnState::Connecting
    } else {
        AgentConnState::Offline
    };
    AgentStatusSnapshot {
        state,
        last_checkin_epoch,
    }
}

/// Sanitizes an external URL to permit only `http://` or `https://` before `ShellExecuteW`.
#[must_use]
pub fn is_safe_external_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("http://") || trimmed.starts_with("https://")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tray_config_with_defaults_and_custom_menu() {
        let raw = r#"{
            "BrandName": "Acme IT",
            "ServiceName": "Acme Agent!@#",
            "ThemeMode": "dark",
            "TrayEnabled": true,
            "MenuItems": [
                {"label": "Chat", "type": "message_support", "enabled": true},
                {"label": "Disabled", "type": "open_url", "target": "https://a.test", "enabled": false},
                {"type": "separator", "enabled": true}
            ]
        }"#;
        let cfg = parse_tray_config(raw);
        assert_eq!(cfg.brand_name, "Acme IT");
        assert_eq!(cfg.service_name, "AcmeAgent");
        assert_eq!(cfg.theme_mode, "dark");
        assert_eq!(cfg.tooltip, "Acme IT Support");
        assert_eq!(cfg.menu_items.len(), 2);
        assert_eq!(cfg.menu_items[1].entry_type, "separator");
    }

    #[test]
    fn rejects_cross_origin_and_traversal_icon_urls() {
        assert_eq!(
            resolve_same_origin_icon_url("/api/branding/icon.png?v=2", "https://rmm.example.com/"),
            Some("https://rmm.example.com/api/branding/icon.png?v=2".to_string())
        );
        assert_eq!(
            resolve_same_origin_icon_url(
                "https://rmm.example.com/icon.png",
                "https://rmm.example.com"
            ),
            Some("https://rmm.example.com/icon.png".to_string())
        );
        assert_eq!(
            resolve_same_origin_icon_url("//evil.com/icon.png", "https://rmm.example.com"),
            None
        );
        assert_eq!(
            resolve_same_origin_icon_url(
                "https://evil.com/icon.png",
                "https://rmm.example.com"
            ),
            None
        );
        assert_eq!(
            resolve_same_origin_icon_url("/../secret", "https://rmm.example.com"),
            None
        );
    }

    #[test]
    fn evaluates_agent_status_online_offline_and_connecting() {
        let now = 1_700_000_000;
        let online_json = r#"{"online":true,"lastCheckinEpoch":1699999980,"intervalSec":25}"#;
        let snap = evaluate_agent_status(Some(online_json), true, false, true, true, now);
        assert_eq!(snap.state, AgentConnState::Online);

        let stale_json = r#"{"online":true,"lastCheckinEpoch":1699999000,"intervalSec":25}"#;
        let snap = evaluate_agent_status(Some(stale_json), true, false, true, true, now);
        assert_eq!(snap.state, AgentConnState::Offline);

        let stopped = evaluate_agent_status(Some(online_json), true, false, true, false, now);
        assert_eq!(stopped.state, AgentConnState::Offline);

        let connecting = evaluate_agent_status(None, true, true, false, false, now);
        assert_eq!(connecting.state, AgentConnState::Connecting);
    }
}
