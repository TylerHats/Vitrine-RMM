//! `companion-config.json`, `agent-identity.json`, and Windows `RT_RCDATA` (ID 101)
//! JSON configuration loader with strict URL validation.

use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Standard Windows `RT_RCDATA` resource ID stamped by `windowsPeBuilder.ts`.
pub const EMBEDDED_CONFIG_RESOURCE_ID: u16 = 101;

/// Maximum config JSON size read from disk or embedded resources (1 MiB),
/// matching `readTrayIpcFileBounded` in `vitrine-companion.cpp`.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("configuration file exceeds {MAX_CONFIG_BYTES} byte limit ({0} bytes)")]
    TooLarge(u64),
    #[error("I/O error reading configuration: {0}")]
    Io(#[from] io::Error),
    #[error("invalid UTF-8 in configuration payload: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("invalid JSON configuration: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("invalid server URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("embedded RT_RCDATA resource ID {0} not found")]
    EmbeddedResourceMissing(u16),
}

/// Companion configuration loaded from `companion-config.json` or Win32 `RT_RCDATA` ID 101.
/// Supports both PascalCase (Windows/Linux installer output) and camelCase aliases.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompanionConfig {
    #[serde(
        rename = "BrandName",
        alias = "brandName",
        default = "default_brand_name"
    )]
    pub brand_name: String,

    #[serde(
        rename = "ServiceName",
        alias = "serviceName",
        alias = "serviceSlug",
        default = "default_service_name"
    )]
    pub service_name: String,

    #[serde(
        rename = "VitrineServerUrl",
        alias = "vitrineServerUrl",
        alias = "serverUrl",
        default
    )]
    pub vitrine_server_url: String,

    #[serde(
        rename = "TelemetryIntervalSec",
        alias = "telemetryIntervalSec",
        default = "default_telemetry_interval_sec"
    )]
    pub telemetry_interval_sec: u64,

    #[serde(
        rename = "InventoryIntervalSec",
        alias = "inventoryIntervalSec",
        default = "default_inventory_interval_sec"
    )]
    pub inventory_interval_sec: u64,

    #[serde(
        rename = "AllowSelfSignedTls",
        alias = "allowSelfSignedTls",
        alias = "allowSelfSigned",
        default
    )]
    pub allow_self_signed_tls: bool,

    #[serde(
        rename = "PinnedSpkiSha256",
        alias = "pinnedSpkiSha256",
        alias = "tlsPinnedPubKey",
        default
    )]
    pub pinned_spki_sha256: Vec<String>,

    #[serde(
        rename = "CustomCaPem",
        alias = "customCaPem",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_ca_pem: Option<String>,

    #[serde(
        rename = "CustomCaPath",
        alias = "customCaPath",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_ca_path: Option<String>,

    #[serde(
        rename = "StrictAuthenticodeVerify",
        alias = "strictAuthenticodeVerify",
        default
    )]
    pub strict_authenticode_verify: bool,

    #[serde(
        rename = "UpdateSigningPublicKey",
        alias = "updateSigningKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub update_signing_public_key: Option<String>,

    #[serde(rename = "IconUrl", alias = "iconUrl", default)]
    pub icon_url: String,

    #[serde(
        rename = "ThemeMode",
        alias = "themeMode",
        default = "default_theme_mode"
    )]
    pub theme_mode: String,

    #[serde(
        rename = "TrayEnabled",
        alias = "trayEnabled",
        default = "default_true"
    )]
    pub tray_enabled: bool,

    #[serde(rename = "Tooltip", alias = "tooltip", default)]
    pub tooltip: String,

    #[serde(rename = "SupportUrl", alias = "supportUrl", default)]
    pub support_url: String,

    #[serde(rename = "SupportPhone", alias = "supportPhone", default)]
    pub support_phone: String,

    #[serde(rename = "SupportEmail", alias = "supportEmail", default)]
    pub support_email: String,

    #[serde(rename = "MenuItems", alias = "menuItems", default)]
    pub menu_items: Vec<serde_json::Value>,

    #[serde(rename = "isQuickSupport", alias = "IsQuickSupport", default)]
    pub is_quick_support: bool,

    #[serde(rename = "headless", alias = "Headless", default)]
    pub headless: bool,

    #[serde(rename = "SessionCode", alias = "sessionCode", default)]
    pub session_code: String,

    /// Optional nested `companionConfig` object embedded inside QuickSupport / installer RCDATA.
    #[serde(
        rename = "companionConfig",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub companion_config: Option<Box<CompanionConfig>>,
}

impl Default for CompanionConfig {
    fn default() -> Self {
        Self {
            brand_name: default_brand_name(),
            service_name: default_service_name(),
            vitrine_server_url: String::new(),
            telemetry_interval_sec: default_telemetry_interval_sec(),
            inventory_interval_sec: default_inventory_interval_sec(),
            allow_self_signed_tls: false,
            pinned_spki_sha256: Vec::new(),
            custom_ca_pem: None,
            custom_ca_path: None,
            strict_authenticode_verify: false,
            update_signing_public_key: None,
            icon_url: String::new(),
            theme_mode: default_theme_mode(),
            tray_enabled: true,
            tooltip: String::new(),
            support_url: String::new(),
            support_phone: String::new(),
            support_email: String::new(),
            menu_items: Vec::new(),
            is_quick_support: false,
            headless: false,
            session_code: String::new(),
            companion_config: None,
        }
    }
}

impl CompanionConfig {
    /// Clamps telemetry and inventory intervals to safe bounds matching `vitrine-companion.cpp`.
    #[must_use]
    pub fn clamped_telemetry_interval_sec(&self) -> u64 {
        self.telemetry_interval_sec.clamp(10, 3600)
    }

    #[must_use]
    pub fn clamped_inventory_interval_sec(&self) -> u64 {
        self.inventory_interval_sec.clamp(300, 86_400)
    }

    /// Validates and returns the normalized server URL if configured.
    pub fn validated_server_url(&self) -> Result<Url, ConfigError> {
        let candidate = if !self.vitrine_server_url.trim().is_empty() {
            self.vitrine_server_url.as_str()
        } else if let Some(nested) = &self.companion_config {
            nested.vitrine_server_url.as_str()
        } else {
            ""
        };
        validate_server_url(candidate)
    }
}

/// Enrolled agent identity stored in `agent-identity.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentIdentity {
    pub device_id: String,
    #[serde(alias = "agentAuthToken")]
    pub agent_token: String,
    #[serde(default)]
    pub vitrine_server_url: String,
    #[serde(default)]
    pub service_name: String,
}

impl AgentIdentity {
    pub fn validated_server_url(&self) -> Result<Url, ConfigError> {
        validate_server_url(&self.vitrine_server_url)
    }
}

fn default_brand_name() -> String {
    "Vitrine RMM".to_string()
}

fn default_service_name() -> String {
    "VitrineAgent".to_string()
}

fn default_theme_mode() -> String {
    "system".to_string()
}

const fn default_telemetry_interval_sec() -> u64 {
    25
}

const fn default_inventory_interval_sec() -> u64 {
    21_600
}

const fn default_true() -> bool {
    true
}

/// Strictly validates a Vitrine RMM server base URL:
/// - Rejects control characters, whitespace, embedded credentials (`user:pass@`),
///   queries, fragments, and non-`http`/`https` schemes.
/// - Requires a valid host and normalizes away trailing slashes.
pub fn validate_server_url(raw: &str) -> Result<Url, ConfigError> {
    validate_server_url_internal(raw, false, true)
}

/// Strictly validates a Vitrine RMM server URL requiring HTTPS (optionally permitting
/// `http://` solely on loopback addresses `localhost`, `127.0.0.1`, `::1`).
pub fn validate_https_server_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<Url, ConfigError> {
    validate_server_url_internal(raw, true, allow_loopback_http)
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn validate_server_url_internal(
    raw: &str,
    require_https: bool,
    allow_loopback_http: bool,
) -> Result<Url, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidUrl {
            url: raw.to_string(),
            reason: "URL is empty".to_string(),
        });
    }
    if trimmed.len() > 2048 {
        return Err(ConfigError::InvalidUrl {
            url: raw.to_string(),
            reason: "URL exceeds 2048 characters".to_string(),
        });
    }
    if trimmed.bytes().any(|b| b < 0x21 || b == 0x7F) {
        return Err(ConfigError::InvalidUrl {
            url: raw.to_string(),
            reason: "URL contains whitespace or control characters".to_string(),
        });
    }

    let mut parsed = Url::parse(trimmed).map_err(|e| ConfigError::InvalidUrl {
        url: raw.to_string(),
        reason: e.to_string(),
    })?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if require_https && !(allow_loopback_http && is_loopback_host(&parsed)) {
                return Err(ConfigError::InvalidUrl {
                    url: raw.to_string(),
                    reason: "HTTPS is required for non-loopback server URLs".to_string(),
                });
            }
        }
        other => {
            return Err(ConfigError::InvalidUrl {
                url: raw.to_string(),
                reason: format!("disallowed scheme '{other}' (only http/https permitted)"),
            });
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidUrl {
            url: raw.to_string(),
            reason: "embedded credentials in URL are forbidden".to_string(),
        });
    }

    if parsed.host().is_none() {
        return Err(ConfigError::InvalidUrl {
            url: raw.to_string(),
            reason: "missing host".to_string(),
        });
    }
    if let Some(url::Host::Domain(domain)) = parsed.host() {
        if domain.is_empty()
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
        {
            return Err(ConfigError::InvalidUrl {
                url: raw.to_string(),
                reason: "malformed host domain".to_string(),
            });
        }
        // Reject raw IPv4/IPv6 strings masquerading with invalid labels
        if let Ok(ip) = domain.parse::<IpAddr>() {
            if ip.is_unspecified() {
                return Err(ConfigError::InvalidUrl {
                    url: raw.to_string(),
                    reason: "unspecified IP address is not allowed".to_string(),
                });
            }
        }
    }
    if let Some(url::Host::Ipv4(ip)) = parsed.host() {
        if ip.is_unspecified() {
            return Err(ConfigError::InvalidUrl {
                url: raw.to_string(),
                reason: "unspecified IPv4 address 0.0.0.0 is not allowed".to_string(),
            });
        }
    }
    if let Some(url::Host::Ipv6(ip)) = parsed.host() {
        if ip.is_unspecified() {
            return Err(ConfigError::InvalidUrl {
                url: raw.to_string(),
                reason: "unspecified IPv6 address :: is not allowed".to_string(),
            });
        }
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::InvalidUrl {
            url: raw.to_string(),
            reason: "base server URL must not contain query string or fragment".to_string(),
        });
    }

    // Normalize trailing slashes on path
    let clean_path = parsed.path().trim_end_matches('/').to_string();
    parsed.set_path(&clean_path);

    Ok(parsed)
}

/// Returns a validated URL string with any trailing `/` stripped (suitable for
/// path concatenation such as `format!("{base}/api/agent/checkin")`).
#[must_use]
pub fn normalized_base_url(url: &Url) -> String {
    url.as_str().trim_end_matches('/').to_string()
}

/// Converts a validated HTTP(S) server base URL into the agent WebSocket endpoint
/// (`wss://.../ws/agent?deviceId=...` or `ws://.../ws/agent?deviceId=...`).
pub fn build_agent_ws_url(
    server_url: &Url,
    device_id: &str,
    variant: Option<&str>,
) -> Result<Url, ConfigError> {
    let mut ws_url = server_url.clone();
    let ws_scheme = match server_url.scheme() {
        "https" => "wss",
        "http" => "ws",
        other => {
            return Err(ConfigError::InvalidUrl {
                url: server_url.to_string(),
                reason: format!("unsupported scheme '{other}'"),
            });
        }
    };
    ws_url
        .set_scheme(ws_scheme)
        .map_err(|()| ConfigError::InvalidUrl {
            url: server_url.to_string(),
            reason: "failed setting websocket scheme".to_string(),
        })?;

    let base_path = ws_url.path().trim_end_matches('/');
    ws_url.set_path(&format!("{base_path}/ws/agent"));
    {
        let mut q = ws_url.query_pairs_mut();
        q.clear();
        if !device_id.trim().is_empty() {
            q.append_pair("deviceId", device_id.trim());
        }
        if let Some(v) = variant.map(str::trim).filter(|s| !s.is_empty()) {
            q.append_pair("variant", v);
        }
    }
    Ok(ws_url)
}

/// Parses a `CompanionConfig` from a UTF-8 JSON string and validates `vitrine_server_url` if non-empty.
pub fn load_config_from_str(json: &str) -> Result<CompanionConfig, ConfigError> {
    if json.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge(json.len() as u64));
    }
    let cfg: CompanionConfig = serde_json::from_str(json)?;
    if !cfg.vitrine_server_url.trim().is_empty() {
        let _ = validate_server_url(&cfg.vitrine_server_url)?;
    }
    if let Some(nested) = &cfg.companion_config {
        if !nested.vitrine_server_url.trim().is_empty() {
            let _ = validate_server_url(&nested.vitrine_server_url)?;
        }
    }
    Ok(cfg)
}

/// Parses a `CompanionConfig` from raw Win32 `RT_RCDATA` resource bytes (stripping optional
/// UTF-8 BOM and trailing NUL padding).
pub fn load_config_from_rt_rcdata_bytes(bytes: &[u8]) -> Result<CompanionConfig, ConfigError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge(bytes.len() as u64));
    }
    let without_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let end = without_bom
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(without_bom.len());
    let text = std::str::from_utf8(&without_bom[..end])?;
    load_config_from_str(text)
}

/// Loads `companion-config.json` from disk with a 1 MiB size bound.
pub fn load_config_from_file(path: &Path) -> Result<CompanionConfig, ConfigError> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(ConfigError::TooLarge(meta.len()));
    }
    let bytes = fs::read(path)?;
    load_config_from_rt_rcdata_bytes(&bytes)
}

/// Loads `agent-identity.json` from disk with a 1 MiB size bound.
pub fn load_identity_from_file(path: &Path) -> Result<AgentIdentity, ConfigError> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(ConfigError::TooLarge(meta.len()));
    }
    let bytes = fs::read(path)?;
    let without_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    let text = std::str::from_utf8(without_bom)?;
    let id: AgentIdentity = serde_json::from_str(text)?;
    if !id.vitrine_server_url.trim().is_empty() {
        let _ = validate_server_url(&id.vitrine_server_url)?;
    }
    Ok(id)
}

/// Reads and parses the Windows PE `RT_RCDATA` resource (typically ID `101`) from the
/// current executable module, matching `readEmbeddedConfigJson` in `vitrine-common.hpp`.
#[cfg(windows)]
pub fn load_config_from_embedded_rcdata(resource_id: u16) -> Result<CompanionConfig, ConfigError> {
    use core::ffi::c_void;

    const RT_RCDATA: *const u16 = 10 as *const u16;
    const LANG_EN_US: u16 = 0x0409;

    #[link(name = "kernel32")]
    extern "system" {
        fn FindResourceExW(
            hmodule: *mut c_void,
            lp_type: *const u16,
            lp_name: *const u16,
            w_language: u16,
        ) -> *mut c_void;
        fn FindResourceW(
            hmodule: *mut c_void,
            lp_name: *const u16,
            lp_type: *const u16,
        ) -> *mut c_void;
        fn SizeofResource(hmodule: *mut c_void, hres_info: *mut c_void) -> u32;
        fn LoadResource(hmodule: *mut c_void, hres_info: *mut c_void) -> *mut c_void;
        fn LockResource(hres_data: *mut c_void) -> *const u8;
    }

    let bytes: &[u8] = unsafe {
        let res_id = resource_id as usize as *const u16;
        let mut hrsrc = FindResourceExW(core::ptr::null_mut(), RT_RCDATA, res_id, LANG_EN_US);
        if hrsrc.is_null() {
            hrsrc = FindResourceW(core::ptr::null_mut(), res_id, RT_RCDATA);
        }
        if hrsrc.is_null() {
            return Err(ConfigError::EmbeddedResourceMissing(resource_id));
        }
        let size = SizeofResource(core::ptr::null_mut(), hrsrc) as usize;
        if size == 0 {
            return Err(ConfigError::EmbeddedResourceMissing(resource_id));
        }
        if size > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge(size as u64));
        }
        let hglobal = LoadResource(core::ptr::null_mut(), hrsrc);
        if hglobal.is_null() {
            return Err(ConfigError::EmbeddedResourceMissing(resource_id));
        }
        let ptr = LockResource(hglobal);
        if ptr.is_null() {
            return Err(ConfigError::EmbeddedResourceMissing(resource_id));
        }
        core::slice::from_raw_parts(ptr, size)
    };

    load_config_from_rt_rcdata_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_accepts_valid_and_rejects_malicious() {
        let ok = validate_server_url("https://rmm.example.com:8443/sub/").unwrap();
        assert_eq!(ok.as_str(), "https://rmm.example.com:8443/sub");

        let ws = build_agent_ws_url(&ok, "dev-123", Some("windows-native")).unwrap();
        assert_eq!(
            ws.as_str(),
            "wss://rmm.example.com:8443/sub/ws/agent?deviceId=dev-123&variant=windows-native"
        );

        assert!(validate_https_server_url("http://127.0.0.1:3001", true).is_ok());
        assert!(validate_https_server_url("http://192.168.1.10:3001", true).is_err());

        for bad in [
            "",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://example.com",
            "https://user:pass@example.com",
            "https://example.com/path?x=1",
            "https://example.com/#frag",
            "https://0.0.0.0:3001",
            "https://example.com\nInjected: 1",
        ] {
            assert!(validate_server_url(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn loads_pascal_and_camel_config_and_rcdata_with_bom_and_nul() {
        let raw_json = r#"{
            "BrandName": "Acme MSP",
            "ServiceName": "AcmeAgent",
            "VitrineServerUrl": "https://rmm.acme.test/",
            "TelemetryIntervalSec": 15,
            "AllowSelfSignedTls": true,
            "PinnedSpkiSha256": ["sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
            "strictAuthenticodeVerify": true
        }"#;
        let mut rcdata = vec![0xEF, 0xBB, 0xBF];
        rcdata.extend_from_slice(raw_json.as_bytes());
        rcdata.extend_from_slice(&[0, 0, 0]);

        let cfg = load_config_from_rt_rcdata_bytes(&rcdata).unwrap();
        assert_eq!(cfg.brand_name, "Acme MSP");
        assert_eq!(cfg.service_name, "AcmeAgent");
        assert_eq!(
            normalized_base_url(&cfg.validated_server_url().unwrap()),
            "https://rmm.acme.test"
        );
        assert_eq!(cfg.clamped_telemetry_interval_sec(), 15);
        assert!(cfg.allow_self_signed_tls);
        assert!(cfg.strict_authenticode_verify);
        assert_eq!(cfg.pinned_spki_sha256.len(), 1);
    }
}
