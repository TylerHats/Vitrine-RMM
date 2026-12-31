//! QuickSupport configuration parsing, single-use session enrollment claim handling
//! (including HTTP `409 Conflict` replay rejection), and companion config materialization.

use serde_json::{json, Value};
use vitrine_win_common::path_util::sanitize_identifier;
use vitrine_win_common::sysinfo::{SmbiosInfo, WindowsFormFactor};

#[derive(Debug, Clone)]
pub struct QuickSupportConfig {
    pub brand_name: String,
    pub service_name: String,
    pub vitrine_server_url: String,
    pub session_code: String,
    pub enrollment_token: String,
    pub tenant_id: String,
    pub theme_mode: String,
    pub brand_accent_color: String,
    pub allow_self_signed_tls: bool,
    pub strict_authenticode_verify: bool,
    pub check_revocation: bool,
    pub companion_config: Value,
}

impl QuickSupportConfig {
    #[must_use]
    pub fn auth_token(&self) -> &str {
        if !self.session_code.is_empty() {
            &self.session_code
        } else {
            &self.enrollment_token
        }
    }

    #[must_use]
    pub fn materialized_companion_config(&self) -> Value {
        let mut obj = if self.companion_config.is_object() {
            self.companion_config.clone()
        } else {
            json!({})
        };
        if let Some(map) = obj.as_object_mut() {
            if !self.theme_mode.is_empty() {
                map.insert("ThemeMode".to_string(), Value::String(self.theme_mode.clone()));
            }
            if map
                .get("ServiceName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
            {
                map.insert(
                    "ServiceName".to_string(),
                    Value::String(self.service_name.clone()),
                );
            }
            if map
                .get("BrandName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
            {
                map.insert("BrandName".to_string(), Value::String(self.brand_name.clone()));
            }
        }
        obj
    }
}

/// Parses embedded `RT_RCDATA` ID 101 JSON into [`QuickSupportConfig`].
pub fn parse_qs_config(raw: &str) -> Result<QuickSupportConfig, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("invalid QS config JSON: {e}"))?;
    if !val.is_object() {
        return Err("QuickSupport configuration must be a JSON object".to_string());
    }
    let get_s = |k: &str| {
        val.get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_default()
    };
    let get_b = |k: &str| val.get(k).and_then(Value::as_bool).unwrap_or(false);

    let brand_name = {
        let b = get_s("brandName");
        if b.is_empty() {
            "Vitrine RMM".to_string()
        } else {
            b
        }
    };
    let service_name = sanitize_identifier(&get_s("serviceName"), "VitrineAgent", 40);
    let vitrine_server_url = get_s("vitrineServerUrl").trim_end_matches('/').to_string();
    let companion_config = val
        .get("companionConfig")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mut theme_mode = get_s("trayThemeMode");
    if theme_mode.is_empty() {
        theme_mode = companion_config
            .get("ThemeMode")
            .and_then(Value::as_str)
            .unwrap_or("system")
            .to_string();
    }
    if theme_mode.trim().is_empty() {
        theme_mode = "system".to_string();
    }

    let tenant_id = {
        let t = get_s("tenantId");
        if t.is_empty() {
            "quicksupport".to_string()
        } else {
            t
        }
    };

    Ok(QuickSupportConfig {
        brand_name,
        service_name,
        vitrine_server_url,
        session_code: get_s("sessionCode"),
        enrollment_token: get_s("enrollmentToken"),
        tenant_id,
        theme_mode,
        brand_accent_color: get_s("brandAccentColor"),
        allow_self_signed_tls: get_b("allowSelfSignedTls"),
        strict_authenticode_verify: get_b("strictAuthenticodeVerify"),
        check_revocation: get_b("checkRevocation"),
        companion_config,
    })
}

/// Parses `#RRGGBB` or `RRGGBB` hex color into Win32 COLORREF (`0x00BBGGRR`).
#[must_use]
pub fn parse_hex_color(hex: &str) -> Option<u32> {
    let h = hex.trim().strip_prefix('#').unwrap_or_else(|| hex.trim());
    if h.len() != 6 {
        return None;
    }
    let val = u32::from_str_radix(h, 16).ok()?;
    let r = (val >> 16) & 0xFF;
    let g = (val >> 8) & 0xFF;
    let b = val & 0xFF;
    Some(r | (g << 8) | (b << 16))
}

/// Builds the JSON payload sent to `POST /api/agent/enroll` to atomically claim a
/// single-use QuickSupport session code.
#[must_use]
pub fn build_enroll_request_body(
    cfg: &QuickSupportConfig,
    hostname: &str,
    os_version: &str,
    ip_address: &str,
    mac_address: &str,
    smbios: &SmbiosInfo,
    ff: &WindowsFormFactor,
) -> String {
    json!({
        "token": cfg.auth_token(),
        "sessionCode": cfg.session_code,
        "tenantId": cfg.tenant_id,
        "hostname": hostname,
        "osType": "windows",
        "osVersion": os_version,
        "ipAddress": ip_address,
        "macAddress": mac_address,
        "serialNumber": smbios.serial_number,
        "manufacturer": smbios.manufacturer,
        "model": smbios.model,
        "hardwareDetails": {
            "system": {
                "manufacturer": smbios.manufacturer,
                "model": smbios.model,
                "serialNumber": smbios.serial_number,
                "chassisType": ff.chassis_type,
                "chassisLabel": ff.chassis_label,
                "hasBattery": ff.has_battery,
                "isVirtualMachine": ff.is_virtual_machine,
                "hypervisorVendor": ff.hypervisor_vendor,
                "osProductType": ff.os_product_type,
            }
        }
    })
    .to_string()
}

/// Outcome of an atomic QuickSupport session code claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollmentClaimResult {
    Claimed {
        device_id: String,
        agent_token: String,
    },
    AlreadyClaimedConflict,
    HttpError {
        status_code: u16,
        message: String,
    },
}

/// Parses the HTTP response from `POST /api/agent/enroll`, explicitly mapping
/// HTTP `409 Conflict` to [`EnrollmentClaimResult::AlreadyClaimedConflict`].
#[must_use]
pub fn parse_enroll_response(status_code: u16, body: &str) -> EnrollmentClaimResult {
    if status_code == 409 {
        return EnrollmentClaimResult::AlreadyClaimedConflict;
    }
    if !(200..300).contains(&status_code) {
        return EnrollmentClaimResult::HttpError {
            status_code,
            message: format!("QuickSupport session registration failed (HTTP {status_code})"),
        };
    }
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return EnrollmentClaimResult::HttpError {
            status_code,
            message: "Enrollment response was not valid JSON.".to_string(),
        };
    };
    let device_id = v
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let agent_token = v
        .get("agentToken")
        .or_else(|| v.get("agentAuthToken"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if device_id.is_empty() || agent_token.is_empty() {
        return EnrollmentClaimResult::HttpError {
            status_code,
            message: "Enrollment response missing temporary session token.".to_string(),
        };
    }
    EnrollmentClaimResult::Claimed {
        device_id,
        agent_token,
    }
}

/// Formats `agent-identity.json` written to the session staging directory.
#[must_use]
pub fn build_agent_identity_json(
    cfg: &QuickSupportConfig,
    device_id: &str,
    agent_token: &str,
) -> String {
    json!({
        "deviceId": device_id,
        "agentToken": agent_token,
        "agentAuthToken": agent_token,
        "vitrineServerUrl": cfg.vitrine_server_url,
        "tenantId": cfg.tenant_id,
        "serviceName": cfg.service_name,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_qs_config_and_materializes_companion_config() {
        let raw = r##"{
            "brandName": "Acme Support",
            "serviceName": "Acme Agent!",
            "vitrineServerUrl": "https://rmm.acme.test///",
            "sessionCode": "ABCD-1234",
            "trayThemeMode": "dark",
            "brandAccentColor": "#38BDF8"
        }"##;
        let cfg = parse_qs_config(raw).unwrap();
        assert_eq!(cfg.brand_name, "Acme Support");
        assert_eq!(cfg.service_name, "AcmeAgent");
        assert_eq!(cfg.vitrine_server_url, "https://rmm.acme.test");
        assert_eq!(cfg.auth_token(), "ABCD-1234");
        let comp = cfg.materialized_companion_config();
        assert_eq!(comp["ThemeMode"], "dark");
        assert_eq!(comp["ServiceName"], "AcmeAgent");
        assert_eq!(comp["BrandName"], "Acme Support");
        assert_eq!(parse_hex_color("#38BDF8"), Some(0x00F8_BD38));
    }

    #[test]
    fn single_use_session_code_claim_handles_409_replay() {
        let replay = parse_enroll_response(409, r#"{"error":"session code already claimed"}"#);
        assert_eq!(replay, EnrollmentClaimResult::AlreadyClaimedConflict);

        let ok = parse_enroll_response(
            200,
            r#"{"deviceId":"dev-1","agentToken":"tok-xyz"}"#,
        );
        assert_eq!(
            ok,
            EnrollmentClaimResult::Claimed {
                device_id: "dev-1".to_string(),
                agent_token: "tok-xyz".to_string(),
            }
        );

        let missing = parse_enroll_response(200, r#"{"deviceId":"dev-1"}"#);
        assert!(matches!(missing, EnrollmentClaimResult::HttpError { .. }));
    }
}
