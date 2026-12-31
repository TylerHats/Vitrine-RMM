//! `vitrine-installer` — synchronous, zero-`tokio` Windows endpoint installer &
//! companion setup engine producing both `vitrine-installer-template.exe` and
//! `vitrine-companion-setup-template.exe`.
//!
//! Reference parity: `backend/windows-agent/vitrine-installer.cpp`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use vitrine_win_common::path_util::{sanitize_identifier, url_encode_ascii};
use vitrine_win_common::rcdata::read_embedded_config_json;
use vitrine_win_common::security::{
    ensure_hardened_tray_dirs, fill_random_bytes, harden_admin_only_acl,
    is_safe_directory_no_reparse, verify_authenticode, write_admin_only_text_file_atomic,
    write_text_file_atomic,
};
use vitrine_win_common::service::{
    create_or_update_local_admin_account, install_and_start_service_native,
    kill_processes_by_exe_name, launch_tray_in_user_session, register_uninstall_entry,
    set_registry_run_value, stop_and_delete_service_native,
};
use vitrine_win_common::sysinfo::{
    collect_windows_form_factor, get_hostname, get_primary_ipv4_and_mac,
    get_windows_version_caption, logical_cpu_cores, read_cpu_registry_info, read_smbios_info,
    SmbiosInfo, WindowsFormFactor,
};
use vitrine_win_common::winhttp::{http_download_to_file, http_request};

/// Maximum downloaded binary size for companion/tray executables (64 MiB).
pub const MAX_AGENT_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// Embedded `RT_RCDATA` ID 101 configuration schema stamped by `windowsPeBuilder.ts`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallerConfig {
    #[serde(default = "default_brand_name", alias = "BrandName")]
    pub brand_name: String,
    #[serde(default = "default_service_name", alias = "ServiceName")]
    pub service_name: String,
    #[serde(default, alias = "VitrineServerUrl")]
    pub vitrine_server_url: String,
    #[serde(default, alias = "EnrollmentToken")]
    pub enrollment_token: String,
    #[serde(default = "default_tenant_id", alias = "TenantId")]
    pub tenant_id: String,
    #[serde(default, alias = "TargetDeviceId")]
    pub target_device_id: String,
    #[serde(default, alias = "AllowSelfSignedTls")]
    pub allow_self_signed_tls: bool,
    #[serde(default, alias = "StrictAuthenticodeVerify")]
    pub strict_authenticode_verify: bool,
    #[serde(default, alias = "CheckRevocation")]
    pub check_revocation: bool,
    #[serde(default, alias = "CompanionOnly")]
    pub companion_only: Option<bool>,
    #[serde(default = "default_true", alias = "LapsAutoCreate")]
    pub laps_auto_create: bool,
    #[serde(default = "default_laps_account", alias = "LapsAccountName")]
    pub laps_account_name: String,
    #[serde(default = "default_true", alias = "TrayEnabled")]
    pub tray_enabled: bool,
    #[serde(default, alias = "GuiStyle")]
    pub gui_style: String,
    #[serde(default, alias = "TrayThemeMode")]
    pub tray_theme_mode: String,
    #[serde(default = "default_welcome_text", alias = "WelcomeText")]
    pub welcome_text: String,
    #[serde(default)]
    pub companion_config: Option<Map<String, Value>>,
}

fn default_brand_name() -> String {
    "Vitrine RMM".to_string()
}

fn default_service_name() -> String {
    "VitrineAgent".to_string()
}

fn default_tenant_id() -> String {
    "default".to_string()
}

fn default_laps_account() -> String {
    "LocalAdmin".to_string()
}

fn default_welcome_text() -> String {
    "Installing Enterprise IT Support & Endpoint Protection".to_string()
}

const fn default_true() -> bool {
    true
}

impl InstallerConfig {
    #[must_use]
    pub fn effective_service_name(&self) -> String {
        sanitize_identifier(&self.service_name, "VitrineAgent", 40)
    }

    #[must_use]
    pub fn effective_laps_account(&self) -> String {
        sanitize_identifier(&self.laps_account_name, "LocalAdmin", 20)
    }

    #[must_use]
    pub fn effective_server_url(&self) -> String {
        self.vitrine_server_url
            .trim()
            .trim_end_matches('/')
            .to_string()
    }

    #[must_use]
    pub fn effective_theme_mode(&self) -> String {
        if !self.tray_theme_mode.trim().is_empty() {
            return self.tray_theme_mode.trim().to_string();
        }
        if let Some(cc) = &self.companion_config {
            if let Some(tm) = cc.get("ThemeMode").and_then(Value::as_str) {
                if !tm.trim().is_empty() {
                    return tm.trim().to_string();
                }
            }
        }
        "system".to_string()
    }

    #[must_use]
    pub fn is_companion_only(&self, companion_only_default: bool) -> bool {
        self.companion_only.unwrap_or(companion_only_default)
    }
}

/// Parsed command-line options for the installer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallerCliArgs {
    pub silent: bool,
    pub promote_source_dir: Option<PathBuf>,
    pub self_test: bool,
}

#[must_use]
pub fn parse_cli_args(args: &[String]) -> InstallerCliArgs {
    let mut parsed = InstallerCliArgs::default();
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a.eq_ignore_ascii_case("/S")
            || a.eq_ignore_ascii_case("--silent")
            || a.eq_ignore_ascii_case("/quiet")
            || a.eq_ignore_ascii_case("-Silent")
        {
            parsed.silent = true;
        } else if a.eq_ignore_ascii_case("--self-test") {
            parsed.self_test = true;
        } else if a.eq_ignore_ascii_case("--promote-dir") && i + 1 < args.len() {
            i += 1;
            parsed.promote_source_dir = Some(PathBuf::from(&args[i]));
        }
        i += 1;
    }
    parsed
}

/// Generates a 26-character CSPRNG password for managed local administrator LAPS accounts,
/// matching `generateCsprngPassword()` in `vitrine-installer.cpp`.
pub fn generate_csprng_laps_password() -> Result<String, String> {
    const CHARSET: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-";
    let mut rnd = [0u8; 22];
    fill_random_bytes(&mut rnd).map_err(|e| e.to_string())?;
    let mut pw = String::with_capacity(26);
    for &b in &rnd {
        pw.push(CHARSET[(b as usize) % CHARSET.len()] as char);
    }
    // Scrub raw entropy buffer
    for b in &mut rnd {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    pw.push_str("!9vR");
    Ok(pw)
}

/// Validates that a Base64-encoded `updateSigningKey` decodes to exactly 32 raw Ed25519 bytes.
#[must_use]
pub fn is_valid_ed25519_pubkey_b64(raw: &str) -> bool {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    if cleaned.is_empty() {
        return false;
    }
    BASE64_STANDARD
        .decode(cleaned.as_bytes())
        .map(|v| v.len() == 32)
        .unwrap_or(false)
}

/// Builds the JSON request body for `POST /api/agent/enroll`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_enroll_payload(
    cfg: &InstallerConfig,
    hostname: &str,
    os_version: &str,
    ip_address: &str,
    mac_address: &str,
    smbios: &SmbiosInfo,
    ff: &WindowsFormFactor,
    cpu_model: &str,
    cpu_cores: u32,
) -> Value {
    let mut body = json!({
        "token": cfg.enrollment_token,
        "tenantId": cfg.tenant_id,
        "hostname": hostname,
        "osType": "windows",
        "osVersion": os_version,
        "deviceRole": ff.inferred_role,
        "ipAddress": ip_address,
        "macAddress": mac_address,
        "serialNumber": smbios.serial_number,
        "manufacturer": smbios.manufacturer,
        "model": smbios.model,
        "biosVersion": smbios.bios_version,
        "cpuModel": cpu_model,
        "cpuCores": cpu_cores,
        "hardwareDetails": {
            "system": {
                "manufacturer": smbios.manufacturer,
                "model": smbios.model,
                "serialNumber": smbios.serial_number,
                "biosVersion": smbios.bios_version,
                "chassisType": ff.chassis_type,
                "chassisLabel": ff.chassis_label,
                "hasBattery": ff.has_battery,
                "isVirtualMachine": ff.is_virtual_machine,
                "isHypervisorHost": ff.is_hypervisor_host,
                "hypervisorVendor": ff.hypervisor_vendor,
                "osProductType": ff.os_product_type,
            }
        }
    });
    if !cfg.target_device_id.trim().is_empty() {
        if let Some(obj) = body.as_object_mut() {
            obj.insert(
                "deviceId".to_string(),
                Value::String(cfg.target_device_id.trim().to_string()),
            );
        }
    }
    body
}

/// Constructs the persisted `companion-config.json` document from installer RCDATA config.
#[must_use]
pub fn build_companion_config_json(cfg: &InstallerConfig) -> Value {
    let mut map = cfg.companion_config.clone().unwrap_or_default();
    let theme = cfg.effective_theme_mode();
    if !theme.is_empty() {
        map.insert("ThemeMode".to_string(), Value::String(theme));
    }
    if map
        .get("ServiceName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        map.insert(
            "ServiceName".to_string(),
            Value::String(cfg.effective_service_name()),
        );
    }
    if map
        .get("BrandName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        map.insert("BrandName".to_string(), Value::String(cfg.brand_name.clone()));
    }
    map.insert(
        "strictAuthenticodeVerify".to_string(),
        Value::Bool(cfg.strict_authenticode_verify),
    );
    if !cfg.effective_server_url().is_empty() {
        map.entry("VitrineServerUrl".to_string())
            .or_insert_with(|| Value::String(cfg.effective_server_url()));
    }
    map.entry("AllowSelfSignedTls".to_string())
        .or_insert_with(|| Value::Bool(cfg.allow_self_signed_tls));
    Value::Object(map)
}

fn append_install_log(log_path: &Path, msg: &str) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

fn scrub_string(s: &mut String) {
    let bytes = unsafe { s.as_bytes_mut() };
    for b in bytes {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

/// Promotes an existing QuickSupport / staged companion directory into a permanent
/// `%ProgramFiles%\<ServiceName>` installation with hardened ACLs and Windows Service.
pub fn promote_companion_installation(
    src_dir: &Path,
    install_dir: &Path,
    svc_name: &str,
    brand_name: &str,
) -> Result<(), String> {
    if !is_safe_directory_no_reparse(src_dir) {
        return Err("Source staging directory failed reparse-point safety verification".to_string());
    }
    fs::create_dir_all(install_dir).map_err(|e| format!("create install dir: {e}"))?;
    if !is_safe_directory_no_reparse(install_dir) {
        return Err("Target install directory failed reparse-point safety verification".to_string());
    }
    harden_admin_only_acl(install_dir).map_err(|e| format!("harden install dir ACL: {e}"))?;

    let comp_svc = format!("{svc_name}-Companion");
    let _ = stop_and_delete_service_native(&comp_svc);
    kill_processes_by_exe_name("vitrine-companion.exe");
    kill_processes_by_exe_name("vitrine-tray.exe");

    for fname in [
        "vitrine-companion.exe",
        "vitrine-tray.exe",
        "companion-config.json",
    ] {
        let src = src_dir.join(fname);
        if src.is_file() {
            fs::copy(&src, install_dir.join(fname))
                .map_err(|e| format!("copy {fname} during promotion: {e}"))?;
        }
    }
    let src_id = src_dir.join("agent-identity.json");
    if src_id.is_file() {
        let bytes = fs::read(&src_id).map_err(|e| format!("read agent-identity.json: {e}"))?;
        write_admin_only_text_file_atomic(&install_dir.join("agent-identity.json"), &bytes)
            .map_err(|e| format!("write hardened agent-identity.json: {e}"))?;
    }

    let companion_exe = install_dir.join("vitrine-companion.exe");
    install_and_start_service_native(
        &comp_svc,
        &format!("{brand_name} Companion Service"),
        &format!("Telemetry, policy enforcement, and automated remediation service for {brand_name}"),
        &companion_exe,
    )
}

/// Executes the full synchronous Windows installation workflow, reporting progress
/// via `on_progress(percent, status_message)`.
pub fn execute_install_pipeline<F>(
    cfg: &InstallerConfig,
    companion_only_default: bool,
    mut on_progress: F,
) -> Result<String, String>
where
    F: FnMut(u8, &str),
{
    let svc_name = cfg.effective_service_name();
    let brand_name = cfg.brand_name.as_str();
    let server_url = cfg.effective_server_url();
    let enrollment_token = cfg.enrollment_token.trim();
    let companion_only = cfg.is_companion_only(companion_only_default);
    let laps_account = cfg.effective_laps_account();

    let prog_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    let install_dir = PathBuf::from(&prog_files).join(&svc_name);
    let log_dir = PathBuf::from(&prog_data).join(&svc_name);
    let log_path = log_dir.join("install.log");

    let mut progress = |pct: u8, msg: &str| {
        append_install_log(&log_path, msg);
        on_progress(pct, msg);
    };

    if server_url.is_empty() || enrollment_token.is_empty() {
        let err = "Missing Vitrine Server URL or provisioning token in executable configuration.";
        append_install_log(&log_path, &format!("ERROR: {err}"));
        return Err(err.to_string());
    }

    progress(
        10,
        "Preparing installation directory & stopping previous companion service...",
    );
    fs::create_dir_all(&install_dir).map_err(|e| format!("Failed creating install dir: {e}"))?;
    if !is_safe_directory_no_reparse(&install_dir) {
        return Err("Refusing installation into unsafe/reparse directory.".to_string());
    }
    harden_admin_only_acl(&install_dir)
        .map_err(|e| format!("Failed hardening install dir ACL: {e}"))?;

    let comp_svc = format!("{svc_name}-Companion");
    let _ = stop_and_delete_service_native(&comp_svc);
    kill_processes_by_exe_name("vitrine-companion.exe");
    kill_processes_by_exe_name("vitrine-tray.exe");

    progress(
        50,
        "Downloading signed Vitrine Companion & Desktop Tray executables...",
    );
    let companion_exe = install_dir.join("vitrine-companion.exe");
    let tray_exe = install_dir.join("vitrine-tray.exe");
    let dev_suffix = if cfg.target_device_id.trim().is_empty() {
        String::new()
    } else {
        format!("&deviceId={}", url_encode_ascii(cfg.target_device_id.trim()))
    };
    let auth_hdrs = [("x-vitrine-enrollment-token", enrollment_token)];

    let comp_url = format!("{server_url}/api/agent/binary?component=companion{dev_suffix}");
    http_download_to_file(
        &comp_url,
        &companion_exe,
        &auth_hdrs,
        cfg.allow_self_signed_tls,
        MAX_AGENT_BINARY_BYTES,
        30_000,
    )
    .map_err(|e| format!("Failed to download vitrine-companion.exe: {e}"))?;

    let tray_url = format!("{server_url}/api/agent/binary?component=tray{dev_suffix}");
    http_download_to_file(
        &tray_url,
        &tray_exe,
        &auth_hdrs,
        cfg.allow_self_signed_tls,
        MAX_AGENT_BINARY_BYTES,
        30_000,
    )
    .map_err(|e| format!("Failed to download vitrine-tray.exe: {e}"))?;

    if cfg.strict_authenticode_verify {
        progress(68, "Verifying Authenticode signatures...");
        for (label, path) in [
            ("vitrine-companion.exe", &companion_exe),
            ("vitrine-tray.exe", &tray_exe),
        ] {
            match verify_authenticode(path, cfg.check_revocation) {
                Ok(st) if st.valid => {}
                Ok(st) => {
                    let _ = fs::remove_file(path);
                    return Err(format!("Strict Authenticode check failed for {label}: {}", st.message));
                }
                Err(e) => {
                    let _ = fs::remove_file(path);
                    return Err(format!("Strict Authenticode check error for {label}: {e}"));
                }
            }
        }
    }

    progress(
        78,
        &format!("Enrolling endpoint with {brand_name} control plane..."),
    );
    let (ip_addr, mac_addr) = get_primary_ipv4_and_mac();
    let smbios = read_smbios_info();
    let ff = collect_windows_form_factor(&smbios);
    let (cpu_model, _cpu_mhz) = read_cpu_registry_info();
    let enroll_body = build_enroll_payload(
        cfg,
        &get_hostname(),
        &get_windows_version_caption(),
        &ip_addr,
        &mac_addr,
        &smbios,
        &ff,
        &cpu_model,
        logical_cpu_cores(),
    );
    let enroll_bytes = serde_json::to_vec(&enroll_body).map_err(|e| e.to_string())?;
    let enroll_resp = http_request(
        &format!("{server_url}/api/agent/enroll"),
        "POST",
        &enroll_bytes,
        &[
            ("Content-Type", "application/json"),
            ("x-vitrine-enrollment-token", enrollment_token),
        ],
        cfg.allow_self_signed_tls,
        15_000,
    )
    .map_err(|e| format!("Endpoint enrollment HTTP error: {e}"))?;

    if !(200..300).contains(&enroll_resp.status_code) {
        return Err(format!(
            "Endpoint enrollment failed (HTTP {}): {}",
            enroll_resp.status_code,
            enroll_resp.body_text()
        ));
    }

    let enroll_json: Value = serde_json::from_slice(&enroll_resp.body)
        .map_err(|e| format!("Invalid enrollment response JSON: {e}"))?;
    if enroll_json
        .get("quietOffboard")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err("Enrollment declined: client organization was offboarded or removed.".to_string());
    }

    let dev_id = enroll_json
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let agent_token = enroll_json
        .get("agentToken")
        .or_else(|| enroll_json.get("agentAuthToken"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if dev_id.is_empty() || agent_token.is_empty() {
        return Err("Enrollment response missing deviceId or agentToken.".to_string());
    }

    let identity_doc = json!({
        "deviceId": dev_id,
        "agentToken": agent_token,
        "agentAuthToken": agent_token,
        "vitrineServerUrl": server_url,
        "tenantId": cfg.tenant_id,
        "serviceName": svc_name,
    });
    let identity_bytes = serde_json::to_vec(&identity_doc).map_err(|e| e.to_string())?;
    write_admin_only_text_file_atomic(&install_dir.join("agent-identity.json"), &identity_bytes)
        .map_err(|e| format!("Failed writing restricted agent-identity.json: {e}"))?;

    if let Some(sig_key) = enroll_json
        .get("updateSigningKey")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| is_valid_ed25519_pubkey_b64(s))
    {
        let _ = write_admin_only_text_file_atomic(
            &install_dir.join("update-signing-key"),
            sig_key.as_bytes(),
        );
    }

    if !companion_only && cfg.laps_auto_create {
        progress(
            86,
            &format!("Configuring managed local administrator account ({laps_account})..."),
        );
        match generate_csprng_laps_password() {
            Ok(mut laps_pw) => {
                // Escrow BEFORE mutating local Windows account so HTTP 409 (already escrowed)
                // never overwrites an existing escrowed LAPS password.
                let mut esc_body = json!({
                    "deviceId": dev_id,
                    "accountName": laps_account,
                    "password": laps_pw,
                })
                .to_string();
                let lr = http_request(
                    &format!("{server_url}/api/agent/laps-escrow"),
                    "POST",
                    esc_body.as_bytes(),
                    &[
                        ("Content-Type", "application/json"),
                        ("x-vitrine-agent-token", &agent_token),
                    ],
                    cfg.allow_self_signed_tls,
                    15_000,
                );
                scrub_string(&mut esc_body);
                match lr {
                    Ok(resp) if (200..300).contains(&resp.status_code) => {
                        append_install_log(
                            &log_path,
                            &format!("LAPS initial credential escrow: HTTP {}", resp.status_code),
                        );
                        if !create_or_update_local_admin_account(&laps_account, &laps_pw) {
                            append_install_log(
                                &log_path,
                                &format!("WARNING: LAPS escrow succeeded, but updating local admin account '{laps_account}' failed."),
                            );
                        }
                    }
                    Ok(resp) if resp.status_code == 409 => {
                        append_install_log(
                            &log_path,
                            &format!("LAPS local account '{laps_account}' left unchanged (already escrowed or disabled by policy)."),
                        );
                    }
                    Ok(resp) => {
                        append_install_log(
                            &log_path,
                            &format!("WARNING: LAPS escrow failed (HTTP {}); local account not modified.", resp.status_code),
                        );
                    }
                    Err(e) => {
                        append_install_log(
                            &log_path,
                            &format!("WARNING: LAPS escrow error ({e}); local account not modified."),
                        );
                    }
                }
                scrub_string(&mut laps_pw);
            }
            Err(e) => {
                append_install_log(
                    &log_path,
                    &format!("WARNING: CSPRNG failure generating LAPS password ({e}); skipping."),
                );
            }
        }
    }

    let tray_base = log_dir.join("tray");
    ensure_hardened_tray_dirs(&tray_base, false)
        .map_err(|e| format!("Failed initializing hardened tray IPC directories: {e}"))?;

    let comp_cfg = build_companion_config_json(cfg);
    let comp_cfg_bytes = serde_json::to_vec(&comp_cfg).map_err(|e| e.to_string())?;
    write_text_file_atomic(&install_dir.join("companion-config.json"), &comp_cfg_bytes)
        .map_err(|e| format!("Failed writing companion-config.json: {e}"))?;

    // Clean up legacy PS1 files if upgrading from an older script-based agent
    let _ = fs::remove_file(install_dir.join("vitrine-companion.ps1"));
    let _ = fs::remove_file(install_dir.join("vitrine-tray.ps1"));

    progress(
        92,
        &format!("Registering & starting {comp_svc} Windows Service..."),
    );
    install_and_start_service_native(
        &comp_svc,
        &format!("{brand_name} Companion Service"),
        &format!("Telemetry, policy enforcement, and automated remediation service for {brand_name}"),
        &companion_exe,
    )
    .map_err(|e| format!("Failed to start Companion service: {e}"))?;

    // Trigger non-blocking FFmpeg codec setup if missing
    if !install_dir.join("codecs").join("ffmpeg.exe").is_file() {
        let _ = Command::new(&companion_exe)
            .arg("--setup-codecs")
            .current_dir(&install_dir)
            .spawn();
    }

    let _ = set_registry_run_value(
        &format!("{svc_name}-Tray"),
        &format!("\"{}\"", tray_exe.display()),
    );
    register_uninstall_entry(
        &svc_name,
        &format!("{brand_name} Endpoint Agent"),
        brand_name,
        &format!("\"{}\" --uninstall", companion_exe.display()),
        &install_dir,
        &companion_exe,
    );

    if cfg.tray_enabled {
        let launched = launch_tray_in_user_session(&tray_exe, &install_dir);
        append_install_log(
            &log_path,
            if launched {
                "Launched vitrine-tray.exe in active user session."
            } else {
                "WARNING: launch_tray_in_user_session returned false; Companion watchdog will retry."
            },
        );
    }

    progress(
        100,
        &format!("{brand_name} installed successfully ({dev_id})."),
    );
    Ok(dev_id)
}

/// Entrypoint shared by both `vitrine-installer-template.exe` and
/// `vitrine-companion-setup-template.exe`.
pub fn run_entry(companion_only_default: bool, cli_args: &[String]) -> i32 {
    let parsed = parse_cli_args(cli_args);

    if parsed.self_test {
        let mode = if companion_only_default {
            "companion-setup"
        } else {
            "full-installer"
        };
        let pw_ok = generate_csprng_laps_password().is_ok();
        let emb_present = read_embedded_config_json().is_some();
        println!(
            "{{\"ok\":true,\"mode\":\"{mode}\",\"csprngOk\":{pw_ok},\"embeddedConfigPresent\":{emb_present}}}"
        );
        return 0;
    }

    let raw_cfg = match read_embedded_config_json() {
        Some(s) => s,
        None => {
            show_error_if_interactive(parsed.silent, "Missing embedded configuration resource.");
            return 1;
        }
    };

    let cfg: InstallerConfig = match serde_json::from_str(&raw_cfg) {
        Ok(c) => c,
        Err(_) => {
            show_error_if_interactive(parsed.silent, "Invalid embedded configuration resource.");
            return 1;
        }
    };

    if let Some(src_dir) = &parsed.promote_source_dir {
        let svc_name = cfg.effective_service_name();
        let prog_files =
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let install_dir = PathBuf::from(prog_files).join(&svc_name);
        return match promote_companion_installation(src_dir, &install_dir, &svc_name, &cfg.brand_name)
        {
            Ok(()) => 0,
            Err(e) => {
                show_error_if_interactive(parsed.silent, &e);
                1
            }
        };
    }

    let silent = parsed.silent || cfg.gui_style.eq_ignore_ascii_case("silent_headless");
    if silent {
        match execute_install_pipeline(&cfg, companion_only_default, |_, _| {}) {
            Ok(_) => 0,
            Err(_) => 1,
        }
    } else {
        run_interactive_gui(&cfg, companion_only_default)
    }
}

#[cfg(windows)]
fn show_error_if_interactive(silent: bool, msg: &str) {
    if silent {
        return;
    }
    use core::ptr;
    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let w_msg = to_wide_null(msg);
    let w_title = to_wide_null("Vitrine RMM Installer");
    unsafe {
        MessageBoxW(ptr::null_mut(), w_msg.as_ptr(), w_title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn show_error_if_interactive(silent: bool, msg: &str) {
    if !silent {
        eprintln!("Vitrine RMM Installer error: {msg}");
    }
}

#[cfg(windows)]
fn run_interactive_gui(cfg: &InstallerConfig, companion_only_default: bool) -> i32 {
    use core::ptr;
    use std::sync::{Arc, Mutex};
    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateSolidBrush, DeleteObject, EndPaint, FillRect, InvalidateRect,
        SetBkColor, SetBkMode, SetTextColor, HBRUSH, HDC, OPAQUE, PAINTSTRUCT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetClientRect, GetMessageW, GetSystemMetrics, GetWindowRect, LoadCursorW, LoadIconW,
        PostMessageW, PostQuitMessage, RegisterClassW, SetWindowPos, SetWindowTextW, ShowWindow,
        TranslateMessage, CW_USEDEFAULT, IDC_ARROW, MSG, SM_CXSCREEN, SM_CYSCREEN, SWP_NOSIZE,
        SWP_NOZORDER, SW_SHOW, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY,
        WM_ERASEBKGND, WM_PAINT, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_DISABLED, WS_MINIMIZEBOX,
        WS_OVERLAPPED, WS_SYSMENU, WS_VISIBLE,
    };

    const WM_INSTALL_PROGRESS: u32 = WM_APP + 10;
    const WM_INSTALL_FINISHED: u32 = WM_APP + 11;
    const ID_BTN_CLOSE: usize = 101;

    struct GuiState {
        status_hwnd: isize,
        close_btn_hwnd: isize,
        bg_brush: isize,
        progress_pct: i32,
        finished: bool,
        success: bool,
        last_status: String,
    }

    static GUI_STATE: std::sync::OnceLock<Arc<Mutex<GuiState>>> = std::sync::OnceLock::new();

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wp: WPARAM,
        lp: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_ERASEBKGND => {
                let hdc = wp as HDC;
                let mut rc: RECT = core::mem::zeroed();
                GetClientRect(hwnd, &mut rc);
                if let Some(st) = GUI_STATE.get() {
                    if let Ok(g) = st.lock() {
                        FillRect(hdc, &rc, g.bg_brush as HBRUSH);
                        return 1;
                    }
                }
                1
            }
            WM_CTLCOLORSTATIC => {
                let hdc = wp as HDC;
                SetBkMode(hdc, OPAQUE as i32);
                SetBkColor(hdc, 0x002A_170F); // #0F172A in BGR
                SetTextColor(hdc, 0x00FC_FAF8);
                if let Some(st) = GUI_STATE.get() {
                    if let Ok(g) = st.lock() {
                        return g.bg_brush;
                    }
                }
                0
            }
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = core::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                let pct = GUI_STATE
                    .get()
                    .and_then(|s| s.lock().ok().map(|g| g.progress_pct))
                    .unwrap_or(0)
                    .clamp(0, 100);
                let track = RECT {
                    left: 24,
                    top: 94,
                    right: 480,
                    bottom: 114,
                };
                let track_br = CreateSolidBrush(0x003B_291E);
                FillRect(hdc, &track, track_br);
                DeleteObject(track_br);

                let fill_w = ((track.right - track.left) * pct) / 100;
                if fill_w > 0 {
                    let bar = RECT {
                        left: track.left,
                        top: track.top,
                        right: track.left + fill_w,
                        bottom: track.bottom,
                    };
                    let fill_br = CreateSolidBrush(0x00F6_823B); // #3B82F6 in BGR
                    FillRect(hdc, &bar, fill_br);
                    DeleteObject(fill_br);
                }
                EndPaint(hwnd, &ps);
                0
            }
            WM_INSTALL_PROGRESS => {
                if let Some(st) = GUI_STATE.get() {
                    if let Ok(mut g) = st.lock() {
                        g.progress_pct = wp as i32;
                        let w_txt = to_wide_null(&g.last_status);
                        SetWindowTextW(g.status_hwnd as HWND, w_txt.as_ptr());
                    }
                }
                InvalidateRect(hwnd, ptr::null(), 0);
                0
            }
            WM_INSTALL_FINISHED => {
                if let Some(st) = GUI_STATE.get() {
                    if let Ok(mut g) = st.lock() {
                        g.finished = true;
                        g.success = wp != 0;
                        EnableWindow(g.close_btn_hwnd as HWND, 1);
                        let lbl = to_wide_null(if g.success { "Finish" } else { "Close" });
                        SetWindowTextW(g.close_btn_hwnd as HWND, lbl.as_ptr());
                        let w_txt = to_wide_null(&g.last_status);
                        SetWindowTextW(g.status_hwnd as HWND, w_txt.as_ptr());
                    }
                }
                InvalidateRect(hwnd, ptr::null(), 1);
                0
            }
            WM_COMMAND => {
                if (wp & 0xFFFF) == ID_BTN_CLOSE {
                    let done = GUI_STATE
                        .get()
                        .and_then(|s| s.lock().ok().map(|g| g.finished))
                        .unwrap_or(false);
                    if done {
                        DestroyWindow(hwnd);
                    }
                }
                0
            }
            WM_CLOSE => {
                let done = GUI_STATE
                    .get()
                    .and_then(|s| s.lock().ok().map(|g| g.finished))
                    .unwrap_or(false);
                if done {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    unsafe {
        let h_inst = GetModuleHandleW(ptr::null());
        let cls = to_wide_null("VitrineInstallerWnd");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: h_inst,
            hIcon: LoadIconW(h_inst, core::ptr::without_provenance(1)),
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: cls.as_ptr(),
        };
        RegisterClassW(&wc);

        let bg_brush = CreateSolidBrush(0x002A_170F);
        let w_title = to_wide_null(&format!("{} Installer", cfg.brand_name));
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            w_title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            520,
            250,
            ptr::null_mut(),
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );
        if hwnd.is_null() {
            DeleteObject(bg_brush);
            return match execute_install_pipeline(cfg, companion_only_default, |_, _| {}) {
                Ok(_) => 0,
                Err(_) => 1,
            };
        }

        let static_cls = to_wide_null("STATIC");
        let btn_cls = to_wide_null("BUTTON");
        let w_brand = to_wide_null(&cfg.brand_name);
        let w_welcome = to_wide_null(&cfg.welcome_text);
        let w_init = to_wide_null("Initializing setup...");
        let w_btn = to_wide_null("Installing...");

        let _ = CreateWindowExW(
            0,
            static_cls.as_ptr(),
            w_brand.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            24,
            20,
            456,
            28,
            hwnd,
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );
        let _ = CreateWindowExW(
            0,
            static_cls.as_ptr(),
            w_welcome.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            24,
            52,
            456,
            26,
            hwnd,
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );
        let status_hwnd = CreateWindowExW(
            0,
            static_cls.as_ptr(),
            w_init.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            24,
            126,
            456,
            36,
            hwnd,
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );
        let close_btn = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            w_btn.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_DISABLED,
            372,
            172,
            108,
            30,
            hwnd,
            ID_BTN_CLOSE as _,
            h_inst,
            ptr::null(),
        );

        let state = Arc::new(Mutex::new(GuiState {
            status_hwnd: status_hwnd as isize,
            close_btn_hwnd: close_btn as isize,
            bg_brush: bg_brush as isize,
            progress_pct: 0,
            finished: false,
            success: false,
            last_status: "Initializing setup...".to_string(),
        }));
        let _ = GUI_STATE.set(Arc::clone(&state));

        let mut rc: RECT = core::mem::zeroed();
        GetWindowRect(hwnd, &mut rc);
        let sw = GetSystemMetrics(SM_CXSCREEN);
        let sh = GetSystemMetrics(SM_CYSCREEN);
        SetWindowPos(
            hwnd,
            ptr::null_mut(),
            (sw - (rc.right - rc.left)) / 2,
            (sh - (rc.bottom - rc.top)) / 2,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER,
        );
        ShowWindow(hwnd, SW_SHOW);

        let hwnd_raw = hwnd as isize;
        let cfg_clone = cfg.clone();
        let st_clone = Arc::clone(&state);
        let worker = std::thread::spawn(move || {
            let res = execute_install_pipeline(&cfg_clone, companion_only_default, |pct, msg| {
                if let Ok(mut g) = st_clone.lock() {
                    g.last_status = msg.to_string();
                }
                PostMessageW(hwnd_raw as HWND, WM_INSTALL_PROGRESS, pct as WPARAM, 0);
            });
            match res {
                Ok(_) => {
                    PostMessageW(hwnd_raw as HWND, WM_INSTALL_FINISHED, 1, 0);
                }
                Err(err) => {
                    if let Ok(mut g) = st_clone.lock() {
                        g.last_status = format!("Installation failed: {err}");
                    }
                    PostMessageW(hwnd_raw as HWND, WM_INSTALL_FINISHED, 0, 0);
                }
            }
        });

        let mut msg: MSG = core::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let _ = worker.join();
        let ok = state.lock().map(|g| g.success).unwrap_or(false);
        DeleteObject(bg_brush);
        if ok { 0 } else { 1 }
    }
}

#[cfg(not(windows))]
fn run_interactive_gui(cfg: &InstallerConfig, companion_only_default: bool) -> i32 {
    match execute_install_pipeline(cfg, companion_only_default, |pct, msg| {
        println!("[{pct:3}%] {msg}");
    }) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("Installation failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_installer_config_and_cli_flags() {
        let cli = parse_cli_args(&[
            "installer.exe".into(),
            "/S".into(),
            "--promote-dir".into(),
            r"C:\Temp\qs".into(),
        ]);
        assert!(cli.silent);
        assert_eq!(cli.promote_source_dir, Some(PathBuf::from(r"C:\Temp\qs")));

        let cfg: InstallerConfig = serde_json::from_str(
            r#"{
                "brandName": "Acme IT",
                "serviceName": "Acme Agent!@#",
                "vitrineServerUrl": "https://rmm.acme.test///",
                "enrollmentToken": "tok-123",
                "tenantId": "t1",
                "strictAuthenticodeVerify": true,
                "lapsAutoCreate": true,
                "lapsAccountName": "Acme Admin!",
                "companionConfig": { "ThemeMode": "dark" }
            }"#,
        )
        .unwrap();

        assert_eq!(cfg.effective_service_name(), "AcmeAgent");
        assert_eq!(cfg.effective_laps_account(), "AcmeAdmin");
        assert_eq!(cfg.effective_server_url(), "https://rmm.acme.test");
        assert_eq!(cfg.effective_theme_mode(), "dark");
        assert!(!cfg.is_companion_only(false));
        assert!(cfg.is_companion_only(true));

        let comp = build_companion_config_json(&cfg);
        assert_eq!(comp["ServiceName"], "AcmeAgent");
        assert_eq!(comp["BrandName"], "Acme IT");
        assert_eq!(comp["ThemeMode"], "dark");
        assert_eq!(comp["strictAuthenticodeVerify"], true);
    }

    #[test]
    fn laps_password_and_pubkey_validation() {
        let pw = generate_csprng_laps_password().unwrap();
        assert_eq!(pw.len(), 26);
        assert!(pw.ends_with("!9vR"));

        let good_key = BASE64_STANDARD.encode([0x11u8; 32]);
        assert!(is_valid_ed25519_pubkey_b64(&good_key));
        assert!(!is_valid_ed25519_pubkey_b64("AAAA"));
    }

    #[test]
    fn enroll_payload_contains_expected_fields() {
        let cfg = InstallerConfig {
            enrollment_token: "enr-1".into(),
            tenant_id: "tenant-a".into(),
            target_device_id: "dev-99".into(),
            ..InstallerConfig::default()
        };
        let smbios = SmbiosInfo {
            manufacturer: "Lenovo".into(),
            model: "ThinkPad X1".into(),
            serial_number: "PF12345".into(),
            bios_version: "1.42".into(),
            chassis_type: 10,
        };
        let ff = WindowsFormFactor {
            chassis_type: 10,
            chassis_label: "Notebook".into(),
            has_battery: true,
            is_virtual_machine: false,
            is_hypervisor_host: false,
            hypervisor_vendor: String::new(),
            os_product_type: "Workstation".into(),
            inferred_role: "laptop".into(),
        };
        let body = build_enroll_payload(
            &cfg,
            "PC-01",
            "Windows 11 Pro",
            "10.0.0.5",
            "AA:BB:CC:DD:EE:FF",
            &smbios,
            &ff,
            "Intel Core Ultra 7",
            16,
        );
        assert_eq!(body["hostname"], "PC-01");
        assert_eq!(body["deviceRole"], "laptop");
        assert_eq!(body["deviceId"], "dev-99");
        assert_eq!(body["hardwareDetails"]["system"]["serialNumber"], "PF12345");
    }
}
