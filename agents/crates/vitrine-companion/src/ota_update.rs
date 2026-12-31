//! Verified Windows OTA self-update workflow built on `vitrine_core::crypto`
//! (Ed25519 signature verification), `vitrine_core::ota` (anti-downgrade + `.ota.prev`
//! atomic swap & rollback watchdog), `vitrine_core::transport::HttpFallbackClient`,
//! and `vitrine_win_common::security::verify_authenticode`.

use std::fs;
use std::path::Path;
#[cfg(windows)]
use std::process::Command;

use vitrine_core::crypto::verify_ota_signature;
use vitrine_core::ota::{check_anti_downgrade, OtaStateMachine};
use vitrine_core::protocol::OtaUpdateAnnouncement;
use vitrine_core::transport::HttpFallbackClient;
use vitrine_win_common::path_util::is_valid_pe_header;
use vitrine_win_common::security::{
    is_safe_directory_no_reparse, verify_authenticode, write_admin_only_text_file_atomic,
};

pub const MAX_OTA_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// Pins `update-signing-key` on disk if not already set (TOFU pinning matching `vitrine-companion.cpp`).
pub fn pin_update_signing_key_if_unset(self_dir: &Path, key_b64: &str) {
    let trimmed = key_b64.trim();
    if trimmed.is_empty() {
        return;
    }
    let key_path = self_dir.join("update-signing-key");
    if key_path.exists() {
        return;
    }
    if vitrine_core::crypto::decode_base64_ascii_ws(trimmed)
        .map(|v| v.len() == 32)
        .unwrap_or(false)
    {
        let _ = write_admin_only_text_file_atomic(&key_path, trimmed.as_bytes());
    }
}

/// Loads the pinned Ed25519 OTA signing public key from `<self_dir>/update-signing-key`.
#[must_use]
pub fn load_pinned_update_signing_key(self_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(self_dir.join("update-signing-key")).ok()?;
    let trimmed = raw.trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Triggers a detached Windows service restart (`sc.exe stop` + `sc.exe start`) after OTA swap.
pub fn trigger_windows_service_restart(svc_name: &str) {
    #[cfg(windows)]
    {
        let full_svc = format!("{svc_name}-Companion");
        let cmd = format!(
            "timeout /t 2 /nobreak >nul & sc.exe stop \"{full_svc}\" >nul 2>&1 & timeout /t 2 /nobreak >nul & sc.exe start \"{full_svc}\" >nul 2>&1"
        );
        let _ = Command::new(r"C:\Windows\System32\cmd.exe")
            .args(["/C", &cmd])
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = svc_name;
    }
}

/// Executes a verified Windows OTA update:
/// 1. Validates reparse-point safety of `self_dir`.
/// 2. Downloads new companion binary via `HttpFallbackClient::download_to_file_verified`.
/// 3. Verifies PE header + SHA-256 + Ed25519 OTA signature (`vitrine-ota-v1`).
/// 4. Enforces anti-downgrade policy (`check_anti_downgrade`).
/// 5. Optionally verifies Authenticode (`WinVerifyTrust`) if `strict_authenticode_verify` is set.
/// 6. Atomically swaps binary via `OtaStateMachine::stage_and_swap` (creating `.ota.prev` & `ota-pending.json`).
/// 7. Schedules Windows service restart.
#[allow(clippy::too_many_arguments)]
pub async fn perform_windows_ota_update(
    http: &HttpFallbackClient,
    self_dir: &Path,
    current_exe: &Path,
    current_version: &str,
    svc_name: &str,
    announcement: &OtaUpdateAnnouncement,
    pinned_pubkey_b64: Option<&str>,
    strict_authenticode_verify: bool,
    allow_downgrade: bool,
) -> Result<(), String> {
    if !is_safe_directory_no_reparse(self_dir) {
        return Err("Refusing OTA update in unsafe/reparse directory".to_string());
    }
    let target_version = announcement.target_version.trim();
    if target_version.is_empty() {
        return Err("OTA announcement missing targetVersion".to_string());
    }

    let staged_exe = self_dir.join("vitrine-companion.exe.ota.new");
    let _ = fs::remove_file(&staged_exe);

    let (bytes_written, actual_sha) = http
        .download_to_file_verified(
            "/api/agent/binary?component=companion",
            &staged_exe,
            MAX_OTA_BINARY_BYTES,
        )
        .await
        .map_err(|e| format!("OTA download failed: {e}"))?;

    if bytes_written < 64 * 1024 {
        let _ = fs::remove_file(&staged_exe);
        return Err("Downloaded OTA binary unexpectedly small".to_string());
    }

    let hdr_bytes = fs::read(&staged_exe)
        .map(|b| b[..b.len().min(512)].to_vec())
        .unwrap_or_default();
    if !is_valid_pe_header(&hdr_bytes) {
        let _ = fs::remove_file(&staged_exe);
        return Err("Downloaded OTA artifact is not a valid Windows PE executable".to_string());
    }

    if let Some(expected_sha) = announcement
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            let _ = fs::remove_file(&staged_exe);
            return Err("OTA binary SHA-256 mismatch".to_string());
        }
    }

    let authenticode_signed = announcement.signed.unwrap_or(false);
    let mut has_valid_sig = false;
    if let Some(pub_b64) = pinned_pubkey_b64 {
        let sig_b64 = announcement
            .signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                let _ = fs::remove_file(&staged_exe);
                "Pinned OTA signing key requires Ed25519 signature".to_string()
            })?;
        verify_ota_signature(pub_b64, sig_b64, &actual_sha, target_version, authenticode_signed)
            .map_err(|e| {
                let _ = fs::remove_file(&staged_exe);
                format!("Ed25519 OTA signature verification failed: {e}")
            })?;
        has_valid_sig = true;
    }

    check_anti_downgrade(current_version, target_version, allow_downgrade, has_valid_sig)
        .map_err(|e| {
            let _ = fs::remove_file(&staged_exe);
            e.to_string()
        })?;

    if strict_authenticode_verify {
        match verify_authenticode(&staged_exe, false) {
            Ok(st) if st.valid => {}
            Ok(st) => {
                let _ = fs::remove_file(&staged_exe);
                return Err(format!("Strict Authenticode check failed: {}", st.message));
            }
            Err(e) => {
                let _ = fs::remove_file(&staged_exe);
                return Err(format!("Strict Authenticode check error: {e}"));
            }
        }
    }

    let ota = OtaStateMachine::new(current_exe, self_dir, Some(self_dir.join("vitrine-tray.exe")));
    ota.stage_and_swap(&staged_exe, current_version, target_version, true, false)
        .map_err(|e| format!("Atomic OTA swap failed: {e}"))?;

    trigger_windows_service_restart(svc_name);
    Ok(())
}
