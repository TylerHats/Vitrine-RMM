//! Windows DACL hardening, reparse-point-safe directory validation, Authenticode
//! (`WinVerifyTrust`) verification, atomic admin-only file writes, CSPRNG, and
//! hardened tray IPC directory setup.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::path_util::build_user_sid_read_exec_sddl;

/// Protected DACL: SYSTEM & Built-in Administrators Full Control only.
pub const SDDL_ADMIN_ONLY: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// Protected DACL: SYSTEM/Admins Full Control; Built-in Users Read+Execute (`0x1200A9`).
pub const SDDL_USERS_READ_EXEC: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;BU)";
/// Protected DACL: SYSTEM/Admins Full Control; Built-in Users Modify (`0x1301BF`).
pub const SDDL_USERS_MODIFY: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301BF;;;BU)";
/// Protected DACL for single files (no container inherit): SYSTEM/Admins Full Control only.
pub const SDDL_FILE_ADMIN_ONLY: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

#[derive(Debug, Error)]
pub enum WinCommonError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid path or reparse-point detected: {0}")]
    UnsafePath(String),
    #[error("invalid SID string: {0}")]
    InvalidSid(String),
    #[error("Win32 security error: {0}")]
    Security(String),
    #[error("Authenticode verification failed: {0}")]
    AuthenticodeFailed(String),
    #[error("unsupported platform for Win32 operation")]
    UnsupportedPlatform,
}

/// Result of a `WinVerifyTrust` Authenticode check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticodeStatus {
    pub valid: bool,
    pub status_code: i32,
    pub message: String,
}

/// Hardens a directory or file DACL so only `NT AUTHORITY\SYSTEM` and
/// `BUILTIN\Administrators` have Full Control (`%ProgramFiles%\<ServiceName>`).
pub fn harden_admin_only_acl(path: &Path) -> Result<(), WinCommonError> {
    apply_sddl_to_path(path, SDDL_ADMIN_ONLY)
}

/// Grants `SYSTEM`/`Administrators` Full Control and `BUILTIN\Users` Read+Execute.
pub fn grant_users_read_exec_acl(path: &Path) -> Result<(), WinCommonError> {
    apply_sddl_to_path(path, SDDL_USERS_READ_EXEC)
}

/// Grants `SYSTEM`/`Administrators` Full Control and `BUILTIN\Users` Modify.
pub fn grant_users_modify_acl(path: &Path) -> Result<(), WinCommonError> {
    apply_sddl_to_path(path, SDDL_USERS_MODIFY)
}

/// Grants `SYSTEM`/`Administrators` Full Control and a specific validated SID Read+Execute.
pub fn grant_user_sid_read_exec_acl(path: &Path, user_sid: &str) -> Result<(), WinCommonError> {
    let sddl = build_user_sid_read_exec_sddl(user_sid)
        .ok_or_else(|| WinCommonError::InvalidSid(user_sid.to_string()))?;
    apply_sddl_to_path(path, &sddl)
}

/// Applies a protected SDDL DACL to `path` using handle-verified reparse-point checks
/// (`CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)` +
/// `GetFinalPathNameByHandleW` verification + `SetSecurityInfo`), preventing TOCTOU symlink swaps.
#[cfg(windows)]
pub fn apply_sddl_to_path(path: &Path, sddl: &str) -> Result<(), WinCommonError> {
    use core::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
    };

    use crate::path_util::{
        from_wide_slice, normalize_win_dos_path_for_compare, to_wide_null,
        win_paths_equal_insensitive,
    };

    const SDDL_REVISION_1: u32 = 1;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;

    let path_str = path.to_string_lossy();
    if path_str.is_empty() || sddl.is_empty() {
        return Err(WinCommonError::UnsafePath(path_str.into_owned()));
    }
    let w_path = to_wide_null(&path_str);
    let w_sddl = to_wide_null(sddl);

    unsafe {
        let mut p_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut p_sd,
            ptr::null_mut(),
        ) == 0
            || p_sd.is_null()
        {
            return Err(WinCommonError::Security(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string(),
            ));
        }

        let mut p_dacl: *mut ACL = ptr::null_mut();
        let mut dacl_present = 0i32;
        let mut dacl_defaulted = 0i32;
        let got_dacl = GetSecurityDescriptorDacl(
            p_sd,
            &mut dacl_present,
            &mut p_dacl,
            &mut dacl_defaulted,
        ) != 0
            && dacl_present != 0
            && !p_dacl.is_null();

        if !got_dacl {
            LocalFree(p_sd);
            return Err(WinCommonError::Security(
                "GetSecurityDescriptorDacl failed".to_string(),
            ));
        }

        let expected = resolve_expected_dos_path(&w_path);
        if expected.is_empty() {
            LocalFree(p_sd);
            return Err(WinCommonError::UnsafePath(path_str.into_owned()));
        }

        let h_file = CreateFileW(
            w_path.as_ptr(),
            WRITE_DAC | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        );
        if h_file == INVALID_HANDLE_VALUE {
            LocalFree(p_sd);
            return Err(WinCommonError::Io(io::Error::last_os_error()));
        }

        let mut bhfi: BY_HANDLE_FILE_INFORMATION = core::mem::zeroed();
        let mut safe_target = GetFileInformationByHandle(h_file, &mut bhfi) != 0
            && (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;

        if safe_target {
            let final_len = GetFinalPathNameByHandleW(
                h_file,
                ptr::null_mut(),
                0,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            );
            if final_len == 0 {
                safe_target = false;
            } else {
                let mut final_buf = vec![0u16; final_len as usize];
                let got = GetFinalPathNameByHandleW(
                    h_file,
                    final_buf.as_mut_ptr(),
                    final_len,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                );
                if got == 0 || got >= final_len {
                    safe_target = false;
                } else {
                    let final_str = from_wide_slice(&final_buf[..got as usize]);
                    let final_norm = normalize_win_dos_path_for_compare(&final_str);
                    if !win_paths_equal_insensitive(&final_norm, &expected) {
                        safe_target = false;
                    }
                }
            }
        }

        let result = if !safe_target {
            Err(WinCommonError::UnsafePath(path_str.into_owned()))
        } else {
            let st = SetSecurityInfo(
                h_file,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                p_dacl,
                ptr::null_mut(),
            );
            if st == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(WinCommonError::Security(format!(
                    "SetSecurityInfo failed (Win32 {st})"
                )))
            }
        };

        CloseHandle(h_file);
        LocalFree(p_sd);
        result
    }
}

#[cfg(windows)]
unsafe fn resolve_expected_dos_path(w_path: &[u16]) -> String {
    use core::ptr;
    use windows_sys::Win32::Storage::FileSystem::{GetFullPathNameW, GetLongPathNameW};

    use crate::path_util::{from_wide_slice, normalize_win_dos_path_for_compare};

    let full_len = GetFullPathNameW(w_path.as_ptr(), 0, ptr::null_mut(), ptr::null_mut());
    if full_len == 0 {
        return String::new();
    }
    let mut full_buf = vec![0u16; full_len as usize];
    let got_full = GetFullPathNameW(
        w_path.as_ptr(),
        full_len,
        full_buf.as_mut_ptr(),
        ptr::null_mut(),
    );
    if got_full == 0 || got_full >= full_len {
        return String::new();
    }
    full_buf.truncate(got_full as usize);
    full_buf.push(0);

    let long_len = GetLongPathNameW(full_buf.as_ptr(), ptr::null_mut(), 0);
    if long_len > 0 {
        let mut long_buf = vec![0u16; long_len as usize];
        let got_long = GetLongPathNameW(full_buf.as_ptr(), long_buf.as_mut_ptr(), long_len);
        if got_long > 0 && got_long < long_len {
            let s = from_wide_slice(&long_buf[..got_long as usize]);
            return normalize_win_dos_path_for_compare(&s);
        }
    }
    let s = from_wide_slice(&full_buf);
    normalize_win_dos_path_for_compare(&s)
}

#[cfg(not(windows))]
pub fn apply_sddl_to_path(path: &Path, sddl: &str) -> Result<(), WinCommonError> {
    if !path.exists() {
        return Err(WinCommonError::UnsafePath(path.display().to_string()));
    }
    if sddl.is_empty() {
        return Err(WinCommonError::Security("empty SDDL".to_string()));
    }
    if !is_safe_directory_no_reparse(path) && path.symlink_metadata()?.file_type().is_symlink() {
        return Err(WinCommonError::UnsafePath(path.display().to_string()));
    }
    Ok(())
}

/// Handle-verified directory check ensuring `path` is a real directory with NO
/// NTFS reparse points / junctions / symlinks anywhere along its resolved path
/// (matching `isSafeDirectoryNoReparse` in `vitrine-common.hpp`).
#[cfg(windows)]
#[must_use]
pub fn is_safe_directory_no_reparse(path: &Path) -> bool {
    use core::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        VOLUME_NAME_DOS,
    };

    use crate::path_util::{
        from_wide_slice, normalize_win_dos_path_for_compare, to_wide_null,
        win_paths_equal_insensitive,
    };

    let path_str = path.to_string_lossy();
    if path_str.is_empty() {
        return false;
    }
    let w_path = to_wide_null(&path_str);

    unsafe {
        let expected = resolve_expected_dos_path(&w_path);
        if expected.is_empty() {
            return false;
        }
        let h_dir = CreateFileW(
            w_path.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        );
        if h_dir == INVALID_HANDLE_VALUE {
            return false;
        }

        let mut bhfi: BY_HANDLE_FILE_INFORMATION = core::mem::zeroed();
        let mut ok = false;
        if GetFileInformationByHandle(h_dir, &mut bhfi) != 0
            && (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        {
            let final_len = GetFinalPathNameByHandleW(
                h_dir,
                ptr::null_mut(),
                0,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            );
            if final_len > 0 {
                let mut final_buf = vec![0u16; final_len as usize];
                let got = GetFinalPathNameByHandleW(
                    h_dir,
                    final_buf.as_mut_ptr(),
                    final_len,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                );
                if got > 0 && got < final_len {
                    let actual = normalize_win_dos_path_for_compare(&from_wide_slice(
                        &final_buf[..got as usize],
                    ));
                    ok = !actual.is_empty() && win_paths_equal_insensitive(&actual, &expected);
                }
            }
        }
        CloseHandle(h_dir);
        ok
    }
}

/// Host/Unix equivalent for unit testing: verifies `path` is a real directory
/// without symlinks on any existing prefix.
#[cfg(not(windows))]
#[must_use]
pub fn is_safe_directory_no_reparse(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    // Verify no parent component in `path` was a symlink redirect
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(m) = fs::symlink_metadata(&cur) {
            if m.file_type().is_symlink() {
                return false;
            }
        }
    }
    canon.is_dir()
}

/// Verifies the Windows Authenticode signature of `file_path` via `WinVerifyTrust`
/// (`WINTRUST_ACTION_GENERIC_VERIFY_V2`).
#[cfg(windows)]
pub fn verify_authenticode(
    file_path: &Path,
    check_revocation: bool,
) -> Result<AuthenticodeStatus, WinCommonError> {
    use core::ptr;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN, WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN,
        WTD_SAFER_FLAG, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    use crate::path_util::to_wide_null;

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let w_path = to_wide_null(&file_path.to_string_lossy());
    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = core::mem::zeroed();
        file_info.cbStruct = core::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = w_path.as_ptr();

        let mut policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let mut wt: WINTRUST_DATA = core::mem::zeroed();
        wt.cbStruct = core::mem::size_of::<WINTRUST_DATA>() as u32;
        wt.dwUIChoice = WTD_UI_NONE;
        wt.fdwRevocationChecks = if check_revocation {
            WTD_REVOKE_WHOLECHAIN
        } else {
            WTD_REVOKE_NONE
        };
        wt.dwUnionChoice = WTD_CHOICE_FILE;
        wt.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        wt.dwStateAction = WTD_STATEACTION_VERIFY;
        wt.dwProvFlags = WTD_SAFER_FLAG
            | if check_revocation {
                WTD_REVOCATION_CHECK_CHAIN
            } else {
                0
            };

        let status = WinVerifyTrust(
            ptr::null_mut(),
            &mut policy_guid,
            (&mut wt as *mut WINTRUST_DATA).cast(),
        );
        wt.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            ptr::null_mut(),
            &mut policy_guid,
            (&mut wt as *mut WINTRUST_DATA).cast(),
        );

        if status == ERROR_SUCCESS as i32 {
            Ok(AuthenticodeStatus {
                valid: true,
                status_code: status,
                message: "Valid".to_string(),
            })
        } else {
            let msg = format!("WinVerifyTrust failed (0x{:08X})", status as u32);
            Ok(AuthenticodeStatus {
                valid: false,
                status_code: status,
                message: msg,
            })
        }
    }
}

#[cfg(not(windows))]
pub fn verify_authenticode(
    _file_path: &Path,
    _check_revocation: bool,
) -> Result<AuthenticodeStatus, WinCommonError> {
    Err(WinCommonError::UnsupportedPlatform)
}

/// Fills `buf` with cryptographically secure random bytes (`BCryptGenRandom` on Windows).
#[cfg(windows)]
pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), WinCommonError> {
    use core::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };

    if buf.is_empty() {
        return Ok(());
    }
    let st = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st == 0 {
        Ok(())
    } else {
        Err(WinCommonError::Security(format!(
            "BCryptGenRandom failed (0x{:08X})",
            st as u32
        )))
    }
}

#[cfg(not(windows))]
pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), WinCommonError> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom")?;
    f.read_exact(buf)?;
    Ok(())
}

/// Generates `num_bytes` CSPRNG bytes formatted as lowercase hex.
#[must_use]
pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    if fill_random_bytes(&mut buf).is_err() {
        // Fallback entropy only if OS RNG unavailable
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((t >> ((i % 16) * 8)) ^ (i as u128 * 37)) as u8;
        }
    }
    hex::encode(buf)
}

/// Atomically writes `content` to `path` via a sibling temporary file + replace,
/// refusing to overwrite a reparse point / symlink.
pub fn write_text_file_atomic(path: &Path, content: &[u8]) -> Result<(), WinCommonError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(WinCommonError::UnsafePath(path.display().to_string()));
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default(),
        std::process::id(),
        random_hex(6)
    );
    let tmp = path.with_file_name(tmp_name);
    fs::write(&tmp, content)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(WinCommonError::Io(e));
    }
    Ok(())
}

/// Atomically writes `content` to `path` with an admin-only protected DACL
/// (`SYSTEM` + `Administrators` Full Control only).
pub fn write_admin_only_text_file_atomic(
    path: &Path,
    content: &[u8],
) -> Result<(), WinCommonError> {
    write_text_file_atomic(path, content)?;
    #[cfg(windows)]
    {
        apply_sddl_to_path(path, SDDL_FILE_ADMIN_ONLY)?;
    }
    Ok(())
}

/// Initializes hardened `tray\inbox` (Users Read+Exec) and `tray\outbox` (Users Modify)
/// directories with reparse-point safety verification.
pub fn ensure_hardened_tray_dirs(
    tray_base: &Path,
    is_user_local: bool,
) -> Result<(PathBuf, PathBuf), WinCommonError> {
    fs::create_dir_all(tray_base)?;
    if !is_safe_directory_no_reparse(tray_base) {
        return Err(WinCommonError::UnsafePath(tray_base.display().to_string()));
    }
    if !is_user_local {
        grant_users_read_exec_acl(tray_base)?;
    }
    let inbox = tray_base.join("inbox");
    let outbox = tray_base.join("outbox");
    fs::create_dir_all(&inbox)?;
    fs::create_dir_all(&outbox)?;
    if !is_safe_directory_no_reparse(&inbox) {
        return Err(WinCommonError::UnsafePath(inbox.display().to_string()));
    }
    if !is_safe_directory_no_reparse(&outbox) {
        return Err(WinCommonError::UnsafePath(outbox.display().to_string()));
    }
    if !is_user_local {
        grant_users_read_exec_acl(&inbox)?;
        grant_users_modify_acl(&outbox)?;
    }
    Ok((inbox, outbox))
}

/// Returns `true` if the current Windows process holds an elevated token.
#[cfg(windows)]
#[must_use]
pub fn is_win_process_elevated() -> bool {
    use core::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut h_tok: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_tok) == 0 || h_tok.is_null() {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = core::mem::zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            h_tok,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            core::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        ) != 0;
        CloseHandle(h_tok);
        ok && elev.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn is_win_process_elevated() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_directory_and_hardened_tray_dirs_reject_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let tray_base = tmp.path().join("tray");
        let (inbox, outbox) = ensure_hardened_tray_dirs(&tray_base, false).unwrap();
        assert!(is_safe_directory_no_reparse(&tray_base));
        assert!(is_safe_directory_no_reparse(&inbox));
        assert!(is_safe_directory_no_reparse(&outbox));

        write_admin_only_text_file_atomic(&inbox.join("status.json"), b"{\"ok\":true}").unwrap();
        assert_eq!(
            fs::read_to_string(inbox.join("status.json")).unwrap(),
            "{\"ok\":true}"
        );

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let link = tmp.path().join("evil_link");
            std::os::unix::fs::symlink(outside.path(), &link).unwrap();
            assert!(!is_safe_directory_no_reparse(&link));
            assert!(ensure_hardened_tray_dirs(&link, false).is_err());
        }
    }

    #[test]
    fn csprng_random_hex_generates_distinct_lengths() {
        let a = random_hex(16);
        let b = random_hex(16);
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert_ne!(a, b);
    }
}
