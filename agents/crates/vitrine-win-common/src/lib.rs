//! `vitrine-win-common` — shared Windows security, ACL hardening, reparse-point safety,
//! Authenticode verification, RT_RCDATA ID 101 config loading, WinHTTP sync client,
//! Windows Service / Registry / LAPS / SMBIOS helpers, and `build.rs` windres tooling.
//!
//! All pure-logic helpers are unit-testable on Linux hosts; Win32 FFI implementations
//! compile cleanly for `x86_64-pc-windows-gnullvm` (UCRT only, zero `msvcrt.dll`).

pub mod build_support;
pub mod path_util;
pub mod rcdata;
pub mod security;
pub mod service;
pub mod sysinfo;
pub mod winhttp;

pub use rcdata::{EMBEDDED_CONFIG_RESOURCE_ID, MAX_EMBEDDED_CONFIG_BYTES};
pub use security::{
    ensure_hardened_tray_dirs, grant_user_sid_read_exec_acl, grant_users_modify_acl,
    grant_users_read_exec_acl, harden_admin_only_acl, is_safe_directory_no_reparse,
    is_win_process_elevated, verify_authenticode, write_admin_only_text_file_atomic,
    write_text_file_atomic, AuthenticodeStatus, WinCommonError,
};

#[cfg(feature = "core")]
pub use rcdata::{load_embedded_companion_config, parse_companion_config_from_rcdata_bytes};
