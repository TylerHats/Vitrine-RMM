//! `vitrine-quicksupport` — Single-binary Windows QuickSupport on-demand launcher:
//! - Embeds companion + tray template binaries (`VITRINE_QS_EMBED_DIR` at build time,
//!   with safe non-empty fallback stubs for standalone builds/tests).
//! - Atomic single-use session code claim (`409 Conflict` replay rejection).
//! - Compact status/session window morphing into a draggable, work-area-clamped docked toolbar.
//! - Ad-hoc elevation (`ShellExecuteExW("runas")` UAC prompt + `CreateProcessWithLogonW`
//!   tech-supplied credentials with locked `%SystemRoot%\Temp` admin-only staging).
//! - `--install-service` permanent fleet promotion.

pub mod config;
pub mod embed;
pub mod security;

#[cfg(windows)]
pub mod ui_win;
