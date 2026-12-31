//! `vitrine-tray` — lightweight, synchronous Win32 system tray UI, dynamic menu,
//! Light/Dark theme engine (`AppsUseLightTheme` / `SystemUsesLightTheme` + `uxtheme.dll`),
//! Notice / Reboot Snooze modal (`banner-ack`), Two-Way Remote Consent modal
//! (`consent-response`), and Dedicated Live Chat Popout window with attachments (up to
//! 25 MiB), screenshot capture, animated 3-dot typing indicator, and throttled typing preview.

pub mod chat;
pub mod config;
pub mod ipc;
pub mod theme;

#[cfg(windows)]
pub mod ui_win;
