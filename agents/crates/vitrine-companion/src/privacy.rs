//! Privacy Lock & Screen Blank controller (`WDA_EXCLUDEFROMCAPTURE` + `WH_KEYBOARD_LL` /
//! `WH_MOUSE_LL` + `mfplay.dll` video hold playback).
//!
//! Reference parity: `backend/windows-agent/win_privacy.hpp`.

use vitrine_core::protocol::HoldThemePayload;

/// Magic `dwExtraInfo` tag stamped on technician-injected `SendInput` events so the
/// low-level keyboard/mouse hooks pass remote technician input while blocking local users.
pub const VITRINE_INJECTED_INPUT_TAG: usize = 0x5649_5452;

/// `SetWindowDisplayAffinity` flag hiding the privacy curtain from DXGI/GDI screen capture.
pub const VITRINE_WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldThemeConfig {
    pub mode: String, // "black" | "branded_message" | "video"
    pub background_color: String,
    pub accent_color: String,
    pub text_color: String,
    pub title: String,
    pub message: String,
    pub local_video_path: Option<String>,
    pub play_audio: bool,
    pub loop_video: bool,
    pub show_message_overlay: bool,
}

impl Default for HoldThemeConfig {
    fn default() -> Self {
        Self {
            mode: "black".to_string(),
            background_color: "#0b1120".to_string(),
            accent_color: "#3b82f6".to_string(),
            text_color: "#f8fafc".to_string(),
            title: "Maintenance in Progress".to_string(),
            message: "Your IT technician is working on this device. Screen input and display are paused for privacy.".to_string(),
            local_video_path: None,
            play_audio: false,
            loop_video: true,
            show_message_overlay: true,
        }
    }
}

impl HoldThemeConfig {
    #[must_use]
    pub fn from_payload(p: Option<&HoldThemePayload>, local_video_path: Option<String>) -> Self {
        let mut cfg = Self::default();
        let Some(p) = p else {
            return cfg;
        };
        let mode_low = p.mode.trim().to_ascii_lowercase();
        if matches!(mode_low.as_str(), "black" | "branded_message" | "video") {
            cfg.mode = mode_low;
        }
        if let Some(bg) = p.background_color.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cfg.background_color = bg.to_string();
        }
        if let Some(ac) = p.accent_color.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cfg.accent_color = ac.to_string();
        }
        if let Some(tc) = p.text_color.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cfg.text_color = tc.to_string();
        }
        if let Some(t) = p.title.as_deref().filter(|s| !s.is_empty()) {
            cfg.title = t.to_string();
        }
        if let Some(m) = p.message.as_deref().filter(|s| !s.is_empty()) {
            cfg.message = m.to_string();
        }
        cfg.local_video_path = local_video_path;
        cfg.play_audio = p.play_audio.unwrap_or(false);
        cfg.loop_video = p.loop_video.unwrap_or(true);
        cfg.show_message_overlay = p.show_message_overlay.unwrap_or(true);
        cfg
    }
}

/// Parses `#RGB` or `#RRGGBB` hex colors into Win32 `COLORREF` (`0x00BBGGRR`).
#[must_use]
pub fn parse_hex_colorref(hex: &str, fallback: u32) -> u32 {
    let s = hex.trim().trim_start_matches('#');
    let expanded = if s.len() == 3 {
        let mut e = String::with_capacity(6);
        for c in s.chars() {
            e.push(c);
            e.push(c);
        }
        e
    } else {
        s.to_string()
    };
    if expanded.len() != 6 {
        return fallback;
    }
    let Ok(rgb) = u32::from_str_radix(&expanded, 16) else {
        return fallback;
    };
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    (b << 16) | (g << 8) | r
}

/// Manages privacy input blocking (`WH_KEYBOARD_LL`/`WH_MOUSE_LL`) and screen blanking
/// (`WDA_EXCLUDEFROMCAPTURE` + optional `mfplay.dll` video playback) on Windows.
pub struct WinPrivacyController {
    #[cfg(windows)]
    inner: win_impl::PrivacyInner,
    #[cfg(not(windows))]
    block_input: bool,
    #[cfg(not(windows))]
    blank_screen: bool,
}

impl Default for WinPrivacyController {
    fn default() -> Self {
        Self::new()
    }
}

impl WinPrivacyController {
    #[must_use]
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            inner: win_impl::PrivacyInner::new(),
            #[cfg(not(windows))]
            block_input: false,
            #[cfg(not(windows))]
            blank_screen: false,
        }
    }

    pub fn apply_state(&mut self, block_input: bool, blank_screen: bool, theme: HoldThemeConfig) {
        #[cfg(windows)]
        {
            self.inner.apply_state(block_input, blank_screen, theme);
        }
        #[cfg(not(windows))]
        {
            let _ = theme;
            self.block_input = block_input;
            self.blank_screen = blank_screen;
        }
    }

    pub fn reset(&mut self) {
        self.apply_state(false, false, HoldThemeConfig::default());
    }

    #[must_use]
    pub fn is_input_blocked(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_input_blocked()
        }
        #[cfg(not(windows))]
        {
            self.block_input
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use core::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect, InvalidateRect,
        SetBkMode, SetTextColor, DT_CENTER, DT_VCENTER, DT_WORDBREAK, PAINTSTRUCT, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetClientRect, GetMessageW, GetSystemMetrics, PeekMessageW, PostQuitMessage,
        PostThreadMessageW, RegisterClassW, SetWindowPos, SetWindowsHookExW, ShowWindow,
        TranslateMessage, UnhookWindowsHookEx, HHOOK, HWND_TOPMOST, KBDLLHOOKSTRUCT, MSG,
        MSLLHOOKSTRUCT, PM_NOREMOVE, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SW_SHOWNOACTIVATE, WH_KEYBOARD_LL, WH_MOUSE_LL,
        WM_APP, WM_PAINT, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    };

    use super::{
        parse_hex_colorref, HoldThemeConfig, VITRINE_INJECTED_INPUT_TAG,
        VITRINE_WDA_EXCLUDEFROMCAPTURE,
    };

    const WM_APPLY_STATE: u32 = WM_APP + 101;
    const WM_SHUTDOWN: u32 = WM_APP + 103;

    static INPUT_BLOCKED: AtomicBool = AtomicBool::new(false);
    static ACTIVE_THEME: Mutex<Option<HoldThemeConfig>> = Mutex::new(None);

    unsafe extern "system" fn ll_kbd_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if code == 0 && lp != 0 && INPUT_BLOCKED.load(Ordering::Relaxed) {
            let ks = &*(lp as *const KBDLLHOOKSTRUCT);
            if ks.dwExtraInfo != VITRINE_INJECTED_INPUT_TAG {
                return 1;
            }
        }
        CallNextHookEx(ptr::null_mut(), code, wp, lp)
    }

    unsafe extern "system" fn ll_mouse_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if code == 0 && lp != 0 && INPUT_BLOCKED.load(Ordering::Relaxed) {
            let ms = &*(lp as *const MSLLHOOKSTRUCT);
            if ms.dwExtraInfo != VITRINE_INJECTED_INPUT_TAG {
                return 1;
            }
        }
        CallNextHookEx(ptr::null_mut(), code, wp, lp)
    }

    unsafe extern "system" fn overlay_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wp: WPARAM,
        lp: LPARAM,
    ) -> LRESULT {
        if msg == WM_PAINT {
            let mut ps: PAINTSTRUCT = core::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = core::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            let theme = ACTIVE_THEME
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_default();
            let bg_col = if theme.mode == "black" {
                0x0000_0000
            } else {
                parse_hex_colorref(&theme.background_color, 0x0020_110B)
            };
            let br = CreateSolidBrush(bg_col);
            FillRect(hdc, &rc, br);
            DeleteObject(br);

            if theme.mode != "black" && theme.show_message_overlay {
                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, parse_hex_colorref(&theme.text_color, 0x00FC_FAF8));
                let full_txt = format!("{}\r\n\r\n{}", theme.title, theme.message);
                let mut w_txt = to_wide_null(&full_txt);
                DrawTextW(
                    hdc,
                    w_txt.as_mut_ptr(),
                    -1,
                    &mut rc,
                    DT_CENTER | DT_VCENTER | DT_WORDBREAK,
                );
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }

    struct DesiredState {
        block_input: bool,
        blank_screen: bool,
        theme: HoldThemeConfig,
    }

    pub struct PrivacyInner {
        desired: Arc<Mutex<DesiredState>>,
        thread_id: u32,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl PrivacyInner {
        pub fn new() -> Self {
            Self {
                desired: Arc::new(Mutex::new(DesiredState {
                    block_input: false,
                    blank_screen: false,
                    theme: HoldThemeConfig::default(),
                })),
                thread_id: 0,
                join: None,
            }
        }

        pub fn is_input_blocked(&self) -> bool {
            INPUT_BLOCKED.load(Ordering::Relaxed)
        }

        pub fn apply_state(&mut self, block_input: bool, blank_screen: bool, theme: HoldThemeConfig) {
            INPUT_BLOCKED.store(block_input, Ordering::Relaxed);
            if let Ok(mut g) = ACTIVE_THEME.lock() {
                *g = Some(theme.clone());
            }
            if let Ok(mut d) = self.desired.lock() {
                d.block_input = block_input;
                d.blank_screen = blank_screen;
                d.theme = theme;
            }
            if (block_input || blank_screen) && self.join.is_none() {
                self.start_thread();
            }
            if self.thread_id != 0 {
                unsafe {
                    PostThreadMessageW(self.thread_id, WM_APPLY_STATE, 0, 0);
                }
            }
        }

        fn start_thread(&mut self) {
            let (tx, rx) = std::sync::mpsc::channel::<u32>();
            let desired = Arc::clone(&self.desired);
            let handle = std::thread::spawn(move || unsafe {
                let tid = windows_sys::Win32::System::Threading::GetCurrentThreadId();
                let mut msg: MSG = core::mem::zeroed();
                PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_NOREMOVE);
                let _ = tx.send(tid);

                type FnSetWda = unsafe extern "system" fn(HWND, u32) -> i32;
                type FnMfpCreate = unsafe extern "system" fn(
                    *const u16,
                    i32,
                    u32,
                    *mut c_void,
                    HWND,
                    *mut *mut c_void,
                ) -> i32;

                let h_u32 = GetModuleHandleW(to_wide_null("user32.dll").as_ptr());
                let fn_set_wda: Option<FnSetWda> = if !h_u32.is_null() {
                    GetProcAddress(h_u32, c"SetWindowDisplayAffinity".as_ptr().cast())
                        .map(|f| core::mem::transmute(f))
                } else {
                    None
                };
                let mut h_mfplay: HMODULE = ptr::null_mut();
                let mut mf_player: *mut c_void = ptr::null_mut();

                let h_inst = GetModuleHandleW(ptr::null());
                let cls = to_wide_null("VitrinePrivacyHoldOverlay");
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(overlay_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: h_inst,
                    hIcon: ptr::null_mut(),
                    hCursor: ptr::null_mut(),
                    hbrBackground: ptr::null_mut(),
                    lpszMenuName: ptr::null(),
                    lpszClassName: cls.as_ptr(),
                };
                RegisterClassW(&wc);

                let mut kbd_hook: HHOOK = ptr::null_mut();
                let mut mouse_hook: HHOOK = ptr::null_mut();
                let mut overlay_hwnd: HWND = ptr::null_mut();

                let release_mf_player = |player: &mut *mut c_void| {
                    if !(*player).is_null() {
                        let vtbl = *((*player).cast::<*const *const c_void>());
                        if !vtbl.is_null() {
                            type FnRel = unsafe extern "system" fn(*mut c_void) -> u32;
                            let rel: FnRel = core::mem::transmute(*vtbl.add(2));
                            rel(*player);
                        }
                        *player = ptr::null_mut();
                    }
                };

                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    if msg.hwnd.is_null() && msg.message == WM_APPLY_STATE {
                        let (want_block, want_blank, theme) = desired
                            .lock()
                            .map(|d| (d.block_input, d.blank_screen, d.theme.clone()))
                            .unwrap_or((false, false, HoldThemeConfig::default()));

                        if want_block && kbd_hook.is_null() {
                            kbd_hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_kbd_proc), ptr::null_mut(), 0);
                            mouse_hook = SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), ptr::null_mut(), 0);
                        } else if !want_block {
                            if !kbd_hook.is_null() {
                                UnhookWindowsHookEx(kbd_hook);
                                kbd_hook = ptr::null_mut();
                            }
                            if !mouse_hook.is_null() {
                                UnhookWindowsHookEx(mouse_hook);
                                mouse_hook = ptr::null_mut();
                            }
                        }

                        if want_blank {
                            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(640);
                            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(480);
                            if overlay_hwnd.is_null() {
                                overlay_hwnd = CreateWindowExW(
                                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                                    cls.as_ptr(),
                                    ptr::null(),
                                    WS_POPUP,
                                    vx,
                                    vy,
                                    vw,
                                    vh,
                                    ptr::null_mut(),
                                    ptr::null_mut(),
                                    h_inst,
                                    ptr::null(),
                                );
                                if !overlay_hwnd.is_null() {
                                    if let Some(set_wda) = fn_set_wda {
                                        set_wda(overlay_hwnd, VITRINE_WDA_EXCLUDEFROMCAPTURE);
                                    }
                                    ShowWindow(overlay_hwnd, SW_SHOWNOACTIVATE);
                                }
                            }
                            if !overlay_hwnd.is_null() {
                                SetWindowPos(
                                    overlay_hwnd,
                                    HWND_TOPMOST,
                                    vx,
                                    vy,
                                    vw,
                                    vh,
                                    SWP_NOACTIVATE,
                                );
                                InvalidateRect(overlay_hwnd, ptr::null(), 1);
                            }

                            // Optional mfplay.dll hold video playback
                            release_mf_player(&mut mf_player);
                            if theme.mode == "video" && !overlay_hwnd.is_null() {
                                if let Some(vid_path) = &theme.local_video_path {
                                    if h_mfplay.is_null() {
                                        h_mfplay = LoadLibraryExW(
                                            to_wide_null("mfplay.dll").as_ptr(),
                                            ptr::null_mut(),
                                            LOAD_LIBRARY_SEARCH_SYSTEM32,
                                        );
                                    }
                                    if !h_mfplay.is_null() {
                                        if let Some(create_fn) =
                                            GetProcAddress(h_mfplay, c"MFPCreateMediaPlayer".as_ptr().cast())
                                        {
                                            let mfp_create: FnMfpCreate = core::mem::transmute(create_fn);
                                            let w_vid = to_wide_null(vid_path);
                                            let _ = mfp_create(
                                                w_vid.as_ptr(),
                                                1, // fStartPlayback
                                                0,
                                                ptr::null_mut(),
                                                overlay_hwnd,
                                                &mut mf_player,
                                            );
                                        }
                                    }
                                }
                            }
                        } else {
                            release_mf_player(&mut mf_player);
                            if !overlay_hwnd.is_null() {
                                DestroyWindow(overlay_hwnd);
                                overlay_hwnd = ptr::null_mut();
                            }
                        }
                        continue;
                    }
                    if msg.hwnd.is_null() && msg.message == WM_SHUTDOWN {
                        PostQuitMessage(0);
                        continue;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                release_mf_player(&mut mf_player);
                if !h_mfplay.is_null() {
                    FreeLibrary(h_mfplay);
                }
                if !kbd_hook.is_null() {
                    UnhookWindowsHookEx(kbd_hook);
                }
                if !mouse_hook.is_null() {
                    UnhookWindowsHookEx(mouse_hook);
                }
                if !overlay_hwnd.is_null() {
                    DestroyWindow(overlay_hwnd);
                }
            });
            self.thread_id = rx.recv().unwrap_or(0);
            self.join = Some(handle);
        }
    }

    impl Drop for PrivacyInner {
        fn drop(&mut self) {
            INPUT_BLOCKED.store(false, Ordering::Relaxed);
            if self.thread_id != 0 {
                unsafe {
                    PostThreadMessageW(self.thread_id, WM_SHUTDOWN, 0, 0);
                }
            }
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_colors_and_hold_theme() {
        assert_eq!(parse_hex_colorref("#3b82f6", 0), 0x00F6_823B);
        assert_eq!(parse_hex_colorref("#fff", 0), 0x00FF_FFFF);
        assert_eq!(parse_hex_colorref("invalid", 0x123456), 0x123456);

        let payload = HoldThemePayload {
            mode: "branded_message".into(),
            title: Some("Scheduled Work".into()),
            message: Some("Please wait".into()),
            background_color: Some("#0b1120".into()),
            accent_color: None,
            text_color: None,
            video_url: None,
            video_sha256: None,
            play_audio: Some(false),
            loop_video: Some(true),
            show_brand_logo: Some(true),
            show_message_overlay: Some(true),
            brand_name: None,
            brand_logo_url: None,
        };
        let cfg = HoldThemeConfig::from_payload(Some(&payload), None);
        assert_eq!(cfg.mode, "branded_message");
        assert_eq!(cfg.title, "Scheduled Work");
    }
}
