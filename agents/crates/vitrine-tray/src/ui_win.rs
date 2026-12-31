//! Native Win32 implementation of `vitrine-tray`:
//! - `Shell_NotifyIconW` system tray icon, `TaskbarCreated` recovery, dynamic owner-draw menu.
//! - Light/Dark theme parity (`AppsUseLightTheme` / `SystemUsesLightTheme`, `uxtheme.dll`
//!   `SetPreferredAppMode` / `FlushMenuThemes` / `SetWindowTheme`, `DwmSetWindowAttribute`,
//!   `WM_SETTINGCHANGE`).
//! - Notice / Reboot Snooze modal (`banner-ack`).
//! - Two-Way Remote Consent Allow/Deny modal (`consent-response` / `consent-ack-<id>.json`).
//! - Dedicated Live Chat Popout window (history, file/image picker up to 25 MiB, screenshot
//!   capture, animated 3-dot tech typing indicator, throttled live user typing preview).

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use vitrine_win_common::path_util::{from_wide_slice, sanitize_identifier, to_wide_null};
use vitrine_win_common::rcdata::read_embedded_config_json;
use vitrine_win_common::security::{is_safe_directory_no_reparse, write_text_file_atomic};
use vitrine_win_common::sysinfo::{get_hostname, get_primary_ipv4_and_mac};
use vitrine_win_common::winhttp::http_request;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, BOOL, COLORREF, ERROR_ALREADY_EXISTS, FILETIME, HGLOBAL,
    HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleDC, CreateDIBSection, CreateFontIndirectW, CreatePen,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawFocusRect, DrawTextW, EndPaint, FillRect, GetDC,
    InvalidateRect, LineTo, MoveToEx, ReleaseDC, RoundRect, SelectObject, SetBkColor, SetBkMode,
    SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, DT_CALCRECT,
    DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, HBRUSH, HFONT, OPAQUE,
    PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CompareFileTime, FindClose, FindFirstFileW, FindNextFileW, GetFileAttributesExW,
    GetFileExInfoStandard, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LoadLibraryW, SetDefaultDllDirectories,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Controls::{
    SetScrollInfo, DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_COMBOBOXEDIT, ODS_DISABLED, ODS_FOCUS,
    ODS_NOFOCUSRECT, ODS_SELECTED, ODT_BUTTON, ODT_COMBOBOX, ODT_MENU,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, SetFocus, VK_CONTROL, VK_RETURN, VK_SHIFT};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallWindowProcW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetClientRect, GetCursorPos,
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW,
    GetWindowTextW, IsDialogMessageW, IsWindow, IsWindowVisible, KillTimer, LoadCursorW,
    LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos,
    SetWindowTextW, ShowWindow, SystemParametersInfoW, TrackPopupMenu, TranslateMessage,
    BS_DEFPUSHBUTTON, BS_OWNERDRAW, CB_ADDSTRING, CB_GETCURSEL, CB_GETLBTEXT, CB_GETLBTEXTLEN,
    CB_SETCURSEL, CBS_DROPDOWNLIST, CBS_HASSTRINGS, CBS_OWNERDRAWFIXED, CREATESTRUCTW,
    CW_USEDEFAULT, ES_AUTOVSCROLL, ES_MULTILINE, ES_WANTRETURN, GWL_USERDATA,
    GWLP_WNDPROC, HICON, HWND_TOP, HWND_TOPMOST, IDCANCEL, IDC_ARROW, IDI_SHIELD, IMAGE_ICON,
    LR_DEFAULTCOLOR, MENUINFO, MF_DISABLED, MF_OWNERDRAW, MIM_APPLYTOSUBMENUS,
    MIM_BACKGROUND, MSG, NONCLIENTMETRICSW, SB_LINEDOWN, SB_LINEUP, SB_PAGEDOWN,
    SB_PAGEUP, SB_THUMBTRACK, SB_VERT, SCROLLINFO, SIF_PAGE, SIF_POS, SIF_RANGE,
    SM_CXSCREEN, SM_CXSMICON, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYSMICON, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SPI_GETNONCLIENTMETRICS,
    SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_SHOW, SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_RIGHTBUTTON,
    WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONUP, WM_MEASUREITEM,
    WM_MOUSEWHEEL, WM_NULL, WM_PAINT, WM_RBUTTONUP, WM_SETFONT, WM_SETICON, WM_SETTINGCHANGE,
    WM_SIZE, WM_TIMER, WM_VSCROLL, WNDCLASSW, WNDPROC, WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE,
    WS_EX_DLGMODALFRAME, WS_EX_TOPMOST, WS_OVERLAPPED, WS_SIZEBOX, WS_SYSMENU, WS_TABSTOP,
    WS_MINIMIZEBOX, WS_MAXIMIZEBOX, WS_VISIBLE, WS_VSCROLL, ICON_SMALL,
};

const SS_NOPREFIX: u32 = 0x0080;
const SS_PATHELLIPSIS: u32 = 0x8000;

const fn zero_rect() -> RECT {
    RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    }
}

const fn zero_point() -> POINT {
    POINT { x: 0, y: 0 }
}

use crate::chat::{
    encode_bgra32_to_png, merge_chat_history, parse_chat_history_json, parse_tech_typing_json,
    ChatMsgItem, TechTypingState, TypingThrottle,
};
use crate::config::{
    evaluate_agent_status, is_safe_external_url, parse_tray_config, AgentConnState,
    AgentStatusSnapshot, TrayConfig,
};
use crate::ipc::{
    build_banner_ack_payload, build_chat_outbox_payload, build_consent_ack_payload,
    build_typing_preview_payload, format_byte_size_compact, guess_chat_mime,
    is_consent_dismiss_filename, is_image_attachment, parse_inbox_message, OutboundChatAttachment,
    SeenInboxTracker, TrayInboxEvent, MAX_CHAT_ATTACHMENT_BYTES, MAX_TRAY_IPC_FILE_BYTES,
};
use crate::theme::{
    get_win_theme_palette, resolve_contrast_safe_accent, resolve_use_dark_theme, rgb,
    WinThemePalette,
};

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_SHOW_BALLOON: u32 = WM_APP + 3;
const ID_TRAY_TIMER: usize = 1001;
const ID_BANNER_TIMER: usize = 1005;
const ID_CONSENT_TIMER: usize = 1006;
const ID_CONSENT_DISMISS_TIMER: usize = 1007;
const ID_CHAT_POLL_TIMER: usize = 1008;
const ID_CHAT_TYPING_ANIM_TIMER: usize = 1009;
const ID_CHAT_TYPING_SEND_TIMER: usize = 1010;
const ID_MENU_BASE: usize = 2000;

const ID_CHAT_EDIT: usize = 3001;
const ID_CHAT_SEND: usize = 3002;
const ID_CHAT_TRANSCRIPT: usize = 3004;
const ID_CHAT_ATTACH_FILE: usize = 3005;
const ID_CHAT_ATTACH_IMG: usize = 3006;
const ID_CHAT_CAPTURE_SCREEN: usize = 3007;
const ID_CHAT_REMOVE_ATT: usize = 3008;
const ID_CHAT_ATT_LABEL: usize = 3009;

const ID_INFO_BODY: usize = 3101;
const ID_INFO_OK: usize = 3102;
const ID_INFO_COPY: usize = 3103;
const ID_REBOOT_NOW: usize = 3201;
const ID_REBOOT_SNOOZE: usize = 3202;

const ID_BANNER_OPEN_URL: usize = 3210;
const ID_BANNER_ACK: usize = 3211;
const ID_BANNER_DISMISS: usize = 3212;
const ID_BANNER_SNOOZE_COMBO: usize = 3213;
const ID_BANNER_SNOOZE_BTN: usize = 3214;
const ID_BANNER_REBOOT_NOW: usize = 3215;

const ID_CONSENT_ALLOW: usize = 3220;
const ID_CONSENT_DENY: usize = 3221;

const CF_UNICODETEXT: u32 = 13;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const WHEEL_DELTA: i32 = 120;
const GET_MODULE_HANDLE_OK: isize = 0;

#[derive(Clone)]
struct ActivePopupItem {
    text: String,
    is_header: bool,
    is_separator: bool,
}

struct PendingAttachment {
    path: String,
    name: String,
    mime: String,
    kind: String,
    size: u64,
    delete_after_send: bool,
}

struct LiveChatState {
    hwnd: HWND,
    h_header: HWND,
    h_transcript: HWND,
    h_att_label: HWND,
    h_btn_remove_att: HWND,
    h_btn_attach_file: HWND,
    h_btn_attach_img: HWND,
    h_btn_capture: HWND,
    h_edit: HWND,
    h_send: HWND,
    orig_edit_proc: WNDPROC,
    h_font_title: HFONT,
    h_font_body: HFONT,
    h_font_small: HFONT,
    h_bg_brush: HBRUSH,
    h_surface_brush: HBRUSH,
    h_edit_brush: HBRUSH,
    h_icon: HICON,
    pal: WinThemePalette,
    is_dark: bool,
    messages: Vec<ChatMsgItem>,
    scroll_y: i32,
    content_height: i32,
    stick_to_bottom: bool,
    tech_typing: TechTypingState,
    typing_dot_phase: usize,
    pending_att: Option<PendingAttachment>,
    hist_mtime: FILETIME,
    hist_size: u32,
    typing_mtime: FILETIME,
    typing_size: u32,
    typing_throttle: TypingThrottle,
    typing_timer_armed: bool,
}

struct TrayState {
    h_inst: *mut c_void,
    h_main_wnd: HWND,
    h_chat_wnd: HWND,
    nid: NOTIFYICONDATAW,
    wm_taskbar_created: u32,
    current_icon: HICON,
    cfg: TrayConfig,
    cfg_mtime: FILETIME,
    cfg_size: u32,
    use_dark_theme: bool,
    popup_dark: bool,
    popup_conn_state: AgentConnState,
    modal_open: bool,
    active_popup_items: Vec<ActivePopupItem>,
    seen_tracker: SeenInboxTracker,
    seen_loaded: bool,
    last_legacy_inbox: String,
    chat_outbox_seq: u64,
    is_qs_embedded: bool,
}

use std::cell::RefCell;

thread_local! {
    static TRAY_STATE: RefCell<Option<Box<TrayState>>> = const { RefCell::new(None) };
    static CHAT_STATE: RefCell<Option<Box<LiveChatState>>> = const { RefCell::new(None) };
}

fn with_tray<R>(f: impl FnOnce(&TrayState) -> R) -> Option<R> {
    TRAY_STATE.with(|slot| {
        let borrow = slot.try_borrow().ok()?;
        let tray = borrow.as_deref()?;
        Some(f(tray))
    })
}

fn with_tray_mut<R>(f: impl FnOnce(&mut TrayState) -> R) -> Option<R> {
    TRAY_STATE.with(|slot| {
        let mut borrow = slot.try_borrow_mut().ok()?;
        let tray = borrow.as_deref_mut()?;
        Some(f(tray))
    })
}

fn with_chat_mut<R>(f: impl FnOnce(&mut LiveChatState) -> R) -> Option<R> {
    CHAT_STATE.with(|slot| {
        let mut borrow = slot.try_borrow_mut().ok()?;
        let st = borrow.as_deref_mut()?;
        Some(f(st))
    })
}

fn now_epoch_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn get_self_dir() -> PathBuf {
    let mut buf = vec![0u16; 512];
    let n = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || (n as usize) >= buf.len() {
        return std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    }
    let p = PathBuf::from(from_wide_slice(&buf[..n as usize]));
    p.parent().map(Path::to_path_buf).unwrap_or(p)
}

fn is_quicksupport_dir(self_dir: &Path) -> bool {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    if local.is_empty() {
        return false;
    }
    let self_s = self_dir.to_string_lossy().to_ascii_lowercase();
    let local_s = local.to_ascii_lowercase();
    self_s.starts_with(&local_s) && self_s.contains("quicksupport")
}

fn get_tray_base_dir(self_dir: &Path, service_name: &str, is_qs: bool) -> PathBuf {
    if is_qs || is_quicksupport_dir(self_dir) {
        return self_dir.join("tray");
    }
    let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(prog_data).join(service_name).join("tray")
}

fn get_tray_inbox_dir(self_dir: &Path, service_name: &str, is_qs: bool) -> PathBuf {
    let dir = get_tray_base_dir(self_dir, service_name, is_qs).join("inbox");
    if is_qs || is_quicksupport_dir(self_dir) {
        let _ = fs::create_dir_all(&dir);
    }
    dir
}

fn get_tray_outbox_dir(self_dir: &Path, service_name: &str, is_qs: bool) -> PathBuf {
    let dir = get_tray_base_dir(self_dir, service_name, is_qs).join("outbox");
    if is_qs || is_quicksupport_dir(self_dir) {
        let _ = fs::create_dir_all(&dir);
    }
    dir
}

fn get_user_tray_cache_dir(service_name: &str) -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    if local.is_empty() {
        return None;
    }
    let dir = PathBuf::from(local).join(format!("VitrineTray-{service_name}"));
    let _ = fs::create_dir_all(&dir);
    Some(dir)
}

fn read_text_file_bounded(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() as usize > max_bytes {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn read_reg_dword_hkcu(subkey: &str, value_name: &str) -> Option<u32> {
    let w_key = to_wide_null(subkey);
    let w_val = to_wide_null(value_name);
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w_key.as_ptr(),
            w_val.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&mut data as *mut u32).cast::<c_void>(),
            &mut size,
        )
    };
    if status == 0 {
        Some(data)
    } else {
        None
    }
}

fn read_apps_use_dark_theme() -> bool {
    let key = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    read_reg_dword_hkcu(key, "AppsUseLightTheme")
        .map(|v| v == 0)
        .unwrap_or(false)
}

fn read_taskbar_use_dark_theme() -> bool {
    let key = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    read_reg_dword_hkcu(key, "SystemUsesLightTheme")
        .or_else(|| read_reg_dword_hkcu(key, "AppsUseLightTheme"))
        .map(|v| v == 0)
        .unwrap_or(false)
}

fn is_theme_setting_change(lp: LPARAM) -> bool {
    if lp == 0 {
        return true;
    }
    let ptr = lp as *const u16;
    if ptr.is_null() {
        return true;
    }
    let mut len = 0usize;
    unsafe {
        while len < 64 && *ptr.add(len) != 0 {
            len += 1;
        }
        let s = from_wide_slice(std::slice::from_raw_parts(ptr, len));
        s.eq_ignore_ascii_case("ImmersiveColorSet")
            || s.eq_ignore_ascii_case("AppsUseLightTheme")
            || s.eq_ignore_ascii_case("SystemUsesLightTheme")
    }
}

/// Applies `uxtheme.dll` `SetPreferredAppMode` (ordinal 135) and `FlushMenuThemes` (ordinal 136).
fn apply_dark_menu_support(dark: bool) {
    type SetPreferredAppModeFn = unsafe extern "system" fn(i32) -> i32;
    type FlushMenuThemesFn = unsafe extern "system" fn();
    let dll = to_wide_null("uxtheme.dll");
    unsafe {
        let h_mod = LoadLibraryW(dll.as_ptr());
        if h_mod.is_null() {
            return;
        }
        if let Some(p_set) = GetProcAddress(h_mod, 135usize as *const u8) {
            let f: SetPreferredAppModeFn = std::mem::transmute(p_set);
            f(if dark { 2 } else { 3 }); // ForceDark = 2, ForceLight = 3
        }
        if let Some(p_flush) = GetProcAddress(h_mod, 136usize as *const u8) {
            let f: FlushMenuThemesFn = std::mem::transmute(p_flush);
            f();
        }
    }
}

/// Applies `uxtheme.dll` `SetWindowTheme` to a control HWND.
fn apply_control_theme(hwnd: HWND, theme_name: &str) {
    if hwnd.is_null() {
        return;
    }
    type SetWindowThemeFn = unsafe extern "system" fn(HWND, *const u16, *const u16) -> i32;
    let dll = to_wide_null("uxtheme.dll");
    let fn_name = b"SetWindowTheme\0";
    let w_theme = to_wide_null(theme_name);
    unsafe {
        let h_mod = LoadLibraryW(dll.as_ptr());
        if h_mod.is_null() {
            return;
        }
        if let Some(p_fn) = GetProcAddress(h_mod, fn_name.as_ptr()) {
            let f: SetWindowThemeFn = std::mem::transmute(p_fn);
            f(hwnd, w_theme.as_ptr(), ptr::null());
        }
    }
}

fn apply_title_bar_theme(hwnd: HWND, dark: bool) {
    if hwnd.is_null() {
        return;
    }
    let val: BOOL = if dark { 1 } else { 0 };
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&val as *const BOOL).cast::<c_void>(),
            std::mem::size_of::<BOOL>() as u32,
        );
    }
}

fn create_ui_font(height_px: i32, weight: i32) -> HFONT {
    unsafe {
        let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
        ncm.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            ncm.cbSize,
            (&mut ncm as *mut NONCLIENTMETRICSW).cast::<c_void>(),
            0,
        );
        if height_px != 0 {
            ncm.lfMessageFont.lfHeight = height_px;
        }
        ncm.lfMessageFont.lfWeight = weight;
        CreateFontIndirectW(&ncm.lfMessageFont)
    }
}

fn draw_themed_button(dis: &DRAWITEMSTRUCT, pal: &WinThemePalette, primary: bool, danger: bool) {
    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let selected = (dis.itemState & ODS_SELECTED) != 0;
    let bg = if danger {
        pal.danger
    } else if primary {
        pal.accent
    } else if selected {
        pal.btn_hover
    } else {
        pal.btn_bg
    };
    let fg = if danger {
        rgb(255, 255, 255)
    } else if primary {
        pal.accent_text
    } else {
        pal.text
    };
    let border = if danger {
        pal.danger
    } else if primary {
        pal.accent
    } else {
        pal.btn_border
    };
    unsafe {
        let br = CreateSolidBrush(bg);
        let pen = CreatePen(PS_SOLID, 1, border);
        let old_br = SelectObject(hdc, br.cast::<c_void>());
        let old_pen = SelectObject(hdc, pen.cast::<c_void>());
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 6, 6);
        SelectObject(hdc, old_br);
        SelectObject(hdc, old_pen);
        DeleteObject(br.cast::<c_void>());
        DeleteObject(pen.cast::<c_void>());

        let len = GetWindowTextLengthW(dis.hwndItem);
        if len > 0 {
            let mut buf = vec![0u16; (len as usize) + 1];
            GetWindowTextW(dis.hwndItem, buf.as_mut_ptr(), len + 1);
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, fg);
            let mut tr = rc;
            DrawTextW(
                hdc,
                buf.as_ptr(),
                len,
                &mut tr,
                DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | 1 /* DT_CENTER */,
            );
        }
        if (dis.itemState & ODS_FOCUS) != 0 && (dis.itemState & ODS_NOFOCUSRECT) == 0 {
            let mut frc = rc;
            frc.left += 3;
            frc.top += 3;
            frc.right -= 3;
            frc.bottom -= 3;
            DrawFocusRect(hdc, &frc);
        }
    }
}

fn copy_utf8_to_clipboard(owner: HWND, text: &str) {
    let w = to_wide_null(text);
    let byte_len = w.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(owner) == 0 {
            return;
        }
        EmptyClipboard();
        let h_mem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if !h_mem.is_null() {
            let dst = GlobalLock(h_mem);
            if !dst.is_null() {
                ptr::copy_nonoverlapping(w.as_ptr().cast::<u8>(), dst.cast::<u8>(), byte_len);
                GlobalUnlock(h_mem);
                if SetClipboardData(CF_UNICODETEXT, h_mem).is_null() {
                    GlobalFree(h_mem);
                }
            } else {
                GlobalFree(h_mem);
            }
        }
        CloseClipboard();
    }
}

fn is_companion_service_running(svc_name: &str) -> (bool, bool) {
    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return (false, false);
        }
        let comp = to_wide_null(&format!("{svc_name}-Companion"));
        let svc = OpenServiceW(scm, comp.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return (false, false);
        }
        let mut ss: SERVICE_STATUS = std::mem::zeroed();
        let running = QueryServiceStatus(svc, &mut ss) != 0 && ss.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        (true, running)
    }
}

fn query_agent_status(st: &TrayState, self_dir: &Path) -> AgentStatusSnapshot {
    let (svc_found, svc_running) = if st.is_qs_embedded {
        (false, false)
    } else {
        is_companion_service_running(&st.cfg.service_name)
    };
    let inbox_dir = get_tray_inbox_dir(self_dir, &st.cfg.service_name, st.is_qs_embedded);
    let status_json = if is_safe_directory_no_reparse(&inbox_dir) {
        read_text_file_bounded(&inbox_dir.join("agent-status.json"), MAX_TRAY_IPC_FILE_BYTES)
    } else {
        None
    };
    let has_id = self_dir.join("agent-identity.json").is_file();
    evaluate_agent_status(
        status_json.as_deref(),
        has_id,
        st.is_qs_embedded,
        svc_found,
        svc_running,
        now_epoch_sec(),
    )
}

fn load_config_raw(self_dir: &Path) -> String {
    let tray_cfg = self_dir.join("tray-config.json");
    if let Some(s) = read_text_file_bounded(&tray_cfg, 512 * 1024) {
        if !s.trim().is_empty() {
            return s;
        }
    }
    let comp_cfg = self_dir.join("companion-config.json");
    if let Some(s) = read_text_file_bounded(&comp_cfg, 512 * 1024) {
        if !s.trim().is_empty() {
            return s;
        }
    }
    read_embedded_config_json().unwrap_or_default()
}

fn apply_tray_config(st: &mut TrayState, force_add: bool) {
    let self_dir = get_self_dir();
    let raw = load_config_raw(&self_dir);
    let mut cfg = parse_tray_config(&raw);
    if st.is_qs_embedded {
        cfg.tray_enabled = false;
    }
    st.cfg = cfg;
    st.use_dark_theme = resolve_use_dark_theme(&st.cfg.theme_mode, read_apps_use_dark_theme());
    st.popup_dark = resolve_use_dark_theme(&st.cfg.theme_mode, read_taskbar_use_dark_theme());

    unsafe {
        let cx_sm = GetSystemMetrics(SM_CXSMICON).max(16);
        let cy_sm = GetSystemMetrics(SM_CYSMICON).max(16);
        let mut h_icon = LoadImageW(
            st.h_inst,
            ptr::without_provenance(1),
            IMAGE_ICON,
            cx_sm,
            cy_sm,
            LR_DEFAULTCOLOR,
        ) as HICON;
        if h_icon.is_null() {
            h_icon = LoadIconW(ptr::null_mut(), IDI_SHIELD);
        }
        if !st.current_icon.is_null() && st.current_icon != h_icon {
            DestroyIcon(st.current_icon);
        }
        st.current_icon = h_icon;

        st.nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        st.nid.hWnd = st.h_main_wnd;
        st.nid.uID = 1;
        st.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        st.nid.uCallbackMessage = WM_TRAY_CALLBACK;
        st.nid.hIcon = st.current_icon;
        let tip_w = to_wide_null(&st.cfg.tooltip);
        let copy_len = tip_w.len().min(st.nid.szTip.len() - 1);
        st.nid.szTip.fill(0);
        st.nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);

        if st.cfg.tray_enabled {
            if force_add || Shell_NotifyIconW(NIM_MODIFY, &st.nid) == 0 {
                Shell_NotifyIconW(NIM_ADD, &st.nid);
            }
        } else {
            Shell_NotifyIconW(NIM_DELETE, &st.nid);
        }
    }
}

fn show_balloon(st: &TrayState, title: &str, text: &str) {
    if !st.cfg.tray_enabled {
        return;
    }
    let mut b = st.nid;
    b.uFlags = NIF_INFO;
    b.dwInfoFlags = NIIF_INFO;
    let t = to_wide_null(if title.is_empty() {
        &st.cfg.brand_name
    } else {
        title
    });
    let m = to_wide_null(if text.is_empty() {
        "IT Support Notification"
    } else {
        text
    });
    let t_len = t.len().min(b.szInfoTitle.len() - 1);
    let m_len = m.len().min(b.szInfo.len() - 1);
    b.szInfoTitle.fill(0);
    b.szInfo.fill(0);
    b.szInfoTitle[..t_len].copy_from_slice(&t[..t_len]);
    b.szInfo[..m_len].copy_from_slice(&m[..m_len]);
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &b);
    }
}

fn report_banner_ack(
    st: &TrayState,
    notice_id: &str,
    banner_type: &str,
    action: &str,
    snooze_minutes: i32,
) {
    let user_name = std::env::var("USERNAME").unwrap_or_else(|_| "Desktop User".to_string());
    let body = build_banner_ack_payload(notice_id, banner_type, action, snooze_minutes, &user_name);
    let self_dir = get_self_dir();
    let outbox_dir = get_tray_outbox_dir(&self_dir, &st.cfg.service_name, st.is_qs_embedded);
    let allow_self_signed = st.cfg.allow_self_signed;
    let id_path = self_dir.join("agent-identity.json");

    std::thread::spawn(move || {
        if let Some(raw_id) = read_text_file_bounded(&id_path, 65536) {
            if let Ok(id_val) = serde_json::from_str::<serde_json::Value>(&raw_id) {
                let tok = id_val
                    .get("agentToken")
                    .or_else(|| id_val.get("agentAuthToken"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let srv = id_val
                    .get("vitrineServerUrl")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim_end_matches('/');
                if !tok.is_empty() && !srv.is_empty() {
                    let url = format!("{srv}/api/agent/banner-ack");
                    let res = http_request(
                        &url,
                        "POST",
                        body.as_bytes(),
                        &[
                            ("Content-Type", "application/json"),
                            ("x-vitrine-agent-token", tok),
                        ],
                        allow_self_signed,
                        8000,
                    );
                    if let Ok(r) = res {
                        if (200..300).contains(&r.status_code) {
                            return;
                        }
                    }
                }
            }
        }
        if is_safe_directory_no_reparse(&outbox_dir) {
            let _ = write_text_file_atomic(&outbox_dir.join("banner-ack-outbox.json"), body.as_bytes());
        }
    });
}

fn format_window_crlf(s: &str) -> (String, i32) {
    let mut out = String::with_capacity(s.len() + 16);
    let mut lines = 1i32;
    let bytes = s.as_bytes();
    for (i, ch) in s.char_indices() {
        if ch == '\n' {
            if i == 0 || bytes[i - 1] != b'\r' {
                out.push_str("\r\n");
            } else {
                out.push('\n');
            }
            lines += 1;
        } else {
            out.push(ch);
        }
    }
    (out, lines)
}

fn set_window_text(hwnd: HWND, text: &str) {
    if !hwnd.is_null() {
        let w = to_wide_null(text);
        unsafe {
            SetWindowTextW(hwnd, w.as_ptr());
        }
    }
}

fn get_window_text(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
        from_wide_slice(&buf[..len as usize])
    }
}

// ============================================================================
// Modal 1: Endpoint Status / Custom Info
// ============================================================================
struct InfoModalState {
    h_heading: HWND,
    h_body: HWND,
    h_ok: HWND,
    h_copy: HWND,
    h_bg_brush: HBRUSH,
    h_surface_brush: HBRUSH,
    pal: WinThemePalette,
    is_dark: bool,
    done: bool,
    copy_text: String,
    brand_name: String,
}

unsafe extern "system" fn info_modal_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = lp as *const CREATESTRUCTW;
        if !cs.is_null() {
            SetWindowLongPtrW(hwnd, GWL_USERDATA, (*cs).lpCreateParams as isize);
        }
        return 0;
    }
    let st_ptr = GetWindowLongPtrW(hwnd, GWL_USERDATA) as *mut InfoModalState;
    if st_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let st = &mut *st_ptr;
    match msg {
        WM_ERASEBKGND => {
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            FillRect(wp as *mut c_void, &rc, st.h_bg_brush);
            1
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            let s_br = CreateSolidBrush(st.pal.surface);
            let pen = CreatePen(PS_SOLID, 1, st.pal.border);
            let old_br = SelectObject(hdc, s_br.cast::<c_void>());
            let old_pen = SelectObject(hdc, pen.cast::<c_void>());
            RoundRect(hdc, 16, 48, rc.right - 16, rc.bottom - 56, 8, 8);
            SelectObject(hdc, old_br);
            SelectObject(hdc, old_pen);
            DeleteObject(s_br.cast::<c_void>());
            DeleteObject(pen.cast::<c_void>());
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wp as *mut c_void;
            let ctl = lp as HWND;
            SetBkMode(hdc, OPAQUE as i32);
            if ctl == st.h_body {
                SetBkColor(hdc, st.pal.surface);
                SetTextColor(hdc, st.pal.text);
                st.h_surface_brush as LRESULT
            } else {
                SetBkColor(hdc, st.pal.bg);
                SetTextColor(hdc, st.pal.text);
                st.h_bg_brush as LRESULT
            }
        }
        WM_DRAWITEM => {
            let dis = lp as *const DRAWITEMSTRUCT;
            if !dis.is_null() && (*dis).CtlType == ODT_BUTTON {
                draw_themed_button(&*dis, &st.pal, (*dis).CtlID as usize == ID_INFO_OK, false);
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_SETTINGCHANGE => {
            if is_theme_setting_change(lp) {
                if let Some(theme_mode) = with_tray(|tray| tray.cfg.theme_mode.clone()) {
                    st.is_dark = resolve_use_dark_theme(&theme_mode, read_apps_use_dark_theme());
                }
                st.pal = get_win_theme_palette(st.is_dark);
                DeleteObject(st.h_bg_brush.cast::<c_void>());
                DeleteObject(st.h_surface_brush.cast::<c_void>());
                st.h_bg_brush = CreateSolidBrush(st.pal.bg);
                st.h_surface_brush = CreateSolidBrush(st.pal.surface);
                apply_title_bar_theme(hwnd, st.is_dark);
                InvalidateRect(hwnd, ptr::null(), 1);
                for c in [st.h_heading, st.h_body, st.h_ok, st.h_copy] {
                    if !c.is_null() {
                        InvalidateRect(c, ptr::null(), 1);
                    }
                }
            }
            0
        }
        WM_COMMAND => {
            let cmd = wp & 0xFFFF;
            if cmd == ID_INFO_COPY && !st.copy_text.is_empty() {
                copy_utf8_to_clipboard(hwnd, &st.copy_text);
                with_tray(|tray| {
                    show_balloon(tray, &st.brand_name, "Endpoint details copied to clipboard.");
                });
            } else if cmd == ID_INFO_OK || cmd == ID_REBOOT_SNOOZE || cmd == ID_REBOOT_NOW {
                st.done = true;
                DestroyWindow(hwnd);
            }
            0
        }
        WM_CLOSE => {
            st.done = true;
            DestroyWindow(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn open_info_modal(tray: &mut TrayState, caption: &str, heading: &str, body: &str, copy_payload: &str) {
    if tray.modal_open {
        return;
    }
    tray.modal_open = true;

    unsafe {
        let cls = to_wide_null("VitrineThemedInfoWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(info_modal_proc),
            hInstance: tray.h_inst,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            lpszClassName: cls.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let (win_body, lines) = format_window_crlf(body);
        let body_h = (lines * 20 + 20).clamp(84, 240);
        let win_h = body_h + 150;
        let is_dark = resolve_use_dark_theme(&tray.cfg.theme_mode, read_apps_use_dark_theme());
        let pal = get_win_theme_palette(is_dark);

        let mut state = InfoModalState {
            h_heading: ptr::null_mut(),
            h_body: ptr::null_mut(),
            h_ok: ptr::null_mut(),
            h_copy: ptr::null_mut(),
            h_bg_brush: CreateSolidBrush(pal.bg),
            h_surface_brush: CreateSolidBrush(pal.surface),
            pal,
            is_dark,
            done: false,
            copy_text: copy_payload.to_string(),
            brand_name: tray.cfg.brand_name.clone(),
        };

        let w_cap = to_wide_null(caption);
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
            cls.as_ptr(),
            w_cap.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            450,
            win_h,
            ptr::null_mut(),
            ptr::null_mut(),
            tray.h_inst,
            (&mut state as *mut InfoModalState).cast::<c_void>(),
        );
        if !hwnd.is_null() {
            apply_title_bar_theme(hwnd, is_dark);
            let mut crc = zero_rect();
            GetClientRect(hwnd, &mut crc);
            let cw = crc.right - crc.left;
            let ch = crc.bottom - crc.top;
            let h_title_font = create_ui_font(-18, 700);
            let h_body_font = create_ui_font(0, 400);

            let cls_static = to_wide_null("STATIC");
            let cls_btn = to_wide_null("BUTTON");
            state.h_heading = CreateWindowExW(
                0,
                cls_static.as_ptr(),
                to_wide_null(heading).as_ptr(),
                WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
                16,
                14,
                cw - 32,
                26,
                hwnd,
                ptr::null_mut(),
                tray.h_inst,
                ptr::null(),
            );
            state.h_body = CreateWindowExW(
                0,
                cls_static.as_ptr(),
                to_wide_null(&win_body).as_ptr(),
                WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
                28,
                58,
                cw - 56,
                ch - 124,
                hwnd,
                ID_INFO_BODY as _,
                tray.h_inst,
                ptr::null(),
            );
            if !copy_payload.is_empty() {
                state.h_copy = CreateWindowExW(
                    0,
                    cls_btn.as_ptr(),
                    to_wide_null("Copy Details").as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                    cw - 222,
                    ch - 44,
                    112,
                    30,
                    hwnd,
                    ID_INFO_COPY as _,
                    tray.h_inst,
                    ptr::null(),
                );
            }
            state.h_ok = CreateWindowExW(
                0,
                cls_btn.as_ptr(),
                to_wide_null("OK").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32 | BS_DEFPUSHBUTTON as u32,
                cw - 102,
                ch - 44,
                86,
                30,
                hwnd,
                ID_INFO_OK as _,
                tray.h_inst,
                ptr::null(),
            );

            SendMessageW(state.h_heading, WM_SETFONT, h_title_font as WPARAM, 1);
            SendMessageW(state.h_body, WM_SETFONT, h_body_font as WPARAM, 1);
            SendMessageW(state.h_ok, WM_SETFONT, h_body_font as WPARAM, 1);
            if !state.h_copy.is_null() {
                SendMessageW(state.h_copy, WM_SETFONT, h_body_font as WPARAM, 1);
            }

            let mut wrc = zero_rect();
            GetWindowRect(hwnd, &mut wrc);
            let sw = GetSystemMetrics(SM_CXSCREEN);
            let sh = GetSystemMetrics(SM_CYSCREEN);
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                (sw - (wrc.right - wrc.left)) / 2,
                (sh - (wrc.bottom - wrc.top)) / 2,
                0,
                0,
                SWP_NOSIZE,
            );
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            SetFocus(state.h_ok);

            let mut msg: MSG = std::mem::zeroed();
            let mut got_quit = false;
            while !core::ptr::read_volatile(&state.done) {
                let gm = GetMessageW(&mut msg, ptr::null_mut(), 0, 0);
                if gm == 0 {
                    got_quit = true;
                    break;
                }
                if gm < 0 {
                    break;
                }
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if IsWindow(hwnd) != 0 {
                SetWindowLongPtrW(hwnd, GWL_USERDATA, 0);
                DestroyWindow(hwnd);
            }
            if got_quit {
                PostQuitMessage(msg.wParam as i32);
            }
            DeleteObject(h_title_font.cast::<c_void>());
            DeleteObject(h_body_font.cast::<c_void>());
        }
        DeleteObject(state.h_bg_brush.cast::<c_void>());
        DeleteObject(state.h_surface_brush.cast::<c_void>());
    }
    tray.modal_open = false;
}

// ============================================================================
// Modal 2: Notice / Reboot Snooze Modal (`banner-ack`)
// ============================================================================
struct BannerModalState {
    h_header: HWND,
    h_heading: HWND,
    h_body: HWND,
    h_countdown: HWND,
    h_open_url: HWND,
    h_ack: HWND,
    h_dismiss: HWND,
    h_combo: HWND,
    h_snooze_btn: HWND,
    h_reboot_now: HWND,
    h_bg_brush: HBRUSH,
    h_surface_brush: HBRUSH,
    h_input_brush: HBRUSH,
    pal: WinThemePalette,
    theme_override: String,
    accent_override: String,
    accent_rgb: COLORREF,
    is_dark: bool,
    is_reboot: bool,
    allow_dismiss: bool,
    footer_height: i32,
    remaining_sec: i32,
    open_url: String,
    snooze_options: Vec<i32>,
    chosen_action: String,
    chosen_snooze_min: i32,
    done: bool,
}

unsafe extern "system" fn banner_modal_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = lp as *const CREATESTRUCTW;
        if !cs.is_null() {
            SetWindowLongPtrW(hwnd, GWL_USERDATA, (*cs).lpCreateParams as isize);
        }
        return 0;
    }
    let st_ptr = GetWindowLongPtrW(hwnd, GWL_USERDATA) as *mut BannerModalState;
    if st_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let st = &mut *st_ptr;
    match msg {
        WM_ERASEBKGND => {
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            FillRect(wp as *mut c_void, &rc, st.h_bg_brush);
            1
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            let a_br = CreateSolidBrush(st.accent_rgb);
            let bar = RECT {
                left: 0,
                top: 0,
                right: rc.right,
                bottom: 5,
            };
            FillRect(hdc, &bar, a_br);
            DeleteObject(a_br.cast::<c_void>());
            let s_br = CreateSolidBrush(st.pal.surface);
            let pen = CreatePen(PS_SOLID, 1, st.pal.border);
            let old_br = SelectObject(hdc, s_br.cast::<c_void>());
            let old_pen = SelectObject(hdc, pen.cast::<c_void>());
            RoundRect(hdc, 16, 62, rc.right - 16, rc.bottom - st.footer_height, 8, 8);
            SelectObject(hdc, old_br);
            SelectObject(hdc, old_pen);
            DeleteObject(s_br.cast::<c_void>());
            DeleteObject(pen.cast::<c_void>());
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wp as *mut c_void;
            let ctl = lp as HWND;
            SetBkMode(hdc, OPAQUE as i32);
            if ctl == st.h_combo {
                SetBkColor(hdc, st.pal.input_bg);
                SetTextColor(hdc, st.pal.text);
                st.h_input_brush as LRESULT
            } else if ctl == st.h_body {
                SetBkColor(hdc, st.pal.surface);
                SetTextColor(hdc, st.pal.text);
                st.h_surface_brush as LRESULT
            } else {
                SetBkColor(hdc, st.pal.bg);
                SetTextColor(
                    hdc,
                    if ctl == st.h_countdown || ctl == st.h_header {
                        st.accent_rgb
                    } else {
                        st.pal.text
                    },
                );
                st.h_bg_brush as LRESULT
            }
        }
        WM_CTLCOLORLISTBOX | WM_CTLCOLOREDIT => {
            let hdc = wp as *mut c_void;
            SetBkMode(hdc, OPAQUE as i32);
            SetBkColor(hdc, st.pal.input_bg);
            SetTextColor(hdc, st.pal.text);
            st.h_input_brush as LRESULT
        }
        WM_MEASUREITEM => {
            let mis = lp as *mut MEASUREITEMSTRUCT;
            if !mis.is_null() && (*mis).CtlType == ODT_COMBOBOX {
                (*mis).itemHeight = 22;
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_DRAWITEM => {
            let dis = lp as *const DRAWITEMSTRUCT;
            if !dis.is_null() && (*dis).CtlType == ODT_BUTTON {
                let id = (*dis).CtlID as usize;
                let primary = id == ID_BANNER_ACK || id == ID_BANNER_OPEN_URL;
                let danger = id == ID_BANNER_REBOOT_NOW;
                draw_themed_button(&*dis, &st.pal, primary, danger);
                return 1;
            }
            if !dis.is_null() && (*dis).CtlType == ODT_COMBOBOX {
                let hdc = (*dis).hDC;
                let rc = (*dis).rcItem;
                let is_face = ((*dis).itemState & ODS_COMBOBOXEDIT) != 0;
                let selected = ((*dis).itemState & ODS_SELECTED) != 0 && !is_face;
                let br = CreateSolidBrush(if selected {
                    st.pal.menu_hover
                } else {
                    st.pal.input_bg
                });
                FillRect(hdc, &rc, br);
                DeleteObject(br.cast::<c_void>());
                if (*dis).itemID != u32::MAX {
                    let len = SendMessageW((*dis).hwndItem, CB_GETLBTEXTLEN, (*dis).itemID as WPARAM, 0);
                    if len > 0 && len < 256 {
                        let mut buf = vec![0u16; (len as usize) + 1];
                        SendMessageW(
                            (*dis).hwndItem,
                            CB_GETLBTEXT,
                            (*dis).itemID as WPARAM,
                            buf.as_mut_ptr() as LPARAM,
                        );
                        SetBkMode(hdc, TRANSPARENT as i32);
                        SetTextColor(
                            hdc,
                            if ((*dis).itemState & ODS_DISABLED) != 0 {
                                st.pal.muted
                            } else {
                                st.pal.text
                            },
                        );
                        let mut tr = rc;
                        tr.left += 6;
                        tr.right -= 4;
                        DrawTextW(
                            hdc,
                            buf.as_ptr(),
                            len as i32,
                            &mut tr,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                        );
                    }
                }
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_SETTINGCHANGE => {
            if is_theme_setting_change(lp) {
                let tray_mode = with_tray(|tray| tray.cfg.theme_mode.clone());
                let mode = if !st.theme_override.is_empty() {
                    st.theme_override.as_str()
                } else if let Some(ref m) = tray_mode {
                    m.as_str()
                } else {
                    return 0;
                };
                st.is_dark = resolve_use_dark_theme(mode, read_apps_use_dark_theme());
                st.pal = get_win_theme_palette(st.is_dark);
                st.accent_rgb =
                    resolve_contrast_safe_accent(&st.accent_override, st.is_reboot, st.is_dark, &st.pal);
                DeleteObject(st.h_bg_brush.cast::<c_void>());
                DeleteObject(st.h_surface_brush.cast::<c_void>());
                DeleteObject(st.h_input_brush.cast::<c_void>());
                st.h_bg_brush = CreateSolidBrush(st.pal.bg);
                st.h_surface_brush = CreateSolidBrush(st.pal.surface);
                st.h_input_brush = CreateSolidBrush(st.pal.input_bg);
                apply_dark_menu_support(st.is_dark);
                apply_title_bar_theme(hwnd, st.is_dark);
                apply_control_theme(st.h_combo, if st.is_dark { "DarkMode_CFD" } else { "Explorer" });
                InvalidateRect(hwnd, ptr::null(), 1);
            }
            0
        }
        WM_TIMER => {
            if wp == ID_BANNER_TIMER && st.remaining_sec > 0 {
                st.remaining_sec -= 1;
                let lbl = format!(
                    "Scheduled countdown: {}m {}s",
                    st.remaining_sec / 60,
                    st.remaining_sec % 60
                );
                set_window_text(st.h_countdown, &lbl);
                if st.remaining_sec <= 0 {
                    KillTimer(hwnd, ID_BANNER_TIMER);
                    if st.is_reboot {
                        st.chosen_action = "reboot_now".to_string();
                        st.done = true;
                        DestroyWindow(hwnd);
                    }
                }
            }
            0
        }
        WM_COMMAND => {
            let cmd = wp & 0xFFFF;
            if cmd == ID_BANNER_OPEN_URL && is_safe_external_url(&st.open_url) {
                let w = to_wide_null(&st.open_url);
                ShellExecuteW(ptr::null_mut(), to_wide_null("open").as_ptr(), w.as_ptr(), ptr::null(), ptr::null(), SW_SHOWNORMAL);
                st.chosen_action = "open_url".to_string();
            } else if cmd == ID_BANNER_ACK {
                st.chosen_action = "acknowledge".to_string();
                st.done = true;
                DestroyWindow(hwnd);
            } else if cmd == ID_BANNER_DISMISS || (cmd == IDCANCEL as usize && st.allow_dismiss) {
                st.chosen_action = "dismiss".to_string();
                st.done = true;
                DestroyWindow(hwnd);
            } else if cmd == ID_BANNER_SNOOZE_BTN {
                let idx = SendMessageW(st.h_combo, CB_GETCURSEL, 0, 0) as usize;
                st.chosen_snooze_min = st.snooze_options.get(idx).copied().unwrap_or(60);
                st.chosen_action = "snooze".to_string();
                st.done = true;
                DestroyWindow(hwnd);
            } else if cmd == ID_BANNER_REBOOT_NOW {
                st.chosen_action = "reboot_now".to_string();
                st.done = true;
                DestroyWindow(hwnd);
            }
            0
        }
        WM_CLOSE => {
            if !st.allow_dismiss && st.is_reboot {
                return 0;
            }
            st.chosen_action = "dismiss".to_string();
            st.done = true;
            DestroyWindow(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn open_interactive_banner_modal(tray: &mut TrayState, p: &serde_json::Value, is_reboot_hint: bool) {
    if tray.modal_open {
        return;
    }
    tray.modal_open = true;

    let get_s = |k: &str, d: &str| {
        p.get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(d)
            .to_string()
    };
    let get_b = |k: &str, d: bool| p.get(k).and_then(|v| v.as_bool()).unwrap_or(d);

    let notice_id = get_s("noticeId", "notice");
    let is_reboot = is_reboot_hint || get_s("bannerType", "") == "reboot_prompt";
    let banner_type = if is_reboot { "reboot_prompt" } else { "notice" };
    let hdr_label = get_s("headerLabel", &format!("{} IT Support", tray.cfg.brand_name));
    let heading = get_s(
        "title",
        if is_reboot {
            "System Restart Required"
        } else {
            "IT Maintenance Notice"
        },
    );
    let body_raw = {
        let m = get_s("message", "");
        if m.is_empty() {
            get_s("body", "Important IT support notification.")
        } else {
            m
        }
    };
    let open_url_label = get_s("openUrlLabel", "Open Details");
    let open_url_target = get_s("openUrlTarget", "");
    let has_open_url = is_safe_external_url(&open_url_target);
    let allow_ack = get_b("allowAcknowledge", true);
    let allow_dismiss = get_b("allowDismiss", true);
    let allow_snooze = get_b("allowSnooze", true);
    let allow_reboot_now = is_reboot && get_b("allowRebootNow", true);
    let countdown_sec = p
        .get("countdownSec")
        .and_then(|v| v.as_i64())
        .map(|v| v as i32)
        .unwrap_or(if is_reboot { 300 } else { 0 });

    let mut snooze_mins: Vec<i32> = p
        .get("snoozeIntervalsMin")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_i64().map(|n| n as i32))
                .filter(|&m| (5..=1440).contains(&m))
                .collect()
        })
        .unwrap_or_default();
    if snooze_mins.is_empty() {
        snooze_mins = vec![15, 30, 60, 120, 240];
    }

    let (win_body, lines) = format_window_crlf(&body_raw);
    let visible_groups = usize::from(has_open_url)
        + usize::from(allow_snooze)
        + usize::from(allow_reboot_now)
        + usize::from(allow_ack)
        + usize::from(allow_dismiss);
    let use_two_rows = visible_groups > 3;
    let body_h = (lines * 20 + 24).clamp(88, 220);
    let footer_h = if use_two_rows {
        if countdown_sec > 0 { 124 } else { 96 }
    } else {
        88
    };
    let win_h = body_h
        + if use_two_rows {
            if countdown_sec > 0 { 242 } else { 214 }
        } else {
            205
        };

    let theme_override = get_s("themeMode", "");
    let accent_override = get_s("accentColor", "");
    let effective_mode = if theme_override.is_empty() {
        tray.cfg.theme_mode.as_str()
    } else {
        theme_override.as_str()
    };
    let is_dark = resolve_use_dark_theme(effective_mode, read_apps_use_dark_theme());
    let pal = get_win_theme_palette(is_dark);
    let accent_rgb = resolve_contrast_safe_accent(&accent_override, is_reboot, is_dark, &pal);
    apply_dark_menu_support(is_dark);

    let mut chosen_action = "dismiss".to_string();
    let mut chosen_snooze_min = 0i32;

    unsafe {
        let cls = to_wide_null("VitrineInteractiveBannerWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(banner_modal_proc),
            hInstance: tray.h_inst,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            lpszClassName: cls.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let mut state = BannerModalState {
            h_header: ptr::null_mut(),
            h_heading: ptr::null_mut(),
            h_body: ptr::null_mut(),
            h_countdown: ptr::null_mut(),
            h_open_url: ptr::null_mut(),
            h_ack: ptr::null_mut(),
            h_dismiss: ptr::null_mut(),
            h_combo: ptr::null_mut(),
            h_snooze_btn: ptr::null_mut(),
            h_reboot_now: ptr::null_mut(),
            h_bg_brush: CreateSolidBrush(pal.bg),
            h_surface_brush: CreateSolidBrush(pal.surface),
            h_input_brush: CreateSolidBrush(pal.input_bg),
            pal,
            theme_override,
            accent_override,
            accent_rgb,
            is_dark,
            is_reboot,
            allow_dismiss,
            footer_height: footer_h,
            remaining_sec: countdown_sec,
            open_url: open_url_target,
            snooze_options: snooze_mins.clone(),
            chosen_action: "dismiss".to_string(),
            chosen_snooze_min: 0,
            done: false,
        };

        let cap = format!("{} - {hdr_label}", tray.cfg.brand_name);
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
            cls.as_ptr(),
            to_wide_null(&cap).as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            560,
            win_h,
            ptr::null_mut(),
            ptr::null_mut(),
            tray.h_inst,
            (&mut state as *mut BannerModalState).cast::<c_void>(),
        );
        if !hwnd.is_null() {
            apply_title_bar_theme(hwnd, is_dark);
            let mut crc = zero_rect();
            GetClientRect(hwnd, &mut crc);
            let cw = crc.right - crc.left;
            let ch = crc.bottom - crc.top;
            let h_sub_font = create_ui_font(-12, 600);
            let h_title_font = create_ui_font(-17, 700);
            let h_body_font = create_ui_font(0, 400);
            let cls_static = to_wide_null("STATIC");
            let cls_btn = to_wide_null("BUTTON");
            let cls_combo = to_wide_null("COMBOBOX");

            state.h_header = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&hdr_label).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 16, 12, cw - 32, 18, hwnd, ptr::null_mut(), tray.h_inst, ptr::null());
            state.h_heading = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&heading).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 16, 32, cw - 32, 24, hwnd, ptr::null_mut(), tray.h_inst, ptr::null());
            state.h_body = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&win_body).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 28, 72, cw - 56, (ch - 82 - footer_h).max(40), hwnd, ID_INFO_BODY as _, tray.h_inst, ptr::null());

            if countdown_sec > 0 {
                let init_lbl = format!("Scheduled countdown: {}m {}s", countdown_sec / 60, countdown_sec % 60);
                let cy = if use_two_rows { ch - 114 } else { ch - 80 };
                state.h_countdown = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&init_lbl).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 16, cy, cw - 32, 18, hwnd, ptr::null_mut(), tray.h_inst, ptr::null());
                SetTimer(hwnd, ID_BANNER_TIMER, 1000, None);
            }

            let mut bx = 16;
            let left_y = if use_two_rows { ch - 86 } else { ch - 46 };
            let right_y = ch - 46;
            if has_open_url {
                state.h_open_url = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null(&open_url_label).as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, bx, left_y, 112, 30, hwnd, ID_BANNER_OPEN_URL as _, tray.h_inst, ptr::null());
                bx += 120;
            }
            if allow_snooze {
                state.h_combo = CreateWindowExW(0, cls_combo.as_ptr(), to_wide_null("").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST as u32 | CBS_OWNERDRAWFIXED as u32 | CBS_HASSTRINGS as u32 | WS_VSCROLL, bx, left_y + 1, 94, 160, hwnd, ID_BANNER_SNOOZE_COMBO as _, tray.h_inst, ptr::null());
                apply_control_theme(state.h_combo, if is_dark { "DarkMode_CFD" } else { "Explorer" });
                for m in &snooze_mins {
                    let lbl = if *m >= 60 && *m % 60 == 0 {
                        format!("{} hr", m / 60)
                    } else {
                        format!("{m} min")
                    };
                    let wl = to_wide_null(&lbl);
                    SendMessageW(state.h_combo, CB_ADDSTRING, 0, wl.as_ptr() as LPARAM);
                }
                SendMessageW(state.h_combo, CB_SETCURSEL, 0, 0);
                bx += 100;
                state.h_snooze_btn = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Snooze").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, bx, left_y, 78, 30, hwnd, ID_BANNER_SNOOZE_BTN as _, tray.h_inst, ptr::null());
            }

            let mut rx = cw - 16;
            if allow_reboot_now {
                rx -= 108;
                state.h_reboot_now = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Reboot Now").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, rx, right_y, 108, 30, hwnd, ID_BANNER_REBOOT_NOW as _, tray.h_inst, ptr::null());
                rx -= 8;
            }
            if allow_ack {
                rx -= 104;
                state.h_ack = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Acknowledge").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32 | BS_DEFPUSHBUTTON as u32, rx, right_y, 104, 30, hwnd, ID_BANNER_ACK as _, tray.h_inst, ptr::null());
                rx -= 8;
            }
            if allow_dismiss {
                rx -= 80;
                state.h_dismiss = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Dismiss").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, rx, right_y, 80, 30, hwnd, ID_BANNER_DISMISS as _, tray.h_inst, ptr::null());
            }

            SendMessageW(state.h_header, WM_SETFONT, h_sub_font as WPARAM, 1);
            SendMessageW(state.h_heading, WM_SETFONT, h_title_font as WPARAM, 1);
            SendMessageW(state.h_body, WM_SETFONT, h_body_font as WPARAM, 1);
            for c in [state.h_countdown, state.h_open_url, state.h_combo, state.h_snooze_btn, state.h_reboot_now, state.h_ack, state.h_dismiss] {
                if !c.is_null() {
                    SendMessageW(c, WM_SETFONT, if c == state.h_countdown { h_sub_font } else { h_body_font } as WPARAM, 1);
                }
            }

            let mut wrc = zero_rect();
            GetWindowRect(hwnd, &mut wrc);
            let sw = GetSystemMetrics(SM_CXSCREEN);
            let sh = GetSystemMetrics(SM_CYSCREEN);
            SetWindowPos(hwnd, HWND_TOPMOST, (sw - (wrc.right - wrc.left)) / 2, (sh - (wrc.bottom - wrc.top)) / 2, 0, 0, SWP_NOSIZE);
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            if !state.h_ack.is_null() {
                SetFocus(state.h_ack);
            } else if !state.h_dismiss.is_null() {
                SetFocus(state.h_dismiss);
            }

            let mut msg: MSG = std::mem::zeroed();
            let mut got_quit = false;
            while !core::ptr::read_volatile(&state.done) {
                let gm = GetMessageW(&mut msg, ptr::null_mut(), 0, 0);
                if gm == 0 {
                    got_quit = true;
                    break;
                }
                if gm < 0 {
                    break;
                }
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if IsWindow(hwnd) != 0 {
                SetWindowLongPtrW(hwnd, GWL_USERDATA, 0);
                DestroyWindow(hwnd);
            }
            if got_quit {
                PostQuitMessage(msg.wParam as i32);
            }
            DeleteObject(h_title_font.cast::<c_void>());
            DeleteObject(h_body_font.cast::<c_void>());
            DeleteObject(h_sub_font.cast::<c_void>());
            chosen_action = state.chosen_action.clone();
            chosen_snooze_min = state.chosen_snooze_min;
        }
        DeleteObject(state.h_bg_brush.cast::<c_void>());
        DeleteObject(state.h_surface_brush.cast::<c_void>());
        DeleteObject(state.h_input_brush.cast::<c_void>());
    }
    tray.modal_open = false;

    report_banner_ack(tray, &notice_id, banner_type, &chosen_action, chosen_snooze_min);
    if is_reboot && chosen_action == "reboot_now" {
        let _ = std::process::Command::new("shutdown.exe")
            .args(["/r", "/t", "5", "/c", "Restart approved via IT Support prompt"])
            .spawn();
    } else if chosen_action == "snooze" {
        show_balloon(
            tray,
            &tray.cfg.brand_name,
            &format!("Notice snoozed for {chosen_snooze_min} minutes."),
        );
    }
}

// ============================================================================
// Modal 3: Two-Way Remote Consent Allow/Deny Modal
// ============================================================================
struct RemoteConsentState {
    h_header: HWND,
    h_heading: HWND,
    h_body: HWND,
    h_countdown: HWND,
    h_allow: HWND,
    h_deny: HWND,
    h_bg_brush: HBRUSH,
    h_surface_brush: HBRUSH,
    pal: WinThemePalette,
    accent_rgb: COLORREF,
    is_dark: bool,
    done: bool,
    dismissed_externally: bool,
    dismiss_flag_path: PathBuf,
    dismiss_any_flag_path: PathBuf,
    remaining_sec: i32,
    timeout_action: String,
    decision: String,
    auto_reason: Option<String>,
}

unsafe extern "system" fn remote_consent_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = lp as *const CREATESTRUCTW;
        if !cs.is_null() {
            SetWindowLongPtrW(hwnd, GWL_USERDATA, (*cs).lpCreateParams as isize);
        }
        return 0;
    }
    let st_ptr = GetWindowLongPtrW(hwnd, GWL_USERDATA) as *mut RemoteConsentState;
    if st_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let st = &mut *st_ptr;
    match msg {
        WM_ERASEBKGND => {
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            FillRect(wp as *mut c_void, &rc, st.h_bg_brush);
            1
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            let a_br = CreateSolidBrush(st.accent_rgb);
            let bar = RECT { left: 0, top: 0, right: rc.right, bottom: 5 };
            FillRect(hdc, &bar, a_br);
            DeleteObject(a_br.cast::<c_void>());
            let s_br = CreateSolidBrush(st.pal.surface);
            let pen = CreatePen(PS_SOLID, 1, st.pal.border);
            let old_br = SelectObject(hdc, s_br.cast::<c_void>());
            let old_pen = SelectObject(hdc, pen.cast::<c_void>());
            RoundRect(hdc, 16, 62, rc.right - 16, rc.bottom - 88, 8, 8);
            SelectObject(hdc, old_br);
            SelectObject(hdc, old_pen);
            DeleteObject(s_br.cast::<c_void>());
            DeleteObject(pen.cast::<c_void>());
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wp as *mut c_void;
            let ctl = lp as HWND;
            SetBkMode(hdc, OPAQUE as i32);
            if ctl == st.h_body {
                SetBkColor(hdc, st.pal.surface);
                SetTextColor(hdc, st.pal.text);
                st.h_surface_brush as LRESULT
            } else {
                SetBkColor(hdc, st.pal.bg);
                SetTextColor(
                    hdc,
                    if ctl == st.h_countdown || ctl == st.h_header {
                        st.accent_rgb
                    } else {
                        st.pal.text
                    },
                );
                st.h_bg_brush as LRESULT
            }
        }
        WM_DRAWITEM => {
            let dis = lp as *const DRAWITEMSTRUCT;
            if !dis.is_null() && (*dis).CtlType == ODT_BUTTON {
                let id = (*dis).CtlID as usize;
                draw_themed_button(&*dis, &st.pal, id == ID_CONSENT_ALLOW, id == ID_CONSENT_DENY);
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_SETTINGCHANGE => {
            if is_theme_setting_change(lp) {
                if let Some(mode) = with_tray(|tray| tray.cfg.theme_mode.clone()) {
                    st.is_dark = resolve_use_dark_theme(&mode, read_apps_use_dark_theme());
                }
                st.pal = get_win_theme_palette(st.is_dark);
                st.accent_rgb = resolve_contrast_safe_accent("", false, st.is_dark, &st.pal);
                DeleteObject(st.h_bg_brush.cast::<c_void>());
                DeleteObject(st.h_surface_brush.cast::<c_void>());
                st.h_bg_brush = CreateSolidBrush(st.pal.bg);
                st.h_surface_brush = CreateSolidBrush(st.pal.surface);
                apply_title_bar_theme(hwnd, st.is_dark);
                InvalidateRect(hwnd, ptr::null(), 1);
            }
            0
        }
        WM_TIMER => {
            if wp == ID_CONSENT_DISMISS_TIMER {
                let m_spec = st.dismiss_flag_path.exists();
                let m_any = st.dismiss_any_flag_path.exists();
                if m_spec || m_any {
                    if m_spec {
                        let _ = fs::remove_file(&st.dismiss_flag_path);
                    }
                    if m_any {
                        let _ = fs::remove_file(&st.dismiss_any_flag_path);
                    }
                    KillTimer(hwnd, ID_CONSENT_TIMER);
                    KillTimer(hwnd, ID_CONSENT_DISMISS_TIMER);
                    st.dismissed_externally = true;
                    st.decision = "dismissed".to_string();
                    st.auto_reason = Some("bypassed".to_string());
                    st.done = true;
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            if wp == ID_CONSENT_TIMER && st.remaining_sec > 0 {
                st.remaining_sec -= 1;
                let word = if st.timeout_action == "allow" { "Allow" } else { "Deny" };
                let lbl = format!("Responding automatically ({word}) in {}s", st.remaining_sec);
                set_window_text(st.h_countdown, &lbl);
                if st.remaining_sec <= 0 {
                    KillTimer(hwnd, ID_CONSENT_TIMER);
                    st.decision = if st.timeout_action == "allow" {
                        "approved".to_string()
                    } else {
                        "denied".to_string()
                    };
                    st.auto_reason = Some("timeout".to_string());
                    st.done = true;
                    DestroyWindow(hwnd);
                }
            }
            0
        }
        WM_COMMAND => {
            let cmd = wp & 0xFFFF;
            if cmd == ID_CONSENT_ALLOW {
                st.decision = "approved".to_string();
                st.auto_reason = None;
                st.done = true;
                DestroyWindow(hwnd);
            } else if cmd == ID_CONSENT_DENY || cmd == IDCANCEL as usize {
                st.decision = "denied".to_string();
                st.auto_reason = None;
                st.done = true;
                DestroyWindow(hwnd);
            }
            0
        }
        WM_CLOSE => {
            st.decision = "denied".to_string();
            st.auto_reason = None;
            st.done = true;
            DestroyWindow(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn open_remote_consent_modal(tray: &mut TrayState, p: &serde_json::Value) {
    if tray.modal_open {
        return;
    }
    tray.modal_open = true;

    let req_id = p.get("requestId").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let safe_req_id = sanitize_identifier(&req_id, "req", 64);
    let req_by = p
        .get("requestedBy")
        .or_else(|| p.get("technician"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Administrator")
        .to_string();
    let reason = p
        .get("reason")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Interactive remote support session")
        .to_string();
    let timeout_sec = p
        .get("timeoutSec")
        .and_then(|v| v.as_i64())
        .unwrap_or(30)
        .clamp(5, 300) as i32;
    let timeout_action = if p
        .get("timeoutAction")
        .and_then(|v| v.as_str())
        .unwrap_or("deny")
        .eq_ignore_ascii_case("allow")
    {
        "allow".to_string()
    } else {
        "deny".to_string()
    };

    let body_txt = format!(
        "{req_by} is requesting permission to view and control this screen.\r\n\r\nReason: {reason}"
    );
    let self_dir = get_self_dir();
    let inbox_dir = get_tray_inbox_dir(&self_dir, &tray.cfg.service_name, tray.is_qs_embedded);
    let dismiss_flag = inbox_dir.join(format!("consent-dismiss-{safe_req_id}.flag"));
    let dismiss_any = inbox_dir.join("consent-dismiss-any.flag");
    let _ = fs::remove_file(&dismiss_flag);

    let is_dark = resolve_use_dark_theme(&tray.cfg.theme_mode, read_apps_use_dark_theme());
    let pal = get_win_theme_palette(is_dark);
    let accent_rgb = resolve_contrast_safe_accent("", false, is_dark, &pal);

    let mut dismissed_ext = false;
    let mut decision = "denied".to_string();
    let mut auto_reason: Option<String> = None;

    unsafe {
        let cls = to_wide_null("VitrineRemoteConsentWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(remote_consent_proc),
            hInstance: tray.h_inst,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            lpszClassName: cls.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let mut state = RemoteConsentState {
            h_header: ptr::null_mut(),
            h_heading: ptr::null_mut(),
            h_body: ptr::null_mut(),
            h_countdown: ptr::null_mut(),
            h_allow: ptr::null_mut(),
            h_deny: ptr::null_mut(),
            h_bg_brush: CreateSolidBrush(pal.bg),
            h_surface_brush: CreateSolidBrush(pal.surface),
            pal,
            accent_rgb,
            is_dark,
            done: false,
            dismissed_externally: false,
            dismiss_flag_path: dismiss_flag,
            dismiss_any_flag_path: dismiss_any,
            remaining_sec: timeout_sec,
            timeout_action: timeout_action.clone(),
            decision: "denied".to_string(),
            auto_reason: None,
        };

        let cap = format!("{} - Remote Access Consent", tray.cfg.brand_name);
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
            cls.as_ptr(),
            to_wide_null(&cap).as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            500,
            290,
            ptr::null_mut(),
            ptr::null_mut(),
            tray.h_inst,
            (&mut state as *mut RemoteConsentState).cast::<c_void>(),
        );
        if !hwnd.is_null() {
            apply_title_bar_theme(hwnd, is_dark);
            let mut crc = zero_rect();
            GetClientRect(hwnd, &mut crc);
            let cw = crc.right - crc.left;
            let ch = crc.bottom - crc.top;
            let h_sub_font = create_ui_font(-12, 600);
            let h_title_font = create_ui_font(-17, 700);
            let h_body_font = create_ui_font(0, 400);
            let cls_static = to_wide_null("STATIC");
            let cls_btn = to_wide_null("BUTTON");

            let hdr = format!("{} Remote Support", tray.cfg.brand_name);
            state.h_header = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&hdr).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 16, 12, cw - 32, 18, hwnd, ptr::null_mut(), tray.h_inst, ptr::null());
            state.h_heading = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null("Remote Desktop Access Request").as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 16, 32, cw - 32, 24, hwnd, ptr::null_mut(), tray.h_inst, ptr::null());
            state.h_body = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&body_txt).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 28, 74, cw - 56, ch - 174, hwnd, ID_INFO_BODY as _, tray.h_inst, ptr::null());

            let word = if timeout_action == "allow" { "Allow" } else { "Deny" };
            let init_t = format!("Responding automatically ({word}) in {timeout_sec}s");
            state.h_countdown = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&init_t).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 16, ch - 80, cw - 32, 18, hwnd, ptr::null_mut(), tray.h_inst, ptr::null());
            SetTimer(hwnd, ID_CONSENT_TIMER, 1000, None);
            SetTimer(hwnd, ID_CONSENT_DISMISS_TIMER, 250, None);

            let row_y = ch - 46;
            state.h_allow = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Allow Session").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, cw - 140, row_y, 124, 30, hwnd, ID_CONSENT_ALLOW as _, tray.h_inst, ptr::null());
            state.h_deny = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Deny").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32 | BS_DEFPUSHBUTTON as u32, cw - 246, row_y, 96, 30, hwnd, ID_CONSENT_DENY as _, tray.h_inst, ptr::null());

            SendMessageW(state.h_header, WM_SETFONT, h_sub_font as WPARAM, 1);
            SendMessageW(state.h_heading, WM_SETFONT, h_title_font as WPARAM, 1);
            SendMessageW(state.h_body, WM_SETFONT, h_body_font as WPARAM, 1);
            SendMessageW(state.h_countdown, WM_SETFONT, h_sub_font as WPARAM, 1);
            SendMessageW(state.h_allow, WM_SETFONT, h_body_font as WPARAM, 1);
            SendMessageW(state.h_deny, WM_SETFONT, h_body_font as WPARAM, 1);

            let mut wrc = zero_rect();
            GetWindowRect(hwnd, &mut wrc);
            let sw = GetSystemMetrics(SM_CXSCREEN);
            let sh = GetSystemMetrics(SM_CYSCREEN);
            SetWindowPos(hwnd, HWND_TOPMOST, (sw - (wrc.right - wrc.left)) / 2, (sh - (wrc.bottom - wrc.top)) / 2, 0, 0, SWP_NOSIZE);
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            SetFocus(state.h_deny);

            let mut msg: MSG = std::mem::zeroed();
            let mut got_quit = false;
            while !core::ptr::read_volatile(&state.done) {
                let gm = GetMessageW(&mut msg, ptr::null_mut(), 0, 0);
                if gm == 0 {
                    got_quit = true;
                    break;
                }
                if gm < 0 {
                    break;
                }
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if IsWindow(hwnd) != 0 {
                SetWindowLongPtrW(hwnd, GWL_USERDATA, 0);
                DestroyWindow(hwnd);
            }
            if got_quit {
                PostQuitMessage(msg.wParam as i32);
            }
            DeleteObject(h_title_font.cast::<c_void>());
            DeleteObject(h_body_font.cast::<c_void>());
            DeleteObject(h_sub_font.cast::<c_void>());
            dismissed_ext = state.dismissed_externally;
            decision = state.decision.clone();
            auto_reason = state.auto_reason.clone();
        }
        DeleteObject(state.h_bg_brush.cast::<c_void>());
        DeleteObject(state.h_surface_brush.cast::<c_void>());
    }
    tray.modal_open = false;

    if !dismissed_ext && !req_id.is_empty() {
        let ack_json = build_consent_ack_payload(&req_id, &decision, auto_reason.as_deref());
        let outbox_dir = get_tray_outbox_dir(&self_dir, &tray.cfg.service_name, tray.is_qs_embedded);
        if is_safe_directory_no_reparse(&outbox_dir) {
            let _ = write_text_file_atomic(
                &outbox_dir.join(format!("consent-ack-{safe_req_id}.json")),
                ack_json.as_bytes(),
            );
        }
    }
}

// ============================================================================
// Modeless Window: Dedicated Live Chat Popout
// ============================================================================
fn write_typing_preview_outbox(st: &mut LiveChatState, text: &str, active: bool) {
    let now_ms = unsafe { GetTickCount64() };
    let Some((clipped, act)) = st.typing_throttle.should_send(text, active, now_ms) else {
        return;
    };
    let Some((service_name, is_qs_embedded)) =
        with_tray(|tray| (tray.cfg.service_name.clone(), tray.is_qs_embedded))
    else {
        return;
    };
    let outbox_dir = get_tray_outbox_dir(&get_self_dir(), &service_name, is_qs_embedded);
    if !is_safe_directory_no_reparse(&outbox_dir) {
        return;
    }
    let user_name = std::env::var("USERNAME").unwrap_or_else(|_| "Desktop User".to_string());
    let body = build_typing_preview_payload(&user_name, &clipped, act);
    let _ = write_text_file_atomic(&outbox_dir.join("chat-typing-preview.json"), body.as_bytes());
}

fn sync_chat_scrollbar(st: &mut LiveChatState) {
    if st.h_transcript.is_null() {
        return;
    }
    unsafe {
        let mut rc = zero_rect();
        GetClientRect(st.h_transcript, &mut rc);
        let view_h = (rc.bottom - rc.top).max(1);
        let max_scroll = (st.content_height - view_h).max(0);
        st.scroll_y = if st.stick_to_bottom {
            max_scroll
        } else {
            st.scroll_y.clamp(0, max_scroll)
        };
        let si = SCROLLINFO {
            cbSize: std::mem::size_of::<SCROLLINFO>() as u32,
            fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
            nMin: 0,
            nMax: (st.content_height - 1).max(0),
            nPage: view_h as u32,
            nPos: st.scroll_y,
            nTrackPos: 0,
        };
        SetScrollInfo(st.h_transcript, SB_VERT, &si, 1);
    }
}

fn layout_live_chat(st: &mut LiveChatState) {
    if st.hwnd.is_null() {
        return;
    }
    unsafe {
        let mut rc = zero_rect();
        GetClientRect(st.hwnd, &mut rc);
        let cw = (rc.right - rc.left).max(320);
        let ch = (rc.bottom - rc.top).max(300);
        let pad = 12;
        let header_h = 30;
        let compose_h = 66;
        let toolbar_h = 30;
        let att_h = if st.pending_att.is_some() { 28 } else { 0 };
        let bottom = pad + compose_h + 6 + toolbar_h + if att_h > 0 { att_h + 6 } else { 0 } + pad;
        let trans_y = pad + header_h + 6;
        let trans_h = (ch - trans_y - bottom).max(100);

        SetWindowPos(st.h_header, ptr::null_mut(), pad, pad, 0, 0, SWP_NOZORDER);
        windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_header, pad, pad, cw - pad * 2, header_h, 1);
        windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_transcript, pad, trans_y, cw - pad * 2, trans_h, 1);

        let mut cur_y = trans_y + trans_h + 8;
        if st.pending_att.is_some() {
            windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_att_label, pad, cur_y + 4, (cw - pad * 2 - 84).max(120), 22, 1);
            windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_btn_remove_att, cw - pad - 76, cur_y, 76, 26, 1);
            ShowWindow(st.h_att_label, SW_SHOW);
            ShowWindow(st.h_btn_remove_att, SW_SHOW);
            cur_y += att_h + 6;
        } else {
            ShowWindow(st.h_att_label, SW_HIDE);
            ShowWindow(st.h_btn_remove_att, SW_HIDE);
        }

        let mut bx = pad;
        windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_btn_attach_file, bx, cur_y, 96, 28, 1);
        bx += 104;
        windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_btn_attach_img, bx, cur_y, 106, 28, 1);
        bx += 114;
        windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_btn_capture, bx, cur_y, 138, 28, 1);
        cur_y += toolbar_h + 6;

        let send_w = 86;
        let edit_w = (cw - pad * 2 - send_w - 8).max(160);
        windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_edit, pad, cur_y, edit_w, compose_h, 1);
        windows_sys::Win32::UI::WindowsAndMessaging::MoveWindow(st.h_send, pad + edit_w + 8, cur_y + (compose_h - 36) / 2, send_w, 36, 1);

        sync_chat_scrollbar(st);
        InvalidateRect(st.h_transcript, ptr::null(), 0);
    }
}

fn update_pending_att_ui(st: &mut LiveChatState) {
    if let Some(ref att) = st.pending_att {
        let prefix = match att.kind.as_str() {
            "screenshot" => "Screenshot: ",
            "image" => "Image: ",
            _ => "File: ",
        };
        let lbl = format!("{prefix}{} ({})", att.name, format_byte_size_compact(att.size));
        set_window_text(st.h_att_label, &lbl);
    } else {
        set_window_text(st.h_att_label, "");
    }
    layout_live_chat(st);
}

fn clear_pending_att(st: &mut LiveChatState, delete_temp: bool) {
    if let Some(att) = st.pending_att.take() {
        if delete_temp && att.delete_after_send && !att.path.is_empty() {
            let _ = fs::remove_file(&att.path);
        }
    }
    update_pending_att_ui(st);
}

fn pick_chat_attachment(st: &mut LiveChatState, images_only: bool) {
    let mut file_buf = vec![0u16; 520];
    let filter = if images_only {
        "Images (*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp)\0*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp\0All Files (*.*)\0*.*\0\0"
    } else {
        "All Files (*.*)\0*.*\0\0"
    };
    let filter_w: Vec<u16> = filter.encode_utf16().collect();
    unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = st.hwnd;
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrFilter = filter_w.as_ptr();
        ofn.nFilterIndex = 1;
        ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
        if GetOpenFileNameW(&mut ofn) == 0 {
            return;
        }
    }
    let nul_pos = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path_str = from_wide_slice(&file_buf[..nul_pos]);
    let path = PathBuf::from(&path_str);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CHAT_ATTACHMENT_BYTES {
        with_tray(|tray| {
            show_balloon(tray, &tray.cfg.brand_name, "Attachments must be between 1 byte and 25 MB.");
        });
        return;
    }
    clear_pending_att(st, true);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment")
        .to_string();
    let mime = guess_chat_mime(&name).to_string();
    let is_img = images_only || is_image_attachment("", &mime, &name);
    st.pending_att = Some(PendingAttachment {
        path: path_str,
        name,
        mime,
        kind: if is_img { "image" } else { "file" }.to_string(),
        size: meta.len(),
        delete_after_send: false,
    });
    update_pending_att_ui(st);
}

fn capture_desktop_screenshot(st: &mut LiveChatState) {
    let Some((service_name, is_qs_embedded)) =
        with_tray(|tray| (tray.cfg.service_name.clone(), tray.is_qs_embedded))
    else {
        return;
    };
    let outbox_dir = get_tray_outbox_dir(&get_self_dir(), &service_name, is_qs_embedded);
    if !is_safe_directory_no_reparse(&outbox_dir) {
        return;
    }

    let was_visible = unsafe { IsWindowVisible(st.hwnd) != 0 };
    if was_visible {
        unsafe {
            ShowWindow(st.hwnd, SW_HIDE);
        }
        std::thread::sleep(std::time::Duration::from_millis(160));
    }

    let mut png_bytes: Option<Vec<u8>> = None;
    unsafe {
        let mut vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let mut vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let mut vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let mut vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if vw <= 0 || vh <= 0 {
            vx = 0;
            vy = 0;
            vw = GetSystemMetrics(SM_CXSCREEN);
            vh = GetSystemMetrics(SM_CYSCREEN);
        }
        if vw > 0 && vh > 0 {
            let screen_dc = GetDC(ptr::null_mut());
            let mem_dc = if !screen_dc.is_null() {
                CreateCompatibleDC(screen_dc)
            } else {
                ptr::null_mut()
            };
            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: vw,
                    biHeight: -vh, // top-down
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    ..std::mem::zeroed()
                },
                bmiColors: [std::mem::zeroed()],
            };
            let mut p_bits: *mut c_void = ptr::null_mut();
            let h_bmp = if !mem_dc.is_null() {
                CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut p_bits, ptr::null_mut(), 0)
            } else {
                ptr::null_mut()
            };
            if !h_bmp.is_null() && !p_bits.is_null() {
                let old = SelectObject(mem_dc, h_bmp.cast::<c_void>());
                if BitBlt(mem_dc, 0, 0, vw, vh, screen_dc, vx, vy, SRCCOPY | CAPTUREBLT) != 0 {
                    let len = (vw as usize) * (vh as usize) * 4;
                    let slice = std::slice::from_raw_parts(p_bits.cast::<u8>(), len);
                    png_bytes = encode_bgra32_to_png(vw as u32, vh as u32, slice);
                }
                SelectObject(mem_dc, old);
            }
            if !h_bmp.is_null() {
                DeleteObject(h_bmp.cast::<c_void>());
            }
            if !mem_dc.is_null() {
                DeleteDC(mem_dc);
            }
            if !screen_dc.is_null() {
                ReleaseDC(ptr::null_mut(), screen_dc);
            }
        }
    }

    if was_visible {
        unsafe {
            ShowWindow(st.hwnd, SW_SHOW);
            SetForegroundWindow(st.hwnd);
        }
    }

    if let Some(bytes) = png_bytes {
        let name = format!("pending-screenshot-{}.png", now_epoch_ms());
        let path = outbox_dir.join(&name);
        if fs::write(&path, &bytes).is_ok() {
            clear_pending_att(st, true);
            st.pending_att = Some(PendingAttachment {
                path: path.to_string_lossy().into_owned(),
                name,
                mime: "image/png".to_string(),
                kind: "screenshot".to_string(),
                size: bytes.len() as u64,
                delete_after_send: true,
            });
            update_pending_att_ui(st);
        }
    }
}

fn send_current_chat_message(st: &mut LiveChatState) {
    let text = get_window_text(st.h_edit).trim().to_string();
    if text.is_empty() && st.pending_att.is_none() {
        return;
    }
    let Some((service_name, is_qs_embedded, seq)) = with_tray_mut(|tray| {
        tray.chat_outbox_seq += 1;
        (tray.cfg.service_name.clone(), tray.is_qs_embedded, tray.chat_outbox_seq)
    }) else {
        return;
    };
    let outbox_dir = get_tray_outbox_dir(&get_self_dir(), &service_name, is_qs_embedded);
    if !is_safe_directory_no_reparse(&outbox_dir) {
        return;
    }
    let user_name = std::env::var("USERNAME").unwrap_or_else(|_| "Desktop User".to_string());
    let att_json = st.pending_att.as_ref().map(|a| OutboundChatAttachment {
        path: &a.path,
        name: &a.name,
        mime: &a.mime,
        kind: &a.kind,
        delete_after_send: a.delete_after_send,
    });
    let payload = build_chat_outbox_payload(&user_name, &text, att_json);
    let tick = unsafe { GetTickCount64() };
    let out_file = outbox_dir.join(format!("chat-outbox-{tick}-{seq}.json"));
    let _ = write_text_file_atomic(&out_file, payload.as_bytes());

    let local_att = st.pending_att.as_ref().map(|a| crate::chat::ChatAttachmentInfo {
        id: String::new(),
        name: a.name.clone(),
        mime: a.mime.clone(),
        kind: a.kind.clone(),
        local_path: a.path.clone(),
        size: a.size,
        is_image: is_image_attachment(&a.kind, &a.mime, &a.name),
    });
    st.messages.push(ChatMsgItem {
        id: format!("local-pending-{seq}"),
        sender: user_name,
        sender_role: "end_user".to_string(),
        message: text,
        created_at: String::new(),
        attachment: local_att,
    });
    st.stick_to_bottom = true;

    set_window_text(st.h_edit, "");
    unsafe {
        KillTimer(st.hwnd, ID_CHAT_TYPING_SEND_TIMER);
    }
    st.typing_timer_armed = false;
    write_typing_preview_outbox(st, "", false);
    clear_pending_att(st, false);
    unsafe {
        InvalidateRect(st.h_transcript, ptr::null(), 0);
        SetFocus(st.h_edit);
    }
}

fn refresh_chat_from_disk(st: &mut LiveChatState, force_bottom: bool) {
    let Some((service_name, is_qs_embedded)) =
        with_tray(|tray| (tray.cfg.service_name.clone(), tray.is_qs_embedded))
    else {
        return;
    };
    let inbox_dir = get_tray_inbox_dir(&get_self_dir(), &service_name, is_qs_embedded);
    if !is_safe_directory_no_reparse(&inbox_dir) {
        return;
    }
    let mut need_paint = false;

    let hist_path = inbox_dir.join("chat-history.json");
    let mut fad: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    let w_hist = to_wide_null(&hist_path.to_string_lossy());
    if unsafe {
        GetFileAttributesExW(
            w_hist.as_ptr(),
            GetFileExInfoStandard,
            (&mut fad as *mut WIN32_FILE_ATTRIBUTE_DATA).cast::<c_void>(),
        ) != 0
    } && (unsafe { CompareFileTime(&fad.ftLastWriteTime, &st.hist_mtime) != 0 }
        || fad.nFileSizeLow != st.hist_size)
    {
        st.hist_mtime = fad.ftLastWriteTime;
        st.hist_size = fad.nFileSizeLow;
        if let Some(raw) = read_text_file_bounded(&hist_path, MAX_TRAY_IPC_FILE_BYTES) {
            if let Some(loaded) = parse_chat_history_json(&raw) {
                st.messages = merge_chat_history(&st.messages, loaded);
                if force_bottom {
                    st.stick_to_bottom = true;
                }
                need_paint = true;
            }
        }
    }

    let typ_path = inbox_dir.join("tech-typing.json");
    let mut tfad: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    let w_typ = to_wide_null(&typ_path.to_string_lossy());
    if unsafe {
        GetFileAttributesExW(
            w_typ.as_ptr(),
            GetFileExInfoStandard,
            (&mut tfad as *mut WIN32_FILE_ATTRIBUTE_DATA).cast::<c_void>(),
        ) != 0
    } && (unsafe { CompareFileTime(&tfad.ftLastWriteTime, &st.typing_mtime) != 0 }
        || tfad.nFileSizeLow != st.typing_size)
    {
        st.typing_mtime = tfad.ftLastWriteTime;
        st.typing_size = tfad.nFileSizeLow;
        if let Some(traw) = read_text_file_bounded(&typ_path, 16384) {
            if let Some(ts) = parse_tech_typing_json(&traw) {
                st.tech_typing = ts;
                need_paint = true;
            }
        }
    }

    if st.tech_typing.active && !st.tech_typing.is_visible(now_epoch_ms()) {
        st.tech_typing.active = false;
        need_paint = true;
    }

    if need_paint && !st.h_transcript.is_null() {
        unsafe {
            InvalidateRect(st.h_transcript, ptr::null(), 0);
        }
    }
}

unsafe extern "system" fn chat_transcript_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if let Some(res) = with_chat_mut(|st| chat_transcript_proc_inner(st, hwnd, msg, wp, lp)) {
        res
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

unsafe fn chat_transcript_proc_inner(
    st: &mut LiveChatState,
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_MOUSEWHEEL => {
            let delta = ((wp >> 16) as i16) as i32;
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            let view_h = (rc.bottom - rc.top).max(1);
            let max_scroll = (st.content_height - view_h).max(0);
            st.scroll_y = (st.scroll_y - (delta / WHEEL_DELTA) * 44).clamp(0, max_scroll);
            st.stick_to_bottom = st.scroll_y >= max_scroll - 8;
            sync_chat_scrollbar(st);
            InvalidateRect(hwnd, ptr::null(), 0);
            0
        }
        WM_VSCROLL => {
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            let view_h = (rc.bottom - rc.top).max(1);
            let max_scroll = (st.content_height - view_h).max(0);
            let mut pos = st.scroll_y;
            match (wp & 0xFFFF) as i32 {
                SB_LINEUP => pos -= 32,
                SB_LINEDOWN => pos += 32,
                SB_PAGEUP => pos -= view_h,
                SB_PAGEDOWN => pos += view_h,
                SB_THUMBTRACK => pos = ((wp >> 16) as i16) as i32,
                _ => {}
            }
            st.scroll_y = pos.clamp(0, max_scroll);
            st.stick_to_bottom = st.scroll_y >= max_scroll - 8;
            sync_chat_scrollbar(st);
            InvalidateRect(hwnd, ptr::null(), 0);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            let w = (rc.right - rc.left).max(1);
            let bg_br = CreateSolidBrush(st.pal.surface);
            FillRect(hdc, &rc, bg_br);
            DeleteObject(bg_br.cast::<c_void>());

            let old_font = SelectObject(hdc, st.h_font_body.cast::<c_void>());
            SetBkMode(hdc, TRANSPARENT as i32);

            let mut y = 12 - st.scroll_y;
            let bubble_max_w = ((w - 40) * 3 / 4).max(160);

            for m in &st.messages {
                let is_user = m.sender_role == "end_user";
                let mut display = format!("{}:", m.sender);
                if !m.message.is_empty() {
                    display.push('\n');
                    display.push_str(&m.message);
                }
                if let Some(ref att) = m.attachment {
                    display.push_str(&format!(
                        "\n[{}] {} ({})",
                        if att.is_image { "Image" } else { "File" },
                        att.name,
                        format_byte_size_compact(att.size)
                    ));
                }
                let w_txt = to_wide_null(&display);
                let mut calc = RECT {
                    left: 0,
                    top: 0,
                    right: bubble_max_w - 20,
                    bottom: 0,
                };
                DrawTextW(hdc, w_txt.as_ptr(), -1, &mut calc, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
                let bw = (calc.right - calc.left + 20).clamp(100, bubble_max_w);
                let bh = (calc.bottom - calc.top + 14).max(34);
                let bx = if is_user { w - bw - 12 } else { 12 };

                let bubble_color = if is_user { st.pal.accent } else { st.pal.bg };
                let text_color = if is_user { st.pal.accent_text } else { st.pal.text };
                let b_br = CreateSolidBrush(bubble_color);
                let b_pen = CreatePen(PS_SOLID, 1, if is_user { st.pal.accent } else { st.pal.border });
                let ob = SelectObject(hdc, b_br.cast::<c_void>());
                let op = SelectObject(hdc, b_pen.cast::<c_void>());
                RoundRect(hdc, bx, y, bx + bw, y + bh, 8, 8);
                SelectObject(hdc, ob);
                SelectObject(hdc, op);
                DeleteObject(b_br.cast::<c_void>());
                DeleteObject(b_pen.cast::<c_void>());

                SetTextColor(hdc, text_color);
                let mut tr = RECT {
                    left: bx + 10,
                    top: y + 7,
                    right: bx + bw - 10,
                    bottom: y + bh - 7,
                };
                DrawTextW(hdc, w_txt.as_ptr(), -1, &mut tr, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX);
                y += bh + 8;
            }

            if st.tech_typing.is_visible(now_epoch_ms()) {
                let lbl = st.tech_typing.indicator_text(st.typing_dot_phase);
                let w_lbl = to_wide_null(&lbl);
                SetTextColor(hdc, st.pal.muted);
                let mut tr = RECT {
                    left: 14,
                    top: y,
                    right: w - 14,
                    bottom: y + 22,
                };
                DrawTextW(hdc, w_lbl.as_ptr(), -1, &mut tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                y += 26;
            }

            let new_total = (y + st.scroll_y + 12).max(1);
            if new_total != st.content_height {
                st.content_height = new_total;
                sync_chat_scrollbar(st);
            }

            SelectObject(hdc, old_font);
            EndPaint(hwnd, &ps);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

unsafe extern "system" fn chat_compose_edit_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    let orig = with_chat_mut(|st| st.orig_edit_proc).flatten();
    if msg == WM_KEYDOWN && wp == VK_RETURN as WPARAM {
        let shift = (GetKeyState(VK_SHIFT as i32) & 0x8000u16 as i16) != 0;
        let ctrl = (GetKeyState(VK_CONTROL as i32) & 0x8000u16 as i16) != 0;
        if !shift && !ctrl {
            with_chat_mut(|st| {
                send_current_chat_message(st);
            });
            return 0;
        }
    }
    CallWindowProcW(orig, hwnd, msg, wp, lp)
}

unsafe extern "system" fn live_chat_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    let mut destroy_chat = false;
    let res = with_chat_mut(|st| live_chat_wnd_proc_inner(st, hwnd, msg, wp, lp, &mut destroy_chat));
    if destroy_chat {
        CHAT_STATE.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut() {
                *guard = None;
            }
        });
    }
    res.unwrap_or_else(|| DefWindowProcW(hwnd, msg, wp, lp))
}

unsafe fn live_chat_wnd_proc_inner(
    st: &mut LiveChatState,
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    destroy_chat: &mut bool,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => {
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            FillRect(wp as *mut c_void, &rc, st.h_bg_brush);
            1
        }
        WM_SIZE => {
            layout_live_chat(st);
            0
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wp as *mut c_void;
            SetBkMode(hdc, OPAQUE as i32);
            SetBkColor(hdc, st.pal.bg);
            SetTextColor(hdc, st.pal.text);
            st.h_bg_brush as LRESULT
        }
        WM_CTLCOLOREDIT => {
            let hdc = wp as *mut c_void;
            SetBkMode(hdc, OPAQUE as i32);
            SetBkColor(hdc, st.pal.input_bg);
            SetTextColor(hdc, st.pal.text);
            st.h_edit_brush as LRESULT
        }
        WM_DRAWITEM => {
            let dis = lp as *const DRAWITEMSTRUCT;
            if !dis.is_null() && (*dis).CtlType == ODT_BUTTON {
                let id = (*dis).CtlID as usize;
                draw_themed_button(&*dis, &st.pal, id == ID_CHAT_SEND, id == ID_CHAT_REMOVE_ATT);
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_SETTINGCHANGE => {
            if is_theme_setting_change(lp) {
                if let Some(mode) = with_tray(|tray| tray.cfg.theme_mode.clone()) {
                    st.is_dark = resolve_use_dark_theme(&mode, read_apps_use_dark_theme());
                }
                st.pal = get_win_theme_palette(st.is_dark);
                DeleteObject(st.h_bg_brush.cast::<c_void>());
                DeleteObject(st.h_surface_brush.cast::<c_void>());
                DeleteObject(st.h_edit_brush.cast::<c_void>());
                st.h_bg_brush = CreateSolidBrush(st.pal.bg);
                st.h_surface_brush = CreateSolidBrush(st.pal.surface);
                st.h_edit_brush = CreateSolidBrush(st.pal.input_bg);
                apply_title_bar_theme(hwnd, st.is_dark);
                apply_control_theme(st.h_edit, if st.is_dark { "DarkMode_Explorer" } else { "Explorer" });
                InvalidateRect(hwnd, ptr::null(), 1);
                InvalidateRect(st.h_transcript, ptr::null(), 0);
            }
            0
        }
        WM_TIMER => {
            if wp == ID_CHAT_POLL_TIMER {
                refresh_chat_from_disk(st, false);
            } else if wp == ID_CHAT_TYPING_ANIM_TIMER {
                if st.tech_typing.is_visible(now_epoch_ms()) {
                    st.typing_dot_phase = (st.typing_dot_phase + 1) % 4;
                    InvalidateRect(st.h_transcript, ptr::null(), 0);
                }
            } else if wp == ID_CHAT_TYPING_SEND_TIMER {
                KillTimer(hwnd, ID_CHAT_TYPING_SEND_TIMER);
                st.typing_timer_armed = false;
                let txt = get_window_text(st.h_edit);
                let active = !txt.trim().is_empty();
                write_typing_preview_outbox(st, &txt, active);
            }
            0
        }
        WM_COMMAND => {
            let cmd = wp & 0xFFFF;
            let notif = (wp >> 16) & 0xFFFF;
            if cmd == ID_CHAT_EDIT && notif == 0x0300 /* EN_CHANGE */ {
                if !st.typing_timer_armed {
                    st.typing_timer_armed = true;
                    SetTimer(hwnd, ID_CHAT_TYPING_SEND_TIMER, 220, None);
                }
            } else if cmd == ID_CHAT_SEND {
                send_current_chat_message(st);
            } else if cmd == ID_CHAT_ATTACH_FILE {
                pick_chat_attachment(st, false);
            } else if cmd == ID_CHAT_ATTACH_IMG {
                pick_chat_attachment(st, true);
            } else if cmd == ID_CHAT_CAPTURE_SCREEN {
                capture_desktop_screenshot(st);
            } else if cmd == ID_CHAT_REMOVE_ATT {
                clear_pending_att(st, true);
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, ID_CHAT_POLL_TIMER);
            KillTimer(hwnd, ID_CHAT_TYPING_ANIM_TIMER);
            KillTimer(hwnd, ID_CHAT_TYPING_SEND_TIMER);
            write_typing_preview_outbox(st, "", false);
            clear_pending_att(st, true);
            with_tray_mut(|tray| {
                tray.h_chat_wnd = ptr::null_mut();
            });
            if !st.h_font_title.is_null() {
                DeleteObject(st.h_font_title.cast::<c_void>());
            }
            if !st.h_font_body.is_null() {
                DeleteObject(st.h_font_body.cast::<c_void>());
            }
            if !st.h_font_small.is_null() {
                DeleteObject(st.h_font_small.cast::<c_void>());
            }
            if !st.h_bg_brush.is_null() {
                DeleteObject(st.h_bg_brush.cast::<c_void>());
            }
            if !st.h_surface_brush.is_null() {
                DeleteObject(st.h_surface_brush.cast::<c_void>());
            }
            if !st.h_edit_brush.is_null() {
                DeleteObject(st.h_edit_brush.cast::<c_void>());
            }
            if !st.h_icon.is_null() {
                DestroyIcon(st.h_icon);
            }
            *destroy_chat = true;
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn open_live_chat_window(tray: &mut TrayState, bring_to_front: bool) {
    unsafe {
        if let Some(existing_hwnd) = with_chat_mut(|st| {
            if !st.hwnd.is_null() && IsWindow(st.hwnd) != 0 {
                ShowWindow(st.hwnd, SW_SHOW);
                if bring_to_front {
                    SetForegroundWindow(st.hwnd);
                }
                refresh_chat_from_disk(st, true);
                Some(st.hwnd)
            } else {
                None
            }
        })
        .flatten()
        {
            tray.h_chat_wnd = existing_hwnd;
            return;
        }

        let cls_main = to_wide_null("VitrineLiveChatWnd");
        let cls_trans = to_wide_null("VitrineChatTranscriptWnd");
        let wc_main = WNDCLASSW {
            lpfnWndProc: Some(live_chat_wnd_proc),
            hInstance: tray.h_inst,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            lpszClassName: cls_main.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc_main);
        let wc_trans = WNDCLASSW {
            lpfnWndProc: Some(chat_transcript_proc),
            hInstance: tray.h_inst,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            lpszClassName: cls_trans.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc_trans);

        let is_dark = resolve_use_dark_theme(&tray.cfg.theme_mode, read_apps_use_dark_theme());
        let pal = get_win_theme_palette(is_dark);
        let h_icon = LoadImageW(tray.h_inst, ptr::without_provenance(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR) as HICON;
        let st = Box::new(LiveChatState {
            hwnd: ptr::null_mut(),
            h_header: ptr::null_mut(),
            h_transcript: ptr::null_mut(),
            h_att_label: ptr::null_mut(),
            h_btn_remove_att: ptr::null_mut(),
            h_btn_attach_file: ptr::null_mut(),
            h_btn_attach_img: ptr::null_mut(),
            h_btn_capture: ptr::null_mut(),
            h_edit: ptr::null_mut(),
            h_send: ptr::null_mut(),
            orig_edit_proc: None,
            h_font_title: create_ui_font(-16, 700),
            h_font_body: create_ui_font(0, 400),
            h_font_small: create_ui_font(-12, 400),
            h_bg_brush: CreateSolidBrush(pal.bg),
            h_surface_brush: CreateSolidBrush(pal.surface),
            h_edit_brush: CreateSolidBrush(pal.input_bg),
            h_icon,
            pal,
            is_dark,
            messages: Vec::new(),
            scroll_y: 0,
            content_height: 1,
            stick_to_bottom: true,
            tech_typing: TechTypingState::default(),
            typing_dot_phase: 0,
            pending_att: None,
            hist_mtime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
            hist_size: 0,
            typing_mtime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
            typing_size: 0,
            typing_throttle: TypingThrottle::default(),
            typing_timer_armed: false,
        });
        CHAT_STATE.with(|slot| {
            *slot.borrow_mut() = Some(st);
        });

        let cap = format!("{} - Live IT Support Chat", tray.cfg.brand_name);
        let hwnd = CreateWindowExW(
            0,
            cls_main.as_ptr(),
            to_wide_null(&cap).as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_SIZEBOX | WS_MINIMIZEBOX | WS_MAXIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            520,
            560,
            ptr::null_mut(),
            ptr::null_mut(),
            tray.h_inst,
            ptr::null(),
        );
        if hwnd.is_null() {
            CHAT_STATE.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut() {
                    *guard = None;
                }
            });
            return;
        }
        with_chat_mut(|st| {
            st.hwnd = hwnd;
        });
        tray.h_chat_wnd = hwnd;
        apply_title_bar_theme(hwnd, is_dark);
        if !h_icon.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, h_icon as LPARAM);
        }

        let cls_static = to_wide_null("STATIC");
        let cls_btn = to_wide_null("BUTTON");
        let cls_edit = to_wide_null("EDIT");
        let hdr = format!("{} Live Support", tray.cfg.brand_name);
        let h_header = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&hdr).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 12, 12, 480, 28, hwnd, ptr::null_mut(), tray.h_inst, ptr::null());
        let h_transcript = CreateWindowExW(0, cls_trans.as_ptr(), to_wide_null("").as_ptr(), WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP, 12, 48, 480, 340, hwnd, ID_CHAT_TRANSCRIPT as _, tray.h_inst, ptr::null());
        let h_att_label = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null("").as_ptr(), WS_CHILD | SS_NOPREFIX | SS_PATHELLIPSIS, 12, 400, 380, 22, hwnd, ID_CHAT_ATT_LABEL as _, tray.h_inst, ptr::null());
        let h_btn_remove_att = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Remove").as_ptr(), WS_CHILD | BS_OWNERDRAW as u32, 400, 398, 76, 26, hwnd, ID_CHAT_REMOVE_ATT as _, tray.h_inst, ptr::null());
        let h_btn_attach_file = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Attach File").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, 12, 430, 96, 28, hwnd, ID_CHAT_ATTACH_FILE as _, tray.h_inst, ptr::null());
        let h_btn_attach_img = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Attach Image").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, 116, 430, 106, 28, hwnd, ID_CHAT_ATTACH_IMG as _, tray.h_inst, ptr::null());
        let h_btn_capture = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Capture Screenshot").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, 230, 430, 138, 28, hwnd, ID_CHAT_CAPTURE_SCREEN as _, tray.h_inst, ptr::null());
        let h_edit = CreateWindowExW(WS_EX_CLIENTEDGE, cls_edit.as_ptr(), to_wide_null("").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_MULTILINE as u32 | ES_AUTOVSCROLL as u32 | ES_WANTRETURN as u32 | WS_VSCROLL, 12, 466, 400, 66, hwnd, ID_CHAT_EDIT as _, tray.h_inst, ptr::null());
        apply_control_theme(h_edit, if is_dark { "DarkMode_Explorer" } else { "Explorer" });
        let prev = SetWindowLongPtrW(h_edit, GWLP_WNDPROC, chat_compose_edit_proc as *const () as isize);
        let orig_edit_proc = std::mem::transmute::<isize, WNDPROC>(prev);
        let h_send = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Send").as_ptr(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32 | BS_DEFPUSHBUTTON as u32, 420, 480, 86, 36, hwnd, ID_CHAT_SEND as _, tray.h_inst, ptr::null());

        let fonts = with_chat_mut(|st| {
            st.h_header = h_header;
            st.h_transcript = h_transcript;
            st.h_att_label = h_att_label;
            st.h_btn_remove_att = h_btn_remove_att;
            st.h_btn_attach_file = h_btn_attach_file;
            st.h_btn_attach_img = h_btn_attach_img;
            st.h_btn_capture = h_btn_capture;
            st.h_edit = h_edit;
            st.orig_edit_proc = orig_edit_proc;
            st.h_send = h_send;
            (st.h_font_title, st.h_font_small, st.h_font_body)
        });
        if let Some((h_font_title, h_font_small, h_font_body)) = fonts {
            SendMessageW(h_header, WM_SETFONT, h_font_title as WPARAM, 1);
            for c in [h_att_label, h_btn_remove_att, h_btn_attach_file, h_btn_attach_img, h_btn_capture] {
                SendMessageW(c, WM_SETFONT, h_font_small as WPARAM, 1);
            }
            SendMessageW(h_edit, WM_SETFONT, h_font_body as WPARAM, 1);
            SendMessageW(h_send, WM_SETFONT, h_font_body as WPARAM, 1);
        }

        with_chat_mut(|st| {
            refresh_chat_from_disk(st, true);
            layout_live_chat(st);
        });

        let mut wrc = zero_rect();
        GetWindowRect(hwnd, &mut wrc);
        let sw = GetSystemMetrics(SM_CXSCREEN);
        let sh = GetSystemMetrics(SM_CYSCREEN);
        SetWindowPos(hwnd, HWND_TOP, (sw - (wrc.right - wrc.left)) / 2, (sh - (wrc.bottom - wrc.top)) / 2, 0, 0, SWP_NOSIZE);
        ShowWindow(hwnd, SW_SHOW);
        if bring_to_front {
            SetForegroundWindow(hwnd);
        }
        SetFocus(h_edit);

        SetTimer(hwnd, ID_CHAT_POLL_TIMER, 400, None);
        SetTimer(hwnd, ID_CHAT_TYPING_ANIM_TIMER, 350, None);
    }
}

// ============================================================================
// Menu Actions & Inbox Polling
// ============================================================================
fn handle_menu_selection(tray: &mut TrayState, idx: usize) {
    let Some(item) = tray.cfg.menu_items.get(idx).cloned() else {
        return;
    };
    match item.entry_type.as_str() {
        "message_support" => open_live_chat_window(tray, true),
        "open_url" => {
            let target = if item.target.is_empty() {
                tray.cfg.support_url.as_str()
            } else {
                item.target.as_str()
            };
            if is_safe_external_url(target) {
                unsafe {
                    ShellExecuteW(
                        ptr::null_mut(),
                        to_wide_null("open").as_ptr(),
                        to_wide_null(target).as_ptr(),
                        ptr::null(),
                        ptr::null(),
                        SW_SHOWNORMAL,
                    );
                }
            }
        }
        "copy_hostname_ip" => {
            let host = get_hostname();
            let (ip, _) = get_primary_ipv4_and_mac();
            let info = format!("{host} ({ip})");
            copy_utf8_to_clipboard(tray.h_main_wnd, &info);
            show_balloon(tray, &tray.cfg.brand_name, &format!("Copied: {info}"));
        }
        "custom_info" => {
            let cap = tray.cfg.brand_name.clone();
            let heading = if item.label.is_empty() {
                cap.clone()
            } else {
                item.label.clone()
            };
            open_info_modal(tray, &cap, &heading, &item.target, &item.target);
        }
        _ => {
            let host = get_hostname();
            let (ip, _) = get_primary_ipv4_and_mac();
            let snap = query_agent_status(tray, &get_self_dir());
            let mut msg = format!(
                "Managed by: {}\nStatus: {}",
                tray.cfg.brand_name,
                snap.state.label()
            );
            if snap.last_checkin_epoch > 0 {
                let ago = (now_epoch_sec() - snap.last_checkin_epoch).max(0);
                msg.push_str(&format!(
                    "\nLast Check-in: {}",
                    if ago <= 2 {
                        "just now".to_string()
                    } else {
                        format!("{ago}s ago")
                    }
                ));
            }
            msg.push_str(&format!("\nHostname: {host}\nIP Address: {ip}"));
            if !tray.cfg.support_phone.is_empty() {
                msg.push_str(&format!("\nSupport Phone: {}", tray.cfg.support_phone));
            }
            if !tray.cfg.support_email.is_empty() {
                msg.push_str(&format!("\nSupport Email: {}", tray.cfg.support_email));
            }
            if !tray.cfg.support_url.is_empty() {
                msg.push_str(&format!("\nSupport Portal: {}", tray.cfg.support_url));
            }
            let cap = format!("{} - Endpoint Status", tray.cfg.brand_name);
            open_info_modal(tray, &cap, "Endpoint Status", &msg, &msg);
        }
    }
}

fn ensure_seen_loaded(tray: &mut TrayState) {
    if tray.seen_loaded {
        return;
    }
    tray.seen_loaded = true;
    if let Some(dir) = get_user_tray_cache_dir(&tray.cfg.service_name) {
        if let Some(raw) = read_text_file_bounded(&dir.join("seen-inbox.txt"), 128 * 1024) {
            tray.seen_tracker = SeenInboxTracker::from_text(&raw);
        }
    }
}

fn mark_seen_and_persist(tray: &mut TrayState, file_name: &str) {
    ensure_seen_loaded(tray);
    tray.seen_tracker.mark_seen(file_name);
    if let Some(dir) = get_user_tray_cache_dir(&tray.cfg.service_name) {
        let _ = write_text_file_atomic(
            &dir.join("seen-inbox.txt"),
            tray.seen_tracker.to_text().as_bytes(),
        );
    }
}

fn process_inbox_file(tray: &mut TrayState, file_path: &Path, self_dir: &Path) {
    let file_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if is_consent_dismiss_filename(file_name) {
        return;
    }
    let is_legacy = file_name.eq_ignore_ascii_case("tray-inbox.json");
    if !is_legacy {
        ensure_seen_loaded(tray);
        if tray.seen_tracker.has_seen(file_name) {
            return;
        }
    }
    let Some(raw) = read_text_file_bounded(file_path, MAX_TRAY_IPC_FILE_BYTES) else {
        let _ = fs::remove_file(file_path);
        return;
    };
    if raw.is_empty() {
        let _ = fs::remove_file(file_path);
        return;
    }
    if is_legacy && raw == tray.last_legacy_inbox {
        return;
    }
    if is_legacy {
        tray.last_legacy_inbox = raw.clone();
    } else {
        mark_seen_and_persist(tray, file_name);
    }

    if fs::remove_file(file_path).is_err() && !is_legacy {
        let outbox = get_tray_outbox_dir(self_dir, &tray.cfg.service_name, tray.is_qs_embedded);
        if is_safe_directory_no_reparse(&outbox) {
            let ack = sanitize_identifier(file_name, "inbox", 80);
            let _ = write_text_file_atomic(
                &outbox.join(format!("ack-{ack}")),
                serde_json::json!({ "file": file_name }).to_string().as_bytes(),
            );
        }
    }

    let Some(ev) = parse_inbox_message(&raw) else {
        return;
    };
    match ev {
        TrayInboxEvent::ClipboardSet { text } => copy_utf8_to_clipboard(tray.h_main_wnd, &text),
        TrayInboxEvent::ChatOpen => {
            open_live_chat_window(tray, true);
            with_chat_mut(|st| {
                refresh_chat_from_disk(st, true);
            });
        }
        TrayInboxEvent::ShowNotice { payload } => open_interactive_banner_modal(tray, &payload, false),
        TrayInboxEvent::RebootPrompt { payload } => open_interactive_banner_modal(tray, &payload, true),
        TrayInboxEvent::RemoteConsentPrompt { payload } => open_remote_consent_modal(tray, &payload),
        TrayInboxEvent::Balloon { title, message } => {
            if !tray.cfg.tray_enabled {
                let np = serde_json::json!({ "title": title, "message": message });
                open_interactive_banner_modal(tray, &np, false);
            } else {
                show_balloon(tray, &title, &message);
            }
        }
        TrayInboxEvent::MultiBalloons { items } => {
            for (title, msg) in items {
                if !tray.cfg.tray_enabled {
                    let np = serde_json::json!({ "title": title, "message": msg });
                    open_interactive_banner_modal(tray, &np, false);
                    break;
                }
                show_balloon(tray, &title, &msg);
            }
        }
    }
}

fn poll_tray_inbox(tray: &mut TrayState, self_dir: &Path) {
    if tray.modal_open {
        return;
    }
    let inbox_dir = get_tray_inbox_dir(self_dir, &tray.cfg.service_name, tray.is_qs_embedded);
    if !is_safe_directory_no_reparse(&inbox_dir) {
        return;
    }
    let open_flag = inbox_dir.join("open-chat.flag");
    if open_flag.exists() {
        let _ = fs::remove_file(&open_flag);
        open_live_chat_window(tray, true);
    }
    let legacy = inbox_dir.join("tray-inbox.json");
    if legacy.exists() {
        process_inbox_file(tray, &legacy, self_dir);
    }
    if tray.modal_open {
        return;
    }

    let pattern = to_wide_null(&inbox_dir.join("inbox-*.json").to_string_lossy());
    let mut files = Vec::new();
    unsafe {
        let mut ffd: WIN32_FIND_DATAW = std::mem::zeroed();
        let h_find = FindFirstFileW(pattern.as_ptr(), &mut ffd);
        if h_find != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            loop {
                if (ffd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 {
                    let len = ffd.cFileName.iter().position(|&c| c == 0).unwrap_or(ffd.cFileName.len());
                    files.push(inbox_dir.join(from_wide_slice(&ffd.cFileName[..len])));
                }
                if FindNextFileW(h_find, &mut ffd) == 0 {
                    break;
                }
            }
            FindClose(h_find);
        }
    }
    files.sort();
    for fp in files {
        if tray.modal_open {
            break;
        }
        process_inbox_file(tray, &fp, self_dir);
    }
}

// ============================================================================
// Main Tray Message Window & Entry Point
// ============================================================================
unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if let Some(res) = with_tray_mut(|tray| main_wnd_proc_inner(tray, hwnd, msg, wp, lp)) {
        res
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

unsafe fn main_wnd_proc_inner(
    tray: &mut TrayState,
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if tray.wm_taskbar_created != 0 && msg == tray.wm_taskbar_created {
        apply_tray_config(tray, true);
        return 0;
    }
    match msg {
        WM_SETTINGCHANGE => {
            if is_theme_setting_change(lp) {
                tray.use_dark_theme = resolve_use_dark_theme(&tray.cfg.theme_mode, read_apps_use_dark_theme());
                tray.popup_dark = resolve_use_dark_theme(&tray.cfg.theme_mode, read_taskbar_use_dark_theme());
            }
            0
        }
        WM_MEASUREITEM if wp == 0 => {
            let mis = lp as *mut MEASUREITEMSTRUCT;
            if !mis.is_null() && (*mis).CtlType == ODT_MENU {
                let idx = (*mis).itemData;
                if let Some(entry) = tray.active_popup_items.get(idx) {
                    if entry.is_separator {
                        (*mis).itemWidth = 220;
                        (*mis).itemHeight = 11;
                        return 1;
                    }
                    let hdc = GetDC(hwnd);
                    let hf = create_ui_font(0, if entry.is_header { 700 } else { 400 });
                    let old_f = SelectObject(hdc, hf.cast::<c_void>());
                    let w_txt = to_wide_null(&entry.text);
                    let mut tr = zero_rect();
                    DrawTextW(hdc, w_txt.as_ptr(), -1, &mut tr, DT_CALCRECT | DT_SINGLELINE);
                    SelectObject(hdc, old_f);
                    DeleteObject(hf.cast::<c_void>());
                    ReleaseDC(hwnd, hdc);
                    let pad = if entry.is_header { 44 } else { 32 };
                    (*mis).itemWidth = ((tr.right - tr.left) + pad).max(220) as u32;
                    (*mis).itemHeight = if entry.is_header { 34 } else { 30 };
                    return 1;
                }
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_DRAWITEM if wp == 0 => {
            let dis = lp as *const DRAWITEMSTRUCT;
            if !dis.is_null() && (*dis).CtlType == ODT_MENU {
                let idx = (*dis).itemData;
                if let Some(entry) = tray.active_popup_items.get(idx) {
                    let pal = get_win_theme_palette(tray.popup_dark);
                    let hdc = (*dis).hDC;
                    let rc = (*dis).rcItem;
                    let bg_br = CreateSolidBrush(pal.menu_bg);
                    FillRect(hdc, &rc, bg_br);
                    DeleteObject(bg_br.cast::<c_void>());
                    if entry.is_separator {
                        let cy = (rc.top + rc.bottom) / 2;
                        let pen = CreatePen(PS_SOLID, 1, pal.menu_sep);
                        let old_p = SelectObject(hdc, pen.cast::<c_void>());
                        MoveToEx(hdc, rc.left + 10, cy, ptr::null_mut());
                        LineTo(hdc, rc.right - 10, cy);
                        SelectObject(hdc, old_p);
                        DeleteObject(pen.cast::<c_void>());
                        return 1;
                    }
                    if entry.is_header {
                        let hbr = CreateSolidBrush(pal.surface);
                        FillRect(hdc, &rc, hbr);
                        DeleteObject(hbr.cast::<c_void>());
                        let dot_color = match tray.popup_conn_state {
                            AgentConnState::Online => rgb(16, 185, 129),
                            AgentConnState::Connecting => rgb(245, 158, 11),
                            AgentConnState::Offline => rgb(239, 68, 68),
                        };
                        let dbr = CreateSolidBrush(dot_color);
                        let cy = (rc.top + rc.bottom) / 2;
                        let dot_rc = RECT {
                            left: rc.left + 12,
                            top: cy - 4,
                            right: rc.left + 21,
                            bottom: cy + 5,
                        };
                        let dpen = CreatePen(PS_SOLID, 1, dot_color);
                        let ob = SelectObject(hdc, dbr.cast::<c_void>());
                        let op = SelectObject(hdc, dpen.cast::<c_void>());
                        RoundRect(hdc, dot_rc.left, dot_rc.top, dot_rc.right, dot_rc.bottom, 9, 9);
                        SelectObject(hdc, ob);
                        SelectObject(hdc, op);
                        DeleteObject(dbr.cast::<c_void>());
                        DeleteObject(dpen.cast::<c_void>());

                        let hf = create_ui_font(0, 700);
                        let old_f = SelectObject(hdc, hf.cast::<c_void>());
                        SetBkMode(hdc, TRANSPARENT as i32);
                        SetTextColor(hdc, pal.text);
                        let mut tr = RECT {
                            left: rc.left + 28,
                            top: rc.top,
                            right: rc.right - 10,
                            bottom: rc.bottom,
                        };
                        let w_txt = to_wide_null(&entry.text);
                        DrawTextW(hdc, w_txt.as_ptr(), -1, &mut tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                        SelectObject(hdc, old_f);
                        DeleteObject(hf.cast::<c_void>());
                        return 1;
                    }
                    let hov = ((*dis).itemState & ODS_SELECTED) != 0 && ((*dis).itemState & ODS_DISABLED) == 0;
                    if hov {
                        let hbr = CreateSolidBrush(pal.menu_hover);
                        let hpen = CreatePen(PS_SOLID, 1, pal.menu_hover);
                        let ob = SelectObject(hdc, hbr.cast::<c_void>());
                        let op = SelectObject(hdc, hpen.cast::<c_void>());
                        RoundRect(hdc, rc.left + 3, rc.top + 2, rc.right - 3, rc.bottom - 2, 6, 6);
                        SelectObject(hdc, ob);
                        SelectObject(hdc, op);
                        DeleteObject(hbr.cast::<c_void>());
                        DeleteObject(hpen.cast::<c_void>());
                    }
                    let hf = create_ui_font(0, 400);
                    let old_f = SelectObject(hdc, hf.cast::<c_void>());
                    SetBkMode(hdc, TRANSPARENT as i32);
                    SetTextColor(
                        hdc,
                        if ((*dis).itemState & ODS_DISABLED) != 0 {
                            pal.muted
                        } else {
                            pal.text
                        },
                    );
                    let mut tr = RECT {
                        left: rc.left + 14,
                        top: rc.top,
                        right: rc.right - 12,
                        bottom: rc.bottom,
                    };
                    let w_txt = to_wide_null(&entry.text);
                    DrawTextW(hdc, w_txt.as_ptr(), -1, &mut tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    SelectObject(hdc, old_f);
                    DeleteObject(hf.cast::<c_void>());
                    return 1;
                }
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_TRAY_CALLBACK => {
            let evt = (lp & 0xFFFF) as u32;
            if evt == WM_RBUTTONUP || evt == 0x007B /* WM_CONTEXTMENU */ || evt == WM_LBUTTONUP {
                tray.use_dark_theme = resolve_use_dark_theme(&tray.cfg.theme_mode, read_apps_use_dark_theme());
                tray.popup_dark = resolve_use_dark_theme(&tray.cfg.theme_mode, read_taskbar_use_dark_theme());
                apply_dark_menu_support(tray.popup_dark);
                let pal = get_win_theme_palette(tray.popup_dark);
                tray.active_popup_items.clear();
                let snap = query_agent_status(tray, &get_self_dir());
                tray.popup_conn_state = snap.state;

                let h_menu = CreatePopupMenu();
                let h_menu_bg = CreateSolidBrush(pal.menu_bg);
                let mi = MENUINFO {
                    cbSize: std::mem::size_of::<MENUINFO>() as u32,
                    fMask: MIM_BACKGROUND | MIM_APPLYTOSUBMENUS,
                    dwStyle: 0,
                    cyMax: 0,
                    hbrBack: h_menu_bg,
                    dwContextHelpID: 0,
                    dwMenuData: 0,
                };
                windows_sys::Win32::UI::WindowsAndMessaging::SetMenuInfo(h_menu, &mi);

                tray.active_popup_items.push(ActivePopupItem {
                    text: format!("{}{}", tray.cfg.brand_name, snap.state.status_suffix()),
                    is_header: true,
                    is_separator: false,
                });
                AppendMenuW(h_menu, MF_OWNERDRAW | MF_DISABLED, 0, ptr::null());

                tray.active_popup_items.push(ActivePopupItem {
                    text: String::new(),
                    is_header: false,
                    is_separator: true,
                });
                AppendMenuW(h_menu, MF_OWNERDRAW | MF_DISABLED, 0, ptr::without_provenance(1));

                for (i, item) in tray.cfg.menu_items.iter().enumerate() {
                    let p_idx = tray.active_popup_items.len();
                    if item.entry_type == "separator" {
                        tray.active_popup_items.push(ActivePopupItem {
                            text: String::new(),
                            is_header: false,
                            is_separator: true,
                        });
                        AppendMenuW(h_menu, MF_OWNERDRAW | MF_DISABLED, 0, p_idx as *const u16);
                    } else {
                        tray.active_popup_items.push(ActivePopupItem {
                            text: item.label.clone(),
                            is_header: false,
                            is_separator: false,
                        });
                        AppendMenuW(h_menu, MF_OWNERDRAW, ID_MENU_BASE + i, p_idx as *const u16);
                    }
                }
                let mut pt = zero_point();
                GetCursorPos(&mut pt);
                SetForegroundWindow(hwnd);
                TrackPopupMenu(h_menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, ptr::null());
                PostMessageW(hwnd, WM_NULL, 0, 0);
                DestroyMenu(h_menu);
                DeleteObject(h_menu_bg.cast::<c_void>());
            }
            0
        }
        WM_COMMAND => {
            let id = wp & 0xFFFF;
            if id >= ID_MENU_BASE && id < ID_MENU_BASE + tray.cfg.menu_items.len() {
                handle_menu_selection(tray, id - ID_MENU_BASE);
            }
            0
        }
        WM_TRAY_SHOW_BALLOON => 0,
        WM_TIMER => {
            if wp == ID_TRAY_TIMER {
                let self_dir = get_self_dir();
                let cfg_path = self_dir.join("companion-config.json");
                let w_cfg = to_wide_null(&cfg_path.to_string_lossy());
                let mut fad: WIN32_FILE_ATTRIBUTE_DATA = std::mem::zeroed();
                if GetFileAttributesExW(
                    w_cfg.as_ptr(),
                    GetFileExInfoStandard,
                    (&mut fad as *mut WIN32_FILE_ATTRIBUTE_DATA).cast::<c_void>(),
                ) != 0
                    && (CompareFileTime(&fad.ftLastWriteTime, &tray.cfg_mtime) != 0
                        || fad.nFileSizeLow != tray.cfg_size)
                {
                    tray.cfg_mtime = fad.ftLastWriteTime;
                    tray.cfg_size = fad.nFileSizeLow;
                    apply_tray_config(tray, false);
                }
                poll_tray_inbox(tray, &self_dir);
            }
            0
        }
        WM_DESTROY => {
            if !tray.h_chat_wnd.is_null() && IsWindow(tray.h_chat_wnd) != 0 {
                DestroyWindow(tray.h_chat_wnd);
                tray.h_chat_wnd = ptr::null_mut();
            }
            Shell_NotifyIconW(NIM_DELETE, &tray.nid);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// Entry point for `vitrine-tray-template.exe`.
pub fn run_tray_main() -> i32 {
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        let h_inst = GetModuleHandleW(ptr::null());
        if h_inst.is_null() && GET_MODULE_HANDLE_OK != 0 {
            return 1;
        }
        let self_dir = get_self_dir();
        let is_qs_embedded = std::env::args().any(|a| a.eq_ignore_ascii_case("--qs-ui"));
        let raw_cfg = load_config_raw(&self_dir);
        let initial_cfg = parse_tray_config(&raw_cfg);

        let mutex_name = if is_qs_embedded {
            format!("Local\\VitrineQsUi-{}", initial_cfg.service_name)
        } else {
            format!("Local\\VitrineTray-{}", initial_cfg.service_name)
        };
        let w_mutex = to_wide_null(&mutex_name);
        let h_mutex = CreateMutexW(ptr::null(), 0, w_mutex.as_ptr());
        if !h_mutex.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(h_mutex);
            return 0;
        }

        let tray = Box::new(TrayState {
            h_inst,
            h_main_wnd: ptr::null_mut(),
            h_chat_wnd: ptr::null_mut(),
            nid: std::mem::zeroed(),
            wm_taskbar_created: RegisterWindowMessageW(to_wide_null("TaskbarCreated").as_ptr()),
            current_icon: ptr::null_mut(),
            cfg: initial_cfg,
            cfg_mtime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
            cfg_size: 0,
            use_dark_theme: false,
            popup_dark: false,
            popup_conn_state: AgentConnState::Connecting,
            modal_open: false,
            active_popup_items: Vec::new(),
            seen_tracker: SeenInboxTracker::default(),
            seen_loaded: false,
            last_legacy_inbox: String::new(),
            chat_outbox_seq: 0,
            is_qs_embedded,
        });
        TRAY_STATE.with(|slot| {
            *slot.borrow_mut() = Some(tray);
        });

        let cls = to_wide_null("VitrineTrayMsgWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(main_wnd_proc),
            hInstance: h_inst,
            lpszClassName: cls.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        let h_main_wnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            to_wide_null("Vitrine Tray").as_ptr(),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );
        with_tray_mut(|tray| {
            tray.h_main_wnd = h_main_wnd;
        });
        if !h_main_wnd.is_null() {
            ShowWindow(h_main_wnd, SW_HIDE);
        }

        with_tray_mut(|tray| {
            apply_tray_config(tray, true);
        });
        SetTimer(h_main_wnd, ID_TRAY_TIMER, 1500, None);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            let h_chat_wnd = with_tray(|tray| tray.h_chat_wnd).unwrap_or(ptr::null_mut());
            if !h_chat_wnd.is_null()
                && IsWindow(h_chat_wnd) != 0
                && IsDialogMessageW(h_chat_wnd, &msg) != 0
            {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let finished_tray = TRAY_STATE.with(|slot| slot.borrow_mut().take());
        if let Some(tray) = finished_tray {
            if !tray.current_icon.is_null() {
                DestroyIcon(tray.current_icon);
            }
        }
        if !h_mutex.is_null() {
            CloseHandle(h_mutex);
        }
        0
    }
}
