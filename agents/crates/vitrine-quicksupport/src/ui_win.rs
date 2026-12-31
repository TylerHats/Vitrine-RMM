//! Native Win32 implementation of `vitrine-quicksupport`:
//! - Single-binary QuickSupport extracting embedded companion + tray PE templates.
//! - Atomic single-use session code claim (`409 Conflict` replay rejection).
//! - Compact status/session window morphing into a draggable, work-area-clamped docked bar.
//! - Ad-hoc elevation (`ShellExecuteExW("runas")` UAC prompt + `CreateProcessWithLogonW`
//!   tech-supplied credential launcher with locked `%SystemRoot%\Temp` admin-only staging).
//! - `--install-service` fleet promotion.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use vitrine_win_common::path_util::{from_wide_slice, to_wide_null};
use vitrine_win_common::rcdata::read_embedded_config_json;
use vitrine_win_common::security::{
    ensure_hardened_tray_dirs, is_safe_directory_no_reparse, is_win_process_elevated,
    verify_authenticode, write_text_file_atomic, SDDL_ADMIN_ONLY,
};
use vitrine_win_common::sysinfo::{
    collect_windows_form_factor, get_hostname, get_primary_ipv4_and_mac, get_windows_version_caption,
    read_smbios_info,
};
use vitrine_win_common::winhttp::http_request;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, BOOL, COLORREF, HANDLE, HWND, INVALID_HANDLE_VALUE,
    LPARAM, LRESULT, RECT, STILL_ACTIVE, WAIT_OBJECT_0, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW,
    EndPaint, FillRect, GetMonitorInfoW, InvalidateRect, MonitorFromRect, MonitorFromWindow,
    RoundRect, SelectObject, SetBkColor, SetBkMode, SetTextColor, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, HBRUSH, HFONT, MONITORINFO, MONITOR_DEFAULTTONEAREST, OPAQUE, PAINTSTRUCT,
    PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetFileAttributesW, RemoveDirectoryW, WriteFile,
    CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateProcessWithLogonW, GetExitCodeProcess, ResumeThread, WaitForSingleObject,
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, CREATE_SUSPENDED, DETACHED_PROCESS,
    LOGON_WITH_PROFILE, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_SELECTED, ODT_BUTTON};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow, DispatchMessageW, GetClientRect,
    GetDlgItem, GetMessageW, GetSystemMetrics, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
    KillTimer, LoadCursorW, LoadIconW, LoadImageW, MessageBoxW, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassW, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos,
    SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage, BS_OWNERDRAW,
    CW_USEDEFAULT, GWL_EXSTYLE, GWL_STYLE, HICON, HTCAPTION, HTCLIENT,
    HWND_TOPMOST, ICON_BIG, ICON_SMALL, IDC_ARROW, IMAGE_ICON, LR_DEFAULTCOLOR, MB_ICONERROR,
    MB_OK, MSG, NONCLIENTMETRICSW, SM_CXSCREEN, SM_CYSCREEN,
    SPI_GETNONCLIENTMETRICS, STM_SETICON, SWP_FRAMECHANGED,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SW_HIDE, SW_SHOW,
    WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND,
    WM_MOVING, WM_NCHITTEST, WM_PAINT, WM_SETFONT, WM_SETICON, WM_SETTINGCHANGE, WM_TIMER,
    WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_MINIMIZEBOX,
    WS_OVERLAPPED, WS_POPUP, WS_SYSMENU, WS_VISIBLE,
};

const SS_ICON: u32 = 0x0003;
const SS_NOPREFIX: u32 = 0x0080;
const SS_CENTERIMAGE: u32 = 0x0200;

const fn zero_rect() -> RECT {
    RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    }
}

use crate::config::{
    build_agent_identity_json, build_enroll_request_body, parse_enroll_response, parse_hex_color,
    parse_qs_config, EnrollmentClaimResult, QuickSupportConfig,
};
use crate::embed::extract_embedded_binaries;
use crate::security::{
    build_consent_elevate_params, clamp_bar_rect, compute_dock_position,
    is_safe_installer_path, is_syntactically_safe_qs_dir_arg, parse_qs_cli_args, BarRect,
};

const WM_QS_PROGRESS: u32 = WM_APP + 20;
const WM_QS_READY: u32 = WM_APP + 21;
const ID_BTN_DISCONNECT: usize = 201;
const ID_QS_TITLE: usize = 202;
const ID_QS_CODE: usize = 203;
const ID_QS_STATUS: usize = 204;
const ID_QS_ICON: usize = 205;
const ID_BTN_QS_CHAT: usize = 206;
const ID_QS_PROMOTE_TIMER: usize = 301;
const ID_QS_EXIT_TIMER: usize = 302;
const QS_BAR_W: i32 = 468;
const QS_BAR_H: i32 = 40;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const ERROR_ELEVATION_REQUIRED_CODE: i32 = 740;
const SDDL_REVISION_1: u32 = 1;

#[derive(Clone, Copy)]
struct ThemePalette {
    bg: COLORREF,
    surface: COLORREF,
    border: COLORREF,
    text: COLORREF,
    muted: COLORREF,
    accent: COLORREF,
    accent_text: COLORREF,
    danger: COLORREF,
    btn_bg: COLORREF,
    btn_border: COLORREF,
    btn_hover: COLORREF,
}

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

fn palette_for(dark: bool) -> ThemePalette {
    if dark {
        ThemePalette {
            bg: rgb(15, 23, 42),
            surface: rgb(30, 41, 59),
            border: rgb(51, 65, 85),
            text: rgb(241, 245, 249),
            muted: rgb(148, 163, 184),
            accent: rgb(56, 189, 248),
            accent_text: rgb(15, 23, 42),
            danger: rgb(239, 68, 68),
            btn_bg: rgb(51, 65, 85),
            btn_border: rgb(71, 85, 105),
            btn_hover: rgb(71, 85, 105),
        }
    } else {
        ThemePalette {
            bg: rgb(248, 250, 252),
            surface: rgb(255, 255, 255),
            border: rgb(203, 213, 225),
            text: rgb(15, 23, 42),
            muted: rgb(100, 116, 139),
            accent: rgb(2, 132, 199),
            accent_text: rgb(255, 255, 255),
            danger: rgb(220, 38, 38),
            btn_bg: rgb(226, 232, 240),
            btn_border: rgb(203, 213, 225),
            btn_hover: rgb(203, 213, 225),
        }
    }
}

fn read_apps_use_dark_theme() -> bool {
    let key = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let val = to_wide_null("AppsUseLightTheme");
    let mut data = 1u32;
    let mut sz = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&mut data as *mut u32).cast::<c_void>(),
            &mut sz,
        )
    };
    rc == 0 && data == 0
}

fn resolve_dark(theme_mode: &str) -> bool {
    match theme_mode.trim().to_ascii_lowercase().as_str() {
        "dark" => true,
        "light" => false,
        _ => read_apps_use_dark_theme(),
    }
}

fn apply_title_bar_theme(hwnd: HWND, dark: bool) {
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

struct QsState {
    hwnd: HWND,
    h_title_lbl: HWND,
    h_code_lbl: HWND,
    h_status: HWND,
    h_disconnect_btn: HWND,
    h_chat_btn: HWND,
    h_font_bar_title: HFONT,
    h_font_bar_small: HFONT,
    h_icon_small_bar: HICON,
    h_bg_brush: HBRUSH,
    bar_mode: bool,
    promoted_shown: bool,
    connected: bool,
    progress_pct: i32,
    theme_mode: String,
    use_dark: bool,
    pal: ThemePalette,
    cfg: QuickSupportConfig,
    staging_dir: PathBuf,
    cancel_flag: Arc<AtomicBool>,
    h_job: Mutex<usize>,
    h_worker_proc: Mutex<usize>,
    cleaning_up: Mutex<bool>,
}

use std::cell::RefCell;

thread_local! {
    static QS_STATE: RefCell<Option<Box<QsState>>> = const { RefCell::new(None) };
}

fn with_qs_mut<R>(f: impl FnOnce(&mut QsState) -> R) -> Option<R> {
    QS_STATE.with(|slot| {
        let mut borrow = slot.try_borrow_mut().ok()?;
        let st = borrow.as_deref_mut()?;
        Some(f(st))
    })
}

fn get_self_exe_path() -> Option<PathBuf> {
    let mut buf = vec![0u16; 512];
    let n = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || (n as usize) >= buf.len() {
        return None;
    }
    Some(PathBuf::from(from_wide_slice(&buf[..n as usize])))
}

fn is_regular_non_reparse_file(path: &Path) -> bool {
    let w = to_wide_null(&path.to_string_lossy());
    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
    attr != u32::MAX && (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0
}

fn promoted_flag_path(dir: &Path) -> PathBuf {
    dir.join("promoted.flag")
}

fn bar_dock_path(dir: &Path) -> PathBuf {
    dir.join("bar-dock.txt")
}

/// Creates a fresh Admin-only staging directory under `%SystemRoot%\Temp` with
/// protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`.
fn create_admin_only_temp_dir() -> Option<PathBuf> {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let base_temp = PathBuf::from(sys_root).join("Temp");
    let _ = fs::create_dir_all(&base_temp);
    let nonce = format!(
        "{:x}-{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let dir_path = base_temp.join(format!("VitrinePromote-{nonce}"));
    let w_dir = to_wide_null(&dir_path.to_string_lossy());
    let w_sddl = to_wide_null(SDDL_ADMIN_ONLY);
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
            return None;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: p_sd,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(w_dir.as_ptr(), &sa) != 0;
        LocalFree(p_sd);
        if !ok {
            return None;
        }
        let attr = GetFileAttributesW(w_dir.as_ptr());
        if attr == u32::MAX || (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            RemoveDirectoryW(w_dir.as_ptr());
            return None;
        }
    }
    Some(dir_path)
}

/// Launches an executable using technician-supplied credentials (`CreateProcessWithLogonW`),
/// for ad-hoc elevation scenarios on non-elevated endpoints.
#[allow(dead_code)]
pub fn launch_with_credentials(
    username: &str,
    domain: &str,
    password: &str,
    exe_path: &Path,
    args: &str,
) -> Result<u32, u32> {
    let w_user = to_wide_null(username);
    let w_dom = to_wide_null(domain);
    let w_pass = to_wide_null(password);
    let mut cmd = format!(
        "\"{}\"{}",
        exe_path.to_string_lossy(),
        if args.is_empty() {
            String::new()
        } else {
            format!(" {args}")
        }
    );
    let mut w_cmd = to_wide_null(&cmd);
    cmd.clear();

    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessWithLogonW(
            w_user.as_ptr(),
            if domain.is_empty() {
                ptr::null()
            } else {
                w_dom.as_ptr()
            },
            w_pass.as_ptr(),
            LOGON_WITH_PROFILE,
            ptr::null(),
            w_cmd.as_mut_ptr(),
            CREATE_NO_WINDOW,
            ptr::null(),
            ptr::null(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err(GetLastError());
        }
        CloseHandle(pi.hThread);
        let mut code = 0u32;
        WaitForSingleObject(pi.hProcess, 3000);
        let mut status = STILL_ACTIVE as u32;
        GetExitCodeProcess(pi.hProcess, &mut status);
        if status != STILL_ACTIVE as u32 {
            code = status;
        }
        CloseHandle(pi.hProcess);
        Ok(code)
    }
}

/// Promotes a QuickSupport session to a permanent managed fleet agent (`--install-service`).
fn qs_promote_to_permanent(embedded_cfg: &QuickSupportConfig, qs_dir_arg: Option<&str>) -> i32 {
    if !is_win_process_elevated() {
        return ERROR_ELEVATION_REQUIRED_CODE;
    }
    let Some(self_exe) = get_self_exe_path() else {
        return 2;
    };
    let mut session_dir = self_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    if let Some(dir_s) = qs_dir_arg.filter(|s| !s.is_empty()) {
        let cand = PathBuf::from(dir_s);
        if !is_syntactically_safe_qs_dir_arg(dir_s)
            || !is_safe_directory_no_reparse(&cand)
            || !is_regular_non_reparse_file(&cand.join("agent-identity.json"))
        {
            return 2;
        }
        session_dir = cand;
    }

    let id_file = session_dir.join("agent-identity.json");
    if !is_regular_non_reparse_file(&id_file) {
        return 2;
    }
    let Ok(raw_id) = fs::read_to_string(&id_file) else {
        return 2;
    };
    let Ok(ident) = serde_json::from_str::<serde_json::Value>(&raw_id) else {
        return 2;
    };
    let srv = embedded_cfg.vitrine_server_url.trim_end_matches('/');
    let old_dev = ident.get("deviceId").and_then(|v| v.as_str()).unwrap_or("");
    let old_tok = ident.get("agentToken").and_then(|v| v.as_str()).unwrap_or("");
    if srv.is_empty() || old_dev.is_empty() || old_tok.is_empty() {
        return 2;
    }

    let req_body = serde_json::json!({ "deviceId": old_dev, "osType": "windows" }).to_string();
    let Ok(pr) = http_request(
        &format!("{srv}/api/agent/quicksupport/promote"),
        "POST",
        req_body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("x-vitrine-agent-token", old_tok),
        ],
        embedded_cfg.allow_self_signed_tls,
        20_000,
    ) else {
        return 3;
    };
    if !(200..300).contains(&pr.status_code) {
        return 3;
    }
    let Ok(pj) = serde_json::from_slice::<serde_json::Value>(&pr.body) else {
        return 3;
    };
    let installer_path = pj
        .get("installerPath")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !is_safe_installer_path(installer_path) {
        return 3;
    }

    let Some(stage_dir) = create_admin_only_temp_dir() else {
        return 4;
    };
    let installer_exe = stage_dir.join("standard-installer.exe");
    let cleanup = || {
        let _ = fs::remove_file(&installer_exe);
        let _ = fs::remove_dir(&stage_dir);
    };

    let Ok(dl) = http_request(
        &format!("{srv}{installer_path}"),
        "GET",
        &[],
        &[],
        embedded_cfg.allow_self_signed_tls,
        120_000,
    ) else {
        cleanup();
        return 4;
    };
    if !(200..300).contains(&dl.status_code) || dl.body.len() < 4096 {
        cleanup();
        return 4;
    }

    // Create exclusively without following reparse points
    let w_exe = to_wide_null(&installer_exe.to_string_lossy());
    unsafe {
        let hf = CreateFileW(
            w_exe.as_ptr(),
            0x4000_0000, // GENERIC_WRITE
            0,
            ptr::null(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        );
        if hf == INVALID_HANDLE_VALUE {
            cleanup();
            return 4;
        }
        let mut wr = 0u32;
        let ok = WriteFile(
            hf,
            dl.body.as_ptr(),
            dl.body.len() as u32,
            &mut wr,
            ptr::null_mut(),
        ) != 0
            && wr as usize == dl.body.len();
        CloseHandle(hf);
        if !ok {
            cleanup();
            return 4;
        }
    }

    if embedded_cfg.strict_authenticode_verify {
        let auth = verify_authenticode(&installer_exe, embedded_cfg.check_revocation);
        if !matches!(auth, Ok(ref s) if s.valid) {
            cleanup();
            return 5;
        }
    }

    let mut w_cmd = to_wide_null(&format!("\"{}\" /S", installer_exe.to_string_lossy()));
    let w_dir = to_wide_null(&stage_dir.to_string_lossy());
    let mut exit_code = 1u32;
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE as u16;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        if CreateProcessW(
            ptr::null(),
            w_cmd.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NO_WINDOW,
            ptr::null(),
            w_dir.as_ptr(),
            &si,
            &mut pi,
        ) == 0
        {
            cleanup();
            return 7;
        }
        CloseHandle(pi.hThread);
        if WaitForSingleObject(pi.hProcess, 300_000) == WAIT_OBJECT_0 {
            GetExitCodeProcess(pi.hProcess, &mut exit_code);
        }
        CloseHandle(pi.hProcess);
    }
    cleanup();
    if exit_code == 0 {
        let _ = write_text_file_atomic(&promoted_flag_path(&session_dir), b"1");
    }
    exit_code as i32
}

fn monitor_work_area_for_rect(rc: RECT) -> BarRect {
    let mon = unsafe { MonitorFromRect(&rc, MONITOR_DEFAULTTONEAREST) };
    let mut mi: MONITORINFO = unsafe { std::mem::zeroed() };
    mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
    if !mon.is_null() && unsafe { GetMonitorInfoW(mon, &mut mi) != 0 } {
        return BarRect {
            left: mi.rcWork.left,
            top: mi.rcWork.top,
            right: mi.rcWork.right,
            bottom: mi.rcWork.bottom,
        };
    }
    BarRect {
        left: 0,
        top: 0,
        right: unsafe { GetSystemMetrics(SM_CXSCREEN) },
        bottom: unsafe { GetSystemMetrics(SM_CYSCREEN) },
    }
}

fn dock_bar(hwnd: HWND, pos: &str) -> bool {
    let mut cur = zero_rect();
    unsafe {
        GetWindowRect(hwnd, &mut cur);
    }
    let mon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let mut mi: MONITORINFO = unsafe { std::mem::zeroed() };
    mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
    let wa = if !mon.is_null() && unsafe { GetMonitorInfoW(mon, &mut mi) != 0 } {
        BarRect {
            left: mi.rcWork.left,
            top: mi.rcWork.top,
            right: mi.rcWork.right,
            bottom: mi.rcWork.bottom,
        }
    } else {
        BarRect {
            left: 0,
            top: 0,
            right: unsafe { GetSystemMetrics(SM_CXSCREEN) },
            bottom: unsafe { GetSystemMetrics(SM_CYSCREEN) },
        }
    };
    let w = cur.right - cur.left;
    let h = cur.bottom - cur.top;
    let Some(target) = compute_dock_position(pos, w, h, wa) else {
        return false;
    };
    unsafe {
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            target.left,
            target.top,
            0,
            0,
            SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
    }
    true
}

fn post_progress(hwnd: HWND, pct: i32, msg: &str) {
    let boxed = Box::new(msg.to_string());
    let ptr = Box::into_raw(boxed);
    unsafe {
        if PostMessageW(hwnd, WM_QS_PROGRESS, pct as WPARAM, ptr as LPARAM) == 0 {
            drop(Box::from_raw(ptr));
        }
    }
}

fn post_ready(hwnd: HWND, ok: bool, msg: &str) {
    let boxed = Box::new(msg.to_string());
    let ptr = Box::into_raw(boxed);
    unsafe {
        if PostMessageW(hwnd, WM_QS_READY, usize::from(ok), ptr as LPARAM) == 0 {
            drop(Box::from_raw(ptr));
        }
    }
}

fn launch_tracked_child(st: &QsState, exe: &Path, args: &str, is_worker: bool) -> bool {
    let cleaning = *st.cleaning_up.lock().unwrap();
    if cleaning || st.cancel_flag.load(Ordering::SeqCst) {
        return false;
    }
    let job = *st.h_job.lock().unwrap() as HANDLE;
    if job.is_null() {
        return false;
    }
    let mut cmd = format!(
        "\"{}\"{}",
        exe.to_string_lossy(),
        if args.is_empty() {
            String::new()
        } else {
            format!(" {args}")
        }
    );
    let mut w_cmd = to_wide_null(&cmd);
    cmd.clear();

    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        if args != "--qs-ui" {
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE as u16;
        }
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        if CreateProcessW(
            ptr::null(),
            w_cmd.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            ptr::null(),
            ptr::null(),
            &si,
            &mut pi,
        ) == 0
        {
            return false;
        }
        AssignProcessToJobObject(job, pi.hProcess);
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
        if is_worker {
            let mut wp = st.h_worker_proc.lock().unwrap();
            if *wp != 0 {
                CloseHandle(*wp as HANDLE);
            }
            *wp = pi.hProcess as usize;
        } else {
            CloseHandle(pi.hProcess);
        }
    }
    true
}

fn request_qs_stop(st: &QsState) {
    st.cancel_flag.store(true, Ordering::SeqCst);
    *st.cleaning_up.lock().unwrap() = true;
    unsafe {
        let mut job = st.h_job.lock().unwrap();
        if *job != 0 {
            TerminateJobObject(*job as HANDLE, 0);
            CloseHandle(*job as HANDLE);
            *job = 0;
        }
        let mut wp = st.h_worker_proc.lock().unwrap();
        if *wp != 0 {
            CloseHandle(*wp as HANDLE);
            *wp = 0;
        }
    }
}

fn run_qs_worker(st_ptr: usize) {
    let st = unsafe { &mut *(st_ptr as *mut QsState) };
    let cfg = st.cfg.clone();

    if cfg.vitrine_server_url.is_empty() || cfg.auth_token().is_empty() {
        if !st.cancel_flag.load(Ordering::SeqCst) {
            post_ready(
                st.hwnd,
                false,
                "Missing QuickSupport session code or server configuration.",
            );
        }
        return;
    }

    let local_app = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("TEMP"))
        .unwrap_or_else(|_| ".".to_string());
    st.staging_dir = PathBuf::from(local_app).join(format!("{}-QuickSupport", cfg.service_name));

    let fail = |msg: &str| {
        if !st.staging_dir.as_os_str().is_empty() {
            let _ = fs::remove_file(st.staging_dir.join("agent-identity.json"));
        }
        if !st.cancel_flag.load(Ordering::SeqCst) {
            post_ready(st.hwnd, false, msg);
        }
    };

    if fs::create_dir_all(&st.staging_dir).is_err() || !is_safe_directory_no_reparse(&st.staging_dir) {
        fail("QuickSupport session directory is unsafe.");
        return;
    }

    post_progress(st.hwnd, 55, "Preparing the support session...");
    let extracted = match extract_embedded_binaries(&st.staging_dir, &cfg.service_name) {
        Ok(ex) => ex,
        Err(e) => {
            fail(&format!("Could not prepare support session binaries: {e}"));
            return;
        }
    };
    let _ = fs::remove_file(promoted_flag_path(&st.staging_dir));

    if st.cancel_flag.load(Ordering::SeqCst) {
        return;
    }
    post_progress(
        st.hwnd,
        80,
        &format!("Registering temporary support session with {}...", cfg.brand_name),
    );

    let (ip, mac) = get_primary_ipv4_and_mac();
    let smbios = read_smbios_info();
    let ff = collect_windows_form_factor(&smbios);
    let body = build_enroll_request_body(
        &cfg,
        &get_hostname(),
        &get_windows_version_caption(),
        &ip,
        &mac,
        &smbios,
        &ff,
    );
    let enroll_res = http_request(
        &format!("{}/api/agent/enroll", cfg.vitrine_server_url),
        "POST",
        body.as_bytes(),
        &[
            ("Content-Type", "application/json"),
            ("x-vitrine-enrollment-token", cfg.auth_token()),
        ],
        cfg.allow_self_signed_tls,
        15_000,
    );
    if st.cancel_flag.load(Ordering::SeqCst) {
        return;
    }
    let resp = match enroll_res {
        Ok(r) => r,
        Err(e) => {
            fail(&format!("QuickSupport session registration failed: {e}"));
            return;
        }
    };
    let (dev_id, ag_tok) = match parse_enroll_response(resp.status_code, &resp.body_text()) {
        EnrollmentClaimResult::Claimed {
            device_id,
            agent_token,
        } => (device_id, agent_token),
        EnrollmentClaimResult::AlreadyClaimedConflict => {
            fail("This QuickSupport session code has already been claimed (HTTP 409). Please request a new code.");
            return;
        }
        EnrollmentClaimResult::HttpError { message, .. } => {
            fail(&message);
            return;
        }
    };

    let id_json = build_agent_identity_json(&cfg, &dev_id, &ag_tok);
    let id_path = st.staging_dir.join("agent-identity.json");
    if write_text_file_atomic(&id_path, id_json.as_bytes()).is_err() {
        fail("Failed writing temporary session identity.");
        return;
    }
    let _ = ensure_hardened_tray_dirs(&st.staging_dir.join("tray"), true);
    let comp_cfg = cfg.materialized_companion_config().to_string();
    let _ = write_text_file_atomic(&st.staging_dir.join("companion-config.json"), comp_cfg.as_bytes());

    if st.cancel_flag.load(Ordering::SeqCst) {
        let _ = fs::remove_file(&id_path);
        return;
    }
    if !launch_tracked_child(st, &extracted.companion_exe, "--user-mode", true) {
        fail("Failed to launch embedded companion session.");
        return;
    }
    let _ = launch_tracked_child(st, &extracted.tray_exe, "--qs-ui", false);

    let ready_text = if !cfg.session_code.is_empty() {
        format!(
            "You're connected. Read this code to your technician: {}",
            cfg.session_code
        )
    } else {
        "You're connected. Your technician can now start the support session.".to_string()
    };
    post_ready(st.hwnd, true, &ready_text);
}

fn draw_themed_progress(hdc: *mut c_void, rc: RECT, pct: i32, pal: &ThemePalette) {
    unsafe {
        let br_bg = CreateSolidBrush(pal.surface);
        let pen = CreatePen(PS_SOLID, 1, pal.border);
        let ob = SelectObject(hdc, br_bg.cast::<c_void>());
        let op = SelectObject(hdc, pen.cast::<c_void>());
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 6, 6);
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(br_bg.cast::<c_void>());
        DeleteObject(pen.cast::<c_void>());

        let clamped = pct.clamp(0, 100);
        if clamped > 0 {
            let fill_w = ((rc.right - rc.left - 4) * clamped) / 100;
            let br_fg = CreateSolidBrush(pal.accent);
            let fpen = CreatePen(PS_SOLID, 1, pal.accent);
            let ob2 = SelectObject(hdc, br_fg.cast::<c_void>());
            let op2 = SelectObject(hdc, fpen.cast::<c_void>());
            RoundRect(
                hdc,
                rc.left + 2,
                rc.top + 2,
                rc.left + 2 + fill_w.max(4),
                rc.bottom - 2,
                4,
                4,
            );
            SelectObject(hdc, ob2);
            SelectObject(hdc, op2);
            DeleteObject(br_fg.cast::<c_void>());
            DeleteObject(fpen.cast::<c_void>());
        }
    }
}

fn draw_themed_btn(dis: &DRAWITEMSTRUCT, pal: &ThemePalette, primary: bool, danger: bool) {
    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let sel = (dis.itemState & ODS_SELECTED) != 0;
    let bg = if danger {
        pal.danger
    } else if primary {
        pal.accent
    } else if sel {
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
        let ob = SelectObject(hdc, br.cast::<c_void>());
        let op = SelectObject(hdc, pen.cast::<c_void>());
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 6, 6);
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(br.cast::<c_void>());
        DeleteObject(pen.cast::<c_void>());

        let len = GetWindowTextLengthW(dis.hwndItem);
        if len > 0 {
            let mut buf = vec![0u16; (len as usize) + 1];
            GetWindowTextW(dis.hwndItem, buf.as_mut_ptr(), len + 1);
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, fg);
            let mut tr = rc;
            DrawTextW(hdc, buf.as_ptr(), len, &mut tr, DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | 1);
        }
    }
}

unsafe extern "system" fn qs_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if let Some(res) = with_qs_mut(|st| qs_wnd_proc_inner(st, hwnd, msg, wp, lp)) {
        res
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

unsafe fn qs_wnd_proc_inner(
    st: &mut QsState,
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    match msg {
        WM_CTLCOLORSTATIC => {
            let hdc = wp as *mut c_void;
            let ctl = lp as HWND;
            SetBkMode(hdc, OPAQUE as i32);
            SetBkColor(hdc, st.pal.bg);
            if ctl == st.h_code_lbl {
                SetTextColor(hdc, st.pal.accent);
            } else if ctl == st.h_title_lbl {
                SetTextColor(hdc, st.pal.text);
            } else {
                SetTextColor(hdc, st.pal.muted);
            }
            st.h_bg_brush as LRESULT
        }
        WM_ERASEBKGND => {
            let mut rc = zero_rect();
            GetClientRect(hwnd, &mut rc);
            FillRect(wp as *mut c_void, &rc, st.h_bg_brush);
            1
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !st.bar_mode {
                let p_rc = RECT {
                    left: 24,
                    top: 102,
                    right: 440,
                    bottom: 120,
                };
                draw_themed_progress(hdc, p_rc, st.progress_pct, &st.pal);
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_DRAWITEM => {
            let dis = lp as *const DRAWITEMSTRUCT;
            if !dis.is_null() && (*dis).CtlType == ODT_BUTTON {
                if (*dis).CtlID as usize == ID_BTN_QS_CHAT {
                    draw_themed_btn(&*dis, &st.pal, true, false);
                } else {
                    draw_themed_btn(&*dis, &st.pal, !st.connected, st.connected);
                }
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_SETTINGCHANGE => {
            st.use_dark = resolve_dark(&st.theme_mode);
            st.pal = palette_for(st.use_dark);
            if let Some(c) = parse_hex_color(&st.cfg.brand_accent_color) {
                st.pal.accent = c;
            }
            DeleteObject(st.h_bg_brush.cast::<c_void>());
            st.h_bg_brush = CreateSolidBrush(st.pal.bg);
            apply_title_bar_theme(hwnd, st.use_dark);
            InvalidateRect(hwnd, ptr::null(), 1);
            0
        }
        WM_QS_PROGRESS => {
            let txt = Box::from_raw(lp as *mut String);
            st.progress_pct = wp as i32;
            let p_rc = RECT {
                left: 24,
                top: 102,
                right: 440,
                bottom: 120,
            };
            InvalidateRect(hwnd, &p_rc, 0);
            SetWindowTextW(st.h_status, to_wide_null(&txt).as_ptr());
            0
        }
        WM_QS_READY => {
            let txt = Box::from_raw(lp as *mut String);
            st.connected = wp != 0;
            st.progress_pct = if wp != 0 { 100 } else { 0 };
            let p_rc = RECT {
                left: 24,
                top: 102,
                right: 440,
                bottom: 120,
            };
            InvalidateRect(hwnd, &p_rc, 0);
            SetWindowTextW(st.h_status, to_wide_null(&txt).as_ptr());
            SetWindowTextW(
                st.h_disconnect_btn,
                to_wide_null(if wp != 0 { "End session" } else { "Close" }).as_ptr(),
            );
            InvalidateRect(st.h_disconnect_btn, ptr::null(), 1);
            if wp != 0 {
                SetWindowLongPtrW(hwnd, GWL_STYLE, (WS_POPUP | WS_BORDER | WS_VISIBLE) as isize);
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, (WS_EX_TOPMOST | WS_EX_TOOLWINDOW) as isize);
                SetWindowPos(
                    hwnd,
                    HWND_TOPMOST,
                    0,
                    0,
                    QS_BAR_W,
                    QS_BAR_H,
                    SWP_FRAMECHANGED | SWP_NOMOVE | SWP_SHOWWINDOW,
                );
                dock_bar(hwnd, "top");
                let h_ico = GetDlgItem(hwnd, ID_QS_ICON as i32);
                if !h_ico.is_null() {
                    MoveWindow(h_ico, 8, 8, 24, 24, 1);
                    if !st.h_icon_small_bar.is_null() {
                        SendMessageW(h_ico, STM_SETICON, st.h_icon_small_bar as WPARAM, 0);
                    }
                }
                MoveWindow(st.h_title_lbl, 40, 3, QS_BAR_W - 204, 17, 1);
                MoveWindow(st.h_code_lbl, 40, 20, QS_BAR_W - 204, 16, 1);
                ShowWindow(st.h_status, SW_HIDE);
                MoveWindow(st.h_chat_btn, QS_BAR_W - 156, 7, 56, 24, 1);
                ShowWindow(st.h_chat_btn, SW_SHOW);
                MoveWindow(st.h_disconnect_btn, QS_BAR_W - 94, 7, 86, 24, 1);
                SendMessageW(st.h_title_lbl, WM_SETFONT, st.h_font_bar_title as WPARAM, 1);
                SendMessageW(st.h_code_lbl, WM_SETFONT, st.h_font_bar_small as WPARAM, 1);
                SendMessageW(st.h_chat_btn, WM_SETFONT, st.h_font_bar_small as WPARAM, 1);
                SendMessageW(st.h_disconnect_btn, WM_SETFONT, st.h_font_bar_small as WPARAM, 1);
                let active_lbl = format!("Code {}  \u{2022}  session active", st.cfg.session_code);
                SetWindowTextW(st.h_code_lbl, to_wide_null(&active_lbl).as_ptr());
                st.bar_mode = true;
                SetTimer(hwnd, ID_QS_PROMOTE_TIMER, 1000, None);
            }
            0
        }
        WM_NCHITTEST => {
            let hit = DefWindowProcW(hwnd, msg, wp, lp);
            if st.bar_mode && hit == HTCLIENT as LRESULT {
                HTCAPTION as LRESULT
            } else {
                hit
            }
        }
        WM_MOVING => {
            if st.bar_mode && lp != 0 {
                let r = &mut *(lp as *mut RECT);
                let wa = monitor_work_area_for_rect(*r);
                let clamped = clamp_bar_rect(
                    BarRect {
                        left: r.left,
                        top: r.top,
                        right: r.right,
                        bottom: r.bottom,
                    },
                    wa,
                );
                r.left = clamped.left;
                r.top = clamped.top;
                r.right = clamped.right;
                r.bottom = clamped.bottom;
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_TIMER => {
            if wp == ID_QS_EXIT_TIMER {
                KillTimer(hwnd, ID_QS_EXIT_TIMER);
                request_qs_stop(st);
                DestroyWindow(hwnd);
                return 0;
            }
            if wp == ID_QS_PROMOTE_TIMER {
                let mut worker_exited = false;
                {
                    let mut wp_guard = st.h_worker_proc.lock().unwrap();
                    if *wp_guard != 0
                        && WaitForSingleObject(*wp_guard as HANDLE, 0) == WAIT_OBJECT_0
                    {
                        CloseHandle(*wp_guard as HANDLE);
                        *wp_guard = 0;
                        worker_exited = true;
                    }
                }
                if worker_exited && !st.promoted_shown {
                    SetWindowTextW(st.h_code_lbl, to_wide_null("Support session ended.").as_ptr());
                    SetWindowTextW(st.h_disconnect_btn, to_wide_null("Close").as_ptr());
                    InvalidateRect(st.h_disconnect_btn, ptr::null(), 1);
                    SetTimer(hwnd, ID_QS_EXIT_TIMER, 2500, None);
                }
                if st.bar_mode && !st.staging_dir.as_os_str().is_empty() {
                    let dock_p = bar_dock_path(&st.staging_dir);
                    if let Ok(pos) = fs::read_to_string(&dock_p) {
                        let _ = fs::remove_file(&dock_p);
                        dock_bar(hwnd, pos.trim());
                    }
                    let mut rc = zero_rect();
                    GetWindowRect(hwnd, &mut rc);
                    let wa = monitor_work_area_for_rect(rc);
                    let clamped = clamp_bar_rect(
                        BarRect {
                            left: rc.left,
                            top: rc.top,
                            right: rc.right,
                            bottom: rc.bottom,
                        },
                        wa,
                    );
                    if clamped.left != rc.left || clamped.top != rc.top {
                        SetWindowPos(
                            hwnd,
                            HWND_TOPMOST,
                            clamped.left,
                            clamped.top,
                            0,
                            0,
                            SWP_NOSIZE | SWP_NOACTIVATE,
                        );
                    }
                }
                if !st.promoted_shown
                    && !st.staging_dir.as_os_str().is_empty()
                    && promoted_flag_path(&st.staging_dir).exists()
                {
                    st.promoted_shown = true;
                    SetWindowTextW(
                        st.h_code_lbl,
                        to_wide_null("Installed permanently. You can close this.").as_ptr(),
                    );
                    SetWindowTextW(st.h_disconnect_btn, to_wide_null("Close").as_ptr());
                    InvalidateRect(st.h_disconnect_btn, ptr::null(), 1);
                }
            }
            0
        }
        WM_COMMAND => {
            let cmd = wp & 0xFFFF;
            if cmd == ID_BTN_QS_CHAT && !st.staging_dir.as_os_str().is_empty() {
                let inbox_dir = st.staging_dir.join("tray").join("inbox");
                let _ = fs::create_dir_all(&inbox_dir);
                let _ = write_text_file_atomic(&inbox_dir.join("open-chat.flag"), b"1");
            } else if cmd == ID_BTN_DISCONNECT {
                request_qs_stop(st);
                DestroyWindow(hwnd);
            }
            0
        }
        WM_CLOSE => {
            request_qs_stop(st);
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// Entry point for `vitrine-quicksupport-template.exe`.
pub fn run_quicksupport_main() -> i32 {
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = parse_qs_cli_args(&args);

    // Ad-hoc UAC consent elevation relay (`ShellExecuteExW("runas")`)
    if opts.want_consent_elevate && !is_win_process_elevated() {
        let Ok(params) =
            build_consent_elevate_params(opts.want_promote, opts.want_companion, opts.qs_dir.as_deref())
        else {
            return 2;
        };
        let Some(self_exe) = get_self_exe_path() else {
            return 1;
        };
        let w_verb = to_wide_null("runas");
        let w_file = to_wide_null(&self_exe.to_string_lossy());
        let w_params = to_wide_null(&params);
        unsafe {
            let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = w_verb.as_ptr();
            sei.lpFile = w_file.as_ptr();
            sei.lpParameters = if params.is_empty() {
                ptr::null()
            } else {
                w_params.as_ptr()
            };
            sei.nShow = SW_HIDE;
            if ShellExecuteExW(&mut sei) == 0 {
                let err = GetLastError();
                return if err != 0 { err as i32 } else { 1 };
            }
            let mut code = 0u32;
            if !sei.hProcess.is_null() {
                if opts.want_promote {
                    WaitForSingleObject(sei.hProcess, 300_000);
                    GetExitCodeProcess(sei.hProcess, &mut code);
                } else {
                    WaitForSingleObject(sei.hProcess, 3000);
                    let mut status = STILL_ACTIVE as u32;
                    GetExitCodeProcess(sei.hProcess, &mut status);
                    if status != STILL_ACTIVE as u32 {
                        code = status;
                    }
                }
                CloseHandle(sei.hProcess);
            }
            return code as i32;
        }
    }

    // If CreateProcessWithLogonW already started us elevated, detach the companion worker.
    if opts.want_consent_elevate && is_win_process_elevated() && opts.want_companion && !opts.want_promote {
        if let Some(ref dir) = opts.qs_dir {
            let p = PathBuf::from(dir);
            if !is_syntactically_safe_qs_dir_arg(dir)
                || !is_safe_directory_no_reparse(&p)
                || !is_regular_non_reparse_file(&p.join("agent-identity.json"))
            {
                return 2;
            }
        }
        let Some(self_exe) = get_self_exe_path() else {
            return 1;
        };
        let mut cmd = format!("\"{}\" --user-mode", self_exe.to_string_lossy());
        if let Some(ref dir) = opts.qs_dir {
            cmd.push_str(&format!(" --qs-dir \"{dir}\""));
        }
        let mut w_cmd = to_wide_null(&cmd);
        unsafe {
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            if CreateProcessW(
                ptr::null(),
                w_cmd.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS,
                ptr::null(),
                ptr::null(),
                &si,
                &mut pi,
            ) == 0
            {
                return GetLastError().max(1) as i32;
            }
            CloseHandle(pi.hThread);
            let mut code = 0u32;
            WaitForSingleObject(pi.hProcess, 3000);
            let mut status = STILL_ACTIVE as u32;
            GetExitCodeProcess(pi.hProcess, &mut status);
            if status != STILL_ACTIVE as u32 {
                code = status;
            }
            CloseHandle(pi.hProcess);
            return code as i32;
        }
    }

    let raw_cfg = read_embedded_config_json().unwrap_or_default();
    let cfg = match parse_qs_config(&raw_cfg) {
        Ok(c) => c,
        Err(_) => {
            unsafe {
                MessageBoxW(
                    ptr::null_mut(),
                    to_wide_null("Invalid embedded QuickSupport configuration.").as_ptr(),
                    to_wide_null("Vitrine QuickSupport").as_ptr(),
                    MB_OK | MB_ICONERROR,
                );
            }
            return 1;
        }
    };

    if opts.want_promote {
        return qs_promote_to_permanent(&cfg, opts.qs_dir.as_deref());
    }

    // Dispatch to extracted companion or tray template when invoked in child role
    if opts.want_ui || opts.want_companion {
        let local_app = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("TEMP"))
            .unwrap_or_else(|_| ".".to_string());
        let staging = PathBuf::from(local_app).join(format!("{}-QuickSupport", cfg.service_name));
        let Ok(ex) = extract_embedded_binaries(&staging, &cfg.service_name) else {
            return 1;
        };
        let target = if opts.want_ui {
            ex.tray_exe
        } else {
            ex.companion_exe
        };
        let status = std::process::Command::new(target).args(&args).status();
        return status.ok().and_then(|s| s.code()).unwrap_or(1);
    }

    unsafe {
        let h_inst = GetModuleHandleW(ptr::null());
        let h_job = CreateJobObjectW(ptr::null(), ptr::null());
        if !h_job.is_null() {
            let mut jeli: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                h_job,
                JobObjectExtendedLimitInformation,
                (&jeli as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
        }

        let use_dark = resolve_dark(&cfg.theme_mode);
        let mut pal = palette_for(use_dark);
        if let Some(c) = parse_hex_color(&cfg.brand_accent_color) {
            pal.accent = c;
        }

        let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
        ncm.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            ncm.cbSize,
            (&mut ncm as *mut NONCLIENTMETRICSW).cast::<c_void>(),
            0,
        );
        let h_font_body = CreateFontIndirectW(&ncm.lfMessageFont);
        let mut lf_title = ncm.lfMessageFont;
        lf_title.lfHeight = -20;
        lf_title.lfWeight = 700;
        let h_font_title = CreateFontIndirectW(&lf_title);
        let mut lf_code = ncm.lfMessageFont;
        lf_code.lfHeight = -28;
        lf_code.lfWeight = 700;
        let h_font_code = CreateFontIndirectW(&lf_code);
        let mut lf_bar_title = ncm.lfMessageFont;
        lf_bar_title.lfHeight = -13;
        lf_bar_title.lfWeight = 700;
        let h_font_bar_title = CreateFontIndirectW(&lf_bar_title);
        let mut lf_bar_small = ncm.lfMessageFont;
        lf_bar_small.lfHeight = -12;
        let h_font_bar_small = CreateFontIndirectW(&lf_bar_small);

        let h_icon_big = LoadImageW(h_inst, ptr::without_provenance(1), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR) as HICON;
        let h_icon_small = LoadImageW(h_inst, ptr::without_provenance(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR) as HICON;
        let h_icon_bar = LoadImageW(h_inst, ptr::without_provenance(1), IMAGE_ICON, 24, 24, LR_DEFAULTCOLOR) as HICON;

        let brand_name = cfg.brand_name.clone();
        let session_code = if cfg.session_code.is_empty() {
            "SUPPORT".to_string()
        } else {
            cfg.session_code.clone()
        };
        let theme_mode = cfg.theme_mode.clone();

        let st = Box::new(QsState {
            hwnd: ptr::null_mut(),
            h_title_lbl: ptr::null_mut(),
            h_code_lbl: ptr::null_mut(),
            h_status: ptr::null_mut(),
            h_disconnect_btn: ptr::null_mut(),
            h_chat_btn: ptr::null_mut(),
            h_font_bar_title,
            h_font_bar_small,
            h_icon_small_bar: h_icon_bar,
            h_bg_brush: CreateSolidBrush(pal.bg),
            bar_mode: false,
            promoted_shown: false,
            connected: false,
            progress_pct: 15,
            theme_mode,
            use_dark,
            pal,
            cfg,
            staging_dir: PathBuf::new(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            h_job: Mutex::new(h_job as usize),
            h_worker_proc: Mutex::new(0),
            cleaning_up: Mutex::new(false),
        });
        let worker_ctx = std::sync::Arc::new(st.cancel_flag.clone());
        let st_addr = st.as_ref() as *const QsState as usize;
        let _ = worker_ctx;
        QS_STATE.with(|slot| {
            *slot.borrow_mut() = Some(st);
        });
        let hwnd = with_qs_mut(|st| {
            let cls = to_wide_null("VitrineQuickSupportWnd");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(qs_wnd_proc),
                hInstance: h_inst,
                hIcon: LoadIconW(h_inst, ptr::without_provenance(1)),
                hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
                lpszClassName: cls.as_ptr(),
                ..std::mem::zeroed()
            };
            RegisterClassW(&wc);
            let w_title = to_wide_null(&format!("{brand_name} - QuickSupport"));
            (cls, w_title, st.use_dark)
        });
        let (cls, w_title, init_use_dark) = match hwnd {
            Some(v) => v,
            None => return 1,
        };
        let created_hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            w_title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            480,
            275,
            ptr::null_mut(),
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );
        with_qs_mut(|st| {
            st.hwnd = created_hwnd;
        });
        apply_title_bar_theme(created_hwnd, init_use_dark);
        if !h_icon_big.is_null() {
            SendMessageW(created_hwnd, WM_SETICON, ICON_BIG as WPARAM, h_icon_big as LPARAM);
        }
        if !h_icon_small.is_null() {
            SendMessageW(created_hwnd, WM_SETICON, ICON_SMALL as WPARAM, h_icon_small as LPARAM);
        }

        let cls_static = to_wide_null("STATIC");
        let cls_btn = to_wide_null("BUTTON");
        let h_icon_ctl = CreateWindowExW(0, cls_static.as_ptr(), ptr::null(), WS_CHILD | WS_VISIBLE | SS_ICON | SS_CENTERIMAGE, 24, 20, 40, 40, created_hwnd, ID_QS_ICON as _, h_inst, ptr::null());
        if !h_icon_ctl.is_null() && !h_icon_big.is_null() {
            SendMessageW(h_icon_ctl, STM_SETICON, h_icon_big as WPARAM, 0);
        }
        let h_title_lbl = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&format!("{brand_name} QuickSupport")).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 74, 18, 366, 28, created_hwnd, ID_QS_TITLE as _, h_inst, ptr::null());
        let h_code_lbl = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null(&format!("Session Code: {session_code}")).as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 74, 50, 366, 36, created_hwnd, ID_QS_CODE as _, h_inst, ptr::null());
        let h_status = CreateWindowExW(0, cls_static.as_ptr(), to_wide_null("Establishing encrypted support tunnel...").as_ptr(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 24, 134, 416, 36, created_hwnd, ID_QS_STATUS as _, h_inst, ptr::null());
        let h_chat_btn = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Chat").as_ptr(), WS_CHILD | BS_OWNERDRAW as u32, 24, 184, 80, 32, created_hwnd, ID_BTN_QS_CHAT as _, h_inst, ptr::null());
        let h_disconnect_btn = CreateWindowExW(0, cls_btn.as_ptr(), to_wide_null("Cancel").as_ptr(), WS_CHILD | WS_VISIBLE | BS_OWNERDRAW as u32, 240, 184, 200, 32, created_hwnd, ID_BTN_DISCONNECT as _, h_inst, ptr::null());

        with_qs_mut(|st| {
            st.h_title_lbl = h_title_lbl;
            st.h_code_lbl = h_code_lbl;
            st.h_status = h_status;
            st.h_chat_btn = h_chat_btn;
            st.h_disconnect_btn = h_disconnect_btn;
        });

        SendMessageW(h_title_lbl, WM_SETFONT, h_font_title as WPARAM, 1);
        SendMessageW(h_code_lbl, WM_SETFONT, h_font_code as WPARAM, 1);
        SendMessageW(h_status, WM_SETFONT, h_font_body as WPARAM, 1);
        SendMessageW(h_chat_btn, WM_SETFONT, h_font_body as WPARAM, 1);
        SendMessageW(h_disconnect_btn, WM_SETFONT, h_font_body as WPARAM, 1);

        let mut rc = zero_rect();
        GetWindowRect(created_hwnd, &mut rc);
        let sw = GetSystemMetrics(SM_CXSCREEN);
        let sh = GetSystemMetrics(SM_CYSCREEN);
        SetWindowPos(created_hwnd, ptr::null_mut(), (sw - (rc.right - rc.left)) / 2, (sh - (rc.bottom - rc.top)) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
        ShowWindow(created_hwnd, SW_SHOW);

        let worker = std::thread::spawn(move || run_qs_worker(st_addr));

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        with_qs_mut(|st| {
            request_qs_stop(st);
        });
        let _ = worker.join();
        let finished_state = QS_STATE.with(|slot| slot.borrow_mut().take());
        if let Some(st) = finished_state {
            if !st.staging_dir.as_os_str().is_empty() {
                let _ = fs::remove_file(st.staging_dir.join("agent-identity.json"));
                let _ = fs::remove_file(st.staging_dir.join("companion-config.json"));
                let _ = fs::remove_dir_all(&st.staging_dir);
            }
            DeleteObject(st.h_bg_brush.cast::<c_void>());
        }
        DeleteObject(h_font_title.cast::<c_void>());
        DeleteObject(h_font_code.cast::<c_void>());
        DeleteObject(h_font_body.cast::<c_void>());
        DeleteObject(h_font_bar_title.cast::<c_void>());
        DeleteObject(h_font_bar_small.cast::<c_void>());
        if !h_icon_bar.is_null() {
            DestroyIcon(h_icon_bar);
        }
        if !h_icon_big.is_null() {
            DestroyIcon(h_icon_big);
        }
        if !h_icon_small.is_null() {
            DestroyIcon(h_icon_small);
        }
        0
    }
}
