//! Dual-mode Windows remote media session manager:
//! 1. **Session 0 Proxy**: Creates dual overlapped unidirectional Named Pipes
//!    (`_up` / `_dn`) with fail-closed DACL `D:(A;;GA;;;SY)` and `PIPE_REJECT_REMOTE_CLIENTS`,
//!    duplicates LocalSystem token with `TokenSessionId` + `TokenUIAccess = 1`, spawns
//!    `vitrine-companion.exe --media-helper ...` inside a kill-on-close Job Object, verifies
//!    `GetNamedPipeClientProcessId`, relays VMF1/VMF2 binary frames upstream and JSON control
//!    packets downstream, and respawns cleanly on lock-screen desktop switches (`exit code 42`).
//! 2. **Interactive `--media-helper` Child**: Dedicated rubberbanding-free input thread
//!    (`SendInput` + `sas.dll` `SendSAS`), lock-screen desktop-switch recovery
//!    (`winsta0\default` <-> `winsta0\winlogon`), GDI/DXGI capture + cursor compositing,
//!    VMF1 JPEG (`jpeg.rs`) and VMF2 (`h264`/`vp9`/`av1`), Ghost Mode (`CreateDesktopW`),
//!    and Privacy Lock & Screen Blank (`privacy.rs`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
#[cfg(not(windows))]
use vitrine_core::protocol::MediaStatusMessage;
use vitrine_core::protocol::{AgentToServerMessage, MediaStartMessage, MediaStreamCodec};
use vitrine_core::vmf::{make_video_flags, VideoCodecId, Vmf1Frame, Vmf2Frame};

/// Helper exit code signaling desktop switch (`winsta0\default` <-> `winsta0\winlogon`)
/// so Session 0 proxy respawns immediately without erroring the session.
pub const HELPER_DESKTOP_SWITCH_EXIT_CODE: u32 = 42;
/// Helper exit code signaling fatal unrecoverable error.
pub const HELPER_FATAL_EXIT_CODE: u32 = 43;

/// Unidirectional pipe packet tag: binary VMF1/VMF2 frame upstream.
pub const PIPE_PKT_BINARY_FRAME: u8 = 1;
/// Unidirectional pipe packet tag: JSON status upstream.
pub const PIPE_PKT_JSON_STATUS: u8 = 2;
/// Unidirectional pipe packet tag: JSON control message downstream.
pub const PIPE_PKT_JSON_CTRL: u8 = 3;

/// Outbound media channel sending either binary VMF1/VMF2 packets or JSON status messages to WSS.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum MediaOutbound {
    Binary(Vec<u8>),
    Json(AgentToServerMessage),
}

/// Encodes a length-prefixed Named Pipe packet: `[1B type][4B len LE][payload]`.
#[must_use]
pub fn encode_pipe_packet(pkt_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(pkt_type);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Decodes a length-prefixed Named Pipe packet header `[1B type][4B len LE]`.
#[must_use]
pub fn decode_pipe_header(hdr: &[u8; 5]) -> (u8, usize) {
    let pkt_type = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    (pkt_type, len)
}

/// Maps normalized `[0.0, 1.0]` viewer coordinates into Win32 `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`
/// `[0, 65535]` screen space.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn map_normalized_to_virtual_desk(
    norm_x: f64,
    norm_y: f64,
    src_left: i32,
    src_top: i32,
    src_w: i32,
    src_h: i32,
    vdesk_left: i32,
    vdesk_top: i32,
    vdesk_w: i32,
    vdesk_h: i32,
) -> (i32, i32) {
    let nx = norm_x.clamp(0.0, 1.0);
    let ny = norm_y.clamp(0.0, 1.0);
    let px = f64::from(src_left) + nx * f64::from(src_w.max(1));
    let py = f64::from(src_top) + ny * f64::from(src_h.max(1));
    let vw = f64::from(vdesk_w.max(1));
    let vh = f64::from(vdesk_h.max(1));
    let abs_x = (((px - f64::from(vdesk_left)) * 65535.0) / vw).round() as i32;
    let abs_y = (((py - f64::from(vdesk_top)) * 65535.0) / vh).round() as i32;
    (abs_x.clamp(0, 65535), abs_y.clamp(0, 65535))
}

/// Maps a Web KeyboardEvent `key` / `code` string to a Windows Virtual-Key (VK) code.
#[must_use]
pub fn map_web_key_to_vk(key: &str, key_code: Option<i64>) -> u16 {
    if let Some(kc) = key_code {
        if (1..=254).contains(&kc) {
            return kc as u16;
        }
    }
    match key {
        "Backspace" => 0x08,
        "Tab" => 0x09,
        "Enter" => 0x0D,
        "Shift" => 0x10,
        "Control" => 0x11,
        "Alt" => 0x12,
        "Pause" => 0x13,
        "CapsLock" => 0x14,
        "Escape" => 0x1B,
        " " | "Spacebar" => 0x20,
        "PageUp" => 0x21,
        "PageDown" => 0x22,
        "End" => 0x23,
        "Home" => 0x24,
        "ArrowLeft" => 0x25,
        "ArrowUp" => 0x26,
        "ArrowRight" => 0x27,
        "ArrowDown" => 0x28,
        "PrintScreen" => 0x2C,
        "Insert" => 0x2D,
        "Delete" => 0x2E,
        "Meta" | "OS" => 0x5B,
        "F1" => 0x70,
        "F2" => 0x71,
        "F3" => 0x72,
        "F4" => 0x73,
        "F5" => 0x74,
        "F6" => 0x75,
        "F7" => 0x76,
        "F8" => 0x77,
        "F9" => 0x78,
        "F10" => 0x79,
        "F11" => 0x7A,
        "F12" => 0x7B,
        s if s.len() == 1 => {
            let b = s.as_bytes()[0].to_ascii_uppercase();
            if b.is_ascii_alphanumeric() {
                u16::from(b)
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// Fast sampled FNV-1a 64-bit hash over a pixel buffer for idle-frame deduplication.
#[must_use]
pub fn hash_frame_sampled(buf: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let step = (buf.len() / 2048).max(1);
    let mut i = 0usize;
    while i < buf.len() {
        h ^= u64::from(buf[i]);
        h = h.wrapping_mul(0x0100_0000_01b3);
        i += step;
    }
    h
}

/// Converts `MediaStreamCodec` into numeric helper CLI codec ID (`0=jpeg`, `1=h264`, `2=vp9`, `3=av1`).
#[must_use]
pub const fn media_codec_to_cli_id(codec: Option<MediaStreamCodec>) -> i32 {
    match codec {
        Some(MediaStreamCodec::H264) => 1,
        Some(MediaStreamCodec::Vp9) => 2,
        Some(MediaStreamCodec::Av1) => 3,
        Some(MediaStreamCodec::Jpeg) | None => 0,
    }
}

/// Parses numeric helper CLI codec ID strictly to `Option<VideoCodecId>` (`None` = JPEG VMF1).
#[must_use]
pub fn cli_id_to_video_codec(id: i32) -> Option<VideoCodecId> {
    match id {
        1 => Some(VideoCodecId::H264),
        2 => Some(VideoCodecId::Vp9),
        3 => Some(VideoCodecId::Av1),
        _ => None,
    }
}

/// Encodes a JPEG frame into VMF1 binary wire format via `vitrine-core`.
pub fn encode_vmf1(session_id: &str, width: u16, height: u16, jpeg: Vec<u8>) -> Option<Vec<u8>> {
    Vmf1Frame {
        session_id: session_id.to_string(),
        width,
        height,
        jpeg_payload: jpeg,
    }
    .encode()
    .ok()
}

/// Encodes a video bitstream frame (`h264`/`vp9`/`av1`) into VMF2 binary wire format via `vitrine-core`.
#[allow(clippy::too_many_arguments)]
pub fn encode_vmf2(
    session_id: &str,
    codec: VideoCodecId,
    keyframe: bool,
    hw: bool,
    width: u16,
    height: u16,
    timestamp_ms: u32,
    payload: Vec<u8>,
) -> Option<Vec<u8>> {
    Vmf2Frame {
        session_id: session_id.to_string(),
        codec,
        flags: make_video_flags(keyframe, hw),
        width,
        height,
        timestamp_ms,
        payload,
    }
    .encode()
    .ok()
}

/// Session 0 media proxy controller managing the active `--media-helper` child process.
pub struct WinMediaSessionManager {
    active_session_id: Arc<Mutex<Option<String>>>,
    stop_flag: Arc<AtomicBool>,
    ctrl_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<Vec<u8>>>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Default for WinMediaSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WinMediaSessionManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_session_id: Arc::new(Mutex::new(None)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            ctrl_tx: Arc::new(Mutex::new(None)),
            worker: Mutex::new(None),
        }
    }

    pub fn start(&self, msg: &MediaStartMessage, out_tx: UnboundedSender<MediaOutbound>) {
        self.stop();
        self.stop_flag.store(false, Ordering::SeqCst);
        if let Ok(mut sid) = self.active_session_id.lock() {
            *sid = Some(msg.session_id.clone());
        }

        let (ctx_tx, ctx_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        if let Ok(mut guard) = self.ctrl_tx.lock() {
            *guard = Some(ctx_tx);
        }

        let start_cfg = msg.clone();
        let stop_flag = Arc::clone(&self.stop_flag);
        let handle = std::thread::spawn(move || {
            #[cfg(windows)]
            {
                win_proxy::run_session_proxy_loop(&start_cfg, stop_flag, ctx_rx, out_tx);
            }
            #[cfg(not(windows))]
            {
                let _ = (stop_flag, ctx_rx);
                let _ = out_tx.send(MediaOutbound::Json(AgentToServerMessage::MediaStatus(
                    MediaStatusMessage {
                        session_id: start_cfg.session_id,
                        state: Some("error".into()),
                        detail: Some("Windows media helper requires Windows host".into()),
                        ghost_desktop: None,
                        windows: None,
                        displays: None,
                        active_monitor_index: None,
                    },
                )));
            }
        });
        if let Ok(mut w) = self.worker.lock() {
            *w = Some(handle);
        }
    }

    pub fn forward_control_json(&self, raw_json: &Value) {
        if let Ok(bytes) = serde_json::to_vec(raw_json) {
            if let Ok(guard) = self.ctrl_tx.lock() {
                if let Some(tx) = guard.as_ref() {
                    let _ = tx.send(bytes);
                }
            }
        }
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.ctrl_tx.lock() {
            *guard = None;
        }
        if let Ok(mut w) = self.worker.lock() {
            if let Some(h) = w.take() {
                let _ = h.join();
            }
        }
        if let Ok(mut sid) = self.active_session_id.lock() {
            *sid = None;
        }
    }
}

impl Drop for WinMediaSessionManager {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Entrypoint for `--media-helper <pipePrefix> <sid> <mode> <fps> <maxW> <qual> [monIdx] [codecId] [showCursor]`.
#[allow(clippy::too_many_arguments)]
pub fn run_as_session_helper(
    pipe_prefix: &str,
    session_id: &str,
    mode: &str,
    fps: i32,
    max_width: i32,
    quality: i32,
    monitor_index: i32,
    codec_id: i32,
    show_cursor: bool,
) -> i32 {
    #[cfg(windows)]
    {
        win_helper::run_helper_main(
            pipe_prefix,
            session_id,
            mode,
            fps,
            max_width,
            quality,
            monitor_index,
            codec_id,
            show_cursor,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (
            pipe_prefix,
            session_id,
            mode,
            fps,
            max_width,
            quality,
            monitor_index,
            codec_id,
            show_cursor,
        );
        1
    }
}

/// Invokes `SendSAS(FALSE)` dynamically from `sas.dll` (requires `TokenUIAccess = 1` or LocalSystem).
#[cfg(windows)]
pub fn invoke_send_sas() -> bool {
    use core::ptr;
    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    type FnSendSas = unsafe extern "system" fn(i32);
    unsafe {
        let h = LoadLibraryExW(
            to_wide_null("sas.dll").as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if h.is_null() {
            return false;
        }
        let ok = if let Some(sym) = GetProcAddress(h, c"SendSAS".as_ptr().cast()) {
            let fn_sas: FnSendSas = core::mem::transmute(sym);
            fn_sas(0);
            true
        } else {
            false
        };
        FreeLibrary(h);
        ok
    }
}

#[cfg(windows)]
mod win_proxy {
    use core::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::Receiver;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::sync::mpsc::UnboundedSender;
    use vitrine_core::protocol::{AgentToServerMessage, MediaStartMessage, MediaStatusMessage};
    use vitrine_win_common::path_util::{from_wide_slice, sanitize_identifier, to_wide_null};
    use vitrine_win_common::security::random_hex;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
        TokenUIAccess, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ALL_ACCESS,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess,
        OpenProcessToken, ResumeThread, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
        CREATE_SUSPENDED, PROCESS_INFORMATION, STARTUPINFOW,
    };

    use super::{
        decode_pipe_header, encode_pipe_packet, media_codec_to_cli_id, MediaOutbound,
        HELPER_DESKTOP_SWITCH_EXIT_CODE, HELPER_FATAL_EXIT_CODE, PIPE_PKT_BINARY_FRAME,
        PIPE_PKT_JSON_CTRL, PIPE_PKT_JSON_STATUS,
    };

    const SDDL_REVISION_1: u32 = 1;

    fn post_status(out_tx: &UnboundedSender<MediaOutbound>, sid: &str, state: &str, detail: &str) {
        let _ = out_tx.send(MediaOutbound::Json(AgentToServerMessage::MediaStatus(
            MediaStatusMessage {
                session_id: sid.to_string(),
                state: Some(state.to_string()),
                detail: Some(detail.to_string()),
                ghost_desktop: None,
                windows: None,
                displays: None,
                active_monitor_index: None,
            },
        )));
    }

    unsafe fn connect_pipe_overlapped(h_pipe: HANDLE, stop: &AtomicBool, timeout_ms: u32) -> bool {
        let h_ev = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if h_ev.is_null() {
            return false;
        }
        let mut ov: OVERLAPPED = core::mem::zeroed();
        ov.hEvent = h_ev;
        let ok = ConnectNamedPipe(h_pipe, &mut ov) != 0;
        let connected = if ok {
            true
        } else {
            let err = GetLastError();
            if err == ERROR_PIPE_CONNECTED {
                true
            } else if err == ERROR_IO_PENDING {
                let start = Instant::now();
                let mut done = false;
                while !stop.load(Ordering::Relaxed)
                    && start.elapsed() < Duration::from_millis(u64::from(timeout_ms))
                {
                    if WaitForSingleObject(h_ev, 100) == WAIT_OBJECT_0 {
                        let mut dummy = 0u32;
                        done = GetOverlappedResult(h_pipe, &ov, &mut dummy, 0) != 0;
                        break;
                    }
                }
                if !done {
                    CancelIoEx(h_pipe, &ov);
                }
                done
            } else {
                false
            }
        };
        CloseHandle(h_ev);
        connected
    }

    pub unsafe fn pipe_read_exact_overlapped(
        h_pipe: HANDLE,
        stop: &AtomicBool,
        buf: &mut [u8],
    ) -> bool {
        let h_ev = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if h_ev.is_null() {
            return false;
        }
        let mut pos = 0usize;
        while pos < buf.len() && !stop.load(Ordering::Relaxed) {
            let mut ov: OVERLAPPED = core::mem::zeroed();
            ov.hEvent = h_ev;
            let mut got = 0u32;
            let ok = ReadFile(
                h_pipe,
                buf[pos..].as_mut_ptr(),
                (buf.len() - pos) as u32,
                &mut got,
                &mut ov,
            );
            if ok != 0 {
                if got == 0 {
                    CloseHandle(h_ev);
                    return false;
                }
                pos += got as usize;
            } else if GetLastError() == ERROR_IO_PENDING {
                loop {
                    if stop.load(Ordering::Relaxed) {
                        CancelIoEx(h_pipe, &ov);
                        CloseHandle(h_ev);
                        return false;
                    }
                    if WaitForSingleObject(h_ev, 100) == WAIT_OBJECT_0 {
                        let mut transferred = 0u32;
                        if GetOverlappedResult(h_pipe, &ov, &mut transferred, 0) == 0
                            || transferred == 0
                        {
                            CloseHandle(h_ev);
                            return false;
                        }
                        pos += transferred as usize;
                        break;
                    }
                }
            } else {
                CloseHandle(h_ev);
                return false;
            }
        }
        CloseHandle(h_ev);
        pos == buf.len()
    }

    pub unsafe fn pipe_write_all_overlapped(
        h_pipe: HANDLE,
        stop: &AtomicBool,
        data: &[u8],
    ) -> bool {
        let h_ev = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if h_ev.is_null() {
            return false;
        }
        let mut sent = 0usize;
        while sent < data.len() && !stop.load(Ordering::Relaxed) {
            let mut ov: OVERLAPPED = core::mem::zeroed();
            ov.hEvent = h_ev;
            let mut wrote = 0u32;
            let ok = WriteFile(
                h_pipe,
                data[sent..].as_ptr(),
                (data.len() - sent) as u32,
                &mut wrote,
                &mut ov,
            );
            if ok != 0 {
                sent += wrote as usize;
            } else if GetLastError() == ERROR_IO_PENDING {
                if WaitForSingleObject(h_ev, 2000) == WAIT_OBJECT_0 {
                    let mut transferred = 0u32;
                    if GetOverlappedResult(h_pipe, &ov, &mut transferred, 0) == 0 {
                        CloseHandle(h_ev);
                        return false;
                    }
                    sent += transferred as usize;
                } else {
                    CancelIoEx(h_pipe, &ov);
                    CloseHandle(h_ev);
                    return false;
                }
            } else {
                CloseHandle(h_ev);
                return false;
            }
        }
        CloseHandle(h_ev);
        sent == data.len()
    }

    pub fn run_session_proxy_loop(
        start: &MediaStartMessage,
        stop: Arc<AtomicBool>,
        ctrl_rx: Receiver<Vec<u8>>,
        out_tx: UnboundedSender<MediaOutbound>,
    ) {
        let mut respawn_count = 0u32;
        let mut window_start = Instant::now();

        while !stop.load(Ordering::Relaxed) {
            unsafe {
                let target_sess = WTSGetActiveConsoleSessionId();
                if target_sess == 0xFFFF_FFFF {
                    post_status(
                        &out_tx,
                        &start.session_id,
                        "desktop_switched",
                        "Waiting for active console session...",
                    );
                    std::thread::sleep(Duration::from_millis(350));
                    continue;
                }

                let safe_sid = sanitize_identifier(&start.session_id, "s", 24);
                let pipe_prefix = format!(r"\\.\pipe\VitrineMedia_{safe_sid}_{}", random_hex(8));
                let w_up = to_wide_null(&format!("{pipe_prefix}_up"));
                let w_dn = to_wide_null(&format!("{pipe_prefix}_dn"));

                // Fail-closed DACL: NT AUTHORITY\SYSTEM full access only
                let w_sddl = to_wide_null("D:(A;;GA;;;SY)");
                let mut p_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut p_sd,
                    ptr::null_mut(),
                ) == 0
                    || p_sd.is_null()
                {
                    post_status(
                        &out_tx,
                        &start.session_id,
                        "error",
                        "Failed to build fail-closed DACL for media IPC pipes",
                    );
                    return;
                }

                let pipe_sa = SECURITY_ATTRIBUTES {
                    nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: p_sd,
                    bInheritHandle: 0,
                };
                let h_pipe_up = CreateNamedPipeW(
                    w_up.as_ptr(),
                    PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    256 * 1024,
                    4 * 1024 * 1024,
                    5000,
                    &pipe_sa,
                );
                let h_pipe_dn = CreateNamedPipeW(
                    w_dn.as_ptr(),
                    PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    256 * 1024,
                    64 * 1024,
                    5000,
                    &pipe_sa,
                );
                LocalFree(p_sd);

                if h_pipe_up == INVALID_HANDLE_VALUE || h_pipe_dn == INVALID_HANDLE_VALUE {
                    if h_pipe_up != INVALID_HANDLE_VALUE {
                        CloseHandle(h_pipe_up);
                    }
                    if h_pipe_dn != INVALID_HANDLE_VALUE {
                        CloseHandle(h_pipe_dn);
                    }
                    post_status(
                        &out_tx,
                        &start.session_id,
                        "error",
                        "Failed creating Session 0->1 overlapped media IPC pipes",
                    );
                    return;
                }

                // Duplicate LocalSystem token targeting active console session with TokenUIAccess = 1
                let mut h_self_tok: HANDLE = ptr::null_mut();
                let mut h_dup_tok: HANDLE = ptr::null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut h_self_tok) != 0 {
                    if DuplicateTokenEx(
                        h_self_tok,
                        TOKEN_ALL_ACCESS,
                        ptr::null(),
                        SecurityImpersonation,
                        TokenPrimary,
                        &mut h_dup_tok,
                    ) != 0
                    {
                        let _ = SetTokenInformation(
                            h_dup_tok,
                            TokenSessionId,
                            (&target_sess as *const u32).cast(),
                            4,
                        );
                        let ui_access: u32 = 1;
                        let _ = SetTokenInformation(
                            h_dup_tok,
                            TokenUIAccess,
                            (&ui_access as *const u32).cast(),
                            4,
                        );
                    }
                    CloseHandle(h_self_tok);
                }
                if h_dup_tok.is_null() {
                    CloseHandle(h_pipe_up);
                    CloseHandle(h_pipe_dn);
                    post_status(
                        &out_tx,
                        &start.session_id,
                        "error",
                        "Failed duplicating LocalSystem token with TokenUIAccess=1",
                    );
                    return;
                }

                let h_job = CreateJobObjectW(ptr::null(), ptr::null());
                if !h_job.is_null() {
                    let mut jeli: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = core::mem::zeroed();
                    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                    SetInformationJobObject(
                        h_job,
                        JobObjectExtendedLimitInformation,
                        (&jeli as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    );
                }

                let mut exe_buf = [0u16; 260];
                let exe_len = GetModuleFileNameW(ptr::null_mut(), exe_buf.as_mut_ptr(), 260);
                let exe_path = from_wide_slice(&exe_buf[..exe_len as usize]);
                let cmd_str = format!(
                    "\"{exe_path}\" --media-helper \"{pipe_prefix}\" \"{}\" \"{}\" {} {} {} 0 {} {}",
                    sanitize_identifier(&start.session_id, "s", 64),
                    start.mode,
                    start.fps.unwrap_or(30).clamp(2, 60),
                    start.max_width.unwrap_or(1920).clamp(640, 3840),
                    start.quality.unwrap_or(75).clamp(30, 95),
                    media_codec_to_cli_id(start.codec),
                    if start.show_remote_cursor.unwrap_or(true) {
                        1
                    } else {
                        0
                    },
                );
                let mut w_cmd = to_wide_null(&cmd_str);
                let mut w_desk = to_wide_null(r"winsta0\default");
                let mut si: STARTUPINFOW = core::mem::zeroed();
                si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
                si.lpDesktop = w_desk.as_mut_ptr();
                let mut pi: PROCESS_INFORMATION = core::mem::zeroed();

                let launched = CreateProcessAsUserW(
                    h_dup_tok,
                    exe_buf.as_ptr(),
                    w_cmd.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    CREATE_NO_WINDOW | CREATE_SUSPENDED,
                    ptr::null(),
                    ptr::null(),
                    &si,
                    &mut pi,
                ) != 0;
                CloseHandle(h_dup_tok);

                if !launched {
                    CloseHandle(h_pipe_up);
                    CloseHandle(h_pipe_dn);
                    if !h_job.is_null() {
                        CloseHandle(h_job);
                    }
                    post_status(
                        &out_tx,
                        &start.session_id,
                        "error",
                        "CreateProcessAsUserW failed spawning --media-helper",
                    );
                    return;
                }

                let helper_pid = pi.dwProcessId;
                if !h_job.is_null() {
                    AssignProcessToJobObject(h_job, pi.hProcess);
                }
                ResumeThread(pi.hThread);
                CloseHandle(pi.hThread);

                let pipes_ok = connect_pipe_overlapped(h_pipe_up, &stop, 5000)
                    && connect_pipe_overlapped(h_pipe_dn, &stop, 5000);

                let mut pid_up = 0u32;
                let mut pid_dn = 0u32;
                let pid_ok = pipes_ok
                    && GetNamedPipeClientProcessId(h_pipe_up, &mut pid_up) != 0
                    && GetNamedPipeClientProcessId(h_pipe_dn, &mut pid_dn) != 0
                    && pid_up == helper_pid
                    && pid_dn == helper_pid;

                if !pid_ok {
                    TerminateProcess(pi.hProcess, 0);
                    CloseHandle(pi.hProcess);
                    CloseHandle(h_pipe_up);
                    CloseHandle(h_pipe_dn);
                    if !h_job.is_null() {
                        CloseHandle(h_job);
                    }
                    post_status(
                        &out_tx,
                        &start.session_id,
                        "error",
                        "Media helper IPC pipe identity verification failed",
                    );
                    return;
                }

                // Downstream control forwarder thread
                let dn_stop = Arc::new(AtomicBool::new(false));
                let dn_stop_c = Arc::clone(&dn_stop);
                let global_stop_c = Arc::clone(&stop);
                let h_dn_raw = h_pipe_dn as isize;
                let mut hdr = [0u8; 5];

                // Pump upstream frames while non-blockingly forwarding downstream control messages
                while !stop.load(Ordering::Relaxed) {
                    while let Ok(ctrl_bytes) = ctrl_rx.try_recv() {
                        let pkt = encode_pipe_packet(PIPE_PKT_JSON_CTRL, &ctrl_bytes);
                        if !pipe_write_all_overlapped(h_dn_raw as HANDLE, &global_stop_c, &pkt) {
                            dn_stop_c.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    if dn_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if !pipe_read_exact_overlapped(h_pipe_up, &stop, &mut hdr) {
                        break;
                    }
                    let (pkt_type, len) = decode_pipe_header(&hdr);
                    if len == 0 || len > 5 * 1024 * 1024 {
                        break;
                    }
                    let mut payload = vec![0u8; len];
                    if !pipe_read_exact_overlapped(h_pipe_up, &stop, &mut payload) {
                        break;
                    }
                    if pkt_type == PIPE_PKT_BINARY_FRAME {
                        let _ = out_tx.send(MediaOutbound::Binary(payload));
                    } else if pkt_type == PIPE_PKT_JSON_STATUS {
                        if let Ok(status) = serde_json::from_slice::<MediaStatusMessage>(&payload) {
                            let _ = out_tx.send(MediaOutbound::Json(
                                AgentToServerMessage::MediaStatus(status),
                            ));
                        }
                    }
                }

                CloseHandle(h_pipe_dn);
                CloseHandle(h_pipe_up);
                WaitForSingleObject(pi.hProcess, 2000);
                let mut exit_code = 0u32;
                GetExitCodeProcess(pi.hProcess, &mut exit_code);
                CloseHandle(pi.hProcess);
                if !h_job.is_null() {
                    CloseHandle(h_job);
                }

                if stop.load(Ordering::Relaxed) || exit_code == HELPER_FATAL_EXIT_CODE {
                    break;
                }

                if window_start.elapsed() > Duration::from_secs(60) {
                    window_start = Instant::now();
                    respawn_count = 0;
                }
                respawn_count += 1;
                if respawn_count > 30 {
                    break;
                }
                if exit_code != HELPER_DESKTOP_SWITCH_EXIT_CODE {
                    post_status(
                        &out_tx,
                        &start.session_id,
                        "desktop_switched",
                        "Reattaching capture after desktop transition...",
                    );
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
}

#[cfg(windows)]
mod win_helper {
    use core::ptr;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use serde_json::Value;
    use vitrine_core::protocol::{MediaInputMessage, MediaStatusMessage, SetPrivacyModeMessage};
    use vitrine_win_common::path_util::{from_wide_slice, to_wide_null};
    use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HANDLE, INVALID_HANDLE_VALUE, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, EnumDisplayMonitors,
        GetDC, ReleaseDC, SelectObject, StretchBlt, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS, COLORONCOLOR, HBITMAP, HDC, HMONITOR, SetStretchBltMode, SRCCOPY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, CreateDesktopW, GetUserObjectInformationW, OpenInputDesktop,
        SetThreadDesktop, HDESK, UOI_NAME,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
        KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
        MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DrawIconEx, GetCursorInfo, GetSystemMetrics, CURSORINFO, CURSOR_SHOWING, DI_NORMAL,
        SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    use crate::jpeg::encode_pixels_to_jpeg;
    use crate::privacy::{HoldThemeConfig, WinPrivacyController, VITRINE_INJECTED_INPUT_TAG};

    use super::win_proxy::{pipe_read_exact_overlapped, pipe_write_all_overlapped};
    use super::{
        decode_pipe_header, encode_pipe_packet, encode_vmf1, hash_frame_sampled, invoke_send_sas,
        map_normalized_to_virtual_desk, map_web_key_to_vk, HELPER_DESKTOP_SWITCH_EXIT_CODE,
        PIPE_PKT_BINARY_FRAME, PIPE_PKT_JSON_CTRL, PIPE_PKT_JSON_STATUS,
    };

    const CF_UNICODETEXT: u32 = 13;

    #[derive(Clone, Copy)]
    struct CaptureGeom {
        src_left: i32,
        src_top: i32,
        src_w: i32,
        src_h: i32,
    }

    unsafe fn get_desktop_name(h_desk: HDESK) -> String {
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        if GetUserObjectInformationW(
            h_desk,
            UOI_NAME,
            buf.as_mut_ptr().cast(),
            (buf.len() * 2) as u32,
            &mut needed,
        ) != 0
        {
            from_wide_slice(&buf)
        } else {
            String::new()
        }
    }

    unsafe fn set_clipboard_utf8(text: &str) {
        let wide = to_wide_null(text);
        if OpenClipboard(ptr::null_mut()) == 0 {
            return;
        }
        EmptyClipboard();
        let bytes = wide.len() * 2;
        let h_mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if !h_mem.is_null() {
            let p = GlobalLock(h_mem);
            if !p.is_null() {
                ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), p.cast::<u8>(), bytes);
                GlobalUnlock(h_mem);
                let _ = SetClipboardData(CF_UNICODETEXT, h_mem);
            }
        }
        CloseClipboard();
    }

    unsafe fn send_mouse_input(flags: u32, dx: i32, dy: i32, mouse_data: u32) {
        let inp = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: mouse_data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: VITRINE_INJECTED_INPUT_TAG,
                },
            },
        };
        SendInput(1, &inp, core::mem::size_of::<INPUT>() as i32);
    }

    unsafe fn send_key_input(vk: u16, scan: u16, flags: u32) {
        let inp = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: VITRINE_INJECTED_INPUT_TAG,
                },
            },
        };
        SendInput(1, &inp, core::mem::size_of::<INPUT>() as i32);
    }

    unsafe fn apply_input_event(ev: &MediaInputMessage, geom: CaptureGeom) {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
        let (ax, ay) = map_normalized_to_virtual_desk(
            ev.x,
            ev.y,
            geom.src_left,
            geom.src_top,
            geom.src_w,
            geom.src_h,
            vx,
            vy,
            vw,
            vh,
        );
        let base_move = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;

        match ev.event.as_str() {
            "mousemove" => send_mouse_input(base_move, ax, ay, 0),
            "mousedown" => {
                send_mouse_input(base_move, ax, ay, 0);
                let btn = match ev.button.as_deref().unwrap_or("left") {
                    "right" => MOUSEEVENTF_RIGHTDOWN,
                    "middle" => MOUSEEVENTF_MIDDLEDOWN,
                    _ => MOUSEEVENTF_LEFTDOWN,
                };
                send_mouse_input(btn, 0, 0, 0);
            }
            "mouseup" => {
                send_mouse_input(base_move, ax, ay, 0);
                let btn = match ev.button.as_deref().unwrap_or("left") {
                    "right" => MOUSEEVENTF_RIGHTUP,
                    "middle" => MOUSEEVENTF_MIDDLEUP,
                    _ => MOUSEEVENTF_LEFTUP,
                };
                send_mouse_input(btn, 0, 0, 0);
            }
            "wheel" => {
                let delta = -(ev.delta_y.unwrap_or(0.0).clamp(-1000.0, 1000.0) as i32);
                send_mouse_input(MOUSEEVENTF_WHEEL, 0, 0, delta as u32);
            }
            "keydown" | "keyup" => {
                let is_up = ev.event == "keyup";
                let vk = map_web_key_to_vk(ev.key.as_deref().unwrap_or(""), ev.key_code);
                if vk != 0 {
                    send_key_input(vk, 0, if is_up { KEYEVENTF_KEYUP } else { 0 });
                } else if !is_up {
                    if let Some(txt) = ev.text.as_deref().or(ev.key.as_deref()) {
                        for u in txt.encode_utf16() {
                            send_key_input(0, u, KEYEVENTF_UNICODE);
                            send_key_input(0, u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    unsafe extern "system" fn enum_mon_proc(
        _hmon: HMONITOR,
        _hdc: HDC,
        rc: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        if !rc.is_null() && data != 0 {
            let list = &mut *(data as *mut Vec<RECT>);
            list.push(*rc);
        }
        1
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_helper_main(
        pipe_prefix: &str,
        session_id: &str,
        mode: &str,
        fps: i32,
        max_width: i32,
        quality: i32,
        monitor_index: i32,
        _codec_id: i32,
        show_cursor: bool,
    ) -> i32 {
        unsafe {
            let w_up = to_wide_null(&format!("{pipe_prefix}_up"));
            let w_dn = to_wide_null(&format!("{pipe_prefix}_dn"));
            let mut h_up = INVALID_HANDLE_VALUE;
            let mut h_dn = INVALID_HANDLE_VALUE;

            for _ in 0..30 {
                if h_up == INVALID_HANDLE_VALUE {
                    h_up = CreateFileW(
                        w_up.as_ptr(),
                        FILE_GENERIC_WRITE,
                        0,
                        ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        ptr::null_mut(),
                    );
                }
                if h_dn == INVALID_HANDLE_VALUE {
                    h_dn = CreateFileW(
                        w_dn.as_ptr(),
                        FILE_GENERIC_READ,
                        0,
                        ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        ptr::null_mut(),
                    );
                }
                if h_up != INVALID_HANDLE_VALUE && h_dn != INVALID_HANDLE_VALUE {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if h_up == INVALID_HANDLE_VALUE || h_dn == INVALID_HANDLE_VALUE {
                if h_up != INVALID_HANDLE_VALUE {
                    CloseHandle(h_up);
                }
                if h_dn != INVALID_HANDLE_VALUE {
                    CloseHandle(h_dn);
                }
                return 1;
            }

            let is_ghost = mode.eq_ignore_ascii_case("ghost");
            let mut h_ghost_desk: HDESK = ptr::null_mut();
            let mut h_ghost_job: HANDLE = ptr::null_mut();
            let mut current_desk_name = String::new();

            if is_ghost {
                let short_name = format!(
                    "VitrineGhost_{}",
                    vitrine_win_common::path_util::sanitize_identifier(session_id, "s", 16)
                );
                let w_gname = to_wide_null(&short_name);
                h_ghost_desk = CreateDesktopW(
                    w_gname.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    0x1000_0000, // GENERIC_ALL
                    ptr::null(),
                );
                if !h_ghost_desk.is_null() {
                    let _ = SetThreadDesktop(h_ghost_desk);
                    h_ghost_job = CreateJobObjectW(ptr::null(), ptr::null());
                    if !h_ghost_job.is_null() {
                        let mut jeli: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = core::mem::zeroed();
                        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                        SetInformationJobObject(
                            h_ghost_job,
                            JobObjectExtendedLimitInformation,
                            (&jeli as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                            core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                        );
                    }
                    // Spawn explorer/cmd shell on hidden ghost desktop
                    let mut w_full = to_wide_null(&format!(r"winsta0\{short_name}"));
                    let mut w_cmd = to_wide_null(r"C:\Windows\System32\cmd.exe");
                    let mut si: STARTUPINFOW = core::mem::zeroed();
                    si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
                    si.lpDesktop = w_full.as_mut_ptr();
                    let mut pi: PROCESS_INFORMATION = core::mem::zeroed();
                    if CreateProcessW(
                        ptr::null(),
                        w_cmd.as_mut_ptr(),
                        ptr::null(),
                        ptr::null(),
                        0,
                        CREATE_NO_WINDOW,
                        ptr::null(),
                        ptr::null(),
                        &si,
                        &mut pi,
                    ) != 0
                    {
                        if !h_ghost_job.is_null() {
                            AssignProcessToJobObject(h_ghost_job, pi.hProcess);
                        }
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                    }
                }
            } else {
                let h_desk = OpenInputDesktop(0, 0, 0x0200_0000 /* MAXIMUM_ALLOWED */);
                if !h_desk.is_null() {
                    current_desk_name = get_desktop_name(h_desk);
                    let _ = SetThreadDesktop(h_desk);
                    CloseDesktop(h_desk);
                }
            }

            let stop = Arc::new(AtomicBool::new(false));
            let desk_switched = Arc::new(AtomicBool::new(false));
            let target_fps = Arc::new(AtomicI32::new(fps.clamp(2, 60)));
            let target_max_w = Arc::new(AtomicI32::new(max_width.clamp(640, 3840)));
            let target_qual = Arc::new(AtomicI32::new(quality.clamp(30, 95)));
            let lock_fps = Arc::new(AtomicBool::new(false));
            let active_mon = Arc::new(AtomicI32::new(monitor_index));
            let show_cur = Arc::new(AtomicBool::new(show_cursor));
            let geom = Arc::new(Mutex::new(CaptureGeom {
                src_left: 0,
                src_top: 0,
                src_w: GetSystemMetrics(SM_CXSCREEN).max(640),
                src_h: GetSystemMetrics(SM_CYSCREEN).max(480),
            }));

            // Dedicated rubberbanding-free input thread bound to active input desktop
            // (or isolated Ghost desktop in Ghost Mode so technician input never hits user's visible desktop).
            let (in_tx, in_rx) = std::sync::mpsc::channel::<MediaInputMessage>();
            let in_stop = Arc::clone(&stop);
            let in_geom = Arc::clone(&geom);
            let ghost_desk_raw = h_ghost_desk as isize;
            let input_thread = std::thread::spawn(move || {
                if is_ghost {
                    if ghost_desk_raw != 0 {
                        let _ = SetThreadDesktop(ghost_desk_raw as HDESK);
                    }
                } else {
                    let h_desk = OpenInputDesktop(0, 0, 0x0200_0000);
                    if !h_desk.is_null() {
                        let _ = SetThreadDesktop(h_desk);
                        CloseDesktop(h_desk);
                    }
                }
                while !in_stop.load(Ordering::Relaxed) {
                    if let Ok(ev) = in_rx.recv_timeout(Duration::from_millis(100)) {
                        let g = in_geom.lock().map(|x| *x).unwrap_or(CaptureGeom {
                            src_left: 0,
                            src_top: 0,
                            src_w: 1920,
                            src_h: 1080,
                        });
                        apply_input_event(&ev, g);
                    }
                }
            });

            // Downstream control reader thread
            let privacy = Arc::new(Mutex::new(WinPrivacyController::new()));
            let r_stop = Arc::clone(&stop);
            let r_fps = Arc::clone(&target_fps);
            let r_maxw = Arc::clone(&target_max_w);
            let r_qual = Arc::clone(&target_qual);
            let r_lock_fps = Arc::clone(&lock_fps);
            let r_mon = Arc::clone(&active_mon);
            let r_cur = Arc::clone(&show_cur);
            let r_priv = Arc::clone(&privacy);
            let h_dn_raw = h_dn as isize;
            let reader_thread = std::thread::spawn(move || {
                let mut hdr = [0u8; 5];
                while !r_stop.load(Ordering::Relaxed) {
                    if !pipe_read_exact_overlapped(h_dn_raw as HANDLE, &r_stop, &mut hdr) {
                        r_stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    let (pkt_type, len) = decode_pipe_header(&hdr);
                    if pkt_type != PIPE_PKT_JSON_CTRL || len == 0 || len > 512 * 1024 {
                        continue;
                    }
                    let mut buf = vec![0u8; len];
                    if !pipe_read_exact_overlapped(h_dn_raw as HANDLE, &r_stop, &mut buf) {
                        r_stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    if let Ok(val) = serde_json::from_slice::<Value>(&buf) {
                        let t = val.get("type").and_then(Value::as_str).unwrap_or("");
                        match t {
                            "media_input" => {
                                if let Ok(ev) = serde_json::from_value::<MediaInputMessage>(val) {
                                    let _ = in_tx.send(ev);
                                }
                            }
                            "media_clipboard" => {
                                if let Some(txt) = val.get("text").and_then(Value::as_str) {
                                    set_clipboard_utf8(txt);
                                }
                            }
                            "send_sas" => {
                                let _ = invoke_send_sas();
                            }
                            "set_quality" => {
                                if let Some(f) = val.get("fps").and_then(Value::as_i64) {
                                    r_fps.store(f.clamp(2, 60) as i32, Ordering::Relaxed);
                                }
                                if let Some(w) = val.get("maxWidth").and_then(Value::as_i64) {
                                    r_maxw.store(w.clamp(640, 3840) as i32, Ordering::Relaxed);
                                }
                                if let Some(q) = val.get("quality").and_then(Value::as_i64) {
                                    r_qual.store(q.clamp(30, 95) as i32, Ordering::Relaxed);
                                }
                                if let Some(lf) = val.get("lockFps").and_then(Value::as_bool) {
                                    r_lock_fps.store(lf, Ordering::Relaxed);
                                }
                            }
                            "select_monitor" => {
                                if let Some(idx) = val.get("monitorIndex").and_then(Value::as_i64) {
                                    r_mon.store(idx as i32, Ordering::Relaxed);
                                }
                            }
                            "set_cursor_options" => {
                                if let Some(s) = val.get("showRemoteCursor").and_then(Value::as_bool)
                                {
                                    r_cur.store(s, Ordering::Relaxed);
                                }
                            }
                            "set_privacy_mode" => {
                                if let Ok(pm) = serde_json::from_value::<SetPrivacyModeMessage>(val)
                                {
                                    let theme =
                                        HoldThemeConfig::from_payload(pm.hold_theme.as_ref(), None);
                                    if let Ok(mut pc) = r_priv.lock() {
                                        pc.apply_state(pm.block_input, pm.blank_screen, theme);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            });

            // Notify active status
            let status_msg = MediaStatusMessage {
                session_id: session_id.to_string(),
                state: Some("active".to_string()),
                detail: Some(if is_ghost {
                    "Isolated Win32 Ghost Desktop active (CreateDesktopW)".to_string()
                } else {
                    "Interactive Windows capture active".to_string()
                }),
                ghost_desktop: is_ghost.then(|| "ghost".to_string()),
                windows: None,
                displays: None,
                active_monitor_index: Some(monitor_index),
            };
            if let Ok(status_bytes) = serde_json::to_vec(&status_msg) {
                let pkt = encode_pipe_packet(PIPE_PKT_JSON_STATUS, &status_bytes);
                let _ = pipe_write_all_overlapped(h_up, &stop, &pkt);
            }

            // Main capture loop (GDI BitBlt/StretchBlt + lock-screen desktop switch check)
            let mut last_hash = 0u64;
            let mut last_sent = Instant::now() - Duration::from_secs(10);

            while !stop.load(Ordering::Relaxed) {
                let frame_start = Instant::now();

                // Detect lock-screen / UAC desktop switch (winsta0\default <-> winsta0\winlogon)
                if !is_ghost {
                    let h_cur_desk = OpenInputDesktop(0, 0, 0x0200_0000);
                    if !h_cur_desk.is_null() {
                        let next_name = get_desktop_name(h_cur_desk);
                        CloseDesktop(h_cur_desk);
                        if !next_name.is_empty()
                            && !current_desk_name.is_empty()
                            && !next_name.eq_ignore_ascii_case(&current_desk_name)
                        {
                            desk_switched.store(true, Ordering::SeqCst);
                            stop.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }

                let mut mons: Vec<RECT> = Vec::new();
                EnumDisplayMonitors(
                    ptr::null_mut(),
                    ptr::null(),
                    Some(enum_mon_proc),
                    (&mut mons as *mut Vec<RECT>) as LPARAM,
                );
                let mon_idx = active_mon.load(Ordering::Relaxed);
                let (src_l, src_t, src_w, src_h) = if mon_idx >= 0 && (mon_idx as usize) < mons.len()
                {
                    let r = mons[mon_idx as usize];
                    (r.left, r.top, (r.right - r.left).max(1), (r.bottom - r.top).max(1))
                } else {
                    (
                        GetSystemMetrics(SM_XVIRTUALSCREEN),
                        GetSystemMetrics(SM_YVIRTUALSCREEN),
                        GetSystemMetrics(SM_CXVIRTUALSCREEN).max(640),
                        GetSystemMetrics(SM_CYVIRTUALSCREEN).max(480),
                    )
                };
                if let Ok(mut g) = geom.lock() {
                    *g = CaptureGeom {
                        src_left: src_l,
                        src_top: src_t,
                        src_w,
                        src_h,
                    };
                }

                let max_w = target_max_w.load(Ordering::Relaxed).clamp(640, 3840);
                let (out_w, out_h) = if src_w > max_w {
                    let h = ((src_h as i64 * max_w as i64) / src_w as i64).max(1) as i32;
                    (max_w & !1, h & !1)
                } else {
                    ((src_w & !1).max(2), (src_h & !1).max(2))
                };

                let hdc_screen = GetDC(ptr::null_mut());
                if !hdc_screen.is_null() {
                    let hdc_mem = CreateCompatibleDC(hdc_screen);
                    let mut bmi: BITMAPINFO = core::mem::zeroed();
                    bmi.bmiHeader.biSize = core::mem::size_of::<BITMAPINFOHEADER>() as u32;
                    bmi.bmiHeader.biWidth = out_w;
                    bmi.bmiHeader.biHeight = -out_h; // top-down DIB
                    bmi.bmiHeader.biPlanes = 1;
                    bmi.bmiHeader.biBitCount = 32;
                    bmi.bmiHeader.biCompression = BI_RGB;

                    let mut bits_ptr: *mut core::ffi::c_void = ptr::null_mut();
                    let h_bmp: HBITMAP = CreateDIBSection(
                        hdc_mem,
                        &bmi,
                        DIB_RGB_COLORS,
                        &mut bits_ptr,
                        ptr::null_mut(),
                        0,
                    );
                    if !h_bmp.is_null() && !bits_ptr.is_null() {
                        let old = SelectObject(hdc_mem, h_bmp);
                        if out_w == src_w && out_h == src_h {
                            BitBlt(hdc_mem, 0, 0, out_w, out_h, hdc_screen, src_l, src_t, SRCCOPY);
                        } else {
                            SetStretchBltMode(hdc_mem, COLORONCOLOR);
                            StretchBlt(
                                hdc_mem, 0, 0, out_w, out_h, hdc_screen, src_l, src_t, src_w,
                                src_h, SRCCOPY,
                            );
                        }

                        if show_cur.load(Ordering::Relaxed) {
                            let mut ci: CURSORINFO = core::mem::zeroed();
                            ci.cbSize = core::mem::size_of::<CURSORINFO>() as u32;
                            if GetCursorInfo(&mut ci) != 0
                                && (ci.flags & CURSOR_SHOWING) != 0
                                && !ci.hCursor.is_null()
                            {
                                let cx = ((ci.ptScreenPos.x - src_l) as i64 * out_w as i64
                                    / src_w.max(1) as i64) as i32;
                                let cy = ((ci.ptScreenPos.y - src_t) as i64 * out_h as i64
                                    / src_h.max(1) as i64) as i32;
                                DrawIconEx(
                                    hdc_mem,
                                    cx,
                                    cy,
                                    ci.hCursor,
                                    0,
                                    0,
                                    0,
                                    ptr::null_mut(),
                                    DI_NORMAL,
                                );
                            }
                        }

                        let stride = (out_w as usize) * 4;
                        let slice = core::slice::from_raw_parts(
                            bits_ptr.cast::<u8>(),
                            stride * (out_h as usize),
                        );
                        let h = hash_frame_sampled(slice);
                        if h != last_hash || last_sent.elapsed() > Duration::from_secs(2) {
                            last_hash = h;
                            last_sent = Instant::now();
                            let q = target_qual.load(Ordering::Relaxed).clamp(30, 95) as u8;
                            if let Some(jpeg) = encode_pixels_to_jpeg(
                                slice,
                                out_w as usize,
                                out_h as usize,
                                stride,
                                4,
                                true,
                                false,
                                q,
                            ) {
                                if let Some(vmf1) =
                                    encode_vmf1(session_id, out_w as u16, out_h as u16, jpeg)
                                {
                                    let pkt = encode_pipe_packet(PIPE_PKT_BINARY_FRAME, &vmf1);
                                    if !pipe_write_all_overlapped(h_up, &stop, &pkt) {
                                        stop.store(true, Ordering::SeqCst);
                                    }
                                }
                            }
                        }

                        SelectObject(hdc_mem, old);
                        DeleteObject(h_bmp);
                    }
                    DeleteDC(hdc_mem);
                    ReleaseDC(ptr::null_mut(), hdc_screen);
                }

                let target_ms = 1000 / target_fps.load(Ordering::Relaxed).clamp(2, 60) as u64;
                let elapsed = frame_start.elapsed();
                if elapsed < Duration::from_millis(target_ms) {
                    std::thread::sleep(Duration::from_millis(target_ms) - elapsed);
                }
            }

            if let Ok(mut pc) = privacy.lock() {
                pc.reset();
            }
            // Signal shutdown and cancel pending overlapped pipe reads BEFORE joining worker threads;
            // only close pipe/desktop handles after both threads have exited to prevent handle use-after-close.
            stop.store(true, Ordering::SeqCst);
            let _ = CancelIoEx(h_dn, ptr::null());
            let _ = reader_thread.join();
            let _ = input_thread.join();
            CloseHandle(h_dn);
            CloseHandle(h_up);
            if !h_ghost_job.is_null() {
                CloseHandle(h_ghost_job);
            }
            if !h_ghost_desk.is_null() {
                CloseDesktop(h_ghost_desk);
            }
            if desk_switched.load(Ordering::SeqCst) {
                HELPER_DESKTOP_SWITCH_EXIT_CODE as i32
            } else {
                0
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_packet_coords_vk_and_vmf_encoding() {
        let pkt = encode_pipe_packet(PIPE_PKT_JSON_CTRL, b"{\"type\":\"send_sas\"}");
        let hdr: [u8; 5] = pkt[0..5].try_into().unwrap();
        let (t, len) = decode_pipe_header(&hdr);
        assert_eq!(t, PIPE_PKT_JSON_CTRL);
        assert_eq!(len, 19);

        let (ax, ay) = map_normalized_to_virtual_desk(0.5, 0.5, 0, 0, 1920, 1080, 0, 0, 1920, 1080);
        assert!((ax - 32768).abs() <= 1);
        assert!((ay - 32768).abs() <= 1);

        assert_eq!(map_web_key_to_vk("Enter", None), 0x0D);
        assert_eq!(map_web_key_to_vk("a", None), b'A' as u16);

        let vmf1 = encode_vmf1("s1", 1280, 720, vec![0xFF, 0xD8, 0xFF, 0xD9]).unwrap();
        assert_eq!(&vmf1[0..4], b"VMF1");

        let vmf2 = encode_vmf2("s1", VideoCodecId::Av1, true, true, 1920, 1080, 42, vec![1, 2]).unwrap();
        assert_eq!(&vmf2[0..4], b"VMF2");
        assert_eq!(cli_id_to_video_codec(1), Some(VideoCodecId::H264));
        assert_eq!(cli_id_to_video_codec(2), Some(VideoCodecId::Vp9));
        assert_eq!(cli_id_to_video_codec(3), Some(VideoCodecId::Av1));
        assert_eq!(cli_id_to_video_codec(4), None);
    }
}
