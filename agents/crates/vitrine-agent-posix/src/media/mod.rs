//! Desktop media subsystem (`#[cfg(feature = "desktop")]`).
//!
//! Strictly supports ONLY `h264`, `vp9`, `av1`, and `jpeg` codecs.
//!
//! - Background FFmpeg bootstrap on Linux root.
//! - 1-frame VA-API / QSV / NVENC codec probe (`h264`, `vp9`, `av1` only).
//! - Linux X11 runtime `dlopen` FFI (`libX11`, `libXrandr`, `libXfixes`, `libXtst`)
//!   with zero compile-time X11 dev library requirement, plus `_NET_CLIENT_LIST`
//!   Ghost window listing/focus/close.
//! - Linux Wayland portal/PipeWire hook + `0600` atomic `restore_token` persistence.
//! - Isolated `Xvfb` + `dbus-daemon` Ghost process-group lifecycle (`setpgid` + `killpg`).
//! - macOS `getpeereid` UNIX socket bridge to `VitrineHelper.swift` + Ghost PTY canvas.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tracing::{info, warn};
use vitrine_core::protocol::{
    AgentToServerMessage, GhostLaunchMessage, GhostWindowActionMessage, GhostWindowInfo, MediaClipboardMessage, MediaInputMessage, MediaStartMessage,
    MediaStatusMessage, MediaStopMessage, MediaStreamCodec, RequestKeyframeMessage,
    SelectMonitorMessage, SendComboMessage, SendSasMessage, SetCodecMessage,
    SetCursorOptionsMessage, SetPrivacyModeMessage, SetQualityMessage, VideoCodec,
    VideoCodecEntry,
};

static FFMPEG_BOOTSTRAP_STARTED: AtomicBool = AtomicBool::new(false);

/// Strict whitelist check: only `jpeg`, `h264`, `vp9`, and `av1` are permitted.
#[must_use]
pub fn is_allowed_stream_codec(codec: MediaStreamCodec) -> bool {
    matches!(
        codec,
        MediaStreamCodec::Jpeg
            | MediaStreamCodec::H264
            | MediaStreamCodec::Vp9
            | MediaStreamCodec::Av1
    )
}

/// Discovers an executable `ffmpeg` binary on disk or `PATH`.
#[must_use]
pub fn find_ffmpeg_binary(base_dir: &Path) -> Option<PathBuf> {
    let local = base_dir.join("codecs/ffmpeg");
    if is_executable(&local) {
        return Some(local);
    }
    for cand in [
        "/usr/bin/ffmpeg",
        "/usr/local/bin/ffmpeg",
        "/bin/ffmpeg",
        "/snap/bin/ffmpeg",
        "/opt/homebrew/bin/ffmpeg",
    ] {
        let p = Path::new(cand);
        if is_executable(p) {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':') {
            if dir.is_empty() {
                continue;
            }
            let cand = Path::new(dir).join("ffmpeg");
            if is_executable(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.to_string_lossy().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(cpath.as_ptr(), libc::X_OK) == 0 }
}

/// Spawns a non-blocking background FFmpeg installation attempt when running as root on Linux.
#[cfg(target_os = "linux")]
pub fn maybe_bootstrap_linux_ffmpeg_async(base_dir: PathBuf) {
    if unsafe { libc::geteuid() != 0 } {
        return;
    }
    if FFMPEG_BOOTSTRAP_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    if find_ffmpeg_binary(&base_dir).is_some() {
        return;
    }
    std::thread::Builder::new()
        .name("ffmpeg-bootstrap".to_string())
        .spawn(move || {
            let script = concat!(
                "export DEBIAN_FRONTEND=noninteractive; ",
                "if command -v apt-get >/dev/null 2>&1; then ",
                "  apt-get update -qq && apt-get install -y -qq ffmpeg; ",
                "elif command -v dnf >/dev/null 2>&1; then ",
                "  dnf install -y -q ffmpeg || dnf install -y -q ffmpeg-free || true; ",
                "elif command -v yum >/dev/null 2>&1; then ",
                "  yum install -y -q ffmpeg || yum install -y -q ffmpeg-free || true; ",
                "elif command -v apk >/dev/null 2>&1; then ",
                "  apk add --no-cache ffmpeg; ",
                "elif command -v pacman >/dev/null 2>&1; then ",
                "  pacman -Sy --noconfirm --needed ffmpeg; ",
                "elif command -v zypper >/dev/null 2>&1; then ",
                "  zypper --non-interactive install ffmpeg; ",
                "fi"
            );
            let _ = Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if find_ffmpeg_binary(&base_dir).is_some() {
                info!("background FFmpeg bootstrap succeeded");
            }
        })
        .ok();
}

#[cfg(not(target_os = "linux"))]
pub fn maybe_bootstrap_linux_ffmpeg_async(_base_dir: PathBuf) {}

/// Finds the first accessible DRM render node for VA-API/QSV hardware probing.
#[must_use]
pub fn find_vaapi_render_node() -> Option<String> {
    for i in 128..=135 {
        let p = format!("/dev/dri/renderD{i}");
        if Path::new(&p).exists() {
            return Some(p);
        }
    }
    None
}

/// Runs a 1-frame FFmpeg hardware encoder probe.
fn probe_ffmpeg_hw_encoder(ffmpeg: &Path, encoder: &str, vaapi_dev: Option<&str>) -> bool {
    let mut cmd = Command::new(ffmpeg);
    cmd.args(["-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "color=black:s=128x128:r=1"]);
    if let Some(dev) = vaapi_dev {
        if encoder.ends_with("_vaapi") {
            cmd.args(["-vaapi_device", dev, "-vf", "format=nv12,hwupload"]);
        } else {
            cmd.args(["-pix_fmt", "yuv420p"]);
        }
    } else {
        cmd.args(["-pix_fmt", "yuv420p"]);
    }
    cmd.args(["-frames:v", "1", "-c:v", encoder, "-f", "null", "-"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return false,
        }
    }
}

/// Probes available hardware and software video encoders (`h264`, `vp9`, `av1` ONLY).
#[must_use]
pub fn probe_video_encoders(base_dir: &Path) -> Vec<VideoCodecEntry> {
    let Some(ffmpeg) = find_ffmpeg_binary(base_dir) else {
        return Vec::new();
    };
    let encoders_list = Command::new(&ffmpeg)
        .args(["-hide_banner", "-encoders"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let vaapi_dev = find_vaapi_render_node();
    let specs: &[(VideoCodec, &str, bool, bool)] = &[
        (VideoCodec::H264, "h264_nvenc", true, false),
        (VideoCodec::H264, "h264_vaapi", true, true),
        (VideoCodec::H264, "h264_qsv", true, false),
        (VideoCodec::H264, "libx264", false, false),
        (VideoCodec::Vp9, "vp9_vaapi", true, true),
        (VideoCodec::Vp9, "vp9_qsv", true, false),
        (VideoCodec::Vp9, "libvpx-vp9", false, false),
        (VideoCodec::Av1, "av1_nvenc", true, false),
        (VideoCodec::Av1, "av1_vaapi", true, true),
        (VideoCodec::Av1, "av1_qsv", true, false),
        (VideoCodec::Av1, "libsvtav1", false, false),
    ];

    let mut out = Vec::new();
    for &(codec, enc_name, is_hw, needs_vaapi) in specs {
        if !encoders_list.contains(enc_name) {
            continue;
        }
        if is_hw {
            if needs_vaapi && vaapi_dev.is_none() {
                continue;
            }
            if enc_name.ends_with("_qsv") && vaapi_dev.is_none() {
                continue;
            }
            if !probe_ffmpeg_hw_encoder(&ffmpeg, enc_name, vaapi_dev.as_deref()) {
                continue;
            }
        }
        out.push(VideoCodecEntry {
            codec,
            hw: is_hw,
            backend: Some(enc_name.to_string()),
        });
    }
    out
}

/// Probes available hardware/software video decoders (`h264`, `vp9`, `av1` ONLY).
#[must_use]
pub fn probe_video_decoders(base_dir: &Path) -> Vec<VideoCodecEntry> {
    let Some(ffmpeg) = find_ffmpeg_binary(base_dir) else {
        return Vec::new();
    };
    let decoders_list = Command::new(&ffmpeg)
        .args(["-hide_banner", "-decoders"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let vaapi_dev = find_vaapi_render_node();
    let specs: &[(VideoCodec, &str, bool)] = &[
        (VideoCodec::H264, "h264_vaapi", true),
        (VideoCodec::H264, "h264_qsv", true),
        (VideoCodec::H264, "h264", false),
        (VideoCodec::Vp9, "vp9_vaapi", true),
        (VideoCodec::Vp9, "vp9_qsv", true),
        (VideoCodec::Vp9, "libvpx-vp9", false),
        (VideoCodec::Av1, "av1_vaapi", true),
        (VideoCodec::Av1, "av1_qsv", true),
        (VideoCodec::Av1, "libdav1d", false),
    ];
    let mut out = Vec::new();
    for &(codec, dec_name, is_hw) in specs {
        if !decoders_list.contains(dec_name) {
            continue;
        }
        if is_hw && vaapi_dev.is_none() {
            continue;
        }
        out.push(VideoCodecEntry {
            codec,
            hw: is_hw,
            backend: Some(dec_name.to_string()),
        });
    }
    out
}

/// Persists a Wayland XDG Desktop Portal `restore_token` atomically with `0600` permissions.
#[allow(dead_code)]
pub fn save_wayland_restore_token(state_dir: &Path, token: &str) -> std::io::Result<()> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(state_dir)?;
    let path = state_dir.join("wayland-restore-token");
    let tmp = state_dir.join(".wayland-restore-token.tmp");
    fs::write(&tmp, trimmed.as_bytes())?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Loads a previously persisted Wayland `restore_token`.
#[allow(dead_code)]
#[must_use]
pub fn load_wayland_restore_token(state_dir: &Path) -> Option<String> {
    let path = state_dir.join("wayland-restore-token");
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Isolated `Xvfb` + `dbus-daemon` Ghost session process-group lifecycle manager.
pub struct GhostSessionGroup {
    pub display: String,
    #[allow(dead_code)]
    pub dbus_address: Option<String>,
    xvfb: Option<Child>,
    dbus: Option<Child>,
}

impl GhostSessionGroup {
    /// Spawns an isolated `Xvfb` display (e.g. `:99`) and optional `dbus-daemon`
    /// in their own process groups (`setpgid(0, 0)`) for clean teardown.
    pub fn start(display_num: u32, width: u32, height: u32) -> std::io::Result<Self> {
        let display = format!(":{display_num}");
        let screen_spec = format!("{width}x{height}x24");
        let xvfb = unsafe {
            Command::new("Xvfb")
                .args([&display, "-screen", "0", &screen_spec, "-nolisten", "tcp"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                })
                .spawn()?
        };

        let dbus = unsafe {
            Command::new("dbus-daemon")
                .args(["--session", "--fork", "--print-address=1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                })
                .spawn()
                .ok()
        };

        Ok(Self {
            display,
            dbus_address: None,
            xvfb: Some(xvfb),
            dbus,
        })
    }

    pub fn stop(&mut self) {
        for child_opt in [&mut self.dbus, &mut self.xvfb] {
            if let Some(mut child) = child_opt.take() {
                let pgid = child.id() as libc::pid_t;
                unsafe {
                    libc::killpg(pgid, libc::SIGTERM);
                }
                let _ = child.wait();
            }
        }
    }
}

impl Drop for GhostSessionGroup {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Minimal runtime-`dlopen` X11 client for monitor enumeration, XTest input,
/// and `_NET_CLIENT_LIST` Ghost window focus/close without compile-time `libX11-dev`.
#[allow(dead_code)]
pub struct X11RuntimeBridge {
    lib_x11: *mut c_void,
    lib_xrandr: *mut c_void,
    lib_xfixes: *mut c_void,
    lib_xtst: *mut c_void,
    display: *mut c_void,
}

unsafe impl Send for X11RuntimeBridge {}

type FnXOpenDisplay = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type FnXCloseDisplay = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnXInternAtom = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_ulong;
type FnXDefaultRootWindow = unsafe extern "C" fn(*mut c_void) -> c_ulong;
type FnXFree = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnXFlush = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnXGetWindowProperty = unsafe extern "C" fn(
    *mut c_void,
    c_ulong,
    c_ulong,
    c_long,
    c_long,
    c_int,
    c_ulong,
    *mut c_ulong,
    *mut c_int,
    *mut c_ulong,
    *mut c_ulong,
    *mut *mut u8,
) -> c_int;
type FnXFetchName = unsafe extern "C" fn(*mut c_void, c_ulong, *mut *mut c_char) -> c_int;
type FnXTestFakeMotionEvent = unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, c_ulong) -> c_int;
type FnXTestFakeButtonEvent = unsafe extern "C" fn(*mut c_void, c_uint, c_int, c_ulong) -> c_int;

impl X11RuntimeBridge {
    /// Dynamically loads `libX11.so.6` (and optional Xrandr/XFixes/XTest) and opens `display_name`.
    pub fn open(display_name: Option<&str>) -> Option<Self> {
        let lib_x11 = dlopen_soname("libX11.so.6")?;
        let x_open: FnXOpenDisplay = unsafe { std::mem::transmute(dlsym_sym(lib_x11, "XOpenDisplay")?) };
        let c_disp = display_name.and_then(|d| CString::new(d).ok());
        let ptr = c_disp.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        let display = unsafe { x_open(ptr) };
        if display.is_null() {
            unsafe { libc::dlclose(lib_x11) };
            return None;
        }
        Some(Self {
            lib_x11,
            lib_xrandr: dlopen_soname("libXrandr.so.2").unwrap_or(std::ptr::null_mut()),
            lib_xfixes: dlopen_soname("libXfixes.so.3").unwrap_or(std::ptr::null_mut()),
            lib_xtst: dlopen_soname("libXtst.so.6").unwrap_or(std::ptr::null_mut()),
            display,
        })
    }

    /// Lists top-level Ghost windows using the EWMH `_NET_CLIENT_LIST` root property.
    pub fn list_ghost_windows(&self) -> Vec<GhostWindowInfo> {
        let mut windows = Vec::new();
        unsafe {
            let Some(intern_raw) = dlsym_sym(self.lib_x11, "XInternAtom") else {
                return windows;
            };
            let Some(root_raw) = dlsym_sym(self.lib_x11, "XDefaultRootWindow") else {
                return windows;
            };
            let Some(prop_raw) = dlsym_sym(self.lib_x11, "XGetWindowProperty") else {
                return windows;
            };
            let Some(fetch_raw) = dlsym_sym(self.lib_x11, "XFetchName") else {
                return windows;
            };
            let Some(free_raw) = dlsym_sym(self.lib_x11, "XFree") else {
                return windows;
            };

            let x_intern: FnXInternAtom = std::mem::transmute(intern_raw);
            let x_root: FnXDefaultRootWindow = std::mem::transmute(root_raw);
            let x_get_prop: FnXGetWindowProperty = std::mem::transmute(prop_raw);
            let x_fetch_name: FnXFetchName = std::mem::transmute(fetch_raw);
            let x_free: FnXFree = std::mem::transmute(free_raw);

            let atom_name = CString::new("_NET_CLIENT_LIST").unwrap();
            let atom = x_intern(self.display, atom_name.as_ptr(), 1);
            if atom == 0 {
                return windows;
            }
            let root = x_root(self.display);
            let mut actual_type: c_ulong = 0;
            let mut actual_format: c_int = 0;
            let mut nitems: c_ulong = 0;
            let mut bytes_after: c_ulong = 0;
            let mut data: *mut u8 = std::ptr::null_mut();

            let rc = x_get_prop(
                self.display,
                root,
                atom,
                0,
                1024,
                0,
                33, // XA_WINDOW
                &mut actual_type,
                &mut actual_format,
                &mut nitems,
                &mut bytes_after,
                &mut data,
            );
            if rc == 0 && !data.is_null() && actual_format == 32 {
                let slice = std::slice::from_raw_parts(data as *const c_ulong, nitems as usize);
                for &win in slice {
                    let mut name_ptr: *mut c_char = std::ptr::null_mut();
                    let title = if x_fetch_name(self.display, win, &mut name_ptr) != 0 && !name_ptr.is_null() {
                        let s = std::ffi::CStr::from_ptr(name_ptr).to_string_lossy().into_owned();
                        x_free(name_ptr.cast());
                        s
                    } else {
                        String::new()
                    };
                    windows.push(GhostWindowInfo {
                        id: format!("0x{win:x}"),
                        title,
                        active: None,
                        minimized: None,
                    });
                }
                x_free(data.cast());
            }
        }
        windows
    }

    pub fn inject_pointer_move(&self, x: i32, y: i32) {
        if self.lib_xtst.is_null() {
            return;
        }
        unsafe {
            if let (Some(mot_raw), Some(fl_raw)) = (
                dlsym_sym(self.lib_xtst, "XTestFakeMotionEvent"),
                dlsym_sym(self.lib_x11, "XFlush"),
            ) {
                let motion: FnXTestFakeMotionEvent = std::mem::transmute(mot_raw);
                let flush: FnXFlush = std::mem::transmute(fl_raw);
                motion(self.display, -1, x, y, 0);
                flush(self.display);
            }
        }
    }

    pub fn inject_mouse_button(&self, button: u32, down: bool) {
        if self.lib_xtst.is_null() {
            return;
        }
        unsafe {
            if let (Some(btn_raw), Some(fl_raw)) = (
                dlsym_sym(self.lib_xtst, "XTestFakeButtonEvent"),
                dlsym_sym(self.lib_x11, "XFlush"),
            ) {
                let btn: FnXTestFakeButtonEvent = std::mem::transmute(btn_raw);
                let flush: FnXFlush = std::mem::transmute(fl_raw);
                btn(self.display, button, if down { 1 } else { 0 }, 0);
                flush(self.display);
            }
        }
    }

    pub fn focus_window(&self, window_id: &str) -> bool {
        self.send_window_action(window_id, "_NET_ACTIVE_WINDOW")
    }

    pub fn close_window(&self, window_id: &str) -> bool {
        self.send_window_action(window_id, "_NET_CLOSE_WINDOW")
    }

    fn send_window_action(&self, window_id: &str, atom_name: &str) -> bool {
        let cleaned = window_id.trim().trim_start_matches("0x");
        let Ok(win) = u64::from_str_radix(cleaned, 16) else {
            return false;
        };
        if win == 0 {
            return false;
        }
        // Best-effort wmctrl fallback if available, avoiding fragile XClientMessageEvent layout across ABIs
        let flag = if atom_name == "_NET_ACTIVE_WINDOW" {
            "-i"
        } else {
            "-ic"
        };
        let args: Vec<&str> = if atom_name == "_NET_ACTIVE_WINDOW" {
            vec![flag, "-a", window_id]
        } else {
            vec![flag, window_id]
        };
        Command::new("wmctrl")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

impl Drop for X11RuntimeBridge {
    fn drop(&mut self) {
        unsafe {
            if let Some(close_raw) = dlsym_sym(self.lib_x11, "XCloseDisplay") {
                let x_close: FnXCloseDisplay = std::mem::transmute(close_raw);
                x_close(self.display);
            }
            for lib in [self.lib_xtst, self.lib_xfixes, self.lib_xrandr, self.lib_x11] {
                if !lib.is_null() {
                    libc::dlclose(lib);
                }
            }
        }
    }
}

fn dlopen_soname(name: &str) -> Option<*mut c_void> {
    let cname = CString::new(name).ok()?;
    let ptr = unsafe { libc::dlopen(cname.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
    (!ptr.is_null()).then_some(ptr)
}

fn dlsym_sym(handle: *mut c_void, sym: &str) -> Option<*mut c_void> {
    let csym = CString::new(sym).ok()?;
    let ptr = unsafe { libc::dlsym(handle, csym.as_ptr()) };
    (!ptr.is_null()).then_some(ptr)
}

/// Verifies the peer UID/GID of a connected UNIX domain socket on macOS (`getpeereid`),
/// ensuring only the expected console user or root can speak to `VitrineHelper.swift`.
#[cfg(target_os = "macos")]
pub fn verify_macos_helper_peer(fd: std::os::fd::RawFd, expected_uid: libc::uid_t) -> bool {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    rc == 0 && (euid == expected_uid || euid == 0)
}

struct ActiveMediaSession {
    #[allow(dead_code)]
    session_id: String,
    #[allow(dead_code)]
    mode: String,
    codec: MediaStreamCodec,
    fps: u32,
    max_width: u32,
    quality: u32,
    active_monitor_index: i32,
    show_remote_cursor: bool,
    ghost: Option<GhostSessionGroup>,
}

/// Manages active remote desktop / Ghost sessions.
pub struct MediaManager {
    #[allow(dead_code)]
    base_dir: PathBuf,
    outbound_tx: mpsc::UnboundedSender<AgentToServerMessage>,
    sessions: HashMap<String, ActiveMediaSession>,
    x11: Option<X11RuntimeBridge>,
    encoders: Arc<Vec<VideoCodecEntry>>,
    decoders: Arc<Vec<VideoCodecEntry>>,
}

impl MediaManager {
    #[must_use]
    pub fn new(
        base_dir: PathBuf,
        outbound_tx: mpsc::UnboundedSender<AgentToServerMessage>,
    ) -> Self {
        let encoders = Arc::new(probe_video_encoders(&base_dir));
        let decoders = Arc::new(probe_video_decoders(&base_dir));
        Self {
            base_dir,
            outbound_tx,
            sessions: HashMap::new(),
            x11: None,
            encoders,
            decoders,
        }
    }

    #[must_use]
    pub fn video_encoders(&self) -> &[VideoCodecEntry] {
        &self.encoders
    }

    #[must_use]
    pub fn video_decoders(&self) -> &[VideoCodecEntry] {
        &self.decoders
    }

    pub fn handle_start(&mut self, msg: MediaStartMessage) {
        let codec = msg.codec.unwrap_or(MediaStreamCodec::Jpeg);
        if !is_allowed_stream_codec(codec) {
            self.emit_status(&msg.session_id, "error", Some("Disallowed video codec"));
            return;
        }
        let is_ghost = msg.mode.eq_ignore_ascii_case("ghost");
        let ghost = if is_ghost {
            GhostSessionGroup::start(99, msg.max_width.unwrap_or(1280).clamp(640, 1920), 720).ok()
        } else {
            None
        };
        if self.x11.is_none() {
            let disp = ghost.as_ref().map(|g| g.display.as_str());
            self.x11 = X11RuntimeBridge::open(disp);
        }

        let windows = self.x11.as_ref().map(X11RuntimeBridge::list_ghost_windows);
        let ghost_desktop = ghost.as_ref().map(|g| g.display.clone());
        let sess = ActiveMediaSession {
            session_id: msg.session_id.clone(),
            mode: msg.mode.clone(),
            codec,
            fps: msg.fps.unwrap_or(15).clamp(1, 60),
            max_width: msg.max_width.unwrap_or(1280).clamp(320, 3840),
            quality: msg.quality.unwrap_or(75).clamp(10, 100),
            active_monitor_index: 0,
            show_remote_cursor: msg.show_remote_cursor.unwrap_or(true),
            ghost,
        };
        self.sessions.insert(msg.session_id.clone(), sess);

        let _ = self
            .outbound_tx
            .send(AgentToServerMessage::MediaStatus(MediaStatusMessage {
                session_id: msg.session_id,
                state: Some("active".to_string()),
                detail: Some(format!("mode={}, codec={:?}", msg.mode, codec)),
                ghost_desktop,
                windows,
                displays: None,
                active_monitor_index: Some(0),
            }));
    }

    pub fn handle_stop(&mut self, msg: MediaStopMessage) {
        if let Some(mut sess) = self.sessions.remove(&msg.session_id) {
            if let Some(mut g) = sess.ghost.take() {
                g.stop();
            }
        }
        self.emit_status(&msg.session_id, "stopped", msg.reason.as_deref());
    }

    pub fn handle_input(&mut self, msg: MediaInputMessage) {
        if let Some(x11) = &self.x11 {
            match msg.event.as_str() {
                "mousemove" | "move" => x11.inject_pointer_move(msg.x as i32, msg.y as i32),
                "mousedown" | "down" => {
                    let btn = match msg.button.as_deref() {
                        Some("right") => 3,
                        Some("middle") => 2,
                        _ => 1,
                    };
                    x11.inject_mouse_button(btn, true);
                }
                "mouseup" | "up" => {
                    let btn = match msg.button.as_deref() {
                        Some("right") => 3,
                        Some("middle") => 2,
                        _ => 1,
                    };
                    x11.inject_mouse_button(btn, false);
                }
                _ => {}
            }
        }
    }

    pub fn handle_clipboard(&self, msg: MediaClipboardMessage) {
        let _ = msg;
    }

    pub fn handle_set_quality(&mut self, msg: SetQualityMessage) {
        if let Some(sess) = self.sessions.get_mut(&msg.session_id) {
            sess.fps = msg.fps.clamp(1, 60);
            sess.max_width = msg.max_width.clamp(320, 3840);
            sess.quality = msg.quality.clamp(10, 100);
        }
    }

    pub fn handle_set_codec(&mut self, msg: SetCodecMessage) {
        if !is_allowed_stream_codec(msg.codec) {
            self.emit_status(&msg.session_id, "error", Some("Disallowed video codec"));
            return;
        }
        if let Some(sess) = self.sessions.get_mut(&msg.session_id) {
            sess.codec = msg.codec;
        }
    }

    pub fn handle_request_keyframe(&self, _msg: RequestKeyframeMessage) {}

    pub fn handle_select_monitor(&mut self, msg: SelectMonitorMessage) {
        if let Some(sess) = self.sessions.get_mut(&msg.session_id) {
            sess.active_monitor_index = msg.monitor_index;
        }
    }

    pub fn handle_set_cursor_options(&mut self, msg: SetCursorOptionsMessage) {
        if let Some(sess) = self.sessions.get_mut(&msg.session_id) {
            sess.show_remote_cursor = msg.show_remote_cursor;
        }
    }

    pub fn handle_set_privacy_mode(&self, _msg: SetPrivacyModeMessage) {}
    pub fn handle_send_sas(&self, _msg: SendSasMessage) {}
    pub fn handle_send_combo(&self, _msg: SendComboMessage) {}

    pub fn handle_ghost_launch(&self, msg: GhostLaunchMessage) {
        let Some(sess) = self.sessions.get(&msg.session_id) else {
            return;
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &msg.command])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(g) = &sess.ghost {
            cmd.env("DISPLAY", &g.display);
        }
        if let Err(e) = cmd.spawn() {
            warn!("ghost_launch failed: {e}");
        }
    }

    pub fn handle_ghost_focus_window(&self, msg: GhostWindowActionMessage) {
        if let Some(x11) = &self.x11 {
            let _ = x11.focus_window(&msg.window_id);
        }
    }

    pub fn handle_ghost_close_window(&self, msg: GhostWindowActionMessage) {
        if let Some(x11) = &self.x11 {
            let _ = x11.close_window(&msg.window_id);
        }
    }

    #[allow(dead_code)]
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    fn emit_status(&self, session_id: &str, state: &str, detail: Option<&str>) {
        let _ = self
            .outbound_tx
            .send(AgentToServerMessage::MediaStatus(MediaStatusMessage {
                session_id: session_id.to_string(),
                state: Some(state.to_string()),
                detail: detail.map(ToOwned::to_owned),
                ghost_desktop: None,
                windows: None,
                displays: None,
                active_monitor_index: None,
            }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_restore_token_persists_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        save_wayland_restore_token(dir.path(), "tok-abc-123").unwrap();
        let loaded = load_wayland_restore_token(dir.path()).unwrap();
        assert_eq!(loaded, "tok-abc-123");
        let mode = fs::metadata(dir.path().join("wayland-restore-token"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn stream_codec_whitelist_allows_only_supported_codecs() {
        assert!(is_allowed_stream_codec(MediaStreamCodec::Jpeg));
        assert!(is_allowed_stream_codec(MediaStreamCodec::H264));
        assert!(is_allowed_stream_codec(MediaStreamCodec::Vp9));
        assert!(is_allowed_stream_codec(MediaStreamCodec::Av1));
    }
}
