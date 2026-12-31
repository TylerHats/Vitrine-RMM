//! Task execution, `rpc_exec`, `fs_list`/`fs_op` with `O_NOFOLLOW` containment,
//! VFT1 worker transfers, `enable_wol`, JIT sudoers (`-dot-` slug + offline expiry),
//! CIS L1 helpers, Ed25519 OTA + `.ota.prev` rollback, and `tray/inbox` (`0755`) <->
//! `tray/outbox` (`0700`) IPC for `vitrine-tray.py`.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::UdpSocket;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::sync::mpsc;
use tracing::{info, warn};
use vitrine_core::config::CompanionConfig;
use vitrine_core::crypto::{verify_ota_signature, Sha256Hasher};
use vitrine_core::ota::{check_anti_downgrade, OtaStateMachine};
use vitrine_core::protocol::{
    AgentTask, AgentToServerMessage, BannerAckPayload, BannerNoticePayload, ChatMessage,
    ChatTypingPreviewMessage, ConsentResponseMessage, FsListRequest, FsListResponse, FsOpRequest,
    FsOpResponse, FtAckMessage, FtCompleteMessage, FtCreditMessage, FtErrorMessage,
    FtFinishMessage, FtMetaMessage, FtOpenReadMessage, FtOpenWriteMessage, NativeFileItem,
    RemoteConsentDismissMessage, RemoteConsentPromptMessage, RpcExecRequest, RpcResponseMessage,
    TaskResultMessage,
};
use vitrine_core::transport::HttpFallbackClient;
use vitrine_core::vft1::{
    contain_path, decode_vft1_frame, encode_vft1_frame, CreditFlowControl, Vft1Chunker,
    VFT1_DEFAULT_CHUNK_BYTES, VFT1_FLAG_EOF, VFT1_MAX_CHUNK_BYTES,
};

use crate::telemetry::AGENT_VERSION;

pub const MAX_OTA_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_TRAY_IPC_FILE_BYTES: u64 = 1024 * 1024;
pub const SUDOERS_DIR: &str = "/etc/sudoers.d";

/// Shared runtime context for task execution and IPC.
#[derive(Clone)]
pub struct TaskContext {
    pub base_dir: PathBuf,
    pub tray_dir: PathBuf,
    pub service_slug: String,
    pub device_id: String,
    pub current_exe: PathBuf,
    pub headless: bool,
    pub allow_downgrade: bool,
    pub pinned_update_key: Arc<tokio::sync::RwLock<Option<String>>>,
    pub http: HttpFallbackClient,
    pub outbound_tx: mpsc::UnboundedSender<AgentToServerMessage>,
    pub wss_connected: Arc<AtomicBool>,
    pub tray_seq: Arc<AtomicU64>,
    pub vft_root: PathBuf,
}

impl TaskContext {
    pub fn tray_inbox_dir(&self) -> PathBuf {
        self.tray_dir.join("inbox")
    }

    pub fn tray_outbox_dir(&self) -> PathBuf {
        self.tray_dir.join("outbox")
    }

    pub fn ensure_tray_ipc_dirs(&self) -> std::io::Result<()> {
        if self.headless {
            return Ok(());
        }
        let inbox = self.tray_inbox_dir();
        let outbox = self.tray_outbox_dir();
        for (dir, mode) in [(&self.tray_dir, 0o755), (&inbox, 0o755), (&outbox, 0o700)] {
            if !dir.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(mode)
                    .create(dir)?;
            }
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        }
        Ok(())
    }

    pub fn write_tray_inbox_json(&self, kind: &str, payload: &Value) {
        if self.headless {
            return;
        }
        let _ = self.ensure_tray_ipc_dirs();
        let seq = self.tray_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let filename = format!("{ts_ms}-{seq}-{kind}.json");
        let target = self.tray_inbox_dir().join(&filename);
        let tmp = self.tray_inbox_dir().join(format!(".{filename}.tmp"));
        if let Ok(bytes) = serde_json::to_vec(payload) {
            if fs::write(&tmp, &bytes).is_ok() {
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
                let _ = fs::rename(&tmp, &target);
            }
        }
    }

    pub fn sync_tray_config(&self, tray_cfg: &Value, cfg: &mut CompanionConfig, cfg_path: &Path) {
        if let Some(obj) = tray_cfg.as_object() {
            if let Some(b) = obj.get("brandName").and_then(Value::as_str) {
                cfg.brand_name = b.to_string();
            }
            if let Some(t) = obj.get("tooltip").and_then(Value::as_str) {
                cfg.tooltip = t.to_string();
            }
            if let Some(m) = obj.get("themeMode").and_then(Value::as_str) {
                cfg.theme_mode = m.to_string();
            }
            if let Ok(raw) = serde_json::to_vec_pretty(cfg) {
                let tmp = cfg_path.with_extension("json.tmp");
                if fs::write(&tmp, raw).is_ok() {
                    let _ = fs::rename(&tmp, cfg_path);
                }
            }
        }
        if !self.headless {
            let _ = self.ensure_tray_ipc_dirs();
            let p = self.tray_dir.join("tray-config.json");
            let tmp = self.tray_dir.join(".tray-config.json.tmp");
            if let Ok(raw) = serde_json::to_vec_pretty(tray_cfg) {
                if fs::write(&tmp, raw).is_ok() {
                    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
                    let _ = fs::rename(&tmp, &p);
                }
            }
        }
    }

    /// Drains `tray/outbox` (`0700`) JSON IPC messages produced by `vitrine-tray.py`
    /// and forwards them to the backend via WSS (or HTTP fallback).
    pub async fn drain_tray_outbox(&self) {
        if self.headless {
            return;
        }
        let outbox = self.tray_outbox_dir();
        let Ok(rd) = fs::read_dir(&outbox) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|s| s.to_str()) == Some("json")
                    && !p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .starts_with('.')
            })
            .collect();
        entries.sort();

        for path in entries {
            let meta = match fs::metadata(&path) {
                Ok(m) if m.is_file() && m.len() <= MAX_TRAY_IPC_FILE_BYTES => m,
                _ => {
                    let _ = fs::remove_file(&path);
                    continue;
                }
            };
            let _ = meta;
            let raw = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(_) => {
                    let _ = fs::remove_file(&path);
                    continue;
                }
            };
            let _ = fs::remove_file(&path);

            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let kind = val.get("type").and_then(Value::as_str).unwrap_or("");
            match kind {
                "chat" => {
                    let msg = ChatMessage {
                        id: val.get("id").and_then(Value::as_str).map(ToOwned::to_owned),
                        device_id: Some(self.device_id.clone()),
                        sender: val
                            .get("sender")
                            .and_then(Value::as_str)
                            .unwrap_or("user")
                            .to_string(),
                        message: val
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        created_at: val
                            .get("createdAt")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        attachment: None,
                    };
                    if !msg.message.is_empty() {
                        let _ = self.outbound_tx.send(AgentToServerMessage::Chat(msg));
                    }
                }
                "chat_typing_preview" | "typing_preview" => {
                    let preview = ChatTypingPreviewMessage {
                        device_id: Some(self.device_id.clone()),
                        sender: val
                            .get("sender")
                            .and_then(Value::as_str)
                            .unwrap_or("user")
                            .to_string(),
                        text: val
                            .get("text")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        active: val.get("active").and_then(Value::as_bool).unwrap_or(false),
                        ts: val.get("ts").and_then(Value::as_u64),
                    };
                    let _ = self
                        .outbound_tx
                        .send(AgentToServerMessage::ChatTypingPreview(preview));
                }
                "consent_response" => {
                    if let (Some(req_id), Some(decision)) = (
                        val.get("requestId").and_then(Value::as_str),
                        val.get("decision").and_then(Value::as_str),
                    ) {
                        let resp = ConsentResponseMessage {
                            request_id: req_id.to_string(),
                            device_id: Some(self.device_id.clone()),
                            decision: decision.to_string(),
                            responded_by: val
                                .get("respondedBy")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned),
                        };
                        let _ = self
                            .outbound_tx
                            .send(AgentToServerMessage::ConsentResponse(resp));
                    }
                }
                "banner_ack" => {
                    if let (Some(notice_id), Some(action)) = (
                        val.get("noticeId").and_then(Value::as_str),
                        val.get("action").and_then(Value::as_str),
                    ) {
                        let ack = BannerAckPayload {
                            device_id: Some(self.device_id.clone()),
                            notice_id: notice_id.to_string(),
                            banner_type: val
                                .get("bannerType")
                                .and_then(Value::as_str)
                                .unwrap_or("notice")
                                .to_string(),
                            action: action.to_string(),
                            snooze_minutes: val
                                .get("snoozeMinutes")
                                .and_then(Value::as_u64)
                                .map(|v| v as u32),
                            acknowledged_by: val
                                .get("acknowledgedBy")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned),
                        };
                        let _ = self.outbound_tx.send(AgentToServerMessage::BannerAck(ack));
                    }
                }
                _ => {}
            }
        }
    }

    pub fn forward_inbound_chat(&self, msg: &ChatMessage) {
        if let Ok(v) = serde_json::to_value(msg) {
            self.write_tray_inbox_json("chat", &json!({ "type": "chat", "chat": v }));
        }
    }

    pub fn forward_consent_prompt(&self, msg: &RemoteConsentPromptMessage) {
        if let Ok(v) = serde_json::to_value(msg) {
            self.write_tray_inbox_json(
                "consent",
                &json!({ "type": "remote_consent_prompt", "prompt": v }),
            );
        }
    }

    pub fn forward_consent_dismiss(&self, msg: &RemoteConsentDismissMessage) {
        if let Ok(v) = serde_json::to_value(msg) {
            self.write_tray_inbox_json(
                "consent_dismiss",
                &json!({ "type": "remote_consent_dismiss", "dismiss": v }),
            );
        }
    }

    pub fn forward_banner_notice(&self, msg: &BannerNoticePayload) {
        if let Ok(v) = serde_json::to_value(msg) {
            self.write_tray_inbox_json("banner", &json!({ "type": "banner_notice", "banner": v }));
        }
    }
}

/// Sanitizes an arbitrary identifier into a safe sudoers drop-in slug using `-dot-`
/// escaping (since sudoers ignores filenames containing `.` or `~`).
pub fn sanitize_sudoers_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        if ch == '.' {
            out.push_str("-dot-");
        } else if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "vitrine-jit".to_string()
    } else {
        trimmed
    }
}

/// Validates a Linux/POSIX username strictly for sudoers rules.
pub fn is_valid_posix_username(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || name == "root" {
        return false;
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// Builds the sudoers drop-in rule path inside `/etc/sudoers.d`.
pub fn jit_sudoers_path(service_slug: &str, username: &str) -> PathBuf {
    let slug = sanitize_sudoers_slug(&format!("vitrine-jit-{service_slug}-{username}"));
    PathBuf::from(SUDOERS_DIR).join(slug)
}

/// Runs a shell command with timeout and returns `(exit_code, stdout, stderr)`.
pub fn exec_shell_with_timeout(
    command: &str,
    shell: Option<&str>,
    run_as: Option<&str>,
    timeout_ms: u64,
    env: Option<&std::collections::BTreeMap<String, String>>,
) -> (i32, String, String) {
    let sh_bin = match shell.unwrap_or("sh") {
        "bash" if Path::new("/bin/bash").exists() => "/bin/bash",
        "zsh" if Path::new("/bin/zsh").exists() => "/bin/zsh",
        "zsh" if Path::new("/usr/bin/zsh").exists() => "/usr/bin/zsh",
        _ => "/bin/sh",
    };

    let mut cmd = if run_as
        .map(|s| s.eq_ignore_ascii_case("user"))
        .unwrap_or(false)
        && unsafe { libc::geteuid() == 0 }
    {
        let user = crate::telemetry::detect_logged_in_user();
        if user.is_empty() {
            return (1, String::new(), "No active non-root user session".to_string());
        }
        let mut c = Command::new("su");
        c.args(["-", &user, "-c", command]);
        c
    } else {
        let mut c = Command::new(sh_bin);
        c.args(["-c", command]);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(vars) = env {
        for (k, v) in vars {
            cmd.env(k, v);
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (127, String::new(), e.to_string()),
    };

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(500, 600_000));
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (124, String::new(), "Command timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return (1, String::new(), e.to_string()),
        }
    }

    match child.wait_with_output() {
        Ok(out) => (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Err(e) => (1, String::new(), e.to_string()),
    }
}

/// Executes an `rpc_exec` request and returns `RpcResponseMessage`.
pub async fn handle_rpc_exec(req: RpcExecRequest) -> RpcResponseMessage {
    let req_id = req.effective_req_id().to_string();
    let timeout_ms = req
        .timeout_ms
        .or_else(|| req.timeout_sec.map(|s| s.saturating_mul(1000)))
        .unwrap_or(30_000);
    let command = req.command.clone();
    let shell = req.shell.clone();
    let run_as = req.run_as.clone();
    let env = req.env.clone();

    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        exec_shell_with_timeout(
            &command,
            shell.as_deref(),
            run_as.as_deref(),
            timeout_ms,
            env.as_ref(),
        )
    })
    .await
    .unwrap_or_else(|e| (1, String::new(), e.to_string()));

    let combined = if stderr.is_empty() {
        stdout.clone()
    } else if stdout.is_empty() {
        stderr.clone()
    } else {
        format!("{stdout}\n{stderr}")
    };

    RpcResponseMessage {
        req_id: req_id.clone(),
        request_id: Some(req_id),
        exit_code: code,
        stdout: Some(stdout),
        stderr: Some(stderr),
        output: Some(combined),
    }
}

/// Opens a regular file strictly with `O_NOFOLLOW` to prevent symlink escapes.
pub fn open_nofollow_read(path: &Path) -> std::io::Result<File> {
    let cpath = CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Opens/creates a file for writing strictly with `O_NOFOLLOW` to prevent symlink attacks.
pub fn open_nofollow_write(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(path)
}

/// Handles `fs_list` using `contain_path` (from `vitrine-core`) and `symlink_metadata`.
pub fn handle_fs_list(root: &Path, req: &FsListRequest) -> FsListResponse {
    let req_id = req
        .req_id
        .as_deref()
        .or(req.request_id.as_deref())
        .unwrap_or("")
        .to_string();
    let target = match contain_path(root, Path::new(&req.path)) {
        Ok(p) => p,
        Err(e) => {
            return FsListResponse {
                req_id,
                ok: false,
                entries: None,
                error: Some(e.to_string()),
            };
        }
    };
    let rd = match fs::read_dir(&target) {
        Ok(r) => r,
        Err(e) => {
            return FsListResponse {
                req_id,
                ok: false,
                entries: None,
                error: Some(e.to_string()),
            };
        }
    };

    let mut entries = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs().to_string())
            .unwrap_or_default();
        let permissions = format!("{:o}", meta.permissions().mode() & 0o777);
        entries.push(NativeFileItem {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: p.to_string_lossy().into_owned(),
            size: meta.len(),
            is_directory: meta.is_dir(),
            modified,
            permissions,
        });
    }
    FsListResponse {
        req_id,
        ok: true,
        entries: Some(entries),
        error: None,
    }
}

/// Handles `fs_op` (`stat`, `mkdir`, `delete`, `rm`) strictly contained within `root`.
pub fn handle_fs_op(root: &Path, req: &FsOpRequest) -> FsOpResponse {
    let req_id = req
        .req_id
        .as_deref()
        .or(req.request_id.as_deref())
        .unwrap_or("")
        .to_string();
    let target = match contain_path(root, Path::new(&req.path)) {
        Ok(p) => p,
        Err(e) => {
            return FsOpResponse {
                req_id,
                ok: false,
                stat: None,
                error: Some(e.to_string()),
            };
        }
    };

    match req.op.as_str() {
        "stat" => match fs::symlink_metadata(&target) {
            Ok(meta) => FsOpResponse {
                req_id,
                ok: true,
                stat: Some(json!({
                    "size": meta.len(),
                    "isDirectory": meta.is_dir(),
                    "isSymlink": meta.file_type().is_symlink(),
                    "mode": format!("{:o}", meta.permissions().mode() & 0o777),
                })),
                error: None,
            },
            Err(e) => FsOpResponse {
                req_id,
                ok: false,
                stat: None,
                error: Some(e.to_string()),
            },
        },
        "mkdir" => match fs::create_dir_all(&target) {
            Ok(()) => FsOpResponse {
                req_id,
                ok: true,
                stat: None,
                error: None,
            },
            Err(e) => FsOpResponse {
                req_id,
                ok: false,
                stat: None,
                error: Some(e.to_string()),
            },
        },
        "delete" | "rm" => {
            let is_dir = fs::symlink_metadata(&target)
                .map(|m| m.is_dir())
                .unwrap_or(false);
            let res = if is_dir {
                fs::remove_dir_all(&target)
            } else {
                fs::remove_file(&target)
            };
            match res {
                Ok(()) => FsOpResponse {
                    req_id,
                    ok: true,
                    stat: None,
                    error: None,
                },
                Err(e) => FsOpResponse {
                    req_id,
                    ok: false,
                    stat: None,
                    error: Some(e.to_string()),
                },
            }
        }
        other => FsOpResponse {
            req_id,
            ok: false,
            stat: None,
            error: Some(format!("unsupported fs_op: {other}")),
        },
    }
}

/// Active VFT1 upload writer state.
struct VftWriteSession {
    path: PathBuf,
    file: File,
    bytes_written: u64,
    expected_seq: u32,
    expected_offset: u64,
    expected_sha256: Option<String>,
    eof_received: bool,
    hasher: Sha256Hasher,
    fc: CreditFlowControl,
}

/// Active VFT1 download reader state.
struct VftReadSession {
    file: File,
    chunker: Option<Vft1Chunker>,
    remaining: Option<u64>,
    fc: CreditFlowControl,
    eof_sent: bool,
}

/// VFT1 bidirectional file-transfer worker with `O_NOFOLLOW` containment and
/// credit-based flow control.
pub struct VftWorker {
    root: PathBuf,
    writes: HashMap<String, VftWriteSession>,
    reads: HashMap<String, VftReadSession>,
}

impl VftWorker {
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            writes: HashMap::new(),
            reads: HashMap::new(),
        }
    }

    pub fn open_write(&mut self, msg: &FtOpenWriteMessage) -> AgentToServerMessage {
        let target = match contain_path(&self.root, Path::new(&msg.path)) {
            Ok(p) => p,
            Err(e) => {
                return AgentToServerMessage::FtAck(FtAckMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: false,
                    chunk_size: None,
                    credits: None,
                    credit_bytes: None,
                    error: Some(e.to_string()),
                });
            }
        };
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = match open_nofollow_write(&target) {
            Ok(f) => f,
            Err(e) => {
                return AgentToServerMessage::FtAck(FtAckMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: false,
                    chunk_size: None,
                    credits: None,
                    credit_bytes: None,
                    error: Some(e.to_string()),
                });
            }
        };
        let chunk_size = msg
            .chunk_size
            .unwrap_or(VFT1_DEFAULT_CHUNK_BYTES)
            .clamp(16 * 1024, VFT1_MAX_CHUNK_BYTES);
        self.writes.insert(
            msg.transfer_id.clone(),
            VftWriteSession {
                path: target,
                file,
                bytes_written: 0,
                expected_seq: 0,
                expected_offset: 0,
                expected_sha256: msg.sha256.clone(),
                eof_received: false,
                hasher: Sha256Hasher::new(),
                fc: CreditFlowControl::default(),
            },
        );
        AgentToServerMessage::FtAck(FtAckMessage {
            transfer_id: msg.transfer_id.clone(),
            ok: true,
            chunk_size: Some(chunk_size),
            credits: Some(4),
            credit_bytes: Some((chunk_size * 4) as u64),
            error: None,
        })
    }

    pub fn handle_binary_vft1(&mut self, bytes: &[u8]) -> Option<AgentToServerMessage> {
        let frame = match decode_vft1_frame(bytes) {
            Ok(f) => f,
            Err(e) => {
                warn!("invalid VFT1 binary frame: {e}");
                return None;
            }
        };
        let sess = self.writes.get_mut(&frame.transfer_id)?;
        if frame.seq != sess.expected_seq || frame.offset != sess.expected_offset {
            let tid = frame.transfer_id;
            let err_msg = format!(
                "out-of-order VFT1 frame (expected seq={} offset={}, got seq={} offset={})",
                sess.expected_seq, sess.expected_offset, frame.seq, frame.offset
            );
            let removed = self.writes.remove(&tid);
            if let Some(s) = removed {
                let _ = fs::remove_file(&s.path);
            }
            return Some(AgentToServerMessage::FtError(FtErrorMessage {
                transfer_id: tid,
                error: err_msg,
            }));
        }
        if !frame.payload.is_empty() {
            if let Err(e) = sess.file.write_all(&frame.payload) {
                let tid = frame.transfer_id;
                if let Some(s) = self.writes.remove(&tid) {
                    let _ = fs::remove_file(&s.path);
                }
                return Some(AgentToServerMessage::FtError(FtErrorMessage {
                    transfer_id: tid,
                    error: e.to_string(),
                }));
            }
            sess.hasher.update(&frame.payload);
            sess.bytes_written = sess.bytes_written.saturating_add(frame.payload.len() as u64);
        }
        sess.expected_seq = sess.expected_seq.wrapping_add(1);
        sess.expected_offset = sess.expected_offset.saturating_add(frame.payload.len() as u64);
        if frame.is_eof() {
            // Do NOT drop the transfer yet; wait for explicit `ft_finish` per socketHub.ts contract.
            sess.eof_received = true;
        }
        let grant = sess.fc.record_received(frame.payload.len());
        grant.map(|g| {
            AgentToServerMessage::FtCredit(FtCreditMessage {
                transfer_id: frame.transfer_id,
                credits: Some(g.credits),
                credit_bytes: Some(g.credit_bytes),
            })
        })
    }

    pub fn finish_write(
        &mut self,
        transfer_id: &str,
        expected_total_bytes: Option<u64>,
        finish_sha256: Option<&str>,
    ) -> AgentToServerMessage {
        let Some(mut sess) = self.writes.remove(transfer_id) else {
            return AgentToServerMessage::FtError(FtErrorMessage {
                transfer_id: transfer_id.to_string(),
                error: "unknown transfer_id".to_string(),
            });
        };
        let _ = sess.file.flush();
        let digest = sess.hasher.finalize_hex();
        let size_ok = expected_total_bytes
            .map(|exp| exp == sess.bytes_written)
            .unwrap_or(true);
        let open_sha_ok = match &sess.expected_sha256 {
            Some(exp) => digest.eq_ignore_ascii_case(exp.trim()),
            None => true,
        };
        let finish_sha_ok = match finish_sha256 {
            Some(exp) if !exp.trim().is_empty() => digest.eq_ignore_ascii_case(exp.trim()),
            _ => true,
        };
        let verified = size_ok && open_sha_ok && finish_sha_ok;
        let error = if !size_ok {
            Some(format!(
                "size mismatch: expected {:?}, wrote {}",
                expected_total_bytes, sess.bytes_written
            ))
        } else if !open_sha_ok || !finish_sha_ok {
            Some("SHA-256 mismatch".to_string())
        } else {
            None
        };
        if !verified {
            let _ = fs::remove_file(&sess.path);
        }
        AgentToServerMessage::FtComplete(FtCompleteMessage {
            transfer_id: transfer_id.to_string(),
            ok: Some(verified),
            bytes_written: Some(sess.bytes_written),
            sha256: Some(digest),
            verified: Some(verified),
            error,
        })
    }

    pub fn open_read(
        &mut self,
        msg: &FtOpenReadMessage,
    ) -> (AgentToServerMessage, Vec<Vec<u8>>, Option<AgentToServerMessage>) {
        let target = match contain_path(&self.root, Path::new(&msg.path)) {
            Ok(p) => p,
            Err(e) => {
                return (
                    AgentToServerMessage::FtMeta(FtMetaMessage {
                        transfer_id: msg.transfer_id.clone(),
                        ok: false,
                        size: None,
                        total_size: None,
                        sha256: None,
                        error: Some(e.to_string()),
                    }),
                    Vec::new(),
                    None,
                );
            }
        };
        let mut file = match open_nofollow_read(&target) {
            Ok(f) => f,
            Err(e) => {
                return (
                    AgentToServerMessage::FtMeta(FtMetaMessage {
                        transfer_id: msg.transfer_id.clone(),
                        ok: false,
                        size: None,
                        total_size: None,
                        sha256: None,
                        error: Some(e.to_string()),
                    }),
                    Vec::new(),
                    None,
                );
            }
        };
        let total_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        let offset = msg.offset.unwrap_or(0);
        if offset > 0 {
            let _ = file.seek(SeekFrom::Start(offset));
        }
        // Omit sha256 in ft_meta to avoid TOCTOU path re-open and wrong digest on ranged reads;
        // trailing ft_complete carries the exact streamed chunker SHA-256 digest.
        let Ok(chunker) = Vft1Chunker::with_default_chunk_size(&msg.transfer_id, offset) else {
            return (
                AgentToServerMessage::FtMeta(FtMetaMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: false,
                    size: None,
                    total_size: None,
                    sha256: None,
                    error: Some("invalid transferId".to_string()),
                }),
                Vec::new(),
                None,
            );
        };
        let max_len = total_size.saturating_sub(offset);
        let remaining = Some(match msg.length {
            Some(req_len) => req_len.min(max_len),
            None => max_len,
        });
        let fc = CreditFlowControl::new(msg.initial_credits.unwrap_or(4), 0);
        self.reads.insert(
            msg.transfer_id.clone(),
            VftReadSession {
                file,
                chunker: Some(chunker),
                remaining,
                fc,
                eof_sent: false,
            },
        );
        let (out_frames, trailing) = self.drain_read_credits(&msg.transfer_id);
        (
            AgentToServerMessage::FtMeta(FtMetaMessage {
                transfer_id: msg.transfer_id.clone(),
                ok: true,
                size: Some(max_len),
                total_size: Some(total_size),
                sha256: None,
                error: None,
            }),
            out_frames,
            trailing,
        )
    }

    pub fn grant_credit(
        &mut self,
        msg: &FtCreditMessage,
    ) -> (Vec<Vec<u8>>, Option<AgentToServerMessage>) {
        if let Some(sess) = self.reads.get_mut(&msg.transfer_id) {
            if let Some(c) = msg.credits {
                sess.fc.grant_chunks(c);
            }
            if let Some(b) = msg.credit_bytes {
                sess.fc.grant_bytes(b);
            }
        }
        self.drain_read_credits(&msg.transfer_id)
    }

    fn drain_read_credits(
        &mut self,
        transfer_id: &str,
    ) -> (Vec<Vec<u8>>, Option<AgentToServerMessage>) {
        let mut out = Vec::new();
        let mut trailing_complete = None;
        let mut done = false;
        if let Some(sess) = self.reads.get_mut(transfer_id) {
            while !sess.eof_sent && sess.fc.can_send(1) {
                let byte_cap = if sess.fc.is_byte_credit_mode() {
                    let avail = sess.fc.available_bytes();
                    if avail == 0 {
                        break;
                    }
                    (avail as usize).min(VFT1_DEFAULT_CHUNK_BYTES)
                } else {
                    VFT1_DEFAULT_CHUNK_BYTES
                };
                let to_read = match sess.remaining {
                    Some(rem) => (rem as usize).min(byte_cap),
                    None => byte_cap,
                };
                let Some(chunker) = sess.chunker.as_mut() else {
                    done = true;
                    break;
                };
                if to_read == 0 {
                    if let Ok(encoded) = encode_vft1_frame(
                        transfer_id,
                        VFT1_FLAG_EOF,
                        chunker.next_seq(),
                        chunker.next_offset(),
                        &[],
                    ) {
                        out.push(encoded);
                    }
                    sess.eof_sent = true;
                    done = true;
                    break;
                }
                let mut buf = vec![0u8; to_read];
                let n = match sess.file.read(&mut buf) {
                    Ok(n) => n,
                    Err(_) => {
                        done = true;
                        break;
                    }
                };
                let is_eof = n == 0 || sess.remaining.map(|r| (n as u64) >= r).unwrap_or(false);
                if let Some(rem) = sess.remaining.as_mut() {
                    *rem = rem.saturating_sub(n as u64);
                }
                let frames = chunker.chunk_slice(&buf[..n], is_eof);
                for f in frames {
                    if sess.fc.consume(f.payload.len()).is_err() {
                        break;
                    }
                    if let Ok(enc) = f.encode() {
                        out.push(enc);
                    }
                }
                if is_eof {
                    sess.eof_sent = true;
                    done = true;
                    break;
                }
            }
        }
        if done {
            if let Some(mut sess) = self.reads.remove(transfer_id) {
                if let Some(chunker) = sess.chunker.take() {
                    let bytes_sent = chunker.bytes_emitted();
                    let sha = chunker.finalize_sha256_hex();
                    trailing_complete = Some(AgentToServerMessage::FtComplete(FtCompleteMessage {
                        transfer_id: transfer_id.to_string(),
                        ok: Some(true),
                        bytes_written: Some(bytes_sent),
                        sha256: Some(sha),
                        verified: Some(true),
                        error: None,
                    }));
                }
            }
        }
        (out, trailing_complete)
    }

    pub fn cancel(&mut self, transfer_id: &str) {
        if let Some(sess) = self.writes.remove(transfer_id) {
            let _ = fs::remove_file(&sess.path);
        }
        self.reads.remove(transfer_id);
    }

    pub fn finish(&mut self, msg: &FtFinishMessage) -> AgentToServerMessage {
        self.finish_write(&msg.transfer_id, Some(msg.total_bytes), msg.sha256.as_deref())
    }
}

/// Sends a Wake-on-LAN magic packet via UDP broadcast (`wol_relay`).
pub fn send_wol_magic_packet(mac_str: &str, broadcast_ip: &str, port: u16) -> Result<(), String> {
    let hex_only: String = mac_str
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_only.len() != 12 {
        return Err(format!("invalid MAC address: {mac_str}"));
    }
    let mac_bytes = hex::decode(&hex_only).map_err(|e| e.to_string())?;
    let mut pkt = Vec::with_capacity(102);
    pkt.extend_from_slice(&[0xFFu8; 6]);
    for _ in 0..16 {
        pkt.extend_from_slice(&mac_bytes);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&pkt, (broadcast_ip, port))
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Returns the shell script for `enable_wol` using `ethtool`.
pub const ENABLE_WOL_SCRIPT: &str = r#"if command -v ethtool >/dev/null 2>&1; then
  IFACE="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
  if [ -n "$IFACE" ]; then
    ethtool -s "$IFACE" wol g && echo "WoL enabled on $IFACE"
  else
    echo "No default interface found" >&2; exit 1
  fi
else
  echo "ethtool not installed" >&2; exit 1
fi"#;

/// Returns a CIS Level 1 audit script for Linux/POSIX endpoints.
pub const CIS_L1_AUDIT_SCRIPT: &str = r#"echo "=== CIS L1 Quick Audit ==="
echo "ssh_permit_root=$(grep -E '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null | tail -n1 || echo 'unset')"
echo "ssh_password_auth=$(grep -E '^PasswordAuthentication' /etc/ssh/sshd_config 2>/dev/null | tail -n1 || echo 'unset')"
echo "ufw_status=$(command -v ufw >/dev/null 2>&1 && ufw status | head -n1 || echo 'n/a')"
echo "unattended_upgrades=$([ -f /etc/apt/apt.conf.d/20auto-upgrades ] && echo 'present' || echo 'absent')"
echo "world_writable_etc=$(find /etc -maxdepth 2 -type f -perm -0002 2>/dev/null | wc -l)"
"#;

/// Executes an `AgentTask` and reports its result over WSS (or HTTP fallback).
/// Returns `(keep_running, restart_requested)`.
pub async fn execute_task(ctx: &TaskContext, task: AgentTask) -> (bool, bool) {
    let start = Instant::now();
    let ttype = task.effective_type().to_string();
    let payload = if task.payload.is_object() {
        task.payload.clone()
    } else if let Some(pj) = &task.payload_json {
        serde_json::from_str(pj).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    let (exit_code, stdout, stderr, keep_running, restart) = match ttype.as_str() {
        "tray_notify" => {
            ctx.write_tray_inbox_json("notify", &json!({ "type": "tray_notify", "payload": payload }));
            (0, "Notification queued".to_string(), String::new(), true, false)
        }
        "show_notice" | "reboot_prompt" => {
            ctx.write_tray_inbox_json("banner", &json!({ "type": ttype, "payload": payload }));
            (0, "Banner queued".to_string(), String::new(), true, false)
        }
        "remote_consent_prompt" => {
            ctx.write_tray_inbox_json("consent", &json!({ "type": "remote_consent_prompt", "prompt": payload }));
            (0, "Consent prompt queued".to_string(), String::new(), true, false)
        }
        "remote_consent_dismiss" => {
            ctx.write_tray_inbox_json("consent_dismiss", &json!({ "type": "remote_consent_dismiss", "dismiss": payload }));
            (0, "Consent dismissed".to_string(), String::new(), true, false)
        }
        "wol_relay" => {
            let mac = payload.get("mac").or_else(|| payload.get("macAddress")).and_then(Value::as_str).unwrap_or("");
            let bcast = payload.get("broadcastIp").and_then(Value::as_str).unwrap_or("255.255.255.255");
            let port = payload.get("port").and_then(Value::as_u64).unwrap_or(9) as u16;
            match send_wol_magic_packet(mac, bcast, port) {
                Ok(()) => (0, format!("Magic packet sent to {mac}"), String::new(), true, false),
                Err(e) => (1, String::new(), e, true, false),
            }
        }
        "enable_wol" => {
            let code = payload.get("command").or_else(|| payload.get("script")).and_then(Value::as_str).unwrap_or(ENABLE_WOL_SCRIPT).to_string();
            let (c, o, e) = tokio::task::spawn_blocking(move || exec_shell_with_timeout(&code, Some("sh"), None, 30_000, None))
                .await
                .unwrap_or_else(|e| (1, String::new(), e.to_string()));
            (c, o, e, true, false)
        }
        "cis_l1" | "cis_audit" => {
            let code = payload.get("script").and_then(Value::as_str).unwrap_or(CIS_L1_AUDIT_SCRIPT).to_string();
            let (c, o, e) = tokio::task::spawn_blocking(move || exec_shell_with_timeout(&code, Some("sh"), None, 60_000, None))
                .await
                .unwrap_or_else(|e| (1, String::new(), e.to_string()));
            (c, o, e, true, false)
        }
        "jit_elevate" => handle_jit_elevate(&ctx.service_slug, &payload),
        "jit_revoke" => handle_jit_revoke(&ctx.service_slug, &payload),
        "self_update" => handle_self_update(ctx, &payload).await,
        "self_uninstall" => {
            info!("self_uninstall task received; stopping agent");
            (0, "Uninstall scheduled".to_string(), String::new(), false, false)
        }
        "filevault_escrow" => {
            #[cfg(target_os = "macos")]
            {
                let (c, o, e) = exec_shell_with_timeout("fdesetup status", Some("sh"), None, 15_000, None);
                (c, o, e, true, false)
            }
            #[cfg(not(target_os = "macos"))]
            {
                (0, "FileVault not applicable on Linux".to_string(), String::new(), true, false)
            }
        }
        "script" | "run_script" | "patch_scan" | "patch_install" | "software_deploy" | "backup_job" => {
            let cmd = payload
                .get("command")
                .or_else(|| payload.get("script"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let shell = payload.get("shell").and_then(Value::as_str).map(ToOwned::to_owned);
            let run_as = payload.get("runAs").and_then(Value::as_str).map(ToOwned::to_owned);
            let timeout_ms = payload
                .get("timeoutSec")
                .and_then(Value::as_u64)
                .map(|s| s.saturating_mul(1000))
                .unwrap_or(120_000);
            if cmd.is_empty() {
                (1, String::new(), "empty script command".to_string(), true, false)
            } else {
                let (c, o, e) = tokio::task::spawn_blocking(move || {
                    exec_shell_with_timeout(&cmd, shell.as_deref(), run_as.as_deref(), timeout_ms, None)
                })
                .await
                .unwrap_or_else(|e| (1, String::new(), e.to_string()));
                (c, o, e, true, false)
            }
        }
        other => (1, String::new(), format!("unsupported task type: {other}"), true, false),
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    let combined = if stderr.is_empty() {
        stdout.clone()
    } else if stdout.is_empty() {
        stderr.clone()
    } else {
        format!("{stdout}\n{stderr}")
    };
    let result = TaskResultMessage {
        task_id: Some(task.id.clone()),
        exit_code,
        stdout: Some(stdout),
        stderr: Some(stderr),
        output: Some(combined),
        status: Some(if exit_code == 0 { "completed" } else { "failed" }.to_string()),
        duration_ms: Some(duration_ms),
    };

    if ctx.wss_connected.load(Ordering::Acquire) {
        if ctx
            .outbound_tx
            .send(AgentToServerMessage::TaskResult(result.clone()))
            .is_err()
        {
            let _ = ctx.http.post_task_result(&task.id, &result).await;
        }
    } else {
        let _ = ctx.http.post_task_result(&task.id, &result).await;
    }

    (keep_running, restart)
}

fn handle_jit_elevate(service_slug: &str, payload: &Value) -> (i32, String, String, bool, bool) {
    let username = payload
        .get("username")
        .or_else(|| payload.get("user"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_valid_posix_username(username) {
        return (1, String::new(), format!("invalid username: {username}"), true, false);
    }
    let duration_min = payload
        .get("durationMinutes")
        .and_then(Value::as_u64)
        .unwrap_or(15)
        .clamp(1, 240);
    let dropin = jit_sudoers_path(service_slug, username);
    let content = format!(
        "# Vitrine JIT elevation ({duration_min}m offline expiry)\n{username} ALL=(ALL:ALL) NOPASSWD: ALL\n"
    );
    let tmp = dropin.with_extension("tmp");
    if let Err(e) = fs::write(&tmp, content.as_bytes()) {
        return (1, String::new(), format!("failed writing sudoers tmp: {e}"), true, false);
    }
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o440));
    if let Err(e) = fs::rename(&tmp, &dropin) {
        let _ = fs::remove_file(&tmp);
        return (1, String::new(), format!("failed installing sudoers: {e}"), true, false);
    }
    // Schedule offline expiry cleanup via `systemd-run` or background `sh` sleep if available
    let dropin_str = dropin.to_string_lossy().to_string();
    let expiry_sec = duration_min * 60;
    let _ = Command::new("/bin/sh")
        .args([
            "-c",
            &format!("(sleep {expiry_sec} && rm -f '{dropin_str}') >/dev/null 2>&1 &"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    (
        0,
        format!("JIT sudoers granted for {username} ({duration_min}m)"),
        String::new(),
        true,
        false,
    )
}

fn handle_jit_revoke(service_slug: &str, payload: &Value) -> (i32, String, String, bool, bool) {
    let username = payload
        .get("username")
        .or_else(|| payload.get("user"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_valid_posix_username(username) {
        return (1, String::new(), format!("invalid username: {username}"), true, false);
    }
    let dropin = jit_sudoers_path(service_slug, username);
    match fs::remove_file(&dropin) {
        Ok(()) => (0, format!("JIT sudoers revoked for {username}"), String::new(), true, false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (0, format!("JIT sudoers already absent for {username}"), String::new(), true, false)
        }
        Err(e) => (1, String::new(), e.to_string(), true, false),
    }
}

async fn handle_self_update(ctx: &TaskContext, payload: &Value) -> (i32, String, String, bool, bool) {
    let download_url = payload
        .get("url")
        .or_else(|| payload.get("downloadUrl"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let target_version = payload
        .get("targetVersion")
        .or_else(|| payload.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let expected_sha256 = payload
        .get("sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    let signature_b64 = payload
        .get("signature")
        .and_then(Value::as_str)
        .unwrap_or("");
    let signed_flag = payload.get("signed").and_then(Value::as_bool).unwrap_or(false);

    if download_url.is_empty() || target_version.is_empty() || expected_sha256.is_empty() {
        return (
            1,
            String::new(),
            "self_update missing url, targetVersion, or sha256".to_string(),
            true,
            false,
        );
    }

    let pub_key = ctx.pinned_update_key.read().await.clone();
    let has_valid_sig = match (&pub_key, !signature_b64.is_empty()) {
        (Some(pk), true) => {
            verify_ota_signature(pk, signature_b64, expected_sha256, target_version, signed_flag)
                .is_ok()
        }
        _ => false,
    };

    if pub_key.is_some() && !has_valid_sig {
        return (
            1,
            String::new(),
            "Ed25519 OTA signature verification failed".to_string(),
            true,
            false,
        );
    }

    if let Err(e) = check_anti_downgrade(
        AGENT_VERSION,
        target_version,
        ctx.allow_downgrade,
        has_valid_sig,
    ) {
        return (1, String::new(), e.to_string(), true, false);
    }

    let staged = ctx.base_dir.join("vitrine-agent.ota.new");
    let (_, actual_sha) = match ctx
        .http
        .download_to_file_verified(download_url, &staged, MAX_OTA_DOWNLOAD_BYTES)
        .await
    {
        Ok(res) => res,
        Err(e) => return (1, String::new(), e.to_string(), true, false),
    };

    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = fs::remove_file(&staged);
        return (
            1,
            String::new(),
            format!("OTA SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"),
            true,
            false,
        );
    }

    let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    let ota = OtaStateMachine::new(&ctx.current_exe, &ctx.base_dir, None);
    if let Err(e) = ota.stage_and_swap(&staged, AGENT_VERSION, target_version, true, false) {
        let _ = fs::remove_file(&staged);
        return (1, String::new(), e.to_string(), true, false);
    }

    (
        0,
        format!("OTA updated to {target_version}; restarting"),
        String::new(),
        true,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn sudoers_slug_escapes_dots_and_validates_usernames() {
        assert_eq!(sanitize_sudoers_slug("alice.smith"), "alice-dot-smith");
        assert!(is_valid_posix_username("alice.smith"));
        assert!(!is_valid_posix_username("root"));
        assert!(!is_valid_posix_username("bad;user"));
        let p = jit_sudoers_path("vitrine", "alice.smith");
        assert!(!p.file_name().unwrap().to_string_lossy().contains('.'));
    }

    #[test]
    fn fs_list_and_nofollow_reject_symlinks_and_traversal() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"secret").unwrap();
        let inside = root.path().join("hello.txt");
        fs::write(&inside, b"hello").unwrap();
        let link = root.path().join("escape_link");
        symlink(&secret, &link).unwrap();

        assert!(open_nofollow_read(&link).is_err());
        assert!(open_nofollow_read(&inside).is_ok());

        let list = handle_fs_list(
            root.path(),
            &FsListRequest {
                req_id: Some("r1".into()),
                request_id: None,
                path: ".".into(),
            },
        );
        assert!(list.ok);
        assert!(list.entries.unwrap().iter().any(|e| e.name == "hello.txt"));

        let bad = handle_fs_list(
            root.path(),
            &FsListRequest {
                req_id: Some("r2".into()),
                request_id: None,
                path: "../".into(),
            },
        );
        assert!(!bad.ok);
    }

    #[test]
    fn vft_worker_upload_and_download_roundtrip() {
        let root = tempfile::tempdir().unwrap();
        let mut worker = VftWorker::new(root.path().to_path_buf());

        let ack = worker.open_write(&FtOpenWriteMessage {
            transfer_id: "tx-up".into(),
            path: "uploaded.bin".into(),
            size: 11,
            total_size: Some(11),
            sha256: Some(vitrine_core::crypto::sha256_hex(b"hello world")),
            chunk_size: None,
        });
        assert!(matches!(ack, AgentToServerMessage::FtAck(a) if a.ok));

        let frame = encode_vft1_frame("tx-up", VFT1_FLAG_EOF, 0, 0, b"hello world").unwrap();
        // EOF binary frame must NOT finalize before explicit ft_finish.
        assert!(worker.handle_binary_vft1(&frame).is_none());
        let expected_sha = vitrine_core::crypto::sha256_hex(b"hello world");
        let done = worker.finish(&FtFinishMessage {
            transfer_id: "tx-up".into(),
            total_bytes: 11,
            total_chunks: 1,
            sha256: Some(expected_sha.clone()),
        });
        assert!(matches!(
            done,
            AgentToServerMessage::FtComplete(c) if c.ok == Some(true) && c.verified == Some(true)
        ));

        let (meta, frames, trailing) = worker.open_read(&FtOpenReadMessage {
            transfer_id: "tx-down".into(),
            path: "uploaded.bin".into(),
            offset: Some(0),
            length: None,
            initial_credits: Some(4),
        });
        assert!(matches!(meta, AgentToServerMessage::FtMeta(m) if m.ok && m.size == Some(11) && m.sha256.is_none()));
        assert_eq!(frames.len(), 1);
        let decoded = decode_vft1_frame(&frames[0]).unwrap();
        assert_eq!(decoded.payload, b"hello world");
        assert!(decoded.is_eof());
        assert!(matches!(
            trailing,
            Some(AgentToServerMessage::FtComplete(c)) if c.ok == Some(true) && c.sha256.as_deref() == Some(expected_sha.as_str())
        ));

        // Out-of-order seq/offset must fail and abort transfer
        let ack2 = worker.open_write(&FtOpenWriteMessage {
            transfer_id: "tx-ooo".into(),
            path: "ooo.bin".into(),
            size: 5,
            total_size: Some(5),
            sha256: None,
            chunk_size: None,
        });
        assert!(matches!(ack2, AgentToServerMessage::FtAck(a) if a.ok));
        let bad_frame = encode_vft1_frame("tx-ooo", 0, 1, 0, b"hello").unwrap();
        assert!(matches!(
            worker.handle_binary_vft1(&bad_frame),
            Some(AgentToServerMessage::FtError(_))
        ));
    }
}
