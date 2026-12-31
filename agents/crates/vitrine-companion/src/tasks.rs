//! Remote task execution: WoL magic packet relay, JIT admin elevation + expiration
//! sweep, script & RPC execution with blocked env-var scrubbing, and self-uninstall.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vitrine_core::protocol::{AgentTask, RpcExecRequest, RpcResponseMessage, TaskResultMessage};
use vitrine_win_common::path_util::{
    is_blocked_win_task_env_var, is_safe_win_jit_user, sanitize_package_id,
};
use vitrine_win_common::security::write_text_file_atomic;
use vitrine_win_common::service::{
    add_user_to_win_admins_group, delete_registry_run_value, delete_uninstall_entry,
    kill_processes_by_exe_name, remove_user_from_win_admins_group, stop_and_delete_service_native,
};

/// Builds a 102-byte Wake-on-LAN magic packet (`6x 0xFF` + `16x 6-byte MAC`).
pub fn build_wol_magic_packet(mac_raw: &str) -> Result<[u8; 102], String> {
    let hex_digits: String = mac_raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_digits.len() != 12 {
        return Err("Invalid MAC address".to_string());
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex_digits[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Invalid MAC hex byte".to_string())?;
    }
    let mut pkt = [0u8; 102];
    pkt[0..6].fill(0xFF);
    for rep in 0..16 {
        pkt[6 + rep * 6..12 + rep * 6].copy_from_slice(&mac);
    }
    Ok(pkt)
}

/// Broadcasts a Wake-on-LAN UDP magic packet to `broadcast_ip:port`.
pub fn relay_wol_magic_packet(mac_raw: &str, broadcast_ip: &str, port: u16) -> Result<(), String> {
    let pkt = build_wol_magic_packet(mac_raw)?;
    let target_ip = if broadcast_ip.trim().is_empty() {
        "255.255.255.255"
    } else {
        broadcast_ip.trim()
    };
    let target_port = if port == 0 { 9 } else { port };
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("UDP bind failed: {e}"))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("SO_BROADCAST failed: {e}"))?;
    let sent = sock
        .send_to(&pkt, format!("{target_ip}:{target_port}"))
        .map_err(|e| format!("UDP send_to failed: {e}"))?;
    if sent != pkt.len() {
        return Err("Incomplete WoL magic packet send".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JitGrantRecord {
    pub grant_id: String,
    pub username: String,
    pub expires_at_epoch_sec: i64,
}

fn current_epoch_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Persists a JIT grant in `<self_dir>/jit-grants.json`.
pub fn record_jit_grant(self_dir: &Path, grant: JitGrantRecord) {
    let grants_path = self_dir.join("jit-grants.json");
    let mut list: Vec<JitGrantRecord> = fs::read_to_string(&grants_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    list.retain(|g| g.grant_id != grant.grant_id);
    list.push(grant);
    if let Ok(bytes) = serde_json::to_vec(&list) {
        let _ = write_text_file_atomic(&grants_path, &bytes);
    }
}

/// Sweeps expired JIT grants in `<self_dir>/jit-grants.json` and revokes admin membership.
pub fn sweep_expired_jit_grants(self_dir: &Path) -> Vec<String> {
    let grants_path = self_dir.join("jit-grants.json");
    let Ok(raw) = fs::read_to_string(&grants_path) else {
        return Vec::new();
    };
    let Ok(list) = serde_json::from_str::<Vec<JitGrantRecord>>(&raw) else {
        return Vec::new();
    };
    let now = current_epoch_sec();
    let mut remaining = Vec::new();
    let mut revoked = Vec::new();
    for g in list {
        if g.expires_at_epoch_sec <= now {
            if is_safe_win_jit_user(&g.username) {
                let _ = remove_user_from_win_admins_group(&g.username);
            }
            revoked.push(g.username);
        } else {
            remaining.push(g);
        }
    }
    if !revoked.is_empty() {
        if let Ok(bytes) = serde_json::to_vec(&remaining) {
            let _ = write_text_file_atomic(&grants_path, &bytes);
        }
    }
    revoked
}

const MAX_CAPTURED_STREAM_BYTES: usize = 2 * 1024 * 1024;

fn drain_bounded_stream<R: Read + Send + 'static>(
    stream: Option<R>,
) -> (Arc<Mutex<Vec<u8>>>, std::thread::JoinHandle<()>) {
    let shared = Arc::new(Mutex::new(Vec::new()));
    let shared_clone = Arc::clone(&shared);
    let handle = std::thread::spawn(move || {
        let Some(mut r) = stream else {
            return;
        };
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut out) = shared_clone.lock() {
                        if out.len() < MAX_CAPTURED_STREAM_BYTES {
                            let keep = n.min(MAX_CAPTURED_STREAM_BYTES - out.len());
                            out.extend_from_slice(&buf[..keep]);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });
    (shared, handle)
}

#[cfg(windows)]
struct KillTreeJob {
    h_job: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl KillTreeJob {
    fn attach_pid(pid: u32) -> Option<Self> {
        use core::ptr;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        unsafe {
            let h_job = CreateJobObjectW(ptr::null(), ptr::null());
            if h_job.is_null() {
                return None;
            }
            let mut jeli: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = core::mem::zeroed();
            jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                h_job,
                JobObjectExtendedLimitInformation,
                (&jeli as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            let h_proc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if !h_proc.is_null() {
                let _ = AssignProcessToJobObject(h_job, h_proc);
                CloseHandle(h_proc);
            }
            Some(Self { h_job })
        }
    }
}

#[cfg(windows)]
impl Drop for KillTreeJob {
    fn drop(&mut self) {
        if !self.h_job.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.h_job);
            }
        }
    }
}

/// Executes a command in PowerShell or cmd.exe with blocked env-var filtering
/// and strict wall-clock timeout enforcement (kills & reaps hung process trees on expiry).
pub fn execute_shell_command(
    command: &str,
    shell: Option<&str>,
    env_vars: Option<&BTreeMap<String, String>>,
    timeout: Duration,
) -> (i32, String, String) {
    let shell_low = shell.unwrap_or("powershell").trim().to_ascii_lowercase();
    let mut cmd = if cfg!(windows) {
        if shell_low == "cmd" || shell_low == "batch" {
            let mut c = Command::new(r"C:\Windows\System32\cmd.exe");
            c.args(["/C", command]);
            c
        } else {
            let mut c = Command::new(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            );
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ]);
            c
        }
    } else {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", command]);
        c
    };

    if let Some(env_map) = env_vars {
        for (k, v) in env_map {
            if !is_blocked_win_task_env_var(k) {
                cmd.env(k, v);
            }
        }
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (-1, String::new(), e.to_string()),
    };

    #[cfg(windows)]
    let _tree_job = KillTreeJob::attach_pid(child.id());

    let (stdout_buf, stdout_reader) = drain_bounded_stream(child.stdout.take());
    let (stderr_buf, stderr_reader) = drain_bounded_stream(child.stderr.take());

    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break -1;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
        }
    };

    #[cfg(windows)]
    drop(_tree_job);

    if !timed_out {
        let _ = stdout_reader.join();
        let _ = stderr_reader.join();
    }
    let stdout_bytes = stdout_buf.lock().map(|v| v.clone()).unwrap_or_default();
    let stderr_bytes = stderr_buf.lock().map(|v| v.clone()).unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let mut stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    if timed_out {
        if !stderr.is_empty() {
            stderr.push('\n');
        }
        stderr.push_str(&format!("Command timed out after {}ms", timeout.as_millis()));
    }
    (exit_code, stdout, stderr)
}

/// Executes a live `rpc_exec` request and produces `RpcResponseMessage`.
#[must_use]
pub fn handle_rpc_exec(req: &RpcExecRequest) -> RpcResponseMessage {
    let timeout_ms = req
        .timeout_ms
        .or_else(|| req.timeout_sec.map(|s| s.saturating_mul(1000)))
        .unwrap_or(30_000)
        .clamp(1_000, 300_000);
    let (exit_code, stdout, stderr) = execute_shell_command(
        &req.command,
        req.shell.as_deref(),
        req.env.as_ref(),
        Duration::from_millis(timeout_ms),
    );
    let req_id = req.effective_req_id().to_string();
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
        exit_code,
        stdout: Some(stdout),
        stderr: Some(stderr),
        output: Some(combined),
    }
}

/// Executes a single queued `AgentTask` (script, wol_relay, enable_wol, jit_elevate, jit_revoke, software_deploy).
pub fn execute_agent_task(self_dir: &Path, task: &AgentTask) -> TaskResultMessage {
    let ttype = task.effective_type();
    let payload: Value = if task.payload.is_object() {
        task.payload.clone()
    } else if let Some(pj) = &task.payload_json {
        serde_json::from_str(pj).unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    match ttype {
        "wol_relay" => {
            let mac = payload.get("mac").and_then(Value::as_str).unwrap_or("");
            let bcast = payload
                .get("broadcastIp")
                .and_then(Value::as_str)
                .unwrap_or("255.255.255.255");
            let port = payload.get("port").and_then(Value::as_u64).unwrap_or(9) as u16;
            match relay_wol_magic_packet(mac, bcast, port) {
                Ok(()) => TaskResultMessage {
                    task_id: Some(task.id.clone()),
                    exit_code: 0,
                    stdout: Some(format!("Magic packet relayed to {mac}")),
                    stderr: Some(String::new()),
                    output: None,
                    status: Some("completed".into()),
                    duration_ms: None,
                },
                Err(e) => TaskResultMessage {
                    task_id: Some(task.id.clone()),
                    exit_code: 1,
                    stdout: Some(String::new()),
                    stderr: Some(e),
                    output: None,
                    status: Some("failed".into()),
                    duration_ms: None,
                },
            }
        }
        "enable_wol" => {
            let ps = r#"Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Enable-NetAdapterPowerManagement -Name $_.Name -WakeOnMagicPacket -ErrorAction SilentlyContinue }; Write-Output 'WoL enabled'"#;
            let (code, stdout, stderr) =
                execute_shell_command(ps, Some("powershell"), None, Duration::from_secs(30));
            TaskResultMessage {
                task_id: Some(task.id.clone()),
                exit_code: code,
                stdout: Some(stdout),
                stderr: Some(stderr),
                output: None,
                status: Some(if code == 0 { "completed" } else { "failed" }.into()),
                duration_ms: None,
            }
        }
        "jit_elevate" => {
            let grant_id = payload
                .get("jitGrantId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let username = payload
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let exp = payload
                .get("expiresAtEpochSec")
                .and_then(Value::as_i64)
                .unwrap_or_else(|| {
                    let dur_min = payload
                        .get("durationMinutes")
                        .and_then(Value::as_i64)
                        .unwrap_or(30)
                        .clamp(5, 480);
                    current_epoch_sec() + dur_min * 60
                });
            if grant_id.is_empty() || !is_safe_win_jit_user(&username) {
                return TaskResultMessage {
                    task_id: Some(task.id.clone()),
                    exit_code: 1,
                    stdout: None,
                    stderr: Some("Invalid JIT elevation target or grant ID".into()),
                    output: None,
                    status: Some("failed".into()),
                    duration_ms: None,
                };
            }
            match add_user_to_win_admins_group(&username) {
                Ok(was_already_admin) => {
                    if !was_already_admin {
                        record_jit_grant(
                            self_dir,
                            JitGrantRecord {
                                grant_id: grant_id.clone(),
                                username: username.clone(),
                                expires_at_epoch_sec: exp,
                            },
                        );
                    }
                    let out = json!({
                        "grantId": grant_id,
                        "username": username,
                        "wasAlreadyAdmin": was_already_admin,
                        "expiresAtEpochSec": exp,
                    })
                    .to_string();
                    TaskResultMessage {
                        task_id: Some(task.id.clone()),
                        exit_code: 0,
                        stdout: Some(out),
                        stderr: Some(String::new()),
                        output: None,
                        status: Some("completed".into()),
                        duration_ms: None,
                    }
                }
                Err(e) => TaskResultMessage {
                    task_id: Some(task.id.clone()),
                    exit_code: 1,
                    stdout: None,
                    stderr: Some(e),
                    output: None,
                    status: Some("failed".into()),
                    duration_ms: None,
                },
            }
        }
        "jit_revoke" => {
            let username = payload
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let was_admin = payload
                .get("wasAlreadyAdmin")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_safe_win_jit_user(&username) {
                return TaskResultMessage {
                    task_id: Some(task.id.clone()),
                    exit_code: 1,
                    stdout: None,
                    stderr: Some("Invalid JIT revoke username".into()),
                    output: None,
                    status: Some("failed".into()),
                    duration_ms: None,
                };
            }
            let res = if was_admin {
                Ok(())
            } else {
                remove_user_from_win_admins_group(&username)
            };
            match res {
                Ok(()) => TaskResultMessage {
                    task_id: Some(task.id.clone()),
                    exit_code: 0,
                    stdout: Some(format!("Revoked JIT elevation for {username}")),
                    stderr: Some(String::new()),
                    output: None,
                    status: Some("completed".into()),
                    duration_ms: None,
                },
                Err(e) => TaskResultMessage {
                    task_id: Some(task.id.clone()),
                    exit_code: 1,
                    stdout: None,
                    stderr: Some(e),
                    output: None,
                    status: Some("failed".into()),
                    duration_ms: None,
                },
            }
        }
        "script" | "run_script" | "patch_scan" | "patch_install" | "software_deploy"
        | "backup_job" => {
            let mut body = payload
                .get("code")
                .or_else(|| payload.get("command"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if body.is_empty() && ttype == "software_deploy" {
                let pkg = sanitize_package_id(
                    payload.get("packageId").and_then(Value::as_str).unwrap_or(""),
                    128,
                );
                if !pkg.is_empty() {
                    body = format!(
                        "winget install --id {pkg} --silent --accept-package-agreements --accept-source-agreements"
                    );
                }
            }
            if body.is_empty() {
                body = "Write-Output ok".to_string();
            }
            let shell = payload.get("shell").and_then(Value::as_str);
            let (code, stdout, stderr) =
                execute_shell_command(&body, shell, None, Duration::from_secs(120));
            TaskResultMessage {
                task_id: Some(task.id.clone()),
                exit_code: code,
                stdout: Some(stdout),
                stderr: Some(stderr),
                output: None,
                status: Some(if code == 0 { "completed" } else { "failed" }.into()),
                duration_ms: None,
            }
        }
        other => TaskResultMessage {
            task_id: Some(task.id.clone()),
            exit_code: 0,
            stdout: Some(format!("Acknowledged task type '{other}'")),
            stderr: Some(String::new()),
            output: None,
            status: Some("completed".into()),
            duration_ms: None,
        },
    }
}

/// Performs clean self-uninstall of the Windows companion service, tray, and registry entries.
pub fn perform_self_uninstall(self_dir: &Path, svc_name: &str, companion_only: bool) {
    let comp_svc = format!("{svc_name}-Companion");
    let _ = stop_and_delete_service_native(&comp_svc);
    kill_processes_by_exe_name("vitrine-tray.exe");
    delete_registry_run_value(&format!("{svc_name}-Tray"));
    if !companion_only {
        delete_uninstall_entry(svc_name);
    }
    let _ = fs::remove_file(self_dir.join("agent-identity.json"));
    let _ = fs::remove_file(self_dir.join("companion-config.json"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wol_magic_packet_layout_and_jit_sweep() {
        let pkt = build_wol_magic_packet("AA:BB:CC:DD:EE:FF").unwrap();
        assert_eq!(&pkt[0..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(
                &pkt[6 + i * 6..12 + i * 6],
                &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
            );
        }
        assert!(build_wol_magic_packet("not-a-mac").is_err());

        let dir = tempfile::tempdir().unwrap();
        record_jit_grant(
            dir.path(),
            JitGrantRecord {
                grant_id: "g1".into(),
                username: "tempadmin".into(),
                expires_at_epoch_sec: 1, // already expired
            },
        );
        let revoked = sweep_expired_jit_grants(dir.path());
        assert_eq!(revoked, vec!["tempadmin".to_string()]);
    }

    #[test]
    fn shell_command_enforces_timeout_and_captures_output() {
        let (code_ok, out_ok, _err_ok) =
            execute_shell_command("echo vitrine_ok", None, None, Duration::from_secs(5));
        assert_eq!(code_ok, 0);
        assert!(out_ok.contains("vitrine_ok"));

        let start = Instant::now();
        let (code_to, _out_to, err_to) =
            execute_shell_command("exec sleep 10", None, None, Duration::from_millis(150));
        assert_eq!(code_to, -1);
        assert!(err_to.contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
