//! Multi-tab POSIX PTY manager using `posix_openpt()`/`fork()`.
//!
//! Features:
//! - Hard 16-session cap matching `PosixPtyManager` in `posix_pty.hpp`.
//! - Non-blocking `poll()` reader thread per session emitting `PtyOutputMessage` / `PtyExitMessage`.
//! - Zombie reaping (`waitpid(..., WNOHANG)`).
//! - Child `SIGPIPE = SIG_DFL` reset and `setsid()` / `TIOCSCTTY`.
//! - Optional privilege drop (`setgid`, `initgroups`, `setuid`) for `runAs == "user"`.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use tokio::sync::mpsc;
use vitrine_core::protocol::{
    AgentToServerMessage, PtyExitMessage, PtyOutputMessage, PtyReadyMessage,
};

use crate::telemetry::detect_logged_in_user;

pub const MAX_PTY_SESSIONS: usize = 16;

struct PtySession {
    master_fd: RawFd,
    pid: libc::pid_t,
    closed: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl PtySession {
    fn shutdown(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        if self.pid > 0 {
            unsafe {
                libc::kill(-self.pid, libc::SIGTERM);
                libc::kill(self.pid, libc::SIGTERM);
            }
        }
        // Join reader thread FIRST so it cannot poll()/read() a closed/reused FD.
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
        if self.master_fd >= 0 {
            unsafe { libc::close(self.master_fd) };
            self.master_fd = -1;
        }
        if self.pid > 0 {
            let mut status: libc::c_int = 0;
            let mut reaped = false;
            for _ in 0..10 {
                let r = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
                if r == self.pid || r < 0 {
                    reaped = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            if !reaped {
                unsafe {
                    libc::kill(-self.pid, libc::SIGKILL);
                    libc::kill(self.pid, libc::SIGKILL);
                    libc::waitpid(self.pid, &mut status, 0);
                }
            }
            self.pid = -1;
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Manages up to `MAX_PTY_SESSIONS` concurrent interactive PTY sessions.
pub struct PtyManager {
    sessions: HashMap<String, PtySession>,
    outbound_tx: mpsc::UnboundedSender<AgentToServerMessage>,
}

impl PtyManager {
    #[must_use]
    pub fn new(outbound_tx: mpsc::UnboundedSender<AgentToServerMessage>) -> Self {
        Self {
            sessions: HashMap::new(),
            outbound_tx,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    /// Reaps exited PTY reader threads and zombie child processes.
    pub fn reap_exited(&mut self) {
        let finished: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, sess)| sess.exited.load(Ordering::Acquire))
            .map(|(id, _)| id.clone())
            .collect();
        for id in finished {
            if let Some(mut sess) = self.sessions.remove(&id) {
                sess.shutdown();
            }
        }
    }

    pub fn open(
        &mut self,
        pty_id: &str,
        shell: Option<&str>,
        run_as: Option<&str>,
        cols: u16,
        rows: u16,
    ) {
        if pty_id.is_empty() {
            return;
        }
        self.reap_exited();
        self.close(pty_id);

        if self.sessions.len() >= MAX_PTY_SESSIONS {
            let _ = self
                .outbound_tx
                .send(AgentToServerMessage::PtyExit(PtyExitMessage {
                    pty_id: pty_id.to_string(),
                    reason: Some("Too many active PTY sessions".to_string()),
                }));
            return;
        }

        let want_user = run_as
            .map(|s| s.eq_ignore_ascii_case("user"))
            .unwrap_or(false);
        let drop_target = if want_user && unsafe { libc::geteuid() == 0 } {
            match resolve_console_user_passwd() {
                Some(t) => Some(t),
                None => {
                    let msg = "\r\n[Vitrine PTY] No active non-root desktop user session found for User-context terminal.\r\n";
                    let _ = self
                        .outbound_tx
                        .send(AgentToServerMessage::PtyReady(PtyReadyMessage {
                            pty_id: pty_id.to_string(),
                            protocol: "vitrine-posix-error".to_string(),
                        }));
                    let _ = self
                        .outbound_tx
                        .send(AgentToServerMessage::PtyOutput(PtyOutputMessage {
                            pty_id: pty_id.to_string(),
                            data_b64: Some(BASE64_STANDARD.encode(msg.as_bytes())),
                            data: None,
                        }));
                    let _ = self
                        .outbound_tx
                        .send(AgentToServerMessage::PtyExit(PtyExitMessage {
                            pty_id: pty_id.to_string(),
                            reason: Some("User session unavailable".to_string()),
                        }));
                    return;
                }
            }
        } else {
            None
        };

        let sh_bin = select_shell_binary(
            shell,
            drop_target.as_ref().map(|t| t.shell.as_str()),
        );
        let Ok(c_sh) = CString::new(sh_bin.as_str()) else {
            return;
        };
        let Ok(c_arg_i) = CString::new("-i") else {
            return;
        };

        let mut env_strings = build_child_env(&sh_bin, drop_target.as_ref());
        let env_cstrings: Vec<CString> = env_strings
            .drain(..)
            .filter_map(|s| CString::new(s).ok())
            .collect();
        let mut env_ptrs: Vec<*const libc::c_char> = env_cstrings.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let argv_ptrs: [*const libc::c_char; 3] = [c_sh.as_ptr(), c_arg_i.as_ptr(), std::ptr::null()];

        // Open master PTY
        let pt_flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let master_fd = unsafe { libc::posix_openpt(pt_flags) };
        if master_fd < 0 {
            return;
        }
        if unsafe { libc::grantpt(master_fd) != 0 || libc::unlockpt(master_fd) != 0 } {
            unsafe { libc::close(master_fd) };
            return;
        }

        let Some(slave_name) = get_ptsname(master_fd) else {
            unsafe { libc::close(master_fd) };
            return;
        };
        let Ok(c_slave_name) = CString::new(slave_name.as_str()) else {
            unsafe { libc::close(master_fd) };
            return;
        };

        if let Some(target) = &drop_target {
            unsafe {
                libc::chown(c_slave_name.as_ptr(), target.uid, target.gid);
                libc::chmod(c_slave_name.as_ptr(), 0o620);
            }
        }

        let wsz = libc::winsize {
            ws_row: rows.clamp(10, 200),
            ws_col: cols.clamp(20, 400),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            libc::ioctl(master_fd, libc::TIOCSWINSZ, &wsz);
            let fl = libc::fcntl(master_fd, libc::F_GETFL, 0);
            if fl >= 0 {
                libc::fcntl(master_fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }

        let c_home = drop_target
            .as_ref()
            .and_then(|t| CString::new(t.home.as_str()).ok());
        // Pre-resolve supplementary GIDs strictly BEFORE fork() (getgrouplist may allocate/call NSS).
        let sup_groups: Vec<libc::gid_t> = drop_target
            .as_ref()
            .map(|t| resolve_supplementary_groups(&t.username, t.gid))
            .unwrap_or_default();

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe { libc::close(master_fd) };
            return;
        }

        if pid == 0 {
            // Child process: async-signal-safe setup only
            unsafe {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                libc::setsid();

                let slave_fd = libc::open(c_slave_name.as_ptr(), libc::O_RDWR);
                if slave_fd < 0 {
                    libc::_exit(127);
                }
                libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
                libc::dup2(slave_fd, libc::STDIN_FILENO);
                libc::dup2(slave_fd, libc::STDOUT_FILENO);
                libc::dup2(slave_fd, libc::STDERR_FILENO);
                if slave_fd > 2 {
                    libc::close(slave_fd);
                }
                libc::close(master_fd);

                if let Some(target) = &drop_target {
                    #[cfg(target_os = "macos")]
                    {
                        if !sup_groups.is_empty() {
                            libc::setgroups(sup_groups.len() as _, sup_groups.as_ptr() as *const _);
                        }
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        if !sup_groups.is_empty() {
                            libc::setgroups(sup_groups.len(), sup_groups.as_ptr());
                        }
                    }
                    if libc::setgid(target.gid) != 0 || libc::setuid(target.uid) != 0 {
                        libc::_exit(126);
                    }
                    if let Some(home) = &c_home {
                        let _ = libc::chdir(home.as_ptr());
                    }
                }

                libc::execve(c_sh.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                libc::_exit(127);
            }
        }

        // Parent process
        let _ = self
            .outbound_tx
            .send(AgentToServerMessage::PtyReady(PtyReadyMessage {
                pty_id: pty_id.to_string(),
                protocol: "vitrine-posix-pty".to_string(),
            }));

        let closed = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let closed_t = Arc::clone(&closed);
        let exited_t = Arc::clone(&exited);
        let tx_t = self.outbound_tx.clone();
        let id_t = pty_id.to_string();

        let reader = std::thread::Builder::new()
            .name(format!("pty-{}", &pty_id[..pty_id.len().min(8)]))
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !closed_t.load(Ordering::Acquire) {
                    let mut pfd = libc::pollfd {
                        fd: master_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let pr = unsafe { libc::poll(&mut pfd, 1, 200) };
                    if pr < 0 {
                        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    if pr == 0 {
                        continue;
                    }
                    if (pfd.revents & libc::POLLIN) != 0 {
                        let n = unsafe {
                            libc::read(master_fd, buf.as_mut_ptr().cast(), buf.len())
                        };
                        if n > 0 {
                            let b64 = BASE64_STANDARD.encode(&buf[..n as usize]);
                            let _ = tx_t.send(AgentToServerMessage::PtyOutput(PtyOutputMessage {
                                pty_id: id_t.clone(),
                                data_b64: Some(b64),
                                data: None,
                            }));
                            continue;
                        }
                        if n < 0 {
                            let err = std::io::Error::last_os_error().raw_os_error();
                            if err == Some(libc::EINTR) {
                                continue;
                            }
                            if (err == Some(libc::EAGAIN) || err == Some(libc::EWOULDBLOCK))
                                && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL))
                                    == 0
                            {
                                continue;
                            }
                        }
                        break;
                    }
                    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        break;
                    }
                }
                if !closed_t.load(Ordering::Acquire) {
                    let _ = tx_t.send(AgentToServerMessage::PtyExit(PtyExitMessage {
                        pty_id: id_t,
                        reason: Some("Shell process exited".to_string()),
                    }));
                }
                exited_t.store(true, Ordering::Release);
            })
            .ok();

        self.sessions.insert(
            pty_id.to_string(),
            PtySession {
                master_fd,
                pid,
                closed,
                exited,
                reader,
            },
        );
    }

    pub fn write_input(&mut self, pty_id: &str, data_b64: Option<&str>, data: Option<&str>) {
        let Some(sess) = self.sessions.get(pty_id) else {
            return;
        };
        if sess.master_fd < 0 {
            return;
        }
        let bytes = if let Some(b64) = data_b64 {
            match BASE64_STANDARD.decode(b64.as_bytes()) {
                Ok(b) => b,
                Err(_) => return,
            }
        } else if let Some(txt) = data {
            txt.as_bytes().to_vec()
        } else {
            return;
        };
        if bytes.is_empty() {
            return;
        }
        let mut off = 0usize;
        while off < bytes.len() {
            let n = unsafe {
                libc::write(
                    sess.master_fd,
                    bytes[off..].as_ptr().cast(),
                    bytes.len() - off,
                )
            };
            if n > 0 {
                off += n as usize;
            } else {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
    }

    pub fn resize(&self, pty_id: &str, cols: u16, rows: u16) {
        let Some(sess) = self.sessions.get(pty_id) else {
            return;
        };
        if sess.master_fd < 0 {
            return;
        }
        let wsz = libc::winsize {
            ws_row: rows.clamp(10, 200),
            ws_col: cols.clamp(20, 400),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            libc::ioctl(sess.master_fd, libc::TIOCSWINSZ, &wsz);
        }
    }

    pub fn close(&mut self, pty_id: &str) {
        if let Some(mut sess) = self.sessions.remove(pty_id) {
            sess.shutdown();
        }
    }

    pub fn close_all(&mut self) {
        let keys: Vec<String> = self.sessions.keys().cloned().collect();
        for k in keys {
            self.close(&k);
        }
    }
}

impl Drop for PtyManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

struct TargetUser {
    username: String,
    uid: libc::uid_t,
    gid: libc::gid_t,
    home: String,
    shell: String,
}

fn resolve_console_user_passwd() -> Option<TargetUser> {
    let uname = detect_logged_in_user();
    if uname.is_empty() {
        return None;
    }
    let c_uname = CString::new(uname.as_str()).ok()?;
    let pw = unsafe { libc::getpwnam(c_uname.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    let (uid, gid, home, shell) = unsafe {
        if (*pw).pw_uid == 0 {
            return None;
        }
        let home = if !(*pw).pw_dir.is_null() {
            CStr::from_ptr((*pw).pw_dir)
                .to_string_lossy()
                .into_owned()
        } else {
            "/tmp".to_string()
        };
        let shell = if !(*pw).pw_shell.is_null() {
            CStr::from_ptr((*pw).pw_shell)
                .to_string_lossy()
                .into_owned()
        } else {
            "/bin/sh".to_string()
        };
        ((*pw).pw_uid, (*pw).pw_gid, home, shell)
    };
    Some(TargetUser {
        username: uname,
        uid,
        gid,
        home,
        shell,
    })
}

fn resolve_supplementary_groups(username: &str, primary_gid: libc::gid_t) -> Vec<libc::gid_t> {
    let Ok(c_uname) = CString::new(username) else {
        return vec![primary_gid];
    };
    let mut ngroups: libc::c_int = 64;
    let mut groups: Vec<libc::gid_t> = vec![0; ngroups as usize];
    #[cfg(target_os = "macos")]
    let rc = unsafe {
        libc::getgrouplist(
            c_uname.as_ptr(),
            primary_gid as libc::c_int,
            groups.as_mut_ptr() as *mut libc::c_int,
            &mut ngroups,
        )
    };
    #[cfg(not(target_os = "macos"))]
    let rc = unsafe {
        libc::getgrouplist(
            c_uname.as_ptr(),
            primary_gid,
            groups.as_mut_ptr(),
            &mut ngroups,
        )
    };
    if rc >= 0 {
        groups.truncate(ngroups.max(0) as usize);
        if groups.is_empty() {
            groups.push(primary_gid);
        }
        groups
    } else if ngroups > 0 {
        groups.resize(ngroups as usize, 0);
        #[cfg(target_os = "macos")]
        let rc2 = unsafe {
            libc::getgrouplist(
                c_uname.as_ptr(),
                primary_gid as libc::c_int,
                groups.as_mut_ptr() as *mut libc::c_int,
                &mut ngroups,
            )
        };
        #[cfg(not(target_os = "macos"))]
        let rc2 = unsafe {
            libc::getgrouplist(
                c_uname.as_ptr(),
                primary_gid,
                groups.as_mut_ptr(),
                &mut ngroups,
            )
        };
        if rc2 >= 0 {
            groups.truncate(ngroups.max(0) as usize);
            groups
        } else {
            vec![primary_gid]
        }
    } else {
        vec![primary_gid]
    }
}

fn get_ptsname(master_fd: RawFd) -> Option<String> {
    let mut buf = [0u8; 128];
    let rc = unsafe { libc::ptsname_r(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

fn select_shell_binary(requested: Option<&str>, user_shell: Option<&str>) -> String {
    match requested.unwrap_or("default") {
        "zsh" => {
            for p in ["/bin/zsh", "/usr/bin/zsh"] {
                if Path::new(p).exists() {
                    return p.to_string();
                }
            }
            "/bin/sh".to_string()
        }
        "sh" => "/bin/sh".to_string(),
        "default" | "" => {
            if let Some(us) = user_shell {
                if !us.is_empty() && Path::new(us).exists() {
                    return us.to_string();
                }
            }
            if Path::new("/bin/bash").exists() {
                "/bin/bash".to_string()
            } else if Path::new("/bin/zsh").exists() {
                "/bin/zsh".to_string()
            } else {
                "/bin/sh".to_string()
            }
        }
        _ => {
            if Path::new("/bin/bash").exists() {
                "/bin/bash".to_string()
            } else {
                "/bin/sh".to_string()
            }
        }
    }
}

fn build_child_env(sh_bin: &str, drop_target: Option<&TargetUser>) -> Vec<String> {
    let mut env = std::env::vars()
        .filter(|(k, _)| {
            if drop_target.is_some() {
                !matches!(k.as_str(), "HOME" | "USER" | "LOGNAME" | "TMPDIR" | "SHELL" | "TERM")
            } else {
                !matches!(k.as_str(), "SHELL" | "TERM")
            }
        })
        .collect::<Vec<_>>();
    env.push(("TERM".to_string(), "xterm-256color".to_string()));
    env.push(("SHELL".to_string(), sh_bin.to_string()));
    if !env.iter().any(|(k, _)| k == "PATH") {
        #[cfg(target_os = "macos")]
        let default_path = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
        #[cfg(not(target_os = "macos"))]
        let default_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
        env.push(("PATH".to_string(), default_path.to_string()));
    }
    if let Some(target) = drop_target {
        env.push(("HOME".to_string(), target.home.clone()));
        env.push(("USER".to_string(), target.username.clone()));
        env.push(("LOGNAME".to_string(), target.username.clone()));
        #[cfg(not(target_os = "macos"))]
        {
            let xdg = format!("/run/user/{}", target.uid);
            if Path::new(&xdg).is_dir() {
                let bus = format!("{xdg}/bus");
                env.push(("XDG_RUNTIME_DIR".to_string(), xdg));
                if Path::new(&bus).exists() {
                    env.push(("DBUS_SESSION_BUS_ADDRESS".to_string(), format!("unix:path={bus}")));
                }
            }
        }
    }
    env.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_roundtrip_echo_and_cap() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut mgr = PtyManager::new(tx);
        mgr.open("t1", Some("sh"), Some("system"), 80, 24);
        assert_eq!(mgr.active_count(), 1);
        mgr.write_input("t1", None, Some("echo VITRINE_PTY_OK\n"));

        let mut got_ready = false;
        let mut output = String::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline && !output.contains("VITRINE_PTY_OK") {
            match rx.try_recv() {
                Ok(AgentToServerMessage::PtyReady(_)) => got_ready = true,
                Ok(AgentToServerMessage::PtyOutput(o)) => {
                    if let Some(b64) = o.data_b64 {
                        if let Ok(bytes) = BASE64_STANDARD.decode(b64) {
                            output.push_str(&String::from_utf8_lossy(&bytes));
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        assert!(got_ready);
        assert!(output.contains("VITRINE_PTY_OK"), "got output: {output:?}");
        mgr.resize("t1", 120, 40);
        mgr.close("t1");
        assert_eq!(mgr.active_count(), 0);
    }
}
