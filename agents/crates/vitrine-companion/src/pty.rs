//! Windows ConPTY manager (`CreatePseudoConsole` / `ResizePseudoConsole` /
//! `ClosePseudoConsole` dynamically loaded from `kernel32.dll`) with Job Object
//! cleanup (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and pipe fallback.
//!
//! Reference parity: `backend/windows-agent/win_pty.hpp`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use tokio::sync::mpsc::UnboundedSender;
#[cfg(windows)]
use vitrine_core::protocol::PtyOutputMessage;
use vitrine_core::protocol::{AgentToServerMessage, PtyExitMessage, PtyReadyMessage};

/// Command channel used to emit outbound JSON messages onto the active WSS session.
pub type OutboundJsonTx = UnboundedSender<AgentToServerMessage>;

/// Resolves the Windows shell command line for `pty_open` (`cmd` vs `powershell`).
#[must_use]
pub fn resolve_shell_cmdline(shell: Option<&str>, conpty: bool) -> String {
    let is_cmd = shell
        .map(|s| {
            let low = s.trim().to_ascii_lowercase();
            low == "cmd" || low == "batch"
        })
        .unwrap_or(false);

    if is_cmd {
        r#""C:\Windows\System32\cmd.exe" /k"#.to_string()
    } else if conpty {
        r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoExit"#.to_string()
    } else {
        r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoExit -Command -"#
            .to_string()
    }
}

/// Decodes `pty_input` payload preferring `dataB64`, falling back to raw `data`.
#[must_use]
pub fn decode_pty_input(data_b64: Option<&str>, data: Option<&str>) -> Vec<u8> {
    if let Some(b64) = data_b64.filter(|s| !s.is_empty()) {
        if let Ok(decoded) = BASE64_STANDARD.decode(b64.as_bytes()) {
            return decoded;
        }
    }
    data.map(|s| s.as_bytes().to_vec()).unwrap_or_default()
}

pub struct WinPtyManager {
    sessions: Arc<Mutex<HashMap<String, PtySessionHandle>>>,
}

#[cfg(windows)]
struct PtySessionHandle {
    hpcon: isize,
    h_in_write: isize,
    h_proc: isize,
    h_job: isize,
    fn_resize: Option<unsafe extern "system" fn(*mut core::ffi::c_void, windows_sys::Win32::System::Console::COORD) -> i32>,
    fn_close: Option<unsafe extern "system" fn(*mut core::ffi::c_void)>,
}

#[cfg(not(windows))]
struct PtySessionHandle {
    _pty_id: String,
}

impl Default for WinPtyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WinPtyManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn open(
        &self,
        pty_id: &str,
        shell: Option<&str>,
        cols: u16,
        rows: u16,
        tx: OutboundJsonTx,
    ) {
        if pty_id.is_empty() {
            return;
        }
        self.close(pty_id);

        #[cfg(windows)]
        {
            self.open_windows(pty_id, shell, cols, rows, tx);
        }

        #[cfg(not(windows))]
        {
            let _ = (shell, cols, rows);
            let _ = tx.send(AgentToServerMessage::PtyReady(PtyReadyMessage {
                pty_id: pty_id.to_string(),
                protocol: "vitrine-host-stub".to_string(),
            }));
            let _ = tx.send(AgentToServerMessage::PtyExit(PtyExitMessage {
                pty_id: pty_id.to_string(),
                reason: Some("ConPTY requires Windows".to_string()),
            }));
        }
    }

    pub fn write_input(&self, pty_id: &str, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        #[cfg(windows)]
        {
            use core::ptr;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::WriteFile;

            let h_write = self
                .sessions
                .lock()
                .ok()
                .and_then(|map| map.get(pty_id).map(|s| s.h_in_write));
            if let Some(hw) = h_write {
                if hw != 0 {
                    let mut written = 0u32;
                    unsafe {
                        let _ = WriteFile(
                            hw as HANDLE,
                            data.as_ptr(),
                            data.len() as u32,
                            &mut written,
                            ptr::null_mut(),
                        );
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = pty_id;
        }
    }

    pub fn resize(&self, pty_id: &str, cols: u16, rows: u16) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::COORD;

            if let Ok(map) = self.sessions.lock() {
                if let Some(s) = map.get(pty_id) {
                    if s.hpcon != 0 {
                        if let Some(resize_fn) = s.fn_resize {
                            let coord = COORD {
                                X: cols.clamp(20, 400) as i16,
                                Y: rows.clamp(10, 200) as i16,
                            };
                            unsafe {
                                let _ = resize_fn(s.hpcon as *mut core::ffi::c_void, coord);
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (pty_id, cols, rows);
        }
    }

    pub fn close(&self, pty_id: &str) {
        let removed = self.sessions.lock().ok().and_then(|mut m| m.remove(pty_id));
        #[cfg(windows)]
        if let Some(s) = removed {
            Self::cleanup_handle(s);
        }
        #[cfg(not(windows))]
        {
            let _ = removed;
        }
    }

    pub fn close_all(&self) {
        let all: Vec<PtySessionHandle> = self
            .sessions
            .lock()
            .ok()
            .map(|mut m| m.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        #[cfg(windows)]
        for s in all {
            Self::cleanup_handle(s);
        }
        #[cfg(not(windows))]
        {
            let _ = all;
        }
    }

    #[cfg(windows)]
    fn cleanup_handle(s: PtySessionHandle) {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::Threading::TerminateProcess;
        // Note: `h_out_read` is exclusively owned and closed by the reader thread on exit.
        // Closing `hpcon`, `h_in_write`, `h_proc`, and `h_job` releases the write end of the
        // output pipe so `ReadFile` unblocks cleanly with zero handle use-after-close.
        unsafe {
            if s.hpcon != 0 {
                if let Some(close_fn) = s.fn_close {
                    close_fn(s.hpcon as *mut core::ffi::c_void);
                }
            }
            if s.h_in_write != 0 {
                CloseHandle(s.h_in_write as HANDLE);
            }
            if s.h_proc != 0 {
                TerminateProcess(s.h_proc as HANDLE, 0);
                CloseHandle(s.h_proc as HANDLE);
            }
            if s.h_job != 0 {
                CloseHandle(s.h_job as HANDLE);
            }
        }
    }

    #[cfg(windows)]
    fn open_windows(
        &self,
        pty_id: &str,
        shell: Option<&str>,
        cols: u16,
        rows: u16,
        tx: OutboundJsonTx,
    ) {
        use core::ffi::c_void;
        use core::ptr;
        use vitrine_win_common::path_util::to_wide_null;
        use windows_sys::Win32::Foundation::{
            CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
        };
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        use windows_sys::Win32::System::Console::COORD;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows_sys::Win32::System::Pipes::CreatePipe;
        use windows_sys::Win32::System::Threading::{
            CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
            ResumeThread, UpdateProcThreadAttribute, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES,
            STARTUPINFOEXW, STARTUPINFOW,
        };

        type FnCreatePC = unsafe extern "system" fn(
            COORD,
            HANDLE,
            HANDLE,
            u32,
            *mut *mut c_void,
        ) -> i32;
        type FnResizePC = unsafe extern "system" fn(*mut c_void, COORD) -> i32;
        type FnClosePC = unsafe extern "system" fn(*mut c_void);

        unsafe {
            let h_k32 = GetModuleHandleW(to_wide_null("kernel32.dll").as_ptr());
            let fn_create: Option<FnCreatePC> = if !h_k32.is_null() {
                GetProcAddress(h_k32, c"CreatePseudoConsole".as_ptr().cast())
                    .map(|f| core::mem::transmute(f))
            } else {
                None
            };
            let fn_resize: Option<FnResizePC> = if !h_k32.is_null() {
                GetProcAddress(h_k32, c"ResizePseudoConsole".as_ptr().cast())
                    .map(|f| core::mem::transmute(f))
            } else {
                None
            };
            let fn_close: Option<FnClosePC> = if !h_k32.is_null() {
                GetProcAddress(h_k32, c"ClosePseudoConsole".as_ptr().cast())
                    .map(|f| core::mem::transmute(f))
            } else {
                None
            };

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

            let mut hpcon: *mut c_void = ptr::null_mut();
            let mut h_in_read: HANDLE = ptr::null_mut();
            let mut h_in_write: HANDLE = ptr::null_mut();
            let mut h_out_read: HANDLE = ptr::null_mut();
            let mut h_out_write: HANDLE = ptr::null_mut();
            let mut h_proc: HANDLE = ptr::null_mut();
            let mut proto_label = "conpty";

            let mut conpty_ok = false;
            if let (Some(create_pc), Some(_), Some(close_pc)) = (fn_create, fn_resize, fn_close) {
                if CreatePipe(&mut h_in_read, &mut h_in_write, ptr::null(), 0) != 0
                    && CreatePipe(&mut h_out_read, &mut h_out_write, ptr::null(), 0) != 0
                {
                    SetHandleInformation(h_in_write, HANDLE_FLAG_INHERIT, 0);
                    SetHandleInformation(h_out_read, HANDLE_FLAG_INHERIT, 0);
                    let coord = COORD {
                        X: cols.clamp(20, 400) as i16,
                        Y: rows.clamp(10, 200) as i16,
                    };
                    if create_pc(coord, h_in_read, h_out_write, 0, &mut hpcon) >= 0
                        && !hpcon.is_null()
                    {
                        CloseHandle(h_in_read);
                        CloseHandle(h_out_write);
                        h_in_read = ptr::null_mut();
                        h_out_write = ptr::null_mut();

                        let mut attr_size: usize = 0;
                        InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
                        let mut attr_buf = vec![0u8; attr_size.max(64)];
                        let mut si_ex: STARTUPINFOEXW = core::mem::zeroed();
                        si_ex.StartupInfo.cb = core::mem::size_of::<STARTUPINFOEXW>() as u32;
                        si_ex.lpAttributeList = attr_buf.as_mut_ptr().cast();

                        if InitializeProcThreadAttributeList(si_ex.lpAttributeList, 1, 0, &mut attr_size) != 0
                            && UpdateProcThreadAttribute(
                                si_ex.lpAttributeList,
                                0,
                                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                                hpcon,
                                core::mem::size_of::<*mut c_void>(),
                                ptr::null_mut(),
                                ptr::null(),
                            ) != 0
                        {
                            let mut cmd = to_wide_null(&resolve_shell_cmdline(shell, true));
                            let mut pi: PROCESS_INFORMATION = core::mem::zeroed();
                            if CreateProcessW(
                                ptr::null(),
                                cmd.as_mut_ptr(),
                                ptr::null(),
                                ptr::null(),
                                0,
                                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                                ptr::null(),
                                ptr::null(),
                                &si_ex.StartupInfo,
                                &mut pi,
                            ) != 0
                            {
                                if !h_job.is_null() {
                                    AssignProcessToJobObject(h_job, pi.hProcess);
                                }
                                ResumeThread(pi.hThread);
                                CloseHandle(pi.hThread);
                                h_proc = pi.hProcess;
                                conpty_ok = true;
                            }
                        }
                        DeleteProcThreadAttributeList(si_ex.lpAttributeList);
                    }
                }
                if !conpty_ok {
                    if !hpcon.is_null() {
                        close_pc(hpcon);
                        hpcon = ptr::null_mut();
                    }
                    if !h_in_read.is_null() {
                        CloseHandle(h_in_read);
                    }
                    if !h_in_write.is_null() {
                        CloseHandle(h_in_write);
                        h_in_write = ptr::null_mut();
                    }
                    if !h_out_read.is_null() {
                        CloseHandle(h_out_read);
                        h_out_read = ptr::null_mut();
                    }
                    if !h_out_write.is_null() {
                        CloseHandle(h_out_write);
                    }
                }
            }

            if !conpty_ok {
                proto_label = "pipe";
                let sa = SECURITY_ATTRIBUTES {
                    nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: ptr::null_mut(),
                    bInheritHandle: 1,
                };
                if CreatePipe(&mut h_in_read, &mut h_in_write, &sa, 0) != 0
                    && CreatePipe(&mut h_out_read, &mut h_out_write, &sa, 0) != 0
                {
                    SetHandleInformation(h_in_write, HANDLE_FLAG_INHERIT, 0);
                    SetHandleInformation(h_out_read, HANDLE_FLAG_INHERIT, 0);
                    let mut si: STARTUPINFOW = core::mem::zeroed();
                    si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
                    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
                    si.wShowWindow = 0;
                    si.hStdInput = h_in_read;
                    si.hStdOutput = h_out_write;
                    si.hStdError = h_out_write;
                    let mut cmd = to_wide_null(&resolve_shell_cmdline(shell, false));
                    let mut pi: PROCESS_INFORMATION = core::mem::zeroed();
                    if CreateProcessW(
                        ptr::null(),
                        cmd.as_mut_ptr(),
                        ptr::null(),
                        ptr::null(),
                        1,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED,
                        ptr::null(),
                        ptr::null(),
                        &si,
                        &mut pi,
                    ) != 0
                    {
                        if !h_job.is_null() {
                            AssignProcessToJobObject(h_job, pi.hProcess);
                        }
                        ResumeThread(pi.hThread);
                        CloseHandle(pi.hThread);
                        h_proc = pi.hProcess;
                    }
                    CloseHandle(h_in_read);
                    CloseHandle(h_out_write);
                }
            }

            if h_proc.is_null() {
                if !h_job.is_null() {
                    CloseHandle(h_job);
                }
                let _ = tx.send(AgentToServerMessage::PtyExit(PtyExitMessage {
                    pty_id: pty_id.to_string(),
                    reason: Some("Failed spawning Windows shell process".to_string()),
                }));
                return;
            }

            let out_read_raw = h_out_read as isize;
            if let Ok(mut map) = self.sessions.lock() {
                map.insert(
                    pty_id.to_string(),
                    PtySessionHandle {
                        hpcon: hpcon as isize,
                        h_in_write: h_in_write as isize,
                        h_proc: h_proc as isize,
                        h_job: h_job as isize,
                        fn_resize,
                        fn_close,
                    },
                );
            }

            let _ = tx.send(AgentToServerMessage::PtyReady(PtyReadyMessage {
                pty_id: pty_id.to_string(),
                protocol: proto_label.to_string(),
            }));

            let pid_str = pty_id.to_string();
            let sessions_ref = Arc::clone(&self.sessions);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    let mut got = 0u32;
                    let ok = ReadFile(
                        out_read_raw as HANDLE,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut got,
                        ptr::null_mut(),
                    );
                    if ok == 0 || got == 0 {
                        break;
                    }
                    let b64 = BASE64_STANDARD.encode(&buf[..got as usize]);
                    if tx
                        .send(AgentToServerMessage::PtyOutput(PtyOutputMessage {
                            pty_id: pid_str.clone(),
                            data_b64: Some(b64),
                            data: None,
                        }))
                        .is_err()
                    {
                        break;
                    }
                }
                // Reader thread exclusively owns `out_read_raw`; close only after ReadFile loop exits.
                if out_read_raw != 0 {
                    CloseHandle(out_read_raw as HANDLE);
                }
                let _ = tx.send(AgentToServerMessage::PtyExit(PtyExitMessage {
                    pty_id: pid_str.clone(),
                    reason: Some("Shell process ended".to_string()),
                }));
                if let Ok(mut map) = sessions_ref.lock() {
                    if let Some(h) = map.remove(&pid_str) {
                        Self::cleanup_handle(h);
                    }
                }
            });
        }
    }
}

impl Drop for WinPtyManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_cmdline_and_b64_input_decode() {
        assert!(resolve_shell_cmdline(Some("cmd"), true).contains("cmd.exe"));
        assert!(resolve_shell_cmdline(Some("powershell"), true).contains("powershell.exe"));
        assert!(resolve_shell_cmdline(None, false).contains("-Command -"));

        let b64 = BASE64_STANDARD.encode(b"whoami\r\n");
        assert_eq!(decode_pty_input(Some(&b64), None), b"whoami\r\n");
        assert_eq!(decode_pty_input(None, Some("dir\n")), b"dir\n");
    }
}
