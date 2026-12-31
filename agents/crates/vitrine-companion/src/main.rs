#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use vitrine_companion::codecs::ensure_windows_ffmpeg_installed;
use vitrine_companion::media::run_as_session_helper;
use vitrine_companion::tasks::perform_self_uninstall;
use vitrine_companion::worker::{load_effective_config, load_effective_identity, run_worker_loop};
use vitrine_companion::{parse_companion_cli, run_self_test, CompanionCli};
use vitrine_win_common::path_util::sanitize_identifier;
use vitrine_win_common::security::is_win_process_elevated;

fn current_exe_and_dir() -> (PathBuf, PathBuf) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("vitrine-companion.exe"));
    let dir = exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    (exe, dir)
}

fn run_tokio_worker(
    self_dir: PathBuf,
    session_dir: PathBuf,
    current_exe: PathBuf,
    is_user_mode: bool,
    stop_flag: Arc<AtomicBool>,
) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    rt.block_on(run_worker_loop(
        self_dir,
        session_dir,
        current_exe,
        is_user_mode,
        stop_flag,
    ));
}

#[cfg(windows)]
mod win_service {
    use core::ffi::c_void;
    use core::ptr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};

    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, NO_ERROR,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    struct ServiceCtx {
        svc_name_w: Vec<u16>,
        self_dir: PathBuf,
        current_exe: PathBuf,
        stop_flag: Arc<AtomicBool>,
    }

    static SVC_CTX: OnceLock<ServiceCtx> = OnceLock::new();
    static mut SVC_STATUS_HANDLE: SERVICE_STATUS_HANDLE = ptr::null_mut();

    unsafe fn report_state(state: u32, exit_code: u32) {
        if SVC_STATUS_HANDLE.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        let _ = SetServiceStatus(SVC_STATUS_HANDLE, &status);
    }

    unsafe extern "system" fn ctrl_handler(
        ctrl: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _ctx: *mut c_void,
    ) -> u32 {
        if ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN {
            report_state(SERVICE_STOP_PENDING, NO_ERROR);
            if let Some(c) = SVC_CTX.get() {
                c.stop_flag.store(true, Ordering::SeqCst);
            }
        }
        NO_ERROR
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let Some(ctx) = SVC_CTX.get() else {
            return;
        };
        SVC_STATUS_HANDLE = RegisterServiceCtrlHandlerExW(
            ctx.svc_name_w.as_ptr(),
            Some(ctrl_handler),
            ptr::null_mut(),
        );
        if SVC_STATUS_HANDLE.is_null() {
            return;
        }
        report_state(SERVICE_RUNNING, NO_ERROR);
        super::run_tokio_worker(
            ctx.self_dir.clone(),
            ctx.self_dir.clone(),
            ctx.current_exe.clone(),
            false,
            Arc::clone(&ctx.stop_flag),
        );
        report_state(SERVICE_STOPPED, NO_ERROR);
    }

    pub fn dispatch_or_run_foreground(svc_name: &str, self_dir: PathBuf, current_exe: PathBuf) {
        let full_svc = format!("{svc_name}-Companion");
        let w_name = to_wide_null(&full_svc);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let _ = SVC_CTX.set(ServiceCtx {
            svc_name_w: w_name,
            self_dir: self_dir.clone(),
            current_exe: current_exe.clone(),
            stop_flag: Arc::clone(&stop_flag),
        });

        unsafe {
            let mut name_ptr = SVC_CTX
                .get()
                .map(|c| c.svc_name_w.as_ptr() as *mut u16)
                .unwrap_or(ptr::null_mut());
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: name_ptr,
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: ptr::null_mut(),
                    lpServiceProc: None,
                },
            ];
            let _ = &mut name_ptr;
            if StartServiceCtrlDispatcherW(table.as_ptr()) == 0
                && GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
            {
                // Launched manually outside SCM
                super::run_tokio_worker(self_dir.clone(), self_dir, current_exe, false, stop_flag);
            }
        }
    }
}

fn main() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{
            SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }

    let args: Vec<String> = std::env::args().collect();
    let (current_exe, self_dir) = current_exe_and_dir();

    // Clean up any leftover `.ota.old` binary from a prior atomic swap
    let _ = std::fs::remove_file(format!("{}.ota.old", current_exe.display()));

    match parse_companion_cli(&args) {
        CompanionCli::MediaHelper {
            pipe_prefix,
            session_id,
            mode,
            fps,
            max_width,
            quality,
            monitor_index,
            codec_id,
            show_cursor,
        } => {
            let code = run_as_session_helper(
                &pipe_prefix,
                &session_id,
                &mode,
                fps,
                max_width,
                quality,
                monitor_index,
                codec_id,
                show_cursor,
            );
            std::process::exit(code);
        }
        CompanionCli::SelfTest => {
            let (ok, report) = run_self_test(&self_dir);
            println!("{report}");
            std::process::exit(if ok { 0 } else { 1 });
        }
        CompanionCli::CheckElevation => {
            std::process::exit(if is_win_process_elevated() { 0 } else { 740 });
        }
        CompanionCli::SetupCodecs => {
            let cfg = load_effective_config(&self_dir);
            let id = load_effective_identity(&self_dir);
            let srv = id
                .as_ref()
                .map(|i| i.vitrine_server_url.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.vitrine_server_url.clone());
            let tok = id.as_ref().map(|i| i.agent_token.clone()).unwrap_or_default();
            let ok = ensure_windows_ffmpeg_installed(
                &self_dir,
                &srv,
                "x-vitrine-agent-token",
                &tok,
                cfg.allow_self_signed_tls,
            )
            .is_ok();
            std::process::exit(if ok { 0 } else { 1 });
        }
        CompanionCli::Uninstall { companion_only } => {
            let cfg = load_effective_config(&self_dir);
            let svc = sanitize_identifier(&cfg.service_name, "VitrineAgent", 40);
            perform_self_uninstall(&self_dir, &svc, companion_only);
        }
        CompanionCli::UserMode { qs_dir } => {
            let session_dir = qs_dir.unwrap_or_else(|| self_dir.clone());
            run_tokio_worker(
                self_dir,
                session_dir,
                current_exe,
                true,
                Arc::new(AtomicBool::new(false)),
            );
        }
        CompanionCli::Service => {
            let cfg = load_effective_config(&self_dir);
            let svc = sanitize_identifier(&cfg.service_name, "VitrineAgent", 40);
            #[cfg(windows)]
            {
                win_service::dispatch_or_run_foreground(&svc, self_dir, current_exe);
            }
            #[cfg(not(windows))]
            {
                let _ = svc;
                run_tokio_worker(
                    self_dir.clone(),
                    self_dir,
                    current_exe,
                    false,
                    Arc::new(AtomicBool::new(false)),
                );
            }
        }
    }
}
