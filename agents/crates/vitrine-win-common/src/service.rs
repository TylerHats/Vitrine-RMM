//! Windows Service Control Manager (SCM), process termination, Registry Run /
//! Uninstall registration, LAPS & JIT local administrator account helpers, and
//! active user-session tray launching.

use std::path::Path;

/// Detects native Windows CPU architecture (`"amd64"` or `"arm64"`).
#[must_use]
pub fn detect_windows_arch() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "arm64"
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        "amd64"
    }
}

/// Stops and deletes a Windows service natively via SCM (`OpenSCManagerW` / `DeleteService`).
#[cfg(windows)]
pub fn stop_and_delete_service_native(svc_name: &str) -> bool {
    use core::ptr;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
        QueryServiceStatusEx, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
        SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    };

    use crate::path_util::to_wide_null;

    const DELETE: u32 = 0x0001_0000;
    let w_svc = to_wide_null(svc_name);

    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(scm, w_svc.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut ssp: SERVICE_STATUS_PROCESS = core::mem::zeroed();
        let mut bytes_needed = 0u32;
        ControlService(svc, SERVICE_CONTROL_STOP, (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast());
        for _ in 0..20 {
            if QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
                core::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            ) == 0
            {
                break;
            }
            if ssp.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let ok = DeleteService(svc) != 0;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ok
    }
}

#[cfg(not(windows))]
pub fn stop_and_delete_service_native(_svc_name: &str) -> bool {
    false
}

/// Registers (or upgrades) and starts a Windows service with auto-start, description,
/// and 3x 5-second failure restart recovery actions.
#[cfg(windows)]
pub fn install_and_start_service_native(
    svc_name: &str,
    display_name: &str,
    description: &str,
    bin_path: &Path,
) -> Result<(), String> {
    use core::ptr;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_ALREADY_RUNNING};
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
        CreateServiceW, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW,
        SC_ACTION, SC_ACTION_RESTART, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
        SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW,
        SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
        SERVICE_WIN32_OWN_PROCESS,
    };

    use crate::path_util::to_wide_null;

    let w_svc = to_wide_null(svc_name);
    let w_disp = to_wide_null(display_name);
    let mut w_desc = to_wide_null(description);
    let w_quoted = to_wide_null(&format!("\"{}\"", bin_path.display()));

    unsafe {
        let scm = OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT,
        );
        if scm.is_null() {
            return Err(format!("OpenSCManagerW failed (err={})", GetLastError()));
        }

        let mut svc = OpenServiceW(scm, w_svc.as_ptr(), SERVICE_ALL_ACCESS);
        if !svc.is_null() {
            let mut ssp: SERVICE_STATUS_PROCESS = core::mem::zeroed();
            let mut bn = 0u32;
            ControlService(
                svc,
                SERVICE_CONTROL_STOP,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
            );
            for _ in 0..20 {
                if QueryServiceStatusEx(
                    svc,
                    SC_STATUS_PROCESS_INFO,
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
                    core::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut bn,
                ) == 0
                {
                    break;
                }
                if ssp.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            ChangeServiceConfigW(
                svc,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                w_quoted.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                w_disp.as_ptr(),
            );
        } else {
            svc = CreateServiceW(
                scm,
                w_svc.as_ptr(),
                w_disp.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                w_quoted.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            );
        }

        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return Err(format!("CreateServiceW failed (err={err})"));
        }

        let sd = SERVICE_DESCRIPTIONW {
            lpDescription: w_desc.as_mut_ptr(),
        };
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            (&sd as *const SERVICE_DESCRIPTIONW).cast(),
        );

        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5000,
            };
            3
        ];
        let sfa = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: ptr::null_mut(),
            lpCommand: ptr::null_mut(),
            cActions: 3,
            lpsaActions: actions.as_mut_ptr(),
        };
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&sfa as *const SERVICE_FAILURE_ACTIONSW).cast(),
        );

        let started = StartServiceW(svc, 0, ptr::null()) != 0;
        let start_err = if started { 0 } else { GetLastError() };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);

        if !started && start_err != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!("StartServiceW failed (err={start_err})"));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn install_and_start_service_native(
    _svc_name: &str,
    _display_name: &str,
    _description: &str,
    _bin_path: &Path,
) -> Result<(), String> {
    Err("Windows SCM is only available on Windows".to_string())
}

/// Terminates all processes matching `exe_name` (case-insensitive) except the current process.
#[cfg(windows)]
pub fn kill_processes_by_exe_name(exe_name: &str) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, TerminateProcess, WaitForSingleObject,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    use crate::path_util::from_wide_slice;

    unsafe {
        let self_pid = GetCurrentProcessId();
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return;
        }
        let mut pe: PROCESSENTRY32W = core::mem::zeroed();
        pe.dwSize = core::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                if pe.th32ProcessID != self_pid {
                    let proc_name = from_wide_slice(&pe.szExeFile);
                    if proc_name.eq_ignore_ascii_case(exe_name) {
                        let hp = OpenProcess(
                            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                            0,
                            pe.th32ProcessID,
                        );
                        if !hp.is_null() {
                            TerminateProcess(hp, 0);
                            WaitForSingleObject(hp, 3000);
                            CloseHandle(hp);
                        }
                    }
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
}

#[cfg(not(windows))]
pub fn kill_processes_by_exe_name(_exe_name: &str) {}

/// Writes a `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` startup value.
#[cfg(windows)]
pub fn set_registry_run_value(name: &str, cmd_line: &str) -> bool {
    use core::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
        REG_SZ,
    };

    use crate::path_util::to_wide_null;

    let subkey = to_wide_null(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
    let w_name = to_wide_null(name);
    let w_cmd = to_wide_null(cmd_line);
    unsafe {
        let mut h_key: HKEY = ptr::null_mut();
        if RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_SET_VALUE,
            ptr::null(),
            &mut h_key,
            ptr::null_mut(),
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let r = RegSetValueExW(
            h_key,
            w_name.as_ptr(),
            0,
            REG_SZ,
            w_cmd.as_ptr().cast(),
            (w_cmd.len() * 2) as u32,
        );
        RegCloseKey(h_key);
        r == ERROR_SUCCESS
    }
}

#[cfg(not(windows))]
pub fn set_registry_run_value(_name: &str, _cmd_line: &str) -> bool {
    false
}

/// Removes a `HKLM\...\Run` startup value.
#[cfg(windows)]
pub fn delete_registry_run_value(name: &str) {
    use core::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
    };

    use crate::path_util::to_wide_null;

    let subkey = to_wide_null(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
    let w_name = to_wide_null(name);
    unsafe {
        let mut h_key: HKEY = ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut h_key,
        ) == ERROR_SUCCESS
        {
            let _ = RegDeleteValueW(h_key, w_name.as_ptr());
            RegCloseKey(h_key);
        }
    }
}

#[cfg(not(windows))]
pub fn delete_registry_run_value(_name: &str) {}

/// Registers an Add/Remove Programs (`Uninstall`) entry in HKLM.
#[cfg(windows)]
pub fn register_uninstall_entry(
    key_name: &str,
    display_name: &str,
    publisher: &str,
    uninstall_cmd: &str,
    install_dir: &Path,
    icon_path: &Path,
) {
    use core::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
        REG_DWORD, REG_SZ,
    };

    use crate::path_util::to_wide_null;

    let subkey = to_wide_null(&format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"
    ));
    unsafe {
        let mut h_key: HKEY = ptr::null_mut();
        if RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_SET_VALUE,
            ptr::null(),
            &mut h_key,
            ptr::null_mut(),
        ) != ERROR_SUCCESS
        {
            return;
        }
        let put_sz = |name: &str, val: &str| {
            let wn = to_wide_null(name);
            let wv = to_wide_null(val);
            let _ = RegSetValueExW(
                h_key,
                wn.as_ptr(),
                0,
                REG_SZ,
                wv.as_ptr().cast(),
                (wv.len() * 2) as u32,
            );
        };
        put_sz("DisplayName", display_name);
        put_sz("Publisher", publisher);
        put_sz("DisplayVersion", "3.7.0");
        put_sz("UninstallString", uninstall_cmd);
        put_sz("QuietUninstallString", uninstall_cmd);
        put_sz("InstallLocation", &install_dir.to_string_lossy());
        put_sz("DisplayIcon", &icon_path.to_string_lossy());
        let one = 1u32.to_le_bytes();
        let no_mod = to_wide_null("NoModify");
        let no_rep = to_wide_null("NoRepair");
        let _ = RegSetValueExW(h_key, no_mod.as_ptr(), 0, REG_DWORD, one.as_ptr(), 4);
        let _ = RegSetValueExW(h_key, no_rep.as_ptr(), 0, REG_DWORD, one.as_ptr(), 4);
        RegCloseKey(h_key);
    }
}

#[cfg(not(windows))]
pub fn register_uninstall_entry(
    _key_name: &str,
    _display_name: &str,
    _publisher: &str,
    _uninstall_cmd: &str,
    _install_dir: &Path,
    _icon_path: &Path,
) {
}

/// Deletes an Add/Remove Programs (`Uninstall`) entry in HKLM.
#[cfg(windows)]
pub fn delete_uninstall_entry(key_name: &str) {
    use windows_sys::Win32::System::Registry::{RegDeleteKeyW, HKEY_LOCAL_MACHINE};

    use crate::path_util::to_wide_null;

    let subkey = to_wide_null(&format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"
    ));
    unsafe {
        let _ = RegDeleteKeyW(HKEY_LOCAL_MACHINE, subkey.as_ptr());
    }
}

#[cfg(not(windows))]
pub fn delete_uninstall_entry(_key_name: &str) {}

/// Looks up the localized name of `BUILTIN\Administrators` (`S-1-5-32-544`).
#[cfg(windows)]
fn lookup_win_admins_group_name() -> Option<String> {
    use core::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{LookupAccountSidW, PSID};

    use crate::path_util::{from_wide_slice, to_wide_null};

    let w_sid = to_wide_null("S-1-5-32-544");
    unsafe {
        let mut p_sid: PSID = ptr::null_mut();
        if ConvertStringSidToSidW(w_sid.as_ptr(), &mut p_sid) == 0 || p_sid.is_null() {
            return None;
        }
        let mut grp = [0u16; 256];
        let mut grp_len = grp.len() as u32;
        let mut dom = [0u16; 256];
        let mut dom_len = dom.len() as u32;
        let mut use_type = 0i32;
        let ok = LookupAccountSidW(
            ptr::null(),
            p_sid,
            grp.as_mut_ptr(),
            &mut grp_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut use_type,
        ) != 0;
        LocalFree(p_sid);
        if ok {
            Some(from_wide_slice(&grp[..grp_len as usize]))
        } else {
            None
        }
    }
}

/// Creates or updates a local administrator account (LAPS) and ensures membership in
/// `BUILTIN\Administrators` (`S-1-5-32-544`).
#[cfg(windows)]
pub fn create_or_update_local_admin_account(username: &str, password: &str) -> bool {
    use core::ptr;
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetLocalGroupAddMembers, NetUserAdd, NetUserSetInfo, LOCALGROUP_MEMBERS_INFO_3,
        NERR_Success, NERR_UserExists, UF_DONT_EXPIRE_PASSWD, UF_SCRIPT, USER_INFO_1,
        USER_INFO_1003, USER_PRIV_USER,
    };

    use crate::path_util::to_wide_null;

    if username.is_empty() || password.is_empty() {
        return false;
    }
    let mut w_user = to_wide_null(username);
    let mut w_pass = to_wide_null(password);

    unsafe {
        let mut ui: USER_INFO_1 = core::mem::zeroed();
        ui.usri1_name = w_user.as_mut_ptr();
        ui.usri1_password = w_pass.as_mut_ptr();
        ui.usri1_priv = USER_PRIV_USER;
        ui.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;

        let mut parm_err = 0u32;
        let mut st = NetUserAdd(ptr::null(), 1, (&ui as *const USER_INFO_1).cast(), &mut parm_err);
        if st == NERR_UserExists {
            let pw_info = USER_INFO_1003 {
                usri1003_password: w_pass.as_mut_ptr(),
            };
            st = NetUserSetInfo(
                ptr::null(),
                w_user.as_ptr(),
                1003,
                (&pw_info as *const USER_INFO_1003).cast(),
                &mut parm_err,
            );
        }
        // Scrub wide password buffer before returning
        for ch in &mut w_pass {
            core::ptr::write_volatile(ch, 0);
        }
        if st != NERR_Success {
            return false;
        }

        let Some(grp_name) = lookup_win_admins_group_name() else {
            return false;
        };
        let w_grp = to_wide_null(&grp_name);
        let member = LOCALGROUP_MEMBERS_INFO_3 {
            lgrmi3_domainandname: w_user.as_mut_ptr(),
        };
        let add_st = NetLocalGroupAddMembers(
            ptr::null(),
            w_grp.as_ptr(),
            3,
            (&member as *const LOCALGROUP_MEMBERS_INFO_3).cast(),
            1,
        );
        // 1378 = ERROR_MEMBER_IN_ALIAS
        add_st == NERR_Success || add_st == 1378
    }
}

#[cfg(not(windows))]
pub fn create_or_update_local_admin_account(_username: &str, _password: &str) -> bool {
    false
}

/// Adds `username` to local `BUILTIN\Administrators`. Returns `Ok(was_already_admin)`.
#[cfg(windows)]
pub fn add_user_to_win_admins_group(username: &str) -> Result<bool, String> {
    use core::ptr;
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetLocalGroupAddMembers, LOCALGROUP_MEMBERS_INFO_3, NERR_Success,
    };

    use crate::path_util::to_wide_null;

    let grp = lookup_win_admins_group_name()
        .ok_or_else(|| "Failed looking up BUILTIN\\Administrators group".to_string())?;
    let w_grp = to_wide_null(&grp);
    let mut w_user = to_wide_null(username);
    unsafe {
        let member = LOCALGROUP_MEMBERS_INFO_3 {
            lgrmi3_domainandname: w_user.as_mut_ptr(),
        };
        let st = NetLocalGroupAddMembers(
            ptr::null(),
            w_grp.as_ptr(),
            3,
            (&member as *const LOCALGROUP_MEMBERS_INFO_3).cast(),
            1,
        );
        if st == NERR_Success {
            Ok(false)
        } else if st == 1378 {
            Ok(true)
        } else {
            Err(format!("NetLocalGroupAddMembers failed (err={st})"))
        }
    }
}

#[cfg(not(windows))]
pub fn add_user_to_win_admins_group(_username: &str) -> Result<bool, String> {
    Err("Windows NetLocalGroupAddMembers unavailable on host".to_string())
}

/// Removes `username` from local `BUILTIN\Administrators`.
#[cfg(windows)]
pub fn remove_user_from_win_admins_group(username: &str) -> Result<(), String> {
    use core::ptr;
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetLocalGroupDelMembers, LOCALGROUP_MEMBERS_INFO_3, NERR_Success,
    };

    use crate::path_util::to_wide_null;

    let grp = lookup_win_admins_group_name()
        .ok_or_else(|| "Failed looking up BUILTIN\\Administrators group".to_string())?;
    let w_grp = to_wide_null(&grp);
    let mut w_user = to_wide_null(username);
    unsafe {
        let member = LOCALGROUP_MEMBERS_INFO_3 {
            lgrmi3_domainandname: w_user.as_mut_ptr(),
        };
        let st = NetLocalGroupDelMembers(
            ptr::null(),
            w_grp.as_ptr(),
            3,
            (&member as *const LOCALGROUP_MEMBERS_INFO_3).cast(),
            1,
        );
        // 1377 = ERROR_MEMBER_NOT_IN_ALIAS
        if st == NERR_Success || st == 1377 {
            Ok(())
        } else {
            Err(format!("NetLocalGroupDelMembers failed (err={st})"))
        }
    }
}

#[cfg(not(windows))]
pub fn remove_user_from_win_admins_group(_username: &str) -> Result<(), String> {
    Err("Windows NetLocalGroupDelMembers unavailable on host".to_string())
}

/// Launches `tray_exe` de-elevated inside the active interactive console user session.
#[cfg(windows)]
pub fn launch_tray_in_user_session(tray_exe: &Path, work_dir: &Path) -> bool {
    use core::ffi::c_void;
    use core::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityIdentification, TokenPrimary, TOKEN_ALL_ACCESS,
    };
    use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSGetActiveConsoleSessionId, WTSQueryUserToken,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    use crate::path_util::to_wide_null;

    unsafe {
        let sess_id = WTSGetActiveConsoleSessionId();
        if sess_id == 0xFFFF_FFFF || sess_id == 0 {
            return false;
        }
        let mut h_user_tok: HANDLE = ptr::null_mut();
        if WTSQueryUserToken(sess_id, &mut h_user_tok) == 0 || h_user_tok.is_null() {
            return false;
        }
        let mut h_dup: HANDLE = ptr::null_mut();
        let dup_ok = DuplicateTokenEx(
            h_user_tok,
            TOKEN_ALL_ACCESS,
            ptr::null(),
            SecurityIdentification,
            TokenPrimary,
            &mut h_dup,
        ) != 0;
        CloseHandle(h_user_tok);
        if !dup_ok || h_dup.is_null() {
            return false;
        }

        let mut env_block: *mut c_void = ptr::null_mut();
        let has_env = CreateEnvironmentBlock(&mut env_block, h_dup, 0) != 0;

        let mut w_desk = to_wide_null(r"winsta0\default");
        let w_exe = to_wide_null(&tray_exe.to_string_lossy());
        let mut w_cmd = to_wide_null(&format!("\"{}\"", tray_exe.display()));
        let w_cwd = to_wide_null(&work_dir.to_string_lossy());

        let mut si: STARTUPINFOW = core::mem::zeroed();
        si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = w_desk.as_mut_ptr();
        let mut pi: PROCESS_INFORMATION = core::mem::zeroed();

        let flags = CREATE_NO_WINDOW | if has_env { CREATE_UNICODE_ENVIRONMENT } else { 0 };
        let ok = CreateProcessAsUserW(
            h_dup,
            w_exe.as_ptr(),
            w_cmd.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            flags,
            if has_env { env_block } else { ptr::null() },
            w_cwd.as_ptr(),
            &si,
            &mut pi,
        ) != 0;

        if ok {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if has_env && !env_block.is_null() {
            DestroyEnvironmentBlock(env_block);
        }
        CloseHandle(h_dup);
        ok
    }
}

#[cfg(not(windows))]
pub fn launch_tray_in_user_session(_tray_exe: &Path, _work_dir: &Path) -> bool {
    false
}
