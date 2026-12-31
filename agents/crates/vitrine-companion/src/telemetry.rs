//! Windows telemetry sampling (CPU, RAM, disk, uptime, active session & lock state,
//! Defender/BitLocker/reboot-pending) and deep hardware/software inventory collection.

use serde_json::json;
use vitrine_core::protocol::{
    CheckinPayload, InstalledSoftwareEntry, VideoCodecEntry, PROTOCOL_VERSION,
};
use vitrine_win_common::sysinfo::{
    collect_windows_form_factor, get_hostname, get_primary_ipv4_and_mac,
    get_windows_version_caption, logical_cpu_cores, read_cpu_registry_info, read_smbios_info,
    reg_read_hklm_dword, reg_read_hklm_string,
};

/// Stateful telemetry sampler tracking previous CPU kernel/user/idle ticks for accurate delta %.
#[derive(Default)]
pub struct WindowsTelemetrySampler {
    #[cfg_attr(not(windows), allow(dead_code))]
    prev_idle: u64,
    #[cfg_attr(not(windows), allow(dead_code))]
    prev_kernel: u64,
    #[cfg_attr(not(windows), allow(dead_code))]
    prev_user: u64,
}

impl WindowsTelemetrySampler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Collects a full `CheckinPayload`, optionally including deep inventory
    /// (installed software, SMBIOS hardware details, volumes, reboot reasons).
    pub fn sample(
        &mut self,
        device_id: &str,
        include_deep_inventory: bool,
        encoders: &[VideoCodecEntry],
        decoders: &[VideoCodecEntry],
        ota_status: Option<String>,
        ota_rollback_reason: Option<String>,
    ) -> CheckinPayload {
        let cpu_usage = self.sample_cpu_percent();
        let (ram_total_gb, ram_used_gb, ram_usage) = sample_memory_gb();
        let (disk_total_gb, disk_free_gb, disk_usage) = sample_system_disk_gb();
        let (ip_address, mac_address) = get_primary_ipv4_and_mac();
        let (logged_in_user, screen_locked, at_login_screen) = sample_session_lock_state();
        let (reboot_required, reboot_reasons) = check_reboot_pending();
        let av_status = sample_defender_status();
        let bitlocker_status = sample_bitlocker_status();
        let smbios = read_smbios_info();

        let mut payload = CheckinPayload {
            device_id: Some(device_id.to_string()),
            hostname: Some(get_hostname()),
            os_type: Some("windows".to_string()),
            os_version: Some(get_windows_version_caption()),
            os_build: reg_read_hklm_string(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "CurrentBuild",
            ),
            mac_address: (!mac_address.is_empty()).then_some(mac_address),
            serial_number: (!smbios.serial_number.is_empty()).then_some(smbios.serial_number.clone()),
            cpu_usage: Some(cpu_usage),
            ram_used_gb: Some(ram_used_gb),
            ram_usage: Some(ram_usage),
            ram_total_gb: Some(ram_total_gb),
            disk_free_gb: Some(disk_free_gb),
            disk_usage: Some(disk_usage),
            disk_total_gb: Some(disk_total_gb),
            av_status: Some(av_status),
            bitlocker_status: Some(bitlocker_status),
            logged_in_user: (!logged_in_user.is_empty()).then_some(logged_in_user),
            screen_locked: Some(screen_locked),
            at_login_screen: Some(at_login_screen),
            is_elevated: Some(vitrine_win_common::security::is_win_process_elevated()),
            uac_enabled: Some(
                reg_read_hklm_dword(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                    "EnableLUA",
                )
                .unwrap_or(1)
                    != 0,
            ),
            reboot_required: Some(reboot_required),
            reboot_pending: Some(reboot_required),
            reboot_reasons: (!reboot_reasons.is_empty()).then_some(reboot_reasons),
            uptime_seconds: Some(sample_uptime_seconds()),
            video_encoders: Some(encoders.to_vec()),
            video_decoders: Some(decoders.to_vec()),
            companion_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            protocol_version: Some(PROTOCOL_VERSION),
            ota_status,
            ota_rollback_reason,
            agent_variant: Some("windows-native".to_string()),
            ip_address: (!ip_address.is_empty()).then_some(ip_address),
            ..CheckinPayload::default()
        };

        if include_deep_inventory {
            let ff = collect_windows_form_factor(&smbios);
            let (cpu_model, cpu_mhz) = read_cpu_registry_info();
            payload.hardware_details = Some(json!({
                "system": {
                    "manufacturer": smbios.manufacturer,
                    "model": smbios.model,
                    "serialNumber": smbios.serial_number,
                    "biosVersion": smbios.bios_version,
                    "chassisType": ff.chassis_type,
                    "chassisLabel": ff.chassis_label,
                    "hasBattery": ff.has_battery,
                    "isVirtualMachine": ff.is_virtual_machine,
                    "hypervisorVendor": ff.hypervisor_vendor,
                    "osProductType": ff.os_product_type,
                    "inferredRole": ff.inferred_role,
                },
                "cpu": {
                    "model": cpu_model,
                    "mhz": cpu_mhz,
                    "cores": logical_cpu_cores(),
                },
            }));
            payload.installed_software = Some(collect_installed_software());
        }

        payload
    }

    #[cfg(windows)]
    fn sample_cpu_percent(&mut self) -> f64 {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetSystemTimes;

        let to_u64 = |ft: FILETIME| -> u64 {
            ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
        };
        let mut idle: FILETIME = unsafe { core::mem::zeroed() };
        let mut kernel: FILETIME = unsafe { core::mem::zeroed() };
        let mut user: FILETIME = unsafe { core::mem::zeroed() };
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return 0.0;
        }
        let i = to_u64(idle);
        let k = to_u64(kernel);
        let u = to_u64(user);
        let pct = compute_cpu_delta_pct(self.prev_idle, self.prev_kernel, self.prev_user, i, k, u);
        self.prev_idle = i;
        self.prev_kernel = k;
        self.prev_user = u;
        pct
    }

    #[cfg(not(windows))]
    fn sample_cpu_percent(&mut self) -> f64 {
        0.0
    }
}

/// Pure CPU utilization calculation from `GetSystemTimes` 100ns tick deltas.
#[must_use]
pub fn compute_cpu_delta_pct(
    prev_idle: u64,
    prev_kernel: u64,
    prev_user: u64,
    idle: u64,
    kernel: u64,
    user: u64,
) -> f64 {
    if prev_kernel == 0 && prev_user == 0 {
        return 0.0;
    }
    let d_idle = idle.saturating_sub(prev_idle);
    let d_sys = kernel
        .saturating_sub(prev_kernel)
        .saturating_add(user.saturating_sub(prev_user));
    if d_sys == 0 {
        return 0.0;
    }
    let busy = d_sys.saturating_sub(d_idle);
    ((busy as f64 / d_sys as f64) * 100.0).clamp(0.0, 100.0)
}

#[cfg(windows)]
fn sample_memory_gb() -> (f64, f64, f64) {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut mem: MEMORYSTATUSEX = unsafe { core::mem::zeroed() };
    mem.dwLength = core::mem::size_of::<MEMORYSTATUSEX>() as u32;
    if unsafe { GlobalMemoryStatusEx(&mut mem) } == 0 {
        return (0.0, 0.0, 0.0);
    }
    let total_gb = mem.ullTotalPhys as f64 / (1024.0 * 1024.0 * 1024.0);
    let avail_gb = mem.ullAvailPhys as f64 / (1024.0 * 1024.0 * 1024.0);
    let used_gb = (total_gb - avail_gb).max(0.0);
    (total_gb, used_gb, f64::from(mem.dwMemoryLoad))
}

#[cfg(not(windows))]
fn sample_memory_gb() -> (f64, f64, f64) {
    (0.0, 0.0, 0.0)
}

#[cfg(windows)]
fn sample_system_disk_gb() -> (f64, f64, f64) {
    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let root = to_wide_null(r"C:\");
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    if unsafe {
        GetDiskFreeSpaceExW(
            root.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    } == 0
        || total == 0
    {
        return (0.0, 0.0, 0.0);
    }
    let total_gb = total as f64 / (1024.0 * 1024.0 * 1024.0);
    let free_gb = total_free as f64 / (1024.0 * 1024.0 * 1024.0);
    let pct = (((total - total_free) as f64 / total as f64) * 100.0).clamp(0.0, 100.0);
    (total_gb, free_gb, pct)
}

#[cfg(not(windows))]
fn sample_system_disk_gb() -> (f64, f64, f64) {
    (0.0, 0.0, 0.0)
}

#[cfg(windows)]
fn sample_uptime_seconds() -> u64 {
    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() / 1000 }
}

#[cfg(not(windows))]
fn sample_uptime_seconds() -> u64 {
    0
}

#[cfg(windows)]
fn sample_session_lock_state() -> (String, bool, bool) {
    use core::ptr;
    use vitrine_win_common::path_util::from_wide_slice;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
        WTS_CURRENT_SERVER_HANDLE,
    };

    unsafe {
        let sess_id = WTSGetActiveConsoleSessionId();
        if sess_id == 0xFFFF_FFFF {
            return (String::new(), true, true);
        }
        let mut p_buf: *mut u16 = ptr::null_mut();
        let mut bytes: u32 = 0;
        let user = if WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            sess_id,
            WTSUserName,
            &mut p_buf,
            &mut bytes,
        ) != 0
            && !p_buf.is_null()
        {
            let slice = core::slice::from_raw_parts(p_buf, (bytes as usize) / 2);
            let s = from_wide_slice(slice);
            WTSFreeMemory(p_buf.cast());
            s
        } else {
            String::new()
        };
        let at_login = user.is_empty();
        (user, at_login, at_login)
    }
}

#[cfg(not(windows))]
fn sample_session_lock_state() -> (String, bool, bool) {
    (String::new(), false, false)
}

fn check_reboot_pending() -> (bool, Vec<String>) {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut reasons = Vec::new();
    #[cfg(windows)]
    {
        if reg_key_exists_hklm(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        ) {
            reasons.push("CBS RebootPending".to_string());
        }
        if reg_key_exists_hklm(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        ) {
            reasons.push("Windows Update RebootRequired".to_string());
        }
        if reg_read_hklm_string(
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            "PendingFileRenameOperations",
        )
        .is_some()
        {
            reasons.push("PendingFileRenameOperations".to_string());
        }
    }
    (!reasons.is_empty(), reasons)
}

#[cfg(windows)]
fn reg_key_exists_hklm(subkey: &str) -> bool {
    use core::ptr;
    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    let w_sub = to_wide_null(subkey);
    unsafe {
        let mut h: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, w_sub.as_ptr(), 0, KEY_READ, &mut h) == ERROR_SUCCESS {
            RegCloseKey(h);
            true
        } else {
            false
        }
    }
}

fn sample_defender_status() -> String {
    let disabled = reg_read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    );
    match disabled {
        Some(0) => "Windows Defender (Active)".to_string(),
        Some(_) => "Windows Defender (Disabled)".to_string(),
        None => "Unknown".to_string(),
    }
}

fn sample_bitlocker_status() -> String {
    if reg_read_hklm_dword(r"SOFTWARE\Policies\Microsoft\FVE", "EnableBDEWithNoTPM").is_some() {
        "Configured".to_string()
    } else {
        "Unknown".to_string()
    }
}

/// Enumerates installed software from HKLM Uninstall registry hives (64-bit & WOW6432Node).
#[cfg(windows)]
pub fn collect_installed_software() -> Vec<InstalledSoftwareEntry> {
    use core::ptr;
    use vitrine_win_common::path_util::{from_wide_slice, to_wide_null};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_SZ,
    };

    let mut out = Vec::new();
    let hives = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ];

    unsafe {
        let read_sz = |h_sub: HKEY, val_name: &str| -> Option<String> {
            let wv = to_wide_null(val_name);
            let mut rtype = 0u32;
            let mut buf = [0u16; 512];
            let mut blen = (buf.len() * 2) as u32;
            if RegQueryValueExW(
                h_sub,
                wv.as_ptr(),
                ptr::null(),
                &mut rtype,
                buf.as_mut_ptr().cast(),
                &mut blen,
            ) == ERROR_SUCCESS
                && (rtype == REG_SZ || rtype == 2)
            {
                let s = from_wide_slice(&buf[..(blen as usize / 2).min(buf.len())])
                    .trim()
                    .to_string();
                (!s.is_empty()).then_some(s)
            } else {
                None
            }
        };

        for hive in hives {
            let w_hive = to_wide_null(hive);
            let mut h_root: HKEY = ptr::null_mut();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w_hive.as_ptr(),
                0,
                KEY_READ,
                &mut h_root,
            ) != ERROR_SUCCESS
            {
                continue;
            }
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 256];
                let mut name_len = name_buf.len() as u32;
                if RegEnumKeyExW(
                    h_root,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                ) != ERROR_SUCCESS
                {
                    break;
                }
                idx += 1;
                let mut h_sub: HKEY = ptr::null_mut();
                if RegOpenKeyExW(h_root, name_buf.as_ptr(), 0, KEY_READ, &mut h_sub)
                    != ERROR_SUCCESS
                {
                    continue;
                }
                if let Some(display_name) = read_sz(h_sub, "DisplayName") {
                    let version = read_sz(h_sub, "DisplayVersion").unwrap_or_default();
                    let publisher = read_sz(h_sub, "Publisher");
                    let uninstall = read_sz(h_sub, "UninstallString");
                    let quiet = read_sz(h_sub, "QuietUninstallString");
                    let silent_ok = quiet.is_some();
                    out.push(InstalledSoftwareEntry {
                        name: display_name,
                        version,
                        publisher,
                        package_manager: Some("windows-registry".to_string()),
                        uninstall_command: uninstall,
                        quiet_uninstall_string: quiet,
                        silent_uninstall_supported: Some(silent_ok),
                        available_version: None,
                        update_provider: None,
                        auto_patchable: None,
                        winget_id: None,
                        source_name: None,
                        source_version: None,
                    });
                }
                RegCloseKey(h_sub);
                if out.len() >= 1000 {
                    break;
                }
            }
            RegCloseKey(h_root);
        }
    }
    out
}

#[cfg(not(windows))]
pub fn collect_installed_software() -> Vec<InstalledSoftwareEntry> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_delta_calculation_handles_initial_and_busy_ticks() {
        assert_eq!(compute_cpu_delta_pct(0, 0, 0, 100, 200, 50), 0.0);
        // Delta sys = 1000, delta idle = 250 -> 75% busy
        let pct = compute_cpu_delta_pct(100, 200, 100, 350, 900, 400);
        assert!((pct - 75.0).abs() < 0.01);
    }
}
