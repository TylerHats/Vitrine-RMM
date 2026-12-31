//! Windows SMBIOS parsing, form-factor classification, hostname, OS version,
//! CPU registry info, and primary IPv4/MAC discovery.
//! Pure parsing & classification logic is unit-testable on Linux.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SmbiosInfo {
    pub manufacturer: String,
    pub model: String,
    pub serial_number: String,
    pub bios_version: String,
    pub chassis_type: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WindowsFormFactor {
    pub chassis_type: u8,
    pub chassis_label: String,
    pub has_battery: bool,
    pub is_virtual_machine: bool,
    pub is_hypervisor_host: bool,
    pub hypervisor_vendor: String,
    pub os_product_type: String,
    pub inferred_role: String,
}

/// Resolves SMBIOS / JEDEC JEP106 memory manufacturer codes and DIMM part numbers
/// into human-readable vendor names (e.g. `"80CE"` or `"M393..."` -> `"Samsung"`).
#[must_use]
pub fn resolve_ram_manufacturer(raw_mfg: &str, raw_part: &str, smbios_mfg_id: u16) -> String {
    fn lookup_hex(hex4: &str) -> Option<&'static str> {
        match hex4 {
            "00CE" | "80CE" | "04CE" => Some("Samsung"),
            "00AD" | "80AD" => Some("SK Hynix"),
            "002C" | "802C" | "01BA" | "81BA" => Some("Micron"),
            "059B" | "859B" | "0B9B" | "8B9B" => Some("Crucial"),
            "0198" | "8198" | "0763" | "8763" => Some("Kingston"),
            "029E" | "829E" => Some("Corsair"),
            "04CD" | "84CD" | "0420" | "8420" => Some("G.Skill"),
            "04CB" | "84CB" | "0132" | "8132" => Some("ADATA"),
            "030B" | "830B" | "000B" | "800B" => Some("Nanya"),
            "02FE" | "82FE" => Some("Elpida"),
            "04EF" | "84EF" => Some("TeamGroup"),
            "0502" | "8502" => Some("Patriot"),
            "014F" | "814F" => Some("Transcend"),
            "00C1" | "80C1" => Some("Infineon"),
            "0098" | "8098" => Some("Toshiba"),
            "017A" | "817A" => Some("Apacer"),
            "0634" | "8634" => Some("Mushkin"),
            "0443" | "8443" => Some("Ramaxel"),
            "0194" | "8194" | "0707" | "8707" => Some("Smart Modular"),
            "00B5" | "80B5" => Some("SpecTek"),
            "06F1" | "86F1" => Some("Innodisk"),
            "02BA" | "82BA" | "0551" | "8551" => Some("Qimonda"),
            _ => None,
        }
    }

    let mfg = raw_mfg.trim();
    let mlow = mfg.to_ascii_lowercase();
    let is_unknown = matches!(
        mlow.as_str(),
        "" | "unknown"
            | "undefined"
            | "not specified"
            | "to be filled by o.e.m."
            | "default string"
            | "none"
            | "n/a"
            | "0"
            | "0000"
            | "0x0000"
            | "ffff"
            | "0xffff"
            | "manufacturer0"
            | "manufacturer1"
            | "manufacturer2"
            | "manufacturer3"
            | "manufacturer"
    );
    if !is_unknown {
        let up = mfg.to_ascii_uppercase();
        let hx = up.strip_prefix("0X").unwrap_or(&up);
        if hx.len() == 4 {
            if let Some(name) = lookup_hex(hx) {
                return name.to_string();
            }
        }
        return mfg.to_string();
    }
    if smbios_mfg_id != 0 && smbios_mfg_id != 0xFFFF {
        let swapped = format!(
            "{:02X}{:02X}",
            smbios_mfg_id & 0xFF,
            (smbios_mfg_id >> 8) & 0xFF
        );
        if let Some(name) = lookup_hex(&swapped) {
            return name.to_string();
        }
        let direct = format!("{smbios_mfg_id:04X}");
        if let Some(name) = lookup_hex(&direct) {
            return name.to_string();
        }
    }
    let part = raw_part.trim().to_ascii_uppercase();
    const PART_PREFIXES: &[(&str, &str)] = &[
        ("M393", "Samsung"), ("M378", "Samsung"), ("M471", "Samsung"),
        ("M323", "Samsung"), ("M324", "Samsung"), ("M391", "Samsung"),
        ("HMAA", "SK Hynix"), ("HMCG", "SK Hynix"), ("HMA", "SK Hynix"),
        ("HMC", "SK Hynix"), ("HMT", "SK Hynix"),
        ("MTA", "Micron"), ("MTC", "Micron"), ("MT18", "Micron"),
        ("MT36", "Micron"), ("MT16", "Micron"), ("MT8", "Micron"),
        ("CP2K", "Crucial"), ("BLS", "Crucial"), ("BLT", "Crucial"),
        ("CT", "Crucial"), ("BL", "Crucial"),
        ("KVR", "Kingston"), ("KHX", "Kingston"), ("KSM", "Kingston"),
        ("KTD", "Kingston"), ("KTH", "Kingston"), ("KCP", "Kingston"),
        ("KF", "Kingston"), ("CBD", "Kingston"),
        ("CMK", "Corsair"), ("CMW", "Corsair"), ("CMH", "Corsair"),
        ("CMT", "Corsair"), ("CMS", "Corsair"), ("CMV", "Corsair"), ("CMP", "Corsair"),
        ("F3-", "G.Skill"), ("F4-", "G.Skill"), ("F5-", "G.Skill"),
        ("AD4", "ADATA"), ("AD5", "ADATA"), ("AX4", "ADATA"), ("AX5", "ADATA"),
        ("FF3D", "TeamGroup"), ("FF4D", "TeamGroup"), ("TED", "TeamGroup"),
        ("TLZ", "TeamGroup"), ("TPD", "TeamGroup"), ("TF", "TeamGroup"),
        ("PSD", "Patriot"), ("PVS", "Patriot"), ("PVB", "Patriot"), ("PV", "Patriot"),
        ("NMUD", "Nanya"), ("NT", "Nanya"), ("TS", "Transcend"), ("JM", "Transcend"),
        ("SQR", "Advantech"), ("SNP", "Dell"),
    ];
    for &(pfx, brand) in PART_PREFIXES {
        if part.starts_with(pfx) {
            return brand.to_string();
        }
    }
    "Unknown".to_string()
}

/// Cleans SMBIOS placeholder strings (`"To Be Filled By O.E.M."`, `"Default string"`, etc.).
#[must_use]
pub fn clean_smbios_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let low = trimmed.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "to be filled by o.e.m."
            | "default string"
            | "system manufacturer"
            | "system product name"
            | "system serial number"
            | "none"
            | "n/a"
            | "not specified"
            | "0"
    ) {
        return String::new();
    }
    trimmed.to_string()
}

/// Maps an SMBIOS chassis type code (Table 3) to a human-readable label.
#[must_use]
pub fn get_smbios_chassis_label(chassis_type: u8) -> &'static str {
    match chassis_type {
        3 => "Desktop",
        4 => "Low Profile Desktop",
        5 => "Pizza Box",
        6 => "Mini Tower",
        7 => "Tower",
        8 => "Portable",
        9 => "Laptop",
        10 => "Notebook",
        11 => "Hand Held",
        13 => "All in One",
        14 => "Sub Notebook",
        15 => "Space-Saving",
        17 => "Main Server Chassis",
        23 => "Rack Mount Chassis",
        25 => "Multi-system Chassis",
        28 => "Blade",
        29 => "Blade Enclosure",
        30 => "Tablet",
        31 => "Convertible",
        32 => "Detachable",
        35 => "Mini PC",
        _ => "Unknown",
    }
}

/// Parses raw SMBIOS firmware table bytes (as returned by `GetSystemFirmwareTable('RSMB', 0)`).
#[must_use]
pub fn parse_raw_smbios_table(raw: &[u8]) -> SmbiosInfo {
    let mut info = SmbiosInfo::default();
    if raw.len() < 8 {
        return info;
    }
    let table_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let end = (8 + table_len).min(raw.len());
    let mut pos = 8usize;

    while pos + 4 <= end {
        let stype = raw[pos];
        let slen = raw[pos + 1] as usize;
        if slen < 4 || pos + slen > end {
            break;
        }
        let body = &raw[pos..pos + slen];
        let mut s_pos = pos + slen;
        let mut strings: Vec<String> = Vec::new();
        while s_pos < end {
            if raw[s_pos] == 0 {
                if s_pos + 1 < end && raw[s_pos + 1] == 0 {
                    s_pos += 2;
                } else {
                    s_pos += 1;
                }
                break;
            }
            let start = s_pos;
            while s_pos < end && raw[s_pos] != 0 {
                s_pos += 1;
            }
            let s = String::from_utf8_lossy(&raw[start..s_pos]).into_owned();
            strings.push(s);
            if s_pos < end {
                s_pos += 1;
            }
            if s_pos < end && raw[s_pos] == 0 {
                s_pos += 1;
                break;
            }
        }

        let get_str = |idx1: u8| -> String {
            if idx1 == 0 {
                return String::new();
            }
            strings
                .get((idx1 - 1) as usize)
                .map(|s| clean_smbios_string(s))
                .unwrap_or_default()
        };

        match stype {
            0 if slen >= 6 => {
                // BIOS Information
                if info.bios_version.is_empty() {
                    info.bios_version = get_str(body[5]);
                }
            }
            1 if slen >= 8 => {
                // System Information
                if info.manufacturer.is_empty() {
                    info.manufacturer = get_str(body[4]);
                }
                if info.model.is_empty() {
                    info.model = get_str(body[5]);
                }
                if info.serial_number.is_empty() {
                    info.serial_number = get_str(body[7]);
                }
            }
            3 if slen >= 6 => {
                // System Enclosure / Chassis
                if info.chassis_type == 0 {
                    info.chassis_type = body[5] & 0x7F;
                }
            }
            127 => break,
            _ => {}
        }

        pos = s_pos;
    }

    info
}

/// Classifies form factor and inferred device role (`laptop`, `server`, `vm`, `workstation`)
/// from SMBIOS metadata + OS product type + battery indicator.
#[must_use]
pub fn classify_windows_form_factor(
    smbios: &SmbiosInfo,
    has_battery: bool,
    is_server_os: bool,
) -> WindowsFormFactor {
    let mfg_low = smbios.manufacturer.to_ascii_lowercase();
    let model_low = smbios.model.to_ascii_lowercase();
    let combined = format!("{mfg_low} {model_low}");

    let (is_vm, hv_vendor) = if combined.contains("vmware") {
        (true, "VMware")
    } else if combined.contains("qemu") || combined.contains("kvm") {
        (true, "QEMU/KVM")
    } else if combined.contains("virtualbox") || combined.contains("innotek") {
        (true, "VirtualBox")
    } else if combined.contains("virtual machine") && combined.contains("microsoft") {
        (true, "Hyper-V")
    } else if combined.contains("xen") {
        (true, "Xen")
    } else if combined.contains("parallels") {
        (true, "Parallels")
    } else {
        (false, "")
    };

    let is_laptop_chassis = matches!(smbios.chassis_type, 8 | 9 | 10 | 11 | 14 | 30 | 31 | 32);
    let is_server_chassis = matches!(smbios.chassis_type, 17 | 23 | 25 | 28 | 29);

    let inferred_role = if is_server_os || is_server_chassis {
        "server"
    } else if is_vm {
        "vm"
    } else if is_laptop_chassis || has_battery {
        "laptop"
    } else {
        "workstation"
    };

    WindowsFormFactor {
        chassis_type: smbios.chassis_type,
        chassis_label: get_smbios_chassis_label(smbios.chassis_type).to_string(),
        has_battery,
        is_virtual_machine: is_vm,
        is_hypervisor_host: false,
        hypervisor_vendor: hv_vendor.to_string(),
        os_product_type: if is_server_os {
            "Server".to_string()
        } else {
            "Workstation".to_string()
        },
        inferred_role: inferred_role.to_string(),
    }
}

/// Reads SMBIOS firmware tables natively on Windows.
#[cfg(windows)]
#[must_use]
pub fn read_smbios_info() -> SmbiosInfo {
    use core::ptr;
    use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;

    // 'RSMB' big-endian signature = 0x52534D42
    const RSMB_SIG: u32 = 0x5253_4D42;
    unsafe {
        let needed = GetSystemFirmwareTable(RSMB_SIG, 0, ptr::null_mut(), 0);
        if !(8..=4 * 1024 * 1024).contains(&needed) {
            return SmbiosInfo::default();
        }
        let mut buf = vec![0u8; needed as usize];
        let got = GetSystemFirmwareTable(RSMB_SIG, 0, buf.as_mut_ptr().cast(), needed);
        if got < 8 {
            return SmbiosInfo::default();
        }
        parse_raw_smbios_table(&buf[..got as usize])
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn read_smbios_info() -> SmbiosInfo {
    SmbiosInfo::default()
}

/// Returns the computer hostname.
#[cfg(windows)]
#[must_use]
pub fn get_hostname() -> String {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, GetComputerNameExW,
    };

    use crate::path_util::from_wide_slice;

    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) != 0 };
    if ok && len > 0 {
        from_wide_slice(&buf[..len as usize])
    } else {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "windows-host".to_string())
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn get_hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "host".to_string())
}

/// Reads Windows version caption from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
#[cfg(windows)]
#[must_use]
pub fn get_windows_version_caption() -> String {
    let product = reg_read_hklm_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    )
    .unwrap_or_else(|| "Windows".to_string());
    let build = reg_read_hklm_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuild",
    )
    .unwrap_or_default();
    let display_ver = reg_read_hklm_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "DisplayVersion",
    )
    .unwrap_or_default();

    // Windows 11 reports build >= 22000 while ProductName may still say "Windows 10"
    let adjusted_product = if build.parse::<u32>().unwrap_or(0) >= 22_000
        && product.contains("Windows 10")
    {
        product.replace("Windows 10", "Windows 11")
    } else {
        product
    };

    match (display_ver.is_empty(), build.is_empty()) {
        (false, false) => format!("{adjusted_product} {display_ver} (Build {build})"),
        (true, false) => format!("{adjusted_product} (Build {build})"),
        _ => adjusted_product,
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn get_windows_version_caption() -> String {
    "Windows".to_string()
}

/// Reads a string value from `HKLM\<subkey>\<value_name>`.
#[cfg(windows)]
#[must_use]
pub fn reg_read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    use core::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    use crate::path_util::{from_wide_slice, to_wide_null};

    let w_sub = to_wide_null(subkey);
    let w_val = to_wide_null(value_name);
    unsafe {
        let mut h_key: HKEY = ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w_sub.as_ptr(),
            0,
            KEY_READ,
            &mut h_key,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut reg_type = 0u32;
        let mut buf = [0u16; 512];
        let mut byte_len = (buf.len() * 2) as u32;
        let res = RegQueryValueExW(
            h_key,
            w_val.as_ptr(),
            ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut byte_len,
        );
        RegCloseKey(h_key);
        if res == ERROR_SUCCESS && (reg_type == REG_SZ || reg_type == 2 /* REG_EXPAND_SZ */) {
            let chars = (byte_len as usize) / 2;
            Some(from_wide_slice(&buf[..chars.min(buf.len())]).trim().to_string())
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn reg_read_hklm_string(_subkey: &str, _value_name: &str) -> Option<String> {
    None
}

/// Reads a DWORD value from `HKLM\<subkey>\<value_name>`.
#[cfg(windows)]
#[must_use]
pub fn reg_read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use core::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    };

    use crate::path_util::to_wide_null;

    let w_sub = to_wide_null(subkey);
    let w_val = to_wide_null(value_name);
    unsafe {
        let mut h_key: HKEY = ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w_sub.as_ptr(),
            0,
            KEY_READ,
            &mut h_key,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut reg_type = 0u32;
        let mut val = 0u32;
        let mut byte_len = 4u32;
        let res = RegQueryValueExW(
            h_key,
            w_val.as_ptr(),
            ptr::null(),
            &mut reg_type,
            (&mut val as *mut u32).cast(),
            &mut byte_len,
        );
        RegCloseKey(h_key);
        if res == ERROR_SUCCESS && reg_type == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn reg_read_hklm_dword(_subkey: &str, _value_name: &str) -> Option<u32> {
    None
}

/// Reads CPU model and clock speed (MHz) from `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`.
#[must_use]
pub fn read_cpu_registry_info() -> (String, u32) {
    let model = reg_read_hklm_string(
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    )
    .unwrap_or_default();
    let mhz = reg_read_hklm_dword(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "~MHz")
        .unwrap_or(0);
    (model, mhz)
}

/// Returns the number of logical CPU cores.
#[must_use]
pub fn logical_cpu_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
}

/// Collects Windows form factor combining SMBIOS, OS product type, and battery presence.
#[must_use]
pub fn collect_windows_form_factor(smbios: &SmbiosInfo) -> WindowsFormFactor {
    #[cfg(windows)]
    let (has_battery, is_server) = {
        use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        let mut sps: SYSTEM_POWER_STATUS = unsafe { core::mem::zeroed() };
        let has_bat = unsafe { GetSystemPowerStatus(&mut sps) != 0 } && (sps.BatteryFlag & 128) == 0 && sps.BatteryFlag != 255;
        let prod = reg_read_hklm_string(
            r"SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
        )
        .unwrap_or_default();
        let srv = prod.eq_ignore_ascii_case("ServerNT") || prod.eq_ignore_ascii_case("LanmanNT");
        (has_bat, srv)
    };
    #[cfg(not(windows))]
    let (has_battery, is_server) = (false, false);

    classify_windows_form_factor(smbios, has_battery, is_server)
}

/// Discovers primary non-loopback IPv4 address and MAC address on Windows via `GetAdaptersAddresses`.
#[cfg(windows)]
#[must_use]
pub fn get_primary_ipv4_and_mac() -> (String, String) {
    use core::ptr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    const IF_OPER_STATUS_UP: i32 = 1;

    unsafe {
        let mut buf_len = 16_384u32;
        let mut buf = vec![0u8; buf_len as usize];
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut ret = GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut buf_len,
        );
        if ret == 111 /* ERROR_BUFFER_OVERFLOW */ {
            buf.resize(buf_len as usize, 0);
            ret = GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut buf_len,
            );
        }
        if ret != 0 {
            return (String::new(), String::new());
        }

        let mut best_ip = String::new();
        let mut best_mac = String::new();
        let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cur.is_null() {
            let a = &*cur;
            if a.OperStatus == IF_OPER_STATUS_UP && a.IfType != 24 /* IF_TYPE_SOFTWARE_LOOPBACK */ {
                let mut unicast = a.FirstUnicastAddress;
                while !unicast.is_null() {
                    let ua = &*unicast;
                    if !ua.Address.lpSockaddr.is_null()
                        && (*ua.Address.lpSockaddr).sa_family == AF_INET
                    {
                        let sin = &*(ua.Address.lpSockaddr.cast::<SOCKADDR_IN>());
                        let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        if bytes[0] != 127 && !(bytes[0] == 169 && bytes[1] == 254) {
                            best_ip = format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
                            if a.PhysicalAddressLength == 6 {
                                best_mac = format!(
                                    "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                                    a.PhysicalAddress[0],
                                    a.PhysicalAddress[1],
                                    a.PhysicalAddress[2],
                                    a.PhysicalAddress[3],
                                    a.PhysicalAddress[4],
                                    a.PhysicalAddress[5]
                                );
                            }
                            return (best_ip, best_mac);
                        }
                    }
                    unicast = ua.Next;
                }
            }
            cur = a.Next;
        }
        (best_ip, best_mac)
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn get_primary_ipv4_and_mac() -> (String, String) {
    (String::new(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_smbios_table_and_classifies_form_factor() {
        // Construct minimal raw SMBIOS blob: 8-byte header + Type 1 + Type 3 + Type 127
        let mut table = Vec::new();
        // Type 1 (System Info), len 8: mfg=1, product=2, ver=0, serial=3
        table.extend_from_slice(&[1, 8, 0, 0, 1, 2, 0, 3]);
        table.extend_from_slice(b"Dell Inc.\0Latitude 7440\0SN123456\0\0");
        // Type 3 (Chassis), len 6: chassis_type=10 (Notebook)
        table.extend_from_slice(&[3, 6, 0, 0, 0, 10]);
        table.extend_from_slice(&[0, 0]);
        // Type 127 (End)
        table.extend_from_slice(&[127, 4, 0, 0, 0, 0]);

        let mut blob = vec![0u8; 8];
        blob[4..8].copy_from_slice(&(table.len() as u32).to_le_bytes());
        blob.extend_from_slice(&table);

        let info = parse_raw_smbios_table(&blob);
        assert_eq!(info.manufacturer, "Dell Inc.");
        assert_eq!(info.model, "Latitude 7440");
        assert_eq!(info.serial_number, "SN123456");
        assert_eq!(info.chassis_type, 10);

        let ff = classify_windows_form_factor(&info, true, false);
        assert_eq!(ff.chassis_label, "Notebook");
        assert_eq!(ff.inferred_role, "laptop");
        assert!(!ff.is_virtual_machine);

        let vm_info = SmbiosInfo {
            manufacturer: "VMware, Inc.".into(),
            model: "VMware Virtual Platform".into(),
            serial_number: "VM-1".into(),
            bios_version: "6.0".into(),
            chassis_type: 1,
        };
        let vm_ff = classify_windows_form_factor(&vm_info, false, false);
        assert!(vm_ff.is_virtual_machine);
        assert_eq!(vm_ff.hypervisor_vendor, "VMware");
        assert_eq!(vm_ff.inferred_role, "vm");
    }

    #[test]
    fn resolves_ram_manufacturer_jedec_and_part_number() {
        assert_eq!(resolve_ram_manufacturer("04CB", "", 0), "ADATA");
        assert_eq!(resolve_ram_manufacturer("80CE", "", 0), "Samsung");
        assert_eq!(resolve_ram_manufacturer("0x80AD", "", 0), "SK Hynix");
        assert_eq!(resolve_ram_manufacturer("059B", "", 0), "Crucial");
        assert_eq!(resolve_ram_manufacturer("Unknown", "", 0xCE80), "Samsung");
        assert_eq!(
            resolve_ram_manufacturer("Unknown", "M393A2K40CB2", 0),
            "Samsung"
        );
        assert_eq!(
            resolve_ram_manufacturer("Undefined", "CMK32GX4M2E", 0),
            "Corsair"
        );
        assert_eq!(
            resolve_ram_manufacturer("", "F5-6000J3038F16G", 0),
            "G.Skill"
        );
        assert_eq!(resolve_ram_manufacturer("Unknown", "", 0), "Unknown");
    }
}
