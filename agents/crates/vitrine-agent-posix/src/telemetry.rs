//! Cross-platform POSIX telemetry collector (Linux `/proc`, `/sys`, SMART/NVMe,
//! network adapters; macOS `sysctl`, `ioreg`, `diskutil`).
//!
//! Emits strongly typed `vitrine_core::protocol::CheckinPayload` serialized via
//! `serde_json` with zero manual JSON string escaping.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};
use vitrine_core::protocol::{
    ArpNeighbor, CheckinPayload, InstalledSoftwareEntry, OsReleaseInfo, VideoCodecEntry,
    PROTOCOL_VERSION,
};

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Cached immutable/slow-changing host metadata populated once at startup.
#[derive(Debug, Clone)]
pub struct HostInfoCache {
    pub hostname: String,
    pub os_type: String,
    pub os_version: String,
    pub os_build: String,
    pub os_release: OsReleaseInfo,
    pub serial_number: String,
    pub manufacturer: String,
    pub model: String,
    pub chassis: String,
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub bios_version: String,
    pub agent_variant: String,
}

impl HostInfoCache {
    pub fn gather(headless: bool) -> Self {
        let hostname = get_hostname();
        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);

        #[cfg(target_os = "macos")]
        {
            let os_version = run_cmd_trimmed("sw_vers", &["-productVersion"], 3000)
                .unwrap_or_else(|| "macOS".to_string());
            let os_build =
                run_cmd_trimmed("sw_vers", &["-buildVersion"], 3000).unwrap_or_default();
            let model = run_cmd_trimmed("sysctl", &["-n", "hw.model"], 2000).unwrap_or_default();
            let cpu_model =
                run_cmd_trimmed("sysctl", &["-n", "machdep.cpu.brand_string"], 2000)
                    .unwrap_or_default();
            let serial_number = parse_macos_serial().unwrap_or_default();
            Self {
                hostname,
                os_type: "macos".to_string(),
                os_version: os_version.clone(),
                os_build,
                os_release: OsReleaseInfo {
                    id: Some("macos".to_string()),
                    version_id: Some(os_version),
                },
                serial_number,
                manufacturer: "Apple".to_string(),
                model,
                chassis: "Desktop".to_string(),
                cpu_model,
                cpu_cores,
                bios_version: String::new(),
                agent_variant: if headless {
                    "macos-headless".to_string()
                } else {
                    "macos-native".to_string()
                },
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let (os_id, os_version_id, pretty_name) = parse_os_release("/etc/os-release");
            let os_build = run_cmd_trimmed("uname", &["-r"], 2000).unwrap_or_default();
            let manufacturer = read_dmi_field("sys_vendor").unwrap_or_default();
            let model = read_dmi_field("product_name").unwrap_or_default();
            let serial_number = read_dmi_field("product_serial")
                .or_else(|| read_dmi_field("board_serial"))
                .unwrap_or_default();
            let bios_version = read_dmi_field("bios_version").unwrap_or_default();
            let chassis_type = read_dmi_field("chassis_type")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let cpu_model = parse_proc_cpuinfo_model("/proc/cpuinfo").unwrap_or_default();

            Self {
                hostname,
                os_type: "linux".to_string(),
                os_version: if pretty_name.is_empty() {
                    format!("{os_id} {os_version_id}").trim().to_string()
                } else {
                    pretty_name
                },
                os_build,
                os_release: OsReleaseInfo {
                    id: (!os_id.is_empty()).then_some(os_id),
                    version_id: (!os_version_id.is_empty()).then_some(os_version_id),
                },
                serial_number,
                manufacturer,
                model,
                chassis: chassis_label(chassis_type).to_string(),
                cpu_model,
                cpu_cores,
                bios_version,
                agent_variant: if headless {
                    "linux-headless".to_string()
                } else {
                    "linux-native".to_string()
                },
            }
        }
    }
}

/// Stateful sampler for CPU utilization and network throughput deltas.
#[derive(Debug, Clone, Default)]
pub struct TelemetrySampler {
    last_cpu_total: u64,
    last_cpu_idle: u64,
    last_net_rx: u64,
    last_net_tx: u64,
    last_net_ts: Option<Instant>,
    last_deep_inventory: Option<Instant>,
}

impl TelemetrySampler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` on initial onboarding or once the configured deep-inventory
    /// interval (default 6h = 21600s) has elapsed.
    pub fn should_run_deep_inventory(&self, interval_sec: u64) -> bool {
        match self.last_deep_inventory {
            None => true,
            Some(ts) => ts.elapsed() >= Duration::from_secs(interval_sec.max(300)),
        }
    }

    pub fn mark_deep_inventory_done(&mut self) {
        self.last_deep_inventory = Some(Instant::now());
    }

    #[cfg(not(target_os = "macos"))]
    pub fn sample_cpu_percent(&mut self) -> f64 {
        let Ok(content) = fs::read_to_string("/proc/stat") else {
            return 0.0;
        };
        let Some((total, idle)) = parse_proc_stat_cpu(&content) else {
            return 0.0;
        };
        if self.last_cpu_total == 0 {
            self.last_cpu_total = total;
            self.last_cpu_idle = idle;
            return 0.0;
        }
        let dt = total.saturating_sub(self.last_cpu_total);
        let di = idle.saturating_sub(self.last_cpu_idle);
        self.last_cpu_total = total;
        self.last_cpu_idle = idle;
        if dt == 0 {
            return 0.0;
        }
        round2(((dt.saturating_sub(di)) as f64 / dt as f64 * 100.0).clamp(0.0, 100.0))
    }

    #[cfg(target_os = "macos")]
    pub fn sample_cpu_percent(&mut self) -> f64 {
        // Parse `sysctl -n vm.loadavg` divided by core count as lightweight fallback
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        let Some(raw) = run_cmd_trimmed("sysctl", &["-n", "vm.loadavg"], 1500) else {
            return 0.0;
        };
        let cleaned = raw.trim_matches(|c| c == '{' || c == '}' || c == ' ');
        let load1 = cleaned
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);
        round2((load1 / cores * 100.0).clamp(0.0, 100.0))
    }

    pub fn sample_net_mbps(&mut self) -> (f64, f64) {
        let (rx, tx) = read_total_net_bytes();
        let now = Instant::now();
        let Some(prev_ts) = self.last_net_ts else {
            self.last_net_rx = rx;
            self.last_net_tx = tx;
            self.last_net_ts = Some(now);
            return (0.0, 0.0);
        };
        let elapsed = now.duration_since(prev_ts).as_secs_f64();
        let drx = rx.saturating_sub(self.last_net_rx);
        let dtx = tx.saturating_sub(self.last_net_tx);
        self.last_net_rx = rx;
        self.last_net_tx = tx;
        self.last_net_ts = Some(now);
        if elapsed < 0.1 {
            return (0.0, 0.0);
        }
        let rx_mbps = (drx as f64 * 8.0) / (elapsed * 1_000_000.0);
        let tx_mbps = (dtx as f64 * 8.0) / (elapsed * 1_000_000.0);
        (round2(rx_mbps), round2(tx_mbps))
    }
}

/// Network adapter descriptor embedded inside `hardwareDetails.networkAdapters`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub mac_address: String,
    pub ip_address: String,
    pub subnet: String,
    pub connection_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    pub up: bool,
}

/// Collects a full `CheckinPayload` for WSS telemetry or HTTP `/api/agent/checkin`.
#[allow(clippy::too_many_arguments)]
pub fn collect_checkin_payload(
    device_id: &str,
    host: &HostInfoCache,
    sampler: &mut TelemetrySampler,
    include_deep_inventory: bool,
    video_encoders: &[VideoCodecEntry],
    video_decoders: &[VideoCodecEntry],
    ota_status: Option<String>,
    ota_rollback_reason: Option<String>,
) -> CheckinPayload {
    let cpu_usage = sampler.sample_cpu_percent();
    let (ram_total_gb, ram_used_gb, ram_usage) = sample_memory_gb();
    let (disk_total_gb, disk_free_gb, disk_usage) = sample_root_disk_gb();
    let uptime_seconds = sample_uptime_seconds();
    let (net_rx_mbps, net_tx_mbps) = sampler.sample_net_mbps();
    let network_mbps = round2(net_rx_mbps + net_tx_mbps);

    let iface = detect_default_route_iface().unwrap_or_default();
    let ip_address = if !iface.is_empty() {
        get_iface_ipv4(&iface).unwrap_or_default()
    } else {
        String::new()
    };
    let mac_address = if !iface.is_empty() {
        read_iface_mac(&iface).unwrap_or_default()
    } else {
        String::new()
    };
    let gateway_ip = detect_default_gateway_ip(&iface).unwrap_or_default();
    let arp_neighbors = read_arp_neighbors();
    let gateway_mac = lookup_gateway_mac(&gateway_ip, &arp_neighbors).unwrap_or_default();
    let subnet = if !iface.is_empty() {
        get_iface_subnet(&iface).unwrap_or_default()
    } else {
        String::new()
    };
    let (connection_type, ssid) = detect_connection_type_and_ssid(&iface);
    let logged_in_user = detect_logged_in_user();
    let (reboot_required, reboot_reasons) = detect_reboot_required();

    let (installed_software, smart_details, hw_details) = if include_deep_inventory {
        let sw = collect_installed_software(host.os_release.id.as_deref().unwrap_or(""));
        let smart = collect_smart_details();
        let gpus = collect_gpu_info();
        let volumes = collect_volumes();
        let adapters = collect_network_adapters(&iface, &connection_type, ssid.as_deref());
        let hw = json!({
            "manufacturer": host.manufacturer,
            "model": host.model,
            "chassis": host.chassis,
            "serialNumber": host.serial_number,
            "biosVersion": host.bios_version,
            "cpu": {
                "model": host.cpu_model,
                "cores": host.cpu_cores,
            },
            "gpus": gpus,
            "volumes": volumes,
            "networkAdapters": adapters,
        });
        sampler.mark_deep_inventory_done();
        (Some(sw), Some(smart), Some(hw))
    } else {
        let hw = json!({
            "cpu": {
                "model": host.cpu_model,
                "cores": host.cpu_cores,
            },
            "chassis": host.chassis,
        });
        (None, None, Some(hw))
    };

    CheckinPayload {
        device_id: Some(device_id.to_string()),
        hostname: Some(host.hostname.clone()),
        os_type: Some(host.os_type.clone()),
        os_version: Some(host.os_version.clone()),
        os_build: (!host.os_build.is_empty()).then(|| host.os_build.clone()),
        mac_address: (!mac_address.is_empty()).then_some(mac_address),
        serial_number: (!host.serial_number.is_empty()).then(|| host.serial_number.clone()),
        cpu_usage: Some(cpu_usage),
        ram_used_gb: Some(ram_used_gb),
        ram_usage: Some(ram_usage),
        ram_total_gb: Some(ram_total_gb),
        disk_free_gb: Some(disk_free_gb),
        disk_usage: Some(disk_usage),
        disk_total_gb: Some(disk_total_gb),
        logged_in_user: (!logged_in_user.is_empty()).then_some(logged_in_user),
        is_elevated: Some(unsafe { libc::geteuid() == 0 }),
        reboot_required: Some(reboot_required),
        reboot_pending: Some(reboot_required),
        reboot_reasons: (!reboot_reasons.is_empty()).then_some(reboot_reasons),
        smart_details,
        uptime_seconds: Some(uptime_seconds),
        net_rx_mbps: Some(net_rx_mbps),
        net_tx_mbps: Some(net_tx_mbps),
        network_mbps: Some(network_mbps),
        hardware_details: hw_details,
        video_encoders: (!video_encoders.is_empty()).then(|| video_encoders.to_vec()),
        video_decoders: (!video_decoders.is_empty()).then(|| video_decoders.to_vec()),
        companion_version: Some(AGENT_VERSION.to_string()),
        protocol_version: Some(PROTOCOL_VERSION),
        ota_status,
        ota_rollback_reason,
        agent_variant: Some(host.agent_variant.clone()),
        ip_address: (!ip_address.is_empty()).then_some(ip_address),
        gateway_ip: (!gateway_ip.is_empty()).then_some(gateway_ip),
        gateway_mac: (!gateway_mac.is_empty()).then_some(gateway_mac),
        subnet: (!subnet.is_empty()).then_some(subnet),
        ssid,
        connection_type: (!connection_type.is_empty()).then_some(connection_type),
        interface_name: (!iface.is_empty()).then_some(iface),
        arp_neighbors: (!arp_neighbors.is_empty()).then_some(arp_neighbors),
        installed_software,
        os_release: Some(host.os_release.clone()),
        ..CheckinPayload::default()
    }
}

/// Runs a quick command with a simple timeout by polling `try_wait`.
pub fn run_cmd_trimmed(program: &str, args: &[&str], timeout_ms: u64) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .stdin(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
    let out = child.wait_with_output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn get_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc == 0 {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let s = String::from_utf8_lossy(&buf[..end]).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    "unknown".to_string()
}

pub fn chassis_label(ct: u32) -> &'static str {
    match ct {
        3 | 4 | 5 | 6 | 7 | 15 | 16 | 35 | 36 => "Desktop",
        8 | 9 | 10 | 11 | 12 | 14 | 18 | 21 | 30 | 31 | 32 => "Laptop",
        13 => "All-in-One",
        17 | 23 | 25 | 28 | 29 => "Server",
        _ => "Unknown",
    }
}

pub fn normalize_mac(raw: &str) -> String {
    let hex_only: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex_only.len() != 12 {
        return String::new();
    }
    let parts: Vec<&str> = (0..12).step_by(2).map(|i| &hex_only[i..i + 2]).collect();
    parts.join(":")
}

pub fn compute_cidr_subnet(ip: Ipv4Addr, mask: Ipv4Addr) -> String {
    let ip_u = u32::from(ip);
    let mask_u = u32::from(mask);
    let net = Ipv4Addr::from(ip_u & mask_u);
    let prefix = mask_u.count_ones();
    format!("{net}/{prefix}")
}

/// Parses `/proc/stat` first `cpu ` line into `(total_jiffies, idle_jiffies)`.
pub fn parse_proc_stat_cpu(content: &str) -> Option<(u64, u64)> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let mut vals = line.split_whitespace().skip(1).filter_map(|s| s.parse::<u64>().ok());
    let user = vals.next()?;
    let nice = vals.next()?;
    let sys = vals.next()?;
    let idle = vals.next()?;
    let iowait = vals.next().unwrap_or(0);
    let irq = vals.next().unwrap_or(0);
    let softirq = vals.next().unwrap_or(0);
    let steal = vals.next().unwrap_or(0);
    let total = user
        .saturating_add(nice)
        .saturating_add(sys)
        .saturating_add(idle)
        .saturating_add(iowait)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    Some((total, idle.saturating_add(iowait)))
}

/// Parses `/proc/meminfo` into `(total_gb, used_gb, used_pct)`.
pub fn parse_proc_meminfo(content: &str) -> (f64, f64, f64) {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        let val = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = val,
            "MemFree:" => free_kb = val,
            _ => {}
        }
    }
    if total_kb == 0 {
        return (0.0, 0.0, 0.0);
    }
    let effective_avail = if avail_kb > 0 { avail_kb } else { free_kb };
    let used_kb = total_kb.saturating_sub(effective_avail);
    let total_gb = round2(total_kb as f64 / (1024.0 * 1024.0));
    let used_gb = round2(used_kb as f64 / (1024.0 * 1024.0));
    let pct = round2((used_kb as f64 / total_kb as f64 * 100.0).clamp(0.0, 100.0));
    (total_gb, used_gb, pct)
}

/// Parses `/etc/os-release` into `(id, version_id, pretty_name)`.
pub fn parse_os_release(path: &str) -> (String, String, String) {
    let Ok(content) = fs::read_to_string(path) else {
        return (String::new(), String::new(), String::new());
    };
    let mut id = String::new();
    let mut ver = String::new();
    let mut pretty = String::new();
    for line in content.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match k.trim() {
            "ID" => id = val.to_ascii_lowercase(),
            "VERSION_ID" => ver = val,
            "PRETTY_NAME" => pretty = val,
            _ => {}
        }
    }
    (id, ver, pretty)
}

#[cfg(not(target_os = "macos"))]
fn read_dmi_field(name: &str) -> Option<String> {
    let path = format!("/sys/class/dmi/id/{name}");
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("to be filled by o.e.m.")
        || trimmed.eq_ignore_ascii_case("default string")
    {
        return None;
    }
    Some(trimmed)
}

#[cfg(not(target_os = "macos"))]
fn parse_proc_cpuinfo_model(path: &str) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        if let Some((_, val)) = line.split_once(':') {
            if line.starts_with("model name") || line.starts_with("Hardware") {
                let s = val.trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn parse_macos_serial() -> Option<String> {
    let raw = run_cmd_trimmed("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"], 3000)?;
    for line in raw.lines() {
        if line.contains("IOPlatformSerialNumber") {
            let parts: Vec<&str> = line.split('"').collect();
            if parts.len() >= 4 {
                return Some(parts[3].trim().to_string());
            }
        }
    }
    None
}

fn sample_memory_gb() -> (f64, f64, f64) {
    #[cfg(target_os = "macos")]
    {
        let total_bytes = run_cmd_trimmed("sysctl", &["-n", "hw.memsize"], 1500)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if total_bytes == 0 {
            return (0.0, 0.0, 0.0);
        }
        let total_gb = round2(total_bytes as f64 / (1024.0 * 1024.0 * 1024.0));
        let mut free_pages = 0u64;
        if let Some(vm) = run_cmd_trimmed("vm_stat", &[], 2000) {
            for line in vm.lines() {
                if line.starts_with("Pages free:") || line.starts_with("Pages inactive:") {
                    if let Some(num) = line.split(':').nth(1) {
                        let digits: String = num.chars().filter(|c| c.is_ascii_digit()).collect();
                        free_pages += digits.parse::<u64>().unwrap_or(0);
                    }
                }
            }
        }
        let free_bytes = free_pages.saturating_mul(4096);
        let used_bytes = total_bytes.saturating_sub(free_bytes);
        let used_gb = round2(used_bytes as f64 / (1024.0 * 1024.0 * 1024.0));
        let pct = round2((used_bytes as f64 / total_bytes as f64 * 100.0).clamp(0.0, 100.0));
        (total_gb, used_gb, pct)
    }

    #[cfg(not(target_os = "macos"))]
    {
        fs::read_to_string("/proc/meminfo")
            .map(|c| parse_proc_meminfo(&c))
            .unwrap_or((0.0, 0.0, 0.0))
    }
}

fn sample_root_disk_gb() -> (f64, f64, f64) {
    let Ok(cpath) = std::ffi::CString::new("/") else {
        return (0.0, 0.0, 0.0);
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return (0.0, 0.0, 0.0);
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    if total == 0 {
        return (0.0, 0.0, 0.0);
    }
    let used = total.saturating_sub(avail);
    let gib = 1024.0 * 1024.0 * 1024.0;
    (
        round2(total as f64 / gib),
        round2(avail as f64 / gib),
        round2((used as f64 / total as f64 * 100.0).clamp(0.0, 100.0)),
    )
}

fn sample_uptime_seconds() -> u64 {
    #[cfg(target_os = "macos")]
    {
        let Some(raw) = run_cmd_trimmed("sysctl", &["-n", "kern.boottime"], 1500) else {
            return 0;
        };
        let sec = raw
            .split("sec =")
            .nth(1)
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now.saturating_sub(sec)
    }

    #[cfg(not(target_os = "macos"))]
    {
        fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0)
    }
}

fn is_virtual_iface(name: &str) -> bool {
    name == "lo"
        || name.starts_with("docker")
        || name.starts_with("veth")
        || name.starts_with("virbr")
        || name.starts_with("br-")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("wg")
        || name.starts_with("tailscale")
        || name.starts_with("utun")
}

fn read_total_net_bytes() -> (u64, u64) {
    #[cfg(not(target_os = "macos"))]
    {
        let Ok(content) = fs::read_to_string("/proc/net/dev") else {
            return (0, 0);
        };
        let mut rx_sum = 0u64;
        let mut tx_sum = 0u64;
        for line in content.lines().skip(2) {
            let Some((iface, rest)) = line.split_once(':') else {
                continue;
            };
            let name = iface.trim();
            if is_virtual_iface(name) {
                continue;
            }
            let cols: Vec<&str> = rest.split_whitespace().collect();
            if cols.len() >= 9 {
                rx_sum = rx_sum.saturating_add(cols[0].parse::<u64>().unwrap_or(0));
                tx_sum = tx_sum.saturating_add(cols[8].parse::<u64>().unwrap_or(0));
            }
        }
        (rx_sum, tx_sum)
    }

    #[cfg(target_os = "macos")]
    {
        (0, 0)
    }
}

fn detect_default_route_iface() -> Option<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let content = fs::read_to_string("/proc/net/route").ok()?;
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 && cols[1] == "00000000" {
                return Some(cols[0].to_string());
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let out = run_cmd_trimmed("route", &["-n", "get", "default"], 2000)?;
        for line in out.lines() {
            if let Some(rest) = line.trim().strip_prefix("interface:") {
                return Some(rest.trim().to_string());
            }
        }
        None
    }
}

fn detect_default_gateway_ip(preferred_iface: &str) -> Option<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let content = fs::read_to_string("/proc/net/route").ok()?;
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[1] == "00000000" {
                if !preferred_iface.is_empty() && cols[0] != preferred_iface {
                    continue;
                }
                if let Ok(gw_le) = u32::from_str_radix(cols[2], 16) {
                    let ip = Ipv4Addr::from(gw_le.swap_bytes());
                    if !ip.is_unspecified() {
                        return Some(ip.to_string());
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let _ = preferred_iface;
        let out = run_cmd_trimmed("route", &["-n", "get", "default"], 2000)?;
        for line in out.lines() {
            if let Some(rest) = line.trim().strip_prefix("gateway:") {
                return Some(rest.trim().to_string());
            }
        }
        None
    }
}

fn get_iface_ipv4(iface: &str) -> Option<String> {
    let out = run_cmd_trimmed("ip", &["-4", "-o", "addr", "show", "dev", iface], 2000)
        .or_else(|| run_cmd_trimmed("ifconfig", &[iface], 2000))?;
    for tok in out.split_whitespace() {
        let candidate = tok.split('/').next().unwrap_or(tok);
        if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

fn get_iface_subnet(iface: &str) -> Option<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let out = run_cmd_trimmed("ip", &["-4", "-o", "addr", "show", "dev", iface], 2000)?;
        for tok in out.split_whitespace() {
            if let Some((ip_s, pfx_s)) = tok.split_once('/') {
                if let (Ok(ip), Ok(pfx)) = (ip_s.parse::<Ipv4Addr>(), pfx_s.parse::<u32>()) {
                    if pfx <= 32 {
                        let mask = if pfx == 0 {
                            0u32
                        } else {
                            u32::MAX << (32 - pfx)
                        };
                        return Some(compute_cidr_subnet(ip, Ipv4Addr::from(mask)));
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let _ = iface;
        None
    }
}

fn read_iface_mac(iface: &str) -> Option<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let raw = fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?;
        let mac = normalize_mac(&raw);
        (!mac.is_empty()).then_some(mac)
    }

    #[cfg(target_os = "macos")]
    {
        let out = run_cmd_trimmed("ifconfig", &[iface], 2000)?;
        for line in out.lines() {
            if let Some(rest) = line.trim().strip_prefix("ether ") {
                let mac = normalize_mac(rest);
                if !mac.is_empty() {
                    return Some(mac);
                }
            }
        }
        None
    }
}

fn read_arp_neighbors() -> Vec<ArpNeighbor> {
    let mut out = Vec::new();
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(content) = fs::read_to_string("/proc/net/arp") {
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 {
                    let ip = cols[0].to_string();
                    let mac = normalize_mac(cols[3]);
                    if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                        out.push(ArpNeighbor { ip, mac });
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(raw) = run_cmd_trimmed("arp", &["-an"], 2000) {
            for line in raw.lines() {
                if let (Some(lp), Some(rp)) = (line.find('('), line.find(')')) {
                    let ip = line[lp + 1..rp].to_string();
                    if let Some(at) = line.find(" at ") {
                        let mac_raw = line[at + 4..].split_whitespace().next().unwrap_or("");
                        let mac = normalize_mac(mac_raw);
                        if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                            out.push(ArpNeighbor { ip, mac });
                        }
                    }
                }
            }
        }
    }
    out
}

fn lookup_gateway_mac(gateway_ip: &str, neighbors: &[ArpNeighbor]) -> Option<String> {
    if gateway_ip.is_empty() {
        return None;
    }
    neighbors
        .iter()
        .find(|n| n.ip == gateway_ip)
        .map(|n| n.mac.clone())
}

fn detect_connection_type_and_ssid(iface: &str) -> (String, Option<String>) {
    if iface.is_empty() {
        return ("unknown".to_string(), None);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let wireless_path = format!("/sys/class/net/{iface}/wireless");
        let is_wifi = Path::new(&wireless_path).exists()
            || iface.starts_with("wl")
            || iface.starts_with("wlan");
        if is_wifi {
            let ssid = run_cmd_trimmed("iwgetid", &["-r", iface], 1500).or_else(|| {
                let raw = run_cmd_trimmed("iw", &["dev", iface, "link"], 1500)?;
                raw.lines()
                    .find_map(|l| l.trim().strip_prefix("SSID:").map(|s| s.trim().to_string()))
            });
            return ("wifi".to_string(), ssid.filter(|s| !s.is_empty()));
        }
        ("ethernet".to_string(), None)
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(out) = run_cmd_trimmed("networksetup", &["-getairportnetwork", iface], 2000) {
            if let Some(ssid) = out.strip_prefix("Current Wi-Fi Network:") {
                let s = ssid.trim().to_string();
                return ("wifi".to_string(), (!s.is_empty()).then_some(s));
            }
        }
        ("ethernet".to_string(), None)
    }
}

fn collect_network_adapters(
    primary_iface: &str,
    primary_conn_type: &str,
    primary_ssid: Option<&str>,
) -> Vec<NetworkAdapterInfo> {
    let mut adapters = Vec::new();
    #[cfg(not(target_os = "macos"))]
    {
        let Ok(entries) = fs::read_dir("/sys/class/net") else {
            return adapters;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if is_virtual_iface(&name) {
                continue;
            }
            let mac = read_iface_mac(&name).unwrap_or_default();
            let ip = get_iface_ipv4(&name).unwrap_or_default();
            let subnet = get_iface_subnet(&name).unwrap_or_default();
            let operstate = fs::read_to_string(entry.path().join("operstate"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let (conn_type, ssid) = if name == primary_iface {
                (
                    primary_conn_type.to_string(),
                    primary_ssid.map(ToOwned::to_owned),
                )
            } else {
                detect_connection_type_and_ssid(&name)
            };
            adapters.push(NetworkAdapterInfo {
                name,
                mac_address: mac,
                ip_address: ip,
                subnet,
                connection_type: conn_type,
                ssid,
                up: operstate == "up",
            });
        }
    }
    #[cfg(target_os = "macos")]
    {
        if !primary_iface.is_empty() {
            adapters.push(NetworkAdapterInfo {
                name: primary_iface.to_string(),
                mac_address: read_iface_mac(primary_iface).unwrap_or_default(),
                ip_address: get_iface_ipv4(primary_iface).unwrap_or_default(),
                subnet: String::new(),
                connection_type: primary_conn_type.to_string(),
                ssid: primary_ssid.map(ToOwned::to_owned),
                up: true,
            });
        }
    }
    adapters
}

fn collect_gpu_info() -> Vec<Value> {
    let mut gpus = Vec::new();
    #[cfg(not(target_os = "macos"))]
    {
        let Ok(entries) = fs::read_dir("/sys/class/drm") else {
            return gpus;
        };
        let mut seen = BTreeMap::<String, Value>::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("card") || name.contains('-') {
                continue;
            }
            let dev_dir = entry.path().join("device");
            let vendor = fs::read_to_string(dev_dir.join("vendor"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let device = fs::read_to_string(dev_dir.join("device"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let vram_bytes = fs::read_to_string(dev_dir.join("mem_info_vram_total"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let driver = fs::read_link(dev_dir.join("driver"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                .unwrap_or_default();
            if !vendor.is_empty() || !device.is_empty() {
                seen.insert(
                    name.clone(),
                    json!({
                        "card": name,
                        "vendor": vendor,
                        "device": device,
                        "driver": driver,
                        "vramBytes": vram_bytes,
                    }),
                );
            }
        }
        gpus.extend(seen.into_values());
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(raw) = run_cmd_trimmed(
            "system_profiler",
            &["SPDisplaysDataType", "-json"],
            4000,
        ) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(arr) = val.get("SPDisplaysDataType").and_then(Value::as_array) {
                    for item in arr {
                        gpus.push(item.clone());
                    }
                }
            }
        }
    }
    gpus
}

fn collect_smart_details() -> Vec<Value> {
    let mut disks = Vec::new();
    #[cfg(not(target_os = "macos"))]
    {
        let Ok(entries) = fs::read_dir("/sys/block") else {
            return disks;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram") {
                continue;
            }
            let dev_path = format!("/dev/{name}");
            let sectors = fs::read_to_string(entry.path().join("size"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let size_bytes = sectors.saturating_mul(512);
            if size_bytes == 0 {
                continue;
            }
            let model = fs::read_to_string(entry.path().join("device/model"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let health = if let Some(out) = run_cmd_trimmed("smartctl", &["-H", &dev_path], 3000) {
                if out.contains("PASSED") || out.contains("OK") {
                    "healthy"
                } else if out.contains("FAILED") {
                    "failing"
                } else {
                    "unknown"
                }
            } else if name.starts_with("nvme") {
                if run_cmd_trimmed("nvme", &["smart-log", &dev_path], 3000).is_some() {
                    "healthy"
                } else {
                    "unknown"
                }
            } else {
                "unknown"
            };
            disks.push(json!({
                "device": dev_path,
                "name": name,
                "model": model,
                "sizeBytes": size_bytes,
                "health": health,
            }));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(out) = run_cmd_trimmed("diskutil", &["info", "-all"], 4000) {
            disks.push(json!({ "summary": out.lines().take(20).collect::<Vec<_>>().join("\n") }));
        }
    }
    disks
}

fn collect_volumes() -> Vec<Value> {
    let mut vols = Vec::new();
    let (total_gb, free_gb, pct) = sample_root_disk_gb();
    vols.push(json!({
        "mountPoint": "/",
        "totalGb": total_gb,
        "freeGb": free_gb,
        "usedPercent": pct,
    }));
    vols
}

fn collect_installed_software(os_id: &str) -> Vec<InstalledSoftwareEntry> {
    let mut list = Vec::new();
    #[cfg(target_os = "macos")]
    {
        let _ = os_id;
        if let Some(out) = run_cmd_trimmed("brew", &["list", "--versions"], 5000) {
            for line in out.lines().take(500) {
                let mut parts = line.split_whitespace();
                let Some(name) = parts.next() else { continue };
                let version = parts.next().unwrap_or("").to_string();
                list.push(InstalledSoftwareEntry {
                    name: name.to_string(),
                    version,
                    publisher: None,
                    package_manager: Some("brew".to_string()),
                    uninstall_command: Some(format!("brew uninstall {name}")),
                    quiet_uninstall_string: None,
                    silent_uninstall_supported: Some(true),
                    available_version: None,
                    update_provider: Some("brew".to_string()),
                    auto_patchable: Some(true),
                    winget_id: None,
                    source_name: None,
                    source_version: None,
                });
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let id = os_id.to_ascii_lowercase();
        let (cmd, args, mgr): (&str, &[&str], &str) = if Path::new("/usr/bin/dpkg-query").exists()
            || id.contains("ubuntu")
            || id.contains("debian")
        {
            (
                "dpkg-query",
                &["-W", "-f=${Package}\t${Version}\t${Maintainer}\n"],
                "apt",
            )
        } else if Path::new("/usr/bin/rpm").exists()
            || id.contains("fedora")
            || id.contains("rhel")
            || id.contains("centos")
        {
            (
                "rpm",
                &["-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
                "dnf",
            )
        } else if Path::new("/sbin/apk").exists() || id.contains("alpine") {
            ("apk", &["list", "--installed"], "apk")
        } else {
            return list;
        };

        if let Some(out) = run_cmd_trimmed(cmd, args, 8000) {
            for line in out.lines().take(1000) {
                let cols: Vec<&str> = line.split('\t').collect();
                if cols.len() >= 2 && !cols[0].trim().is_empty() {
                    let name = cols[0].trim().to_string();
                    let version = cols[1].trim().to_string();
                    let publisher = cols
                        .get(2)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    list.push(InstalledSoftwareEntry {
                        name,
                        version,
                        publisher,
                        package_manager: Some(mgr.to_string()),
                        uninstall_command: None,
                        quiet_uninstall_string: None,
                        silent_uninstall_supported: Some(true),
                        available_version: None,
                        update_provider: Some(mgr.to_string()),
                        auto_patchable: Some(true),
                        winget_id: None,
                        source_name: None,
                        source_version: None,
                    });
                }
            }
        }
    }
    list
}

pub fn detect_logged_in_user() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(u) = run_cmd_trimmed("stat", &["-f", "%Su", "/dev/console"], 1500) {
            if u != "root" && u != "loginwindow" && u != "_windowserver" {
                return u;
            }
        }
        String::new()
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(out) = run_cmd_trimmed("loginctl", &["list-sessions", "--no-legend"], 2000) {
            for line in out.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 {
                    let u = cols[2];
                    if u != "root" && u != "gdm" && u != "lightdm" && u != "sddm" {
                        return u.to_string();
                    }
                }
            }
        }
        if let Some(out) = run_cmd_trimmed("who", &[], 1500) {
            for line in out.lines() {
                if let Some(u) = line.split_whitespace().next() {
                    if u != "root" {
                        return u.to_string();
                    }
                }
            }
        }
        String::new()
    }
}

fn detect_reboot_required() -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    #[cfg(not(target_os = "macos"))]
    {
        if Path::new("/var/run/reboot-required").exists() {
            reasons.push("/var/run/reboot-required present".to_string());
        }
        if Path::new("/run/reboot-required").exists() && reasons.is_empty() {
            reasons.push("/run/reboot-required present".to_string());
        }
    }
    (!reasons.is_empty(), reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_and_meminfo() {
        let stat = "cpu  100 10 20 800 50 5 5 10 0 0\ncpu0 50 5 10 400 25 2 3 5 0 0\n";
        let (total, idle) = parse_proc_stat_cpu(stat).unwrap();
        assert_eq!(total, 1000);
        assert_eq!(idle, 850);

        let mem = "MemTotal:       16777216 kB\nMemFree:         2097152 kB\nMemAvailable:    8388608 kB\n";
        let (total_gb, used_gb, pct) = parse_proc_meminfo(mem);
        assert!((total_gb - 16.0).abs() < 0.01);
        assert!((used_gb - 8.0).abs() < 0.01);
        assert!((pct - 50.0).abs() < 0.01);
    }

    #[test]
    fn normalizes_mac_and_computes_cidr() {
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("bad"), "");
        assert_eq!(
            compute_cidr_subnet(
                Ipv4Addr::new(192, 168, 1, 42),
                Ipv4Addr::new(255, 255, 255, 0)
            ),
            "192.168.1.0/24"
        );
    }

    #[test]
    fn collects_live_checkin_payload_and_serializes_cleanly() {
        let host = HostInfoCache::gather(true);
        let mut sampler = TelemetrySampler::new();
        let payload = collect_checkin_payload(
            "dev-test-1",
            &host,
            &mut sampler,
            false,
            &[],
            &[],
            None,
            None,
        );
        assert_eq!(payload.device_id.as_deref(), Some("dev-test-1"));
        assert_eq!(payload.protocol_version, Some(PROTOCOL_VERSION));
        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("\"deviceId\":\"dev-test-1\""));
        assert!(json.contains("\"protocolVersion\":3"));
    }
}
