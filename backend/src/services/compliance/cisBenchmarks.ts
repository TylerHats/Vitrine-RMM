import crypto from 'crypto';
import { db, QUICKSUPPORT_SANDBOX_TENANT_ID } from '../../db/index.js';
import { agentSocketHub } from '../agent/socketHub.js';
import { canUserAccessTenant, AuthenticatedUser, getAllowedTenantIds } from '../auth/index.js';
import { codeSigningService } from '../signing/index.js';

export type CisOsFamily = 'windows' | 'linux' | 'macos';
export type CisCheckStatus = 'pass' | 'fail' | 'warn' | 'na';

export interface CisControlResultInput {
  controlId: string;
  section: string;
  title: string;
  level?: number;
  status: CisCheckStatus;
  observed?: string;
  expected?: string;
  remediation?: string;
}

export interface CisBenchmarkSpec {
  id: string;
  version: string;
  osFamily: CisOsFamily;
  language: 'powershell' | 'bash';
  code: string;
}

export function normalizeCisOsFamily(rawOs?: string | null): CisOsFamily {
  const s = String(rawOs || '').toLowerCase();
  if (s.includes('mac') || s.includes('darwin')) return 'macos';
  if (s.includes('linux') || s.includes('ubuntu') || s.includes('debian') || s.includes('centos') || s.includes('rhel') || s.includes('alpine') || s.includes('fedora')) {
    return 'linux';
  }
  return 'windows';
}

const WINDOWS_CIS_SCRIPT = String.raw`
$ErrorActionPreference = 'SilentlyContinue'
$script:checks = [System.Collections.Generic.List[object]]::new()
function Add-Check($id, $sec, $title, $status, $obs, $exp, $rem) {
  $script:checks.Add([pscustomobject]@{
    controlId = $id
    section = $sec
    title = $title
    level = 1
    status = $status
    observed = [string]$obs
    expected = [string]$exp
    remediation = [string]$rem
  })
}

# 1. BitLocker OS Volume Protection
$blOut = (Get-BitLockerVolume -MountPoint $env:SystemDrive 2>$null)
if ($blOut -and $blOut.ProtectionStatus -eq 'On') {
  Add-Check 'WIN-L1-1.1' 'Storage Encryption' 'OS drive BitLocker protection enabled' 'pass' "ProtectionStatus=On ($($blOut.VolumeStatus))" 'ProtectionStatus=On' 'Enable BitLocker via Policy or manage-bde -on C:'
} else {
  $obs = if ($blOut) { "ProtectionStatus=$($blOut.ProtectionStatus)" } else { 'Unavailable / Not Encrypted' }
  Add-Check 'WIN-L1-1.1' 'Storage Encryption' 'OS drive BitLocker protection enabled' 'fail' $obs 'ProtectionStatus=On' 'Enable BitLocker on the system drive'
}

# 2. Windows Defender Firewall (All Profiles)
$fwProfiles = Get-NetFirewallProfile -Profile Domain,Private,Public 2>$null
if ($fwProfiles) {
  $disabled = @($fwProfiles | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
  if ($disabled.Count -eq 0) {
    Add-Check 'WIN-L1-9.1' 'Windows Firewall' 'Firewall enabled on Domain, Private, and Public profiles' 'pass' 'All 3 profiles enabled' 'Domain, Private, Public = True' 'Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True'
  } else {
    Add-Check 'WIN-L1-9.1' 'Windows Firewall' 'Firewall enabled on Domain, Private, and Public profiles' 'fail' ("Disabled profiles: " + ($disabled -join ',')) 'Domain, Private, Public = True' 'Enable Windows Firewall across all three profiles'
  }
} else {
  Add-Check 'WIN-L1-9.1' 'Windows Firewall' 'Firewall enabled on Domain, Private, and Public profiles' 'warn' 'Unable to query Get-NetFirewallProfile' 'Domain, Private, Public = True' 'Verify Windows Defender Firewall service (mpssvc)'
}

# 3. SMBv1 Protocol Disabled
$smb1Feat = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol 2>$null
$smb1Cfg = Get-SmbServerConfiguration 2>$null | Select-Object -ExpandProperty EnableSMB1Protocol
if (($smb1Cfg -eq $false) -or ($smb1Feat -and $smb1Feat.State -eq 'Disabled')) {
  Add-Check 'WIN-L1-18.4' 'Network Hardening' 'SMBv1 server protocol disabled' 'pass' "EnableSMB1Protocol=$smb1Cfg" 'Disabled' 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'
} else {
  Add-Check 'WIN-L1-18.4' 'Network Hardening' 'SMBv1 server protocol disabled' 'fail' "EnableSMB1Protocol=$smb1Cfg" 'Disabled' 'Set-SmbServerConfiguration -EnableSMB1Protocol $false'
}

# 4. User Account Control (UAC) Enabled
$uacVal = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA 2>$null).EnableLUA
if ($uacVal -eq 1) {
  Add-Check 'WIN-L1-2.3.17' 'User Account Control' 'UAC Admin Approval Mode (EnableLUA) enabled' 'pass' "EnableLUA=$uacVal" 'EnableLUA=1' 'Set EnableLUA = 1 in Policies\System'
} else {
  Add-Check 'WIN-L1-2.3.17' 'User Account Control' 'UAC Admin Approval Mode (EnableLUA) enabled' 'fail' "EnableLUA=$uacVal" 'EnableLUA=1' 'Enable User Account Control (EnableLUA=1)'
}

# 5. Built-in Guest Account Disabled
$guestAcct = Get-LocalUser -SID 'S-1-5-21-*-501' 2>$null
if (-not $guestAcct) { $guestAcct = Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' } }
if ($guestAcct -and -not $guestAcct.Enabled) {
  Add-Check 'WIN-L1-2.3.1.2' 'Account Policies' 'Built-in Guest account disabled' 'pass' "Guest ($($guestAcct.Name)) Enabled=False" 'Enabled=False' 'Disable-LocalUser -Name Guest'
} elseif ($guestAcct) {
  Add-Check 'WIN-L1-2.3.1.2' 'Account Policies' 'Built-in Guest account disabled' 'fail' "Guest ($($guestAcct.Name)) Enabled=True" 'Enabled=False' 'Disable the built-in Guest account'
} else {
  Add-Check 'WIN-L1-2.3.1.2' 'Account Policies' 'Built-in Guest account disabled' 'pass' 'No enabled SID -501 Guest account' 'Enabled=False' ''
}

# 6. Minimum Password Length & Account Lockout Policy (locale-independent secedit with net accounts fallback)
$minLen = 0
$lockThresh = 0
$secTmp = Join-Path $env:TEMP ("vitrine-sec-" + [guid]::NewGuid().ToString("N") + ".inf")
try {
  & secedit.exe /export /cfg $secTmp /areas SECURITYPOLICY /quiet 2>$null | Out-Null
  if (Test-Path $secTmp) {
    $secTxt = Get-Content -Path $secTmp -Raw -ErrorAction SilentlyContinue
    if ($secTxt -match '(?m)^MinimumPasswordLength\s*=\s*(\d+)') { $minLen = [int]$matches[1] }
    if ($secTxt -match '(?m)^LockoutBadCount\s*=\s*(\d+)') { $lockThresh = [int]$matches[1] }
  }
} finally {
  Remove-Item -Path $secTmp -Force -ErrorAction SilentlyContinue
}
if ($minLen -eq 0 -and $lockThresh -eq 0) {
  $netAcc = (net accounts 2>$null | Out-String)
  if ($netAcc -match 'Minimum password length:\s*(\d+)') { $minLen = [int]$matches[1] }
  if ($netAcc -match 'Lockout threshold:\s*(\d+|Never)') {
    if ($matches[1] -ne 'Never') { $lockThresh = [int]$matches[1] }
  }
}
if ($minLen -ge 12) {
  Add-Check 'WIN-L1-1.1.4' 'Password Policy' 'Minimum password length >= 12 characters' 'pass' "MinLength=$minLen" '>= 12' 'net accounts /minpwlen:14'
} else {
  Add-Check 'WIN-L1-1.1.4' 'Password Policy' 'Minimum password length >= 12 characters' 'fail' "MinLength=$minLen" '>= 12' 'Increase minimum password length to at least 12 characters'
}
if ($lockThresh -gt 0 -and $lockThresh -le 10) {
  Add-Check 'WIN-L1-1.2.2' 'Account Lockout' 'Account lockout threshold configured (1-10)' 'pass' "Threshold=$lockThresh" '1..10 invalid attempts' 'net accounts /lockoutthreshold:5'
} else {
  Add-Check 'WIN-L1-1.2.2' 'Account Lockout' 'Account lockout threshold configured (1-10)' 'fail' "Threshold=$lockThresh" '1..10 invalid attempts' 'Configure account lockout threshold via GPO/SecPol'
}

# 7. Interactive Inactivity Screen Lock Timeout
$inact = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name InactivityTimeoutSecs 2>$null).InactivityTimeoutSecs
if ($inact -and [int]$inact -gt 0 -and [int]$inact -le 900) {
  Add-Check 'WIN-L1-2.3.7.3' 'Security Options' 'Machine inactivity lock timeout <= 900s' 'pass' "$($inact)s" '1..900s' 'Configure Interactive logon: Machine inactivity limit'
} else {
  Add-Check 'WIN-L1-2.3.7.3' 'Security Options' 'Machine inactivity lock timeout <= 900s' 'fail' "InactivityTimeoutSecs=$inact" '1..900s' 'Set machine inactivity timeout to <= 900 seconds'
}

# 8. Windows Defender Real-Time Protection
$mp = Get-MpComputerStatus 2>$null
if ($mp -and $mp.RealTimeProtectionEnabled) {
  Add-Check 'WIN-L1-18.9.47' 'Endpoint Protection' 'Microsoft Defender Real-Time Protection active' 'pass' 'RealTimeProtectionEnabled=True' 'True' 'Enable Windows Defender Real-Time Protection'
} else {
  Add-Check 'WIN-L1-18.9.47' 'Endpoint Protection' 'Microsoft Defender Real-Time Protection active' 'warn' 'Defender RTP inactive or 3rd-party EDR' 'Active AV/EDR' 'Confirm Defender or 3rd-party EDR is enforcing real-time protection'
}

# 9. Remote Registry Service Disabled
$rrSvc = Get-Service -Name RemoteRegistry 2>$null
if (-not $rrSvc -or $rrSvc.StartType -eq 'Disabled') {
  Add-Check 'WIN-L1-5.22' 'System Services' 'Remote Registry service disabled' 'pass' "StartType=$($rrSvc.StartType)" 'Disabled' 'Set-Service -Name RemoteRegistry -StartupType Disabled'
} else {
  Add-Check 'WIN-L1-5.22' 'System Services' 'Remote Registry service disabled' 'fail' "StartType=$($rrSvc.StartType)" 'Disabled' 'Disable the RemoteRegistry service'
}

$outObj = [pscustomobject]@{
  benchmarkId = 'cis-windows-l1'
  benchmarkVersion = '1.0'
  checks = @($script:checks)
}
Write-Output '---VITRINE_CIS_JSON_START---'
Write-Output ($outObj | ConvertTo-Json -Depth 5 -Compress)
Write-Output '---VITRINE_CIS_JSON_END---'
`;

const LINUX_CIS_SCRIPT = String.raw`#!/usr/bin/env bash
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

python3 - <<'PY' 2>/dev/null || {
import json, os, shutil, stat, subprocess

checks = []
def add(cid, sec, title, status, obs, exp, rem):
    checks.append({
        "controlId": cid,
        "section": sec,
        "title": title,
        "level": 1,
        "status": status,
        "observed": str(obs),
        "expected": str(exp),
        "remediation": str(rem),
    })

def run(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=8)
        return p.returncode, (p.stdout or "").strip()
    except Exception as e:
        return 1, str(e)

# 1. Host Firewall Active
fw_ok = False
fw_obs = "none"
if shutil.which("ufw"):
    rc, out = run(["ufw", "status"])
    if rc == 0 and "Status: active" in out:
        fw_ok = True
    fw_obs = out.splitlines()[0] if out else "ufw inactive"
elif shutil.which("firewall-cmd"):
    rc, out = run(["firewall-cmd", "--state"])
    if rc == 0 and "running" in out:
        fw_ok = True
    fw_obs = f"firewalld={out}"
elif shutil.which("nft"):
    rc, out = run(["nft", "list", "ruleset"])
    if rc == 0 and "hook input" in out:
        fw_ok = True
        fw_obs = "nftables rules active"
add("LNX-L1-3.5", "Host Firewall", "Host firewall (UFW / firewalld / nftables) active",
    "pass" if fw_ok else "fail", fw_obs, "Active firewall", "Enable ufw or firewalld with default deny incoming")

# 2. SSH PermitRootLogin & PermitEmptyPasswords (prefer effective sshd -T, else first-match-wins)
rc_st, out_st = run(["sshd", "-T"])
if rc_st == 0 and out_st:
    kv = {}
    for l in out_st.splitlines():
        parts = l.strip().split(None, 1)
        if len(parts) == 2:
            kv[parts[0].lower()] = parts[1].lower()
    eff_root = kv.get("permitrootlogin", "unset (default prohibit-password)")
    eff_emp = kv.get("permitemptypasswords", "no (default)")
    add("LNX-L1-5.2.8", "SSH Hardening", "SSH root login disabled (PermitRootLogin no)",
        "pass" if eff_root == "no" else "fail", eff_root, "no", "Set PermitRootLogin no in /etc/ssh/sshd_config")
    add("LNX-L1-5.2.9", "SSH Hardening", "SSH empty passwords forbidden (PermitEmptyPasswords no)",
        "pass" if eff_emp.startswith("no") else "fail", eff_emp, "no", "Set PermitEmptyPasswords no in /etc/ssh/sshd_config")
else:
    sshd_cfg = ""
    for p in ["/etc/ssh/sshd_config"] + sorted([os.path.join("/etc/ssh/sshd_config.d", f) for f in os.listdir("/etc/ssh/sshd_config.d")] if os.path.isdir("/etc/ssh/sshd_config.d") else []):
        try:
            sshd_cfg += "\n" + open(p, "r", errors="ignore").read()
        except Exception:
            pass
    if sshd_cfg:
        lines = [l.strip() for l in sshd_cfg.splitlines() if l.strip() and not l.strip().startswith("#")]
        # OpenSSH uses first-match-wins semantics for global directives
        root_vals = [l.split(None, 1)[1].lower() for l in lines if l.lower().startswith("permitrootlogin ")]
        first_root = root_vals[0] if root_vals else "unset (default prohibit-password)"
        add("LNX-L1-5.2.8", "SSH Hardening", "SSH root login disabled (PermitRootLogin no)",
            "pass" if first_root == "no" else "fail", first_root, "no", "Set PermitRootLogin no in /etc/ssh/sshd_config")
        emp_vals = [l.split(None, 1)[1].lower() for l in lines if l.lower().startswith("permitemptypasswords ")]
        first_emp = emp_vals[0] if emp_vals else "no (default)"
        add("LNX-L1-5.2.9", "SSH Hardening", "SSH empty passwords forbidden (PermitEmptyPasswords no)",
            "pass" if first_emp.startswith("no") else "fail", first_emp, "no", "Set PermitEmptyPasswords no in /etc/ssh/sshd_config")
    else:
        add("LNX-L1-5.2.8", "SSH Hardening", "SSH root login disabled", "na", "sshd not configured", "PermitRootLogin no", "")
        add("LNX-L1-5.2.9", "SSH Hardening", "SSH empty passwords forbidden", "na", "sshd not configured", "PermitEmptyPasswords no", "")

# 3. File permissions on /etc/passwd and /etc/shadow
try:
    st_p = os.stat("/etc/passwd")
    mode_p = stat.S_IMODE(st_p.st_mode)
    add("LNX-L1-6.1.2", "File Permissions", "/etc/passwd permissions <= 0644 root:root",
        "pass" if (st_p.st_uid == 0 and (mode_p & 0o133) == 0) else "fail",
        oct(mode_p), "0644 root:root", "chown root:root /etc/passwd && chmod 0644 /etc/passwd")
except Exception as e:
    add("LNX-L1-6.1.2", "File Permissions", "/etc/passwd permissions", "warn", str(e), "0644", "")

try:
    st_s = os.stat("/etc/shadow")
    mode_s = stat.S_IMODE(st_s.st_mode)
    add("LNX-L1-6.1.4", "File Permissions", "/etc/shadow permissions <= 0640 and no world access",
        "pass" if (st_s.st_uid == 0 and (mode_s & 0o137) == 0) else "fail",
        oct(mode_s), "0640 or 0600 root", "chmod 0640 /etc/shadow")
except Exception as e:
    add("LNX-L1-6.1.4", "File Permissions", "/etc/shadow permissions", "warn", str(e), "0640", "")

# 4. ASLR & SUID Core Dumps via /proc/sys
def read_proc(path):
    try:
        return open(path).read().strip()
    except Exception:
        return ""

aslr = read_proc("/proc/sys/kernel/randomize_va_space")
add("LNX-L1-1.5.3", "Kernel Hardening", "ASLR enabled (kernel.randomize_va_space = 2)",
    "pass" if aslr == "2" else "fail", aslr or "unknown", "2", "sysctl -w kernel.randomize_va_space=2")

suid_dump = read_proc("/proc/sys/fs/suid_dumpable")
add("LNX-L1-1.5.1", "Kernel Hardening", "SUID core dumps disabled (fs.suid_dumpable = 0)",
    "pass" if suid_dump == "0" else "fail", suid_dump or "unknown", "0", "sysctl -w fs.suid_dumpable=0")

# 5. Time Synchronization
rc_t, out_t = run(["systemctl", "is-active", "systemd-timesyncd", "chronyd", "ntp"])
t_ok = ("active" in out_t.splitlines())
add("LNX-L1-2.1.1", "Time Sync", "Time synchronization daemon active",
    "pass" if t_ok else "warn", out_t.replace("\n", ",") or "inactive", "active", "Enable systemd-timesyncd or chronyd")

# 6. UID 0 uniqueness
try:
    uid0 = [line.split(":")[0] for line in open("/etc/passwd") if len(line.split(":")) > 2 and line.split(":")[2] == "0"]
    add("LNX-L1-6.2.9", "User Accounts", "root is the only UID 0 account",
        "pass" if uid0 == ["root"] else "fail", ",".join(uid0), "root", "Remove non-root UID 0 privileges")
except Exception as e:
    add("LNX-L1-6.2.9", "User Accounts", "root is the only UID 0 account", "warn", str(e), "root", "")

# 7. Root / Volume Disk Encryption (LUKS)
rc_l, out_l = run(["lsblk", "-o", "TYPE"])
has_crypt = "crypt" in out_l.splitlines()
add("LNX-L1-1.1", "Storage Encryption", "Encrypted block volume (dm-crypt/LUKS) detected",
    "pass" if has_crypt else "warn", "dm-crypt present" if has_crypt else "no crypt mapper device", "crypt volume", "Deploy LUKS full-disk encryption where required")

print("---VITRINE_CIS_JSON_START---")
print(json.dumps({"benchmarkId": "cis-linux-l1", "benchmarkVersion": "1.0", "checks": checks}))
print("---VITRINE_CIS_JSON_END---")
PY
  echo "ERROR: python3 is required to execute the Linux CIS Level 1 audit script." >&2
  exit 1
}
`;

const MACOS_CIS_SCRIPT = String.raw`#!/usr/bin/env bash
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

python3 - <<'PY'
import json, subprocess

checks = []
def add(cid, sec, title, status, obs, exp, rem):
    checks.append({
        "controlId": cid,
        "section": sec,
        "title": title,
        "level": 1,
        "status": status,
        "observed": str(obs),
        "expected": str(exp),
        "remediation": str(rem),
    })

def run(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
        return p.returncode, (p.stdout or "").strip()
    except Exception as e:
        return 1, str(e)

_, fv = run(["fdesetup", "status"])
add("MAC-L1-2.6.1", "Storage Encryption", "FileVault full-disk encryption enabled",
    "pass" if "FileVault is On" in fv else "fail", fv, "FileVault is On", "Enable FileVault via System Settings or fdesetup enable")

_, fw = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
fw_on = "enabled" in fw.lower()
add("MAC-L1-2.5.1", "Firewall", "macOS Application Firewall enabled",
    "pass" if fw_on else "fail", fw, "Firewall enabled", "socketfilterfw --setglobalstate on")

_, gk = run(["spctl", "--status"])
gk_on = "assessments enabled" in gk.lower()
add("MAC-L1-2.5.2", "Gatekeeper", "Gatekeeper assessments enabled",
    "pass" if gk_on else "fail", gk, "assessments enabled", "spctl --master-enable")

_, sip = run(["csrutil", "status"])
sip_on = "enabled" in sip.lower()
add("MAC-L1-5.1.1", "System Integrity", "System Integrity Protection (SIP) enabled",
    "pass" if sip_on else "fail", sip, "enabled", "Re-enable SIP in macOS Recovery")

_, ssh = run(["systemsetup", "-getremotelogin"])
ssh_off = "off" in ssh.lower()
add("MAC-L1-2.3.3.1", "Remote Services", "Remote Login (SSH) disabled when unneeded",
    "pass" if ssh_off else "warn", ssh, "Off", "systemsetup -setremotelogin off")

_, upd = run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"])
add("MAC-L1-1.2", "Software Updates", "Automatic macOS update checks enabled",
    "pass" if upd.strip() == "1" else "fail", upd, "1", "defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true")

_, guest = run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"])
guest_off = guest.strip() in ("0", "") or "does not exist" in guest.lower()
add("MAC-L1-2.10", "User Accounts", "macOS Guest user account disabled",
    "pass" if guest_off else "fail", guest, "0", "defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false")

_, ev = run(["systemsetup", "-getremoteappleevents"])
ev_off = "off" in ev.lower()
add("MAC-L1-2.3.3.2", "Remote Services", "Remote Apple Events disabled",
    "pass" if ev_off else "fail", ev, "Off", "systemsetup -setremoteappleevents off")

print("---VITRINE_CIS_JSON_START---")
print(json.dumps({"benchmarkId": "cis-macos-l1", "benchmarkVersion": "1.0", "checks": checks}))
print("---VITRINE_CIS_JSON_END---")
PY
`;

export function getCisBenchmarkForOs(osFamily: CisOsFamily): CisBenchmarkSpec {
  if (osFamily === 'linux') {
    return {
      id: 'cis-linux-l1',
      version: '1.0',
      osFamily: 'linux',
      language: 'bash',
      code: LINUX_CIS_SCRIPT
    };
  }
  if (osFamily === 'macos') {
    return {
      id: 'cis-macos-l1',
      version: '1.0',
      osFamily: 'macos',
      language: 'bash',
      code: MACOS_CIS_SCRIPT
    };
  }
  return {
    id: 'cis-windows-l1',
    version: '1.0',
    osFamily: 'windows',
    language: 'powershell',
    code: WINDOWS_CIS_SCRIPT
  };
}

export function dispatchCisAuditForDevice(deviceId: string, triggeredBy: string): {
  runId: string;
  taskId: string;
  benchmarkId: string;
  osFamily: CisOsFamily;
} {
  const device = db.prepare('SELECT id, tenant_id, os_type, hostname, lifecycle_state FROM devices WHERE id = ?').get(deviceId) as any;
  if (!device) throw new Error('Device not found.');
  if (device.tenant_id === QUICKSUPPORT_SANDBOX_TENANT_ID) {
    throw new Error('CIS benchmark scans are disabled for temporary QuickSupport sessions.');
  }

  const osFamily = normalizeCisOsFamily(device.os_type);
  const spec = getCisBenchmarkForOs(osFamily);
  const runId = `cis-${crypto.randomUUID().slice(0, 12)}`;
  const taskId = `task-cis-${crypto.randomUUID().slice(0, 10)}`;

  db.prepare(`
    INSERT INTO cis_scan_runs (id, device_id, tenant_id, benchmark_id, benchmark_version, os_family, task_id, status, triggered_by)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?)
  `).run(runId, device.id, device.tenant_id, spec.id, spec.version, osFamily, taskId, triggeredBy);

  const payloadStr = JSON.stringify({
    cisRunId: runId,
    benchmarkId: spec.id,
    language: spec.language,
    shell: spec.language,
    code: spec.code,
    runAs: 'system',
    timeoutSec: 90
  });

  let signingActive = false;
  if (spec.language === 'powershell') {
    try {
      const sRow = db
        .prepare('SELECT code_signing_enabled, code_signing_sign_scripts, code_signing_url FROM settings WHERE id = 1')
        .get() as { code_signing_enabled?: number; code_signing_sign_scripts?: number; code_signing_url?: string } | undefined;
      signingActive = Boolean(sRow?.code_signing_enabled && sRow?.code_signing_sign_scripts && sRow?.code_signing_url);
    } catch {
      signingActive = false;
    }
  }

  if (spec.language === 'powershell' && signingActive) {
    void codeSigningService
      .wrapPowerShellExecutionIfSigningEnabled(spec.code)
      .then((wrapped) => {
        const signedPayloadStr = JSON.stringify({
          cisRunId: runId,
          benchmarkId: spec.id,
          language: spec.language,
          shell: spec.language,
          code: wrapped.command,
          runAs: 'system',
          timeoutSec: 90
        });
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
          VALUES (?, ?, ?, 'script', ?, 'queued', ?)
        `).run(taskId, device.id, device.tenant_id, signedPayloadStr, triggeredBy);
        agentSocketHub.dispatchTaskIfConnected(device.id, {
          id: taskId,
          task_type: 'script',
          payload_json: signedPayloadStr
        });
      })
      .catch(() => {
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
          VALUES (?, ?, ?, 'script', ?, 'queued', ?)
        `).run(taskId, device.id, device.tenant_id, payloadStr, triggeredBy);
        agentSocketHub.dispatchTaskIfConnected(device.id, {
          id: taskId,
          task_type: 'script',
          payload_json: payloadStr
        });
      });
    return { runId, taskId, benchmarkId: spec.id, osFamily };
  }

  db.prepare(`
    INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
    VALUES (?, ?, ?, 'script', ?, 'queued', ?)
  `).run(taskId, device.id, device.tenant_id, payloadStr, triggeredBy);

  agentSocketHub.dispatchTaskIfConnected(device.id, {
    id: taskId,
    task_type: 'script',
    payload_json: payloadStr
  });

  return { runId, taskId, benchmarkId: spec.id, osFamily };
}

export function dispatchCisAuditForFleet(actor: AuthenticatedUser, tenantId?: string | null): {
  dispatched: number;
  runs: Array<{ deviceId: string; runId: string; taskId: string }>;
} {
  const allowed = getAllowedTenantIds(actor);
  let targetTenants: string[] | null = allowed;
  if (tenantId && tenantId !== 'all') {
    if (!canUserAccessTenant(actor, tenantId)) {
      throw new Error('Forbidden: requested tenant is outside your access scope.');
    }
    targetTenants = [tenantId];
  }

  let devices: Array<{ id: string }>;
  if (targetTenants !== null) {
    if (targetTenants.length === 0) return { dispatched: 0, runs: [] };
    devices = db
      .prepare(
        `SELECT id FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND tenant_id != ? AND tenant_id IN (${targetTenants.map(() => '?').join(',')})`
      )
      .all(QUICKSUPPORT_SANDBOX_TENANT_ID, ...targetTenants) as Array<{ id: string }>;
  } else {
    devices = db
      .prepare("SELECT id FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND tenant_id != ?")
      .all(QUICKSUPPORT_SANDBOX_TENANT_ID) as Array<{ id: string }>;
  }

  const runs: Array<{ deviceId: string; runId: string; taskId: string }> = [];
  for (const d of devices) {
    try {
      const r = dispatchCisAuditForDevice(d.id, actor.username);
      runs.push({ deviceId: d.id, runId: r.runId, taskId: r.taskId });
    } catch {
      // Skip unsupported devices cleanly
    }
  }
  return { dispatched: runs.length, runs };
}

function parseCisPayloadFromStdout(stdout: string): { benchmarkId?: string; checks: CisControlResultInput[] } | null {
  const startMarker = '---VITRINE_CIS_JSON_START---';
  const endMarker = '---VITRINE_CIS_JSON_END---';
  const sIdx = stdout.indexOf(startMarker);
  const eIdx = stdout.indexOf(endMarker);
  if (sIdx < 0 || eIdx <= sIdx) return null;
  const jsonText = stdout.slice(sIdx + startMarker.length, eIdx).trim();
  if (!jsonText) return null;
  try {
    const parsed = JSON.parse(jsonText);
    const rawChecks = Array.isArray(parsed?.checks) ? parsed.checks : [];
    const checks: CisControlResultInput[] = [];
    for (const c of rawChecks) {
      if (!c || !c.controlId || !c.title) continue;
      const rawSt = String(c.status || 'warn').toLowerCase();
      const status: CisCheckStatus =
        rawSt === 'pass' || rawSt === 'passed'
          ? 'pass'
          : rawSt === 'fail' || rawSt === 'failed'
            ? 'fail'
            : rawSt === 'na' || rawSt === 'skipped'
              ? 'na'
              : 'warn';
      checks.push({
        controlId: String(c.controlId).slice(0, 64),
        section: String(c.section || 'General').slice(0, 80),
        title: String(c.title).slice(0, 200),
        level: Number(c.level || 1) === 2 ? 2 : 1,
        status,
        observed: c.observed !== undefined ? String(c.observed).slice(0, 400) : '',
        expected: c.expected !== undefined ? String(c.expected).slice(0, 400) : '',
        remediation: c.remediation !== undefined ? String(c.remediation).slice(0, 500) : ''
      });
    }
    return {
      benchmarkId: parsed?.benchmarkId ? String(parsed.benchmarkId) : undefined,
      checks
    };
  } catch {
    return null;
  }
}

export function ingestCisAuditTaskResult(
  taskRow: { id: string; device_id: string; payload_json?: string | null },
  stdout: string,
  stderr: string,
  finalStatus: string
): boolean {
  let payload: any = {};
  try {
    payload = JSON.parse(String(taskRow.payload_json || '{}'));
  } catch {
    return false;
  }
  const cisRunId = String(payload?.cisRunId || '').trim();
  if (!cisRunId) return false;

  const runRow = db.prepare('SELECT * FROM cis_scan_runs WHERE id = ?').get(cisRunId) as any;
  if (!runRow) return false;

  const parsed = parseCisPayloadFromStdout(stdout || '');
  if (!parsed || parsed.checks.length === 0 || finalStatus === 'failed') {
    const errMsg = (stderr || stdout || 'CIS benchmark script did not return valid compliance output.').trim().slice(0, 500);
    db.prepare(`
      UPDATE cis_scan_runs
      SET status = 'failed',
          error_message = ?,
          completed_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(errMsg, cisRunId);
    return true;
  }

  const total = parsed.checks.length;
  let passed = 0;
  let failed = 0;
  let warn = 0;
  let na = 0;
  for (const ch of parsed.checks) {
    if (ch.status === 'pass') passed++;
    else if (ch.status === 'fail') failed++;
    else if (ch.status === 'na') na++;
    else warn++;
  }
  const scorable = passed + failed + warn;
  const scorePct = scorable > 0 ? Number(((passed / scorable) * 100).toFixed(1)) : 100;

  const txn = db.transaction(() => {
    db.prepare('DELETE FROM cis_check_results WHERE run_id = ?').run(cisRunId);
    const ins = db.prepare(`
      INSERT INTO cis_check_results (id, run_id, device_id, control_id, title, section, level, status, observed_value, expected_value, remediation_hint)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const ch of parsed.checks) {
      ins.run(
        `cischk-${crypto.randomUUID().slice(0, 12)}`,
        cisRunId,
        runRow.device_id,
        ch.controlId,
        ch.title,
        ch.section,
        ch.level || 1,
        ch.status,
        ch.observed || '',
        ch.expected || '',
        ch.remediation || ''
      );
    }

    db.prepare(`
      UPDATE cis_scan_runs
      SET status = 'completed',
          benchmark_id = COALESCE(?, benchmark_id),
          total_checks = ?,
          passed_checks = ?,
          failed_checks = ?,
          warn_checks = ?,
          skipped_checks = ?,
          score_pct = ?,
          error_message = NULL,
          completed_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(parsed.benchmarkId || null, total, passed, failed, warn, na, scorePct, cisRunId);

    db.prepare(`
      UPDATE devices
      SET cis_score_pct = ?,
          cis_last_scan_at = CURRENT_TIMESTAMP,
          cis_benchmark_id = ?,
          cis_failed_count = ?
      WHERE id = ?
    `).run(scorePct, parsed.benchmarkId || runRow.benchmark_id, failed, runRow.device_id);
  });

  txn();
  return true;
}

export function getDeviceCisSummary(deviceId: string) {
  const latestCompleted = db
    .prepare(
      `SELECT * FROM cis_scan_runs WHERE device_id = ? AND status = 'completed' ORDER BY completed_at DESC, started_at DESC LIMIT 1`
    )
    .get(deviceId) as any;
  const latestRun =
    db.prepare('SELECT * FROM cis_scan_runs WHERE device_id = ? ORDER BY started_at DESC LIMIT 1').get(deviceId) as any;
  const targetForChecks = latestCompleted || latestRun;
  const checks = targetForChecks
    ? (db.prepare('SELECT * FROM cis_check_results WHERE run_id = ? ORDER BY control_id ASC').all(targetForChecks.id) as any[])
    : [];
  const history = db
    .prepare(
      'SELECT id, benchmark_id, benchmark_version, os_family, status, total_checks, passed_checks, failed_checks, warn_checks, score_pct, triggered_by, started_at, completed_at, error_message FROM cis_scan_runs WHERE device_id = ? ORDER BY started_at DESC LIMIT 10'
    )
    .all(deviceId) as any[];
  const devRow = db
    .prepare('SELECT cis_score_pct, cis_last_scan_at, cis_benchmark_id, cis_failed_count FROM devices WHERE id = ?')
    .get(deviceId) as any;

  return {
    summary: devRow || null,
    latestRun: latestRun || null,
    latestCompletedRun: latestCompleted || null,
    checks,
    history
  };
}

export function getFleetCisSummary(tenantId?: string | null, allowedTenants: string[] | null = null) {
  let scopedIds: string[] | null = null;
  if (allowedTenants !== null) {
    if (allowedTenants.length === 0) scopedIds = ['__NONE__'];
    else if (tenantId && tenantId !== 'all') scopedIds = allowedTenants.includes(tenantId) ? [tenantId] : ['__NONE__'];
    else scopedIds = allowedTenants;
  } else if (tenantId && tenantId !== 'all') {
    scopedIds = [tenantId];
  }

  const where =
    scopedIds && scopedIds.length > 0
      ? `WHERE COALESCE(lifecycle_state, 'active') = 'active' AND tenant_id != ? AND tenant_id IN (${scopedIds.map(() => '?').join(',')})`
      : "WHERE COALESCE(lifecycle_state, 'active') = 'active' AND tenant_id != ?";
  const params = scopedIds && scopedIds.length > 0 ? [QUICKSUPPORT_SANDBOX_TENANT_ID, ...scopedIds] : [QUICKSUPPORT_SANDBOX_TENANT_ID];

  const rows = db
    .prepare(`SELECT id, hostname, os_type, tenant_id, cis_score_pct, cis_last_scan_at, cis_benchmark_id, cis_failed_count FROM devices ${where}`)
    .all(...params) as any[];

  const scanned = rows.filter((r) => r.cis_score_pct !== null && r.cis_score_pct !== undefined);
  const avgScore =
    scanned.length > 0
      ? Number((scanned.reduce((acc, r) => acc + Number(r.cis_score_pct || 0), 0) / scanned.length).toFixed(1))
      : null;

  return {
    totalDevices: rows.length,
    scannedDevices: scanned.length,
    averageScorePct: avgScore,
    passingDevices: scanned.filter((r) => Number(r.cis_score_pct) >= 80).length,
    devices: rows
  };
}

export function clearDeviceCisResults(
  deviceId: string,
  actorUsername = 'admin'
): { success: boolean; deviceId: string } {
  const dev = db.prepare('SELECT id, hostname FROM devices WHERE id = ?').get(deviceId) as
    | { id: string; hostname?: string }
    | undefined;
  if (!dev) {
    throw new Error('Device not found.');
  }

  const txn = db.transaction(() => {
    db.prepare('DELETE FROM cis_check_results WHERE device_id = ?').run(deviceId);
    db.prepare('DELETE FROM cis_scan_runs WHERE device_id = ?').run(deviceId);
    db.prepare(
      `UPDATE devices
       SET cis_score_pct = NULL,
           cis_benchmark_id = NULL,
           cis_last_scan_at = NULL,
           cis_failed_count = 0
       WHERE id = ?`
    ).run(deviceId);
    db.prepare(
      `INSERT INTO audit_logs (id, username, device_id, action, details)
       VALUES (?, ?, ?, 'CIS Benchmark Results Cleared', ?)`
    ).run(
      `aud-cis-clr-${crypto.randomUUID().slice(0, 8)}`,
      actorUsername,
      deviceId,
      `Cleared CIS Level 1 compliance scan history and score badge for ${dev.hostname || deviceId}.`
    );
  });
  txn();

  return { success: true, deviceId };
}
