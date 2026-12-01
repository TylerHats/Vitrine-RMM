import crypto from 'crypto';
import { db } from '../../db/index.js';
import { executeOnDevice } from '../meshcentral/index.js';
import { encryptVaultSecret } from '../vault/index.js';
import { extractJsonBetweenMarkers } from './deviceTools.js';
import { resolveEffectiveDevicePolicy } from '../policy/index.js';

export interface DeepScanResult {
  success: boolean;
  osProductKeyCaptured?: boolean;
  smartCount: number;
  driverCount: number;
  avCount: number;
  rebootReasons: string[];
  packagesUpdated: number;
  error?: string;
}

/**
 * Runs a live hardware, SMART, OEM driver, OS product key, AV/EDR, pending reboot,
 * and unified package-manager inventory scan on an online endpoint via WSS/MS2.
 */
export async function runDeepHardwareAndPackageScan(dev: any): Promise<DeepScanResult> {
  const osNorm = String(dev.os_type || '').toLowerCase();
  const isWin = osNorm === 'windows';
  const isMac = osNorm === 'macos';

  const cmd = isWin
    ? `
$out = @{}
# 1. OS Product Key (OA3x OEM + DigitalProductId fallback)
$pk = ''
try { $pk = (Get-CimInstance -ClassName SoftwareLicensingService -ErrorAction SilentlyContinue).OA3xOriginalProductKey } catch {}
if (-not $pk) {
  try {
    $raw = (Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -Name DigitalProductId -ErrorAction SilentlyContinue).DigitalProductId
    if ($raw -and $raw.Length -ge 67) {
      $chars = 'BCDFGHJKMPQRTVWXY2346789'
      $isWin8 = [int]($raw[66] / 6) -band 1
      $raw[66] = ($raw[66] -band 0xf7) -bor (($isWin8 -band 2) * 4)
      $key = ''
      for ($i = 24; $i -ge 0; $i--) {
        $cur = 0
        for ($j = 14; $j -ge 0; $j--) {
          $cur = $cur * 256
          $cur = $raw[$j + 52] + $cur
          $raw[$j + 52] = [math]::Floor([double]$cur / 24)
          $cur = $cur % 24
        }
        $key = $chars[$cur] + $key
      }
      if ($isWin8 -eq 1) {
        $last = $chars.IndexOf($key[0])
        $key = $key.Substring(1, $last) + 'N' + $key.Substring($last + 1)
      }
      $pk = ($key -replace '(.{5})(?=.)', '$1-')
    }
  } catch {}
}
$out.osProductKey = [string]$pk

# 2. Physical Disk SMART Telemetry
$smartList = @()
try {
  Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
    $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
    $smartList += @{
      model = [string]$_.FriendlyName
      mediaType = [string]$_.MediaType
      busType = [string]$_.BusType
      health = [string]$_.HealthStatus
      sizeGb = [math]::Round(($_.Size / 1GB), 1)
      temperatureC = if ($rel) { $rel.Temperature } else { $null }
      wearPct = if ($rel) { $rel.Wear } else { $null }
      powerOnHours = if ($rel) { $rel.PowerOnHours } else { $null }
      readErrors = if ($rel) { $rel.ReadErrorsTotal } else { $null }
      writeErrors = if ($rel) { $rel.WriteErrorsTotal } else { $null }
    }
  }
} catch {}
$out.smart = $smartList

# 3. OEM Hardware Drivers
$drvList = @()
try {
  $drvList = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
    Where-Object { $_.DeviceName -and $_.DriverProviderName -and $_.DriverProviderName -ne 'Microsoft' } |
    Select-Object -First 80 | ForEach-Object {
      @{
        device = [string]$_.DeviceName
        provider = [string]$_.DriverProviderName
        version = [string]$_.DriverVersion
        date = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { '' }
        deviceClass = [string]$_.DeviceClass
      }
    })
} catch {}
$out.drivers = $drvList

# 4. Pending Reboot Reasons
$reasons = @()
if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') { $reasons += 'CBS Component RebootPending' }
if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') { $reasons += 'Windows Update RebootRequired' }
try {
  $pf = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
  if ($pf) { $reasons += 'PendingFileRenameOperations queued' }
} catch {}
try {
  $act = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName').ComputerName
  $pend = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName').ComputerName
  if ($act -ne $pend) { $reasons += "Pending Computer Rename ($act -> $pend)" }
} catch {}
$out.rebootReasons = $reasons

# 5. Antivirus / EDR Products
$avList = @()
try {
  Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object {
    $enabled = (($_.productState -band 0x1000) -ne 0)
    $upToDate = (($_.productState -band 0x10) -eq 0)
    $avList += @{ name = [string]$_.displayName; enabled = $enabled; upToDate = $upToDate; stateHex = ('0x{0:X}' -f $_.productState) }
  }
} catch {}
try {
  $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
  if ($mp) {
    $avList += @{
      name = 'Microsoft Defender Antivirus'
      enabled = [bool]$mp.RealTimeProtectionEnabled
      upToDate = (-not $mp.AntivirusSignatureAge -or $mp.AntivirusSignatureAge -le 3)
      amRunningMode = [string]$mp.AMRunningMode
      signatureVersion = [string]$mp.AntivirusSignatureVersion
    }
  }
} catch {}
$out.avProducts = $avList

# 6. Packages + Silent Uninstall Strings
$pkgs = @()
$regPaths = @(
  'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
)
foreach ($rp in $regPaths) {
  Get-ItemProperty $rp -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object -First 140 | ForEach-Object {
    $u = if ($_.QuietUninstallString) { [string]$_.QuietUninstallString } elseif ($_.UninstallString) { [string]$_.UninstallString } else { '' }
    $pm = if ($u -match 'msiexec') { 'msi' } else { 'win32' }
    $pkgs += @{
      name = [string]$_.DisplayName
      version = [string]($_.DisplayVersion)
      publisher = [string]($_.Publisher)
      packageManager = $pm
      uninstallCommand = $u
    }
  }
}
$out.packages = $pkgs
Write-Output '__VITRINE_JSON__'
$out | ConvertTo-Json -Depth 5 -Compress
Write-Output '__VITRINE_END__'
`
    : isMac
      ? `python3 - <<'PY'
import json, subprocess, os
out = {"osProductKey": "", "smart": [], "drivers": [], "rebootReasons": [], "avProducts": [], "packages": []}
try:
  sp = subprocess.check_output(["system_profiler", "SPSerialATADataType", "SPNVMeDataType", "-json"], stderr=subprocess.DEVNULL, text=True)
  out["smart"].append({"model": "Apple Storage", "health": "Healthy", "raw": sp[:300]})
except Exception: pass
try:
  out["osProductKey"] = subprocess.check_output(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], stderr=subprocess.DEVNULL, text=True).split('IOPlatformUUID" = "')[1].split('"')[0]
except Exception: pass
try:
  if subprocess.call(["pgrep", "-x", "falcon-sensor"], stdout=subprocess.DEVNULL) == 0:
    out["avProducts"].append({"name": "CrowdStrike Falcon", "enabled": True, "upToDate": True})
  if subprocess.call(["pgrep", "-f", "mdatp"], stdout=subprocess.DEVNULL) == 0:
    out["avProducts"].append({"name": "Microsoft Defender", "enabled": True, "upToDate": True})
except Exception: pass
try:
  if os.path.exists("/opt/homebrew/bin/brew") or os.path.exists("/usr/local/bin/brew"):
    bw = subprocess.check_output(["brew", "list", "--versions"], stderr=subprocess.DEVNULL, text=True)
    for l in bw.splitlines()[:120]:
      p = l.split()
      if p: out["packages"].append({"name": p[0], "version": p[1] if len(p)>1 else "", "publisher": "Homebrew", "packageManager": "brew", "uninstallCommand": f"brew uninstall {p[0]}"})
  if os.path.exists("/Applications"):
    for app_name in sorted(os.listdir("/Applications"))[:120]:
      if app_name.endswith(".app"):
        out["packages"].append({"name": app_name[:-4], "version": "", "publisher": "macOS Application", "packageManager": "app", "uninstallCommand": ""})
except Exception: pass
print("__VITRINE_JSON__")
print(json.dumps(out))
print("__VITRINE_END__")
PY`
      : `python3 - <<'PY'
import json, os, shutil, subprocess
out = {"osProductKey": "", "smart": [], "drivers": [], "rebootReasons": [], "avProducts": [], "packages": []}
for p in ("/etc/machine-id", "/sys/class/dmi/id/product_uuid"):
  if os.path.exists(p):
    try:
      out["osProductKey"] = open(p).read().strip()
      break
    except Exception: pass
if os.path.exists("/var/run/reboot-required"):
  out["rebootReasons"].append("/var/run/reboot-required flagged by package manager")
if shutil.which("smartctl"):
  try:
    devs = subprocess.check_output(["smartctl", "--scan-open"], stderr=subprocess.DEVNULL, text=True)
    for l in devs.splitlines()[:6]:
      dev = l.split()[0]
      sj = subprocess.check_output(["smartctl", "-j", "-a", dev], stderr=subprocess.DEVNULL, text=True)
      d = json.loads(sj)
      out["smart"].append({
        "model": d.get("model_name") or dev,
        "mediaType": d.get("device", {}).get("type", "disk"),
        "health": "Healthy" if d.get("smart_status", {}).get("passed", True) else "Warning",
        "temperatureC": d.get("temperature", {}).get("current"),
        "powerOnHours": d.get("power_on_time", {}).get("hours"),
        "wearPct": d.get("nvme_smart_health_information_log", {}).get("percentage_used")
      })
  except Exception: pass
if not out["smart"]:
  for blk in os.listdir("/sys/block") if os.path.exists("/sys/block") else []:
    if blk.startswith(("sd", "nvme", "vd")):
      m = ""
      mp = f"/sys/block/{blk}/device/model"
      if os.path.exists(mp):
        try: m = open(mp).read().strip()
        except Exception: pass
      out["smart"].append({"model": m or blk, "mediaType": "nvme" if "nvme" in blk else "disk", "health": "Healthy"})
if shutil.which("lspci"):
  try:
    lp = subprocess.check_output(["lspci", "-k"], stderr=subprocess.DEVNULL, text=True)
    cur = ""
    for l in lp.splitlines():
      if not l.startswith(("\t", " ")): cur = l.strip()
      elif "Kernel driver in use:" in l and cur:
        out["drivers"].append({"device": cur[:80], "provider": "Linux Kernel", "version": l.split(":",1)[1].strip(), "date": "", "deviceClass": "PCI"})
  except Exception: pass
for svc, nm in [("mdatp","Microsoft Defender"),("falcon-sensor","CrowdStrike Falcon"),("sentinelagent","SentinelOne"),("clamav-daemon","ClamAV"),("wazuh-agent","Wazuh EDR")]:
  if subprocess.call(["systemctl", "is-active", "--quiet", svc]) == 0:
    out["avProducts"].append({"name": nm, "enabled": True, "upToDate": True})
if shutil.which("dpkg-query"):
  try:
    dq = subprocess.check_output(["dpkg-query", "-W", "-f=\${Package}\\t\${Version}\\t\${Maintainer}\\n"], stderr=subprocess.DEVNULL, text=True)
    for l in dq.splitlines()[:200]:
      c = l.split("\\t")
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": c[2] if len(c)>2 else "apt", "packageManager": "apt", "uninstallCommand": f"DEBIAN_FRONTEND=noninteractive apt-get remove -y {c[0]}"})
  except Exception: pass
elif shutil.which("rpm"):
  try:
    rq = subprocess.check_output(["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n"], stderr=subprocess.DEVNULL, text=True)
    for l in rq.splitlines()[:200]:
      c = l.split("\\t")
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": c[2] if len(c)>2 else "dnf", "packageManager": "dnf", "uninstallCommand": f"dnf remove -y {c[0]}"})
  except Exception: pass
elif shutil.which("pacman"):
  try:
    pq = subprocess.check_output(["pacman", "-Q"], stderr=subprocess.DEVNULL, text=True)
    for l in pq.splitlines()[:200]:
      c = l.split()
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": "Arch", "packageManager": "pacman", "uninstallCommand": f"pacman -R --noconfirm {c[0]}"})
  except Exception: pass
if shutil.which("snap"):
  try:
    for l in subprocess.check_output(["snap", "list"], stderr=subprocess.DEVNULL, text=True).splitlines()[1:40]:
      c = l.split()
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": "Snapcraft", "packageManager": "snap", "uninstallCommand": f"snap remove {c[0]}"})
  except Exception: pass
if shutil.which("flatpak"):
  try:
    for l in subprocess.check_output(["flatpak", "list", "--app", "--columns=application,version"], stderr=subprocess.DEVNULL, text=True).splitlines()[:40]:
      c = l.split("\\t")
      if len(c) >= 1 and c[0]: out["packages"].append({"name": c[0], "version": c[1] if len(c)>1 else "", "publisher": "Flatpak", "packageManager": "flatpak", "uninstallCommand": f"flatpak uninstall -y {c[0]}"})
  except Exception: pass
print("__VITRINE_JSON__")
print(json.dumps(out))
print("__VITRINE_END__")
PY`;

  const res = await executeOnDevice(dev.id, cmd, { runAs: 'system', timeoutMs: 28000 });
  if (!res.live || res.exitCode !== 0) {
    return {
      success: false,
      smartCount: 0,
      driverCount: 0,
      avCount: 0,
      rebootReasons: [],
      packagesUpdated: 0,
      error: res.output || 'Deep telemetry probe failed'
    };
  }
  const parsed = extractJsonBetweenMarkers(res.output);
  if (!parsed) {
    return {
      success: false,
      smartCount: 0,
      driverCount: 0,
      avCount: 0,
      rebootReasons: [],
      packagesUpdated: 0,
      error: 'Unable to parse deep scan JSON payload'
    };
  }

  const osKeyRaw = String(parsed.osProductKey || '').trim();
  const encKey = osKeyRaw ? encryptVaultSecret(osKeyRaw) : null;
  const smartArr = Array.isArray(parsed.smart) ? parsed.smart : [];
  const drvArr = Array.isArray(parsed.drivers) ? parsed.drivers : [];
  const avArr = Array.isArray(parsed.avProducts) ? parsed.avProducts : [];
  const reasonsArr = Array.isArray(parsed.rebootReasons) ? parsed.rebootReasons.map(String) : [];
  const pkgArr = Array.isArray(parsed.packages) ? parsed.packages : [];

  const smartHealth = smartArr.some((s: any) => /warn|fail|unhealth|crit/i.test(String(s.health || '')))
    ? 'Warning'
    : 'Healthy';

  db.prepare(`
    UPDATE devices SET
      os_product_key_encrypted = COALESCE(?, os_product_key_encrypted),
      smart_details_json = ?,
      smart_status = ?,
      oem_drivers_json = ?,
      av_products_json = ?,
      pending_reboot_reasons_json = ?,
      pending_reboot = CASE WHEN ? > 0 THEN 1 ELSE pending_reboot END,
      reboot_required = CASE WHEN ? > 0 THEN 1 ELSE reboot_required END
    WHERE id = ?
  `).run(
    encKey,
    JSON.stringify(smartArr.slice(0, 24)),
    smartHealth,
    JSON.stringify(drvArr.slice(0, 80)),
    JSON.stringify(avArr.slice(0, 20)),
    JSON.stringify(reasonsArr),
    reasonsArr.length,
    reasonsArr.length,
    dev.id
  );

  let packagesUpdated = 0;
  if (pkgArr.length > 0) {
    const tx = db.transaction((items: any[]) => {
      for (const pkg of items.slice(0, 250)) {
        const name = String(pkg.name || '').trim().slice(0, 180);
        if (!name) continue;
        const ver = String(pkg.version || 'unknown').slice(0, 80);
        const pub = String(pkg.publisher || 'Installed Package').slice(0, 120);
        const pm = String(pkg.packageManager || '').slice(0, 24);
        const unCmd = String(pkg.uninstallCommand || '').slice(0, 500);
        const existing = db
          .prepare('SELECT id FROM software_inventory WHERE device_id = ? AND LOWER(name) = LOWER(?) LIMIT 1')
          .get(dev.id, name) as { id: string } | undefined;
        if (existing) {
          db.prepare('UPDATE software_inventory SET version = ?, publisher = ?, package_manager = ?, uninstall_command = ? WHERE id = ?').run(
            ver,
            pub,
            pm,
            unCmd,
            existing.id
          );
        } else {
          db.prepare(`
            INSERT INTO software_inventory (id, device_id, name, version, publisher, package_manager, uninstall_command, install_date)
            VALUES (?, ?, ?, ?, ?, ?, ?, date('now'))
          `).run(`sw-${crypto.randomUUID().slice(0, 8)}`, dev.id, name, ver, pub, pm, unCmd);
        }
        packagesUpdated++;
      }
    });
    tx(pkgArr);
  }

  return {
    success: true,
    osProductKeyCaptured: Boolean(encKey),
    smartCount: smartArr.length,
    driverCount: drvArr.length,
    avCount: avArr.length,
    rebootReasons: reasonsArr,
    packagesUpdated
  };
}

export async function uninstallDeviceSoftwarePackage(dev: any, softRow: any, actorUsername = 'admin') {
  const pkgName = String(softRow.name || '').trim();
  const safePkg = pkgName.replace(/[^a-zA-Z0-9 ._+:-]/g, '').trim();
  const pm = String(softRow.package_manager || '').toLowerCase();
  const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
  const storedCmd = String(softRow.uninstall_command || '').trim();

  let cmd = '';
  if (isWin) {
    const msiGuid = storedCmd.match(/\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}/)?.[0];
    if (msiGuid) {
      cmd = `Start-Process msiexec.exe -ArgumentList '/x', '${msiGuid}', '/qn', '/norestart' -Wait -PassThru | ForEach-Object { exit $_.ExitCode }`;
    } else {
      const exeOnly = storedCmd.replace(/^"([^"]+)".*$/, '$1').split(/\s+/)[0].trim();
      const isTrustedSystemExe =
        exeOnly.length > 0 &&
        !/[&|;`$><^\r\n%'"]/.test(exeOnly) &&
        !/^(cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe|wscript|cscript|mshta)$/i.test(exeOnly.split('\\').pop() || '') &&
        /^[a-zA-Z]:\\(?:Program Files(?: \(x86\))?|ProgramData|Windows)\\.+\.exe$/i.test(exeOnly);

      if (isTrustedSystemExe) {
        cmd = `winget uninstall --name '${safePkg.replace(/'/g, "''")}' --silent --accept-source-agreements; if ($LASTEXITCODE -ne 0 -and (Test-Path -LiteralPath '${exeOnly.replace(/'/g, "''")}')) { Start-Process -FilePath '${exeOnly.replace(/'/g, "''")}' -ArgumentList '/S' -Wait -PassThru | ForEach-Object { exit $_.ExitCode } }`;
      } else {
        cmd = `winget uninstall --name '${safePkg.replace(/'/g, "''")}' --silent --accept-source-agreements`;
      }
    }
  } else {
    const cleanPosixPkg = pkgName.replace(/[^a-zA-Z0-9.+_-]/g, '');
    if (!cleanPosixPkg || cleanPosixPkg.startsWith('-')) {
      return { success: false, dispatchedLive: false, exitCode: 1, output: 'Invalid POSIX package identifier.' };
    }
    if (pm === 'snap') cmd = `snap remove '${cleanPosixPkg}'`;
    else if (pm === 'flatpak') cmd = `flatpak uninstall -y '${cleanPosixPkg}'`;
    else if (pm === 'brew') cmd = `brew uninstall '${cleanPosixPkg}'`;
    else if (pm === 'dnf') cmd = `dnf remove -y -- '${cleanPosixPkg}'`;
    else if (pm === 'pacman') cmd = `pacman -R --noconfirm -- '${cleanPosixPkg}'`;
    else cmd = `DEBIAN_FRONTEND=noninteractive apt-get remove -y -- '${cleanPosixPkg}' 2>/dev/null || dnf remove -y -- '${cleanPosixPkg}'`;
  }

  const execRes = await executeOnDevice(dev.id, cmd, { runAs: 'system', timeoutMs: 45000 });
  const succeeded = Boolean(execRes.live && execRes.exitCode === 0);
  if (succeeded) {
    if (softRow.id) {
      db.prepare('DELETE FROM software_inventory WHERE id = ?').run(softRow.id);
    }
    db.prepare("DELETE FROM shadow_it_detections WHERE device_id = ? AND LOWER(app_name) = LOWER(?)").run(dev.id, pkgName);
  }
  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, ?, 'Silent Package Uninstall Dispatched', ?)
  `).run(
    `aud-${crypto.randomUUID()}`,
    actorUsername,
    dev.id,
    `Uninstall '${pkgName}' on ${dev.hostname} (live=${execRes.live}, exit=${execRes.exitCode})`
  );
  return {
    success: succeeded || Boolean(execRes.queued),
    dispatchedLive: execRes.live,
    exitCode: execRes.exitCode,
    output: execRes.output
  };
}

const ALLOWED_DEFENDER_MAPS = new Set(['Disabled', 'Basic', 'Advanced']);

export async function enforceWindowsDefenderPolicy(dev: any, customPrefs?: Record<string, any>, actorUsername = 'admin') {
  if (String(dev.os_type || '').toLowerCase() !== 'windows') {
    return { success: false, error: 'Set-MpPreference Defender policy enforcement is Windows-specific.' };
  }
  const eff = resolveEffectiveDevicePolicy(dev.id);
  let polJson: Record<string, any> = {};
  try {
    polJson = eff.defenderPolicyJson ? JSON.parse(eff.defenderPolicyJson) : {};
  } catch {}
  const merged = { ...polJson, ...(customPrefs || {}) };

  const rtDisabled = merged.disableRealtime === true ? '$true' : '$false';
  const pua = merged.puaProtection === 0 ? 'Disabled' : 'Enabled';
  const maps = ALLOWED_DEFENDER_MAPS.has(String(merged.mapsReporting)) ? String(merged.mapsReporting) : 'Advanced';
  const exclusions = Array.isArray(merged.exclusionPaths)
    ? merged.exclusionPaths
        .map((p: any) => String(p).replace(/[\r\n\0]/g, '').trim())
        .filter(Boolean)
        .map((p: string) => `'${p.replace(/'/g, "''")}'`)
        .join(', ')
    : '';
  const asrIds = Array.isArray(merged.asrRuleIds)
    ? merged.asrRuleIds.map((id: any) => `'${String(id).replace(/[^a-fA-F0-9-]/g, '')}'`).filter((s: string) => s.length > 2).join(', ')
    : '';

  const ps = `
Set-MpPreference -DisableRealtimeMonitoring ${rtDisabled} -PUAProtection ${pua} -MAPSReporting ${maps} -SubmitSamplesConsent SendSafeSamples -DisableBehaviorMonitoring $false -DisableIOAVProtection $false
${exclusions ? `Set-MpPreference -ExclusionPath @(${exclusions})` : ''}
${asrIds ? `Set-MpPreference -AttackSurfaceReductionRules_Ids @(${asrIds}) -AttackSurfaceReductionRules_Actions Enabled` : ''}
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureVersion, AMRunningMode | ConvertTo-Json -Compress
`;
  const res = await executeOnDevice(dev.id, ps, { runAs: 'system', timeoutMs: 25000 });
  if (res.live && res.exitCode === 0) {
    db.prepare("UPDATE devices SET edr_status = 'Active & Policy Enforced' WHERE id = ?").run(dev.id);
  }
  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, ?, 'Windows Defender Policy Enforced', ?)
  `).run(
    `aud-${crypto.randomUUID()}`,
    actorUsername,
    dev.id,
    `Applied Windows Defender baseline (PUA=${pua}, MAPS=${maps}) on ${dev.hostname}`
  );
  return {
    success: Boolean(res.live && res.exitCode === 0),
    output: res.output
  };
}
