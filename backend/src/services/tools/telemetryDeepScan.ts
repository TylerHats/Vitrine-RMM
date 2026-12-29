import crypto from 'crypto';
import { db } from '../../db/index.js';
import { executeOnDevice } from '../agent/deviceExecutor.js';
import { quoteBashLiteral, quotePowerShellLiteral } from '../agent/installerGenerator.js';
import { encryptVaultSecret } from '../vault/index.js';
import { extractJsonBetweenMarkers } from './deviceTools.js';
import { resolveEffectiveDevicePolicy } from '../policy/index.js';
import { enqueueDeviceVulnerabilityCheck } from '../vulnerability/osv.js';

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
  Get-ItemProperty $rp -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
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
import json, subprocess, os, re
out = {"osProductKey": "", "smart": [], "drivers": [], "rebootReasons": [], "avProducts": [], "packages": []}
def map_smart_status(val):
  s = str(val or "").strip().lower()
  if not s:
    return "Unknown"
  if any(k in s for k in ("fail", "warn", "error", "crit", "unhealth")):
    return "Warning"
  if "verified" in s or s in ("ok", "healthy", "passed"):
    return "Healthy"
  if "not supported" in s:
    return "Not Supported"
  return "Unknown"
try:
  sp = subprocess.check_output(["system_profiler", "SPSerialATADataType", "SPNVMeDataType", "-json"], stderr=subprocess.DEVNULL, text=True)
  sp_json = json.loads(sp)
  def walk_sp(node):
    if isinstance(node, list):
      for item in node: walk_sp(item)
    elif isinstance(node, dict):
      if any(k in node for k in ("smart_status", "device_model", "bsd_name")):
        model = node.get("device_model") or node.get("_name") or node.get("bsd_name")
        if model and ("smart_status" in node or "size_in_bytes" in node or "bsd_name" in node):
          size_b = node.get("size_in_bytes")
          out["smart"].append({
            "model": str(model).strip(),
            "mediaType": "nvme" if "nvme" in str(node.get("device_protocol", "")).lower() or "ssd" in str(node.get("medium_type", "")).lower() else "disk",
            "health": map_smart_status(node.get("smart_status")),
            "sizeGb": round(float(size_b) / (1024**3), 1) if isinstance(size_b, (int, float)) else None,
            "smartRaw": str(node.get("smart_status") or "")
          })
      for v in node.values():
        if isinstance(v, (dict, list)): walk_sp(v)
  walk_sp(sp_json)
except Exception: pass
if not out["smart"]:
  try:
    du = subprocess.check_output(["diskutil", "info", "-all"], stderr=subprocess.DEVNULL, text=True)
    for block in du.split("**********"):
      if "Whole:" in block and "Yes" in block:
        m_mod = re.search(r"Device / Media Name:\\s*(.+)", block)
        m_smt = re.search(r"SMART Status:\\s*(.+)", block)
        m_sz = re.search(r"Disk Size:.*?\\((\\d+)\\s+Bytes\\)", block)
        if m_mod or m_smt:
          raw_smt = m_smt.group(1).strip() if m_smt else ""
          out["smart"].append({
            "model": m_mod.group(1).strip() if m_mod else "Apple Disk",
            "health": map_smart_status(raw_smt),
            "sizeGb": round(int(m_sz.group(1)) / (1024**3), 1) if m_sz else None,
            "smartRaw": raw_smt
          })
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
    for l in bw.splitlines():
      p = l.split()
      if p: out["packages"].append({"name": p[0], "version": p[1] if len(p)>1 else "", "publisher": "Homebrew", "packageManager": "brew", "uninstallCommand": f"brew uninstall {p[0]}"})
  if os.path.exists("/Applications"):
    for app_name in sorted(os.listdir("/Applications")):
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
    scan_res = subprocess.run(["smartctl", "--scan-open"], capture_output=True, text=True)
    devs = scan_res.stdout or ""
    for l in devs.splitlines()[:8]:
      ls = l.strip()
      if not ls or ls.startswith("#"): continue
      dev = ls.split()[0]
      try:
        sres = subprocess.run(["smartctl", "-j", "-a", dev], capture_output=True, text=True)
        if not sres.stdout or not sres.stdout.strip(): continue
        d = json.loads(sres.stdout)
        passed = d.get("smart_status", {}).get("passed")
        crit_warn = d.get("nvme_smart_health_information_log", {}).get("critical_warning") or 0
        if passed is None and not d.get("model_name") and (sres.returncode & 0x03) != 0:
          continue
        if passed is False or (sres.returncode & 0x08) != 0 or (isinstance(crit_warn, (int, float)) and crit_warn > 0):
          health = "Warning"
        elif passed is True:
          health = "Healthy"
        else:
          health = "Unknown"
        out["smart"].append({
          "model": d.get("model_name") or dev,
          "mediaType": d.get("device", {}).get("type", "disk"),
          "health": health,
          "temperatureC": d.get("temperature", {}).get("current"),
          "powerOnHours": d.get("power_on_time", {}).get("hours"),
          "wearPct": d.get("nvme_smart_health_information_log", {}).get("percentage_used")
        })
      except Exception: continue
  except Exception: pass
if not out["smart"] and shutil.which("lsblk"):
  try:
    lb = subprocess.check_output(["lsblk", "-d", "-b", "-J", "-o", "NAME,MODEL,TRAN,SIZE,STATE,ROTA"], stderr=subprocess.DEVNULL, text=True)
    for bd in json.loads(lb).get("blockdevices", []):
      name = str(bd.get("name") or "")
      if not name or name.startswith(("loop", "ram", "sr", "dm-")): continue
      state = str(bd.get("state") or "").strip().lower()
      health = "Warning" if state in ("offline", "failed", "faulty", "dead", "blocked") else "Unknown"
      tran = str(bd.get("tran") or "").lower()
      sz = bd.get("size")
      out["smart"].append({
        "model": str(bd.get("model") or name).strip(),
        "mediaType": tran or ("disk" if bd.get("rota") else "ssd"),
        "health": health,
        "sizeGb": round(float(sz) / (1024**3), 1) if isinstance(sz, (int, float)) else None,
        "state": state or None
      })
  except Exception: pass
if not out["smart"]:
  for blk in os.listdir("/sys/block") if os.path.exists("/sys/block") else []:
    if blk.startswith(("sd", "nvme", "vd")):
      m = ""
      state = ""
      mp = f"/sys/block/{blk}/device/model"
      sp = f"/sys/block/{blk}/device/state"
      if os.path.exists(mp):
        try: m = open(mp).read().strip()
        except Exception: pass
      if os.path.exists(sp):
        try: state = open(sp).read().strip().lower()
        except Exception: pass
      health = "Warning" if state in ("offline", "failed", "faulty", "dead", "blocked") else "Unknown"
      out["smart"].append({"model": m or blk, "mediaType": "nvme" if "nvme" in blk else "disk", "health": health})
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
    dq = subprocess.check_output(["dpkg-query", "-W", "-f=\${Package}\\t\${Version}\\t\${Maintainer}\\t\${source:Package}\\t\${source:Version}\\n"], stderr=subprocess.DEVNULL, text=True)
    for l in dq.splitlines()[:2000]:
      c = l.split("\\t")
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": c[2] if len(c)>2 else "apt", "packageManager": "apt", "uninstallCommand": f"DEBIAN_FRONTEND=noninteractive apt-get remove -y {c[0]}", "sourceName": c[3] if len(c)>3 else "", "sourceVersion": c[4] if len(c)>4 else ""})
  except Exception: pass
elif shutil.which("rpm"):
  try:
    rq = subprocess.check_output(["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\t%{EPOCH}\\n"], stderr=subprocess.DEVNULL, text=True)
    for l in rq.splitlines()[:2000]:
      c = l.split("\\t")
      if len(c) >= 2:
        ep = c[3].strip() if len(c)>3 else ""
        evr = (ep + ":" + c[1]) if ep and ep != "(none)" and ep != "0" else c[1]
        out["packages"].append({"name": c[0], "version": c[1], "publisher": c[2] if len(c)>2 else "dnf", "packageManager": "dnf", "uninstallCommand": f"dnf remove -y {c[0]}", "sourceVersion": evr})
  except Exception: pass
elif os.path.exists("/lib/apk/db/installed"):
  try:
    cur = {}
    with open("/lib/apk/db/installed", "r", encoding="utf-8", errors="replace") as fh:
      for l in list(fh) + ["\\n"]:
        l = l.rstrip("\\n")
        if not l:
          if cur.get("P") and len(out["packages"]) < 2000:
            out["packages"].append({"name": cur["P"], "version": cur.get("V", ""), "publisher": "Alpine", "packageManager": "apk", "uninstallCommand": f"apk del {cur['P']}", "sourceName": cur.get("o", "")})
          cur = {}
        elif len(l) > 2 and l[1] == ":":
          cur[l[0]] = l[2:]
  except Exception: pass
elif shutil.which("pacman"):
  try:
    pq = subprocess.check_output(["pacman", "-Q"], stderr=subprocess.DEVNULL, text=True)
    for l in pq.splitlines()[:2000]:
      c = l.split()
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": "Arch", "packageManager": "pacman", "uninstallCommand": f"pacman -R --noconfirm {c[0]}"})
  except Exception: pass
if shutil.which("snap"):
  try:
    for l in subprocess.check_output(["snap", "list"], stderr=subprocess.DEVNULL, text=True).splitlines()[1:200]:
      c = l.split()
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": "Snapcraft", "packageManager": "snap", "uninstallCommand": f"snap remove {c[0]}"})
  except Exception: pass
if shutil.which("flatpak"):
  try:
    for l in subprocess.check_output(["flatpak", "list", "--app", "--columns=application,version"], stderr=subprocess.DEVNULL, text=True).splitlines()[:200]:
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

  const smartHealth: string | null =
    smartArr.length === 0
      ? null
      : smartArr.some((s: any) => /warn|fail|unhealth|crit|degrad|offline/i.test(String(s.health || '')))
        ? 'Warning'
        : smartArr.some((s: any) => /healthy|verified|passed|ok/i.test(String(s.health || '')))
          ? 'Healthy'
          : null;

  const smartJson = smartArr.length > 0 ? JSON.stringify(smartArr.slice(0, 24)) : null;

  db.prepare(`
    UPDATE devices SET
      os_product_key_encrypted = COALESCE(?, os_product_key_encrypted),
      smart_details_json = COALESCE(?, smart_details_json),
      smart_status = COALESCE(?, smart_status),
      oem_drivers_json = ?,
      av_products_json = ?,
      pending_reboot_reasons_json = ?,
      pending_reboot = CASE WHEN ? > 0 THEN 1 ELSE 0 END,
      reboot_required = CASE WHEN ? > 0 THEN 1 ELSE 0 END,
      pending_reboot_since = CASE WHEN ? > 0 THEN COALESCE(pending_reboot_since, CURRENT_TIMESTAMP) ELSE NULL END
    WHERE id = ?
  `).run(
    encKey,
    smartJson,
    smartHealth,
    JSON.stringify(drvArr.slice(0, 80)),
    JSON.stringify(avArr.slice(0, 20)),
    JSON.stringify(reasonsArr),
    reasonsArr.length,
    reasonsArr.length,
    reasonsArr.length,
    dev.id
  );

  let packagesUpdated = 0;
  if (pkgArr.length > 0) {
    const tx = db.transaction((items: any[]) => {
      const existingRows = db
        .prepare('SELECT id, LOWER(name) as lname FROM software_inventory WHERE device_id = ?')
        .all(dev.id) as Array<{ id: string; lname: string }>;
      const existingByName = new Map<string, string>();
      for (const r of existingRows) {
        if (!existingByName.has(r.lname)) existingByName.set(r.lname, r.id);
      }
      // A changed version or source package invalidates the stored CVE result for that row.
      const updateStmt = db.prepare(`
        UPDATE software_inventory SET
          cve_check_status = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                                   AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                                  THEN cve_check_status ELSE 'not_checked' END,
          cve_checked_at = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                                 AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                                THEN cve_checked_at ELSE NULL END,
          version = @ver, publisher = @pub, package_manager = @pm, uninstall_command = @unCmd,
          source_name = @src, source_version = @srcVer
        WHERE id = @id
      `);
      const insertStmt = db.prepare(`
        INSERT INTO software_inventory (id, device_id, name, version, publisher, package_manager, uninstall_command, install_date, source_name, source_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, date('now'), ?, ?)
      `);
      const seenNames = new Set<string>();

      for (const pkg of items) {
        const name = String(pkg.name || '').trim().slice(0, 180);
        if (!name) continue;
        const lname = name.toLowerCase();
        if (seenNames.has(lname)) continue;
        seenNames.add(lname);

        const ver = String(pkg.version || 'unknown').slice(0, 80);
        const pub = String(pkg.publisher || '').slice(0, 120);
        const pm = String(pkg.packageManager || '').slice(0, 24);
        const unCmd = String(pkg.uninstallCommand || '').slice(0, 500);
        const src = String(pkg.sourceName || '').trim().slice(0, 180) || null;
        const srcVer = String(pkg.sourceVersion || '').trim().slice(0, 120) || null;
        const existingId = existingByName.get(lname);
        if (existingId) {
          updateStmt.run({ ver, pub, pm, unCmd, src, srcVer, id: existingId });
        } else {
          insertStmt.run(`sw-${crypto.randomUUID().slice(0, 8)}`, dev.id, name, ver, pub, pm, unCmd, src, srcVer);
        }
        packagesUpdated++;
      }

      const deleteStmt = db.prepare('DELETE FROM software_inventory WHERE id = ?');
      for (const r of existingRows) {
        if (!seenNames.has(r.lname) || r.id !== existingByName.get(r.lname)) {
          deleteStmt.run(r.id);
        }
      }
    });
    tx(pkgArr);
    enqueueDeviceVulnerabilityCheck(dev.id);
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
      cmd = `Start-Process msiexec.exe -ArgumentList '/x', ${quotePowerShellLiteral(msiGuid)}, '/qn', '/norestart' -Wait -PassThru | ForEach-Object { exit $_.ExitCode }`;
    } else {
      const quotedMatch = storedCmd.match(/^"([^"]+)"/);
      const exeOnly = (
        quotedMatch
          ? quotedMatch[1]
          : (storedCmd.match(/^([a-zA-Z]:\\.+?\.exe)(?=\s|$)/i)?.[1] || storedCmd.split(/\s+/)[0])
      ).trim();
      const exeBase = exeOnly.split('\\').pop() || '';
      const isLolBin = /^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|forfiles|conhost|wmic|bitsadmin)(\.exe)?$/i.test(exeBase);
      const isTrustedSystemExe =
        exeOnly.length > 0 &&
        !exeOnly.includes('..') &&
        !/[&|;`$><^\r\n%'"\u2018\u2019\u201A\u201B]/.test(exeOnly) &&
        !isLolBin &&
        /^[a-zA-Z]:\\(?:Program Files(?: \(x86\))?|Windows)\\.+\.exe$/i.test(exeOnly);

      if (!safePkg && !isTrustedSystemExe) {
        return { success: false, dispatchedLive: false, exitCode: 1, output: 'Invalid Windows package identifier.' };
      }

      const wingetPart = safePkg
        ? `winget uninstall --name ${quotePowerShellLiteral(safePkg)} --silent --accept-source-agreements`
        : '';
      if (isTrustedSystemExe) {
        const qExe = quotePowerShellLiteral(exeOnly);
        const execFallback = `if (${wingetPart ? '$LASTEXITCODE -ne 0 -and ' : ''}(Test-Path -LiteralPath ${qExe})) { $sig = Get-AuthenticodeSignature -LiteralPath ${qExe} -ErrorAction SilentlyContinue; if ($sig -and $sig.Status -eq 'Valid') { Start-Process -FilePath ${qExe} -ArgumentList '/S' -Wait -PassThru | ForEach-Object { exit $_.ExitCode } } else { Write-Error 'Refusing unsigned or invalid uninstaller binary'; exit 1 } }`;
        cmd = wingetPart ? `${wingetPart}; ${execFallback}` : execFallback;
      } else {
        cmd = wingetPart;
      }
    }
  } else {
    const cleanPosixPkg = pkgName.replace(/[^a-zA-Z0-9.+_-]/g, '');
    if (!cleanPosixPkg || cleanPosixPkg.startsWith('-')) {
      return { success: false, dispatchedLive: false, exitCode: 1, output: 'Invalid POSIX package identifier.' };
    }
    const qPkg = quoteBashLiteral(cleanPosixPkg);
    if (pm === 'snap') cmd = `snap remove -- ${qPkg}`;
    else if (pm === 'flatpak') cmd = `flatpak uninstall -y -- ${qPkg}`;
    else if (pm === 'brew') cmd = `brew uninstall -- ${qPkg}`;
    else if (pm === 'dnf') cmd = `dnf remove -y -- ${qPkg}`;
    else if (pm === 'pacman') cmd = `pacman -R --noconfirm -- ${qPkg}`;
    else cmd = `DEBIAN_FRONTEND=noninteractive apt-get remove -y -- ${qPkg} 2>/dev/null || dnf remove -y -- ${qPkg}`;
  }

  const execRes = await executeOnDevice(dev.id, cmd, { runAs: 'system', timeoutMs: 45000 });
  const succeeded = Boolean(execRes.live && execRes.exitCode === 0);
  if (succeeded) {
    if (softRow.id) {
      db.prepare('DELETE FROM software_inventory WHERE id = ?').run(softRow.id);
    }
    db.prepare(
      "UPDATE shadow_it_detections SET status = 'remediated', last_seen = CURRENT_TIMESTAMP WHERE device_id = ? AND LOWER(app_name) = LOWER(?)"
    ).run(dev.id, pkgName);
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
        .map((p: string) => quotePowerShellLiteral(p))
        .join(', ')
    : '';
  const cleanAsrIds = Array.isArray(merged.asrRuleIds)
    ? merged.asrRuleIds
        .map((id: any) => String(id).replace(/[^a-fA-F0-9-]/g, ''))
        .filter((s: string) => s.length > 2)
    : [];
  const asrIds = cleanAsrIds.map((id: string) => quotePowerShellLiteral(id)).join(', ');
  const asrActions = cleanAsrIds.map(() => `'Enabled'`).join(', ');

  const ps = `
Set-MpPreference -DisableRealtimeMonitoring ${rtDisabled} -PUAProtection ${pua} -MAPSReporting ${maps} -SubmitSamplesConsent SendSafeSamples -DisableBehaviorMonitoring $false -DisableIOAVProtection $false
${exclusions ? `Add-MpPreference -ExclusionPath @(${exclusions})` : ''}
${cleanAsrIds.length ? `Set-MpPreference -AttackSurfaceReductionRules_Ids @(${asrIds}) -AttackSurfaceReductionRules_Actions @(${asrActions})` : ''}
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureVersion, AMRunningMode | ConvertTo-Json -Compress
`;
  const res = await executeOnDevice(dev.id, ps, { runAs: 'system', timeoutMs: 25000 });
  if (res.live && res.exitCode === 0) {
    let realtimeActive = merged.disableRealtime !== true;
    try {
      const lastLine = String(res.output || '').trim().split(/\r?\n/).pop() || '{}';
      const parsedStatus = JSON.parse(lastLine);
      if (typeof parsedStatus?.RealTimeProtectionEnabled === 'boolean') {
        realtimeActive = parsedStatus.RealTimeProtectionEnabled;
      }
    } catch {}
    const edrState = realtimeActive ? 'Active & Policy Enforced' : 'Realtime Protection Disabled';
    db.prepare('UPDATE devices SET edr_status = ? WHERE id = ?').run(edrState, dev.id);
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
