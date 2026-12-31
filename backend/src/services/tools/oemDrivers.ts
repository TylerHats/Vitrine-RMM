import crypto from 'crypto';
import { db } from '../../db/index.js';
import { executeOnDevice } from '../agent/deviceExecutor.js';
import { quoteBashLiteral, quotePowerShellLiteral } from '../agent/installerGenerator.js';
import { extractJsonBetweenMarkers } from './deviceTools.js';
import { detectOemVendor, type OemVendor } from '../warranty/index.js';

export type OemPlatformKind = 'dell' | 'lenovo' | 'hp' | 'lvfs' | 'generic';

export interface OemDriverUpdateItem {
  id: string;
  appstreamId?: string;
  name: string;
  version: string;
  currentVersion?: string;
  category: string;
  urgency: string;
  releaseDate: string;
  rebootRequired: boolean;
  vendor: string;
}

export interface OemToolStatus {
  platform: OemPlatformKind;
  toolName: string;
  installed: boolean;
  version?: string;
  lastScannedAt?: string;
  message?: string;
}

export function detectOemPlatform(device: any): OemPlatformKind {
  const os = String(device?.os_type || '').toLowerCase();
  if (os === 'windows') {
    const vendor = detectOemVendor(
      String(device?.manufacturer || ''),
      String(device?.bios_version || ''),
      String(device?.model || '')
    );
    if (vendor === 'dell' || vendor === 'lenovo' || vendor === 'hp') {
      return vendor;
    }
    return 'generic';
  }
  if (os === 'linux') return 'lvfs';
  return 'generic';
}

export function getStoredOemUpdates(device: any): {
  platform: OemPlatformKind;
  supported: boolean;
  detectedVendor: OemVendor;
  toolStatus: OemToolStatus;
  updates: OemDriverUpdateItem[];
} {
  const platform = detectOemPlatform(device);
  const detectedVendor = detectOemVendor(
    String(device?.manufacturer || ''),
    String(device?.bios_version || ''),
    String(device?.model || '')
  );
  let updates: OemDriverUpdateItem[] = [];
  let toolStatus: OemToolStatus = {
    platform,
    toolName:
      platform === 'dell'
        ? 'Dell Command | Update (dcu-cli)'
        : platform === 'lenovo'
          ? 'Lenovo LSUClient / System Update'
          : platform === 'hp'
            ? 'HP Image Assistant / HPCMSL'
            : platform === 'lvfs'
              ? 'Linux fwupd (LVFS)'
              : 'No Vendor Driver Catalog',
    installed: false
  };
  if (platform === 'generic') {
    return { platform, supported: false, detectedVendor, toolStatus, updates: [] };
  }
  try {
    const u = JSON.parse(device?.oem_updates_json || '[]');
    if (Array.isArray(u)) updates = u;
  } catch {}
  try {
    const st = JSON.parse(device?.oem_tool_status_json || '{}');
    if (st && typeof st === 'object' && st.platform === platform) {
      toolStatus = { ...toolStatus, ...st };
    }
  } catch {}
  return { platform, supported: true, detectedVendor, toolStatus, updates };
}

function sanitizeUpdateIds(ids: string[] | undefined): string[] {
  if (!Array.isArray(ids)) return [];
  const out: string[] = [];
  for (const raw of ids) {
    const s = String(raw || '').trim();
    if (!s || s.includes('..') || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(s)) {
      continue;
    }
    if (!out.includes(s)) {
      out.push(s);
    }
    if (out.length >= 50) break;
  }
  return out;
}

export async function scanOemDriverUpdates(
  device: any,
  options?: { autoInstallTool?: boolean; actorUsername?: string }
): Promise<{
  success: boolean;
  platform: OemPlatformKind;
  toolStatus: OemToolStatus;
  updates: OemDriverUpdateItem[];
  rawOutput: string;
}> {
  const platform = detectOemPlatform(device);
  const autoInstall = Boolean(options?.autoInstallTool);

  if (platform === 'generic') {
    const st: OemToolStatus = {
      platform,
      toolName: 'Generic Hardware',
      installed: false,
      lastScannedAt: new Date().toISOString(),
      message: 'No Dell, Lenovo, HP, or Linux LVFS OEM update provider applies to this endpoint.'
    };
    db.prepare('UPDATE devices SET oem_tool_status_json = ? WHERE id = ?').run(JSON.stringify(st), device.id);
    return { success: true, platform, toolStatus: st, updates: [], rawOutput: st.message || '' };
  }

  let script = '';
  let language: 'powershell' | 'bash' = 'powershell';

  if (platform === 'dell') {
    script = `
$ErrorActionPreference = 'SilentlyContinue'
$dcu = @('C:\\Program Files\\Dell\\CommandUpdate\\dcu-cli.exe', 'C:\\Program Files (x86)\\Dell\\CommandUpdate\\dcu-cli.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $dcu ${autoInstall ? " -and $true" : " -and $false"}) {
  winget install --id Dell.CommandUpdate --silent --accept-package-agreements --accept-source-agreements 2>$null | Out-Null
  $dcu = @('C:\\Program Files\\Dell\\CommandUpdate\\dcu-cli.exe', 'C:\\Program Files (x86)\\Dell\\CommandUpdate\\dcu-cli.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
}
$res = @{ platform='dell'; toolName='Dell Command | Update (dcu-cli)'; installed=[bool]$dcu; message=''; updates=@() }
if (-not $dcu) {
  $res.message = 'dcu-cli.exe not installed. Re-scan with Auto-Install Vendor CLI checked or deploy Dell Command | Update.'
} else {
  $repDir = Join-Path $env:TEMP ("vitrine-dcu-" + [guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Force -Path $repDir | Out-Null
  try {
    $null = & $dcu /scan -report=$repDir -silent 2>&1 | Out-String
    $xmlFile = Join-Path $repDir 'DCUApplicableUpdates.xml'
    if (Test-Path $xmlFile) {
      try {
        [xml]$doc = Get-Content $xmlFile -Raw
        $items = @($doc.updates.update)
        $res.updates = @($items | Where-Object { $_ } | ForEach-Object {
          @{
            id = [string]($_.release)
            name = [string]($_.name)
            version = [string]($_.version)
            category = [string]($_.category)
            urgency = [string]($_.urgency)
            releaseDate = [string]($_.date)
            rebootRequired = ([string]$_.rebootRequired -eq 'true')
            vendor = 'Dell'
          }
        })
        $res.message = "Dell Command Update found $($res.updates.Count) applicable update(s)."
      } catch {
        $res.message = 'Dell scan ran cleanly with 0 XML updates.'
      }
    } else {
      $res.message = 'Dell system drivers and firmware are up to date (0 applicable updates).'
    }
  } finally {
    Remove-Item -Recurse -Force $repDir -ErrorAction SilentlyContinue
  }
}
Write-Output "---VITRINE_JSON_START---"
Write-Output ($res | ConvertTo-Json -Depth 5 -Compress)
Write-Output "---VITRINE_JSON_END---"
`;
  } else if (platform === 'lenovo') {
    script = `
$ErrorActionPreference = 'SilentlyContinue'
$mod = Get-Module -ListAvailable -Name LSUClient | Select-Object -First 1
if (-not $mod ${autoInstall ? " -and $true" : " -and $false"}) {
  Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force 2>$null | Out-Null
  Install-Module -Name LSUClient -Force -Scope AllUsers -ErrorAction SilentlyContinue | Out-Null
  $mod = Get-Module -ListAvailable -Name LSUClient | Select-Object -First 1
}
$res = @{ platform='lenovo'; toolName='Lenovo LSUClient'; installed=[bool]$mod; message=''; updates=@() }
if (-not $mod) {
  $res.message = 'PowerShell LSUClient module not installed. Enable Auto-Install Vendor CLI or install LSUClient.'
} else {
  Import-Module LSUClient -ErrorAction SilentlyContinue
  $found = @(Get-LSUpdate -ErrorAction SilentlyContinue | Where-Object { $_.IsApplicable })
  $res.updates = @($found | ForEach-Object {
    @{
      id = [string]$_.ID
      name = [string]$_.Title
      version = [string]$_.Version
      category = [string]$_.Category
      urgency = [string]$_.Severity
      releaseDate = [string]$_.ReleaseDate
      rebootRequired = [bool]($_.RebootType -and $_.RebootType -ne 0)
      vendor = 'Lenovo'
    }
  })
  $res.message = "Lenovo LSUClient found $($res.updates.Count) applicable update(s)."
}
Write-Output "---VITRINE_JSON_START---"
Write-Output ($res | ConvertTo-Json -Depth 5 -Compress)
Write-Output "---VITRINE_JSON_END---"
`;
  } else if (platform === 'hp') {
    script = `
$ErrorActionPreference = 'SilentlyContinue'
$hpia = @('C:\\Program Files\\HP\\HPIA\\HPImageAssistant.exe', 'C:\\SWSetup\\HPImageAssistant\\HPImageAssistant.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
$cmsl = Get-Module -ListAvailable -Name HPCMSL | Select-Object -First 1
if (-not $cmsl -and -not $hpia ${autoInstall ? " -and $true" : " -and $false"}) {
  Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force 2>$null | Out-Null
  Install-Module -Name HPCMSL -Force -Scope AllUsers -AcceptLicense -ErrorAction SilentlyContinue | Out-Null
  $cmsl = Get-Module -ListAvailable -Name HPCMSL | Select-Object -First 1
}
$res = @{ platform='hp'; toolName='HP Image Assistant / HPCMSL'; installed=[bool]($hpia -or $cmsl); message=''; updates=@() }
if ($hpia) {
  $outDir = Join-Path $env:TEMP ("vitrine-hpia-" + [guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  try {
    & $hpia /Operation:Analyze /Action:List /Selection:All /Silent /ReportFolder:$outDir 2>$null | Out-Null
    $jFile = Get-ChildItem -Path $outDir -Filter '*.json' | Select-Object -First 1
    if ($jFile) {
      $parsed = Get-Content $jFile.FullName -Raw | ConvertFrom-Json
      $recs = @($parsed.HPIA.Recommendations)
      $res.updates = @($recs | ForEach-Object {
        @{
          id = [string]$_.SoftPaqID
          name = [string]$_.Name
          version = [string]$_.TargetVersion
          currentVersion = [string]$_.ReferenceVersion
          category = [string]$_.Category
          urgency = [string]$_.Severity
          releaseDate = ''
          rebootRequired = [bool]($_.RebootRequired)
          vendor = 'HP'
        }
      })
    }
    $res.message = "HP Image Assistant found $($res.updates.Count) recommendation(s)."
  } finally {
    Remove-Item -Recurse -Force $outDir -ErrorAction SilentlyContinue
  }
} elseif ($cmsl) {
  Import-Module HPCMSL -ErrorAction SilentlyContinue
  $sp = @(Get-SoftpaqList -ErrorAction SilentlyContinue | Select-Object -First 30)
  $res.updates = @($sp | ForEach-Object {
    @{
      id = [string]$_.Id
      name = [string]$_.Name
      version = [string]$_.Version
      category = [string]$_.Category
      urgency = 'Recommended'
      releaseDate = [string]$_.ReleaseDate
      rebootRequired = $false
      vendor = 'HP'
    }
  })
  $res.message = "HPCMSL indexed $($res.updates.Count) SoftPaq package(s)."
} else {
  $res.message = 'Neither HP Image Assistant nor HPCMSL module installed. Check Auto-Install Vendor CLI or deploy HPIA.'
}
Write-Output "---VITRINE_JSON_START---"
Write-Output ($res | ConvertTo-Json -Depth 5 -Compress)
Write-Output "---VITRINE_JSON_END---"
`;
  } else {
    language = 'bash';
    script = `
echo "---VITRINE_JSON_START---"
python3 - <<'PY'
import json, shutil, subprocess
out = {"platform": "lvfs", "toolName": "fwupd (LVFS)", "installed": False, "message": "", "updates": []}
fw = shutil.which("fwupdmgr")
if not fw:
    out["message"] = "fwupdmgr not installed on endpoint."
else:
    out["installed"] = True
    try:
        subprocess.run([fw, "refresh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=25)
    except Exception:
        pass
    try:
        p = subprocess.run([fw, "get-updates", "--json"], capture_output=True, text=True, timeout=25)
        raw = (p.stdout or "").strip()
        if raw.startswith("{"):
            data = json.loads(raw)
            for dev in data.get("Devices", []):
                dev_id = str(dev.get("DeviceId") or "").strip()
                for rel in dev.get("Releases", []):
                    appstream_id = str(rel.get("AppstreamId") or "").strip()
                    out["updates"].append({
                        "id": dev_id or appstream_id or str(rel.get("Version") or dev.get("Name")),
                        "appstreamId": appstream_id,
                        "name": f"{dev.get('Name', 'Device Firmware')} ({rel.get('Summary', 'Update')})",
                        "version": str(rel.get("Version") or ""),
                        "currentVersion": str(dev.get("Version") or ""),
                        "category": "Firmware",
                        "urgency": str(rel.get("Urgency") or "Medium"),
                        "releaseDate": "",
                        "rebootRequired": True,
                        "vendor": str(dev.get("Vendor") or "LVFS")
                    })
        out["message"] = f"fwupdmgr found {len(out['updates'])} LVFS firmware update(s)."
    except Exception as e:
        out["message"] = f"fwupdmgr scan finished: {e}"
print(json.dumps(out))
PY
echo "---VITRINE_JSON_END---"
`;
  }

  const execRes = await executeOnDevice(device.id, script, { runAs: 'system', shell: language, timeoutMs: 90000 });
  const parsed = execRes.live ? extractJsonBetweenMarkers(execRes.output || '') : null;

  const updates: OemDriverUpdateItem[] = Array.isArray(parsed?.updates) ? parsed.updates : [];
  const toolStatus: OemToolStatus = {
    platform,
    toolName: String(parsed?.toolName || getStoredOemUpdates(device).toolStatus.toolName),
    installed: Boolean(parsed?.installed),
    lastScannedAt: new Date().toISOString(),
    message: parsed?.message || (execRes.live ? execRes.output.slice(0, 300) : 'Endpoint offline; scan queued or skipped.')
  };

  db.prepare('UPDATE devices SET oem_updates_json = ?, oem_tool_status_json = ? WHERE id = ?').run(
    JSON.stringify(updates.slice(0, 100)),
    JSON.stringify(toolStatus),
    device.id
  );

  if (options?.actorUsername) {
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'OEM Driver & Firmware Scan', ?)
    `).run(
      `aud-oem-${crypto.randomUUID()}`,
      options.actorUsername,
      device.id,
      `Scanned ${platform.toUpperCase()} updates on ${device.hostname} (installed=${toolStatus.installed}, count=${updates.length})`
    );
  }

  return {
    success: Boolean(execRes.live),
    platform,
    toolStatus,
    updates,
    rawOutput: execRes.output || toolStatus.message || ''
  };
}

export async function applyOemDriverUpdates(
  device: any,
  options?: {
    updateIds?: string[];
    includeBios?: boolean;
    autoReboot?: boolean;
    autoInstallTool?: boolean;
    actorUsername?: string;
  }
): Promise<{
  success: boolean;
  platform: OemPlatformKind;
  appliedIds: string[];
  output: string;
}> {
  const platform = detectOemPlatform(device);
  const rawIds = Array.isArray(options?.updateIds) ? options.updateIds : [];
  const cleanIds = sanitizeUpdateIds(options?.updateIds);
  const includeBios = Boolean(options?.includeBios);
  const autoReboot = Boolean(options?.autoReboot);
  const autoInstall = Boolean(options?.autoInstallTool);

  if (rawIds.length > 0 && cleanIds.length === 0) {
    return {
      success: false,
      platform,
      appliedIds: [],
      output: 'No valid update IDs provided.'
    };
  }

  if (platform === 'generic') {
    return {
      success: false,
      platform,
      appliedIds: cleanIds,
      output: 'No Dell, Lenovo, HP, or Linux LVFS OEM updater platform detected for this device.'
    };
  }

  let script = '';
  let language: 'powershell' | 'bash' = 'powershell';

  if (platform === 'dell') {
    const rebootFlag = autoReboot ? '-reboot=enable' : '-reboot=disable';
    const typeFilter = includeBios ? 'driver,firmware,bios,application' : 'driver,application';
    const dcuApplyArgs =
      cleanIds.length > 0
        ? `-updatePackage=${quotePowerShellLiteral(cleanIds.join(','))} ${rebootFlag} -silent`
        : `-updateType=${typeFilter} ${rebootFlag} -silent`;
    script = `
$ErrorActionPreference = 'Stop'
$dcu = @('C:\\Program Files\\Dell\\CommandUpdate\\dcu-cli.exe', 'C:\\Program Files (x86)\\Dell\\CommandUpdate\\dcu-cli.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $dcu ${autoInstall ? " -and $true" : " -and $false"}) {
  winget install --id Dell.CommandUpdate --silent --accept-package-agreements --accept-source-agreements 2>$null | Out-Null
  $dcu = @('C:\\Program Files\\Dell\\CommandUpdate\\dcu-cli.exe', 'C:\\Program Files (x86)\\Dell\\CommandUpdate\\dcu-cli.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $dcu) { throw 'Dell Command | Update (dcu-cli.exe) is not installed on this endpoint.' }
& $dcu /applyUpdates ${dcuApplyArgs}
`;
  } else if (platform === 'lenovo') {
    const idList = cleanIds.map((x) => quotePowerShellLiteral(x)).join(',');
    script = `
$ErrorActionPreference = 'Stop'
$mod = Get-Module -ListAvailable -Name LSUClient | Select-Object -First 1
if (-not $mod ${autoInstall ? " -and $true" : " -and $false"}) {
  Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force 2>$null | Out-Null
  Install-Module -Name LSUClient -Force -Scope AllUsers -ErrorAction SilentlyContinue | Out-Null
  $mod = Get-Module -ListAvailable -Name LSUClient | Select-Object -First 1
}
if (-not $mod) { throw 'PowerShell LSUClient module is not installed on this endpoint.' }
Import-Module LSUClient
$updates = @(Get-LSUpdate | Where-Object { $_.IsApplicable ${includeBios ? '' : "-and $_.Category -ne 'BIOS'"} })
${cleanIds.length > 0 ? `$wanted = @(${idList}); $updates = @($updates | Where-Object { $wanted -contains $_.ID })` : ''}
if ($updates.Count -eq 0) {
  Write-Error 'No matching applicable Lenovo updates found.'
  exit 1
}
$updates | Save-LSUpdate -Verbose:$false
$updates | Install-LSUpdate -Verbose:$false
$needsReboot = [bool]($updates | Where-Object { $_.RebootType -and $_.RebootType -ne 0 } | Select-Object -First 1)
if (${autoReboot ? '$true' : '$false'} -and $needsReboot) {
  & shutdown.exe /r /t 60 /c 'Vitrine RMM: Rebooting to complete Lenovo OEM updates'
}
Write-Output "Applied $($updates.Count) Lenovo update(s)."
`;
  } else if (platform === 'hp') {
    const categories = includeBios ? 'All' : 'Drivers,Software';
    if (cleanIds.length === 0) {
      script = `
$ErrorActionPreference = 'Stop'
$hpia = @('C:\\Program Files\\HP\\HPIA\\HPImageAssistant.exe', 'C:\\SWSetup\\HPImageAssistant\\HPImageAssistant.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($hpia) {
  & $hpia /Operation:Analyze /Action:Install /Selection:All /Category:${categories} /Silent ${autoReboot ? '' : '/NoReboot'}
} else {
  Write-Error 'Select explicit HP SoftPaq IDs or install HPImageAssistant.exe for full automatic driver/firmware installation.'
  exit 1
}
`;
    } else {
      script = `
$ErrorActionPreference = 'Stop'
$cmsl = Get-Module -ListAvailable -Name HPCMSL | Select-Object -First 1
if (-not $cmsl ${autoInstall ? " -and $true" : " -and $false"}) {
  Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force 2>$null | Out-Null
  Install-Module -Name HPCMSL -Force -Scope AllUsers -AcceptLicense -ErrorAction SilentlyContinue | Out-Null
  $cmsl = Get-Module -ListAvailable -Name HPCMSL | Select-Object -First 1
}
if ($cmsl) {
  Import-Module HPCMSL
  $installedCount = 0
  ${cleanIds
    .map(
      (sp) =>
        `Get-Softpaq ${quotePowerShellLiteral(sp)} -Action Install -Silent; $installedCount++`
    )
    .join('\n  ')}
  if ($installedCount -eq 0) { Write-Error 'No HP SoftPaq updates installed.'; exit 1 }
} else {
  throw 'HPCMSL module is required to install targeted HP SoftPaq IDs; refusing to run HPImageAssistant /Selection:All when explicit updateIds were specified.'
}
`;
    }
  } else {
    language = 'bash';
    const targetedLvfsCmd =
      cleanIds.length > 0
        ? cleanIds.map((id) => `fwupdmgr update -y --no-reboot-check -- ${quoteBashLiteral(id)}`).join('\n')
        : 'fwupdmgr update -y --no-reboot-check';
    script = `
set -e
if ! command -v fwupdmgr >/dev/null 2>&1; then
  echo "fwupdmgr is not installed on this endpoint." >&2
  exit 1
fi
fwupdmgr refresh --force || true
${targetedLvfsCmd}
`;
  }

  const res = await executeOnDevice(device.id, script, { runAs: 'system', shell: language, timeoutMs: 120000 });
  const ok = Boolean(res.live && res.exitCode === 0);

  if (options?.actorUsername) {
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'OEM Driver Updates Dispatched', ?)
    `).run(
      `aud-oem-${crypto.randomUUID()}`,
      options.actorUsername,
      device.id,
      `Applied ${platform.toUpperCase()} OEM updates on ${device.hostname} (ids=${cleanIds.join(',') || 'all'}, ok=${ok})`
    );
  }

  return {
    success: ok,
    platform,
    appliedIds: cleanIds,
    output: res.output || (res.live ? 'Completed' : 'Endpoint offline')
  };
}
