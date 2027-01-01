import { trimChars, trimEndChars } from '../../utils/safeTrim.js';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { Readable } from 'stream';
import { db, DATA_DIR_PATH } from '../../db/index.js';
import { executeOnDevice, deviceExecutor, canonicalizeRemotePath } from '../agent/deviceExecutor.js';
import { agentSocketHub } from '../agent/socketHub.js';
import { quoteBashLiteral, quotePowerShellLiteral } from '../agent/installerGenerator.js';

export function extractJsonBetweenMarkers(output: string, marker = '__VITRINE_JSON__'): any {
  const s = String(output || '');
  const markerPairs: Array<[string, string]> = [
    [marker, '__VITRINE_END__'],
    ['---VITRINE_JSON_START---', '---VITRINE_JSON_END---']
  ];
  for (const [startTag, endTag] of markerPairs) {
    const startIdx = s.indexOf(startTag);
    if (startIdx >= 0) {
      const endIdx = s.lastIndexOf(endTag);
      const slice = endIdx > startIdx ? s.slice(startIdx + startTag.length, endIdx) : s.slice(startIdx + startTag.length);
      try {
        return JSON.parse(slice.trim());
      } catch {}
    }
  }
  const trimmed = s.trim();
  const bStart = Math.min(
    trimmed.indexOf('[') >= 0 ? trimmed.indexOf('[') : Infinity,
    trimmed.indexOf('{') >= 0 ? trimmed.indexOf('{') : Infinity
  );
  if (Number.isFinite(bStart)) {
    try {
      return JSON.parse(trimmed.slice(bStart));
    } catch {}
  }
  return null;
}

export async function getDeviceProcessTree(device: any): Promise<any[]> {
  const osType = String(device.os_type || 'windows').toLowerCase();
  if (osType === 'windows') {
    const ps = `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$cores = [Math]::Max(1, [Environment]::ProcessorCount)
$t1 = @{}
Get-Process | ForEach-Object { try { if ($_.TotalProcessorTime) { $t1[$_.Id] = $_.TotalProcessorTime.TotalSeconds } } catch {} }
$sw = [System.Diagnostics.Stopwatch]::StartNew()
Start-Sleep -Milliseconds 350
$elapsed = [Math]::Max(0.1, $sw.Elapsed.TotalSeconds)
$cpuMap = @{}
Get-Process | ForEach-Object {
  try {
    if ($t1.ContainsKey($_.Id) -and $_.TotalProcessorTime) {
      $d = $_.TotalProcessorTime.TotalSeconds - $t1[$_.Id]
      if ($d -gt 0) { $cpuMap[[int]$_.Id] = [math]::Min(100.0, [math]::Round(($d / ($elapsed * $cores)) * 100.0, 1)) }
    }
  } catch {}
}
$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
  $own = ''
  try { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue; if ($o.User) { $own = ($o.Domain + '\\' + $o.User).Trim('\\') } } catch {}
  $pidInt = [int]$_.ProcessId
  $cpuPct = if ($cpuMap.ContainsKey($pidInt)) { [double]$cpuMap[$pidInt] } else { 0.0 }
  [PSCustomObject]@{
    pid = $pidInt
    ppid = [int]$_.ParentProcessId
    name = [string]$_.Name
    user = $own
    memoryMb = [math]::Round(($_.WorkingSetSize / 1MB), 1)
    threads = [int]$_.ThreadCount
    cpu = $cpuPct
    commandLine = [string]($_.CommandLine)
  }
}
Write-Output '__VITRINE_JSON__'
$procs | ConvertTo-Json -Compress -Depth 3
Write-Output '__VITRINE_END__'
`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 18_000 });
    const parsed = extractJsonBetweenMarkers(res.output);
    return Array.isArray(parsed) ? parsed : parsed ? [parsed] : [];
  }

  const pyCmd = `python3 - <<'PY'
import json, os, subprocess
cores = max(1, os.cpu_count() or 1)
out = subprocess.check_output(['ps', '-axo', 'pid,ppid,user,pcpu,rss,args'], text=True, stderr=subprocess.DEVNULL)
rows = []
for line in out.splitlines()[1:]:
  parts = line.strip().split(None, 5)
  if len(parts) < 6: continue
  try:
    cmd_line = parts[5].strip()
    exe_tok = cmd_line.split()[0] if cmd_line else ''
    proc_name = os.path.basename(exe_tok) or exe_tok or 'process'
    rows.append({
      'pid': int(parts[0]),
      'ppid': int(parts[1]),
      'user': parts[2],
      'cpu': round(min(100.0, float(parts[3]) / cores), 1),
      'memoryMb': round(int(parts[4]) / 1024.0, 1),
      'threads': 1,
      'name': proc_name,
      'commandLine': cmd_line
    })
  except Exception: pass
print('__VITRINE_JSON__')
print(json.dumps(rows))
print('__VITRINE_END__')
PY`;
  const res = await executeOnDevice(device.id, pyCmd, { shell: 'bash', timeoutMs: 15_000 });
  const parsed = extractJsonBetweenMarkers(res.output);
  return Array.isArray(parsed) ? parsed : [];
}

export async function setDeviceServiceStartupType(device: any, serviceName: string, startupType: string) {
  const cleanName = String(serviceName || '').trim();
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._@ -]{0,127}$/.test(cleanName)) {
    return { success: false, error: 'Invalid service name' };
  }
  const osType = String(device.os_type || 'windows').toLowerCase();
  const modeLower = String(startupType || '').toLowerCase();

  if (osType === 'windows') {
    const qName = quotePowerShellLiteral(cleanName);
    let ps = '';
    if (modeLower === 'automaticdelayedstart' || modeLower === 'delayed') {
      ps = `& sc.exe config ${qName} start= delayed-auto`;
    } else {
      const target =
        modeLower === 'automatic' || modeLower === 'auto' || modeLower === 'enable'
          ? 'Automatic'
          : modeLower === 'manual'
            ? 'Manual'
            : 'Disabled';
      ps = `Set-Service -Name ${qName} -StartupType ${target} -ErrorAction Stop; Write-Output 'OK'`;
    }
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 15_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  const qUnit = quoteBashLiteral(cleanName);
  if (osType === 'macos') {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}$/.test(cleanName)) {
      return { success: false, output: 'Invalid macOS service label' };
    }
    const action = modeLower === 'disabled' || modeLower === 'disable' ? 'disable' : 'enable';
    const cmd = `launchctl ${action} ${quoteBashLiteral(`system/${cleanName}`)} 2>&1`;
    const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  const act = modeLower === 'disabled' || modeLower === 'disable' ? 'disable' : 'enable';
  const res = await executeOnDevice(device.id, `systemctl ${act} -- ${qUnit}`, { shell: 'bash', timeoutMs: 12_000 });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

function normalizeWinRegRootForPs(rawPath: string): string {
  let p = String(rawPath || '').trim().replace(/\//g, '\\');
  p = p
    .replace(/^HKLM(?:(?::)?\\|:?$)/i, 'HKEY_LOCAL_MACHINE\\')
    .replace(/^HKEY_LOCAL_MACHINE\\?/i, 'HKEY_LOCAL_MACHINE\\')
    .replace(/^HKCU(?:(?::)?\\|:?$)/i, 'HKEY_CURRENT_USER\\')
    .replace(/^HKEY_CURRENT_USER\\?/i, 'HKEY_CURRENT_USER\\')
    .replace(/^HKCR(?:(?::)?\\|:?$)/i, 'HKEY_CLASSES_ROOT\\')
    .replace(/^HKEY_CLASSES_ROOT\\?/i, 'HKEY_CLASSES_ROOT\\')
    .replace(/^HKU(?:(?::)?\\|:?$)/i, 'HKEY_USERS\\')
    .replace(/^HKEY_USERS\\?/i, 'HKEY_USERS\\')
    .replace(/^HKCC(?:(?::)?\\|:?$)/i, 'HKEY_CURRENT_CONFIG\\')
    .replace(/^HKEY_CURRENT_CONFIG\\?/i, 'HKEY_CURRENT_CONFIG\\');
  return trimEndChars(p, '\\');
}

function validateAndConvertRegistryPsDrive(rawPath: string): string | null {
  const raw = String(rawPath || '').trim();
  if (!raw || /[\r\n\0]/.test(raw)) return null;
  const norm = normalizeWinRegRootForPs(raw);
  if (norm.split('\\').some((seg) => seg === '..')) return null;
  const psDrive = norm
    .replace(/^HKEY_LOCAL_MACHINE\\?/i, 'HKLM:\\')
    .replace(/^HKEY_CURRENT_USER\\?/i, 'HKCU:\\')
    .replace(/^HKEY_CLASSES_ROOT\\?/i, 'HKCR:\\')
    .replace(/^HKEY_USERS\\?/i, 'HKU:\\')
    .replace(/^HKEY_CURRENT_CONFIG\\?/i, 'HKCC:\\');
  if (!/^(HKLM|HKCU|HKCR|HKU|HKCC):\\/i.test(psDrive)) return null;
  if (psDrive.split('\\').some((seg) => seg === '..') || /[*?]/.test(psDrive)) return null;
  return psDrive;
}

export async function searchDeviceRegistryOrConfig(device: any, rootPath: string, query: string, maxResults = 60) {
  const qStr = String(query || '').trim();
  if (!qStr) return { matches: [] };
  const osType = String(device.os_type || 'windows').toLowerCase();
  const limit = Math.max(1, Math.min(200, Number(maxResults) || 60));

  if (osType === 'windows') {
    const psDrive = validateAndConvertRegistryPsDrive(rootPath || 'HKLM\\SOFTWARE');
    if (!psDrive) {
      return { matches: [], error: 'Invalid Windows registry root path' };
    }
    const ps = `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$root = ${quotePowerShellLiteral(psDrive)}
$term = ${quotePowerShellLiteral(qStr)}
$max = ${limit}
$matches = New-Object System.Collections.Generic.List[object]
$queue = New-Object System.Collections.Generic.Queue[string]
$queue.Enqueue($root)
while ($queue.Count -gt 0 -and $matches.Count -lt $max) {
  $cur = $queue.Dequeue()
  if ($cur -like "*$term*") {
    $matches.Add([PSCustomObject]@{ path = $cur; name = '(Key)'; type = 'KEY'; value = '' })
  }
  try {
    $item = Get-Item -LiteralPath $cur -ErrorAction SilentlyContinue
    if ($item) {
      foreach ($vn in $item.GetValueNames()) {
        if ($matches.Count -ge $max) { break }
        $vRaw = $item.GetValue($vn)
        $vKind = $item.GetValueKind($vn).ToString()
        $vStr = if ($vRaw -is [byte[]]) { [BitConverter]::ToString($vRaw) -replace '-', ' ' } elseif ($vRaw -is [string[]]) { $vRaw -join ', ' } else { [string]$vRaw }
        if ($vn -like "*$term*" -or $vStr -like "*$term*") {
          $matches.Add([PSCustomObject]@{ path = $cur; name = $(if ($vn) { $vn } else { '(Default)' }); type = $vKind; value = $vStr.Substring(0, [Math]::Min(300, $vStr.Length)) })
        }
      }
    }
    Get-ChildItem -LiteralPath $cur -ErrorAction SilentlyContinue | ForEach-Object { $queue.Enqueue($_.PSPath -replace '^Microsoft\\.PowerShell\\.Core\\\\', '') }
  } catch {}
}
Write-Output '__VITRINE_JSON__'
$matches | ConvertTo-Json -Compress
Write-Output '__VITRINE_END__'
`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 25_000 });
    const parsed = extractJsonBetweenMarkers(res.output);
    return { matches: Array.isArray(parsed) ? parsed : parsed ? [parsed] : [] };
  }

  if (osType === 'macos') {
    if (qStr.startsWith('-') || /[\r\n\0]/.test(qStr)) {
      return { matches: [], error: 'Invalid macOS defaults search query' };
    }
    const res = await executeOnDevice(device.id, `defaults find ${quoteBashLiteral(qStr)} 2>&1 | head -n 120`, { shell: 'bash', timeoutMs: 15_000 });
    return {
      matches: String(res.output || '')
        .split(/\r?\n/)
        .filter((l) => l.trim())
        .slice(0, limit)
        .map((line) => ({ path: 'macOS defaults', name: line.slice(0, 64), type: 'PLIST', value: line }))
    };
  }

  const res = await executeOnDevice(device.id, `sysctl -a 2>/dev/null | grep -i -F -- ${quoteBashLiteral(qStr)} | head -n ${limit}`, { shell: 'bash', timeoutMs: 12_000 });
  return {
    matches: String(res.output || '')
      .split(/\r?\n/)
      .filter((l) => l.includes('='))
      .map((line) => {
        const idx = line.indexOf('=');
        return {
          path: 'sysctl',
          name: line.slice(0, idx).trim(),
          type: 'SYSCTL',
          value: line.slice(idx + 1).trim()
        };
      })
  };
}

export async function setDeviceRegistryValueFull(
  device: any,
  params: { path: string; name: string; type: string; value: string }
) {
  const osType = String(device.os_type || 'windows').toLowerCase();
  if (osType === 'windows') {
    const psDrive = validateAndConvertRegistryPsDrive(params.path);
    if (!psDrive) {
      return { success: false, error: 'Invalid Windows registry path' };
    }
    const kind = String(params.type || 'REG_SZ').toUpperCase();
    const ps = `
$p = ${quotePowerShellLiteral(psDrive)}
$n = ${quotePowerShellLiteral(params.name)}
$raw = ${quotePowerShellLiteral(String(params.value ?? ''))}
$kind = ${quotePowerShellLiteral(kind)}
if (-not (Test-Path -LiteralPath $p)) { New-Item -LiteralPath $p -Force | Out-Null }
$dotNetKind = [Microsoft.Win32.RegistryValueKind]::String
$valObj = $raw
if ($kind -eq 'REG_DWORD' -or $kind -eq 'DWORD') {
  $dotNetKind = [Microsoft.Win32.RegistryValueKind]::DWord
  $valObj = [int]$raw
} elseif ($kind -eq 'REG_QWORD' -or $kind -eq 'QWORD') {
  $dotNetKind = [Microsoft.Win32.RegistryValueKind]::QWord
  $valObj = [long]$raw
} elseif ($kind -eq 'REG_EXPAND_SZ' -or $kind -eq 'EXPANDSTRING') {
  $dotNetKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
} elseif ($kind -eq 'REG_MULTI_SZ' -or $kind -eq 'MULTISTRING') {
  $dotNetKind = [Microsoft.Win32.RegistryValueKind]::MultiString
  $valObj = [string[]]($raw -split '\\r?\\n|,')
} elseif ($kind -eq 'REG_BINARY' -or $kind -eq 'BINARY') {
  $dotNetKind = [Microsoft.Win32.RegistryValueKind]::Binary
  $hexClean = ($raw -replace '[^0-9a-fA-F]', '')
  $bytes = New-Object byte[] ([Math]::Floor($hexClean.Length / 2))
  for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hexClean.Substring($i * 2, 2), 16) }
  $valObj = $bytes
}
$sub = $p -replace '^HKLM:\\\\?', '' -replace '^HKCU:\\\\?', '' -replace '^HKCR:\\\\?', '' -replace '^HKU:\\\\?', '' -replace '^HKCC:\\\\?', ''
$baseKey = if ($p -match '^HKCU:') { [Microsoft.Win32.Registry]::CurrentUser } elseif ($p -match '^HKCR:') { [Microsoft.Win32.Registry]::ClassesRoot } elseif ($p -match '^HKU:') { [Microsoft.Win32.Registry]::Users } elseif ($p -match '^HKCC:') { [Microsoft.Win32.Registry]::CurrentConfig } else { [Microsoft.Win32.Registry]::LocalMachine }
$rk = $baseKey.CreateSubKey($sub, $true)
$rk.SetValue($n, $valObj, $dotNetKind)
$rk.Close()
Write-Output 'OK'
`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 15_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  // Linux sysctl or macOS defaults
  if (osType === 'macos') {
    const domain = String(params.path || 'NSGlobalDomain').trim();
    const key = String(params.name || '').trim();
    if (!domain || !key || domain.startsWith('-') || key.startsWith('-') || /[\r\n\0]/.test(domain) || /[\r\n\0]/.test(key)) {
      return { success: false, error: 'Invalid macOS defaults domain or key' };
    }
    const cmd = `defaults write ${quoteBashLiteral(domain)} ${quoteBashLiteral(key)} ${quoteBashLiteral(String(params.value ?? ''))}`;
    const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  const keyClean = String(params.name || '').trim();
  const sysctlVal = String(params.value ?? '').replace(/[\r\n\0]/g, '').trim();
  if (!/^[a-zA-Z0-9._-]+$/.test(keyClean) || sysctlVal === '') {
    return { success: false, output: 'Invalid sysctl key or value syntax' };
  }
  const cmd = `sysctl -w ${quoteBashLiteral(`${keyClean}=${sysctlVal}`)} && (grep -F -v -e ${quoteBashLiteral(`${keyClean}=`)} /etc/sysctl.d/99-vitrine.conf 2>/dev/null || true; echo ${quoteBashLiteral(`${keyClean}=${sysctlVal}`)}) > /etc/sysctl.d/99-vitrine.conf.tmp && mv /etc/sysctl.d/99-vitrine.conf.tmp /etc/sysctl.d/99-vitrine.conf`;
  const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

export async function deleteDeviceRegistryKey(device: any, rawPath: string) {
  const psDrive = validateAndConvertRegistryPsDrive(rawPath);
  if (!psDrive) {
    return { success: false, error: 'Invalid Windows registry path' };
  }
  const norm = normalizeWinRegRootForPs(rawPath);
  const parts = norm.split('\\').filter(Boolean);
  if (parts.length < 3) {
    return { success: false, error: 'Refusing to delete top-level registry hive or root branch' };
  }
  const res = await executeOnDevice(
    device.id,
    `Remove-Item -LiteralPath ${quotePowerShellLiteral(psDrive)} -Recurse -Force -ErrorAction Stop; Write-Output 'DELETED'`,
    { shell: 'powershell', timeoutMs: 12_000 }
  );
  return { success: res.live && res.exitCode === 0, output: res.output };
}

export async function upsertDeviceScheduledTask(device: any, body: any) {
  const osType = String(device.os_type || 'windows').toLowerCase();
  const taskName = String(body.name || '').trim().replace(/[^a-zA-Z0-9 ._-]/g, '_');
  const command = String(body.command || '').trim();
  if (!taskName || !command) {
    return { success: false, error: 'Task name and command are required' };
  }

  let intervalMins = 60;
  if (body.intervalMinutes !== undefined && body.intervalMinutes !== null && String(body.intervalMinutes).trim() !== '') {
    const parsedInterval = Number(body.intervalMinutes);
    if (!Number.isInteger(parsedInterval) || parsedInterval < 1 || parsedInterval > 1440) {
      return { success: false, error: 'intervalMinutes must be a finite integer between 1 and 1440' };
    }
    intervalMins = parsedInterval;
  }

  if (osType === 'windows') {
    const args = String(body.arguments || '').trim();
    const triggerType = String(body.triggerType || 'daily').toLowerCase();
    const startTime = String(body.startTime || '03:00').trim();
    const runAsSys = body.runAsSystem !== false;
    const enabled = body.enabled !== false;
    const desc = String(body.description || 'Managed by Vitrine RMM').slice(0, 240);

    const VALID_DAYS: Record<string, string> = {
      sunday: 'Sunday',
      monday: 'Monday',
      tuesday: 'Tuesday',
      wednesday: 'Wednesday',
      thursday: 'Thursday',
      friday: 'Friday',
      saturday: 'Saturday'
    };
    let daysArg = 'Monday';
    if (triggerType === 'weekly') {
      const rawDays = String(body.daysOfWeek || 'Monday')
        .split(',')
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean);
      const mappedDays: string[] = [];
      for (const d of rawDays) {
        const canon = VALID_DAYS[d];
        if (!canon) {
          return { success: false, error: `Invalid daysOfWeek value: '${d}'` };
        }
        if (!mappedDays.includes(canon)) mappedDays.push(canon);
      }
      if (mappedDays.length === 0) {
        return { success: false, error: 'daysOfWeek must specify at least one valid day of the week' };
      }
      daysArg = mappedDays.join(',');
    }

    const ps = `
$act = New-ScheduledTaskAction -Execute ${quotePowerShellLiteral(command)}${args ? ` -Argument ${quotePowerShellLiteral(args)}` : ''}
$trigType = ${quotePowerShellLiteral(triggerType)}
$trig = switch ($trigType) {
  'startup' { New-ScheduledTaskTrigger -AtStartup }
  'logon' { New-ScheduledTaskTrigger -AtLogOn }
  'once' { New-ScheduledTaskTrigger -Once -At ${quotePowerShellLiteral(startTime)} }
  'weekly' { New-ScheduledTaskTrigger -Weekly -At ${quotePowerShellLiteral(startTime)} -DaysOfWeek ${daysArg} }
  'interval' { New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes ${intervalMins}) }
  default { New-ScheduledTaskTrigger -Daily -At ${quotePowerShellLiteral(startTime)} }
}
$principal = ${runAsSys ? `New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest` : `New-ScheduledTaskPrincipal -GroupId 'Users' -RunLevel Limited`}
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$t = Register-ScheduledTask -TaskName ${quotePowerShellLiteral(taskName)} -TaskPath '\\Vitrine\\' -Action $act -Trigger $trig -Principal $principal -Settings $settings -Description ${quotePowerShellLiteral(desc)} -Force
if (-not ${enabled ? '$true' : '$false'}) { Disable-ScheduledTask -TaskName ${quotePowerShellLiteral(taskName)} -TaskPath '\\Vitrine\\' | Out-Null }
Write-Output 'TASK_SAVED'
`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 18_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  const slug = trimChars(taskName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-'), '-').slice(0, 64);
  if (!slug || !/^[a-z0-9][a-z0-9_-]*$/.test(slug)) {
    return { success: false, error: 'Task name must contain alphanumeric characters' };
  }
  const escapeXmlText = (v: string) =>
    String(v || '')
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&apos;');

  if (osType === 'macos') {
    const plistPath = `/Library/LaunchDaemons/com.vitrine.task.${slug}.plist`;
    const intervalSec = intervalMins * 60;
    const plistXml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${escapeXmlText(`com.vitrine.task.${slug}`)}</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>${escapeXmlText(command)}</string></array>
  <key>StartInterval</key><integer>${intervalSec}</integer>
  <key>RunAtLoad</key><${body.triggerType === 'startup' ? 'true' : 'false'}/>
</dict></plist>`;
    const b64 = Buffer.from(plistXml, 'utf8').toString('base64');
    const cmd = `printf '%s' ${quoteBashLiteral(b64)} | (base64 -d 2>/dev/null || base64 -D) > ${quoteBashLiteral(plistPath)} && chown root:wheel ${quoteBashLiteral(plistPath)} && chmod 644 ${quoteBashLiteral(plistPath)} && (launchctl bootstrap system ${quoteBashLiteral(plistPath)} 2>/dev/null || launchctl load -w ${quoteBashLiteral(plistPath)})`;
    const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  // Linux /etc/cron.d/vitrine-<slug>
  const cronExpr = String(body.cronExpr || '0 3 * * *').replace(/[\r\n\0]/g, '').trim();
  if (!/^(@(reboot|yearly|annually|monthly|weekly|daily|hourly)|([\d*/,-]+\s+){4}[\d*/,-]+)$/.test(cronExpr)) {
    return { success: false, error: 'Invalid cron schedule expression' };
  }
  const cleanCmd = command.replace(/[\r\n\0]/g, ' ').trim();
  const cleanArgs = String(body.arguments || '').replace(/[\r\n\0]/g, ' ').trim();
  const cronFile = `/etc/cron.d/vitrine-${slug}`;
  const cronLine = `${cronExpr} root ${cleanCmd}${cleanArgs ? ` ${cleanArgs}` : ''}\n`;
  const b64 = Buffer.from(cronLine, 'utf8').toString('base64');
  const cmd = `printf '%s' ${quoteBashLiteral(b64)} | base64 -d > ${quoteBashLiteral(cronFile)} && chmod 644 -- ${quoteBashLiteral(cronFile)}`;
  const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

export async function deleteDeviceScheduledTask(device: any, taskName: string, taskPath?: string) {
  const osType = String(device.os_type || 'windows').toLowerCase();
  let cleanName = String(taskName || '').trim();
  let resolvedWinPath = taskPath ? String(taskPath).trim().replace(/\//g, '\\') : '';

  if (osType === 'windows') {
    const normalizedInput = cleanName.replace(/\//g, '\\');
    if (normalizedInput.includes('\\')) {
      const lastSlash = normalizedInput.lastIndexOf('\\');
      if (!resolvedWinPath) {
        resolvedWinPath = normalizedInput.slice(0, lastSlash + 1);
      }
      cleanName = normalizedInput.slice(lastSlash + 1).trim();
    }
    if (!cleanName || cleanName.startsWith('-') || /[*?\/\\\r\n\0]/.test(cleanName) || cleanName.includes('..')) {
      return { success: false, error: 'Invalid scheduled task identifier' };
    }
    if (resolvedWinPath) {
      if (/[*?\r\n\0]/.test(resolvedWinPath) || resolvedWinPath.includes('..') || !/^[a-zA-Z0-9 ._\\-]+$/.test(resolvedWinPath)) {
        return { success: false, error: 'Invalid scheduled task path' };
      }
      if (!resolvedWinPath.startsWith('\\')) resolvedWinPath = `\\${resolvedWinPath}`;
      if (!resolvedWinPath.endsWith('\\')) resolvedWinPath = `${resolvedWinPath}\\`;
    } else {
      resolvedWinPath = '\\Vitrine\\';
    }
    const ps = `Unregister-ScheduledTask -TaskName ${quotePowerShellLiteral(cleanName)} -TaskPath ${quotePowerShellLiteral(resolvedWinPath)} -Confirm:$false -ErrorAction SilentlyContinue; & schtasks /Delete /TN ${quotePowerShellLiteral(`${resolvedWinPath}${cleanName}`)} /F 2>$null; Write-Output 'DELETED'`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  if (!cleanName || cleanName.startsWith('-') || /[*?\/\\\r\n\0]/.test(cleanName) || cleanName.includes('..')) {
    return { success: false, error: 'Invalid scheduled task identifier' };
  }
  const slug = trimChars(cleanName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-'), '-').slice(0, 64);
  if (!slug || !/^[a-z0-9][a-z0-9_-]*$/.test(slug)) {
    return { success: false, error: 'Invalid scheduled task identifier' };
  }
  if (osType === 'macos') {
    const plistPath = `/Library/LaunchDaemons/com.vitrine.task.${slug}.plist`;
    const cmd = `launchctl unload -w ${quoteBashLiteral(plistPath)} 2>/dev/null || true; rm -f -- ${quoteBashLiteral(plistPath)}`;
    const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }
  const targets = [quoteBashLiteral(`/etc/cron.d/vitrine-${slug}`)];
  if (/^vitrine-[a-zA-Z0-9._-]+$/.test(cleanName)) {
    targets.push(quoteBashLiteral(`/etc/cron.d/${cleanName}`));
  }
  const res = await executeOnDevice(device.id, `rm -f -- ${targets.join(' ')}`, {
    shell: 'bash',
    timeoutMs: 10_000
  });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

export async function getDeviceStartupItems(device: any): Promise<any[]> {
  const osType = String(device.os_type || 'windows').toLowerCase();
  if (osType === 'windows') {
    const ps = `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$items = New-Object System.Collections.Generic.List[object]
$paths = @(
  @{ loc = 'HKLM Run'; p = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' },
  @{ loc = 'HKLM RunOnce'; p = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce' },
  @{ loc = 'HKLM WOW6432Node Run'; p = 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run' },
  @{ loc = 'HKCU Run'; p = 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' }
)
foreach ($entry in $paths) {
  try {
    $k = Get-Item -LiteralPath $entry.p -ErrorAction SilentlyContinue
    if ($k) {
      foreach ($vn in $k.GetValueNames()) {
        $items.Add([PSCustomObject]@{ name = $vn; location = $entry.loc; registryPath = $entry.p; command = [string]$k.GetValue($vn); enabled = $true })
      }
    }
  } catch {}
}
$commonStartup = [Environment]::GetFolderPath('CommonStartup')
if ($commonStartup -and (Test-Path $commonStartup)) {
  Get-ChildItem -LiteralPath $commonStartup -File -ErrorAction SilentlyContinue | ForEach-Object {
    $items.Add([PSCustomObject]@{ name = $_.Name; location = 'AllUsers Startup Folder'; registryPath = $_.FullName; command = $_.FullName; enabled = $true })
  }
}
Write-Output '__VITRINE_JSON__'
$items | ConvertTo-Json -Compress
Write-Output '__VITRINE_END__'
`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 15_000 });
    const parsed = extractJsonBetweenMarkers(res.output);
    return Array.isArray(parsed) ? parsed : parsed ? [parsed] : [];
  }

  const py = `python3 - <<'PY'
import glob, json, os, subprocess
items = []
for pat, loc in [('/etc/xdg/autostart/*.desktop', 'System XDG Autostart'), ('/Library/LaunchAgents/*.plist', 'macOS LaunchAgent'), ('/Library/LaunchDaemons/*.plist', 'macOS LaunchDaemon')]:
  for p in glob.glob(pat):
    items.append({'name': os.path.basename(p), 'location': loc, 'registryPath': p, 'command': p, 'enabled': True})
try:
  out = subprocess.check_output(['systemctl', 'list-unit-files', '--type=service', '--state=enabled', '--no-legend'], text=True, stderr=subprocess.DEVNULL)
  for line in out.splitlines()[:60]:
    unit = line.split()[0] if line.split() else ''
    if unit:
      items.append({'name': unit, 'location': 'systemd enabled unit', 'registryPath': unit, 'command': 'systemctl status ' + unit, 'enabled': True})
except Exception: pass
print('__VITRINE_JSON__')
print(json.dumps(items))
print('__VITRINE_END__')
PY`;
  const res = await executeOnDevice(device.id, py, { shell: 'bash', timeoutMs: 15_000 });
  const parsed = extractJsonBetweenMarkers(res.output);
  return Array.isArray(parsed) ? parsed : [];
}

export async function addOrRemoveStartupItem(
  device: any,
  action: 'add' | 'remove',
  body: { name: string; command?: string; location?: string; registryPath?: string }
) {
  const osType = String(device.os_type || 'windows').toLowerCase();
  const cleanName = String(body.name || '').trim();
  if (!cleanName) return { success: false, error: 'Name required' };

  if (osType === 'windows') {
    if (action === 'add') {
      const targetHive = body.location === 'HKCU Run'
        ? 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'
        : 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run';
      const ps = `New-ItemProperty -Path ${quotePowerShellLiteral(targetHive)} -Name ${quotePowerShellLiteral(cleanName)} -Value ${quotePowerShellLiteral(String(body.command || ''))} -PropertyType String -Force | Out-Null; Write-Output 'ADDED'`;
      const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 12_000 });
      return { success: res.live && res.exitCode === 0, output: res.output };
    }
    const rp = String(body.registryPath || 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run').trim();
    const isAllowedRegPath = /^(HKLM|HKCU):\\SOFTWARE\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(Once)?$/i.test(rp);
    const isAllowedStartupFile =
      !rp.includes('..') &&
      /^[a-zA-Z]:\\(?:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\[^\\]+|Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\[^\\]+)$/i.test(
        rp
      );
    if (!isAllowedRegPath && !isAllowedStartupFile) {
      return { success: false, error: 'Refusing startup removal outside standard Run keys and Startup folders' };
    }
    const ps = isAllowedRegPath
      ? `Remove-ItemProperty -LiteralPath ${quotePowerShellLiteral(rp)} -Name ${quotePowerShellLiteral(cleanName)} -ErrorAction Stop; Write-Output 'REMOVED'`
      : `Remove-Item -LiteralPath ${quotePowerShellLiteral(rp)} -Force -ErrorAction Stop; Write-Output 'REMOVED'`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  if (action === 'add') {
    const slug = trimChars(cleanName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-'), '-').slice(0, 64);
    if (!slug) return { success: false, error: 'Invalid startup entry name' };
    const safeExec = String(body.command || '').replace(/[\r\n\0]/g, ' ').trim();
    if (!safeExec) return { success: false, error: 'Command required' };

    if (osType === 'macos') {
      const escapeXmlText = (v: string) =>
        String(v || '')
          .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&apos;');
      const plistPath = `/Library/LaunchAgents/com.vitrine.startup.${slug}.plist`;
      const plistXml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${escapeXmlText(`com.vitrine.startup.${slug}`)}</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>${escapeXmlText(safeExec)}</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>`;
      const b64 = Buffer.from(plistXml, 'utf8').toString('base64');
      const cmd = `mkdir -p /Library/LaunchAgents && printf '%s' ${quoteBashLiteral(b64)} | { base64 -D 2>/dev/null || base64 -d; } > ${quoteBashLiteral(plistPath)} && chmod 644 -- ${quoteBashLiteral(plistPath)}`;
      const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
      return { success: res.live && res.exitCode === 0, output: res.output };
    }

    const safeDisplayName = cleanName.replace(/[\r\n\0]/g, ' ');
    const desktopEntry = `[Desktop Entry]\nType=Application\nName=${safeDisplayName}\nExec=${safeExec}\nX-GNOME-Autostart-enabled=true\n`;
    const b64 = Buffer.from(desktopEntry, 'utf8').toString('base64');
    const cmd = `mkdir -p /etc/xdg/autostart && printf '%s' ${quoteBashLiteral(b64)} | base64 -d > ${quoteBashLiteral(`/etc/xdg/autostart/${slug}.desktop`)}`;
    const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  const rawTarget = String(body.registryPath || '').trim();
  const normalizedTarget = rawTarget.startsWith('/') ? path.posix.normalize(rawTarget) : '';
  const hasSafeStartupPrefix =
    normalizedTarget !== '' &&
    !rawTarget.includes('..') &&
    !normalizedTarget.endsWith('/') &&
    ((normalizedTarget.startsWith('/etc/xdg/autostart/') && normalizedTarget.length > '/etc/xdg/autostart/'.length) ||
      (normalizedTarget.startsWith('/Library/LaunchDaemons/') && normalizedTarget.length > '/Library/LaunchDaemons/'.length) ||
      (normalizedTarget.startsWith('/Library/LaunchAgents/') && normalizedTarget.length > '/Library/LaunchAgents/'.length));
  const isSafeServiceUnit = /^[a-zA-Z0-9@._-]+\.service$/.test(rawTarget);
  const cmd = hasSafeStartupPrefix
    ? `rm -f -- ${quoteBashLiteral(normalizedTarget)}`
    : isSafeServiceUnit
      ? `systemctl disable -- ${quoteBashLiteral(rawTarget)}`
      : `echo "Protected or invalid target" >&2; exit 1`;
  const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

export async function getDeviceFilePermissions(device: any, filePath: string) {
  const osType = String(device.os_type || 'windows').toLowerCase();
  if (osType === 'windows') {
    const ps = `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$p = ${quotePowerShellLiteral(filePath)}
$acl = Get-Acl -LiteralPath $p -ErrorAction Stop
$entries = $acl.Access | ForEach-Object {
  [PSCustomObject]@{
    identity = $_.IdentityReference.Value
    rights = $_.FileSystemRights.ToString()
    access = $_.AccessControlType.ToString()
    inherited = [bool]$_.IsInherited
  }
}
Write-Output '__VITRINE_JSON__'
([PSCustomObject]@{ osType = 'windows'; path = $p; owner = $acl.Owner; entries = @($entries) }) | ConvertTo-Json -Compress -Depth 3
Write-Output '__VITRINE_END__'
`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 12_000 });
    return extractJsonBetweenMarkers(res.output) || { osType: 'windows', path: filePath, entries: [] };
  }

  if (!filePath || filePath.includes('\0')) {
    return { osType, path: filePath, error: 'Invalid file path' };
  }
  const py = `python3 - ${quoteBashLiteral(filePath)} ${quoteBashLiteral(osType)} <<'PY'
import grp, json, os, pwd, stat, sys
p, os_t = sys.argv[1], sys.argv[2]
st = os.stat(p)
mode = stat.S_IMODE(st.st_mode)
print('__VITRINE_JSON__')
print(json.dumps({
  'osType': os_t,
  'path': p,
  'owner': pwd.getpwuid(st.st_uid).pw_name,
  'group': grp.getgrgid(st.st_gid).gr_name,
  'modeOctal': format(mode, '03o'),
  'permissionsText': stat.filemode(st.st_mode)
}))
print('__VITRINE_END__')
PY`;
  const res = await executeOnDevice(device.id, py, { shell: 'bash', timeoutMs: 12_000 });
  return extractJsonBetweenMarkers(res.output) || { osType, path: filePath };
}

export async function updateDeviceFilePermissions(device: any, body: any) {
  const osType = String(device.os_type || 'windows').toLowerCase();
  const filePath = String(body.path || '').trim();
  if (!filePath) return { success: false, error: 'File path is required' };

  if (osType === 'windows') {
    const identity = String(body.identity || '').trim();
    const rights = String(body.rights || 'ReadAndExecute').trim();
    const mode = String(body.mode || 'grant').toLowerCase();
    if (!identity || !/^[a-zA-Z0-9 .\\_-]+$/.test(identity)) {
      return { success: false, error: 'Valid Windows identity/principal required' };
    }
    if (
      !filePath ||
      /[\r\n\0"`$|;&<>]/.test(filePath) ||
      !(/^[A-Za-z]:\\/.test(filePath)) ||
      filePath.split(/[\\/]+/).some((seg) => seg === '..')
    ) {
      return { success: false, error: 'Valid absolute Windows file path required (no traversal or shell metacharacters).' };
    }
    const permLetter = /full/i.test(rights) ? 'F' : /modify/i.test(rights) ? 'M' : /write/i.test(rights) ? 'W' : 'RX';
    const icaclsArgs =
      mode === 'remove'
        ? `/remove ${quotePowerShellLiteral(identity)}`
        : `/grant ${quotePowerShellLiteral(`${identity}:${permLetter}`)}`;
    const res = await executeOnDevice(
      device.id,
      `$resolvedAclTarget = [System.IO.Path]::GetFullPath(${quotePowerShellLiteral(filePath)}); & icacls.exe $resolvedAclTarget ${icaclsArgs}`,
      {
        shell: 'powershell',
        timeoutMs: 12_000
      }
    );
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  if (!filePath || filePath.includes('\0') || filePath.includes('..') || filePath.startsWith('-')) {
    return { success: false, error: 'Invalid file path' };
  }
  const cmds: string[] = [];
  if (body.modeOctal && /^[0-7]{3,4}$/.test(String(body.modeOctal).trim())) {
    cmds.push(`chmod ${String(body.modeOctal).trim()} -- ${quoteBashLiteral(filePath)}`);
  }
  if (body.owner && /^[a-zA-Z0-9_.-]+(:[a-zA-Z0-9_.-]+)?$/.test(String(body.owner).trim())) {
    cmds.push(`chown ${String(body.owner).trim()} -- ${quoteBashLiteral(filePath)}`);
  }
  if (cmds.length === 0) return { success: false, error: 'Enter permissions as a 3-digit number like 644, or an owner name.' };
  const res = await executeOnDevice(device.id, cmds.join(' && '), { shell: 'bash', timeoutMs: 12_000 });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

function buildRemoteUploadPath(device: any, destDir: string, fileName: string): { osType: 'windows' | 'linux' | 'macos'; remotePath: string } {
  const rawBase = path.basename(String(fileName || '').replace(/\\/g, '/'));
  const safeName = rawBase.replace(/[\r\n\0]/g, '_');
  if (!safeName || safeName === '.' || safeName === '..' || safeName.includes('/') || safeName.includes('\\')) {
    throw new Error('Invalid file name');
  }
  const rawOs = String(device?.os_type || 'windows').toLowerCase();
  const osType: 'windows' | 'linux' | 'macos' = rawOs === 'linux' ? 'linux' : rawOs === 'macos' ? 'macos' : 'windows';
  const defaultDir = osType === 'windows' ? 'C:\\Temp' : '/tmp';
  const normalizedDir = canonicalizeRemotePath(destDir || defaultDir, osType);
  const remotePath =
    osType === 'windows' ? path.win32.join(normalizedDir, safeName) : path.posix.join(normalizedDir, safeName);
  return { osType, remotePath };
}

async function* iterateExactSizeChunks(
  source: string | NodeJS.ReadableStream | Buffer,
  chunkSize: number
): AsyncGenerator<Buffer> {
  if (Buffer.isBuffer(source)) {
    for (let off = 0; off < source.length; off += chunkSize) {
      yield source.subarray(off, Math.min(source.length, off + chunkSize));
    }
    return;
  }
  const stream = typeof source === 'string' ? fs.createReadStream(source, { highWaterMark: chunkSize }) : source;
  let pending: Buffer = Buffer.alloc(0);
  for await (const raw of stream as AsyncIterable<Buffer | string>) {
    const part = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    if (part.length === 0) continue;
    pending = pending.length === 0 ? part : Buffer.concat([pending, part]);
    while (pending.length >= chunkSize) {
      yield pending.subarray(0, chunkSize);
      pending = pending.subarray(chunkSize);
    }
  }
  if (pending.length > 0) {
    yield pending;
  }
}

export async function streamUploadToDevice(
  dev: any,
  directory: string,
  fileName: string,
  fileStreamOrPath: string | NodeJS.ReadableStream | Buffer,
  totalSize: number,
  expectedSha256?: string,
  onProgress?: (bytesSent: number, totalBytes: number) => void,
  signal?: AbortSignal
): Promise<{ success: boolean; remotePath: string; bytesWritten?: number; sha256?: string; transport?: 'vft1' | 'rpc'; error?: string }> {
  let target: { osType: 'windows' | 'linux' | 'macos'; remotePath: string };
  try {
    target = buildRemoteUploadPath(dev, directory, fileName);
  } catch (err: any) {
    return { success: false, remotePath: '', error: err?.message || 'Invalid remote path' };
  }
  const { osType, remotePath } = target;
  const normalizedExpectedSha = expectedSha256 ? String(expectedSha256).trim().toLowerCase() : undefined;

  if (agentSocketHub.isNativeVftCapable(dev.id)) {
    const vftStream =
      typeof fileStreamOrPath === 'string'
        ? fs.createReadStream(fileStreamOrPath, { highWaterMark: 256 * 1024 })
        : Buffer.isBuffer(fileStreamOrPath)
          ? Readable.from(fileStreamOrPath)
          : fileStreamOrPath;
    try {
      const vftRes = await agentSocketHub.streamUploadFileToAgent(
        dev.id,
        remotePath,
        vftStream,
        totalSize,
        normalizedExpectedSha,
        onProgress,
        signal
      );
      deviceExecutor.invalidateFileCache(dev.id);
      return {
        success: true,
        remotePath,
        bytesWritten: vftRes.bytesWritten,
        sha256: vftRes.sha256,
        transport: 'vft1'
      };
    } catch (err: any) {
      if (typeof fileStreamOrPath === 'string' && 'destroy' in vftStream && typeof (vftStream as any).destroy === 'function') {
        try { (vftStream as any).destroy(); } catch {}
      }
      if (!err?.fallbackEligible || signal?.aborted) {
        return { success: false, remotePath, error: err?.message || 'Native VFT1 upload failed' };
      }
    }
  }

  // Fallback Phase-1 RPC slices: 256 KiB on Windows/MeshCentral (< 512 KiB B64 cap), 1 MiB on POSIX WSS (< 2 MiB B64 cap)
  const isWssPosix = osType !== 'windows' && agentSocketHub.isConnected(dev.id);
  const SLICE = isWssPosix ? 1024 * 1024 : 256 * 1024;
  const randHex = crypto.randomBytes(6).toString('hex');
  const tmpRemote = `${remotePath}.vitrine-${randHex}.part`;
  const shell = osType === 'windows' ? 'powershell' : 'bash';
  let finalized = false;

  try {
    if (signal?.aborted) {
      return { success: false, remotePath, error: 'Upload aborted' };
    }

    if (osType === 'windows') {
      const initRes = await executeOnDevice(
        dev.id,
        `Remove-Item -LiteralPath ${quotePowerShellLiteral(tmpRemote)} -Force -ErrorAction SilentlyContinue; New-Item -ItemType File -Path ${quotePowerShellLiteral(tmpRemote)} -Force | Out-Null`,
        { shell: 'powershell', timeoutMs: 12_000, noQueue: true }
      );
      if (!initRes.live || initRes.exitCode !== 0) {
        return { success: false, remotePath, error: initRes.output || 'Failed creating remote staging file' };
      }
    } else {
      const initRes = await executeOnDevice(
        dev.id,
        `umask 077 && rm -f -- ${quoteBashLiteral(tmpRemote)} && : > ${quoteBashLiteral(tmpRemote)}`,
        { shell: 'bash', timeoutMs: 10_000, noQueue: true }
      );
      if (!initRes.live || initRes.exitCode !== 0) {
        return { success: false, remotePath, error: initRes.output || 'Failed creating remote staging file' };
      }
    }

    const hash = crypto.createHash('sha256');
    let bytesSent = 0;

    for await (const slice of iterateExactSizeChunks(fileStreamOrPath, SLICE)) {
      if (signal?.aborted) {
        return { success: false, remotePath, error: 'Upload aborted' };
      }
      hash.update(slice);
      const b64 = slice.toString('base64');
      const cmd =
        osType === 'windows'
          ? `$fs = [IO.File]::Open(${quotePowerShellLiteral(tmpRemote)}, [IO.FileMode]::Append); try { $b = [Convert]::FromBase64String('${b64}'); $fs.Write($b, 0, $b.Length) } finally { $fs.Close() }`
          : `printf '%s' ${quoteBashLiteral(b64)} | { base64 -d 2>/dev/null || base64 -D; } >> ${quoteBashLiteral(tmpRemote)}`;
      const r = await executeOnDevice(dev.id, cmd, { shell, timeoutMs: 20_000, noQueue: true });
      if (!r.live || r.exitCode !== 0) {
        return { success: false, remotePath, error: r.output || 'Chunk append failed' };
      }
      bytesSent += slice.length;
      onProgress?.(bytesSent, totalSize);
    }

    const actualSha = hash.digest('hex');
    if (normalizedExpectedSha && actualSha !== normalizedExpectedSha) {
      return { success: false, remotePath, error: 'Uploaded stream SHA-256 verification failed' };
    }

    const finCmd =
      osType === 'windows'
        ? `Move-Item -LiteralPath ${quotePowerShellLiteral(tmpRemote)} -Destination ${quotePowerShellLiteral(remotePath)} -Force -ErrorAction Stop`
        : `mv -f -- ${quoteBashLiteral(tmpRemote)} ${quoteBashLiteral(remotePath)}`;
    const fin = await executeOnDevice(dev.id, finCmd, { shell, timeoutMs: 12_000, noQueue: true });
    if (!fin.live || fin.exitCode !== 0) {
      return { success: false, remotePath, error: fin.output || 'Failed finalizing remote file' };
    }
    finalized = true;
    deviceExecutor.invalidateFileCache(dev.id);
    return {
      success: true,
      remotePath,
      bytesWritten: bytesSent,
      sha256: actualSha,
      transport: 'rpc'
    };
  } finally {
    if (!finalized) {
      const cleanupCmd =
        osType === 'windows'
          ? `Remove-Item -LiteralPath ${quotePowerShellLiteral(tmpRemote)} -Force -ErrorAction SilentlyContinue`
          : `rm -f -- ${quoteBashLiteral(tmpRemote)}`;
      await executeOnDevice(dev.id, cleanupCmd, { shell, timeoutMs: 8_000, noQueue: true }).catch(() => {});
    }
  }
}

export async function streamDownloadFromDevice(
  dev: any,
  remotePath: string,
  range?: { offset?: number; length?: number; start?: number; end?: number },
  signal?: AbortSignal
): Promise<{ size: number; totalSize?: number; filename: string; sha256?: string; stream?: Readable; transport?: 'vft1' | 'rpc'; error?: string }> {
  const rawOs = String(dev?.os_type || 'windows').toLowerCase();
  const osType: 'windows' | 'linux' | 'macos' = rawOs === 'linux' ? 'linux' : rawOs === 'macos' ? 'macos' : 'windows';

  let cleanPath: string;
  try {
    cleanPath = canonicalizeRemotePath(remotePath, osType);
  } catch (err: any) {
    return { size: 0, filename: '', error: err?.message || 'Invalid remote path' };
  }
  const filename =
    (osType === 'windows' ? path.win32.basename(cleanPath) : path.posix.basename(cleanPath)) || 'download.bin';

  let offset: number | undefined;
  let length: number | undefined;
  if (range?.offset !== undefined) {
    offset = Math.max(0, Math.floor(range.offset));
    if (range.length !== undefined) length = Math.max(0, Math.floor(range.length));
  } else if (range?.start !== undefined) {
    offset = Math.max(0, Math.floor(range.start));
    if (range.end !== undefined) length = Math.max(0, Math.floor(range.end) - offset + 1);
  }

  if (agentSocketHub.isNativeVftCapable(dev.id)) {
    try {
      const vftDl = await agentSocketHub.streamDownloadFileFromAgent(dev.id, cleanPath, offset, length, signal);
      return {
        size: vftDl.size,
        totalSize: vftDl.totalSize,
        filename,
        sha256: vftDl.sha256,
        stream: vftDl.stream,
        transport: 'vft1'
      };
    } catch (err: any) {
      if (!err?.fallbackEligible || signal?.aborted) {
        return { size: 0, filename, error: err?.message || 'Native VFT1 download failed' };
      }
    }
  }

  const shell = osType === 'windows' ? 'powershell' : 'bash';
  const szRes =
    osType === 'windows'
      ? await executeOnDevice(
          dev.id,
          `$__p = ${quotePowerShellLiteral(cleanPath)}; if (Test-Path -LiteralPath $__p -PathType Container) { Write-Error 'Path is a directory'; exit 1 }; if (-not (Test-Path -LiteralPath $__p -PathType Leaf)) { Write-Output 'NOT_FOUND'; exit 1 }; (Get-Item -LiteralPath $__p -Force).Length`,
          { shell: 'powershell', timeoutMs: 12_000, noQueue: true }
        )
      : await executeOnDevice(
          dev.id,
          `__p=${quoteBashLiteral(cleanPath)}; if [ -d "$__p" ]; then echo 'Path is a directory' >&2; exit 1; fi; if [ ! -f "$__p" ]; then echo 'NOT_FOUND' >&2; exit 1; fi; if command -v python3 >/dev/null 2>&1; then python3 -c 'import os,sys; print(os.path.getsize(sys.argv[1]))' "$__p"; else wc -c < "$__p" | tr -d ' '; fi`,
          { shell: 'bash', timeoutMs: 12_000, noQueue: true }
        );

  if (!szRes.live || szRes.exitCode !== 0) {
    return { size: 0, filename, error: szRes.output || 'Remote file unreadable or not found' };
  }
  const totalBytes = parseInt(String(szRes.output || '').trim().split(/\s+/).pop() || '0', 10);
  if (!Number.isFinite(totalBytes) || totalBytes < 0) {
    return { size: 0, filename, error: `Invalid remote file size (${totalBytes})` };
  }

  const startOff = Math.min(totalBytes, offset ?? 0);
  const endOff = length !== undefined ? Math.min(totalBytes, startOff + length) : totalBytes;
  const sliceTotal = Math.max(0, endOff - startOff);

  if (sliceTotal === 0) {
    return { size: 0, totalSize: totalBytes, filename, stream: Readable.from([]), transport: 'rpc' };
  }

  const isWssPosix = osType !== 'windows' && agentSocketHub.isConnected(dev.id);
  const SLICE = isWssPosix ? 1024 * 1024 : 256 * 1024;
  let curOff = startOff;
  let reading = false;
  let destroyed = false;

  const stream = new Readable({
    highWaterMark: SLICE * 2,
    read() {
      if (reading || destroyed) return;
      reading = true;
      void (async () => {
        try {
          while (!destroyed && curOff < endOff) {
            if (signal?.aborted) {
              stream.destroy(new Error('Download aborted'));
              return;
            }
            const count = Math.min(SLICE, endOff - curOff);
            const q = quoteBashLiteral(cleanPath);
            const cmd =
              osType === 'windows'
                ? `$fs = [IO.File]::OpenRead(${quotePowerShellLiteral(cleanPath)}); try { $null = $fs.Seek(${curOff}, [IO.SeekOrigin]::Begin); $b = New-Object byte[] ${count}; $n = $fs.Read($b, 0, ${count}); Write-Output 'VITRINE_B64_START'; if ($n -gt 0) { [Convert]::ToBase64String($b, 0, $n) }; Write-Output 'VITRINE_B64_END' } finally { $fs.Close() }`
                : `if command -v python3 >/dev/null 2>&1; then python3 -c 'import base64,sys; f=open(sys.argv[1],"rb"); f.seek(${curOff}); print("VITRINE_B64_START"); sys.stdout.write(base64.b64encode(f.read(${count})).decode()); print("\\nVITRINE_B64_END")' ${q}; else echo 'VITRINE_B64_START'; (if [ $((${curOff} % 4096)) -eq 0 ] && [ $((${count} % 4096)) -eq 0 ]; then dd if=${q} bs=4096 skip=$((${curOff}/4096)) count=$((${count}/4096)) 2>/dev/null; else dd if=${q} iflag=skip_bytes,count_bytes bs=65536 skip=${curOff} count=${count} 2>/dev/null || dd if=${q} bs=1 skip=${curOff} count=${count} 2>/dev/null; fi) | { base64 -w 0 2>/dev/null || base64 | tr -d '\\n'; }; echo ''; echo 'VITRINE_B64_END'; fi`;
            const r = await executeOnDevice(dev.id, cmd, { shell, timeoutMs: 25_000, noQueue: true });
            if (!r.live || r.exitCode !== 0) {
              stream.destroy(new Error(r.output || 'Failed reading file slice'));
              return;
            }
            const outStr = String(r.output || '');
            const startTag = 'VITRINE_B64_START';
            const endTag = 'VITRINE_B64_END';
            const sIdx = outStr.indexOf(startTag);
            const eIdx = sIdx >= 0 ? outStr.indexOf(endTag, sIdx + startTag.length) : -1;
            if (sIdx < 0 || eIdx < 0) {
              stream.destroy(new Error('Missing file slice boundary markers in agent output'));
              return;
            }
            const cleanB64 = outStr.slice(sIdx + startTag.length, eIdx).replace(/[^A-Za-z0-9+/=]/g, '');
            const chunkBuf = cleanB64.length > 0 ? Buffer.from(cleanB64, 'base64') : Buffer.alloc(0);
            if (chunkBuf.length === 0) {
              break;
            }
            curOff += chunkBuf.length;
            if (!stream.push(chunkBuf)) {
              break;
            }
          }
          if (!destroyed && curOff >= endOff) {
            stream.push(null);
          }
        } catch (err: any) {
          if (!destroyed) stream.destroy(err);
        } finally {
          reading = false;
        }
      })();
    },
    destroy(err, cb) {
      destroyed = true;
      cb(err);
    }
  });

  if (signal) {
    const onAbort = () => stream.destroy(new Error('Download aborted'));
    signal.addEventListener('abort', onAbort, { once: true });
    stream.once('close', () => signal.removeEventListener('abort', onAbort));
  }

  return { size: sliceTotal, totalSize: totalBytes, filename, stream, transport: 'rpc' };
}

