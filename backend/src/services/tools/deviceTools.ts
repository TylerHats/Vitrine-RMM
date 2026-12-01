import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { db, DATA_DIR_PATH } from '../../db/index.js';
import { executeOnDevice } from '../meshcentral/index.js';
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
$owners = @{}
$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
  $own = ''
  try { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue; if ($o.User) { $own = ($o.Domain + '\\' + $o.User).Trim('\\') } } catch {}
  [PSCustomObject]@{
    pid = [int]$_.ProcessId
    ppid = [int]$_.ParentProcessId
    name = [string]$_.Name
    user = $own
    memoryMb = [math]::Round(($_.WorkingSetSize / 1MB), 1)
    threads = [int]$_.ThreadCount
    cpu = 0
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
import json, subprocess
out = subprocess.check_output(['ps', '-eo', 'pid,ppid,user,%cpu,rss,comm,args'], text=True, stderr=subprocess.DEVNULL)
rows = []
for line in out.splitlines()[1:]:
  parts = line.strip().split(None, 6)
  if len(parts) < 6: continue
  try:
    rows.append({
      'pid': int(parts[0]),
      'ppid': int(parts[1]),
      'user': parts[2],
      'cpu': float(parts[3]),
      'memoryMb': round(int(parts[4]) / 1024.0, 1),
      'threads': 1,
      'name': parts[5],
      'commandLine': parts[6] if len(parts) > 6 else parts[5]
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
  if (!cleanName || cleanName.length > 160 || /[\r\n;&|`$<>]/.test(cleanName)) {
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
    if (!/^[a-zA-Z0-9._@-]+$/.test(cleanName)) {
      return { success: false, output: 'Invalid macOS service label' };
    }
    const action = modeLower === 'disabled' || modeLower === 'disable' ? 'disable' : 'enable';
    const cmd = `launchctl ${action} ${quoteBashLiteral(`system/${cleanName}`)} 2>&1 || true`;
    const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  }

  const act = modeLower === 'disabled' || modeLower === 'disable' ? 'disable' : 'enable';
  const res = await executeOnDevice(device.id, `systemctl ${act} ${qUnit}`, { shell: 'bash', timeoutMs: 12_000 });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

function normalizeWinRegRootForPs(rawPath: string): string {
  let p = String(rawPath || '').trim().replace(/\//g, '\\');
  p = p
    .replace(/^HKLM:\\?/i, 'HKEY_LOCAL_MACHINE\\')
    .replace(/^HKEY_LOCAL_MACHINE\\?/i, 'HKEY_LOCAL_MACHINE\\')
    .replace(/^HKCU:\\?/i, 'HKEY_CURRENT_USER\\')
    .replace(/^HKEY_CURRENT_USER\\?/i, 'HKEY_CURRENT_USER\\')
    .replace(/^HKCR:\\?/i, 'HKEY_CLASSES_ROOT\\')
    .replace(/^HKEY_CLASSES_ROOT\\?/i, 'HKEY_CLASSES_ROOT\\')
    .replace(/^HKU:\\?/i, 'HKEY_USERS\\')
    .replace(/^HKEY_USERS\\?/i, 'HKEY_USERS\\')
    .replace(/^HKCC:\\?/i, 'HKEY_CURRENT_CONFIG\\')
    .replace(/^HKEY_CURRENT_CONFIG\\?/i, 'HKEY_CURRENT_CONFIG\\');
  return p.replace(/\\+$/, '');
}

export async function searchDeviceRegistryOrConfig(device: any, rootPath: string, query: string, maxResults = 60) {
  const qStr = String(query || '').trim();
  if (!qStr) return { matches: [] };
  const osType = String(device.os_type || 'windows').toLowerCase();
  const limit = Math.max(1, Math.min(200, Number(maxResults) || 60));

  if (osType === 'windows') {
    const normRoot = normalizeWinRegRootForPs(rootPath || 'HKLM\\SOFTWARE');
    const psDrive = normRoot
      .replace(/^HKEY_LOCAL_MACHINE\\?/i, 'HKLM:\\')
      .replace(/^HKEY_CURRENT_USER\\?/i, 'HKCU:\\')
      .replace(/^HKEY_CLASSES_ROOT\\?/i, 'HKCR:\\')
      .replace(/^HKEY_USERS\\?/i, 'HKU:\\')
      .replace(/^HKEY_CURRENT_CONFIG\\?/i, 'HKCC:\\');
    const ps = `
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
    Get-ChildItem -LiteralPath $cur -ErrorAction SilentlyContinue | ForEach-Object { $queue.Enqueue($_.PSPath -replace '^Microsoft\\.PowerShell\\.Core\\\\Registry::', '') }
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
    const psDrive = normalizeWinRegRootForPs(params.path)
      .replace(/^HKEY_LOCAL_MACHINE\\?/i, 'HKLM:\\')
      .replace(/^HKEY_CURRENT_USER\\?/i, 'HKCU:\\')
      .replace(/^HKEY_CLASSES_ROOT\\?/i, 'HKCR:\\')
      .replace(/^HKEY_USERS\\?/i, 'HKU:\\')
      .replace(/^HKEY_CURRENT_CONFIG\\?/i, 'HKCC:\\');
    const kind = String(params.type || 'REG_SZ').toUpperCase();
    const ps = `
$p = ${quotePowerShellLiteral(psDrive)}
$n = ${quotePowerShellLiteral(params.name)}
$raw = ${quotePowerShellLiteral(String(params.value ?? ''))}
$kind = ${quotePowerShellLiteral(kind)}
if (-not (Test-Path -LiteralPath $p)) { New-Item -Path $p -Force | Out-Null }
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
    const cmd = `defaults write ${quoteBashLiteral(domain)} ${quoteBashLiteral(params.name)} ${quoteBashLiteral(params.value)}`;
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
  const norm = normalizeWinRegRootForPs(rawPath);
  const parts = norm.split('\\').filter(Boolean);
  if (parts.length < 3) {
    return { success: false, error: 'Refusing to delete top-level registry hive or root branch' };
  }
  const psDrive = norm
    .replace(/^HKEY_LOCAL_MACHINE\\?/i, 'HKLM:\\')
    .replace(/^HKEY_CURRENT_USER\\?/i, 'HKCU:\\')
    .replace(/^HKEY_CLASSES_ROOT\\?/i, 'HKCR:\\')
    .replace(/^HKEY_USERS\\?/i, 'HKU:\\')
    .replace(/^HKEY_CURRENT_CONFIG\\?/i, 'HKCC:\\');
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

  if (osType === 'windows') {
    const args = String(body.arguments || '').trim();
    const triggerType = String(body.triggerType || 'daily').toLowerCase();
    const startTime = String(body.startTime || '03:00').trim();
    const runAsSys = body.runAsSystem !== false;
    const enabled = body.enabled !== false;
    const desc = String(body.description || 'Managed by Vitrine RMM').slice(0, 240);

    const ps = `
$act = New-ScheduledTaskAction -Execute ${quotePowerShellLiteral(command)}${args ? ` -Argument ${quotePowerShellLiteral(args)}` : ''}
$trigType = ${quotePowerShellLiteral(triggerType)}
$trig = switch ($trigType) {
  'startup' { New-ScheduledTaskTrigger -AtStartup }
  'logon' { New-ScheduledTaskTrigger -AtLogOn }
  'once' { New-ScheduledTaskTrigger -Once -At ${quotePowerShellLiteral(startTime)} }
  'weekly' { New-ScheduledTaskTrigger -Weekly -At ${quotePowerShellLiteral(startTime)} -DaysOfWeek ${String(body.daysOfWeek || 'Monday').replace(/[^a-zA-Z,]/g, '') || 'Monday'} }
  'interval' { New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes ${Math.max(5, Number(body.intervalMinutes || 60))}) }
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

  const slug = taskName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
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
    const intervalSec = Math.max(60, Number(body.intervalMinutes || 60) * 60);
    const plistXml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${escapeXmlText(`com.vitrine.task.${slug}`)}</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>${escapeXmlText(command)}</string></array>
  <key>StartInterval</key><integer>${intervalSec}</integer>
  <key>RunAtLoad</key><${body.triggerType === 'startup' ? 'true' : 'false'}/>
</dict></plist>`;
    const b64 = Buffer.from(plistXml, 'utf8').toString('base64');
    const cmd = `printf '%s' ${quoteBashLiteral(b64)} | base64 -D > ${quoteBashLiteral(plistPath)} && launchctl bootstrap system ${quoteBashLiteral(plistPath)} 2>/dev/null || launchctl load -w ${quoteBashLiteral(plistPath)}`;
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

export async function deleteDeviceScheduledTask(device: any, taskName: string) {
  const cleanName = String(taskName || '').trim();
  const osType = String(device.os_type || 'windows').toLowerCase();
  if (osType === 'windows') {
    const ps = `Unregister-ScheduledTask -TaskName ${quotePowerShellLiteral(cleanName)} -Confirm:$false -ErrorAction SilentlyContinue; & schtasks /Delete /TN ${quotePowerShellLiteral(cleanName)} /F 2>$null; Write-Output 'DELETED'`;
    const res = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 12_000 });
    return { success: res.live, output: res.output };
  }
  const slug = cleanName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
  if (!slug || /[/\\]/.test(cleanName) || cleanName.includes('..')) {
    return { success: false, error: 'Invalid scheduled task identifier' };
  }
  if (osType === 'macos') {
    const plistPath = `/Library/LaunchDaemons/com.vitrine.task.${slug}.plist`;
    const cmd = `launchctl unload -w ${quoteBashLiteral(plistPath)} 2>/dev/null || true; rm -f -- ${quoteBashLiteral(plistPath)}`;
    const res = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    return { success: res.live, output: res.output };
  }
  const exactSafe = /^[a-zA-Z0-9._-]+$/.test(cleanName) ? `/etc/cron.d/${cleanName}` : null;
  const targets = [quoteBashLiteral(`/etc/cron.d/vitrine-${slug}`)];
  if (exactSafe) targets.push(quoteBashLiteral(exactSafe));
  const res = await executeOnDevice(device.id, `rm -f -- ${targets.join(' ')}`, {
    shell: 'bash',
    timeoutMs: 10_000
  });
  return { success: res.live, output: res.output };
}

export async function getDeviceStartupItems(device: any): Promise<any[]> {
  const osType = String(device.os_type || 'windows').toLowerCase();
  if (osType === 'windows') {
    const ps = `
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
    const slug = cleanName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
    if (!slug) return { success: false, error: 'Invalid startup entry name' };
    const safeDisplayName = cleanName.replace(/[\r\n\0]/g, ' ');
    const safeExec = String(body.command || '').replace(/[\r\n\0]/g, ' ');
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

  const py = `python3 - <<'PY'
import grp, json, os, pwd, stat
p = ${JSON.stringify(filePath)}
st = os.stat(p)
mode = stat.S_IMODE(st.st_mode)
print('__VITRINE_JSON__')
print(json.dumps({
  'osType': '${osType}',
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
    const permLetter = /full/i.test(rights) ? 'F' : /modify/i.test(rights) ? 'M' : /write/i.test(rights) ? 'W' : 'RX';
    const icaclsArgs =
      mode === 'remove'
        ? `/remove ${quotePowerShellLiteral(identity)}`
        : `/grant ${quotePowerShellLiteral(`${identity}:${permLetter}`)}`;
    const res = await executeOnDevice(device.id, `& icacls.exe ${quotePowerShellLiteral(filePath)} ${icaclsArgs}`, {
      shell: 'powershell',
      timeoutMs: 12_000
    });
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
  if (cmds.length === 0) return { success: false, error: 'Provide valid modeOctal (e.g. 644) or owner' };
  const res = await executeOnDevice(device.id, cmds.join(' && '), { shell: 'bash', timeoutMs: 12_000 });
  return { success: res.live && res.exitCode === 0, output: res.output };
}

export function getChunkStagingDir(uploadId: string): string {
  const safe = String(uploadId || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const dir = path.join(DATA_DIR_PATH, 'file-staging', safe);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export async function pushFileBufferToDevice(device: any, destDir: string, fileName: string, buf: Buffer): Promise<{ success: boolean; remotePath: string; error?: string }> {
  const safeName = path.basename(fileName).replace(/[\r\n\0]/g, '_');
  const osType = String(device.os_type || 'windows').toLowerCase();
  const sep = osType === 'windows' ? '\\' : '/';
  const cleanDir = String(destDir || (osType === 'windows' ? 'C:\\Temp' : '/tmp')).replace(/[\\/]+$/, '') || (osType === 'windows' ? 'C:' : '');
  const remotePath = `${cleanDir}${sep}${safeName}`;
  const CHUNK = agentSocketHub.isConnected(device.id) ? (osType === 'windows' ? 512 * 1024 : 48 * 1024) : 24 * 1024;
  const tmpRemote = `${remotePath}.vitrine.part`;

  if (osType === 'windows') {
    await executeOnDevice(
      device.id,
      `Remove-Item -LiteralPath ${quotePowerShellLiteral(tmpRemote)} -Force -ErrorAction SilentlyContinue; New-Item -ItemType File -Path ${quotePowerShellLiteral(tmpRemote)} -Force | Out-Null`,
      { shell: 'powershell', timeoutMs: 12_000 }
    );
    for (let off = 0; off < buf.length; off += CHUNK) {
      const b64 = buf.subarray(off, Math.min(buf.length, off + CHUNK)).toString('base64');
      const ps = `$fs = [IO.File]::Open(${quotePowerShellLiteral(tmpRemote)}, [IO.FileMode]::Append); try { $b = [Convert]::FromBase64String('${b64}'); $fs.Write($b, 0, $b.Length) } finally { $fs.Close() }`;
      const r = await executeOnDevice(device.id, ps, { shell: 'powershell', timeoutMs: 15_000 });
      if (!r.live || r.exitCode !== 0) {
        return { success: false, remotePath, error: r.output || 'Chunk append failed' };
      }
    }
    const fin = await executeOnDevice(
      device.id,
      `Move-Item -LiteralPath ${quotePowerShellLiteral(tmpRemote)} -Destination ${quotePowerShellLiteral(remotePath)} -Force`,
      { shell: 'powershell', timeoutMs: 12_000 }
    );
    return { success: fin.live && fin.exitCode === 0, remotePath, error: fin.exitCode === 0 ? undefined : fin.output };
  }

  await executeOnDevice(device.id, `rm -f ${quoteBashLiteral(tmpRemote)} && : > ${quoteBashLiteral(tmpRemote)}`, {
    shell: 'bash',
    timeoutMs: 10_000
  });
  for (let off = 0; off < buf.length; off += CHUNK) {
    const b64 = buf.subarray(off, Math.min(buf.length, off + CHUNK)).toString('base64');
    const cmd = `printf '%s' ${quoteBashLiteral(b64)} | (base64 -d 2>/dev/null || base64 -D) >> ${quoteBashLiteral(tmpRemote)}`;
    const r = await executeOnDevice(device.id, cmd, { shell: 'bash', timeoutMs: 15_000 });
    if (!r.live || r.exitCode !== 0) {
      return { success: false, remotePath, error: r.output || 'Chunk append failed' };
    }
  }
  const fin = await executeOnDevice(device.id, `mv -f ${quoteBashLiteral(tmpRemote)} ${quoteBashLiteral(remotePath)}`, {
    shell: 'bash',
    timeoutMs: 12_000
  });
  return { success: fin.live && fin.exitCode === 0, remotePath, error: fin.exitCode === 0 ? undefined : fin.output };
}

export async function pullFileBufferFromDevice(device: any, remotePath: string): Promise<{ buffer?: Buffer; error?: string }> {
  const osType = String(device.os_type || 'windows').toLowerCase();
  const szRes =
    osType === 'windows'
      ? await executeOnDevice(
          device.id,
          `if (Test-Path -LiteralPath ${quotePowerShellLiteral(remotePath)}) { (Get-Item -LiteralPath ${quotePowerShellLiteral(remotePath)}).Length } else { Write-Output 'NOT_FOUND'; exit 1 }`,
          { shell: 'powershell', timeoutMs: 12_000 }
        )
      : await executeOnDevice(
          device.id,
          `python3 -c 'import os,sys; print(os.path.getsize(sys.argv[1]))' ${quoteBashLiteral(remotePath)}`,
          { shell: 'bash', timeoutMs: 12_000 }
        );

  if (!szRes.live || szRes.exitCode !== 0) {
    return { error: szRes.output || 'Remote file unreadable or not found' };
  }
  const totalBytes = parseInt(String(szRes.output || '').trim().split(/\s+/).pop() || '0', 10);
  if (!Number.isFinite(totalBytes) || totalBytes < 0 || totalBytes > 50 * 1024 * 1024) {
    return { error: `Invalid or oversized file (${totalBytes} bytes; max 50 MiB)` };
  }

  const SLICE = 2 * 1024 * 1024; // 2 MiB slice reads
  const parts: Buffer[] = [];
  for (let off = 0; off < totalBytes; off += SLICE) {
    const count = Math.min(SLICE, totalBytes - off);
    const cmd =
      osType === 'windows'
        ? `$fs = [IO.File]::OpenRead(${quotePowerShellLiteral(remotePath)}); try { $null = $fs.Seek(${off}, [IO.SeekOrigin]::Begin); $b = New-Object byte[] ${count}; $n = $fs.Read($b, 0, ${count}); [Convert]::ToBase64String($b, 0, $n) } finally { $fs.Close() }`
        : `python3 -c 'import base64,sys; f=open(sys.argv[1],"rb"); f.seek(${off}); sys.stdout.write(base64.b64encode(f.read(${count})).decode())' ${quoteBashLiteral(remotePath)}`;
    const r = await executeOnDevice(device.id, cmd, { shell: osType === 'windows' ? 'powershell' : 'bash', timeoutMs: 25_000 });
    if (!r.live || r.exitCode !== 0) {
      return { error: r.output || 'Failed reading file slice' };
    }
    const cleanB64 = String(r.output || '').replace(/[^A-Za-z0-9+/=]/g, '');
    parts.push(Buffer.from(cleanB64, 'base64'));
  }

  return { buffer: Buffer.concat(parts) };
}
