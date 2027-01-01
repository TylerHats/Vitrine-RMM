import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { Readable } from 'stream';
import { execFile, spawn } from 'child_process';
import { db } from '../../db/index.js';
import { decryptVaultSecret, encryptVaultSecret } from '../vault/index.js';
import { quotePowerShellLiteral, quoteBashLiteral } from './installerGenerator.js';
import { agentSocketHub } from './socketHub.js';
import { mergeHardwareDetailsJson, recordDeviceTelemetrySample } from '../telemetry/index.js';
import {
  extractSignalsFromHardwareDetails,
  inferDeviceRole,
  shouldAutoUpdateDeviceRole
} from '../../utils/deviceRole.js';
import { trimEndChars } from '../../utils/safeTrim.js';
import { normalizeMemoryModules } from '../../utils/hardwareNormalize.js';

export interface ProcessItem {
  pid: number;
  name: string;
  user: string;
  cpu: number;
  memoryMb: number;
  threads: number;
}

export interface ServiceItem {
  name: string;
  displayName: string;
  status: 'Running' | 'Stopped' | 'Paused';
  startType: 'Automatic' | 'Manual' | 'Disabled';
}

export interface RegistryEntry {
  path: string;
  name: string;
  type: 'REG_SZ' | 'REG_DWORD' | 'REG_BINARY' | 'REG_MULTI_SZ';
  value: string;
}

export interface ScheduledTaskItem {
  name: string;
  path: string;
  state: 'Ready' | 'Running' | 'Disabled';
  lastRunTime: string;
  nextRunTime: string;
  lastResult: string;
}

export interface FileItem {
  name: string;
  path: string;
  size: number;
  isDirectory: boolean;
  modified: string;
  permissions: string;
}

export interface EventLogItem {
  id: number;
  timeGenerated: string;
  source: string;
  eventId: number;
  level: 'Critical' | 'Error' | 'Warning' | 'Information';
  channel: string;
  message: string;
}

const SERVICE_NAME_REGEX = /^[a-zA-Z0-9._@-]{1,128}$/;
const SAFE_ACCOUNT_NAME_REGEX = /^[a-zA-Z0-9._-]{1,20}$/;

const PROTECTED_UNIX_PATHS = new Set([
  '/',
  '/bin',
  '/boot',
  '/dev',
  '/etc',
  '/home',
  '/lib',
  '/lib64',
  '/opt',
  '/proc',
  '/root',
  '/run',
  '/sbin',
  '/sys',
  '/usr',
  '/var',
  '/System',
  '/Library',
  '/Applications',
  '/Users'
]);

const PROTECTED_UNIX_PATHS_LOWER = new Set(Array.from(PROTECTED_UNIX_PATHS).map((p) => p.toLowerCase()));

const PROTECTED_WINDOWS_PATHS = new Set([
  'c:',
  'c:\\',
  'c:\\windows',
  'c:\\windows\\system32',
  'c:\\program files',
  'c:\\program files (x86)',
  'c:\\programdata',
  'c:\\users'
]);

function normalizeWindowsRegistryLiteralPath(regPath: string): string {
  let trimmed = String(regPath || '').trim().replace(/\0/g, '').replace(/\//g, '\\');
  trimmed = trimmed
    .replace(/^Microsoft\.PowerShell\.Core\\Registry::/i, '')
    .replace(/^Registry::/i, '')
    .replace(/^(HKLM|HKCU|HKU|HKCR|HKCC):(?=(\\|$))/i, '$1');
  if (/^HKLM(\\|$)/i.test(trimmed)) {
    return trimmed.replace(/^HKLM/i, 'Registry::HKEY_LOCAL_MACHINE');
  }
  if (/^HKEY_LOCAL_MACHINE(\\|$)/i.test(trimmed)) {
    return `Registry::${trimmed}`;
  }
  if (/^HKCU(\\|$)/i.test(trimmed)) {
    return trimmed.replace(/^HKCU/i, 'Registry::HKEY_CURRENT_USER');
  }
  if (/^HKEY_CURRENT_USER(\\|$)/i.test(trimmed)) {
    return `Registry::${trimmed}`;
  }
  if (/^HKU(\\|$)/i.test(trimmed)) {
    return trimmed.replace(/^HKU/i, 'Registry::HKEY_USERS');
  }
  if (/^HKEY_USERS(\\|$)/i.test(trimmed)) {
    return `Registry::${trimmed}`;
  }
  if (/^HKCR(\\|$)/i.test(trimmed)) {
    return trimmed.replace(/^HKCR/i, 'Registry::HKEY_CLASSES_ROOT');
  }
  if (/^HKEY_CLASSES_ROOT(\\|$)/i.test(trimmed)) {
    return `Registry::${trimmed}`;
  }
  if (/^HKCC(\\|$)/i.test(trimmed)) {
    return trimmed.replace(/^HKCC/i, 'Registry::HKEY_CURRENT_CONFIG');
  }
  if (/^HKEY_CURRENT_CONFIG(\\|$)/i.test(trimmed)) {
    return `Registry::${trimmed}`;
  }
  throw new Error('Registry path must begin with HKLM\\, HKCU\\, HKU\\, HKCR\\, or HKCC\\.');
}

export function normalizeRegistryCachePath(osType: string, regPath: string): string {
  const trimmed = String(regPath || '').trim().replace(/\0/g, '');
  if (osType === 'windows') {
    let p = trimmed
      .replace(/\//g, '\\')
      .replace(/^Microsoft\.PowerShell\.Core\\Registry::/i, '')
      .replace(/^Registry::/i, '')
      .replace(/\\+/g, '\\')
      .replace(/^(HKLM|HKCU|HKU|HKCR|HKCC):(?=(\\|$))/i, '$1');
    p = p.replace(/^HKEY_LOCAL_MACHINE(?=(\\|$))/i, 'HKLM');
    p = p.replace(/^HKEY_CURRENT_USER(?=(\\|$))/i, 'HKCU');
    p = p.replace(/^HKEY_USERS(?=(\\|$))/i, 'HKU');
    p = p.replace(/^HKEY_CLASSES_ROOT(?=(\\|$))/i, 'HKCR');
    p = p.replace(/^HKEY_CURRENT_CONFIG(?=(\\|$))/i, 'HKCC');
    p = trimEndChars(p, '\\');
    return p.toLowerCase();
  }
  const clean = trimEndChars(trimmed.replace(/\\+/g, '/'), '/');
  return clean || '/';
}

export function canonicalizeRemotePath(rawDir: string, osType: 'windows' | 'linux' | 'macos'): string {
  const trimmed = String(rawDir || '').trim().replace(/\0/g, '');
  if (osType === 'windows') {
    const winInput = !trimmed || trimmed === '/' ? 'C:\\' : trimmed.replace(/\//g, '\\');
    const normalized = path.win32.normalize(winInput);
    if (!/^[a-zA-Z]:\\/.test(normalized)) {
      throw new Error('Windows directory path must be an absolute drive path (e.g. C:\\Users).');
    }
    return normalized;
  }
  const posixInput = !trimmed || trimmed === 'C:\\' ? '/' : trimmed.replace(/\\/g, '/');
  const normalized = path.posix.normalize(posixInput);
  if (!normalized.startsWith('/')) {
    throw new Error('POSIX directory path must begin with /.');
  }
  return normalized;
}

class BoundedTtlCache<V> {
  private map = new Map<string, { value: V; expiresAt: number; bytes: number }>();
  private totalBytes = 0;
  constructor(
    private readonly maxEntries = 200,
    private readonly ttlMs = 15000,
    private readonly maxTotalBytes = Infinity,
    private readonly sizeEstimator?: (value: V) => number
  ) {}

  get(key: string): V | undefined {
    const entry = this.map.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.totalBytes = Math.max(0, this.totalBytes - entry.bytes);
      this.map.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: V, customTtlMs?: number): void {
    const entryBytes = this.sizeEstimator ? Math.max(0, this.sizeEstimator(value)) : 0;
    if (Number.isFinite(this.maxTotalBytes) && entryBytes > this.maxTotalBytes) {
      return;
    }
    const existing = this.map.get(key);
    if (existing) {
      this.totalBytes = Math.max(0, this.totalBytes - existing.bytes);
      this.map.delete(key);
    }
    while (
      (this.map.size >= this.maxEntries ||
        (Number.isFinite(this.maxTotalBytes) && this.totalBytes + entryBytes > this.maxTotalBytes)) &&
      this.map.size > 0
    ) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey === undefined) break;
      const old = this.map.get(oldestKey);
      if (old) this.totalBytes = Math.max(0, this.totalBytes - old.bytes);
      this.map.delete(oldestKey);
    }
    this.totalBytes += entryBytes;
    this.map.set(key, { value, expiresAt: Date.now() + (customTtlMs ?? this.ttlMs), bytes: entryBytes });
  }

  delete(key: string): void {
    const existing = this.map.get(key);
    if (existing) {
      this.totalBytes = Math.max(0, this.totalBytes - existing.bytes);
      this.map.delete(key);
    }
  }

  deleteByPrefix(prefix: string): void {
    for (const [k, v] of this.map.entries()) {
      if (k.startsWith(prefix)) {
        this.totalBytes = Math.max(0, this.totalBytes - v.bytes);
        this.map.delete(k);
      }
    }
  }
}

interface FederatedSocketEntry {
  serverId: string;
  serverUrl: string;
  ws: WebSocket | null;
  connected: boolean;
  allowSelfSigned: boolean;
  reconnectAttempts: number;
  reconnectTimer: ReturnType<typeof setTimeout> | null;
}

function extractDelimitedJson(raw: string): string {
  const clean = String(raw || '').trim();
  const eIdx = clean.lastIndexOf('__VJ_END__');
  const sIdx = eIdx > 0 ? clean.lastIndexOf('__VJ_START__', eIdx) : clean.indexOf('__VJ_START__');
  if (sIdx >= 0 && eIdx > sIdx) {
    return clean.slice(sIdx + 12, eIdx).trim();
  }
  const firstArr = clean.indexOf('[');
  const firstObj = clean.indexOf('{');
  let start = -1;
  let closeChar = '';
  if (firstArr >= 0 && (firstObj < 0 || firstArr < firstObj)) {
    start = firstArr;
    closeChar = ']';
  } else if (firstObj >= 0) {
    start = firstObj;
    closeChar = '}';
  }
  if (start >= 0) {
    const end = clean.lastIndexOf(closeChar);
    if (end > start) return clean.slice(start, end + 1);
  }
  return clean;
}


export function buildWindowsTelemetryScript(detailed: boolean): string {
  const psDetailed = detailed
    ? `
$mods = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | ForEach-Object { @{ slot = [string]$_.DeviceLocator; capacityGb = [Math]::Round(($_.Capacity / 1GB), 2); speedMhz = [int]$_.ConfiguredClockSpeed; manufacturer = ([string]$_.Manufacturer).Trim(); partNumber = ([string]$_.PartNumber).Trim() } })
$disks = @()
try {
  $disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
    @{
      name = "PhysicalDrive$($_.DeviceId)"
      model = [string]$_.FriendlyName
      manufacturer = ([string]$_.Manufacturer).Trim()
      serialNumber = ([string]$_.SerialNumber).Trim()
      firmwareVersion = ([string]$_.FirmwareVersion).Trim()
      sizeGb = if ($_.Size) { [Math]::Round(([double]$_.Size / 1GB), 1) } else { 0 }
      interfaceType = [string]$_.BusType
      busType = [string]$_.BusType
      mediaType = [string]$_.MediaType
      status = [string]$_.HealthStatus
      operationalStatus = (@($_.OperationalStatus) -join ', ')
    }
  })
} catch {}
if ($disks.Count -eq 0) {
  $disks = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object {
    @{
      name = [string]$_.DeviceID
      model = [string]$_.Model
      manufacturer = ([string]$_.Manufacturer).Trim()
      serialNumber = ([string]$_.SerialNumber).Trim()
      firmwareVersion = ([string]$_.FirmwareRevision).Trim()
      sizeGb = [Math]::Round(($_.Size / 1GB), 1)
      interfaceType = [string]$_.InterfaceType
      busType = [string]$_.InterfaceType
      mediaType = [string]$_.MediaType
      status = [string]$_.Status
    }
  })
}
$gpus = @()
$regGpuVram = @{}
try {
  Get-ChildItem 'HKLM:\\SYSTEM\\ControlSet001\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\\d{4}$' } | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p -and $p.DriverDesc) {
      $rawMem = if ($p.'HardwareInformation.qwMemorySize' -ne $null) { $p.'HardwareInformation.qwMemorySize' } else { $p.'HardwareInformation.MemorySize' }
      if ($rawMem -ne $null) {
        $memBytes = $null
        if ($rawMem -is [byte[]]) {
          if ($rawMem.Length -ge 8) { $memBytes = [double][BitConverter]::ToUInt64($rawMem, 0) }
          elseif ($rawMem.Length -ge 4) { $memBytes = [double][BitConverter]::ToUInt32($rawMem, 0) }
        } else {
          try { $memBytes = [double]$rawMem } catch {}
        }
        if ($memBytes -ne $null -and $memBytes -gt 0) {
          $mb = [Math]::Round($memBytes / 1MB, 0)
          if ($mb -gt 0) { $regGpuVram[[string]$p.DriverDesc] = $mb }
        }
      }
    }
  }
} catch {}
$gpuUsageTotal = $null
$gpuDedUsedMb = $null
$gpuSharedUsedMb = $null
try {
  $engRows = @(Get-CimInstance -ClassName Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -Property UtilizationPercentage -Filter 'UtilizationPercentage > 0' -OperationTimeoutSec 3 -ErrorAction SilentlyContinue)
  if ($engRows.Count -gt 0) {
    $sumUtil = ($engRows | Measure-Object -Property UtilizationPercentage -Sum).Sum
    $gpuUsageTotal = [Math]::Min(100, [Math]::Max(0, [Math]::Round([double]$sumUtil, 1)))
  }
} catch {}
try {
  $memRows = @(Get-CimInstance -ClassName Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory -Property DedicatedUsage,SharedUsage -OperationTimeoutSec 3 -ErrorAction SilentlyContinue)
  if ($memRows.Count -gt 0) {
    $gpuDedUsedMb = [Math]::Round([double](($memRows | Measure-Object -Property DedicatedUsage -Sum).Sum) / 1MB, 0)
    $gpuSharedUsedMb = [Math]::Round([double](($memRows | Measure-Object -Property SharedUsage -Sum).Sum) / 1MB, 0)
  }
} catch {}
$nvSmiList = @()
try {
  $nvExe = $null
  foreach ($c in @('nvidia-smi', 'C:\\Windows\\System32\\nvidia-smi.exe', 'C:\\Program Files\\NVIDIA Corporation\\NVSMI\\nvidia-smi.exe')) {
    if ($c -eq 'nvidia-smi') {
      $cmd = Get-Command nvidia-smi -ErrorAction SilentlyContinue
      if ($cmd) { $nvExe = $cmd.Source; break }
    } elseif (Test-Path $c) { $nvExe = $c; break }
  }
  if ($nvExe) {
    $nvOut = & $nvExe --query-gpu=name,driver_version,memory.total,memory.used,utilization.gpu,temperature.gpu --format=csv,noheader,nounits 2>$null
    foreach ($ln in @($nvOut)) {
      $parts = [string]$ln -split ','
      if ($parts.Count -ge 6) {
        $vTot = 0; $vUsed = 0; $uPct = 0.0; $tempC = 0.0
        $inv = [System.Globalization.CultureInfo]::InvariantCulture
        [void][int]::TryParse($parts[2].Trim(), [System.Globalization.NumberStyles]::Integer, $inv, [ref]$vTot)
        [void][int]::TryParse($parts[3].Trim(), [System.Globalization.NumberStyles]::Integer, $inv, [ref]$vUsed)
        $hasU = [double]::TryParse($parts[4].Trim(), [System.Globalization.NumberStyles]::Float, $inv, [ref]$uPct)
        $hasT = [double]::TryParse($parts[5].Trim(), [System.Globalization.NumberStyles]::Float, $inv, [ref]$tempC)
        $nvObj = @{ name = $parts[0].Trim(); driverVersion = $parts[1].Trim(); vramMb = $vTot; vramUsedMb = $vUsed }
        if ($hasU) { $nvObj.usagePct = $uPct }
        if ($hasT) { $nvObj.temperatureC = $tempC }
        $nvSmiList += $nvObj
      }
    }
  }
} catch {}
$vcList = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)
$physVcList = @($vcList | Where-Object { ([string]$_.Name).ToLower() -notmatch 'microsoft basic|parsec|indirect|virtual|citrix|mirror|remote display|rdpidd|vmware|vbox' })
$gpus = @($vcList | ForEach-Object {
  $gName = [string]$_.Name
  $gLow = $gName.ToLower()
  $isVirtual = $gLow -match 'microsoft basic|parsec|indirect|virtual|citrix|mirror|remote display|rdpidd|vmware|vbox'
  $vendor = if ($gLow -match 'nvidia|geforce|quadro|rtx|gtx') { 'nvidia' } elseif ($gLow -match 'amd|radeon|ati') { 'amd' } elseif ($gLow -match 'intel|arc|iris|uhd') { 'intel' } else { 'other' }
  $vramMb = if ($regGpuVram.ContainsKey($gName)) { $regGpuVram[$gName] } elseif ($_.AdapterRAM) { [Math]::Round([double]$_.AdapterRAM / 1MB, 0) } else { $null }
  $entry = @{ name = $gName; vendor = $vendor; vramMb = $vramMb; driverVersion = [string]$_.DriverVersion; status = [string]$_.Status }
  $nvMatch = $nvSmiList | Where-Object { $gLow.Contains($_.name.ToLower()) -or $_.name.ToLower().Contains($gLow) } | Select-Object -First 1
  if ($nvMatch) {
    if ($nvMatch.vramMb -gt 0) { $entry.vramMb = $nvMatch.vramMb }
    $entry.vramUsedMb = $nvMatch.vramUsedMb
    if ($nvMatch.usagePct -ne $null) { $entry.usagePct = $nvMatch.usagePct }
    if ($nvMatch.temperatureC -ne $null) { $entry.temperatureC = $nvMatch.temperatureC }
    if ($nvMatch.driverVersion) { $entry.driverVersion = $nvMatch.driverVersion }
  } elseif ($vcList.Count -eq 1 -or ($physVcList.Count -eq 1 -and -not $isVirtual)) {
    if ($gpuUsageTotal -ne $null) { $entry.usagePct = $gpuUsageTotal }
    if ($gpuDedUsedMb -ne $null -and $gpuDedUsedMb -gt 0) { $entry.vramUsedMb = $gpuDedUsedMb }
    if ($gpuSharedUsedMb -ne $null -and $gpuSharedUsedMb -gt 0) { $entry.sharedVramUsedMb = $gpuSharedUsedMb }
  }
  $entry
})
$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1
$enc = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue | Select-Object -First 1
$chassis = if ($enc -and $enc.ChassisTypes) { [int]$enc.ChassisTypes[0] } else { 0 }
$hasBat = (@(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue).Count -gt 0)
$osProd = if ($os) { switch ([int]$os.ProductType) { 2 { 'domain_controller' } 3 { 'server' } default { 'workstation' } } } else { 'workstation' }
$isHvHost = ($osProd -eq 'server' -and (Get-Service -Name vmms -ErrorAction SilentlyContinue) -ne $null)
$cpuObj = $cpuList | Select-Object -First 1
$nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue | ForEach-Object { @{ name = [string]$_.Description; mac = [string]$_.MACAddress; ipv4 = if ($_.IPAddress) { [string]$_.IPAddress[0] } else { $null } } })
$biosDateStr = ''
try {
  if ($bios -and $bios.ReleaseDate -is [datetime]) { $biosDateStr = $bios.ReleaseDate.ToString('yyyy-MM-dd') }
  elseif ($bios -and $bios.ReleaseDate) { $biosDateStr = ([string]$bios.ReleaseDate).Substring(0, [Math]::Min(10, ([string]$bios.ReleaseDate).Length)) }
} catch {}
$hw = @{
  system = @{
    manufacturer = [string]$cs.Manufacturer; model = [string]$cs.Model; serialNumber = [string]$bios.SerialNumber;
    motherboardVendor = [string]$bb.Manufacturer; motherboardName = [string]$bb.Product; motherboardSerial = [string]$bb.SerialNumber;
    biosVendor = [string]$bios.Manufacturer; biosVersion = [string]$bios.SMBIOSBIOSVersion; biosDate = $biosDateStr;
    chassisType = $chassis; hasBattery = $hasBat; osProductType = $osProd; isHypervisorHost = $isHvHost
  };
  cpu = @{ model = [string]$cpuObj.Name; physicalCores = [int]$cpuObj.NumberOfCores; logicalCores = [int]$cpuObj.NumberOfLogicalProcessors; maxClockMhz = [int]$cpuObj.MaxClockSpeed };
  memory = @{ totalGb = $ramTotalGb; modules = $mods };
  storage = @{ physicalDisks = $disks; volumes = $vols };
  gpus = $gpus;
  networkAdapters = $nics
}
`
    : `$hw = @{ storage = @{ volumes = $vols } }`;
  return `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$os = Get-CimInstance Win32_OperatingSystem
$cpuList = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue)
$cpuLoad = [double](($cpuList | Measure-Object -Property LoadPercentage -Average).Average)
$ramTotalGb = if ($os -and $os.TotalVisibleMemorySize -gt 0) { [Math]::Round($os.TotalVisibleMemorySize / 1048576, 2) } else { 0 }
$ramUsedGb = if ($os -and $os.TotalVisibleMemorySize -gt 0) { [Math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1048576, 2) } else { 0 }
$blMap = @{}
try {
  Get-BitLockerVolume -ErrorAction SilentlyContinue | ForEach-Object {
    $mp = ([string]$_.MountPoint).Trim().TrimEnd('\\').ToUpper()
    if (-not $mp) { return }
    $vs = [string]$_.VolumeStatus
    $ps = [string]$_.ProtectionStatus
    $pct = if ($_.EncryptionPercentage -ne $null) { [int]$_.EncryptionPercentage } else { $null }
    $hasRk = [bool]($_.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | Select-Object -First 1)
    $st = if ($ps -eq 'On') { 'Encrypted' } elseif ($vs -match 'EncryptionInProgress') { 'Encrypting' } elseif ($vs -match 'DecryptionInProgress') { 'Decrypting' } elseif ($pct -gt 0 -and $ps -eq 'Off') { 'Encrypted (Suspended)' } else { 'Not Encrypted' }
    $blMap[$mp] = @{ bitlockerStatus = $st; protectionStatus = if ($ps) { $ps } else { 'Unknown' }; encryptionPercentage = $pct; hasRecoveryKey = $hasRk }
  }
} catch {}
$vols = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Where-Object { $_.Size -gt 0 } | ForEach-Object {
  $mp = ([string]$_.DeviceID).Trim().ToUpper()
  $bl = if ($blMap.ContainsKey($mp)) { $blMap[$mp] } else { $null }
  @{
    mount = [string]$_.DeviceID
    label = [string]$_.VolumeName
    filesystem = [string]$_.FileSystem
    totalGb = [Math]::Round($_.Size / 1GB, 2)
    freeGb = [Math]::Round($_.FreeSpace / 1GB, 2)
    usedPct = [Math]::Round((($_.Size - $_.FreeSpace) / $_.Size) * 100, 1)
    bitlockerStatus = if ($bl) { $bl.bitlockerStatus } else { 'Unknown' }
    protectionStatus = if ($bl) { $bl.protectionStatus } else { 'Unknown' }
    encryptionPercentage = if ($bl) { $bl.encryptionPercentage } else { $null }
    hasRecoveryKey = if ($bl) { $bl.hasRecoveryKey } else { $false }
  }
})
$diskTotalGb = [Math]::Round((($vols | Measure-Object -Property totalGb -Sum).Sum), 2)
$diskFreeGb = [Math]::Round((($vols | Measure-Object -Property freeGb -Sum).Sum), 2)
$uptimeSec = if ($os -and $os.LastBootUpTime) { [int][Math]::Max(0, ((Get-Date) - $os.LastBootUpTime).TotalSeconds) } else { 0 }
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue | Select-Object -First 1
$loggedUser = [string]$cs.UserName
$rxMbps = 0.0; $txMbps = 0.0
try {
  $n1 = Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 1000
  $n2 = Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface -ErrorAction SilentlyContinue
  $rx1 = ($n1 | Measure-Object -Property BytesReceivedPersec -Sum).Sum; $tx1 = ($n1 | Measure-Object -Property BytesSentPersec -Sum).Sum
  $rx2 = ($n2 | Measure-Object -Property BytesReceivedPersec -Sum).Sum; $tx2 = ($n2 | Measure-Object -Property BytesSentPersec -Sum).Sum
  $rxMbps = [Math]::Round(([Math]::Max(0, $rx2 - $rx1) * 8) / 1000000.0, 3)
  $txMbps = [Math]::Round(([Math]::Max(0, $tx2 - $tx1) * 8) / 1000000.0, 3)
} catch {}
${psDetailed}
$out = @{ cpuUsage = $cpuLoad; ramUsedGb = $ramUsedGb; ramTotalGb = $ramTotalGb; diskFreeGb = $diskFreeGb; diskTotalGb = $diskTotalGb; netRxMbps = $rxMbps; netTxMbps = $txMbps; uptimeSeconds = $uptimeSec; loggedInUser = $loggedUser; hardwareDetails = $hw } | ConvertTo-Json -Depth 6 -Compress
Write-Output ("__VJ_START__" + $out + "__VJ_END__")
`.trim();
}

export class DeviceExecutor {
  private liveTelemetryInFlight = new Map<string, Promise<{ sampled: boolean; sample?: any; reason?: string }>>();
  private toolErrorsByDevice = new Map<string, string | null>();
  public lastToolError: string | null = null;

  public getToolError(deviceId?: string): string | null {
    if (deviceId) {
      return this.toolErrorsByDevice.get(deviceId) ?? null;
    }
    return this.lastToolError;
  }

  private setToolError(deviceId: string, err: string | null): void {
    this.lastToolError = err;
    if (this.toolErrorsByDevice.size > 1024) {
      this.toolErrorsByDevice.clear();
    }
    this.toolErrorsByDevice.set(deviceId, err);
  }

  private attachToolError<T extends object>(value: T, deviceId: string): T & { toolError?: string | null } {
    const err = this.toolErrorsByDevice.get(deviceId) ?? null;
    try {
      Object.defineProperty(value, 'toolError', {
        value: err,
        enumerable: false,
        configurable: true,
        writable: true
      });
    } catch {}
    return value as T & { toolError?: string | null };
  }

  // Bounded TTL caches storing ONLY real endpoint query responses
  private processCache = new BoundedTtlCache<ProcessItem[]>(150, 10000);
  private serviceCache = new BoundedTtlCache<ServiceItem[]>(150, 15000);
  private registryCache = new BoundedTtlCache<{ subkeys: string[]; values: RegistryEntry[] }>(200, 20000);
  private taskCache = new BoundedTtlCache<ScheduledTaskItem[]>(150, 20000);
  private fileCache = new BoundedTtlCache<FileItem[]>(250, 12000);
  private fileContentCache = new BoundedTtlCache<Buffer>(32, 120000, 32 * 1024 * 1024, (buf) => buf.length);

  public invalidateFileCache(deviceId: string): void {
    this.fileCache.deleteByPrefix(`${deviceId}::`);
    this.fileContentCache.deleteByPrefix(`${deviceId}::`);
  }

  public invalidateProcessCache(deviceId: string): void {
    this.processCache.delete(deviceId);
  }

  public invalidateServiceCache(deviceId: string): void {
    this.serviceCache.delete(deviceId);
  }

  public invalidateRegistryCache(deviceId: string, regPath?: string): void {
    if (regPath && String(regPath).trim()) {
      const osType = this.getDeviceOs(deviceId);
      const norm = normalizeRegistryCachePath(osType, regPath);
      this.registryCache.delete(`${deviceId}::${norm}`);
      const sep = osType === 'windows' ? '\\' : '/';
      this.registryCache.deleteByPrefix(`${deviceId}::${norm}${sep}`);
    } else {
      this.registryCache.deleteByPrefix(`${deviceId}::`);
    }
  }

  public invalidateTaskCache(deviceId: string): void {
    this.taskCache.delete(deviceId);
  }

  public getDeviceOs(deviceId: string): 'windows' | 'linux' | 'macos' {
    try {
      const row = db.prepare('SELECT os_type FROM devices WHERE id = ?').get(deviceId) as { os_type?: string } | undefined;
      if (row?.os_type === 'linux' || row?.os_type === 'macos' || row?.os_type === 'windows') {
        return row.os_type;
      }
    } catch {}
    if (deviceId.includes('mac')) return 'macos';
    if (deviceId.includes('lin')) return 'linux';
    return 'windows';
  }

  private isLocalEnrolledHost(dev: any): boolean {
    if (process.env.VITRINE_ALLOW_LOCAL_SELF_EXEC !== 'true') return false;
    if (!dev || !dev.id || !dev.agent_auth_token) return false;
    const identityPath = '/opt/vitrineagent/agent-identity.json';
    try {
      if (!fs.existsSync(identityPath)) return false;
      const st = fs.lstatSync(identityPath);
      if (st.isSymbolicLink() || !st.isFile()) return false;
      const ident = JSON.parse(fs.readFileSync(identityPath, 'utf8')) as {
        deviceId?: unknown;
        agentAuthToken?: unknown;
        agentToken?: unknown;
      };
      if (!ident || typeof ident.deviceId !== 'string' || ident.deviceId !== String(dev.id)) {
        return false;
      }
      const diskToken =
        typeof ident.agentAuthToken === 'string' && ident.agentAuthToken.length > 0
          ? ident.agentAuthToken
          : typeof ident.agentToken === 'string' && ident.agentToken.length > 0
            ? ident.agentToken
            : '';
      const dbToken = decryptVaultSecret(String(dev.agent_auth_token));
      if (!diskToken || !dbToken) return false;
      const diskBuf = Buffer.from(diskToken, 'utf8');
      const dbBuf = Buffer.from(dbToken, 'utf8');
      if (diskBuf.length !== dbBuf.length) return false;
      return crypto.timingSafeEqual(diskBuf, dbBuf);
    } catch {
      return false;
    }
  }

  private execLocalBash(command: string, envVars?: Record<string, string>, timeoutMs = 8000): Promise<{ exitCode: number; output: string }> {
    const cleanEnv: Record<string, string> = {};
    for (const key of ['PATH', 'HOME', 'LANG', 'TERM', 'LC_ALL', 'USER', 'LOGNAME']) {
      if (typeof process.env[key] === 'string') {
        cleanEnv[key] = process.env[key] as string;
      }
    }
    if (!cleanEnv.PATH) {
      cleanEnv.PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
    }
    if (envVars) {
      for (const [k, v] of Object.entries(envVars)) {
        if (/^VITRINE_PARAM_[A-Z0-9_]{1,64}$/.test(k) && v !== undefined && v !== null) {
          cleanEnv[k] = String(v);
        }
      }
    }
    return new Promise((resolve) => {
      const MAX_BYTES = 2 * 1024 * 1024;
      let stdoutBuf = '';
      let stderrBuf = '';
      let settled = false;
      let timedOut = false;

      const child = spawn('/bin/bash', ['--noprofile', '--norc', '-s'], {
        env: cleanEnv,
        stdio: ['pipe', 'pipe', 'pipe']
      });

      const timer = setTimeout(() => {
        timedOut = true;
        try {
          child.kill('SIGKILL');
        } catch {}
      }, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();

      const finish = (exitCode: number, fallbackMsg?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const combined = `${stdoutBuf}${stderrBuf ? (stdoutBuf ? '\n' : '') + stderrBuf : ''}`.trimEnd();
        resolve({ exitCode, output: combined || fallbackMsg || '' });
      };

      child.stdout.on('data', (chunk: Buffer) => {
        if (stdoutBuf.length < MAX_BYTES) {
          stdoutBuf += chunk.toString('utf8').slice(0, MAX_BYTES - stdoutBuf.length);
        }
      });
      child.stderr.on('data', (chunk: Buffer) => {
        if (stderrBuf.length < MAX_BYTES) {
          stderrBuf += chunk.toString('utf8').slice(0, MAX_BYTES - stderrBuf.length);
        }
      });
      child.on('error', (err) => finish(1, err.message));
      child.on('close', (code) => {
        if (timedOut) {
          finish(124, `Command timed out after ${timeoutMs}ms`);
        } else {
          finish(typeof code === 'number' ? code : 1);
        }
      });
      child.stdin.on('error', () => {});
      child.stdin.end(command, 'utf8');
    });
  }

  public async executeCommandOnNode(
    deviceId: string,
    command: string,
    options?: {
      runAs?: 'system' | 'user';
      shell?: string;
      timeoutMs?: number;
      env?: Record<string, string>;
      executionId?: string;
      noQueue?: boolean;
    }
  ): Promise<{
    live: boolean;
    exitCode: number;
    output: string;
    queued?: boolean;
    taskId?: string;
    timedOut?: boolean;
    interrupted?: boolean;
    stdout?: string;
    stderr?: string;
  }> {
    const dev = db
      .prepare(
        'SELECT id, tenant_id, mesh_node_id, hostname, os_type, os_version, ip_address, status, lifecycle_state, agent_auth_token, last_seen FROM devices WHERE id = ?'
      )
      .get(deviceId) as any;

    if (!dev) {
      return {
        live: false,
        exitCode: 1,
        output: `Error: Target device '${deviceId}' does not exist in inventory.`
      };
    }

    if (dev.lifecycle_state === 'archived') {
      return {
        live: false,
        exitCode: 1,
        output: `Error: Endpoint '${dev.hostname}' is archived — live execution is disabled.`
      };
    }

    if (dev.status !== 'online' && dev.status !== 'isolated') {
      return {
        live: false,
        exitCode: 1,
        output: `Endpoint '${dev.hostname}' is currently ${dev.status || 'offline'} — command cannot be delivered until the agent tunnel reconnects.`
      };
    }

    const osType: 'windows' | 'linux' | 'macos' =
      dev.os_type === 'linux' || dev.os_type === 'macos' ? dev.os_type : 'windows';
    const runAs = options?.runAs === 'user' ? 'user' : 'system';
    const rawShell = String(options?.shell || '').toLowerCase();
    const isBatch = rawShell === 'batch' || rawShell === 'bat' || rawShell === 'cmd';
    if (isBatch && osType !== 'windows') {
      return {
        live: true,
        exitCode: 1,
        output: `Batch (.bat/.cmd) scripts are only supported on Windows endpoints (target OS: ${osType}).`
      };
    }
    const shell =
      isBatch
        ? 'batch'
        : rawShell || (osType === 'macos' ? 'zsh' : osType === 'linux' ? 'bash' : 'powershell');
    const timeoutMs = options?.timeoutMs || 12000;

    // Handle Python scripts cleanly across Windows (PowerShell host) and Linux/macOS (bash/zsh host)
    let execCommand = command;
    if (shell === 'python') {
      if (osType === 'windows') {
        const pyB64 = Buffer.from(command, 'utf8').toString('base64');
        execCommand = [
          `$__vPyTmp = Join-Path $env:TEMP ('vitrine-py-' + [guid]::NewGuid().ToString('N') + '.py')`,
          `[IO.File]::WriteAllBytes($__vPyTmp, [Convert]::FromBase64String('${pyB64}'))`,
          `try { if (Get-Command python -ErrorAction SilentlyContinue) { & python $__vPyTmp } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { & python3 $__vPyTmp } elseif (Get-Command py -ErrorAction SilentlyContinue) { & py -3 $__vPyTmp } else { throw 'Python interpreter not found on endpoint' } } finally { Remove-Item -LiteralPath $__vPyTmp -Force -ErrorAction SilentlyContinue }`
        ].join('; ');
      } else {
        const pyDelim = `VITRINE_PY_${crypto.randomBytes(4).toString('hex')}`;
        execCommand = `__VPY=$(command -v python3 || command -v python || true)\n[ -n "$__VPY" ] || { echo "Python interpreter not found on endpoint" >&2; exit 127; }\n"$__VPY" - <<'${pyDelim}'\n${command}\n${pyDelim}`;
      }
    }

    // Build shell-appropriate environment variable assignments (zero code interpolation!)
    const filteredEnv: Record<string, string> = {};
    if (options?.env && Object.keys(options.env).length > 0) {
      const validEnvEntries = Object.entries(options.env).filter(
        ([k, v]) => /^(VITRINE_PARAM_[A-Z0-9_]{1,64}|VITRINE_ELEV_(USER|PASS))$/.test(k) && v !== undefined && v !== null
      );
      for (const [k, v] of validEnvEntries) {
        filteredEnv[k] = String(v);
      }
      if (validEnvEntries.length > 0) {
        if (osType === 'windows' && shell === 'batch') {
          for (const [k, v] of validEnvEntries) {
            const safeVal = String(v).replace(/[\r\n\0"&|<>^]/g, '');
          }
        } else if (osType === 'windows') {
          void validEnvEntries;
        } else {
          void validEnvEntries;
        }
      }
    }

    // 1. Primary Native Transport: Persistent Vitrine Agent WebSocket Hub (WSS direct RPC without MeshCentral dependency)
    const transportShell = shell === 'python' ? (osType === 'windows' ? 'powershell' : 'bash') : shell;
    if (agentSocketHub.isConnected(dev.id)) {
      const hasFilteredEnv = Object.keys(filteredEnv).length > 0;
      const wsRes = await agentSocketHub.executeRpcCommand(dev.id, {
        command: execCommand,
        shell: transportShell,
        runAs,
        timeoutMs,
        ...(hasFilteredEnv ? { env: filteredEnv } : {})
      });
      if (wsRes !== null) {
        return wsRes;
      }
    }

    // 2. Enrolled Local Host Companion Fast-Path (executes directly on local Linux host when strictly enabled & verified)
    if (os.platform() === 'linux' && osType === 'linux' && this.isLocalEnrolledHost(dev)) {
      const localRes = await this.execLocalBash(execCommand, options?.env, timeoutMs);
      return {
        live: true,
        exitCode: localRes.exitCode,
        output: localRes.output
      };
    }

    // 3. Enrolled Remote Vitrine Companion Agent Queue (`agent_tasks`)
    if (dev.agent_auth_token && !options?.noQueue) {
      const taskId = `task-cmd-${crypto.randomUUID()}`;
      const encryptedEnv: Record<string, string> = {};
      if (options?.env) {
        for (const [k, v] of Object.entries(options.env)) {
          if (v !== undefined && v !== null) {
            encryptedEnv[k] = encryptVaultSecret(String(v));
          }
        }
      }
      const taskPayloadJson = JSON.stringify({
        executionId: options?.executionId || undefined,
        language: shell,
        shell,
        code: command,
        env: {},
        ...(Object.keys(encryptedEnv).length > 0 ? { encryptedEnv } : {}),
        runAs,
        timeoutSec: Math.ceil(timeoutMs / 1000)
      });
      db.prepare(`
        INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
        VALUES (?, ?, ?, 'script', ?, 'queued')
      `).run(
        taskId,
        dev.id,
        dev.tenant_id || null,
        taskPayloadJson
      );
      agentSocketHub.dispatchTaskIfConnected(dev.id, {
        id: taskId,
        task_type: 'script',
        payload_json: taskPayloadJson
      });

      // Poll briefly in case Companion checks in during interactive window
      const deadline = Date.now() + Math.min(timeoutMs, 500);
      while (Date.now() < deadline) {
        const row = db
          .prepare('SELECT status, exit_code, stdout, stderr, result_json FROM agent_tasks WHERE id = ?')
          .get(taskId) as any;
        if (row && (row.status === 'completed' || row.status === 'failed')) {
          let stdoutText = String(row.stdout || '');
          let stderrText = String(row.stderr || '');
          let fallbackExit: number | undefined;
          if (!stdoutText && !stderrText && row.result_json) {
            try {
              const parsed = JSON.parse(String(row.result_json));
              stdoutText = String(parsed?.stdout ?? parsed?.output ?? '');
              stderrText = String(parsed?.stderr ?? '');
              if (typeof parsed?.exitCode === 'number') {
                fallbackExit = parsed.exitCode;
              }
            } catch {}
          }
          const combined = `${stdoutText}${stderrText ? (stdoutText ? '\n' : '') + stderrText : ''}`.trim();
          return {
            live: true,
            taskId,
            exitCode: Number(row.exit_code ?? fallbackExit ?? (row.status === 'completed' ? 0 : 1)),
            output: combined
          };
        }
        await new Promise((r) => setTimeout(r, 125));
      }

      return {
        live: false,
        queued: true,
        taskId,
        exitCode: -1,
        output: `${dev.hostname} has no live connection right now. The command was queued and will run the next time the agent checks in.`
      };
    }

    return {
      live: false,
      exitCode: 1,
      output: `[Tunnel Unavailable] ${dev.hostname} is offline or reconnecting, so the command could not be run. Try again once the device is back online.`
    };
  }

  public async sampleLiveTelemetry(
    deviceId: string,
    options?: { includeDetailedHardware?: boolean; forceHistoryInsert?: boolean }
  ): Promise<{ sampled: boolean; sample?: any; reason?: string }> {
    const dedupeKey = `${deviceId}:${options?.includeDetailedHardware ? 'full' : 'quick'}`;
    const existingFlight = this.liveTelemetryInFlight.get(dedupeKey);
    if (existingFlight) {
      return await existingFlight;
    }

    const work = (async (): Promise<{ sampled: boolean; sample?: any; reason?: string }> => {
      const dev = db
        .prepare('SELECT id, mesh_node_id, os_type, status, lifecycle_state FROM devices WHERE id = ?')
        .get(deviceId) as any;
      if (!dev) return { sampled: false, reason: 'Device not found' };
      if ((dev.lifecycle_state || 'active') !== 'active') return { sampled: false, reason: 'Device archived' };
      if (dev.status !== 'online' && dev.status !== 'isolated') {
        return { sampled: false, reason: `Device is ${dev.status || 'offline'}` };
      }
      if (!agentSocketHub.isConnected(deviceId)) {
        return { sampled: false, reason: 'Endpoint agent WebSocket is not connected' };
      }

      const osType = dev.os_type === 'macos' ? 'macos' : dev.os_type === 'linux' ? 'linux' : 'windows';
      const detailed = Boolean(options?.includeDetailedHardware);
      let script = '';

      if (osType === 'windows') {
        script = buildWindowsTelemetryScript(detailed);
      } else if (osType === 'linux') {
        const pyScript = `
import json, os, re, subprocess, time
def read_cpu():
    try:
        with open('/proc/stat') as f:
            cols = [int(x) for x in f.readline().split()[1:]]
        idle = cols[3] + (cols[4] if len(cols) > 4 else 0)
        return idle, sum(cols)
    except Exception:
        return None
def read_net():
    rx = tx = 0
    try:
        with open('/proc/net/dev') as f:
            for ln in f.readlines()[2:]:
                if ':' not in ln: continue
                iface, rest = ln.split(':', 1)
                if iface.strip() == 'lo': continue
                c = rest.split()
                if len(c) >= 9:
                    rx += int(c[0]); tx += int(c[8])
    except Exception:
        pass
    return rx, tx
c1 = read_cpu(); n1 = read_net()
time.sleep(1.0)
c2 = read_cpu(); n2 = read_net()
cpu = 0.0
if c1 and c2 and c2[1] > c1[1]:
    cpu = round((1.0 - (c2[0] - c1[0]) / float(c2[1] - c1[1])) * 100.0, 1)
else:
    try:
        cpu = round(min(100.0, (os.getloadavg()[0] / max(1, os.cpu_count() or 1)) * 100.0), 1)
    except Exception:
        pass
rx_mbps = round(max(0, n2[0] - n1[0]) * 8 / 1000000.0, 3)
tx_mbps = round(max(0, n2[1] - n1[1]) * 8 / 1000000.0, 3)
mem = {}
try:
    with open('/proc/meminfo') as f:
        for ln in f:
            if ':' in ln:
                k, v = ln.split(':', 1)
                mem[k.strip()] = int(v.strip().split()[0])
except Exception:
    pass
mt = mem.get('MemTotal', 0)
ma = mem.get('MemAvailable', mem.get('MemFree', 0) + mem.get('Buffers', 0) + mem.get('Cached', 0))
ram_total = round(mt / 1048576.0, 2) if mt > 0 else 0
ram_used = round(max(0, mt - ma) / 1048576.0, 2) if mt > 0 else 0
vols = []; d_tot = 0.0; d_free = 0.0
try:
    df = subprocess.check_output(['df', '-B1', '-PT', '-x', 'tmpfs', '-x', 'devtmpfs', '-x', 'squashfs', '-x', 'overlay'], text=True, timeout=4)
    seen_dev = set()
    for ln in df.splitlines()[1:]:
        p = ln.split()
        if len(p) >= 7:
            devn, fst, tot, used, avail, pct, mnt = p[0], p[1], int(p[2]), int(p[3]), int(p[4]), p[5], p[6]
            if devn in seen_dev or tot <= 0: continue
            seen_dev.add(devn)
            t_gb = round(tot / (1024.0**3), 2); f_gb = round(avail / (1024.0**3), 2)
            d_tot += t_gb; d_free += f_gb
            vols.append({'mount': mnt, 'label': devn, 'filesystem': fst, 'totalGb': t_gb, 'freeGb': f_gb, 'usedPct': round(((tot - avail) / float(tot)) * 100.0, 1)})
except Exception:
    pass
if not vols:
    try:
        st = os.statvfs('/')
        if st.f_blocks > 0:
            d_tot = round((st.f_blocks * st.f_frsize) / (1024.0**3), 2)
            d_free = round((st.f_bavail * st.f_frsize) / (1024.0**3), 2)
            vols.append({'mount': '/', 'totalGb': d_tot, 'freeGb': d_free, 'usedPct': round(((d_tot - d_free)/max(0.01, d_tot))*100.0, 1)})
    except Exception:
        pass
up = 0
try:
    with open('/proc/uptime') as f: up = int(float(f.read().split()[0]))
except Exception:
    pass
luser = ''
try:
    w = subprocess.check_output(['who'], text=True, timeout=3).splitlines()
    if w: luser = w[0].split()[0]
except Exception:
    pass
hw = {'storage': {'volumes': vols}}
if ${detailed ? 'True' : 'False'}:
    def rf(p):
        try:
            with open(p) as f: return f.read().strip()
        except Exception: return ''
    cpu_mdl = ''; cores = os.cpu_count() or 0
    try:
        with open('/proc/cpuinfo') as f:
            for ln in f:
                if ln.lower().startswith('model name') and ':' in ln and not cpu_mdl:
                    cpu_mdl = ln.split(':', 1)[1].strip()
    except Exception:
        pass
    disks = []
    try:
        lb = json.loads(subprocess.check_output(['lsblk', '-b', '-d', '-o', 'NAME,MODEL,SIZE,TRAN', '-J'], text=True, timeout=4))
        for b in lb.get('blockdevices', []):
            sz = int(b.get('size') or 0)
            if sz > 0:
                disks.append({'name': '/dev/' + str(b.get('name','')), 'model': str(b.get('model') or b.get('name') or '').strip(), 'sizeGb': round(sz / (1024.0**3), 1), 'interfaceType': str(b.get('tran') or '')})
    except Exception:
        pass
    gpus = []
    seen_gpu_names = set()
    try:
        nv_out = subprocess.check_output(
            ['nvidia-smi', '--query-gpu=name,driver_version,memory.total,memory.used,utilization.gpu,temperature.gpu', '--format=csv,noheader,nounits'],
            text=True, timeout=4, stderr=subprocess.DEVNULL
        )
        for ln in nv_out.splitlines():
            parts = [p.strip() for p in ln.split(',')]
            if len(parts) >= 6 and parts[0]:
                g = {'name': parts[0], 'vendor': 'nvidia', 'driverVersion': parts[1]}
                try: g['vramMb'] = int(float(parts[2]))
                except Exception: pass
                try: g['vramUsedMb'] = int(float(parts[3]))
                except Exception: pass
                try: g['usagePct'] = round(float(parts[4]), 1)
                except Exception: pass
                try: g['temperatureC'] = round(float(parts[5]), 1)
                except Exception: pass
                gpus.append(g)
                seen_gpu_names.add(parts[0].lower())
    except Exception:
        pass
    try:
        drm_root = '/sys/class/drm'
        if os.path.isdir(drm_root):
            for entry in sorted(os.listdir(drm_root)):
                if not re.match(r'^card\d+$', entry):
                    continue
                dev_dir = os.path.join(drm_root, entry, 'device')
                ven = rf(os.path.join(dev_dir, 'vendor')).lower()
                if ven not in ('0x1002', '0x8086'):
                    continue
                vendor_name = 'amd' if ven == '0x1002' else 'intel'
                gname = ''
                try:
                    slot = os.path.basename(os.path.realpath(dev_dir))
                    lp_line = subprocess.check_output(['lspci', '-s', slot], text=True, timeout=3, stderr=subprocess.DEVNULL).strip()
                    if ':' in lp_line:
                        gname = lp_line.split(':', 2)[-1].strip()
                except Exception:
                    pass
                if not gname:
                    gname = 'AMD Radeon GPU/iGPU' if vendor_name == 'amd' else 'Intel GPU/iGPU'
                if gname.lower() in seen_gpu_names:
                    continue
                g = {'name': gname, 'vendor': vendor_name}
                busy_s = rf(os.path.join(dev_dir, 'gpu_busy_percent'))
                if busy_s:
                    try: g['usagePct'] = round(float(busy_s), 1)
                    except Exception: pass
                vt_s = rf(os.path.join(dev_dir, 'mem_info_vram_total')) or rf(os.path.join(dev_dir, 'lmem_total'))
                if vt_s:
                    try: g['vramMb'] = int(round(int(vt_s) / (1024.0 * 1024.0)))
                    except Exception: pass
                vu_s = rf(os.path.join(dev_dir, 'mem_info_vram_used'))
                if vu_s:
                    try: g['vramUsedMb'] = int(round(int(vu_s) / (1024.0 * 1024.0)))
                    except Exception: pass
                hwmon_dir = os.path.join(dev_dir, 'hwmon')
                if os.path.isdir(hwmon_dir):
                    for hm in sorted(os.listdir(hwmon_dir)):
                        ts = rf(os.path.join(hwmon_dir, hm, 'temp1_input'))
                        if ts:
                            try:
                                g['temperatureC'] = round(int(ts) / 1000.0, 1)
                                break
                            except Exception:
                                pass
                gpus.append(g)
                seen_gpu_names.add(gname.lower())
    except Exception:
        pass
    try:
        lp = subprocess.check_output(['lspci'], text=True, timeout=4, stderr=subprocess.DEVNULL)
        for ln in lp.splitlines():
            if 'VGA compatible controller' in ln or '3D controller' in ln:
                desc = ln.split(':', 2)[-1].strip()
                dl = desc.lower()
                if any(dl in s or s in dl for s in seen_gpu_names):
                    continue
                ven = 'nvidia' if 'nvidia' in dl else ('amd' if ('amd' in dl or 'radeon' in dl or 'ati' in dl) else ('intel' if 'intel' in dl else 'other'))
                gpus.append({'name': desc, 'vendor': ven})
                seen_gpu_names.add(dl)
    except Exception:
        pass
    nics = []
    try:
        ipj = json.loads(subprocess.check_output(['ip', '-j', 'addr'], text=True, timeout=4))
        for iface in ipj:
            if iface.get('ifname') == 'lo': continue
            ip4 = ''
            for ai in iface.get('addr_info', []):
                if ai.get('family') == 'inet' and not ip4: ip4 = ai.get('local','')
            nics.append({'name': iface.get('ifname',''), 'mac': (iface.get('address') or '').upper(), 'ipv4': ip4})
    except Exception:
        pass
    hw['system'] = {
      'manufacturer': rf('/sys/class/dmi/id/sys_vendor'),
      'model': rf('/sys/class/dmi/id/product_name'),
      'serialNumber': rf('/sys/class/dmi/id/product_serial'),
      'motherboardVendor': rf('/sys/class/dmi/id/board_vendor'),
      'motherboardName': rf('/sys/class/dmi/id/board_name'),
      'biosVendor': rf('/sys/class/dmi/id/bios_vendor'),
      'biosVersion': rf('/sys/class/dmi/id/bios_version'),
      'biosDate': rf('/sys/class/dmi/id/bios_date')
    }
    try:
        ct_raw = rf('/sys/class/dmi/id/chassis_type')
        if ct_raw: hw['system']['chassisType'] = int(ct_raw)
    except Exception: pass
    has_bat = False
    try:
        if os.path.isdir('/sys/class/power_supply'):
            has_bat = any(n.startswith('BAT') for n in os.listdir('/sys/class/power_supply'))
    except Exception: pass
    hw['system']['hasBattery'] = has_bat
    is_vm = False; hv_vendor = ''
    try:
        dv = subprocess.check_output(['systemd-detect-virt', '--vm'], text=True, timeout=2).strip()
        if dv and dv != 'none':
            is_vm = True; hv_vendor = dv
    except Exception:
        if 'hypervisor' in rf('/proc/cpuinfo'): is_vm = True
    hw['system']['isVirtualMachine'] = is_vm
    hw['system']['hypervisorVendor'] = hv_vendor
    hw['system']['isHypervisorHost'] = (not is_vm) and (os.path.exists('/usr/bin/pveversion') or os.path.exists('/usr/sbin/libvirtd'))
    has_gui = any(os.path.exists(p) for p in ('/usr/bin/gnome-shell', '/usr/bin/plasmashell', '/usr/bin/xfce4-session', '/usr/bin/Xorg', '/usr/sbin/gdm3', '/usr/sbin/sddm', '/usr/sbin/lightdm'))
    if not has_gui:
        try:
            has_gui = subprocess.check_output(['systemctl', 'get-default'], text=True, timeout=2).strip() == 'graphical.target'
        except Exception: pass
    c_type = hw['system'].get('chassisType', 0)
    hw['system']['osProductType'] = 'workstation' if (has_gui or has_bat or c_type in (8, 9, 10, 11, 14, 30, 31, 32)) else 'server'
    hw['cpu'] = {'model': cpu_mdl, 'logicalCores': cores}
    hw['memory'] = {'totalGb': ram_total, 'modules': []}
    hw['storage']['physicalDisks'] = disks
    hw['gpus'] = gpus
    hw['networkAdapters'] = nics
    hw['os'] = {'build': os.uname().release}
print('__VJ_START__' + json.dumps({'cpuUsage': cpu, 'ramUsedGb': ram_used, 'ramTotalGb': ram_total, 'diskFreeGb': round(d_free, 2), 'diskTotalGb': round(d_tot, 2), 'netRxMbps': rx_mbps, 'netTxMbps': tx_mbps, 'uptimeSeconds': up, 'loggedInUser': luser, 'hardwareDetails': hw}) + '__VJ_END__')
`.trim();
        script = `if command -v python3 >/dev/null 2>&1; then
python3 - <<'VITRINE_PY'
${pyScript}
VITRINE_PY
else
read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
sleep 1
read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat
t1=$((u1+n1+s1+i1+w1+q1+sq1+st1)); t2=$((u2+n2+s2+i2+w2+q2+sq2+st2))
dt=$((t2-t1)); di=$(( (i2+w2) - (i1+w1) ))
CPU=$(awk -v dt="$dt" -v di="$di" 'BEGIN { if (dt>0) printf "%.1f", ((dt-di)/dt)*100; else print "0" }')
RTOT=$(awk '/^MemTotal:/ {printf "%.2f", $2/1048576}' /proc/meminfo)
RAVL=$(awk '/^MemAvailable:/ {printf "%.2f", $2/1048576}' /proc/meminfo)
if [ -z "$RAVL" ]; then RAVL=$(awk '/^MemFree:/ {printf "%.2f", $2/1048576}' /proc/meminfo); fi
RUSD=$(awk -v t="$RTOT" -v a="$RAVL" 'BEGIN { u=t-a; if (u<0) u=0; printf "%.2f", u }')
DTOT=$(df -k / | awk 'NR==2 {printf "%.2f", $2/1048576}')
DFREE=$(df -k / | awk 'NR==2 {printf "%.2f", $4/1048576}')
UP=$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || echo 0)
printf '__VJ_START__{"cpuUsage":%s,"ramUsedGb":%s,"ramTotalGb":%s,"diskFreeGb":%s,"diskTotalGb":%s,"uptimeSeconds":%s}__VJ_END__\\n' "$CPU" "$RUSD" "$RTOT" "$DFREE" "$DTOT" "$UP"
fi`;
      } else {
        // macOS
        const macPy = `
import json, os, re, subprocess, time
def read_mac_net():
    rx = tx = 0; seen = set()
    try:
        out = subprocess.check_output(['netstat', '-ib'], text=True, timeout=4)
        for ln in out.splitlines()[1:]:
            c = ln.split()
            if len(c) >= 10 and not c[0].startswith('lo') and c[2].startswith('<Link#'):
                if c[0] in seen: continue
                seen.add(c[0])
                try: rx += int(c[6]); tx += int(c[9])
                except Exception: pass
    except Exception: pass
    return rx, tx
n1 = read_mac_net()
time.sleep(1.0)
n2 = read_mac_net()
rx_mbps = round(max(0, n2[0] - n1[0]) * 8 / 1000000.0, 3)
tx_mbps = round(max(0, n2[1] - n1[1]) * 8 / 1000000.0, 3)
cpu = 0.0
try:
    cpu = round(min(100.0, (os.getloadavg()[0] / max(1, os.cpu_count() or 1)) * 100.0), 1)
except Exception: pass
ram_tot = ram_used = 0.0
try:
    tot_b = int(subprocess.check_output(['sysctl', '-n', 'hw.memsize'], text=True, timeout=3).strip())
    vm = subprocess.check_output(['vm_stat'], text=True, timeout=3)
    ps = 4096
    m = re.search(r'page size of (\\d+) bytes', vm)
    if m: ps = int(m.group(1))
    free_p = 0
    for k in ('Pages free', 'Pages speculative'):
        mp = re.search(rf'{k}:\\s+(\\d+)\\.', vm)
        if mp: free_p += int(mp.group(1))
    ram_tot = round(tot_b / (1024.0**3), 2)
    ram_used = round(max(0, tot_b - free_p * ps) / (1024.0**3), 2)
except Exception: pass
d_tot = d_free = 0.0
try:
    st = os.statvfs('/')
    if st.f_blocks > 0:
        d_tot = round((st.f_blocks * st.f_frsize) / (1024.0**3), 2)
        d_free = round((st.f_bavail * st.f_frsize) / (1024.0**3), 2)
except Exception: pass
up = 0
try:
    bt = subprocess.check_output(['sysctl', '-n', 'kern.boottime'], text=True, timeout=3)
    mb = re.search(r'sec\\s*=\\s*(\\d+)', bt)
    if mb: up = max(0, int(time.time() - int(mb.group(1))))
except Exception: pass
luser = ''
try:
    luser = subprocess.check_output(['stat', '-f%Su', '/dev/console'], text=True, timeout=3).strip()
except Exception: pass
hw = {'storage': {'volumes': [{'mount': '/', 'totalGb': d_tot, 'freeGb': d_free, 'usedPct': round(((d_tot - d_free)/max(0.01, d_tot))*100.0, 1)}] if d_tot > 0 else []}}
if ${detailed ? 'True' : 'False'}:
    try:
        sp = json.loads(subprocess.check_output(['system_profiler', 'SPHardwareDataType', 'SPDisplaysDataType', '-json'], text=True, timeout=8))
        hw_list = sp.get('SPHardwareDataType', [])
        if hw_list:
            h0 = hw_list[0]
            mdl = h0.get('machine_model', '')
            has_bat = False
            try:
                has_bat = 'InternalBattery' in subprocess.check_output(['pmset', '-g', 'batt'], text=True, timeout=2)
            except Exception: pass
            is_vm = False
            try:
                is_vm = subprocess.check_output(['sysctl', '-n', 'kern.hv_vmm_present'], text=True, timeout=2).strip() == '1'
            except Exception: pass
            if any(x in mdl.lower() for x in ('virtualmac', 'vmware', 'parallels')): is_vm = True
            hw['system'] = {'manufacturer': 'Apple Inc.', 'model': mdl, 'serialNumber': h0.get('serial_number', ''), 'biosVersion': h0.get('boot_rom_version', ''), 'hasBattery': has_bat, 'isVirtualMachine': is_vm, 'osProductType': 'server' if mdl.lower().startswith('xserve') else 'workstation'}
            hw['cpu'] = {'model': h0.get('chip_type') or h0.get('cpu_type') or '', 'logicalCores': os.cpu_count() or 0}
        gpus = []
        for g in sp.get('SPDisplaysDataType', []):
            gname = g.get('sppci_model', '')
            if not gname: continue
            gl = gname.lower()
            entry = {'name': gname, 'vendor': 'apple' if 'apple' in gl else ('amd' if 'amd' in gl or 'radeon' in gl else ('intel' if 'intel' in gl else ('nvidia' if 'nvidia' in gl else 'other')))}
            vram_raw = str(g.get('spdisplays_vram') or g.get('spdisplays_vram_shared') or '')
            if vram_raw:
                vm = re.search(r'([\d.]+)\s*(gb|mb)', vram_raw, re.I)
                if vm:
                    val = float(vm.group(1))
                    entry['vramMb'] = int(round(val * 1024 if vm.group(2).lower() == 'gb' else val))
            if g.get('sppci_cores'):
                try: entry['cores'] = int(g.get('sppci_cores'))
                except Exception: pass
            gpus.append(entry)
        if gpus: hw['gpus'] = gpus
    except Exception: pass
print('__VJ_START__' + json.dumps({'cpuUsage': cpu, 'ramUsedGb': ram_used, 'ramTotalGb': ram_tot, 'diskFreeGb': d_free, 'diskTotalGb': d_tot, 'netRxMbps': rx_mbps, 'netTxMbps': tx_mbps, 'uptimeSeconds': up, 'loggedInUser': luser, 'hardwareDetails': hw}) + '__VJ_END__')
`.trim();
        script = `python3 - <<'VITRINE_PY'
${macPy}
VITRINE_PY`;
      }

      const execRes = await this.executeCommandOnNode(deviceId, script, {
        runAs: 'system',
        shell: osType === 'windows' ? 'powershell' : osType === 'linux' ? 'bash' : 'zsh',
        timeoutMs: detailed ? 25000 : 12000,
        noQueue: true
      });

      if (!execRes.live) {
        return { sampled: false, reason: execRes.output || 'Endpoint did not respond to live telemetry probe' };
      }

      const jsonStr = extractDelimitedJson(execRes.output);
      let parsed: any = null;
      try {
        parsed = JSON.parse(jsonStr);
      } catch {
        const detail = !jsonStr
          ? ` (exit ${execRes.exitCode}, empty output)`
          : execRes.exitCode !== 0
            ? ` (exit ${execRes.exitCode})`
            : '';
        return { sampled: false, reason: `Telemetry probe returned unparseable payload${detail}` };
      }

      if (!parsed || typeof parsed !== 'object') {
        return { sampled: false, reason: 'Telemetry probe returned empty payload' };
      }

      const rawHwDetails = parsed.hardwareDetails || null;
      const normalizedHwDetails =
        rawHwDetails && rawHwDetails.memory && Array.isArray(rawHwDetails.memory.modules)
          ? {
              ...rawHwDetails,
              memory: {
                ...rawHwDetails.memory,
                modules: normalizeMemoryModules(rawHwDetails.memory.modules)
              }
            }
          : rawHwDetails;

      const recorded = recordDeviceTelemetrySample(deviceId, {
        cpuUsage: parsed.cpuUsage,
        ramUsedGb: parsed.ramUsedGb,
        ramTotalGb: parsed.ramTotalGb,
        diskFreeGb: parsed.diskFreeGb,
        diskTotalGb: parsed.diskTotalGb,
        netRxMbps: parsed.netRxMbps,
        netTxMbps: parsed.netTxMbps,
        nics: Array.isArray(parsed.nics) ? parsed.nics : null,
        uptimeSeconds: parsed.uptimeSeconds,
        loggedInUser: parsed.loggedInUser,
        hardwareDetails: normalizedHwDetails,
        forceHistoryInsert: Boolean(options?.forceHistoryInsert)
      });

      return { sampled: recorded.recorded, sample: recorded.point };
    })();

    this.liveTelemetryInFlight.set(dedupeKey, work);
    try {
      return await work;
    } finally {
      this.liveTelemetryInFlight.delete(dedupeKey);
    }
  }

  public async lockEndpointScreen(
    deviceId: string,
    actorUsername = 'admin'
  ): Promise<{ dispatched: boolean; success: boolean; live: boolean; output: string }> {
    const osType = this.getDeviceOs(deviceId);
    const winLockCmd =
      `$sid = (Add-Type -MemberDefinition '[DllImport("kernel32.dll")]public static extern uint WTSGetActiveConsoleSessionId();[DllImport("wtsapi32.dll",SetLastError=true)]public static extern bool WTSDisconnectSession(IntPtr hServer,int SessionId,bool bWait);' -Name 'WtsLock' -Namespace 'Win32' -PassThru)::WTSGetActiveConsoleSessionId(); ` +
      `if ($sid -ne [uint32]::MaxValue -and [Win32.WtsLock]::WTSDisconnectSession([IntPtr]::Zero, [int]$sid, $false)) { Write-Output ('SESSION_LOCKED:' + $sid) } ` +
      `else { & rundll32.exe user32.dll,LockWorkStation; Write-Output 'WORKSTATION_LOCK_DISPATCHED' }`;
    const lockCmd =
      osType === 'windows'
        ? winLockCmd
        : osType === 'macos'
          ? `"/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession" -suspend 2>/dev/null || pmset displaysleepnow`
          : `loginctl lock-sessions 2>/dev/null || xdg-screensaver lock 2>/dev/null || gnome-screensaver-command -l 2>/dev/null || true`;

    const res = await this.executeCommandOnNode(deviceId, lockCmd, {
      runAs: 'system',
      timeoutMs: 12000
    });
    const ok = (res.live && res.exitCode === 0) || Boolean(res.queued);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote Session Screen Locked', ?)
    `).run(
      `aud-lock-${crypto.randomUUID()}`,
      actorUsername,
      deviceId,
      `Screen lock dispatched on ${osType} endpoint (${res.live ? 'live verified' : res.queued ? 'queued' : 'failed'})`
    );

    return {
      dispatched: ok,
      success: ok,
      live: res.live,
      output: res.output
    };
  }

  public async verifyAndPushLapsCredentialToNode(
    deviceId: string,
    opts: {
      accountName: string;
      password: string;
      autoCreateAccount: boolean;
      disableSid500: boolean;
      previousAccountName?: string | null;
      cleanupOldAccountAction?: 'disable' | 'delete' | 'keep';
    }
  ): Promise<{ delivered: boolean; verifiedLive: boolean; output: string }> {
    if (!SAFE_ACCOUNT_NAME_REGEX.test(opts.accountName)) {
      throw new Error(`Invalid local admin account name (1-20 safe chars required): ${opts.accountName}`);
    }
    const osType = this.getDeviceOs(deviceId);

    let script = '';
    if (osType === 'windows') {
      const accLit = quotePowerShellLiteral(opts.accountName);
      const lines: string[] = [
        `$ErrorActionPreference = 'Stop'`,
        `$Acc = ${accLit}`,
        `if ([string]::IsNullOrEmpty($env:VITRINE_PARAM_LAPS_PW)) { throw 'Missing VITRINE_PARAM_LAPS_PW environment secret.' }`,
        `$Sec = ConvertTo-SecureString $env:VITRINE_PARAM_LAPS_PW -AsPlainText -Force`,
        `$Existing = Get-LocalUser -Name $Acc -ErrorAction SilentlyContinue`,
        opts.autoCreateAccount
          ? `if ($Existing) { Set-LocalUser -Name $Acc -Password $Sec; Enable-LocalUser -Name $Acc } else { New-LocalUser -Name $Acc -Password $Sec -PasswordNeverExpires:$false -Description 'Managed by Vitrine RMM LAPS' | Out-Null; Add-LocalGroupMember -Group 'Administrators' -Member $Acc -ErrorAction SilentlyContinue }`
          : `if ($Existing) { Set-LocalUser -Name $Acc -Password $Sec; Enable-LocalUser -Name $Acc } else { throw "Managed LAPS account $Acc does not exist on endpoint." }`,
        ...(opts.disableSid500
          ? [
              `$Sid500 = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' -and $_.Name -ne $Acc }`,
              `if ($Sid500) { Disable-LocalUser -Name $Sid500.Name -ErrorAction SilentlyContinue }`
            ]
          : []),
        `Write-Output "LAPS_ROTATE_OK:$Acc"`
      ];

      if (
        opts.previousAccountName &&
        opts.previousAccountName !== opts.accountName &&
        SAFE_ACCOUNT_NAME_REGEX.test(opts.previousAccountName)
      ) {
        const prevLit = quotePowerShellLiteral(opts.previousAccountName);
        if (opts.cleanupOldAccountAction === 'delete') {
          lines.push(`Remove-LocalUser -Name ${prevLit} -ErrorAction SilentlyContinue`);
        } else if (opts.cleanupOldAccountAction === 'disable') {
          lines.push(`Disable-LocalUser -Name ${prevLit} -ErrorAction SilentlyContinue`);
        }
      }
      script = lines.join('; ');
    } else if (osType === 'macos') {
      const prevAcc =
        opts.previousAccountName &&
        opts.previousAccountName !== opts.accountName &&
        SAFE_ACCOUNT_NAME_REGEX.test(opts.previousAccountName)
          ? opts.previousAccountName
          : '';
      const cleanupAction = opts.cleanupOldAccountAction || 'keep';
      // Pass password securely via environment variable + PTY/stdin inside python3 so it NEVER appears in script body or argv
      script = `python3 - ${quoteBashLiteral(opts.accountName)} ${opts.autoCreateAccount ? '1' : '0'} ${quoteBashLiteral(prevAcc)} ${quoteBashLiteral(cleanupAction)} <<'PYMACLAPS'
import os, pty, select, subprocess, sys, time
acc, auto_create, prev_acc, cleanup_act = sys.argv[1], sys.argv[2] == "1", sys.argv[3], sys.argv[4]
pw = os.environ.get("VITRINE_PARAM_LAPS_PW", "")
if not pw:
    raise SystemExit(1)
exists = subprocess.run(["id", "-u", acc], capture_output=True).returncode == 0
if not exists:
    if not auto_create:
        raise SystemExit(2)
    subprocess.run(["sysadminctl", "-addUser", acc, "-fullName", acc, "-admin"], capture_output=True)
    if subprocess.run(["id", "-u", acc], capture_output=True).returncode != 0:
        raise SystemExit(3)
master, slave = pty.openpty()
proc = subprocess.Popen(["dscl", ".", "-passwd", f"/Users/{acc}"], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
sent = False
deadline = time.time() + 10.0
while proc.poll() is None and time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.25)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not sent and (b"assword" in chunk or b":" in chunk):
            os.write(master, (pw + "\\n").encode("utf-8"))
            sent = True
if not sent and proc.poll() is None:
    os.write(master, (pw + "\\n").encode("utf-8"))
try:
    os.close(master)
except OSError:
    pass
rc = proc.wait(timeout=5)
if rc != 0:
    raise SystemExit(rc)
if prev_acc and prev_acc != acc:
    if cleanup_act == "delete":
        subprocess.run(["sysadminctl", "-deleteUser", prev_acc], capture_output=True)
        subprocess.run(["dscl", ".", "-delete", f"/Users/{prev_acc}"], capture_output=True)
    elif cleanup_act == "disable":
        subprocess.run(["pwpolicy", "-u", prev_acc, "-disableuser"], capture_output=True)
        subprocess.run(["dscl", ".", "-create", f"/Users/{prev_acc}", "UserShell", "/usr/bin/false"], capture_output=True)
print("LAPS_ROTATE_OK")
PYMACLAPS`;
    } else {
      const accBash = quoteBashLiteral(opts.accountName);
      let cleanupCmd = '';
      if (
        opts.previousAccountName &&
        opts.previousAccountName !== opts.accountName &&
        SAFE_ACCOUNT_NAME_REGEX.test(opts.previousAccountName)
      ) {
        const prevBash = quoteBashLiteral(opts.previousAccountName);
        if (opts.cleanupOldAccountAction === 'delete') {
          cleanupCmd = ` && (userdel -r ${prevBash} 2>/dev/null || userdel ${prevBash} 2>/dev/null || true)`;
        } else if (opts.cleanupOldAccountAction === 'disable') {
          cleanupCmd = ` && (usermod -L -s /usr/sbin/nologin ${prevBash} 2>/dev/null || usermod -L ${prevBash} 2>/dev/null || true)`;
        }
      }
      script = `[ -n "$VITRINE_PARAM_LAPS_PW" ] || { echo "Missing VITRINE_PARAM_LAPS_PW" >&2; exit 1; } && (id -u ${accBash} >/dev/null 2>&1 || (${opts.autoCreateAccount ? `useradd -m -s /bin/bash ${accBash} && (usermod -aG sudo ${accBash} 2>/dev/null || usermod -aG wheel ${accBash} 2>/dev/null || true)` : 'exit 2'})) && printf '%s:%s\\n' ${accBash} "$VITRINE_PARAM_LAPS_PW" | chpasswd${cleanupCmd} && echo "LAPS_ROTATE_OK"`;
    }

    const res = await this.executeCommandOnNode(deviceId, script, {
      runAs: 'system',
      timeoutMs: 15000,
      noQueue: true,
      env: { VITRINE_PARAM_LAPS_PW: opts.password }
    });
    const verifiedLive = res.live && res.exitCode === 0 && res.output.includes('LAPS_ROTATE_OK');
    if (!verifiedLive && res.taskId) {
      try {
        db.prepare("DELETE FROM agent_tasks WHERE id = ? AND status = 'queued'").run(res.taskId);
      } catch {}
    }
    return {
      delivered: verifiedLive,
      verifiedLive,
      output: res.output
    };
  }

  public dispatchAgentOffboard(
    deviceId: string,
    opts: { lapsAccountName: string; lapsAction: string }
  ): boolean {
    const osType = this.getDeviceOs(deviceId);
    return this.dispatchRawNodeOffboard('', opts.lapsAccountName, opts.lapsAction, osType, deviceId);
  }

  private buildOffboardCommand(
    lapsAccountName: string,
    lapsAction: string,
    osType: 'windows' | 'linux' | 'macos'
  ): { safeAcc: string; safeServiceName: string; targetCmd: string } {
    const safeAcc = SAFE_ACCOUNT_NAME_REGEX.test(lapsAccountName) ? lapsAccountName : 'LocalAdmin';
    let safeServiceName = 'VitrineAgent';
    try {
      const settingsRow = db
        .prepare('SELECT installer_service_name, brand_name FROM settings WHERE id = 1')
        .get() as { installer_service_name?: string; brand_name?: string } | undefined;
      const rawSvc =
        settingsRow?.installer_service_name ||
        (settingsRow?.brand_name ? String(settingsRow.brand_name).replace(/[^a-zA-Z0-9]/g, '') + 'Agent' : '');
      const cleaned = String(rawSvc || '')
        .replace(/[^a-zA-Z0-9_-]/g, '')
        .slice(0, 40);
      if (cleaned) safeServiceName = cleaned;
    } catch {}
    const safeServiceLower = safeServiceName.toLowerCase();

    let targetCmd = '';
    if (osType === 'windows') {
      const accLit = quotePowerShellLiteral(safeAcc);
      const trayKeyLit = quotePowerShellLiteral(`${safeServiceName}-Tray`);
      const taskLit = quotePowerShellLiteral(`${safeServiceName}-Companion`);
      const svcPatternLit = quotePowerShellLiteral(`${safeServiceName}*`);
      const svcDirLit = quotePowerShellLiteral(`C:\\Program Files\\${safeServiceName}`);
      const svcAgentExeLit = quotePowerShellLiteral(`C:\\Program Files\\${safeServiceName}\\${safeServiceName}.exe`);
      const sid500Guard =
        lapsAction === 'remove_account' || lapsAction === 'disable_account'
          ? `if (-not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $s500 = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }; if ($s500) { Enable-LocalUser -Name $s500.Name -ErrorAction SilentlyContinue } }`
          : '';
      const lapsCmd =
        lapsAction === 'remove_account'
          ? `${sid500Guard}; Remove-LocalUser -Name ${accLit} -ErrorAction SilentlyContinue`
          : lapsAction === 'disable_account'
            ? `${sid500Guard}; Disable-LocalUser -Name ${accLit} -ErrorAction SilentlyContinue`
            : `# Preserving ${safeAcc}`;
      const detachedWinPs = [
        `$ErrorActionPreference = 'SilentlyContinue'`,
        `Start-Sleep -Seconds 2`,
        `Stop-Service -Name ${svcPatternLit} -Force -ErrorAction SilentlyContinue`,
        `Stop-Service -Name 'VitrineAgent*' -Force -ErrorAction SilentlyContinue`,
        `if (Test-Path -LiteralPath ${svcAgentExeLit}) { Start-Process -FilePath ${svcAgentExeLit} -ArgumentList '-fulluninstall' -Wait -WindowStyle Hidden }`,
        `if (Test-Path 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe') { Start-Process -FilePath 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe' -ArgumentList '-fulluninstall' -Wait -WindowStyle Hidden }`,
        `if (Test-Path 'C:\\Program Files (x86)\\Mesh Agent\\MeshAgent.exe') { Start-Process -FilePath 'C:\\Program Files (x86)\\Mesh Agent\\MeshAgent.exe' -ArgumentList '-fulluninstall' -Wait -WindowStyle Hidden }`,
        `Stop-Service -Name 'Mesh Agent','MeshAgent' -Force -ErrorAction SilentlyContinue`,
        `sc.exe delete 'Mesh Agent' | Out-Null; sc.exe delete 'MeshAgent' | Out-Null`,
        `Remove-Item -LiteralPath ${svcDirLit},'C:\\Program Files\\Mesh Agent','C:\\Program Files (x86)\\Mesh Agent' -Recurse -Force -ErrorAction SilentlyContinue`
      ].join('; ');
      const detachedWinB64 = Buffer.from(detachedWinPs, 'utf16le').toString('base64');
      targetCmd = [
        `$ErrorActionPreference = 'SilentlyContinue'`,
        `Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name ${trayKeyLit} -ErrorAction SilentlyContinue`,
        `Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'VitrineAgent-Tray' -ErrorAction SilentlyContinue`,
        `Unregister-ScheduledTask -TaskName ${taskLit} -Confirm:$false -ErrorAction SilentlyContinue`,
        `Unregister-ScheduledTask -TaskName '*Vitrine*' -Confirm:$false -ErrorAction SilentlyContinue`,
        lapsCmd,
        `Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-WindowStyle', 'Hidden', '-EncodedCommand', '${detachedWinB64}') -WindowStyle Hidden`
      ].join('; ');
    } else {
      const accBash = quoteBashLiteral(safeAcc);
      const svcUnit = quoteBashLiteral(`${safeServiceLower}-companion.service`);
      const plistLabel = quoteBashLiteral(`/Library/LaunchDaemons/com.${safeServiceLower}.companion.plist`);
      const optDir = quoteBashLiteral(`/opt/${safeServiceLower}`);
      const macDir = quoteBashLiteral(`/Library/Application Support/${safeServiceLower}`);
      const lapsSh =
        lapsAction === 'remove_account'
          ? `userdel -r ${accBash} 2>/dev/null || sysadminctl -deleteUser ${accBash} 2>/dev/null || true`
          : lapsAction === 'disable_account'
            ? `usermod -L ${accBash} 2>/dev/null || pwpolicy -u ${accBash} -disableuser 2>/dev/null || true`
            : `:`;
      const detachedPosixSh = [
        `sleep 2`,
        `systemctl disable --now ${svcUnit} vitrineagent-companion.service meshagent.service 2>/dev/null || true`,
        `rm -f /etc/systemd/system/${svcUnit} /etc/systemd/system/vitrineagent-companion.service /etc/systemd/system/meshagent.service`,
        `launchctl bootout system ${plistLabel} 2>/dev/null || launchctl unload -w ${plistLabel} 2>/dev/null || true`,
        `launchctl bootout system /Library/LaunchDaemons/com.vitrineagent.companion.plist 2>/dev/null || launchctl unload -w /Library/LaunchDaemons/com.vitrineagent.companion.plist 2>/dev/null || true`,
        `launchctl bootout system /Library/LaunchDaemons/meshagent.plist 2>/dev/null || launchctl unload -w /Library/LaunchDaemons/meshagent.plist 2>/dev/null || true`,
        `/usr/local/mesh_services/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
        `/opt/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
        `rm -f ${plistLabel} /Library/LaunchDaemons/com.vitrineagent.companion.plist /Library/LaunchDaemons/meshagent.plist`,
        `rm -rf ${optDir} /opt/vitrineagent ${macDir} '/Library/Application Support/vitrineagent' /usr/local/mesh_services/meshagent /opt/meshagent`,
        `systemctl daemon-reload 2>/dev/null || true`
      ].join('; ');
      const detachedPosixB64 = Buffer.from(detachedPosixSh, 'utf8').toString('base64');
      targetCmd = `${lapsSh}; nohup sh -c 'printf "%s" ${quoteBashLiteral(detachedPosixB64)} | { base64 -d 2>/dev/null || base64 -D; } | sh' >/dev/null 2>&1 &`;
    }

    return { safeAcc, safeServiceName, targetCmd };
  }

  public dispatchRawNodeOffboard(
    meshNodeId: string,
    lapsAccountName: string,
    lapsAction: string,
    osType: 'windows' | 'linux' | 'macos' = 'windows',
    deviceId?: string
  ): boolean {
    const { safeAcc, safeServiceName, targetCmd } = this.buildOffboardCommand(lapsAccountName, lapsAction, osType);

    if (deviceId) {
      try {
        const devRow = db
          .prepare('SELECT id, tenant_id, status, lifecycle_state, agent_auth_token FROM devices WHERE id = ?')
          .get(deviceId) as any;
        if (devRow && devRow.lifecycle_state !== 'archived') {
          if (devRow.status === 'online' || devRow.status === 'isolated') {
            // Single unified dispatch (uses MeshCentral WS if connected for node, else queues Companion task — no duplicate execution)
            void this.executeCommandOnNode(deviceId, targetCmd, { runAs: 'system', timeoutMs: 5000 });
            return true;
          }
          if (devRow.agent_auth_token) {
            db.prepare(`
              INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
              VALUES (?, ?, ?, 'self_uninstall', ?, 'queued')
            `).run(
              `task-offboard-${crypto.randomUUID()}`,
              devRow.id,
              devRow.tenant_id || null,
              JSON.stringify({
                lapsAccountName: safeAcc,
                lapsAction,
                serviceName: safeServiceName,
                code: targetCmd
              })
            );
            return true;
          }
        }
      } catch {}
    }

    return false;
  }

  // ============================================================================
  // Live Silent Background Process Manager (Zero Hardcoded Fake Processes)

  public async getProcesses(deviceId: string): Promise<ProcessItem[]> {
    const cached = this.processCache.get(deviceId);
    if (cached) return cached;
    this.setToolError(deviceId, null);

    const osType = this.getDeviceOs(deviceId);
    if (osType === 'windows') {
      const ps = `$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; $cores = [Math]::Max(1, [Environment]::ProcessorCount); $t1 = @{}; Get-Process | ForEach-Object { try { if ($_.TotalProcessorTime) { $t1[$_.Id] = $_.TotalProcessorTime.TotalSeconds } } catch {} }; $sw = [System.Diagnostics.Stopwatch]::StartNew(); Start-Sleep -Milliseconds 350; $elapsed = [Math]::Max(0.1, $sw.Elapsed.TotalSeconds); $rows = Get-Process | ForEach-Object { $pct = 0.0; try { if ($t1.ContainsKey($_.Id) -and $_.TotalProcessorTime) { $d = $_.TotalProcessorTime.TotalSeconds - $t1[$_.Id]; if ($d -gt 0) { $pct = [math]::Min(100.0, [math]::Round(($d / ($elapsed * $cores)) * 100.0, 1)) } } } catch {}; [PSCustomObject]@{ Id = [int]$_.Id; ProcessName = [string]$_.ProcessName; CpuPct = $pct; MemMb = [math]::Round($_.WorkingSet64/1MB,1); Threads = [int]$_.Threads.Count } }; Write-Output "__VJ_START__"; ($rows | Sort-Object @{E={$_.CpuPct};Descending=$true}, @{E={$_.MemMb};Descending=$true} | Select-Object -First 250) | ConvertTo-Json -Compress; Write-Output "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, ps, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const parsed = JSON.parse(extractDelimitedJson(res.output));
          const arr = Array.isArray(parsed) ? parsed : [parsed];
          const items: ProcessItem[] = arr
            .filter((p) => p && typeof p.Id === 'number')
            .map((p) => ({
              pid: Number(p.Id),
              name: String(p.ProcessName || 'process'),
              user: 'SYSTEM/User',
              cpu: Number(p.CpuPct || 0),
              memoryMb: Number(p.MemMb || 0),
              threads: Number(p.Threads || 1)
            }));
          this.processCache.set(deviceId, items);
          return this.attachToolError(items, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live process output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live process query.');
      }
    } else {
      const cmd = `echo "__VJ_START__"; if command -v python3 >/dev/null 2>&1; then python3 -c 'import os,subprocess,json; cores=max(1,os.cpu_count() or 1); out=subprocess.check_output(["ps","-axo","pid,user,pcpu,rss,comm"],text=True); rows=[]; [rows.append({"pid":int(p[0]),"user":p[1],"cpu":round(min(100.0,float(p[2])/cores),1),"memoryMb":round(int(p[3])/1024.0,1),"threads":1,"name":p[4]}) for line in out.splitlines()[1:] for p in [line.split(None,4)] if len(p)==5 and p[0].isdigit()]; rows.sort(key=lambda x:(x["cpu"],x["memoryMb"]),reverse=True); print(json.dumps(rows[:250]))'; else CORES=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1); ps -axo pid,user,pcpu,rss,comm | tail -n +2 | head -n 250 | awk -v cores="$CORES" '{if(cores<1) cores=1; u=$2; name=$5; for(i=6;i<=NF;i++) name=name" "$i; gsub(/\\\\/,"\\\\\\\\",u); gsub(/"/,"\\\\\"",u); gsub(/\\\\/,"\\\\\\\\",name); gsub(/"/,"\\\\\"",name); cpu=$3/cores; if(cpu>100) cpu=100; printf "%s{\\"pid\\":%s,\\"user\\":\\"%s\\",\\"cpu\\":%.1f,\\"memoryMb\\":%.1f,\\"threads\\":1,\\"name\\":\\"%s\\"}", (NR>1?",":""), $1, u, cpu, $4/1024.0, name}' | awk 'BEGIN{printf "["} {print} END{print "]"}'; fi; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as ProcessItem[];
          if (Array.isArray(items)) {
            this.processCache.set(deviceId, items);
            return this.attachToolError(items, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live process output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live process query.');
      }
    }

    return this.attachToolError([] as ProcessItem[], deviceId);
  }

  public async killProcess(deviceId: string, pid: number, actorUsername = 'admin'): Promise<boolean> {
    const cleanPid = Number(pid);
    if (!Number.isInteger(cleanPid) || cleanPid <= 1) {
      throw new Error('Invalid PID: must be an integer greater than 1.');
    }
    const osType = this.getDeviceOs(deviceId);
    const killCmd = osType === 'windows' ? `Stop-Process -Id ${cleanPid} -Force` : `kill -9 ${cleanPid}`;
    const res = await this.executeCommandOnNode(deviceId, killCmd, { runAs: 'system', timeoutMs: 6000 });
    this.processCache.delete(deviceId);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Process Terminated', ?)
    `).run(
      `aud-kill-${crypto.randomUUID()}`,
      actorUsername,
      deviceId,
      `Terminated PID ${cleanPid} (${res.live ? 'live verified' : 'queued'})`
    );
    return res.exitCode === 0;
  }

  // ============================================================================
  // Live Silent Background Services / Daemons Manager
  // ============================================================================
  public async getServices(deviceId: string): Promise<ServiceItem[]> {
    const cached = this.serviceCache.get(deviceId);
    if (cached) return cached;
    this.setToolError(deviceId, null);

    const osType = this.getDeviceOs(deviceId);
    if (osType === 'windows') {
      const ps = `$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output "__VJ_START__"; Get-Service | Sort-Object @{E={if($_.Status -eq 'Running'){0}else{1}}}, Name | Select-Object -First 400 Name, DisplayName, @{N='StatusStr';E={$_.Status.ToString()}}, @{N='StartStr';E={$_.StartType.ToString()}} | ConvertTo-Json -Compress; Write-Output "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, ps, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const parsed = JSON.parse(extractDelimitedJson(res.output));
          const arr = Array.isArray(parsed) ? parsed : [parsed];
          const items: ServiceItem[] = arr.map((s: any) => ({
            name: String(s.Name || ''),
            displayName: String(s.DisplayName || s.Name || ''),
            status: s.StatusStr === 'Running' ? 'Running' : s.StatusStr === 'Paused' ? 'Paused' : 'Stopped',
            startType: s.StartStr === 'Automatic' ? 'Automatic' : s.StartStr === 'Disabled' ? 'Disabled' : 'Manual'
          }));
          this.serviceCache.set(deviceId, items);
          return this.attachToolError(items, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live service output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live service query.');
      }
    } else if (osType === 'linux') {
      const cmd = `echo "__VJ_START__"; if command -v python3 >/dev/null 2>&1; then python3 -c 'import subprocess,json; out=subprocess.check_output(["systemctl","list-units","--type=service","--all","--no-pager","--no-legend"],text=True); items=[]; [items.append({"name":p[0],"displayName":p[4] if len(p)>4 else p[0],"status":"Running" if p[2]=="active" and p[3]=="running" else "Stopped","startType":"Automatic"}) for l in out.splitlines() for p in [l.lstrip("● ").split(None,4)] if len(p)>=4 and p[0].endswith(".service")]; items.sort(key=lambda x:(0 if x["status"]=="Running" else 1, x["name"])); print(json.dumps(items[:400]))'; else systemctl list-units --type=service --all --no-pager --no-legend | head -n 400 | awk '{st=($3=="active"&&$4=="running")?"Running":"Stopped"; gsub(/"/,"",$0); printf "%s{\\"name\\":\\"%s\\",\\"displayName\\":\\"%s\\",\\"status\\":\\"%s\\",\\"startType\\":\\"Automatic\\"}", (NR>1?",":""), $1, $1, st}' | awk 'BEGIN{printf "["} {print} END{print "]"}'; fi; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as ServiceItem[];
          if (Array.isArray(items)) {
            this.serviceCache.set(deviceId, items);
            return this.attachToolError(items, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live Linux service output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live service query.');
      }
    } else {
      const py = `echo "__VJ_START__"; python3 -c 'import subprocess,json; out=subprocess.check_output(["launchctl","list"],text=True); items=[]; [items.append({"name":p[2],"displayName":p[2],"status":"Running" if p[0]!="-" else "Stopped","startType":"Automatic"}) for l in out.splitlines()[1:] for p in [l.split(None,2)] if len(p)==3]; items.sort(key=lambda x:(0 if x["status"]=="Running" else 1, x["name"])); print(json.dumps(items[:400]))'; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as ServiceItem[];
          if (Array.isArray(items)) {
            this.serviceCache.set(deviceId, items);
            return this.attachToolError(items, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live macOS service output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live service query.');
      }
    }

    return this.attachToolError([] as ServiceItem[], deviceId);
  }

  public async manageService(
    deviceId: string,
    serviceName: string,
    action: 'start' | 'stop' | 'restart',
    actorUsername = 'admin'
  ): Promise<boolean> {
    if (!SERVICE_NAME_REGEX.test(serviceName)) {
      throw new Error('Invalid service name: only alphanumeric characters, dots, underscores, @, and hyphens are allowed.');
    }
    if (!['start', 'stop', 'restart'].includes(action)) {
      throw new Error('Invalid service action: must be start, stop, or restart.');
    }

    const osType = this.getDeviceOs(deviceId);
    const psVerb = action === 'start' ? 'Start-Service' : action === 'stop' ? 'Stop-Service' : 'Restart-Service';
    const nativeCmd =
      osType === 'windows'
        ? action === 'start'
          ? `${psVerb} -Name ${quotePowerShellLiteral(serviceName)}`
          : `${psVerb} -Name ${quotePowerShellLiteral(serviceName)} -Force`
        : osType === 'macos'
          ? action === 'restart'
            ? `launchctl kickstart -k ${quoteBashLiteral(`system/${serviceName}`)}`
            : `launchctl ${action} ${quoteBashLiteral(serviceName)}`
          : `systemctl ${action} ${quoteBashLiteral(serviceName)}`;

    const res = await this.executeCommandOnNode(deviceId, nativeCmd, { runAs: 'system', timeoutMs: 8000 });
    this.serviceCache.delete(deviceId);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Service State Changed', ?)
    `).run(`aud-svc-${crypto.randomUUID()}`, actorUsername, deviceId, `Action '${action}' executed on ${serviceName}`);
    return res.exitCode === 0;
  }

  // ============================================================================
  // Live Remote Registry / sysctl / plist Browser
  // ============================================================================
  public async getRegistryKeys(regPath: string, deviceId = 'default'): Promise<{ subkeys: string[]; values: RegistryEntry[]; toolError?: string | null }> {
    this.setToolError(deviceId, null);
    const osType = this.getDeviceOs(deviceId);
    const normalizedPath =
      regPath ||
      (osType === 'windows'
        ? 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
        : osType === 'macos'
          ? 'NSGlobalDomain'
          : 'kernel');
    const cacheKey = `${deviceId}::${normalizeRegistryCachePath(osType, normalizedPath)}`;
    const cached = this.registryCache.get(cacheKey);
    if (cached) return cached;

    if (osType === 'windows') {
      const litPath = normalizeWindowsRegistryLiteralPath(normalizedPath);
      const ps = `$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output "__VJ_START__"; $p = ${quotePowerShellLiteral(litPath)}; $subs = @(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName); $vals = @(); $item = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue; if ($item) { foreach ($vn in $item.GetValueNames()) { $vals += @{ path = ${quotePowerShellLiteral(normalizedPath)}; name = if ($vn) { $vn } else { '(Default)' }; type = 'REG_' + $item.GetValueKind($vn).ToString().ToUpper(); value = [string]$item.GetValue($vn) } } }; @{ subkeys = $subs; values = $vals } | ConvertTo-Json -Depth 4 -Compress; Write-Output "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, ps, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const parsed = JSON.parse(extractDelimitedJson(res.output));
          const result = {
            subkeys: Array.isArray(parsed.subkeys) ? parsed.subkeys.map(String) : [],
            values: Array.isArray(parsed.values) ? parsed.values : []
          };
          this.registryCache.set(cacheKey, result);
          return this.attachToolError(result, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live registry output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live registry query.');
      }
    } else if (osType === 'linux') {
      const sysctlPrefix = normalizedPath
        .replace(/^\/proc\/sys\//, '')
        .replace(/\//g, '.')
        .replace(/[^a-zA-Z0-9_.-]/g, '') || 'kernel';
      const py = `echo "__VJ_START__"; python3 - ${quoteBashLiteral(sysctlPrefix)} <<'PY'\nimport subprocess,json,sys\npref = sys.argv[1]\nout = subprocess.check_output(["sysctl","-a"],text=True,stderr=subprocess.DEVNULL)\nvals = []\nfor l in out.splitlines():\n  if "=" not in l: continue\n  k,v = l.split("=",1)\n  k = k.strip()\n  if pref in ("all","*") or k.startswith(pref + ".") or k == pref:\n    vals.append({"path": pref, "name": k, "type": "REG_SZ", "value": v.strip()})\n  if len(vals) >= 100: break\nprint(json.dumps({"subkeys":["kernel","net.ipv4","vm","fs"],"values":vals}))\nPY\necho "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const parsed = JSON.parse(extractDelimitedJson(res.output));
          this.registryCache.set(cacheKey, parsed);
          return this.attachToolError(parsed, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live sysctl output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live sysctl query.');
      }
    } else if (osType === 'macos') {
      const domainArg = normalizedPath.replace(/[^a-zA-Z0-9._/-]/g, '') || 'NSGlobalDomain';
      const py = `echo "__VJ_START__"; python3 - ${quoteBashLiteral(domainArg)} <<'PY'\nimport subprocess,json,plistlib,sys\ndom = sys.argv[1]\nout = subprocess.check_output(["defaults","export",dom,"-"],stderr=subprocess.DEVNULL)\ndata = plistlib.loads(out)\nvals = [{"path":dom,"name":str(k),"type":"REG_SZ","value":str(v)[:200]} for k,v in list(data.items())[:80]]\nprint(json.dumps({"subkeys":["NSGlobalDomain","/Library/Preferences/.GlobalPreferences.plist"],"values":vals}))\nPY\necho "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const parsed = JSON.parse(extractDelimitedJson(res.output));
          this.registryCache.set(cacheKey, parsed);
          return this.attachToolError(parsed, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse macOS plist defaults: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to macOS defaults query.');
      }
    }

    return this.attachToolError({ subkeys: [], values: [] }, deviceId);
  }

  public async setRegistryValue(
    deviceId: string,
    regPath: string,
    entry: RegistryEntry,
    actorUsername = 'admin'
  ): Promise<{ subkeys: string[]; values: RegistryEntry[] }> {
    const osType = this.getDeviceOs(deviceId);
    if (osType === 'macos') {
      throw new Error('Registry / sysctl write is not supported on macOS endpoints.');
    }

    if (osType === 'windows') {
      const litPath = normalizeWindowsRegistryLiteralPath(regPath);
      let psType = 'String';
      let psValueExpr = quotePowerShellLiteral(String(entry.value));

      if (entry.type === 'REG_DWORD') {
        psType = 'DWord';
        const raw = String(entry.value).trim();
        const parsedInt = /^0x/i.test(raw) ? Number.parseInt(raw, 16) : Number.parseInt(raw, 10);
        if (!Number.isInteger(parsedInt) || parsedInt < 0 || parsedInt > 0xffffffff) {
          throw new Error('Invalid REG_DWORD integer value.');
        }
        psValueExpr = String(parsedInt);
      } else if (entry.type === 'REG_BINARY') {
        psType = 'Binary';
        const hexClean = String(entry.value || '').replace(/[^0-9a-fA-F]/g, '');
        if (!hexClean || hexClean.length % 2 !== 0) {
          throw new Error('REG_BINARY value must be an even-length hexadecimal string.');
        }
        const byteItems: string[] = [];
        for (let i = 0; i < hexClean.length; i += 2) {
          byteItems.push(`0x${hexClean.slice(i, i + 2)}`);
        }
        psValueExpr = `([byte[]]@(${byteItems.join(',')}))`;
      } else if (entry.type === 'REG_MULTI_SZ') {
        psType = 'MultiString';
        const parts = Array.isArray(entry.value)
          ? (entry.value as unknown[]).map((x) => quotePowerShellLiteral(String(x)))
          : String(entry.value ?? '')
              .split(/\r?\n/)
              .map((line) => quotePowerShellLiteral(line));
        psValueExpr = `([string[]]@(${parts.join(',')}))`;
      }

      const cmd = `if (-not (Test-Path -LiteralPath ${quotePowerShellLiteral(litPath)})) { New-Item -Path ${quotePowerShellLiteral(litPath)} -Force -ErrorAction Stop | Out-Null }; Set-ItemProperty -LiteralPath ${quotePowerShellLiteral(litPath)} -Name ${quotePowerShellLiteral(entry.name)} -Value ${psValueExpr} -Type ${psType} -ErrorAction Stop`;
      const res = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 7000 });
      if (!res.live || res.exitCode !== 0) {
        throw new Error(res.output || `Failed to set Windows registry value ${regPath}\\${entry.name}.`);
      }
    } else if (osType === 'linux') {
      if (!/^[a-z0-9_.-]{2,96}$/i.test(entry.name)) {
        throw new Error(`Invalid Linux sysctl key '${entry.name}'.`);
      }
      const res = await this.executeCommandOnNode(
        deviceId,
        `sysctl -w ${quoteBashLiteral(`${entry.name}=${String(entry.value)}`)}`,
        { runAs: 'system', timeoutMs: 6000 }
      );
      if (!res.live || res.exitCode !== 0) {
        throw new Error(res.output || `Failed to set sysctl key '${entry.name}'.`);
      }
    }

    this.invalidateRegistryCache(deviceId, regPath);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'System Config / Registry Modified', ?)
    `).run(`aud-reg-${crypto.randomUUID()}`, actorUsername, deviceId, `Set ${regPath}\\${entry.name} (${entry.type}) = ${entry.value}`);
    return this.getRegistryKeys(regPath, deviceId);
  }

  public async deleteRegistryValue(
    deviceId: string,
    regPath: string,
    name: string,
    actorUsername = 'admin'
  ): Promise<{ subkeys: string[]; values: RegistryEntry[] }> {
    const osType = this.getDeviceOs(deviceId);
    if (osType !== 'windows') {
      throw new Error(`Registry value deletion is not supported on ${osType} endpoints.`);
    }

    const litPath = normalizeWindowsRegistryLiteralPath(regPath);
    const cmd = `Remove-ItemProperty -LiteralPath ${quotePowerShellLiteral(litPath)} -Name ${quotePowerShellLiteral(name)} -ErrorAction Stop`;
    const res = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 7000 });
    if (!res.live || res.exitCode !== 0) {
      throw new Error(res.output || `Failed to delete registry value ${regPath}\\${name}.`);
    }

    this.invalidateRegistryCache(deviceId, regPath);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'System Config / Registry Deleted', ?)
    `).run(`aud-reg-${crypto.randomUUID()}`, actorUsername, deviceId, `Deleted config/registry value ${regPath}\\${name}`);
    return this.getRegistryKeys(regPath, deviceId);
  }

  // ============================================================================
  // Live Task Scheduler / Cron & systemd Timers / launchd Jobs
  // ============================================================================
  public async getScheduledTasks(deviceId: string): Promise<ScheduledTaskItem[]> {
    const cached = this.taskCache.get(deviceId);
    if (cached) return cached;
    this.setToolError(deviceId, null);

    const osType = this.getDeviceOs(deviceId);
    if (osType === 'windows') {
      const ps = `$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output "__VJ_START__"; Get-ScheduledTask | Select-Object -First 1000 TaskName, TaskPath, @{N='StateStr';E={$_.State.ToString()}} | ConvertTo-Json -Compress; Write-Output "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, ps, { runAs: 'system', timeoutMs: 20000 });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const parsed = JSON.parse(extractDelimitedJson(res.output));
          const arr = Array.isArray(parsed) ? parsed : [parsed];
          const items: ScheduledTaskItem[] = arr.map((t: any) => ({
            name: String(t.TaskName || ''),
            path: String(t.TaskPath || '\\'),
            state: t.StateStr === 'Running' ? 'Running' : t.StateStr === 'Disabled' ? 'Disabled' : 'Ready',
            lastRunTime: 'Live',
            nextRunTime: 'Scheduled',
            lastResult: '0x0'
          }));
          this.taskCache.set(deviceId, items);
          return this.attachToolError(items, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live scheduled tasks: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live scheduled tasks query.');
      }
    } else if (osType === 'linux') {
      const py = `echo "__VJ_START__"; python3 -c 'import subprocess,json; out=subprocess.check_output(["systemctl","list-timers","--all","--no-pager","--no-legend"],text=True); items=[];
for l in out.splitlines():
    p=l.split()
    idx=next((i for i,t in enumerate(p) if t.endswith(".timer")), -1)
    if idx < 0: continue
    unit=p[idx]
    act=p[idx+1] if idx+1 < len(p) else unit
    nxt="n/a" if p[0] in ("-","n/a") else " ".join(p[:min(3,idx)])
    items.append({"name":unit,"path":"/lib/systemd/system/"+unit,"state":"Ready","lastRunTime":act,"nextRunTime":nxt,"lastResult":"0"})
print(json.dumps(items[:1000]))'; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as ScheduledTaskItem[];
          if (Array.isArray(items)) {
            this.taskCache.set(deviceId, items);
            return this.attachToolError(items, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse Linux systemd timers: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live timer query.');
      }
    } else if (osType === 'macos') {
      const py = `echo "__VJ_START__"; python3 -c 'import subprocess,json; out=subprocess.check_output(["launchctl","list"],text=True); items=[]; [items.append({"name":p[2],"path":"/Library/LaunchDaemons/"+p[2]+".plist","state":"Running" if p[0]!="-" else "Ready","lastRunTime":"launchd","nextRunTime":"OnDemand","lastResult":p[1]}) for l in out.splitlines()[1:1001] for p in [l.split(None,2)] if len(p)==3]; print(json.dumps(items))'; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as ScheduledTaskItem[];
          if (Array.isArray(items)) {
            this.taskCache.set(deviceId, items);
            return this.attachToolError(items, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse macOS launchctl jobs: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live launchd query.');
      }
    }

    return this.attachToolError([] as ScheduledTaskItem[], deviceId);
  }

  public async manageScheduledTask(
    deviceId: string,
    taskName: string,
    action: 'run' | 'enable' | 'disable',
    actorUsername = 'admin',
    taskPath?: string
  ): Promise<ScheduledTaskItem[]> {
    if (!['run', 'enable', 'disable'].includes(action)) {
      throw new Error('Invalid scheduled task action.');
    }
    const cleanTaskName = String(taskName || '').trim();
    if (!cleanTaskName || cleanTaskName.startsWith('-') || /[\r\n\0]/.test(cleanTaskName)) {
      throw new Error('Invalid scheduled task name.');
    }
    const osType = this.getDeviceOs(deviceId);
    let execRes: { live: boolean; exitCode: number; output: string };
    if (osType === 'windows') {
      const verb =
        action === 'run' ? 'Start-ScheduledTask' : action === 'enable' ? 'Enable-ScheduledTask' : 'Disable-ScheduledTask';
      let leafName = cleanTaskName.replace(/\//g, '\\');
      let resolvedTaskPath = taskPath ? String(taskPath).trim().replace(/\//g, '\\') : '';
      if (leafName.includes('\\')) {
        const lastSlash = leafName.lastIndexOf('\\');
        if (!resolvedTaskPath) {
          resolvedTaskPath = leafName.slice(0, lastSlash + 1);
        }
        leafName = leafName.slice(lastSlash + 1).trim();
      }
      if (!leafName || leafName.startsWith('-')) {
        throw new Error('Invalid scheduled task name.');
      }
      if (resolvedTaskPath) {
        if (/[\r\n\0*?]/.test(resolvedTaskPath) || resolvedTaskPath.includes('..')) {
          throw new Error('Invalid scheduled task path.');
        }
        if (!resolvedTaskPath.startsWith('\\')) resolvedTaskPath = `\\${resolvedTaskPath}`;
        if (!resolvedTaskPath.endsWith('\\')) resolvedTaskPath = `${resolvedTaskPath}\\`;
        execRes = await this.executeCommandOnNode(
          deviceId,
          `${verb} -TaskName ${quotePowerShellLiteral(leafName)} -TaskPath ${quotePowerShellLiteral(resolvedTaskPath)} -ErrorAction Stop`,
          { runAs: 'system', timeoutMs: 7000 }
        );
      } else {
        const ps = [
          `$__t = Get-ScheduledTask -TaskName ${quotePowerShellLiteral(leafName)} -ErrorAction SilentlyContinue | Select-Object -First 1`,
          `if (-not $__t) { $__t = Get-ScheduledTask | Where-Object { $_.TaskName -eq ${quotePowerShellLiteral(leafName)} } | Select-Object -First 1 }`,
          `if (-not $__t) { throw 'Scheduled task not found' }`,
          `${verb} -InputObject $__t -ErrorAction Stop`
        ].join('; ');
        execRes = await this.executeCommandOnNode(deviceId, ps, { runAs: 'system', timeoutMs: 7000 });
      }
    } else {
      if (!SERVICE_NAME_REGEX.test(cleanTaskName)) {
        throw new Error('Invalid scheduled task name for POSIX endpoint.');
      }
      if (osType === 'linux') {
        const cmd =
          action === 'run'
            ? `systemctl start ${quoteBashLiteral(cleanTaskName.replace(/\.timer$/, '.service'))}`
            : `systemctl ${action} ${quoteBashLiteral(cleanTaskName)}`;
        execRes = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 7000 });
      } else {
        const targetDomain = quoteBashLiteral(`system/${cleanTaskName}`);
        const cmd =
          action === 'run' ? `launchctl kickstart -k ${targetDomain}` : `launchctl ${action} ${targetDomain}`;
        execRes = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 7000 });
      }
    }

    if (!execRes.live || execRes.exitCode !== 0) {
      throw new Error(execRes.output || `Failed to ${action} scheduled task "${cleanTaskName}".`);
    }

    this.taskCache.delete(deviceId);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Scheduled Task Action', ?)
    `).run(`aud-tsk-${crypto.randomUUID()}`, actorUsername, deviceId, `Executed '${action}' on scheduled task "${cleanTaskName}"`);
    return this.getScheduledTasks(deviceId);
  }

  // ============================================================================
  // Live Remote File Manager (Upload, Download, Mkdir, Safe Delete)
  // ============================================================================
  public async getDirectoryListing(deviceId: string, dirPath: string): Promise<FileItem[]> {
    this.setToolError(deviceId, null);
    const osType = this.getDeviceOs(deviceId);
    const normalizedDir = canonicalizeRemotePath(dirPath, osType);
    const cacheKey = `${deviceId}::${normalizedDir}`;
    const cached = this.fileCache.get(cacheKey);
    if (cached) return cached;

    if (agentSocketHub.isNativeVftCapable(deviceId)) {
      const nativeRes = await agentSocketHub.listDirectoryNative(deviceId, normalizedDir);
      if (nativeRes.supported) {
        if (nativeRes.entries !== null) {
          this.fileCache.set(cacheKey, nativeRes.entries);
          return this.attachToolError(nativeRes.entries, deviceId);
        }
        if (nativeRes.error) {
          this.setToolError(deviceId, nativeRes.error);
          return this.attachToolError([] as FileItem[], deviceId);
        }
      }
    }

    if (osType === 'windows') {
      const ps = `$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output "__VJ_START__"; Get-ChildItem -LiteralPath ${quotePowerShellLiteral(normalizedDir)} -Force -ErrorAction Stop | Select-Object -First 150 Name, FullName, @{N='Size';E={if ($_.PSIsContainer) {0} else {[long]$_.Length}}}, PSIsContainer, @{N='Mod';E={$_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')}}, Mode | ConvertTo-Json -Compress; Write-Output "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, ps, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const rawJson = extractDelimitedJson(res.output);
          if (!rawJson || rawJson === '__VJ_START__\n__VJ_END__') {
            this.fileCache.set(cacheKey, []);
            return this.attachToolError([] as FileItem[], deviceId);
          }
          const parsed = JSON.parse(rawJson);
          const arr = Array.isArray(parsed) ? parsed : [parsed];
          const items: FileItem[] = arr
            .filter((f) => f && f.Name)
            .map((f) => ({
              name: String(f.Name),
              path: String(f.FullName),
              size: Number(f.Size || 0),
              isDirectory: Boolean(f.PSIsContainer),
              modified: String(f.Mod || ''),
              permissions: String(f.Mode || '-rw-r--r--')
            }));
          this.fileCache.set(cacheKey, items);
          return this.attachToolError(items, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse Windows directory listing: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || `Unable to list directory '${normalizedDir}' on endpoint.`);
      }
    } else {
      const py = `echo "__VJ_START__"; if command -v python3 >/dev/null 2>&1; then python3 - ${quoteBashLiteral(normalizedDir)} <<'PY'\nimport os, stat, time, json, sys\np = sys.argv[1]\nout = []\nfor entry in sorted(os.scandir(p), key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))[:150]:\n    st = entry.stat(follow_symlinks=False)\n    out.append({\n        "name": entry.name,\n        "path": os.path.join(p, entry.name),\n        "size": 0 if stat.S_ISDIR(st.st_mode) else st.st_size,\n        "isDirectory": stat.S_ISDIR(st.st_mode),\n        "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),\n        "permissions": stat.filemode(st.st_mode)\n    })\nprint(json.dumps(out))\nPY\nelse ls -la ${quoteBashLiteral(normalizedDir)} | tail -n +2 | head -n 150 | awk -v dir=${quoteBashLiteral(normalizedDir)} '{if (NF<9) next; perms=$1; sz=$5; m=$6; d=$7; line=$0; for(i=1;i<=8;i++){sub(/^[ \\t]*[^ \\t]+[ \\t]+/,"",line)}; name=line; if(name=="."||name=="..") next; isd=(substr(perms,1,1)=="d")?"true":"false"; cdir=(dir=="/"?"":dir); full=cdir"/"name; gsub(/\\\\/,"\\\\\\\\",name); gsub(/"/,"\\\\\"",name); gsub(/\\\\/,"\\\\\\\\",full); gsub(/"/,"\\\\\"",full); printf "%s{\\"name\\":\\"%s\\",\\"path\\":\\"%s\\",\\"size\\":%s,\\"isDirectory\\":%s,\\"modified\\":\\"%s %s\\",\\"permissions\\":\\"%s\\"}", (printed++>0?",":""), name, full, sz, isd, m, d, perms}' | awk 'BEGIN{printf "["} {print} END{print "]"}'; fi; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as FileItem[];
          if (Array.isArray(items)) {
            this.fileCache.set(cacheKey, items);
            return this.attachToolError(items, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse directory listing: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || `Unable to list directory '${normalizedDir}' on endpoint.`);
      }
    }

    return this.attachToolError([] as FileItem[], deviceId);
  }

  public async manageFile(
    deviceId: string,
    dirPath: string,
    action: 'mkdir' | 'delete' | 'upload',
    name: string,
    _size = 2048,
    contentBase64?: string,
    actorUsername = 'admin'
  ): Promise<FileItem[]> {
    const cleanName = String(name || '').trim().replace(/\0/g, '');
    if (!cleanName || cleanName === '.' || cleanName === '..' || cleanName.includes('/') || cleanName.includes('\\')) {
      throw new Error('Invalid file or directory name.');
    }

    const osType = this.getDeviceOs(deviceId);
    const normalizedDir = canonicalizeRemotePath(dirPath, osType);
    const fullPath =
      osType === 'windows' ? path.win32.join(normalizedDir, cleanName) : path.posix.join(normalizedDir, cleanName);

    if (action === 'delete') {
      if (osType === 'windows') {
        if (PROTECTED_WINDOWS_PATHS.has(trimEndChars(fullPath.toLowerCase(), '\\'))) {
          throw new Error(`Refusing to delete protected operating system root path: ${fullPath}`);
        }
      } else {
        const cleanCheck = trimEndChars(fullPath, '/') || '/';
        const isProtected =
          osType === 'macos'
            ? PROTECTED_UNIX_PATHS_LOWER.has(cleanCheck.toLowerCase())
            : PROTECTED_UNIX_PATHS.has(cleanCheck);
        if (isProtected) {
          throw new Error(`Refusing to delete protected operating system root path: ${fullPath}`);
        }
      }
      const sep = osType === 'windows' ? '\\' : '/';
      const cleanFull = trimEndChars(fullPath, sep) || fullPath;
      this.fileContentCache.delete(`${deviceId}::${cleanFull}`);
      this.fileContentCache.deleteByPrefix(`${deviceId}::${cleanFull}${sep}`);
      this.fileCache.delete(`${deviceId}::${cleanFull}`);
      this.fileCache.deleteByPrefix(`${deviceId}::${cleanFull}${sep}`);
      let handledNative = false;
      if (agentSocketHub.isNativeVftCapable(deviceId)) {
        const nativeOp = await agentSocketHub.fileOpNative(deviceId, 'delete', fullPath);
        if (nativeOp.supported) {
          if (!nativeOp.ok) {
            throw new Error(nativeOp.error || `Failed to delete '${fullPath}' on endpoint.`);
          }
          handledNative = true;
        }
      }
      if (!handledNative) {
        const delCmd =
          osType === 'windows'
            ? `Remove-Item -LiteralPath ${quotePowerShellLiteral(fullPath)} -Recurse -Force -ErrorAction Stop`
            : `rm -rf -- ${quoteBashLiteral(fullPath)}`;
        const res = await this.executeCommandOnNode(deviceId, delCmd, { runAs: 'system', timeoutMs: 8000, noQueue: true });
        if (!res.live || res.exitCode !== 0) {
          throw new Error(res.output || `Failed to delete '${fullPath}' on endpoint.`);
        }
      }
    } else if (action === 'mkdir') {
      let handledNative = false;
      if (agentSocketHub.isNativeVftCapable(deviceId)) {
        const nativeOp = await agentSocketHub.fileOpNative(deviceId, 'mkdir', fullPath);
        if (nativeOp.supported) {
          if (!nativeOp.ok) {
            throw new Error(nativeOp.error || `Failed to create directory '${fullPath}' on endpoint.`);
          }
          handledNative = true;
        }
      }
      if (!handledNative) {
        const mkdirCmd =
          osType === 'windows'
            ? `New-Item -ItemType Directory -Path ${quotePowerShellLiteral(fullPath)} -Force -ErrorAction Stop | Out-Null`
            : `mkdir -p -- ${quoteBashLiteral(fullPath)}`;
        const res = await this.executeCommandOnNode(deviceId, mkdirCmd, { runAs: 'system', timeoutMs: 7000, noQueue: true });
        if (!res.live || res.exitCode !== 0) {
          throw new Error(res.output || `Failed to create directory '${fullPath}' on endpoint.`);
        }
      }
    } else if (action === 'upload') {
      if (contentBase64 === undefined || contentBase64 === null) {
        throw new Error('Missing base64 file content for upload.');
      }
      const cleanB64 = contentBase64.includes(',') ? contentBase64.split(',').pop()! : contentBase64;
      const buf = Buffer.from(cleanB64, 'base64');
      if (buf.length > 10 * 1024 * 1024) {
        throw new Error('Remote file upload exceeds 10 MB inline transfer limit.');
      }
      const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
      let uploadedViaVft = false;
      if (agentSocketHub.isNativeVftCapable(deviceId)) {
        try {
          await agentSocketHub.streamUploadFileToAgent(deviceId, fullPath, Readable.from(buf), buf.length, sha256);
          uploadedViaVft = true;
        } catch (err: any) {
          if (!err?.fallbackEligible) {
            throw err;
          }
        }
      }
      if (!uploadedViaVft) {
        const b64Safe = buf.toString('base64');
        const chunkLimit = osType === 'windows' ? 16384 : 49152;
        if (b64Safe.length <= chunkLimit) {
          const uploadCmd =
            osType === 'windows'
              ? `[IO.File]::WriteAllBytes(${quotePowerShellLiteral(fullPath)}, [Convert]::FromBase64String('${b64Safe}'))`
              : `{ base64 -d 2>/dev/null || base64 -D; } <<'VITRINE_B64' > ${quoteBashLiteral(fullPath)}\n${b64Safe}\nVITRINE_B64`;
          const res = await this.executeCommandOnNode(deviceId, uploadCmd, { runAs: 'system', timeoutMs: 12000, noQueue: true });
          if (!res.live || res.exitCode !== 0) {
            throw new Error(res.output || `Failed to upload '${fullPath}' to endpoint.`);
          }
        } else {
          const stageToken = crypto.randomBytes(6).toString('hex');
          if (osType === 'windows') {
            const tmpB64Path = `${fullPath}.vitrine-${stageToken}.b64`;
            const tmpLit = quotePowerShellLiteral(tmpB64Path);
            const targetLit = quotePowerShellLiteral(fullPath);
            try {
              for (let i = 0; i < b64Safe.length; i += chunkLimit) {
                const part = b64Safe.slice(i, i + chunkLimit);
                const cmd =
                  i === 0
                    ? `[IO.File]::WriteAllText(${tmpLit}, '${part}')`
                    : `[IO.File]::AppendAllText(${tmpLit}, '${part}')`;
                const chunkRes = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 12000, noQueue: true });
                if (!chunkRes.live || chunkRes.exitCode !== 0) {
                  throw new Error(chunkRes.output || `Chunked upload failed at offset ${i}.`);
                }
              }
              const finCmd = `[IO.File]::WriteAllBytes(${targetLit}, [Convert]::FromBase64String([IO.File]::ReadAllText(${tmpLit})))`;
              const finRes = await this.executeCommandOnNode(deviceId, finCmd, { runAs: 'system', timeoutMs: 15000, noQueue: true });
              if (!finRes.live || finRes.exitCode !== 0) {
                throw new Error(finRes.output || `Failed to finalize uploaded file '${fullPath}'.`);
              }
            } finally {
              await this.executeCommandOnNode(
                deviceId,
                `Remove-Item -LiteralPath ${tmpLit} -Force -ErrorAction SilentlyContinue`,
                { runAs: 'system', timeoutMs: 5000, noQueue: true }
              ).catch(() => {});
            }
          } else {
            const mkRes = await this.executeCommandOnNode(
              deviceId,
              'umask 077 && mktemp -d /tmp/.vitrine-up-XXXXXX',
              { runAs: 'system', timeoutMs: 7000, noQueue: true }
            );
            const stageDir = String(mkRes.output || '').trim().split(/\r?\n/).pop()?.trim() || '';
            if (!mkRes.live || mkRes.exitCode !== 0 || !stageDir.startsWith('/tmp/.vitrine-up-') || /[\s'"`$;&|<>\\]/.test(stageDir)) {
              throw new Error(mkRes.output || 'Failed to allocate private staging directory for upload.');
            }
            const stageDirQ = quoteBashLiteral(stageDir);
            const tmpB64Path = `${stageDir}/payload.b64`;
            const tmpQ = quoteBashLiteral(tmpB64Path);
            const targetQ = quoteBashLiteral(fullPath);
            try {
              for (let i = 0; i < b64Safe.length; i += chunkLimit) {
                const part = b64Safe.slice(i, i + chunkLimit);
                const redir = i === 0 ? '>' : '>>';
                const cmd = `umask 077 && cat <<'VITRINE_B64' ${redir} ${tmpQ}\n${part}\nVITRINE_B64`;
                const chunkRes = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 12000, noQueue: true });
                if (!chunkRes.live || chunkRes.exitCode !== 0) {
                  throw new Error(chunkRes.output || `Chunked upload failed at offset ${i}.`);
                }
              }
              const finRes = await this.executeCommandOnNode(
                deviceId,
                `{ base64 -d ${tmpQ} 2>/dev/null || base64 -D ${tmpQ}; } > ${targetQ}`,
                { runAs: 'system', timeoutMs: 15000, noQueue: true }
              );
              if (!finRes.live || finRes.exitCode !== 0) {
                throw new Error(finRes.output || `Failed to decode uploaded file '${fullPath}'.`);
              }
            } finally {
              await this.executeCommandOnNode(deviceId, `rm -rf -- ${stageDirQ}`, { runAs: 'system', timeoutMs: 5000, noQueue: true }).catch(
                () => {}
              );
            }
          }
        }
      }
      if (buf.length <= 4 * 1024 * 1024) {
        this.fileContentCache.set(`${deviceId}::${fullPath}`, buf);
      } else {
        const sep = osType === 'windows' ? '\\' : '/';
      const cleanFull = trimEndChars(fullPath, sep) || fullPath;
      this.fileContentCache.delete(`${deviceId}::${cleanFull}`);
      this.fileContentCache.deleteByPrefix(`${deviceId}::${cleanFull}${sep}`);
      this.fileCache.delete(`${deviceId}::${cleanFull}`);
      this.fileCache.deleteByPrefix(`${deviceId}::${cleanFull}${sep}`);
      }
    }

    this.fileCache.delete(`${deviceId}::${normalizedDir}`);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote File Operation', ?)
    `).run(`aud-file-${crypto.randomUUID()}`, actorUsername, deviceId, `Executed '${action}' on ${fullPath}`);

    return this.getDirectoryListing(deviceId, normalizedDir);
  }

  public async downloadFile(deviceId: string, filePath: string, actorUsername = 'admin'): Promise<{
    filename: string;
    contentBase64: string;
    size: number;
  }> {
    const osType = this.getDeviceOs(deviceId);
    const cleanPath = canonicalizeRemotePath(filePath, osType);
    const filename =
      (osType === 'windows' ? path.win32.basename(cleanPath) : path.posix.basename(cleanPath)) || 'download.bin';
    const cacheKey = `${deviceId}::${cleanPath}`;

    let buf = this.fileContentCache.get(cacheKey);
    if (!buf && agentSocketHub.isNativeVftCapable(deviceId)) {
      try {
        const dl = await agentSocketHub.streamDownloadFileFromAgent(deviceId, cleanPath);
        if (dl.size > 10 * 1024 * 1024) {
          dl.stream.destroy();
          throw new Error('File exceeds 10MB download limit');
        }
        const chunks: Buffer[] = [];
        let seenBytes = 0;
        for await (const chunk of dl.stream) {
          const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          seenBytes += b.length;
          if (seenBytes > 10 * 1024 * 1024) {
            dl.stream.destroy();
            throw new Error('File exceeds 10MB download limit');
          }
          chunks.push(b);
        }
        buf = Buffer.concat(chunks);
      } catch (err: any) {
        if (!err?.fallbackEligible) {
          throw err;
        }
      }
    }

    if (!buf) {
      const q = quoteBashLiteral(cleanPath);
      const readCmd =
        osType === 'windows'
          ? `$item = Get-Item -LiteralPath ${quotePowerShellLiteral(cleanPath)} -Force -ErrorAction Stop; if ($item.PSIsContainer) { throw 'Path is a directory' }; if ($item.Length -gt 10485760) { throw 'File exceeds 10MB download limit' }; Write-Output 'VITRINE_B64_START'; if ($item.Length -gt 0) { [Convert]::ToBase64String([IO.File]::ReadAllBytes($item.FullName)) }; Write-Output 'VITRINE_B64_END'`
          : `test -f ${q} && [ ! -d ${q} ] && __vsz=$(wc -c < ${q} | tr -d ' ') && [ "$__vsz" -le 10485760 ] && { echo 'VITRINE_B64_START'; if [ "$__vsz" -gt 0 ]; then base64 -w 0 ${q} 2>/dev/null || base64 ${q} | tr -d '\\n'; echo ''; fi; echo 'VITRINE_B64_END'; }`;
      const res = await this.executeCommandOnNode(deviceId, readCmd, { runAs: 'system', timeoutMs: 12000, noQueue: true });
      const rawOut = String(res.output || '');
      const sTag = 'VITRINE_B64_START';
      const eTag = 'VITRINE_B64_END';
      const sIdx = rawOut.indexOf(sTag);
      const eIdx = sIdx >= 0 ? rawOut.indexOf(eTag, sIdx + sTag.length) : -1;
      if (!res.live || res.exitCode !== 0 || sIdx < 0 || eIdx < 0) {
        throw new Error(
          res.output ||
            `Unable to stream remote file '${cleanPath}' — endpoint offline, file missing/unreadable, or exceeds 10 MB limit.`
        );
      }
      const cleaned = rawOut.slice(sIdx + sTag.length, eIdx).replace(/\s+/g, '');
      if (cleaned.length > 0 && !/^[A-Za-z0-9+/=]+$/.test(cleaned)) {
        throw new Error(`Invalid base64 payload received while downloading '${cleanPath}'.`);
      }
      buf = cleaned.length === 0 ? Buffer.alloc(0) : Buffer.from(cleaned, 'base64');
    }

    if (buf.length <= 4 * 1024 * 1024) {
      this.fileContentCache.set(cacheKey, buf);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote File Downloaded', ?)
    `).run(`aud-fget-${crypto.randomUUID()}`, actorUsername, deviceId, `Downloaded ${cleanPath} (${buf.length} bytes)`);

    return {
      filename,
      contentBase64: buf.toString('base64'),
      size: buf.length
    };
  }

  // ============================================================================
  // Endpoint Network Quarantine (Genuine Host Firewall Isolation)
  // ============================================================================
  public async toggleQuarantine(
    deviceId: string,
    quarantine: boolean,
    actorUsername = 'admin'
  ): Promise<{ success: boolean; enforced: boolean; queued?: boolean; detail: string }> {
    const dev = db.prepare('SELECT id, status, os_type FROM devices WHERE id = ?').get(deviceId) as any;
    if (!dev) {
      return { success: false, enforced: false, detail: 'Device not found' };
    }

    const nextStatus = quarantine ? 'isolated' : dev.status === 'isolated' ? 'online' : dev.status || 'offline';

    const osType = this.getDeviceOs(deviceId);
    const settings = (db
      .prepare('SELECT custom_domain, meshcentral_url, installer_service_name, brand_name FROM settings WHERE id = 1')
      .get() || {}) as any;

    let safeServiceName = 'VitrineAgent';
    try {
      const rawSvc =
        settings.installer_service_name ||
        (settings.brand_name ? String(settings.brand_name).replace(/[^a-zA-Z0-9]/g, '') + 'Agent' : '');
      const cleaned = String(rawSvc || '')
        .replace(/[^a-zA-Z0-9_-]/g, '')
        .slice(0, 40);
      if (cleaned) safeServiceName = cleaned;
    } catch {}

    const rawCandidateUrls: Array<string | null | undefined> = [
      settings.custom_domain,
      process.env.VITRINE_PUBLIC_URL,
      process.env.PUBLIC_URL,
      process.env.PORT ? `http://127.0.0.1:${process.env.PORT}` : null
    ];

    const mgmtEndpoints = new Map<string, { hostname: string; port: number; ipFamily: number }>();
    for (const raw of rawCandidateUrls) {
      if (!raw || !String(raw).trim()) continue;
      try {
        const trimmed = String(raw).trim();
        const u = trimmed.includes('://') ? new URL(trimmed) : new URL(`https://${trimmed}`);
        const cleanHost = u.hostname.replace(/^\[|\]$/g, '');
        const ipFamily = net.isIP(cleanHost);
        if (ipFamily === 0 && !/^[a-zA-Z0-9.-]+$/.test(cleanHost)) continue;
        const port = u.port
          ? Number.parseInt(u.port, 10)
          : u.protocol === 'http:' || u.protocol === 'ws:'
            ? 80
            : 443;
        if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
        mgmtEndpoints.set(`${cleanHost.toLowerCase()}:${port}`, { hostname: cleanHost, port, ipFamily });
      } catch {}
    }

    const endpointList = Array.from(mgmtEndpoints.values());
    let cmd = '';

    if (osType === 'windows') {
      const mgmtPsRules = endpointList.map((ep, idx) => {
        if (ep.ipFamily !== 0) {
          return `New-NetFirewallRule -DisplayName 'VitrineQuar-Mgmt-${idx}' -Group 'VitrineQuarantine' -Direction Outbound -Protocol TCP -RemoteAddress ${quotePowerShellLiteral(ep.hostname)} -RemotePort ${ep.port} -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null`;
        }
        const hostLit = quotePowerShellLiteral(ep.hostname);
        return `try { $mIps = @([System.Net.Dns]::GetHostAddresses(${hostLit}) | ForEach-Object { $_.IPAddressToString } | Select-Object -Unique); if ($mIps.Count -gt 0) { New-NetFirewallRule -DisplayName 'VitrineQuar-Mgmt-${idx}' -Group 'VitrineQuarantine' -Direction Outbound -Protocol TCP -RemoteAddress $mIps -RemotePort ${ep.port} -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null } } catch {}`;
      });

      const candidateExePaths = [
        `C:\\Program Files\\${safeServiceName}\\${safeServiceName}.exe`,
        `C:\\Program Files\\${safeServiceName}\\vitrine-agent.exe`,
        `C:\\Program Files\\${safeServiceName}\\vitrine-companion.exe`,
        `C:\\Program Files\\VitrineAgent\\VitrineAgent.exe`,
        `C:\\Program Files\\VitrineAgent\\vitrine-agent.exe`,
        `C:\\Program Files\\VitrineAgent\\vitrine-companion.exe`,
        `C:\\Program Files\\Mesh Agent\\MeshAgent.exe`
      ];
      const staticExeLitList = candidateExePaths.map((p) => quotePowerShellLiteral(p)).join(', ');
      const svcWildcardLit = quotePowerShellLiteral(`${safeServiceName}*`);

      cmd = quarantine
        ? [
            `$__vFwDir = Join-Path $env:ProgramData 'VitrineRMM'; New-Item -ItemType Directory -Path $__vFwDir -Force | Out-Null; $__vFwBak = Join-Path $__vFwDir 'quarantine-fw-backup.json'; if (-not (Test-Path -LiteralPath $__vFwBak)) { Get-NetFirewallProfile -Profile Domain,Public,Private | Select-Object Name, @{N='Enabled';E={[string]$_.Enabled}}, @{N='DefaultInboundAction';E={[string]$_.DefaultInboundAction}}, @{N='DefaultOutboundAction';E={[string]$_.DefaultOutboundAction}} | ConvertTo-Json -Compress | Set-Content -LiteralPath $__vFwBak -Encoding UTF8 -Force }`,
            `Remove-NetFirewallRule -Group 'VitrineQuarantine' -ErrorAction SilentlyContinue`,
            `New-NetFirewallRule -DisplayName 'VitrineQuar-DNS-UDP' -Group 'VitrineQuarantine' -Direction Outbound -Protocol UDP -RemotePort 53 -Action Allow -Profile Any | Out-Null`,
            `New-NetFirewallRule -DisplayName 'VitrineQuar-DNS-TCP' -Group 'VitrineQuarantine' -Direction Outbound -Protocol TCP -RemotePort 53 -Action Allow -Profile Any | Out-Null`,
            `New-NetFirewallRule -DisplayName 'VitrineQuar-DHCP' -Group 'VitrineQuarantine' -Direction Outbound -Protocol UDP -LocalPort 68 -RemotePort 67 -Action Allow -Profile Any | Out-Null`,
            `$procExes = @(Get-Process -Name 'MeshAgent*','VitrineAgent*','vitrine-agent*','vitrine-companion*',${svcWildcardLit} -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Path -Unique | Where-Object { $_ })`,
            `$diskExes = @(${staticExeLitList} | Where-Object { Test-Path -LiteralPath $_ })`,
            `@($procExes + $diskExes | Select-Object -Unique) | ForEach-Object { New-NetFirewallRule -DisplayName "VitrineAllow-$((Split-Path $_ -Leaf))" -Group 'VitrineQuarantine' -Direction Outbound -Program $_ -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null }`,
            ...mgmtPsRules,
            `Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block`
          ].join('; ')
        : `$__vFwBak = Join-Path $env:ProgramData 'VitrineRMM\\quarantine-fw-backup.json'; if (Test-Path -LiteralPath $__vFwBak) { try { $__saved = Get-Content -LiteralPath $__vFwBak -Raw | ConvertFrom-Json; foreach ($p in @($__saved)) { $en = if ($p.Enabled -eq 'False' -or $p.Enabled -eq '0') { 'False' } else { 'True' }; $inAct = if ($p.DefaultInboundAction -in @('Allow','Block','NotConfigured')) { $p.DefaultInboundAction } else { 'Block' }; $outAct = if ($p.DefaultOutboundAction -in @('Allow','Block','NotConfigured')) { $p.DefaultOutboundAction } else { 'Allow' }; Set-NetFirewallProfile -Name $p.Name -Enabled $en -DefaultInboundAction $inAct -DefaultOutboundAction $outAct -ErrorAction SilentlyContinue }; Remove-Item -LiteralPath $__vFwBak -Force -ErrorAction SilentlyContinue } catch { Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow } } else { Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow }; Remove-NetFirewallRule -Group 'VitrineQuarantine' -ErrorAction SilentlyContinue`;
    } else if (osType === 'linux') {
      const v4EndpointStmts: string[] = [];
      const v6EndpointStmts: string[] = [];
      for (const ep of endpointList) {
        const qHost = quoteBashLiteral(ep.hostname);
        if (ep.ipFamily === 4) {
          v4EndpointStmts.push(
            `iptables -A VITRINE_QUAR -p tcp -d ${qHost} --dport ${ep.port} -j ACCEPT`,
            `iptables -A VITRINE_QUAR -p tcp -s ${qHost} --sport ${ep.port} -j ACCEPT`
          );
        } else if (ep.ipFamily === 6) {
          v6EndpointStmts.push(
            `ip6tables -A VITRINE_QUAR -p tcp -d ${qHost} --dport ${ep.port} -j ACCEPT`,
            `ip6tables -A VITRINE_QUAR -p tcp -s ${qHost} --sport ${ep.port} -j ACCEPT`
          );
        } else {
          v4EndpointStmts.push(
            `for ip in $(getent ahostsv4 ${qHost} 2>/dev/null | awk '{print $1}' | sort -u); do iptables -A VITRINE_QUAR -p tcp -d "$ip" --dport ${ep.port} -j ACCEPT; iptables -A VITRINE_QUAR -p tcp -s "$ip" --sport ${ep.port} -j ACCEPT; done`
          );
          v6EndpointStmts.push(
            `for ip6 in $(getent ahostsv6 ${qHost} 2>/dev/null | awk '{print $1}' | sort -u); do ip6tables -A VITRINE_QUAR -p tcp -d "$ip6" --dport ${ep.port} -j ACCEPT; ip6tables -A VITRINE_QUAR -p tcp -s "$ip6" --sport ${ep.port} -j ACCEPT; done`
          );
        }
      }

      if (quarantine) {
        const applyScriptLines = [
          '#!/usr/bin/env bash',
          'set -e',
          'NS4="$(awk \'/^nameserver[ \\t]+([0-9]{1,3}\\.){3}[0-9]{1,3}$/ {print $2}\' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null | sort -u || true)"',
          'NS6="$(awk \'/^nameserver[ \\t]+[0-9a-fA-F:]+$/ && $2 ~ /:/ {print $2}\' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null | sort -u || true)"',
          'iptables -N VITRINE_QUAR 2>/dev/null || iptables -F VITRINE_QUAR',
          'iptables -A VITRINE_QUAR -i lo -j ACCEPT',
          'iptables -A VITRINE_QUAR -o lo -j ACCEPT',
          'iptables -A VITRINE_QUAR -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
          'for ns in $NS4; do iptables -A VITRINE_QUAR -p udp -d "$ns" --dport 53 -j ACCEPT; iptables -A VITRINE_QUAR -p tcp -d "$ns" --dport 53 -j ACCEPT; done',
          'iptables -A VITRINE_QUAR -p udp --sport 68 --dport 67 -j ACCEPT',
          'iptables -A VITRINE_QUAR -p udp --sport 67 --dport 68 -j ACCEPT',
          ...v4EndpointStmts,
          'iptables -A VITRINE_QUAR -j DROP',
          'iptables -C OUTPUT -j VITRINE_QUAR 2>/dev/null || iptables -I OUTPUT 1 -j VITRINE_QUAR',
          'iptables -C INPUT -j VITRINE_QUAR 2>/dev/null || iptables -I INPUT 1 -j VITRINE_QUAR',
          'if command -v ip6tables >/dev/null 2>&1; then',
          '  ip6tables -N VITRINE_QUAR 2>/dev/null || ip6tables -F VITRINE_QUAR',
          '  ip6tables -A VITRINE_QUAR -i lo -j ACCEPT',
          '  ip6tables -A VITRINE_QUAR -o lo -j ACCEPT',
          '  ip6tables -A VITRINE_QUAR -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
          '  for ns6 in $NS6; do ip6tables -A VITRINE_QUAR -p udp -d "$ns6" --dport 53 -j ACCEPT; ip6tables -A VITRINE_QUAR -p tcp -d "$ns6" --dport 53 -j ACCEPT; done',
          '  ip6tables -A VITRINE_QUAR -p udp --sport 546 --dport 547 -j ACCEPT',
          '  ip6tables -A VITRINE_QUAR -p udp --sport 547 --dport 546 -j ACCEPT',
          '  ip6tables -A VITRINE_QUAR -p ipv6-icmp -j ACCEPT',
          ...v6EndpointStmts,
          '  ip6tables -A VITRINE_QUAR -j DROP',
          '  ip6tables -C OUTPUT -j VITRINE_QUAR 2>/dev/null || ip6tables -I OUTPUT 1 -j VITRINE_QUAR',
          '  ip6tables -C INPUT -j VITRINE_QUAR 2>/dev/null || ip6tables -I INPUT 1 -j VITRINE_QUAR',
          'fi',
          'iptables -L VITRINE_QUAR -n >/dev/null 2>&1'
        ];
        const scriptB64 = Buffer.from(applyScriptLines.join('\n') + '\n', 'utf8').toString('base64');
        const unitLines = [
          '[Unit]',
          'Description=Vitrine RMM Host Network Quarantine Persistence',
          'After=network-online.target systemd-resolved.service',
          'Wants=network-online.target',
          '',
          '[Service]',
          'Type=oneshot',
          'RemainAfterExit=yes',
          'ExecStart=/etc/vitrine-quarantine.sh',
          '',
          '[Install]',
          'WantedBy=multi-user.target'
        ];
        const unitB64 = Buffer.from(unitLines.join('\n') + '\n', 'utf8').toString('base64');
        cmd = [
          `umask 077`,
          `printf '%s' '${scriptB64}' | base64 -d > /etc/vitrine-quarantine.sh`,
          `chmod 700 /etc/vitrine-quarantine.sh`,
          `/etc/vitrine-quarantine.sh`,
          `if [ -d /etc/systemd/system ]; then printf '%s' '${unitB64}' | base64 -d > /etc/systemd/system/vitrine-quarantine.service && chmod 644 /etc/systemd/system/vitrine-quarantine.service && systemctl daemon-reload 2>/dev/null || true; systemctl enable vitrine-quarantine.service 2>/dev/null || true; fi`
        ].join(' && ');
      } else {
        cmd = [
          `if command -v systemctl >/dev/null 2>&1; then systemctl disable vitrine-quarantine.service 2>/dev/null || true; fi`,
          `rm -f /etc/systemd/system/vitrine-quarantine.service /etc/vitrine-quarantine.sh`,
          `if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi`,
          `while iptables -D OUTPUT -j VITRINE_QUAR 2>/dev/null; do :; done`,
          `while iptables -D INPUT -j VITRINE_QUAR 2>/dev/null; do :; done`,
          `iptables -F VITRINE_QUAR 2>/dev/null || true`,
          `iptables -X VITRINE_QUAR 2>/dev/null || true`,
          `if command -v ip6tables >/dev/null 2>&1; then while ip6tables -D OUTPUT -j VITRINE_QUAR 2>/dev/null; do :; done; while ip6tables -D INPUT -j VITRINE_QUAR 2>/dev/null; do :; done; ip6tables -F VITRINE_QUAR 2>/dev/null || true; ip6tables -X VITRINE_QUAR 2>/dev/null || true; fi`
        ].join('; ');
      }
    } else {
      const endpointsJsonB64 = Buffer.from(
        JSON.stringify(endpointList.map((e) => ({ h: e.hostname, p: e.port }))),
        'utf8'
      ).toString('base64');
      if (quarantine) {
        const macPy = [
          'import base64, ipaddress, json, os, re, socket, subprocess, sys',
          `eps = json.loads(base64.b64decode("${endpointsJsonB64}").decode("utf-8"))`,
          'nameservers = set()',
          'try:',
          '    with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as f:',
          '        for ln in f:',
          '            parts = ln.strip().split()',
          '            if len(parts) >= 2 and parts[0] == "nameserver":',
          '                try: nameservers.add(str(ipaddress.ip_address(parts[1])))',
          '                except Exception: pass',
          'except Exception: pass',
          'try:',
          '    sc = subprocess.check_output(["scutil", "--dns"], text=True, stderr=subprocess.DEVNULL)',
          '    for m in re.findall(r"nameserver\\[\\d+\\]\\s*:\\s*([^\\s]+)", sc):',
          '        try: nameservers.add(str(ipaddress.ip_address(m)))',
          '        except Exception: pass',
          'except Exception: pass',
          'rules = ["pass quick on lo0 all", "pass out quick proto udp from any port 68 to any port 67"]',
          'for ns in sorted(nameservers):',
          '    rules.append(f"pass out quick proto {{ tcp, udp }} to {ns} port 53")',
          'seen = set()',
          'for e in eps:',
          '    try:',
          '        for info in socket.getaddrinfo(e["h"], e["p"], 0, socket.SOCK_STREAM):',
          '            ip = info[4][0].split("%")[0]',
          '            key = (ip, int(e["p"]))',
          '            if key not in seen:',
          '                seen.add(key)',
          '                rules.append(f"pass out quick proto tcp to {ip} port {int(e[\'p\'])}")',
          '    except Exception: pass',
          'rules.append("block drop quick all")',
          'os.makedirs("/etc/pf.anchors", exist_ok=True)',
          'anchor_path = "/etc/pf.anchors/com.vitrine.quarantine"',
          'with open(anchor_path, "w", encoding="utf-8") as af:',
          '    af.write("\\n".join(rules) + "\\n")',
          'os.chmod(anchor_path, 0o644)',
          'base_pf = ""',
          'if os.path.exists("/etc/pf.conf"):',
          '    with open("/etc/pf.conf", "r", encoding="utf-8", errors="ignore") as bf:',
          '        base_pf = bf.read()',
          'filtered_lines = [ln for ln in base_pf.splitlines() if "com.vitrine.quarantine" not in ln]',
          'out_lines = []',
          'inserted_anchor = False',
          'for ln in filtered_lines:',
          '    if not inserted_anchor and ln.strip().startswith("anchor "):',
          '        out_lines.append(\'anchor "com.vitrine.quarantine"\')',
          '        inserted_anchor = True',
          '    out_lines.append(ln)',
          'if not inserted_anchor:',
          '    out_lines.append(\'anchor "com.vitrine.quarantine"\')',
          'out_lines.append(\'load anchor "com.vitrine.quarantine" from "/etc/pf.anchors/com.vitrine.quarantine"\')',
          'conf_path = "/etc/pf.vitrine-quarantine.conf"',
          'with open(conf_path, "w", encoding="utf-8") as cf:',
          '    cf.write("\\n".join(out_lines) + "\\n")',
          'os.chmod(conf_path, 0o644)',
          'subprocess.run(["pfctl", "-f", conf_path], check=True, capture_output=True, text=True)',
          'subprocess.run(["pfctl", "-e"], capture_output=True, text=True)',
          'info_res = subprocess.run(["pfctl", "-s", "info"], check=True, capture_output=True, text=True)',
          'if "Status: Enabled" not in info_res.stdout:',
          '    raise SystemExit("pfctl failed to enable")',
          'rules_res = subprocess.run(["pfctl", "-a", "com.vitrine.quarantine", "-s", "rules"], check=True, capture_output=True, text=True)',
          'if "block drop" not in rules_res.stdout:',
          '    raise SystemExit("pfctl quarantine anchor verification failed")',
          'print("PF_QUARANTINE_ACTIVE")'
        ].join('\n');
        const macPyB64 = Buffer.from(macPy, 'utf8').toString('base64');
        cmd = `{ base64 -d 2>/dev/null || base64 -D; } <<'VITRINE_PF' | python3 -\n${macPyB64}\nVITRINE_PF`;
      } else {
        cmd = `pfctl -a com.vitrine.quarantine -F all 2>/dev/null || true; pfctl -f /etc/pf.conf 2>/dev/null || true; rm -f /etc/pf.anchors/com.vitrine.quarantine /etc/pf.vitrine-quarantine.conf`;
      }
    }

    const execRes = await this.executeCommandOnNode(deviceId, cmd, { runAs: 'system', timeoutMs: 12000 });
    const enforced = Boolean(execRes && execRes.live && execRes.exitCode === 0);
    if (enforced) {
      db.prepare('UPDATE devices SET quarantined = ?, status = ? WHERE id = ?').run(
        quarantine ? 1 : 0,
        nextStatus,
        deviceId
      );
    }
    const detail = enforced
      ? quarantine
        ? `Host firewall quarantine enforced and verified (${osType}).`
        : `Host firewall quarantine rules removed (${osType}).`
      : execRes?.queued
        ? `Quarantine command queued for next check-in; DB status left unchanged until verified (${osType}).`
        : execRes?.output || `Failed to enforce firewall quarantine on ${osType} endpoint.`;

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      `aud-quar-${crypto.randomUUID()}`,
      actorUsername,
      deviceId,
      enforced
        ? quarantine
          ? 'Cyber Isolation Engaged'
          : 'Cyber Isolation Revoked'
        : execRes?.queued
          ? quarantine
            ? 'Cyber Isolation Queued'
            : 'Cyber Isolation Removal Queued'
          : quarantine
            ? 'Cyber Isolation Failed'
            : 'Cyber Isolation Removal Failed',
      `${enforced ? (quarantine ? 'Engaged' : 'Revoked') : quarantine ? 'Requested' : 'Requested removal of'} host firewall quarantine (${enforced ? 'verified live' : execRes?.queued ? 'queued offline' : 'enforcement failed: ' + detail}).`
    );

    return {
      success: enforced,
      enforced,
      queued: Boolean(execRes?.queued),
      detail
    };
  }

  // ============================================================================
  // Live Remote Event Viewer / journald / Unified Logs
  // ============================================================================
  public async getEventLogs(deviceId: string, channel = 'All', level = 'all', limit = 50): Promise<EventLogItem[]> {
    this.setToolError(deviceId, null);
    const safeLimit = Math.max(1, Math.min(200, Number(limit || 50)));
    const osType = this.getDeviceOs(deviceId);

    if (osType === 'windows') {
      const logName = channel && channel !== 'All' && channel !== 'all' ? channel : 'System';
      const ps = `$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output "__VJ_START__"; Get-WinEvent -LogName ${quotePowerShellLiteral(logName)} -MaxEvents ${safeLimit} -ErrorAction SilentlyContinue | Select-Object RecordId, @{N='TimeIso';E={$_.TimeCreated.ToUniversalTime().ToString('o')}}, ProviderName, Id, LevelDisplayName, LogName, Message | ConvertTo-Json -Compress; Write-Output "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, ps, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const parsed = JSON.parse(extractDelimitedJson(res.output));
          const arr = Array.isArray(parsed) ? parsed : [parsed];
          const items: EventLogItem[] = arr.map((e: any, idx: number) => ({
            id: Number(e.RecordId || idx + 1),
            timeGenerated: String(e.TimeIso || new Date().toISOString()),
            source: String(e.ProviderName || 'Windows'),
            eventId: Number(e.Id || 0),
            level:
              e.LevelDisplayName === 'Critical'
                ? 'Critical'
                : e.LevelDisplayName === 'Error'
                  ? 'Error'
                  : e.LevelDisplayName === 'Warning'
                    ? 'Warning'
                    : 'Information',
            channel: String(e.LogName || logName),
            message: String(e.Message || '').slice(0, 500)
          }));
          const filtered = level && level !== 'all'
            ? items.filter((i) => i.level.toLowerCase() === level.toLowerCase())
            : items;
          return this.attachToolError(filtered, deviceId);
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse live Windows event logs: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live Windows event log query.');
      }
    } else if (osType === 'linux') {
      const py = `echo "__VJ_START__"; python3 -c 'import subprocess,json,datetime; out=subprocess.check_output(["journalctl","-n","${safeLimit}","-o","json","--no-pager"],text=True); items=[]; \nfor idx,l in enumerate(out.splitlines()):\n  try:\n    j=json.loads(l); p=int(j.get("PRIORITY",6)); lvl="Critical" if p<=2 else "Error" if p==3 else "Warning" if p==4 else "Information"; ts=int(j.get("__REALTIME_TIMESTAMP",0))/1e6; iso=datetime.datetime.fromtimestamp(ts,datetime.timezone.utc).isoformat() if ts else ""; items.append({"id":idx+1,"timeGenerated":iso,"source":j.get("SYSLOG_IDENTIFIER") or j.get("_COMM") or "kernel","eventId":int(j.get("_PID",0) or 0),"level":lvl,"channel":"journald","message":str(j.get("MESSAGE",""))[:500]})\n  except Exception: pass\nprint(json.dumps(items))'; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as EventLogItem[];
          if (Array.isArray(items)) {
            const filtered = level && level !== 'all'
              ? items.filter((i) => i.level.toLowerCase() === level.toLowerCase())
              : items;
            return this.attachToolError(filtered, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse Linux journald output: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live journalctl query.');
      }
    } else if (osType === 'macos') {
      const py = `echo "__VJ_START__"; python3 -c 'import subprocess,json; out=subprocess.check_output(["log","show","--style","compact","--last","30m"],text=True,stderr=subprocess.DEVNULL); lines=[l for l in out.splitlines() if l and not l.startswith("Timestamp")][-${safeLimit}:]; items=[]\nfor idx,l in enumerate(lines):\n  parts=l.split(None,4)\n  if len(parts)<5: continue\n  ts=parts[0]+"T"+parts[1]; ty=parts[2]; proc=parts[3]; msg=parts[4]\n  lvl="Critical" if ty=="F" else "Error" if ty=="E" else "Warning" if ty in ("W","A") else "Information"\n  items.append({"id":idx+1,"timeGenerated":ts,"source":proc.split("[")[0],"eventId":0,"level":lvl,"channel":"unified-log","message":msg[:500]})\nprint(json.dumps(items))'; echo "__VJ_END__"`;
      const res = await this.executeCommandOnNode(deviceId, py, { runAs: 'system', timeoutMs: 15000, noQueue: true });
      if (res.live && res.exitCode === 0 && res.output) {
        try {
          const items = JSON.parse(extractDelimitedJson(res.output)) as EventLogItem[];
          if (Array.isArray(items)) {
            const filtered = level && level !== 'all'
              ? items.filter((i) => i.level.toLowerCase() === level.toLowerCase())
              : items;
            return this.attachToolError(filtered, deviceId);
          }
        } catch (err: any) {
          this.setToolError(deviceId, `Failed to parse macOS unified logs: ${err?.message || 'invalid JSON'}`);
        }
      } else if (!res.live || res.exitCode !== 0) {
        this.setToolError(deviceId, res.output || 'Endpoint did not respond to live unified log query.');
      }
    }

    return this.attachToolError([] as EventLogItem[], deviceId);
  }

  // ============================================================================
  // Live MeshCentral 2 Server Discovery & Federation Sync (Groups + Devices!)

  public async handleClientDeletion(
    tenantId: string,
    action: 'uninstall' | 'move_to_unassigned',
    actorUsername = 'admin'
  ): Promise<{ affectedDevices: number; action: string }> {
    const tenant = db.prepare('SELECT id, name, slug, mesh_group_id FROM tenants WHERE id = ?').get(tenantId) as any;
    const devices = db
      .prepare('SELECT id, mesh_node_id, hostname, os_type, status, lifecycle_state, agent_auth_token FROM devices WHERE tenant_id = ?')
      .all(tenantId) as any[];
    const affectedDevices = devices.length;

    if (action === 'uninstall') {
      if (tenant) {
        db.prepare(`
          INSERT OR REPLACE INTO deleted_tenants_tombstones (tenant_id, tenant_name, slug, mesh_group_id, laps_offboard_action)
          VALUES (?, ?, ?, ?, 'remove_account')
        `).run(tenant.id, tenant.name, tenant.slug || tenant.id, tenant.mesh_group_id || null);
      }

      const onlineDispatches: Array<Promise<unknown>> = [];
      for (const d of devices) {
        const vaultRow = db
          .prepare('SELECT account_name FROM laps_vault WHERE device_id = ?')
          .get(d.id) as { account_name?: string } | undefined;
        const lapsAccount = vaultRow?.account_name || 'LocalAdmin';
        const rawTok = d.agent_auth_token ? decryptVaultSecret(String(d.agent_auth_token)) : '';
        const tokenHash = rawTok ? crypto.createHash('sha256').update(rawTok).digest('hex') : null;
        const isOnline = d.lifecycle_state !== 'archived' && (d.status === 'online' || d.status === 'isolated');

        try {
          db.prepare(`
            INSERT OR REPLACE INTO deleted_tenant_device_tombstones (
              device_id, mesh_node_id, hostname, tenant_id, tenant_name, laps_action, laps_account_name, os_type, quiet_offboarded_at, agent_token_hash
            ) VALUES (?, ?, ?, ?, ?, 'remove_account', ?, ?, ?, ?)
          `).run(
            d.id,
            d.mesh_node_id || null,
            d.hostname,
            tenantId,
            tenant?.name || 'Removed Client',
            lapsAccount,
            d.os_type || 'windows',
            isOnline ? new Date().toISOString() : null,
            tokenHash
          );
        } catch {
          db.prepare(`
            INSERT OR REPLACE INTO deleted_tenant_device_tombstones (
              device_id, mesh_node_id, hostname, tenant_id, tenant_name, laps_action, laps_account_name, os_type
            ) VALUES (?, ?, ?, ?, ?, 'remove_account', ?, ?)
          `).run(
            d.id,
            d.mesh_node_id || null,
            d.hostname,
            tenantId,
            tenant?.name || 'Removed Client',
            lapsAccount,
            d.os_type || 'windows'
          );
        }

        // Only dispatch live commands for currently online endpoints; offline endpoints receive
        // `self_uninstall` via deleted_tenant_device_tombstones on reconnect (so ON DELETE CASCADE won't wipe queued tasks).
        if (isOnline) {
          const osType = d.os_type === 'linux' || d.os_type === 'macos' ? d.os_type : 'windows';
          const { targetCmd } = this.buildOffboardCommand(lapsAccount, 'remove_account', osType);
          onlineDispatches.push(
            this.executeCommandOnNode(d.id, targetCmd, { runAs: 'system', timeoutMs: 3000, noQueue: true }).catch(() => null)
          );
        }

        db.prepare(`
          INSERT INTO audit_logs (id, username, device_id, action, details)
          VALUES (?, ?, ?, 'Agent De-provisioned', 'Client removal triggered silent uninstallation of Vitrine agent')
        `).run(`aud-uninst-${crypto.randomUUID()}`, actorUsername, d.id);
      }
      if (onlineDispatches.length > 0) {
        await Promise.race([
          Promise.allSettled(onlineDispatches),
          new Promise<void>((r) => {
            const t = setTimeout(r, 3000);
            if (typeof t.unref === 'function') t.unref();
          })
        ]);
      }
      db.prepare('DELETE FROM devices WHERE tenant_id = ?').run(tenantId);
    } else {
      const unassignedTenant = db.prepare("SELECT id FROM tenants WHERE id = 't-unassigned'").get();
      if (!unassignedTenant) {
        db.prepare(`
          INSERT INTO tenants (id, name, slug, contact_email, device_count)
          VALUES ('t-unassigned', 'Unassigned Endpoints', 'unassigned-endpoints', 'admin@internal', 0)
        `).run();
      }
      db.prepare("UPDATE devices SET tenant_id = 't-unassigned', site_id = NULL WHERE tenant_id = ?").run(tenantId);
      const countRow = db
        .prepare("SELECT COUNT(*) as c FROM devices WHERE tenant_id = 't-unassigned'")
        .get() as { c: number };
      db.prepare("UPDATE tenants SET device_count = ? WHERE id = 't-unassigned'").run(countRow.c);
    }

    db.prepare('DELETE FROM sites WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM tenants WHERE id = ?').run(tenantId);

    return { affectedDevices, action };
  }
}



export const deviceExecutor = new DeviceExecutor();

export const executeOnDevice = (
  deviceId: string,
  command: string,
  options?: { runAs?: 'system' | 'user'; shell?: string; timeoutMs?: number; env?: Record<string, string>; executionId?: string; noQueue?: boolean }
) => deviceExecutor.executeCommandOnNode(deviceId, command, options);
