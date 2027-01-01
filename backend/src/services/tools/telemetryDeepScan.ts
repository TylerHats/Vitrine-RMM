import crypto from 'crypto';
import { db } from '../../db/index.js';
import { executeOnDevice, deviceExecutor } from '../agent/deviceExecutor.js';
import { evaluateSoftwarePatchAndUninstall } from '../agent/checkinProcessor.js';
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
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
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

# 2. Physical Disk SMART Telemetry (merge Get-PhysicalDisk + Get-Disk + Win32_DiskDrive so no drives are omitted)
$smartList = @()
$normSerFn = {
  param([string]$s)
  if ([string]::IsNullOrWhiteSpace($s)) { return '' }
  $n = ($s -replace '[^a-zA-Z0-9]', '').ToLower()
  if ($n.Length -lt 5 -or $n -match '^[0f]+$') { return '' }
  return $n
}
$wmiPredictByKey = @{}
$wmiSmartByKey = @{}
try {
  Get-CimInstance -Namespace root\\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.InstanceName) {
      $wmiPredictByKey[([string]$_.InstanceName).ToLower()] = [bool]$_.PredictFailure
    }
  }
} catch {}
try {
  Get-CimInstance -Namespace root\\wmi -ClassName MSStorageDriver_ATAPISmartData -ErrorAction SilentlyContinue | ForEach-Object {
    if (-not $_.InstanceName -or -not $_.VendorSpecific) { return }
    $vs = [byte[]]$_.VendorSpecific
    $parsed = @{ tempC = $null; poh = $null; realloc = $null; pending = $null; uncorr = $null }
    for ($off = 2; $off + 11 -lt $vs.Length; $off += 12) {
      $attrId = [int]$vs[$off]
      if ($attrId -eq 0) { continue }
      $rawVal = [uint64]([uint64]$vs[$off + 5] -bor ([uint64]$vs[$off + 6] -shl 8) -bor ([uint64]$vs[$off + 7] -shl 16) -bor ([uint64]$vs[$off + 8] -shl 24))
      if ($attrId -eq 194 -or $attrId -eq 190) {
        $t = [int]$vs[$off + 5]
        if ($t -gt 0 -and $t -lt 120 -and ($attrId -eq 194 -or $parsed.tempC -eq $null)) { $parsed.tempC = $t }
      } elseif ($attrId -eq 9 -and $rawVal -gt 0) {
        $parsed.poh = [long]$rawVal
      } elseif ($attrId -eq 5) {
        $parsed.realloc = [long]$rawVal
      } elseif ($attrId -eq 197) {
        $parsed.pending = [long]$rawVal
      } elseif ($attrId -eq 198) {
        $parsed.uncorr = [long]$rawVal
      }
    }
    $wmiSmartByKey[([string]$_.InstanceName).ToLower()] = $parsed
  }
} catch {}

$evalSmartHealth = {
  param($entry)
  $reasons = @()
  $level = 'healthy'
  $rawH = ([string]$entry.health).Trim()
  $isFlash = (([string]$entry.mediaType) -match 'SSD|SCM') -or (([string]$entry.busType) -match 'NVMe')
  if ($rawH -match 'predict|fail|unhealth|crit') {
    $level = 'critical'
    $reasons += if ($rawH -match 'predict') { 'SMART failure predicted' } else { "OS reported $rawH" }
  } elseif ($rawH -match 'warn|degrad|caution') {
    if ($level -eq 'healthy') { $level = 'warning' }
    $reasons += "OS reported $rawH"
  }
  $realloc = if ($entry.reallocatedSectors -ne $null) { [long]$entry.reallocatedSectors } else { 0 }
  $pending = if ($entry.pendingSectors -ne $null) { [long]$entry.pendingSectors } else { 0 }
  $uncorr = if ($entry.uncorrectableSectors -ne $null) { [long]$entry.uncorrectableSectors } else { 0 }
  if ($realloc -ge 10) { $level = 'critical'; $reasons += "$realloc reallocated sectors" }
  elseif ($realloc -gt 0) { if ($level -eq 'healthy') { $level = 'warning' }; $reasons += "$realloc reallocated sectors" }
  if ($pending -ge 10) { $level = 'critical'; $reasons += "$pending pending sectors" }
  elseif ($pending -gt 0) { if ($level -eq 'healthy') { $level = 'warning' }; $reasons += "$pending pending sectors" }
  if ($uncorr -ge 10) { $level = 'critical'; $reasons += "$uncorr uncorrectable sectors" }
  elseif ($uncorr -gt 0) { if ($level -eq 'healthy') { $level = 'warning' }; $reasons += "$uncorr uncorrectable sectors" }
  $rErr = if ($entry.readErrors -ne $null) { [long]$entry.readErrors } else { 0 }
  $wErr = if ($entry.writeErrors -ne $null) { [long]$entry.writeErrors } else { 0 }
  if (($rErr + $wErr) -ge 50) { $level = 'critical'; $reasons += "$($rErr + $wErr) read/write errors" }
  elseif (($rErr + $wErr) -gt 0) { if ($level -eq 'healthy') { $level = 'warning' }; $reasons += "$($rErr + $wErr) read/write errors" }
  if ($entry.temperatureC -ne $null) {
    $t = [int]$entry.temperatureC
    $critT = if ($isFlash) { 75 } else { 65 }
    $warnT = if ($isFlash) { 65 } else { 52 }
    if ($t -ge $critT) { $level = 'critical'; $reasons += "Critical temp (\${t}C)" }
    elseif ($t -ge $warnT) { if ($level -eq 'healthy') { $level = 'warning' }; $reasons += "Elevated temp (\${t}C)" }
  }
  if ($isFlash -and $entry.wearPct -ne $null) {
    $w = [int]$entry.wearPct
    if ($w -ge 90) { $level = 'critical'; $reasons += "Critical wear (\${w}% used)" }
    elseif ($w -ge 75) { if ($level -eq 'healthy') { $level = 'warning' }; $reasons += "High wear (\${w}% used)" }
  }
  if ($entry.criticalWarning -ne $null -and [int]$entry.criticalWarning -ne 0) {
    $level = 'critical'
    $reasons += "NVMe critical warning (0x$(([int]$entry.criticalWarning).ToString('X2')))"
  }
  if ($entry.mediaErrors -ne $null -and [long]$entry.mediaErrors -gt 0) {
    if ($level -eq 'healthy') { $level = 'warning' }
    $reasons += "$($entry.mediaErrors) NVMe media errors"
  }
  if ($entry.availableSparePct -ne $null -and $entry.availableSpareThresholdPct -ne $null -and [int]$entry.availableSparePct -le [int]$entry.availableSpareThresholdPct) {
    $level = 'critical'
    $reasons += "Available spare low ($($entry.availableSparePct)% <= $($entry.availableSpareThresholdPct)%)"
  }
  $entry.healthLevel = $level
  $entry.healthReasons = @($reasons)
  if ($level -eq 'critical' -and $rawH -notmatch 'predict|fail|unhealth|crit') { $entry.health = 'Critical' }
  elseif ($level -eq 'warning' -and $rawH -notmatch 'warn|degrad|caution') { $entry.health = 'Warning' }
}

$physDisks = @()
$physConsumed = @{}
try {
  Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
    $rel = $null
    try { $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue } catch {}
    $szGb = 0.0
    try { if ($_.Size) { $szGb = [math]::Round(([double]$_.Size / 1GB), 1) } } catch {}
    $devIdStr = ([string]$_.DeviceId).Trim()
    $uidStr = ([string]$_.UniqueId).Trim().ToLower()
    $serStr = ([string]$_.SerialNumber).Trim()
    $nSer = & $normSerFn $serStr
    $mTypeStr = [string]$_.MediaType
    $bTypeStr = [string]$_.BusType
    $isFlash = ($mTypeStr -match 'SSD|SCM') -or ($bTypeStr -match 'NVMe')
    $tempVal = if ($rel -and $rel.Temperature -ne $null -and [int]$rel.Temperature -gt 0 -and [int]$rel.Temperature -lt 120) { [int]$rel.Temperature } else { $null }
    $wearVal = if ($isFlash -and $rel -and $rel.Wear -ne $null -and [int]$rel.Wear -ge 0 -and [int]$rel.Wear -le 100) { [int]$rel.Wear } else { $null }
    $pohVal = if ($rel -and $rel.PowerOnHours -ne $null -and [long]$rel.PowerOnHours -gt 0) { [long]$rel.PowerOnHours } else { $null }
    $physDisks += @{
      deviceId = $devIdStr
      uniqueId = $uidStr
      model = ([string]$_.FriendlyName).Trim()
      modelLow = ([string]$_.FriendlyName).Trim().ToLower()
      manufacturer = ([string]$_.Manufacturer).Trim()
      serialNumber = $serStr
      normSerial = $nSer
      firmwareVersion = ([string]$_.FirmwareVersion).Trim()
      mediaType = $mTypeStr
      busType = $bTypeStr
      health = [string]$_.HealthStatus
      operationalStatus = (@($_.OperationalStatus) -join ', ')
      sizeGb = $szGb
      spindleSpeed = if ($_.SpindleSpeed -ne $null -and [int]$_.SpindleSpeed -gt 0) { [int]$_.SpindleSpeed } else { $null }
      temperatureC = $tempVal
      wearPct = $wearVal
      powerOnHours = $pohVal
      readErrors = if ($rel -and $rel.ReadErrorsTotal -ne $null) { [long]$rel.ReadErrorsTotal } else { $null }
      writeErrors = if ($rel -and $rel.WriteErrorsTotal -ne $null) { [long]$rel.WriteErrorsTotal } else { $null }
      reallocatedSectors = $null
      pendingSectors = $null
      uncorrectableSectors = $null
    }
  }
} catch {}

$seenDiskNumbers = @{}
$seenNormSerials = @{}
$seenUniqueIds = @{}

# Primary pass: enumerate every OS-visible disk via Get-Disk (avoids DeviceId vs Number collisions)
try {
  Get-Disk -ErrorAction SilentlyContinue | ForEach-Object {
    $devIdStr = ([string]$_.Number).Trim()
    $uidStr = ([string]$_.UniqueId).Trim().ToLower()
    $serStr = ([string]$_.SerialNumber).Trim()
    $nSer = & $normSerFn $serStr
    $modelStr = ([string]$_.FriendlyName).Trim()
    $modelLow = $modelStr.ToLower()
    $szGb = 0.0
    try { if ($_.Size) { $szGb = [math]::Round(([double]$_.Size / 1GB), 1) } } catch {}

    # Match to Get-PhysicalDisk ONLY by UniqueId, normalized serial, or exact model+size
    $matchedPd = $null
    $matchedIdx = -1
    for ($i = 0; $i -lt $physDisks.Count; $i++) {
      if ($physConsumed.ContainsKey($i)) { continue }
      $pd = $physDisks[$i]
      if ($uidStr -and $pd.uniqueId -and $uidStr -eq $pd.uniqueId) { $matchedPd = $pd; $matchedIdx = $i; break }
    }
    if (-not $matchedPd -and $nSer) {
      for ($i = 0; $i -lt $physDisks.Count; $i++) {
        if ($physConsumed.ContainsKey($i)) { continue }
        $pd = $physDisks[$i]
        if ($pd.normSerial -and $nSer -eq $pd.normSerial) { $matchedPd = $pd; $matchedIdx = $i; break }
      }
    }
    if (-not $matchedPd -and $modelLow) {
      for ($i = 0; $i -lt $physDisks.Count; $i++) {
        if ($physConsumed.ContainsKey($i)) { continue }
        $pd = $physDisks[$i]
        $tol = [math]::Max(5.0, $szGb * 0.03)
        if ($pd.modelLow -eq $modelLow -and [math]::Abs($szGb - $pd.sizeGb) -le $tol) { $matchedPd = $pd; $matchedIdx = $i; break }
      }
    }
    if ($matchedIdx -ge 0) { $physConsumed[$matchedIdx] = $true }

    if ($devIdStr -ne '') { $seenDiskNumbers[$devIdStr] = $true }
    if ($nSer) { $seenNormSerials[$nSer] = $true }
    if ($uidStr) { $seenUniqueIds[$uidStr] = $true }

    $mfg = ([string]$_.Manufacturer).Trim()
    if (-not $mfg -and $matchedPd) { $mfg = $matchedPd.manufacturer }
    $fw = ([string]$_.FirmwareVersion).Trim()
    if (-not $fw -and $matchedPd) { $fw = $matchedPd.firmwareVersion }
    $serOut = $serStr
    if (-not $serOut -and $matchedPd) { $serOut = $matchedPd.serialNumber }
    $healthOut = if ($_.HealthStatus) { [string]$_.HealthStatus } else { 'Healthy' }
    if ($matchedPd -and $matchedPd.health -and $matchedPd.health -ne 'Healthy' -and $healthOut -eq 'Healthy') { $healthOut = $matchedPd.health }

    $smartList += @{
      deviceId = $devIdStr
      model = if ($modelStr) { $modelStr } elseif ($matchedPd) { $matchedPd.model } else { 'Disk' }
      manufacturer = $mfg
      serialNumber = $serOut
      firmwareVersion = $fw
      mediaType = if ($matchedPd -and $matchedPd.mediaType) { $matchedPd.mediaType } else { 'Unknown' }
      busType = if ($_.BusType) { [string]$_.BusType } elseif ($matchedPd) { $matchedPd.busType } else { 'Unknown' }
      health = $healthOut
      operationalStatus = (@($_.OperationalStatus) -join ', ')
      sizeGb = $szGb
      spindleSpeed = if ($matchedPd) { $matchedPd.spindleSpeed } else { $null }
      temperatureC = if ($matchedPd) { $matchedPd.temperatureC } else { $null }
      wearPct = if ($matchedPd) { $matchedPd.wearPct } else { $null }
      powerOnHours = if ($matchedPd) { $matchedPd.powerOnHours } else { $null }
      readErrors = if ($matchedPd) { $matchedPd.readErrors } else { $null }
      writeErrors = if ($matchedPd) { $matchedPd.writeErrors } else { $null }
    }
  }
} catch {}

# Append any unconsumed physical disks (e.g., raw members of a Storage Pool)
for ($i = 0; $i -lt $physDisks.Count; $i++) {
  if ($physConsumed.ContainsKey($i)) { continue }
  $pd = $physDisks[$i]
  if ($pd.normSerial -and $seenNormSerials.ContainsKey($pd.normSerial)) { continue }
  if ($pd.uniqueId -and $seenUniqueIds.ContainsKey($pd.uniqueId)) { continue }
  if ($pd.normSerial) { $seenNormSerials[$pd.normSerial] = $true }
  if ($pd.uniqueId) { $seenUniqueIds[$pd.uniqueId] = $true }
  $smartList += @{
    deviceId = $pd.deviceId
    model = $pd.model
    manufacturer = $pd.manufacturer
    serialNumber = $pd.serialNumber
    firmwareVersion = $pd.firmwareVersion
    mediaType = $pd.mediaType
    busType = $pd.busType
    health = $pd.health
    operationalStatus = $pd.operationalStatus
    sizeGb = $pd.sizeGb
    spindleSpeed = $pd.spindleSpeed
    temperatureC = $pd.temperatureC
    wearPct = $pd.wearPct
    powerOnHours = $pd.powerOnHours
    readErrors = $pd.readErrors
    writeErrors = $pd.writeErrors
  }
}

# Supplement from Win32_DiskDrive & apply MSStorageDriver_FailurePredictStatus + ATAPI SMART data
try {
  Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object {
    $devIdStr = ([string]$_.Index).Trim()
    $serStr = ([string]$_.SerialNumber).Trim()
    $nSer = & $normSerFn $serStr
    $predictFail = $false
    $ataData = $null
    if ($_.PNPDeviceID) {
      $pnpLow = ([string]$_.PNPDeviceID).ToLower()
      foreach ($k in $wmiPredictByKey.Keys) {
        if ($k.Contains($pnpLow) -and $wmiPredictByKey[$k]) { $predictFail = $true; break }
      }
      foreach ($k in $wmiSmartByKey.Keys) {
        if ($k.Contains($pnpLow)) { $ataData = $wmiSmartByKey[$k]; break }
      }
    }
    if (($devIdStr -ne '' -and $seenDiskNumbers.ContainsKey($devIdStr)) -or ($nSer -and $seenNormSerials.ContainsKey($nSer))) {
      foreach ($entry in $smartList) {
        if (($devIdStr -ne '' -and $entry.deviceId -eq $devIdStr) -or ($nSer -and (& $normSerFn ([string]$entry.serialNumber)) -eq $nSer)) {
          if ($predictFail) { $entry.health = 'Warning (SMART Predict Failure)' }
          if ($ataData) {
            if (($entry.temperatureC -eq $null -or [int]$entry.temperatureC -le 0) -and $ataData.tempC -ne $null) { $entry.temperatureC = $ataData.tempC }
            if (($entry.powerOnHours -eq $null -or [long]$entry.powerOnHours -le 0) -and $ataData.poh -ne $null) { $entry.powerOnHours = $ataData.poh }
            if ($ataData.realloc -ne $null) { $entry.reallocatedSectors = $ataData.realloc }
            if ($ataData.pending -ne $null) { $entry.pendingSectors = $ataData.pending }
            if ($ataData.uncorr -ne $null) { $entry.uncorrectableSectors = $ataData.uncorr }
          }
        }
      }
      return
    }
    $szGb = 0.0
    try { if ($_.Size) { $szGb = [math]::Round(([double]$_.Size / 1GB), 1) } } catch {}
    $healthStr = if ($predictFail) { 'Warning (SMART Predict Failure)' } elseif ($_.Status) { [string]$_.Status } else { 'OK' }
    if ($devIdStr -ne '') { $seenDiskNumbers[$devIdStr] = $true }
    if ($nSer) { $seenNormSerials[$nSer] = $true }
    $smartList += @{
      deviceId = $devIdStr
      model = ([string]$_.Model).Trim()
      manufacturer = ([string]$_.Manufacturer).Trim()
      serialNumber = $serStr
      firmwareVersion = ([string]$_.FirmwareRevision).Trim()
      mediaType = if ($_.MediaType) { [string]$_.MediaType } else { 'Unknown' }
      busType = [string]$_.InterfaceType
      health = if ($healthStr -eq 'OK') { 'Healthy' } else { $healthStr }
      operationalStatus = [string]$_.Status
      sizeGb = $szGb
      spindleSpeed = $null
      temperatureC = if ($ataData) { $ataData.tempC } else { $null }
      wearPct = $null
      powerOnHours = if ($ataData) { $ataData.poh } else { $null }
      readErrors = $null
      writeErrors = $null
      reallocatedSectors = if ($ataData) { $ataData.realloc } else { $null }
      pendingSectors = if ($ataData) { $ataData.pending } else { $null }
      uncorrectableSectors = if ($ataData) { $ataData.uncorr } else { $null }
    }
  }
} catch {}

# Supplement from Storage Spaces virtual disks not already listed
try {
  Get-VirtualDisk -ErrorAction SilentlyContinue | ForEach-Object {
    $uidStr = ([string]$_.UniqueId).Trim().ToLower()
    $vdName = ([string]$_.FriendlyName).Trim()
    if ($uidStr -and $seenUniqueIds.ContainsKey($uidStr)) { return }
    $szGb = 0.0
    try { if ($_.Size) { $szGb = [math]::Round(([double]$_.Size / 1GB), 1) } } catch {}
    if ($uidStr) { $seenUniqueIds[$uidStr] = $true }
    $smartList += @{
      deviceId = ''
      model = if ($vdName) { $vdName } else { 'Storage Spaces Virtual Disk' }
      manufacturer = 'Microsoft'
      serialNumber = ''
      firmwareVersion = ''
      mediaType = 'Virtual'
      busType = 'Spaces'
      health = if ($_.HealthStatus) { [string]$_.HealthStatus } else { 'Healthy' }
      operationalStatus = (@($_.OperationalStatus) -join ', ')
      sizeGb = $szGb
      spindleSpeed = $null
      temperatureC = $null
      wearPct = $null
      powerOnHours = $null
      readErrors = $null
      writeErrors = $null
      reallocatedSectors = $null
      pendingSectors = $null
      uncorrectableSectors = $null
    }
  }
} catch {}

# Native NVMe Controller SMART Log Page 0x02 (exact PercentageUsed, TBW, Available Spare & POH)
try {
  $nvmeTargets = @($smartList | Where-Object { ([string]$_.busType) -match 'NVMe' -and ([string]$_.deviceId) -match '^\\d+$' })
  if ($nvmeTargets.Count -gt 0) {
    if (-not ('VitrineNvmeSmart' -as [type])) {
      Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class VitrineNvmeSmart {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
  private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError = true)]
  private static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
  private static ulong ReadU64(byte[] b, int o) { return BitConverter.ToUInt64(b, o); }
  public static string QueryJson(int diskNum) {
    using (var h = CreateFile(@"\\\\.\\PhysicalDrive" + diskNum, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero)) {
      if (h.IsInvalid) return null;
      const int headerSz = 48; // STORAGE_PROPERTY_QUERY (8) + STORAGE_PROTOCOL_SPECIFIC_DATA (40)
      const int logSz = 512;
      byte[] buf = new byte[headerSz + logSz];
      BitConverter.GetBytes(49).CopyTo(buf, 0);          // StorageDeviceProtocolSpecificProperty
      BitConverter.GetBytes(0).CopyTo(buf, 4);           // PropertyStandardQuery
      BitConverter.GetBytes(3).CopyTo(buf, 8);           // ProtocolTypeNvme
      BitConverter.GetBytes(2).CopyTo(buf, 12);          // NVMeDataTypeLogPage
      BitConverter.GetBytes(0x02).CopyTo(buf, 16);       // Log Page 0x02 (SMART / Health)
      BitConverter.GetBytes(0).CopyTo(buf, 20);          // SubValue
      BitConverter.GetBytes(40).CopyTo(buf, 24);         // ProtocolDataOffset from ProtocolSpecificData start
      BitConverter.GetBytes(logSz).CopyTo(buf, 28);      // ProtocolDataLength
      int ret = 0;
      if (!DeviceIoControl(h, 0x002D1400u, buf, buf.Length, buf, buf.Length, out ret, IntPtr.Zero)) return null;
      int off = 8 + BitConverter.ToInt32(buf, 24);
      if (off < headerSz || off + 192 > buf.Length) return null;
      int critWarn = buf[off + 0];
      int tempK = BitConverter.ToUInt16(buf, off + 1);
      int tempC = (tempK > 273 && tempK < 400) ? (tempK - 273) : 0;
      int spare = buf[off + 3];
      int spareThresh = buf[off + 4];
      int pctUsed = buf[off + 5];
      double readTb = (ReadU64(buf, off + 32) * 512000.0) / 1e12;
      double writeTb = (ReadU64(buf, off + 48) * 512000.0) / 1e12;
      ulong poh = ReadU64(buf, off + 128);
      ulong mediaErr = ReadU64(buf, off + 160);
      return string.Format(System.Globalization.CultureInfo.InvariantCulture,
        "{{\\"crit\\":{0},\\"tempC\\":{1},\\"spare\\":{2},\\"spareThresh\\":{3},\\"wear\\":{4},\\"readTb\\":{5:F3},\\"writeTb\\":{6:F3},\\"poh\\":{7},\\"mediaErr\\":{8}}}",
        critWarn, tempC, spare, spareThresh, pctUsed, readTb, writeTb, poh, mediaErr);
    }
  }
}
"@ -ErrorAction SilentlyContinue
    }
    foreach ($ne in $nvmeTargets) {
      try {
        $j = [VitrineNvmeSmart]::QueryJson([int]$ne.deviceId)
        if ($j) {
          $nv = $j | ConvertFrom-Json
          if ($nv.wear -ne $null -and [int]$nv.wear -ge 0 -and [int]$nv.wear -le 100) { $ne.wearPct = [int]$nv.wear }
          if ($nv.tempC -gt 0 -and $nv.tempC -lt 120) { $ne.temperatureC = [int]$nv.tempC }
          if ($nv.poh -gt 0) { $ne.powerOnHours = [long]$nv.poh }
          if ($nv.writeTb -ge 0) { $ne.dataWrittenTb = [math]::Round([double]$nv.writeTb, 2) }
          if ($nv.readTb -ge 0) { $ne.dataReadTb = [math]::Round([double]$nv.readTb, 2) }
          if ($nv.spare -ge 0 -and $nv.spare -le 100) { $ne.availableSparePct = [int]$nv.spare }
          if ($nv.spareThresh -ge 0 -and $nv.spareThresh -le 100) { $ne.availableSpareThresholdPct = [int]$nv.spareThresh }
          $ne.mediaErrors = [long]$nv.mediaErr
          $ne.criticalWarning = [int]$nv.crit
        }
      } catch {}
    }
  }
} catch {}

foreach ($entry in $smartList) {
  & $evalSmartHealth $entry
}

$smartList = @($smartList | Sort-Object { $n = 0; if ([int]::TryParse([string]$_.deviceId, [ref]$n)) { $n } else { 999 } })
$out.smart = $smartList

# 2b. Per-Volume BitLocker Protection Status & Recovery Key Escrow Map
$blVolStatus = @()
$blKeys = @{}
try {
  Get-BitLockerVolume -ErrorAction SilentlyContinue | ForEach-Object {
    $mp = ([string]$_.MountPoint).Trim().TrimEnd('\\').ToUpper()
    if (-not $mp) { return }
    $vs = [string]$_.VolumeStatus
    $ps = [string]$_.ProtectionStatus
    $pct = if ($_.EncryptionPercentage -ne $null) { [int]$_.EncryptionPercentage } else { $null }
    $rk = ($_.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | Select-Object -First 1).RecoveryPassword
    if ($rk) { $blKeys[$mp] = [string]$rk }
    $st = if ($ps -eq 'On') { 'Encrypted' } elseif ($vs -match 'EncryptionInProgress') { 'Encrypting' } elseif ($vs -match 'DecryptionInProgress') { 'Decrypting' } elseif ($pct -gt 0 -and $ps -eq 'Off') { 'Encrypted (Suspended)' } else { 'Not Encrypted' }
    $blVolStatus += @{
      mount = $mp
      bitlockerStatus = $st
      protectionStatus = if ($ps) { $ps } else { 'Unknown' }
      encryptionPercentage = $pct
      hasRecoveryKey = [bool]$rk
    }
  }
} catch {}
$out.bitlockerVolumes = $blVolStatus
$out.bitlockerRecoveryKeys = $blKeys

# 3. OEM Hardware Drivers
$drvList = @()
try {
  $drvList = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
    Where-Object { $_.DeviceName -and $_.DriverProviderName -and $_.DriverProviderName -ne 'Microsoft' } |
    Select-Object -First 80 | ForEach-Object {
      $dStr = ''
      try {
        if ($_.DriverDate -is [datetime]) { $dStr = $_.DriverDate.ToString('yyyy-MM-dd') }
        elseif ($_.DriverDate) {
          $rawD = [string]$_.DriverDate
          $dStr = if ($rawD.Length -ge 10) { $rawD.Substring(0, 10) } else { $rawD }
        }
      } catch {}
      @{
        device = [string]$_.DeviceName
        provider = [string]$_.DriverProviderName
        version = [string]$_.DriverVersion
        date = $dStr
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
    $psVal = 0
    try { $psVal = [int]$_.productState } catch {}
    $enabled = (($psVal -band 0x1000) -ne 0)
    $upToDate = (($psVal -band 0x10) -eq 0)
    $avList += @{ name = [string]$_.displayName; enabled = $enabled; upToDate = $upToDate; stateHex = ('0x{0:X}' -f $psVal) }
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

# 6. Packages + Silent Uninstall Detection + Winget Available Updates
$wingetUpgrades = @{}
$wingetInstalled = @{}
try {
  $wgCmd = Get-Command winget -ErrorAction SilentlyContinue
  if (-not $wgCmd) {
    $wgCand = Get-ChildItem 'C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_*\\winget.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($wgCand) { $wgCmd = $wgCand }
  }
  if ($wgCmd) {
    $wgExe = if ($wgCmd.Source) { $wgCmd.Source } else { $wgCmd.FullName }
    $wgList = & $wgExe list --accept-source-agreements --disable-interactivity 2>$null
    foreach ($ln in @($wgList)) {
      if ($ln -match '^(.+?)\s{2,}([A-Za-z0-9._-]+\.[A-Za-z0-9._-]+)\s+([^\s]+)(?:\s+([^\s]+))?') {
        $wName = $matches[1].Trim().ToLower()
        $wId = $matches[2].Trim()
        if ($wName) { $wingetInstalled[$wName] = $wId }
      }
    }
    $wgOut = & $wgExe upgrade --accept-source-agreements --disable-interactivity 2>$null
    foreach ($ln in @($wgOut)) {
      if ($ln -match '^(.+?)\s{2,}([A-Za-z0-9._-]+\.[A-Za-z0-9._-]+)\s+([^\s]+)\s+([^\s]+)\s+winget') {
        $uName = $matches[1].Trim().ToLower()
        $uId = $matches[2].Trim()
        $uAvail = $matches[4].Trim()
        if ($uName -and $uAvail) {
          $wingetUpgrades[$uName] = @{ id = $uId; availableVersion = $uAvail }
          $wingetUpgrades[$uId.ToLower()] = @{ id = $uId; availableVersion = $uAvail }
        }
      }
    }
  }
} catch {}

$pkgs = @()
$regPaths = @(
  'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
)
foreach ($rp in $regPaths) {
  Get-ItemProperty $rp -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
    $dName = ([string]$_.DisplayName -replace '[\\x00-\\x1F]', '').Trim()
    if (-not $dName) { return }
    $qUninst = if ($_.QuietUninstallString) { ([string]$_.QuietUninstallString -replace '[\\x00-\\x1F]', '').Trim() } else { '' }
    $rUninst = if ($_.UninstallString) { ([string]$_.UninstallString -replace '[\\x00-\\x1F]', '').Trim() } else { '' }
    $u = if ($qUninst) { $qUninst } else { $rUninst }
    $hasMsi = ($u -match '\\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\}' -or $u -match '(?i)msiexec')
    $hasSilentFlag = ($u -match '(?i)(?:^|\\s)(\\/S|\\/SILENT|\\/VERYSILENT|\\/qn|\\/quiet|-s|--silent|--quiet)(?=\\s|$)')
    $wgId = $null
    $availVer = $null
    $uProv = $null
    $dKey = $dName.ToLower()
    if ($wingetUpgrades.ContainsKey($dKey)) {
      $wgId = $wingetUpgrades[$dKey].id
      $availVer = $wingetUpgrades[$dKey].availableVersion
      $uProv = 'winget'
    } elseif ($wingetInstalled.ContainsKey($dKey)) {
      $wgId = $wingetInstalled[$dKey]
      $uProv = 'winget'
    }
    $pm = if ($uProv) { $uProv } elseif ($hasMsi) { 'msi' } else { 'win32' }
    $silentOk = [bool]($qUninst -or $hasMsi -or $hasSilentFlag -or ($uProv -eq 'winget'))
    $pkgs += @{
      name = $dName
      version = ([string]$_.DisplayVersion -replace '[\\x00-\\x1F]', '').Trim()
      publisher = ([string]$_.Publisher -replace '[\\x00-\\x1F]', '').Trim()
      packageManager = $pm
      uninstallCommand = $u
      quietUninstallString = $qUninst
      silentUninstallSupported = $silentOk
      availableVersion = $availVer
      updateProvider = $uProv
      wingetId = $wgId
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
            "serialNumber": str(node.get("device_serial") or "").strip(),
            "firmwareVersion": str(node.get("device_revision") or "").strip(),
            "busType": str(node.get("device_protocol") or "").strip(),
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
    outdated = {}
    try:
      bo = json.loads(subprocess.check_output(["brew", "outdated", "--json=v2"], stderr=subprocess.DEVNULL, text=True))
      for f in bo.get("formulae", []):
        if f.get("name") and f.get("current_version"):
          outdated[f["name"]] = str(f["current_version"])
      for c in bo.get("casks", []):
        if c.get("name") and c.get("current_version"):
          outdated[c["name"]] = str(c["current_version"])
    except Exception: pass
    bw = subprocess.check_output(["brew", "list", "--versions"], stderr=subprocess.DEVNULL, text=True)
    for l in bw.splitlines():
      p = l.split()
      if p:
        out["packages"].append({
          "name": p[0],
          "version": p[1] if len(p)>1 else "",
          "publisher": "Homebrew",
          "packageManager": "brew",
          "uninstallCommand": f"brew uninstall {p[0]}",
          "availableVersion": outdated.get(p[0]),
          "updateProvider": "brew",
          "silentUninstallSupported": True
        })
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
          "serialNumber": str(d.get("serial_number") or "").strip(),
          "firmwareVersion": str(d.get("firmware_version") or "").strip(),
          "busType": str(d.get("device", {}).get("protocol") or d.get("device", {}).get("type") or "").strip(),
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
    lb = subprocess.check_output(["lsblk", "-d", "-b", "-J", "-o", "NAME,MODEL,SERIAL,REV,TRAN,SIZE,STATE,ROTA"], stderr=subprocess.DEVNULL, text=True)
    for bd in json.loads(lb).get("blockdevices", []):
      name = str(bd.get("name") or "")
      if not name or name.startswith(("loop", "ram", "sr", "dm-")): continue
      state = str(bd.get("state") or "").strip().lower()
      health = "Warning" if state in ("offline", "failed", "faulty", "dead", "blocked") else "Unknown"
      tran = str(bd.get("tran") or "").lower()
      sz = bd.get("size")
      out["smart"].append({
        "model": str(bd.get("model") or name).strip(),
        "serialNumber": str(bd.get("serial") or "").strip(),
        "firmwareVersion": str(bd.get("rev") or "").strip(),
        "busType": tran.upper() if tran else "",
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
  apt_avail = {}
  try:
    au = subprocess.check_output(["apt", "list", "--upgradable"], stderr=subprocess.DEVNULL, text=True)
    for l in au.splitlines():
      if "/" in l and "[" in l:
        pkg_n = l.split("/", 1)[0].strip()
        rest = l.split(None, 2)
        if len(rest) >= 2 and pkg_n:
          apt_avail[pkg_n] = rest[1].strip()
  except Exception: pass
  try:
    dq = subprocess.check_output(["dpkg-query", "-W", "-f=\${Package}\\t\${Version}\\t\${Maintainer}\\t\${source:Package}\\t\${source:Version}\\n"], stderr=subprocess.DEVNULL, text=True)
    for l in dq.splitlines()[:2000]:
      c = l.split("\\t")
      if len(c) >= 2: out["packages"].append({"name": c[0], "version": c[1], "publisher": c[2] if len(c)>2 else "apt", "packageManager": "apt", "uninstallCommand": f"DEBIAN_FRONTEND=noninteractive apt-get remove -y {c[0]}", "sourceName": c[3] if len(c)>3 else "", "sourceVersion": c[4] if len(c)>4 else "", "availableVersion": apt_avail.get(c[0]), "updateProvider": "apt", "silentUninstallSupported": True})
  except Exception: pass
elif shutil.which("rpm"):
  dnf_avail = {}
  if shutil.which("dnf"):
    try:
      du = subprocess.run(["dnf", "-q", "check-update"], capture_output=True, text=True, timeout=15)
      for l in (du.stdout or "").splitlines():
        p = l.split()
        if len(p) >= 2 and "." in p[0]:
          dnf_avail[p[0].rsplit(".", 1)[0]] = p[1]
    except Exception: pass
  try:
    rq = subprocess.check_output(["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\t%{EPOCH}\\n"], stderr=subprocess.DEVNULL, text=True)
    for l in rq.splitlines()[:2000]:
      c = l.split("\\t")
      if len(c) >= 2:
        ep = c[3].strip() if len(c)>3 else ""
        evr = (ep + ":" + c[1]) if ep and ep != "(none)" and ep != "0" else c[1]
        out["packages"].append({"name": c[0], "version": c[1], "publisher": c[2] if len(c)>2 else "dnf", "packageManager": "dnf", "uninstallCommand": f"dnf remove -y {c[0]}", "sourceVersion": evr, "availableVersion": dnf_avail.get(c[0]), "updateProvider": "dnf", "silentUninstallSupported": True})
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

  // Per-volume BitLocker encryption status (no plaintext keys stored in hardware_details_json)
  const blVolArr = Array.isArray(parsed.bitlockerVolumes) ? parsed.bitlockerVolumes : [];
  const rawBlKeys =
    parsed.bitlockerRecoveryKeys && typeof parsed.bitlockerRecoveryKeys === 'object'
      ? Object.entries(parsed.bitlockerRecoveryKeys).reduce<Record<string, string>>((acc, [mp, kv]) => {
          const cleanMp = String(mp || '').trim().toUpperCase();
          const cleanKey = String(kv || '').trim();
          if (cleanMp && cleanKey.length >= 8) acc[cleanMp] = cleanKey;
          return acc;
        }, {})
      : {};
  const encBlKey =
    Object.keys(rawBlKeys).length > 0
      ? encryptVaultSecret(JSON.stringify({ __volumes: rawBlKeys }))
      : null;

  let mergedHwJson: string | null = null;
  if (blVolArr.length > 0) {
    try {
      const existingHw = JSON.parse(String(dev.hardware_details_json || '{}'));
      const blByMount = new Map<string, any>();
      for (const bv of blVolArr) {
        const mp = String(bv?.mount || '').trim().toUpperCase();
        if (mp) blByMount.set(mp, bv);
      }
      const existingVols = Array.isArray(existingHw?.storage?.volumes) ? existingHw.storage.volumes : [];
      if (existingVols.length > 0) {
        const nextVols = existingVols.map((v: any) => {
          const mp = String(v?.mount || '').trim().toUpperCase();
          const bl = blByMount.get(mp);
          return bl
            ? {
                ...v,
                bitlockerStatus: String(bl.bitlockerStatus || 'Unknown'),
                protectionStatus: String(bl.protectionStatus || 'Unknown'),
                encryptionPercentage: bl.encryptionPercentage ?? null,
                hasRecoveryKey: Boolean(bl.hasRecoveryKey)
              }
            : v;
        });
        existingHw.storage = { ...(existingHw.storage || {}), volumes: nextVols };
        mergedHwJson = JSON.stringify(existingHw);
      }
    } catch {
      mergedHwJson = null;
    }
  }

  db.prepare(`
    UPDATE devices SET
      os_product_key_encrypted = COALESCE(?, os_product_key_encrypted),
      bitlocker_key = COALESCE(?, bitlocker_key),
      hardware_details_json = COALESCE(?, hardware_details_json),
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
    encBlKey,
    mergedHwJson,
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
          cve_count = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                            AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                           THEN cve_count ELSE 0 END,
          highest_cvss = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                               AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                              THEN highest_cvss ELSE 0.0 END,
          cve_list_json = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                                AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                               THEN cve_list_json ELSE '[]' END,
          cve_details_json = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                                   AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                                  THEN cve_details_json ELSE NULL END,
          cve_source = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                             AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                            THEN cve_source ELSE NULL END,
          kev_count = CASE WHEN version IS @ver AND COALESCE(source_name, '') = COALESCE(@src, '')
                            AND COALESCE(source_version, '') = COALESCE(@srcVer, '')
                           THEN kev_count ELSE 0 END,
          version = @ver, publisher = @pub, package_manager = @pm, uninstall_command = @unCmd,
          source_name = @src, source_version = @srcVer,
          available_version = @availVer, update_provider = COALESCE(@updProv, update_provider),
          silent_uninstall_supported = @silentOk, auto_patchable = @autoPatch
        WHERE id = @id
      `);
      const insertStmt = db.prepare(`
        INSERT INTO software_inventory (
          id, device_id, name, version, publisher, package_manager, uninstall_command, install_date,
          source_name, source_version, available_version, update_provider, silent_uninstall_supported, auto_patchable
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, date('now'), ?, ?, ?, ?, ?, ?)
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
        const src = String(pkg.sourceName || '').trim().slice(0, 180) || null;
        const srcVer = String(pkg.sourceVersion || '').trim().slice(0, 120) || null;
        const caps = evaluateSoftwarePatchAndUninstall(
          {
            version: ver,
            packageManager: pm,
            uninstallCommand: pkg.uninstallCommand,
            quietUninstallString: pkg.quietUninstallString,
            silentUninstallSupported: pkg.silentUninstallSupported,
            availableVersion: pkg.availableVersion,
            updateProvider: pkg.updateProvider,
            wingetId: pkg.wingetId
          },
          dev.os_type
        );
        const existingId = existingByName.get(lname);
        if (existingId) {
          updateStmt.run({
            ver,
            pub,
            pm,
            unCmd: caps.safeUninstallCmd,
            src,
            srcVer,
            availVer: caps.availableVersion,
            updProv: caps.updateProvider,
            silentOk: caps.silentUninstallSupported,
            autoPatch: caps.autoPatchable,
            id: existingId
          });
        } else {
          insertStmt.run(
            `sw-${crypto.randomUUID().slice(0, 8)}`,
            dev.id,
            name,
            ver,
            pub,
            pm,
            caps.safeUninstallCmd,
            src,
            srcVer,
            caps.availableVersion,
            caps.updateProvider,
            caps.silentUninstallSupported,
            caps.autoPatchable
          );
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

export async function runLiveRefreshForDevice(deviceId: string): Promise<{
  success: boolean;
  telemetrySampled: boolean;
  deepScanSucceeded: boolean;
  device?: any;
  hardware?: any;
  extendedTelemetry?: {
    hasOsProductKey: boolean;
    smartDetails: Array<Record<string, unknown>>;
    avProducts: Array<Record<string, unknown>>;
    oemDrivers: Array<Record<string, unknown>>;
    pendingRebootReasons: string[];
  };
  software?: any[];
  telemetryResult?: { sampled: boolean; sample?: any; reason?: string };
  deepScanResult?: DeepScanResult;
  error?: string;
}> {
  const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(deviceId) as any;
  if (!dev) {
    return { success: false, telemetrySampled: false, deepScanSucceeded: false, error: 'Device not found.' };
  }
  if ((dev.lifecycle_state || 'active') !== 'active') {
    return { success: false, telemetrySampled: false, deepScanSucceeded: false, error: 'Device is archived.' };
  }
  if (dev.status !== 'online' && dev.status !== 'isolated') {
    return { success: false, telemetrySampled: false, deepScanSucceeded: false, error: `Device is ${dev.status || 'offline'}.` };
  }

  const [telemetryResult, deepScanResult] = await Promise.all([
    deviceExecutor.sampleLiveTelemetry(deviceId, { includeDetailedHardware: true, forceHistoryInsert: true }),
    runDeepHardwareAndPackageScan(dev)
  ]);

  const refreshedDev = db.prepare('SELECT * FROM devices WHERE id = ?').get(deviceId) as any;
  const parseJsonSafe = <T>(raw: any, fallback: T): T => {
    if (!raw || typeof raw !== 'string') return fallback;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return fallback;
    }
  };
  const hardware = parseJsonSafe<Record<string, any>>(refreshedDev?.hardware_details_json, {});
  const software = db
    .prepare('SELECT * FROM software_inventory WHERE device_id = ? ORDER BY name ASC')
    .all(deviceId) as any[];
  const extendedTelemetry = {
    hasOsProductKey: Boolean(refreshedDev?.os_product_key_encrypted),
    smartDetails: parseJsonSafe<Array<Record<string, unknown>>>(refreshedDev?.smart_details_json, []),
    avProducts: parseJsonSafe<Array<Record<string, unknown>>>(refreshedDev?.av_products_json, []),
    oemDrivers: parseJsonSafe<Array<Record<string, unknown>>>(refreshedDev?.oem_drivers_json, []),
    pendingRebootReasons: parseJsonSafe<string[]>(refreshedDev?.pending_reboot_reasons_json, [])
  };

  if (refreshedDev && 'agent_auth_token' in refreshedDev) delete refreshedDev.agent_auth_token;
  if (refreshedDev && 'agent_token_hash' in refreshedDev) delete refreshedDev.agent_token_hash;
  if (refreshedDev && 'bitlocker_key' in refreshedDev) delete refreshedDev.bitlocker_key;
  if (refreshedDev && 'os_product_key_encrypted' in refreshedDev) delete refreshedDev.os_product_key_encrypted;

  const success = Boolean(telemetryResult.sampled || deepScanResult.success);
  return {
    success,
    telemetrySampled: Boolean(telemetryResult.sampled),
    deepScanSucceeded: Boolean(deepScanResult.success),
    device: refreshedDev || undefined,
    hardware,
    extendedTelemetry,
    software,
    telemetryResult,
    deepScanResult,
    ...(success
      ? {}
      : { error: deepScanResult.error || telemetryResult.reason || 'Live refresh failed.' })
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
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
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
