import { safeJsonParse } from '../../utils/json.js';
import crypto from 'crypto';
import { getUpdateSigningPublicKey, signOtaArtifact } from './updateSigning.js';
import net from 'net';
import fs from 'fs';
import path from 'path';
import { db, APP_VERSION, DATA_DIR_PATH } from '../../db/index.js';
import { encryptVaultSecret, decryptVaultSecret } from '../vault/index.js';
import { codeSigningService } from '../signing/index.js';
import { handleAgentCheckInOrWake } from '../offboarding/index.js';
import { buildEffectiveTrayConfigForDevice, type EffectiveTrayConfigPayload } from '../policy/index.js';
import { recordDeviceTelemetrySample } from '../telemetry/index.js';
import { enqueueDeviceVulnerabilityCheck } from '../vulnerability/osv.js';
import { ingestScriptCustomFieldsFromOutput } from '../automation/customFields.js';
import { ingestCisAuditTaskResult } from '../compliance/cisBenchmarks.js';
import { handleJitTaskCompletion } from '../compliance/jitElevation.js';
import {
  clearOtaPlatformCache,
  compareSemver,
  getTargetVersionForOs,
  isArm64Architecture,
  isWithinMaintenanceWindow,
  resolveEffectiveAgentUpdatePolicy,
  resolveOtaPlatformMeta
} from '../updater/agentRollout.js';
import { cutAtFirst, trailingDigits } from '../../utils/safeTrim.js';

export interface AgentCheckinPayload {
  deviceId?: string;
  hostname?: string;
  osType?: string;
  osVersion?: string;
  osBuild?: string;
  macAddress?: string;
  serialNumber?: string;
  cpuUsage?: number;
  ramUsedGb?: number;
  ramUsage?: number;
  ramTotalGb?: number;
  diskFreeGb?: number;
  diskUsage?: number;
  diskTotalGb?: number;
  edrStatus?: string;
  avStatus?: string;
  bitlockerStatus?: string;
  bitlockerEncrypted?: boolean;
  bitlockerRecoveryKey?: string;
  loggedInUser?: string;
  screenLocked?: boolean;
  atLoginScreen?: boolean;
  isElevated?: boolean;
  uacEnabled?: boolean;
  mdmEnrolled?: boolean;
  mdmProvider?: string;
  eventLogAlerts?: Array<{
    log?: string;
    eventId: number;
    source?: string;
    level?: string;
    message?: string;
    timeCreated?: string;
  }>;
  rebootRequired?: boolean;
  rebootPending?: boolean;
  rebootReasons?: string[];
  osProductKey?: string;
  smartDetails?: Array<Record<string, any>>;
  avProducts?: Array<Record<string, any>>;
  oemDrivers?: Array<Record<string, any>>;
  uptimeSeconds?: number;
  netRxMbps?: number;
  netTxMbps?: number;
  networkMbps?: number;
  hardwareDetails?: Record<string, any>;
  companionVersion?: string;
  trayVersion?: string;
  protocolVersion?: number;
  otaStatus?: string;
  otaRollbackReason?: string;
  agentVariant?: string;
  ipAddress?: string;
  publicIp?: string;
  gatewayIp?: string;
  interfaceName?: string;
  arpNeighbors?: Array<{ ip: string; mac: string }>;
  installedSoftware?: Array<{
    name: string;
    version: string;
    publisher?: string;
    packageManager?: string;
    uninstallCommand?: string;
    /** Debian/Ubuntu source package or Alpine origin; what OSV.dev indexes advisories by. */
    sourceName?: string;
    /** Debian/Ubuntu source version, or RPM epoch:version-release, used for OSV.dev matching. */
    sourceVersion?: string;
  }>;
  /** ID and VERSION_ID from /etc/os-release, used to map the device to an OSV.dev ecosystem. */
  osRelease?: { id?: string; versionId?: string };
}

export interface AgentTaskResultPayload {
  exitCode?: number;
  stdout?: string;
  stderr?: string;
  output?: string;
  status?: 'completed' | 'failed';
  durationMs?: number;
}

/** Packages accepted per check-in (agents send up to this many). */
const MAX_REPORTED_SOFTWARE = 1500;

export function normalizeIpAddress(rawIp?: string | null): string {
  const cleaned = String(rawIp || '').trim();
  if (!cleaned) return '';
  if (cleaned.startsWith('::ffff:')) {
    return cleaned.slice(7).trim();
  }
  return cleaned;
}

export function isLoopbackIp(rawIp?: string | null): boolean {
  const ip = normalizeIpAddress(rawIp).toLowerCase();
  return ip === '127.0.0.1' || ip === '::1' || ip === 'localhost' || ip.startsWith('127.');
}

export function isPrivateOrLoopbackIp(rawIp?: string | null): boolean {
  const ip = normalizeIpAddress(rawIp).toLowerCase();
  if (!ip) return true;
  if (isLoopbackIp(ip)) return true;
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    return ip === '::1' || ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd');
  }
  return true;
}

export function isCgnatIp(rawIp?: string | null): boolean {
  const ip = normalizeIpAddress(rawIp).toLowerCase();
  if (!ip) return false;
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    return parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127;
  }
  return ip.startsWith('fd7a:115c:a1e0:');
}

export function isLinkLocalIp(rawIp?: string | null): boolean {
  const ip = normalizeIpAddress(rawIp).toLowerCase();
  if (!ip) return false;
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    return parts[0] === 169 && parts[1] === 254;
  }
  return ip.startsWith('fe80:');
}

const VIRTUAL_ADAPTER_NAME_RE =
  /\b(tailscale|zerotier|wireguard|wg\d*|utun\d*|tun\d*|tap\d*|docker\d*|virbr\d*|br-|veth|vethernet|hyper-v|wsl|vmware|vmnet|vbox|virtualbox|loopback)/i;

function scoreLanCandidate(ipRaw: string, macRaw?: string | null, adapterName?: string | null, hasGateway?: boolean): number {
  const ip = normalizeIpAddress(ipRaw);
  if (!ip || net.isIP(ip) === 0) return -1;
  if (isLoopbackIp(ip) || isLinkLocalIp(ip)) return 0;
  const mac = String(macRaw || '').trim().toUpperCase();
  const hasRealMac = Boolean(mac && !mac.startsWith('00:00:00:00') && mac !== '00-00-00-00-00-00');
  const isVirtName = Boolean(adapterName && VIRTUAL_ADAPTER_NAME_RE.test(adapterName));
  if (isCgnatIp(ip) || isVirtName) {
    return hasRealMac ? 2 : 1;
  }
  let score = net.isIPv4(ip) ? 5 : 3;
  if (hasRealMac) score += 2;
  if (hasGateway) score += 1;
  return score;
}

export function selectPrimaryLanNetworkInfo(
  reportedIp?: string | null,
  reportedMac?: string | null,
  hardwareDetails?: Record<string, any> | null
): { ipAddress: string; macAddress: string } {
  const normIp = normalizeIpAddress(reportedIp);
  const normMac = String(reportedMac || '').trim();
  const reportedHasRealMac = Boolean(normMac && !normMac.startsWith('00:00:00:00') && normMac !== '00-00-00-00-00-00');

  const adapters: any[] = [
    ...(Array.isArray(hardwareDetails?.network?.adapters) ? hardwareDetails.network.adapters : []),
    ...(Array.isArray(hardwareDetails?.networkAdapters) ? hardwareDetails.networkAdapters : [])
  ];

  const matchedReportedAdapter = normIp
    ? adapters.find((ad) => {
        if (!ad || typeof ad !== 'object') return false;
        const target = normIp.toLowerCase();
        const adV4 = normalizeIpAddress(ad.ipv4 || ad.ipAddress || ad.ip).toLowerCase();
        const adV6 = normalizeIpAddress(ad.ipv6).toLowerCase();
        return (adV4 && adV4 === target) || (adV6 && adV6 === target);
      })
    : undefined;
  const reportedAdapterName = matchedReportedAdapter
    ? String(matchedReportedAdapter.name || matchedReportedAdapter.description || '')
    : undefined;
  const reportedHasGateway = matchedReportedAdapter
    ? Boolean(matchedReportedAdapter.gateway || matchedReportedAdapter.defaultGateway)
    : false;

  let bestScore = scoreLanCandidate(normIp, normMac, reportedAdapterName, reportedHasGateway);
  let bestIp = normIp;
  let bestMac = normMac;

  for (const ad of adapters) {
    if (!ad || typeof ad !== 'object') continue;
    const candidateV4 = normalizeIpAddress(ad.ipv4 || ad.ipAddress || ad.ip);
    const candidateV6 = normalizeIpAddress(ad.ipv6);
    const candidateIp = candidateV4 || candidateV6;
    const candidateMac = String(ad.mac || '').trim();
    const adName = String(ad.name || ad.description || '');
    const hasGateway = Boolean(ad.gateway || ad.defaultGateway);
    const sc = scoreLanCandidate(candidateIp, candidateMac, adName, hasGateway);
    if (sc > bestScore) {
      bestScore = sc;
      bestIp = candidateIp;
      if (candidateMac && !candidateMac.startsWith('00:00:00:00')) {
        bestMac = candidateMac;
      }
    }
  }

  if (adapters.length === 0 && hardwareDetails?.network) {
    const netIp = normalizeIpAddress(
      hardwareDetails.network.primaryIp || hardwareDetails.network.ipAddress || hardwareDetails.network.ipv6
    );
    const netMac = String(hardwareDetails.network.primaryMac || '').trim();
    const sc = scoreLanCandidate(netIp, netMac);
    if (sc > bestScore) {
      bestScore = sc;
      bestIp = netIp;
      if (netMac && !netMac.startsWith('00:00:00:00')) {
        bestMac = netMac;
      }
    }
  }

  if (!reportedHasRealMac && (!bestMac || bestMac.startsWith('00:00:00:00'))) {
    for (const ad of adapters) {
      const candidateMac = String(ad?.mac || '').trim();
      const adName = String(ad?.name || ad?.description || '');
      if (candidateMac && !candidateMac.startsWith('00:00:00:00') && !VIRTUAL_ADAPTER_NAME_RE.test(adName)) {
        bestMac = candidateMac;
        break;
      }
    }
  }

  return { ipAddress: bestIp, macAddress: bestMac };
}

export function resolvePublicIpForDevice(
  reportedPublicIp?: string | null,
  remoteIp?: string | null,
  existingPublicIp?: string | null
): string {
  const normReported = normalizeIpAddress(reportedPublicIp);
  if (normReported && net.isIP(normReported) !== 0 && !isPrivateOrLoopbackIp(normReported)) {
    return normReported;
  }
  const normRemote = normalizeIpAddress(remoteIp);
  if (normRemote && net.isIP(normRemote) !== 0 && !isLoopbackIp(normRemote)) {
    if (!isPrivateOrLoopbackIp(normRemote) || !existingPublicIp) {
      return normRemote;
    }
  }
  if (normReported && net.isIP(normReported) !== 0 && !isLoopbackIp(normReported) && !existingPublicIp) {
    return normReported;
  }
  return '';
}

const otaBinarySha256Cache = new Map<string, { mtimeMs: number; size: number; sha256: string }>();

export function invalidateOtaShaCache(): void {
  otaBinarySha256Cache.clear();
  clearOtaPlatformCache();
}

function getCachedFileSha256(filePath: string): string {
  const st = fs.statSync(filePath);
  const cached = otaBinarySha256Cache.get(filePath);
  if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
    return cached.sha256;
  }
  const sha256 = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
  otaBinarySha256Cache.set(filePath, { mtimeMs: st.mtimeMs, size: st.size, sha256 });
  return sha256;
}

export function hydrateTaskPayloadForDispatch(
  taskType: string,
  rawPayload: Record<string, any> | string | null | undefined,
  isSigningEnabled: boolean
): { payload: Record<string, any>; payload_json: string } {
  const base =
    typeof rawPayload === 'string'
      ? safeJsonParse<Record<string, any>>(rawPayload, {})
      : rawPayload && typeof rawPayload === 'object'
        ? { ...rawPayload }
        : {};

  if (typeof base.resticPasswordEncrypted === 'string' && base.resticPasswordEncrypted) {
    const decryptedPass = decryptVaultSecret(base.resticPasswordEncrypted);
    delete base.resticPasswordEncrypted;
    if (decryptedPass) {
      base.env = { ...(base.env || {}), VITRINE_PARAM_RESTIC_PASSWORD: decryptedPass };
    }
  }

  if (typeof base.adminPasswordEncrypted === 'string' && base.adminPasswordEncrypted) {
    const decryptedAdmin = decryptVaultSecret(base.adminPasswordEncrypted);
    delete base.adminPasswordEncrypted;
    if (decryptedAdmin) base.adminPassword = decryptedAdmin;
  }

  if (base.encryptedEnv) {
    const decryptedEnv: Record<string, string> = {};
    if (typeof base.encryptedEnv === 'string') {
      const jsonStr = decryptVaultSecret(base.encryptedEnv);
      const parsed = safeJsonParse<Record<string, any>>(jsonStr, {});
      for (const [k, v] of Object.entries(parsed)) {
        if (v !== undefined && v !== null) decryptedEnv[k] = String(v);
      }
    } else if (typeof base.encryptedEnv === 'object' && !Array.isArray(base.encryptedEnv)) {
      for (const [k, v] of Object.entries(base.encryptedEnv)) {
        if (typeof v === 'string' && v) {
          const dec = decryptVaultSecret(v);
          if (dec) decryptedEnv[k] = dec;
        }
      }
    }
    delete base.encryptedEnv;
    if (Object.keys(decryptedEnv).length > 0) {
      base.env = { ...(base.env || {}), ...decryptedEnv };
    }
  }

  if (
    !isSigningEnabled &&
    !base.executionPolicy &&
    ['script', 'run_script', 'patch_scan', 'patch_install', 'software_deploy', 'backup_job'].includes(
      String(taskType || '')
    )
  ) {
    base.executionPolicy = 'Bypass';
  }

  return {
    payload: base,
    payload_json: JSON.stringify(base)
  };
}

export function buildPendingTasksPayload(
  pendingTasks: any[],
  isSigningEnabled: boolean
): Array<{ id: string; type: string; task_type: string; payload: Record<string, any>; payload_json: string }> {
  return pendingTasks.map((t) => {
    const hydrated = hydrateTaskPayloadForDispatch(t.task_type, t.payload_json, isSigningEnabled);
    return {
      id: t.id,
      type: t.task_type,
      task_type: t.task_type,
      payload: hydrated.payload,
      payload_json: hydrated.payload_json
    };
  });
}

export function processAgentCheckin(
  dev: any,
  body: AgentCheckinPayload,
  remoteIp: string,
  transport: 'http' | 'wss' = 'http'
) {
  const encryptedRecoveryKey =
    body.bitlockerRecoveryKey && String(body.bitlockerRecoveryKey).trim().length >= 8
      ? encryptVaultSecret(String(body.bitlockerRecoveryKey).trim())
      : null;

  const hwSys = body.hardwareDetails?.system;
  const hwCpu = body.hardwareDetails?.cpu;
  const hwNet = body.hardwareDetails?.network;
  const selectedLan = selectPrimaryLanNetworkInfo(
    body.ipAddress,
    body.macAddress || hwNet?.primaryMac,
    body.hardwareDetails
  );

  const reqIp = normalizeIpAddress(remoteIp);
  const reqIsLoopback = isLoopbackIp(reqIp);
  const rawIp = selectedLan.ipAddress ? normalizeIpAddress(selectedLan.ipAddress) : '';
  const isValidIp = Boolean(rawIp && net.isIP(rawIp) !== 0);
  const reportedIsLoopback = isValidIp ? isLoopbackIp(rawIp) : false;
  const safeCheckinIp = isValidIp && (!reportedIsLoopback || reqIsLoopback) ? rawIp : null;
  const resolvedPublicIp = resolvePublicIpForDevice(body.publicIp, remoteIp, dev.public_ip);

  const effRamTotal =
    body.ramTotalGb != null && Number.isFinite(Number(body.ramTotalGb))
      ? Number(body.ramTotalGb)
      : Number(dev.ram_total_gb || 0);
  const resolvedRamUsedGb =
    body.ramUsedGb != null && Number.isFinite(Number(body.ramUsedGb))
      ? Number(body.ramUsedGb)
      : body.ramUsage != null && Number.isFinite(Number(body.ramUsage)) && effRamTotal > 0
        ? Number(((Number(body.ramUsage) / 100) * effRamTotal).toFixed(2))
        : null;

  const effDiskTotal =
    body.diskTotalGb != null && Number.isFinite(Number(body.diskTotalGb))
      ? Number(body.diskTotalGb)
      : Number(dev.disk_total_gb || 0);
  const resolvedDiskFreeGb =
    body.diskFreeGb != null && Number.isFinite(Number(body.diskFreeGb))
      ? Number(body.diskFreeGb)
      : body.diskUsage != null && Number.isFinite(Number(body.diskUsage)) && effDiskTotal > 0
        ? Number((((100 - Math.min(100, Math.max(0, Number(body.diskUsage)))) / 100) * effDiskTotal).toFixed(2))
        : null;

  const resolvedEdr = body.edrStatus ?? body.avStatus ?? null;
  const resolvedBitlocker =
    body.bitlockerStatus ??
    (body.bitlockerEncrypted !== undefined
      ? body.bitlockerEncrypted
        ? dev.os_type === 'macos'
          ? 'FileVault Enabled'
          : dev.os_type === 'linux'
            ? 'LUKS Encrypted'
            : 'Encrypted (AES-256)'
        : 'Unencrypted'
      : null);

  const rawReboot = body.rebootRequired !== undefined ? body.rebootRequired : body.rebootPending;
  const rebootInt = rawReboot != null ? (rawReboot ? 1 : 0) : null;

  const resolvedSerial = String(hwSys?.serialNumber || body.serialNumber || '').trim();
  const resolvedManufacturer = String(hwSys?.manufacturer || '').trim();
  const resolvedModel = String(hwSys?.model || '').trim();
  const resolvedBiosVer = String(hwSys?.biosVersion || '').trim();
  const resolvedCpuModel = String(hwCpu?.model || '').trim();
  const resolvedCpuCores =
    hwCpu?.logicalCores != null && Number.isFinite(Number(hwCpu.logicalCores)) && Number(hwCpu.logicalCores) > 0
      ? Math.floor(Number(hwCpu.logicalCores))
      : null;
  const resolvedMac = String(selectedLan.macAddress || body.macAddress || hwNet?.primaryMac || '').trim();
  const resolvedVariant = body.agentVariant ? String(body.agentVariant).trim().slice(0, 48) : null;
  const resolvedProtocolVersion =
    body.protocolVersion != null && Number.isInteger(Number(body.protocolVersion)) && Number(body.protocolVersion) >= 1
      ? Math.min(99, Number(body.protocolVersion))
      : null;
  const resolvedTrayVersion =
    typeof body.trayVersion === 'string' && body.trayVersion.trim() ? body.trayVersion.trim().slice(0, 32) : null;
  const rawOtaStatus = typeof body.otaStatus === 'string' ? body.otaStatus.trim().toLowerCase() : '';
  const validOtaStatus =
    rawOtaStatus === 'verified' || rawOtaStatus === 'rolled_back' || rawOtaStatus === 'failed' ? rawOtaStatus : null;
  const rawOtaError =
    validOtaStatus === 'rolled_back' || validOtaStatus === 'failed'
      ? String(body.otaRollbackReason || 'Endpoint watchdog triggered automatic rollback').trim().slice(0, 500)
      : validOtaStatus === 'verified'
        ? ''
        : null;

  let pendingTasks: any[] = [];
  let unreadChats: any[] = [];

  const checkinTx = db.transaction(() => {
    db.prepare(`
      UPDATE devices SET
        status = CASE WHEN quarantined = 1 THEN 'isolated' ELSE 'online' END,
        companion_installed = 1,
        companion_version = COALESCE(?, companion_version),
        os_version = COALESCE(?, os_version),
        os_build = COALESCE(NULLIF(?, ''), os_build),
        ip_address = COALESCE(?, ip_address),
        public_ip = COALESCE(NULLIF(?, ''), public_ip),
        mac_address = COALESCE(NULLIF(?, ''), mac_address),
        serial_number = COALESCE(NULLIF(?, ''), serial_number),
        manufacturer = COALESCE(NULLIF(?, ''), manufacturer),
        model = COALESCE(NULLIF(?, ''), model),
        bios_version = COALESCE(NULLIF(?, ''), bios_version),
        cpu_model = COALESCE(NULLIF(?, ''), cpu_model),
        cpu_cores = COALESCE(?, cpu_cores),
        cpu_usage = COALESCE(?, cpu_usage),
        ram_used_gb = COALESCE(?, ram_used_gb),
        ram_total_gb = COALESCE(?, ram_total_gb),
        disk_free_gb = COALESCE(?, disk_free_gb),
        disk_total_gb = COALESCE(?, disk_total_gb),
        edr_status = COALESCE(?, edr_status),
        bitlocker_status = COALESCE(?, bitlocker_status),
        bitlocker_key = COALESCE(?, bitlocker_key),
        logged_in_user = COALESCE(?, logged_in_user),
        screen_locked = COALESCE(?, screen_locked),
        at_login_screen = COALESCE(?, at_login_screen),
        agent_privilege_mode = COALESCE(?, agent_privilege_mode),
        mdm_compliance_status = COALESCE(NULLIF(?, ''), mdm_compliance_status),
        mdm_provider = CASE
          WHEN ? = 0 THEN ''
          ELSE COALESCE(NULLIF(?, ''), mdm_provider)
        END,
        event_log_alerts_json = COALESCE(?, event_log_alerts_json),
        reboot_required = COALESCE(?, reboot_required),
        pending_reboot = COALESCE(?, pending_reboot),
        pending_reboot_reasons_json = COALESCE(?, pending_reboot_reasons_json),
        os_product_key_encrypted = COALESCE(?, os_product_key_encrypted),
        smart_details_json = COALESCE(?, smart_details_json),
        av_products_json = COALESCE(?, av_products_json),
        oem_drivers_json = COALESCE(?, oem_drivers_json),
        pending_reboot_since = CASE
          WHEN ? = 1 THEN COALESCE(pending_reboot_since, CURRENT_TIMESTAMP)
          WHEN ? = 0 THEN NULL
          ELSE pending_reboot_since
        END,
        uptime_seconds = COALESCE(?, uptime_seconds),
        agent_transport = ?,
        ws_connected = ?,
        agent_binary_variant = COALESCE(NULLIF(?, ''), agent_binary_variant),
        agent_protocol_version = COALESCE(?, agent_protocol_version),
        tray_version = COALESCE(NULLIF(?, ''), tray_version),
        last_ota_status = COALESCE(?, last_ota_status),
        last_ota_at = CASE WHEN ? IS NOT NULL THEN CURRENT_TIMESTAMP ELSE last_ota_at END,
        last_ota_error = CASE WHEN ? = 'verified' THEN NULL WHEN ? IS NOT NULL THEN ? ELSE last_ota_error END,
        last_seen = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(
      body.companionVersion && String(body.companionVersion).trim()
        ? String(body.companionVersion).trim().slice(0, 32)
        : null,
      body.osVersion ?? null,
      body.osBuild ?? '',
      safeCheckinIp,
      resolvedPublicIp,
      resolvedMac,
      resolvedSerial,
      resolvedManufacturer,
      resolvedModel,
      resolvedBiosVer,
      resolvedCpuModel,
      resolvedCpuCores,
      body.cpuUsage != null && Number.isFinite(Number(body.cpuUsage)) ? Number(body.cpuUsage) : null,
      resolvedRamUsedGb,
      body.ramTotalGb != null && Number.isFinite(Number(body.ramTotalGb)) ? Number(body.ramTotalGb) : null,
      resolvedDiskFreeGb,
      body.diskTotalGb != null && Number.isFinite(Number(body.diskTotalGb)) ? Number(body.diskTotalGb) : null,
      resolvedEdr,
      resolvedBitlocker,
      encryptedRecoveryKey,
      body.loggedInUser ?? null,
      typeof body.screenLocked === 'boolean' ? (body.screenLocked ? 1 : 0) : null,
      typeof body.atLoginScreen === 'boolean' ? (body.atLoginScreen ? 1 : 0) : null,
      typeof body.isElevated === 'boolean' ? (body.isElevated ? 'admin' : 'standard') : null,
      typeof body.mdmEnrolled === 'boolean' ? (body.mdmEnrolled ? 'Compliant / Enrolled' : 'Unmanaged') : '',
      body.mdmEnrolled === false ? 0 : 1,
      body.mdmEnrolled === false ? '' : body.mdmProvider ? String(body.mdmProvider).slice(0, 64) : '',
      Array.isArray(body.eventLogAlerts) ? JSON.stringify(body.eventLogAlerts.slice(-50)) : null,
      rebootInt,
      rebootInt,
      Array.isArray(body.rebootReasons) ? JSON.stringify(body.rebootReasons.slice(0, 20)) : null,
      body.osProductKey && String(body.osProductKey).trim() ? encryptVaultSecret(String(body.osProductKey).trim()) : null,
      Array.isArray(body.smartDetails) ? JSON.stringify(body.smartDetails.slice(0, 24)) : null,
      Array.isArray(body.avProducts) ? JSON.stringify(body.avProducts.slice(0, 20)) : null,
      Array.isArray(body.oemDrivers) ? JSON.stringify(body.oemDrivers.slice(0, 80)) : null,
      rebootInt,
      rebootInt,
      body.uptimeSeconds != null && Number.isFinite(Number(body.uptimeSeconds)) ? Math.floor(Number(body.uptimeSeconds)) : null,
      transport,
      transport === 'wss' ? 1 : 0,
      resolvedVariant || '',
      resolvedProtocolVersion,
      resolvedTrayVersion || '',
      validOtaStatus,
      validOtaStatus,
      validOtaStatus,
      validOtaStatus,
      rawOtaError,
      dev.id
    );

    if (validOtaStatus === 'rolled_back' || validOtaStatus === 'verified') {
      try {
        db.prepare(
          `INSERT INTO audit_logs (id, username, device_id, action, details)
           VALUES (?, 'agent-watchdog', ?, ?, ?)`
        ).run(
          `aud-ota-${crypto.randomUUID().slice(0, 8)}`,
          dev.id,
          validOtaStatus === 'verified' ? 'Agent OTA Update Verified' : 'Agent OTA Rolled Back Automatically',
          validOtaStatus === 'verified'
            ? `Endpoint '${dev.hostname || dev.id}' checked in cleanly after OTA update (agent v${body.companionVersion || 'unknown'}).`
            : `Endpoint '${dev.hostname || dev.id}' automatically rolled back OTA update: ${rawOtaError || 'handshake timeout'}.`
        );
      } catch {}
    }

    const parsedNetRx =
      body.netRxMbps != null && Number.isFinite(Number(body.netRxMbps))
        ? Number(body.netRxMbps)
        : body.networkMbps != null && Number.isFinite(Number(body.networkMbps))
          ? Number(body.networkMbps)
          : null;
    const parsedNetTx =
      body.netTxMbps != null && Number.isFinite(Number(body.netTxMbps)) ? Number(body.netTxMbps) : null;

    recordDeviceTelemetrySample(dev.id, {
      cpuUsage: body.cpuUsage != null && Number.isFinite(Number(body.cpuUsage)) ? Number(body.cpuUsage) : null,
      ramUsedGb: resolvedRamUsedGb,
      ramTotalGb: body.ramTotalGb != null && Number.isFinite(Number(body.ramTotalGb)) ? Number(body.ramTotalGb) : null,
      diskFreeGb: resolvedDiskFreeGb,
      diskTotalGb: body.diskTotalGb != null && Number.isFinite(Number(body.diskTotalGb)) ? Number(body.diskTotalGb) : null,
      netRxMbps: parsedNetRx,
      netTxMbps: parsedNetTx,
      uptimeSeconds:
        body.uptimeSeconds != null && Number.isFinite(Number(body.uptimeSeconds))
          ? Math.floor(Number(body.uptimeSeconds))
          : null,
      loggedInUser: body.loggedInUser ?? null,
      hardwareDetails: body.hardwareDetails ?? null
    });

    if (body.gatewayIp || safeCheckinIp || resolvedPublicIp) {
      const lastNet = db
        .prepare('SELECT local_ip, gateway_ip, public_ip FROM network_history WHERE device_id = ? ORDER BY connected_at DESC LIMIT 1')
        .get(dev.id) as { local_ip?: string; gateway_ip?: string; public_ip?: string } | undefined;
      const curIp = safeCheckinIp || dev.ip_address;
      const curPub = resolvedPublicIp || reqIp || '';
      if (
        !lastNet ||
        lastNet.local_ip !== curIp ||
        (body.gatewayIp && lastNet.gateway_ip !== body.gatewayIp) ||
        (curPub && lastNet.public_ip !== curPub)
      ) {
        db.prepare(`
          INSERT INTO network_history (id, device_id, interface_name, local_ip, gateway_ip, public_ip)
          VALUES (?, ?, ?, ?, ?, ?)
        `).run(
          `nh-${crypto.randomUUID().slice(0, 8)}`,
          dev.id,
          body.interfaceName || 'primary',
          curIp,
          body.gatewayIp || '',
          curPub
        );
      }
    }

    if (body.osRelease && typeof body.osRelease === 'object') {
      const relId = String(body.osRelease.id || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 40);
      const relVer = String(body.osRelease.versionId || '').trim().replace(/[^A-Za-z0-9._-]/g, '').slice(0, 40);
      if (relId) {
        db.prepare('UPDATE devices SET os_release_id = ?, os_release_version_id = ? WHERE id = ?').run(relId, relVer || null, dev.id);
      }
    }

    if (Array.isArray(body.installedSoftware)) {
      // A changed version or source package invalidates the stored CVE result for that row.
      const upsertSw = db.prepare(`
        INSERT INTO software_inventory (id, device_id, name, version, publisher, package_manager, uninstall_command, install_date, source_name, source_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, date('now'), ?, ?)
        ON CONFLICT(device_id, name COLLATE NOCASE) DO UPDATE SET
          cve_check_status = CASE WHEN software_inventory.version IS excluded.version
                                   AND COALESCE(software_inventory.source_name, '') = COALESCE(excluded.source_name, '')
                                   AND COALESCE(software_inventory.source_version, '') = COALESCE(excluded.source_version, '')
                                  THEN software_inventory.cve_check_status ELSE 'not_checked' END,
          cve_checked_at = CASE WHEN software_inventory.version IS excluded.version
                                 AND COALESCE(software_inventory.source_name, '') = COALESCE(excluded.source_name, '')
                                 AND COALESCE(software_inventory.source_version, '') = COALESCE(excluded.source_version, '')
                                THEN software_inventory.cve_checked_at ELSE NULL END,
          version = excluded.version,
          source_name = excluded.source_name,
          source_version = excluded.source_version,
          publisher = COALESCE(excluded.publisher, software_inventory.publisher),
          package_manager = COALESCE(NULLIF(excluded.package_manager, ''), software_inventory.package_manager),
          uninstall_command = COALESCE(NULLIF(excluded.uninstall_command, ''), software_inventory.uninstall_command)
      `);
      const reportedNames: string[] = [];
      for (const sw of body.installedSoftware.slice(0, MAX_REPORTED_SOFTWARE)) {
        if (!sw?.name) continue;
        const cleanName = String(sw.name).trim().slice(0, 180);
        if (!cleanName) continue;
        reportedNames.push(cleanName);
        const rawUninst = sw.uninstallCommand ? String(sw.uninstallCommand).trim().slice(0, 500) : '';
        // Strip untrusted HKCU, quotes, grouping, or shell/PowerShell metacharacter uninstall strings at ingestion (C9)
        const safeUninst =
          !rawUninst || /hkcu|\\users\\|[&|;`$><\r\n%'"(){}\u2018\u2019\u201A\u201B\u201C\u201D\0^@#!\[\]]/i.test(rawUninst)
            ? ''
            : rawUninst;
        upsertSw.run(
          `sw-${crypto.randomUUID().slice(0, 8)}`,
          dev.id,
          cleanName,
          String(sw.version || 'unknown').slice(0, 80),
          String(sw.publisher || '').slice(0, 120),
          String(sw.packageManager || '').slice(0, 24),
          safeUninst,
          sw.sourceName ? String(sw.sourceName).trim().slice(0, 180) || null : null,
          sw.sourceVersion ? String(sw.sourceVersion).trim().slice(0, 120) || null : null
        );
      }

      const uniqueNames = Array.from(new Set(reportedNames));
      if (uniqueNames.length > 0) {
        const placeholders = uniqueNames.map(() => '?').join(', ');
        db.prepare(
          `DELETE FROM software_inventory WHERE device_id = ? AND name COLLATE NOCASE NOT IN (${placeholders})`
        ).run(dev.id, ...uniqueNames);
      } else {
        db.prepare('DELETE FROM software_inventory WHERE device_id = ?').run(dev.id);
      }
      const unchecked = db
        .prepare('SELECT 1 FROM software_inventory WHERE device_id = ? AND cve_checked_at IS NULL LIMIT 1')
        .get(dev.id);
      if (unchecked) enqueueDeviceVulnerabilityCheck(dev.id);
    }

    pendingTasks = db
      .prepare(`
        SELECT id, task_type, payload_json, created_at
        FROM agent_tasks
        WHERE device_id = ? AND status = 'queued'
        ORDER BY created_at ASC
        LIMIT 10
      `)
      .all(dev.id) as any[];

    if (pendingTasks.length > 0) {
      const markDispatched = db.prepare(
        "UPDATE agent_tasks SET status = 'dispatched', dispatched_at = CURRENT_TIMESTAMP WHERE id = ?"
      );
      for (const t of pendingTasks) {
        markDispatched.run(t.id);
      }
    }

    unreadChats = db
      .prepare(`
        SELECT id, sender, message, created_at
        FROM chat_messages
        WHERE device_id = ? AND sender_role = 'technician' AND read_status = 0
        ORDER BY created_at ASC
        LIMIT 10
      `)
      .all(dev.id) as any[];
    if (unreadChats.length > 0) {
      const chatIds = unreadChats.map((c) => c.id).filter(Boolean);
      if (chatIds.length > 0) {
        const placeholders = chatIds.map(() => '?').join(', ');
        db.prepare(`UPDATE chat_messages SET read_status = 1 WHERE id IN (${placeholders})`).run(...chatIds);
      }
    }
  });
  checkinTx();

  const lifecycle = handleAgentCheckInOrWake(dev.id, 'wake_checkin');

  let trayConfig: EffectiveTrayConfigPayload | null = null;
  try {
    trayConfig = buildEffectiveTrayConfigForDevice(dev.id);
  } catch {
    trayConfig = null;
  }

  const signingRow =
    ((db.prepare('SELECT code_signing_enabled, code_signing_strict_verify FROM settings WHERE id = 1').get() || {}) as {
      code_signing_enabled?: number;
      code_signing_strict_verify?: number;
    });
  const isSigningEnabled = Boolean(signingRow?.code_signing_enabled);
  const strictVerify = isSigningEnabled && Boolean(signingRow?.code_signing_strict_verify ?? 1);

  // Advertise OTA update if the enrolled native agent's reported version is older than its OS slot's active version
  // and policy permits automated OTA updates (never forcing a mismatch when an OS slot like macOS is still on an older version)
  const reportedVer = cutAtFirst(String(body.companionVersion || '').replace(/^v/i, ''), '-').trim();
  const osTargetVersion = getTargetVersionForOs(dev.os_type);
  const targetVerClean = cutAtFirst(osTargetVersion.replace(/^v/i, ''), '-').trim();
  let otaUpdate: { available: boolean; targetVersion: string; sha256?: string; signed?: boolean; signature?: string } | null = null;
  if (reportedVer && /^\d+\.\d+\.\d+/.test(reportedVer) && compareSemver(reportedVer, targetVerClean) < 0) {
    let policyPermitsOta = true;
    try {
      const updatePolicy = resolveEffectiveAgentUpdatePolicy(dev);
      if (updatePolicy.mode === 'manual_only' || updatePolicy.mode === 'pinned') {
        policyPermitsOta = false;
      } else if (updatePolicy.mode === 'scheduled_window' && !isWithinMaintenanceWindow(updatePolicy)) {
        policyPermitsOta = false;
      }
    } catch {
      policyPermitsOta = true;
    }

    if (policyPermitsOta) {
      const osNorm = String(dev.os_type || '').toLowerCase();
      if (osNorm === 'windows') {
        const winMeta = resolveOtaPlatformMeta('windows', { device: dev });
        if (winMeta && (!strictVerify || winMeta.signed)) {
          try {
            const sha256 = winMeta.filePath && fs.existsSync(winMeta.filePath)
              ? getCachedFileSha256(winMeta.filePath)
              : winMeta.sha256;
            otaUpdate = {
              available: true,
              targetVersion: osTargetVersion,
              sha256,
              signed: winMeta.signed
            };
          } catch {}
        }
      } else if (osNorm === 'macos') {
        const macMeta = resolveOtaPlatformMeta('macos-universal');
        if (macMeta) {
          try {
            const sha256 = macMeta.filePath && fs.existsSync(macMeta.filePath)
              ? getCachedFileSha256(macMeta.filePath)
              : macMeta.sha256;
            otaUpdate = {
              available: true,
              targetVersion: osTargetVersion,
              sha256,
              signed: macMeta.signed
            };
          } catch {}
        }
      } else if (osNorm === 'linux') {
        const isArm = isArm64Architecture(
          `${String(dev.os_version || '')} ${String(dev.cpu_model || '')} ${String(body.osVersion || '')} ${String(body.agentVariant || '')}`
        );
        const isHeadless = String(dev.agent_binary_variant || body.agentVariant || '').includes('headless');
        const linuxPlat = isHeadless
          ? isArm
            ? 'linux-headless-arm64'
            : 'linux-headless-x86_64'
          : isArm
            ? 'linux-arm64'
            : 'linux-x86_64';
        const linuxMeta = resolveOtaPlatformMeta(linuxPlat);
        if (linuxMeta) {
          try {
            const sha256 = linuxMeta.filePath && fs.existsSync(linuxMeta.filePath)
              ? getCachedFileSha256(linuxMeta.filePath)
              : linuxMeta.sha256;
            otaUpdate = {
              available: true,
              targetVersion: osTargetVersion,
              sha256,
              signed: linuxMeta.signed
            };
          } catch {}
        }
      }
    }
  }

  return {
    success: true,
    deviceId: dev.id,
    serverVersion: APP_VERSION,
    protocolVersion: 2,
    supportedProtocolVersions: [1, 2],
    lifecycle,
    trayConfig,
    tasks: buildPendingTasksPayload(pendingTasks, isSigningEnabled),
    unreadChats,
    otaUpdate:
      otaUpdate && otaUpdate.sha256
        ? { ...otaUpdate, signature: signOtaArtifact(otaUpdate.sha256, otaUpdate.targetVersion, Boolean(otaUpdate.signed)) }
        : otaUpdate,
    updateSigningKey: getUpdateSigningPublicKey(),
    timestamp: new Date().toISOString()
  };
}

export function redactSecretStringsSinglePass(text: string, rawSecrets: Iterable<string>): string {
  const uniqueLongestFirst = Array.from(
    new Set(Array.from(rawSecrets).filter((s): s is string => typeof s === 'string' && s.length > 0))
  ).sort((a, b) => b.length - a.length);
  if (uniqueLongestFirst.length === 0 || !text) return text;
  const pattern = uniqueLongestFirst.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  return text.replace(new RegExp(pattern, 'g'), '[REDACTED]');
}

function redactBackupTargetSecrets(
  text: string,
  payload: Record<string, any>,
  taskType?: string,
  deviceTenantId?: string | null
): string {
  if (!text) return text;
  const secrets = new Set<string>();
  const addSecretVariants = (plain: string | null | undefined) => {
    if (!plain || plain.length < 4) return;
    secrets.add(plain);
    const enc = encodeURIComponent(plain);
    if (enc !== plain && enc.length >= 4) secrets.add(enc);
  };
  const isBackupTask = taskType === 'backup_job' || Boolean(payload.backupJobId || payload.jobId);
  if (isBackupTask) {
    try {
      const rows = (deviceTenantId
        ? db
            .prepare(
              'SELECT secret_encrypted, restic_password_encrypted FROM backup_storage_targets WHERE tenant_id IS NULL OR tenant_id = ?'
            )
            .all(deviceTenantId)
        : db
            .prepare('SELECT secret_encrypted, restic_password_encrypted FROM backup_storage_targets WHERE tenant_id IS NULL')
            .all()) as Array<{ secret_encrypted?: string; restic_password_encrypted?: string }>;
      for (const r of rows) {
        for (const enc of [r.secret_encrypted, r.restic_password_encrypted]) {
          if (enc) addSecretVariants(decryptVaultSecret(enc));
        }
      }
    } catch {}
  }
  if (typeof payload.resticPasswordEncrypted === 'string' && payload.resticPasswordEncrypted) {
    addSecretVariants(decryptVaultSecret(payload.resticPasswordEncrypted));
  }
  if (typeof payload.adminPasswordEncrypted === 'string' && payload.adminPasswordEncrypted) {
    addSecretVariants(decryptVaultSecret(payload.adminPasswordEncrypted));
  }
  if (typeof payload.encryptedEnv === 'string' && payload.encryptedEnv) {
    try {
      const decEnv = decryptVaultSecret(payload.encryptedEnv);
      if (decEnv) {
        const parsedEnv = JSON.parse(decEnv);
        if (parsedEnv && typeof parsedEnv === 'object' && !Array.isArray(parsedEnv)) {
          for (const [k, v] of Object.entries(parsedEnv)) {
            if (typeof v === 'string' && v && /(PASS|SECRET|TOKEN|KEY|PW|CRED)/i.test(k)) {
              addSecretVariants(v);
            }
          }
        }
      }
    } catch {}
  } else if (payload.encryptedEnv && typeof payload.encryptedEnv === 'object' && !Array.isArray(payload.encryptedEnv)) {
    for (const [k, v] of Object.entries(payload.encryptedEnv)) {
      if (typeof v === 'string' && v && /(PASS|SECRET|TOKEN|KEY|PW|CRED)/i.test(k)) {
        addSecretVariants(decryptVaultSecret(v));
      }
    }
  }
  return redactSecretStringsSinglePass(text, secrets);
}

function parseResticSummaryOutput(stdout: string): {
  bytesProcessed: number | null;
  snapshotId: string | null;
} {
  let bytesProcessed: number | null = null;
  let snapshotId: string | null = null;
  const candidates = stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith('{'));
  if (stdout.trim().startsWith('{')) candidates.push(stdout.trim());

  for (const line of candidates) {
    try {
      const obj = JSON.parse(line);
      if (!obj || typeof obj !== 'object') continue;
      if (typeof obj.snapshot_id === 'string' && obj.snapshot_id.trim()) {
        snapshotId = obj.snapshot_id.trim().slice(0, 64);
      }
      const rawBytes =
        typeof obj.total_bytes_processed === 'number'
          ? obj.total_bytes_processed
          : typeof obj.original_size === 'number'
            ? obj.original_size
            : null;
      if (rawBytes !== null && Number.isFinite(rawBytes) && rawBytes >= 0) {
        bytesProcessed = Math.round(rawBytes);
      }
    } catch {
      // Ignore non-JSON lines in restic output
    }
  }

  return { bytesProcessed, snapshotId };
}

export function processAgentTaskResult(task: any, body: AgentTaskResultPayload) {
  const payload = safeJsonParse<Record<string, any>>(task.payload_json, {});
  const exitCode = Number(body.exitCode ?? 0);
  const finalStatus = body.status || (exitCode === 0 ? 'completed' : 'failed');
  let deviceTenantId: string | null = task.tenant_id || null;
  if (!deviceTenantId && task.device_id) {
    try {
      deviceTenantId =
        ((db.prepare('SELECT tenant_id FROM devices WHERE id = ?').get(task.device_id) as { tenant_id?: string | null } | undefined)
          ?.tenant_id) ?? null;
    } catch {}
  }
  const stdout = redactBackupTargetSecrets(String(body.stdout ?? body.output ?? ''), payload, task.task_type, deviceTenantId);
  const stderr = redactBackupTargetSecrets(String(body.stderr || ''), payload, task.task_type, deviceTenantId);

  db.prepare(`
    UPDATE agent_tasks
    SET status = ?,
        exit_code = ?,
        stdout = ?,
        stderr = ?,
        result_json = ?,
        completed_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(
    finalStatus,
    exitCode,
    stdout,
    stderr,
    JSON.stringify({ stdout, stderr, exitCode, durationMs: body.durationMs || 0 }),
    task.id
  );

  if (payload.executionId) {
    db.prepare(`
      UPDATE script_executions
      SET status = ?,
          exit_code = ?,
          output = ?,
          stdout = ?,
          stderr = ?,
          duration_ms = COALESCE(?, duration_ms)
      WHERE id = ?
    `).run(
      exitCode === 0 ? 'Completed (Companion)' : 'Failed',
      exitCode,
      [stdout, stderr].filter(Boolean).join('\n'),
      stdout,
      stderr,
      body.durationMs || null,
      payload.executionId
    );

    if (exitCode === 0 && stdout) {
      let scriptConfig: any = null;
      if (payload.scriptId) {
        try {
          scriptConfig = db
            .prepare('SELECT custom_field_key, custom_field_mode, custom_field_pattern FROM scripts WHERE id = ?')
            .get(payload.scriptId);
        } catch {}
      }
      ingestScriptCustomFieldsFromOutput(task.device_id, stdout, scriptConfig || payload);
    }
  }

  if (payload.deploymentId) {
    db.prepare(`
      UPDATE software_deployments
      SET status = ?,
          exit_code = ?,
          output = ?,
          completed_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(
      exitCode === 0 ? 'installed' : 'failed',
      exitCode,
      [stdout, stderr].filter(Boolean).join('\n'),
      payload.deploymentId
    );
  }

  const backupJobId = payload.backupJobId || payload.jobId;
  if (backupJobId) {
    const combinedOut = [stdout, stderr].filter(Boolean).join('\n');
    const resticParsed = parseResticSummaryOutput(stdout);
    const parsedBytes = resticParsed.bytesProcessed;
    const computedSizeGb =
      parsedBytes !== null && parsedBytes > 0 ? Number((parsedBytes / (1024 * 1024 * 1024)).toFixed(4)) : null;
    db.prepare(`
      UPDATE device_backup_jobs
      SET status = ?,
          bytes_processed = COALESCE(?, bytes_processed),
          size_gb = COALESCE(?, size_gb),
          snapshot_id = COALESCE(NULLIF(?, ''), snapshot_id),
          output = ?,
          completed_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(
      exitCode === 0 ? 'completed' : 'failed',
      parsedBytes,
      computedSizeGb,
      resticParsed.snapshotId || '',
      combinedOut,
      backupJobId
    );
  }

  if (task.task_type === 'self_update' && task.device_id) {
    if (finalStatus === 'completed' && exitCode === 0) {
      db.prepare(`
        UPDATE devices
        SET last_ota_status = 'verified',
            last_ota_at = CURRENT_TIMESTAMP,
            last_ota_error = NULL
        WHERE id = ?
      `).run(task.device_id);
    } else {
      const otaError = (stderr || stdout || 'Agent OTA self-update failed').trim().slice(0, 500);
      db.prepare(`
        UPDATE devices
        SET last_ota_status = 'failed',
            last_ota_at = CURRENT_TIMESTAMP,
            last_ota_error = ?
        WHERE id = ?
      `).run(otaError, task.device_id);
    }
  }

  if (task.task_type === 'script' && task.device_id) {
    try {
      ingestCisAuditTaskResult(task, stdout, stderr, finalStatus);
    } catch {}
  }

  if ((task.task_type === 'jit_elevate' || task.task_type === 'jit_revoke') && task.device_id) {
    try {
      handleJitTaskCompletion(task, finalStatus, stdout, stderr);
    } catch {}
  }

  return { success: true, taskId: task.id, status: finalStatus };
}

