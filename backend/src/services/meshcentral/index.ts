import WebSocket from 'ws';
import crypto from 'crypto';
import dns from 'dns';
import net from 'net';
import { db } from '../../db/index.js';
import {
  decryptVaultSecret,
  isBlockedOutboundIp,
  isLoopbackIntegrationAllowed,
  safeOutboundFetch,
  validateOutboundHostSafety
} from '../vault/index.js';
import { installerGenerator } from '../agent/installerGenerator.js';

export interface MeshGroup {
  meshid: string;
  name: string;
  desc?: string;
  deviceCount?: number;
}

export interface DiscoveredMeshAgent {
  nodeId: string;
  hostname: string;
  meshId: string;
  meshName: string;
  osDesc: string;
  osType: 'windows' | 'linux' | 'macos';
  ipAddress: string;
  online: boolean;
  serialNumber?: string;
  manufacturer?: string;
  model?: string;
  cpuModel?: string;
  cpuCores?: number;
  ramTotalGb?: number;
  ramUsedGb?: number;
  diskTotalGb?: number;
  diskFreeGb?: number;
  macAddress?: string;
  biosVersion?: string;
  tpmVersion?: string;
  osBuild?: string;
  hardwareDetails?: Record<string, any>;
  amtSupported?: boolean;
  intelAmtEnabled?: boolean;
  amtProvisioned?: boolean;
  amtVersion?: string;
  edrName?: string;
  edrStatus?: string;
  pendingReboot?: boolean;
  loggedInUser?: string;
  agentPrivilegeMode?: 'standard_user' | 'elevated_admin' | 'system_service';
}

export interface MeshDiscoveryReport {
  reachable: boolean;
  authenticated: boolean;
  source: 'live_ws_control' | 'http_rest_api' | 'unreachable';
  serverUrl: string;
  latencyMs: number;
  error?: string;
  groups: MeshGroup[];
  agents: DiscoveredMeshAgent[];
}

function buildPinnedWsLookup(resolvedAddresses?: string[]) {
  if (!resolvedAddresses || resolvedAddresses.length === 0) return undefined;
  const pinnedIp = resolvedAddresses[0];
  const pinnedFamily = net.isIP(pinnedIp) === 6 ? 6 : 4;
  return (
    _host: string,
    lookupOpts: dns.LookupOptions,
    cb: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
  ) => {
    if (lookupOpts && lookupOpts.all) {
      cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
    } else {
      cb(null, pinnedIp, pinnedFamily);
    }
  };
}

function isLoopbackExactHostname(rawUrl: string): boolean {
  try {
    const h = new URL(rawUrl).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return h === 'localhost' || h === '127.0.0.1' || h === '::1';
  } catch {
    return false;
  }
}

function shouldAllowInsecureMeshTls(allowSelfSigned: boolean | undefined, rawUrl: string): boolean {
  return Boolean(
    allowSelfSigned ||
      process.env.MESHCENTRAL_ALLOW_SELF_SIGNED === 'true' ||
      (isLoopbackIntegrationAllowed() &&
        process.env.MESHCENTRAL_ALLOW_LOOPBACK_SELF_SIGNED === 'true' &&
        isLoopbackExactHostname(rawUrl))
  );
}

function validateMeshServerUrl(rawUrl: string): {
  ok: boolean;
  normalized?: string;
  loginKey?: string;
  error?: string;
} {
  try {
    const parsed = new URL(rawUrl.trim());
    if (!['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol)) {
      return { ok: false, error: 'MeshCentral URL must start with http://, https://, ws://, or wss://.' };
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (
      host === '169.254.169.254' ||
      host.startsWith('169.254.') ||
      host === 'metadata.google.internal' ||
      host === '100.100.100.200' ||
      host.startsWith('fe80:') ||
      (net.isIP(host) !== 0 && isBlockedOutboundIp(host, { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }))
    ) {
      return { ok: false, error: 'Link-local and cloud metadata addresses are blocked.' };
    }
    const loginKey = parsed.searchParams.get('key') || undefined;
    return { ok: true, normalized: parsed.origin, loginKey };
  } catch {
    return { ok: false, error: 'Invalid MeshCentral URL format.' };
  }
}

export function buildMeshWsAuthParams(
  normalizedOrigin: string,
  apiToken: string,
  loginKey?: string
): { wsUrl: string; headers: Record<string, string> } {
  const baseWs = normalizedOrigin.replace(/^http/i, 'ws');
  const headers: Record<string, string> = {};
  const queryParts: string[] = [];
  if (loginKey) {
    queryParts.push(`key=${encodeURIComponent(loginKey)}`);
  }

  const trimmed = String(apiToken || '').trim();
  if (trimmed.startsWith('~t:')) {
    const rest = trimmed.slice(3);
    const sepIdx = rest.search(/[:,\s]/);
    if (sepIdx > 0) {
      const userPart = trimmed.slice(0, 3 + sepIdx);
      const passPart = rest.slice(sepIdx + 1).trim();
      headers['x-meshauth'] =
        `${Buffer.from(userPart, 'utf8').toString('base64')},${Buffer.from(passPart, 'utf8').toString('base64')}`;
    } else {
      headers['x-meshauth'] = trimmed;
    }
  } else if (trimmed.includes(':') && !trimmed.startsWith('c=')) {
    const idx = trimmed.indexOf(':');
    const userPart = trimmed.slice(0, idx);
    const passPart = trimmed.slice(idx + 1);
    headers['x-meshauth'] =
      `${Buffer.from(userPart, 'utf8').toString('base64')},${Buffer.from(passPart, 'utf8').toString('base64')}`;
  } else if (/^[A-Za-z0-9+/=]+,[A-Za-z0-9+/=]+(,[A-Za-z0-9+/=]+)?$/.test(trimmed)) {
    headers['x-meshauth'] = trimmed;
  } else if (trimmed) {
    queryParts.push(`auth=${encodeURIComponent(trimmed)}`);
  }

  const qs = queryParts.length > 0 ? `?${queryParts.join('&')}` : '';
  return { wsUrl: `${baseWs}/control.ashx${qs}`, headers };
}

const WINDOWS_AGENT_IDS = new Set([1, 2, 3, 4, 21, 22, 34, 42, 43]);
const MACOS_AGENT_IDS = new Set([11, 16, 29]);
const LINUX_AGENT_IDS = new Set([5, 6, 7, 9, 10, 15, 18, 19, 20, 24, 25, 26, 27, 28, 32, 33, 36, 37, 40, 41, 44, 45]);

export function detectOsTypeFromMeshNode(node: any): 'windows' | 'linux' | 'macos' {
  const agentId = Number(node?.agent?.id || 0);
  if (WINDOWS_AGENT_IDS.has(agentId)) return 'windows';
  if (MACOS_AGENT_IDS.has(agentId)) return 'macos';
  if (LINUX_AGENT_IDS.has(agentId)) return 'linux';

  const desc = String(node?.osdesc || node?.ostype || '').toLowerCase();
  if (/darwin|mac\s?os|os\s?x/.test(desc)) return 'macos';
  if (/linux|ubuntu|debian|fedora|centos|rocky|alma|arch|alpine|suse|proxmox|red\s?hat|rhel|mint|kali|manjaro|freebsd|unix/.test(desc)) {
    return 'linux';
  }
  return 'windows';
}

const GENERIC_SERIAL_RE =
  /^(to be filled.*|default string|system serial number|none|n\/a|0+|unknown|o\.e\.m\.|not specified|chassis serial number|empty|invalid)$/i;

function pickCleanSerial(...candidates: Array<unknown>): string {
  let firstNonEmpty = '';
  for (const raw of candidates) {
    const val = String(raw ?? '').trim();
    if (!val) continue;
    if (!firstNonEmpty) firstNonEmpty = val;
    if (!GENERIC_SERIAL_RE.test(val)) return val.slice(0, 96);
  }
  return firstNonEmpty.slice(0, 96);
}

function extractBaseNodeFields(n: any): Partial<DiscoveredMeshAgent> {
  const intelAmtObj = n?.intelamt && typeof n.intelamt === 'object' ? n.intelamt : null;
  const amtSupported = Boolean(intelAmtObj);
  const intelAmtEnabled = Boolean(intelAmtObj && (Number(intelAmtObj.state) === 2 || intelAmtObj.state === 1));
  const amtVersion = intelAmtObj?.ver ? String(intelAmtObj.ver) : '';

  let edrName = '';
  let edrStatus = '';
  if (Array.isArray(n?.av) && n.av.length > 0) {
    const firstAv = n.av[0];
    if (firstAv?.product) {
      edrName = String(firstAv.product).slice(0, 96);
      edrStatus = firstAv.enabled === false ? 'Warning' : 'Healthy';
    }
  } else if (n?.defender && typeof n.defender === 'object') {
    edrName = 'Windows Defender';
    edrStatus = n.defender.RealTimeProtectionEnabled === false ? 'Warning' : 'Healthy';
  }

  const pendingReboot = Array.isArray(n?.pr) && n.pr.length > 0;
  let loggedInUser = '';
  if (Array.isArray(n?.users) && n.users.length > 0) {
    loggedInUser = String(n.users[0] || '');
  } else if (Array.isArray(n?.lusers) && n.lusers.length > 0) {
    loggedInUser = String(n.lusers[0] || '');
  } else if (Array.isArray(n?.upnusers) && n.upnusers.length > 0) {
    loggedInUser = String(n.upnusers[0] || '');
  }

  return {
    amtSupported,
    intelAmtEnabled,
    amtProvisioned: Boolean(intelAmtObj && Number(intelAmtObj.state) === 2),
    amtVersion,
    edrName,
    edrStatus,
    pendingReboot,
    loggedInUser: loggedInUser.slice(0, 96),
    agentPrivilegeMode: 'system_service'
  };
}

export function extractSysInfoAndNetInfo(sysinfo: any, netinfo: any): Partial<DiscoveredMeshAgent> {
  const out: Partial<DiscoveredMeshAgent> = {};
  const details: Record<string, any> = {
    system: {},
    cpu: {},
    memory: { modules: [] as any[] },
    storage: { physicalDisks: [] as any[], volumes: [] as any[] },
    gpus: [] as any[],
    networkAdapters: [] as any[],
    os: {}
  };

  const hardware = sysinfo?.hardware || sysinfo?.nodeinfo?.hardware || sysinfo?.sysinfo?.hardware;
  const ident = hardware?.identifiers;
  if (ident && typeof ident === 'object') {
    const serial = pickCleanSerial(ident.bios_serial, ident.chassis_serial, ident.board_serial, ident.product_uuid);
    if (serial) {
      out.serialNumber = serial;
      details.system.serialNumber = serial;
    }
    if (ident.product_uuid) details.system.uuid = String(ident.product_uuid).trim().slice(0, 96);
    const mfg = String(ident.chassis_manufacturer || ident.board_vendor || ident.bios_vendor || '').trim();
    if (mfg) {
      out.manufacturer = mfg.slice(0, 96);
      details.system.manufacturer = out.manufacturer;
    }
    const mdl = String(ident.product_name || ident.board_name || '').trim();
    if (mdl) {
      out.model = mdl.slice(0, 96);
      details.system.model = out.model;
    }
    if (ident.board_vendor) details.system.motherboardVendor = String(ident.board_vendor).trim().slice(0, 96);
    if (ident.board_name) details.system.motherboardName = String(ident.board_name).trim().slice(0, 96);
    if (ident.board_serial) details.system.motherboardSerial = String(ident.board_serial).trim().slice(0, 96);
    if (ident.bios_vendor) details.system.biosVendor = String(ident.bios_vendor).trim().slice(0, 96);
    if (ident.bios_date) details.system.biosDate = String(ident.bios_date).trim().slice(0, 48);

    const cpu = String(ident.cpu_name || '').trim();
    if (cpu) {
      out.cpuModel = cpu.slice(0, 128);
      details.cpu.model = out.cpuModel;
    }
    if (typeof ident.cpu_cores === 'number' && ident.cpu_cores > 0) {
      out.cpuCores = ident.cpu_cores;
      details.cpu.logicalCores = ident.cpu_cores;
    }
    const rawGpuNames = Array.isArray(ident.gpu_name)
      ? ident.gpu_name
      : ident.gpu_name
        ? [ident.gpu_name]
        : [];
    for (const gName of rawGpuNames) {
      const cleanGpu = String(gName || '').trim().slice(0, 96);
      if (cleanGpu && !details.gpus.some((g: any) => g.name === cleanGpu)) {
        details.gpus.push({ name: cleanGpu });
      }
    }
    const bios = String(ident.bios_version || '').trim();
    if (bios) {
      out.biosVersion = bios.slice(0, 96);
      details.system.biosVersion = out.biosVersion;
    }

    if (Array.isArray(ident.storage_devices) && ident.storage_devices.length > 0) {
      let totalBytes = 0;
      for (const sd of ident.storage_devices) {
        const sz = Number(sd?.Size || sd?.size || 0);
        if (sz > 0) totalBytes += sz;
        details.storage.physicalDisks.push({
          name: String(sd?.DeviceID || sd?.name || sd?.Model || 'Disk').slice(0, 80),
          model: String(sd?.Model || sd?.Caption || sd?.model || 'Storage Drive').slice(0, 96),
          sizeGb: sz > 0 ? Number((sz / (1024 * 1024 * 1024)).toFixed(1)) : 0,
          interfaceType: String(sd?.InterfaceType || sd?.BusType || '').slice(0, 32),
          mediaType: String(sd?.MediaType || '').slice(0, 48),
          status: String(sd?.Status || 'OK').slice(0, 32)
        });
      }
      if (totalBytes > 0) {
        out.diskTotalGb = Math.max(1, Math.round(totalBytes / (1024 * 1024 * 1024)));
      }
    }
  }

  if (hardware?.tpm?.SpecVersion) {
    out.tpmVersion = String(hardware.tpm.SpecVersion).slice(0, 32);
    details.system.tpmVersion = out.tpmVersion;
  }

  if (hardware?.windows) {
    if (hardware.windows.osinfo?.BuildNumber) {
      out.osBuild = String(hardware.windows.osinfo.BuildNumber).slice(0, 64);
      details.os.build = out.osBuild;
    }
    if (Array.isArray(hardware.windows.memory) && hardware.windows.memory.length > 0) {
      let ramBytes = 0;
      for (const dimm of hardware.windows.memory) {
        const cap = Number(dimm?.Capacity || 0);
        if (cap > 0) ramBytes += cap;
        details.memory.modules.push({
          slot: String(dimm?.DeviceLocator || dimm?.BankLabel || 'DIMM').slice(0, 48),
          capacityGb: cap > 0 ? Number((cap / (1024 * 1024 * 1024)).toFixed(1)) : 0,
          speedMhz: Number(dimm?.ConfiguredClockSpeed || dimm?.Speed || 0) || undefined,
          manufacturer: String(dimm?.Manufacturer || '').trim().slice(0, 64) || undefined,
          partNumber: String(dimm?.PartNumber || '').trim().slice(0, 64) || undefined
        });
      }
      if (ramBytes > 0) {
        out.ramTotalGb = Number((ramBytes / (1024 * 1024 * 1024)).toFixed(1));
        details.memory.totalGb = out.ramTotalGb;
      }
    }
    if (hardware.windows.volumes && typeof hardware.windows.volumes === 'object') {
      let capBytes = 0;
      let freeBytes = 0;
      for (const [volKey, vol] of Object.entries(hardware.windows.volumes) as Array<[string, any]>) {
        if (!vol) continue;
        const c = Number(vol.capacity || vol.Size || 0);
        const f = Number(vol.free || vol.FreeSpace || 0);
        if (c > 0) capBytes += c;
        if (f > 0) freeBytes += f;
        if (c > 0) {
          const totalGb = Number((c / (1024 * 1024 * 1024)).toFixed(1));
          const freeGb = Number((f / (1024 * 1024 * 1024)).toFixed(1));
          details.storage.volumes.push({
            mount: String(vol.name || vol.mount || volKey).slice(0, 64),
            label: String(vol.label || vol.VolumeName || '').slice(0, 64),
            filesystem: String(vol.filesystem || vol.FileSystem || '').slice(0, 24),
            totalGb,
            freeGb,
            usedPct: Number((((c - f) / c) * 100).toFixed(1))
          });
        }
      }
      if (!out.diskTotalGb && capBytes > 0) out.diskTotalGb = Math.max(1, Math.round(capBytes / (1024 * 1024 * 1024)));
      if (freeBytes > 0) out.diskFreeGb = Math.max(0, Math.round(freeBytes / (1024 * 1024 * 1024)));
    }
    if (Array.isArray(hardware.windows.gpu)) {
      for (const g of hardware.windows.gpu) {
        if (g?.Name || g?.Caption) {
          details.gpus.push({
            name: String(g.Name || g.Caption).slice(0, 96),
            driverVersion: g.DriverVersion ? String(g.DriverVersion).slice(0, 48) : undefined
          });
        }
      }
    }
  }

  if (hardware?.linux) {
    if (!out.osBuild && hardware.linux.kernel_release) {
      out.osBuild = String(hardware.linux.kernel_release).slice(0, 64);
      details.os.build = out.osBuild;
    }
    if (!out.cpuModel && hardware.linux.cpu_model) {
      out.cpuModel = String(hardware.linux.cpu_model).slice(0, 128);
      details.cpu.model = out.cpuModel;
    }
    if (!out.ramTotalGb && hardware.linux.memory?.total) {
      const kb = Number(hardware.linux.memory.total);
      if (kb > 0) {
        out.ramTotalGb = Number((kb / (1024 * 1024)).toFixed(1));
        details.memory.totalGb = out.ramTotalGb;
      }
    }
    const totalKb = Number(hardware.linux.memory?.total || 0);
    const availKb = Number(hardware.linux.memory?.available ?? hardware.linux.memory?.free ?? -1);
    if (totalKb > 0 && availKb >= 0 && availKb <= totalKb) {
      out.ramUsedGb = Number(((totalKb - availKb) / (1024 * 1024)).toFixed(2));
    }
    if (Array.isArray(hardware.linux.volumes) && details.storage.volumes.length === 0) {
      let rootTotalGb = 0;
      let rootFreeGb = 0;
      let sumTotalGb = 0;
      let sumFreeGb = 0;
      for (const v of hardware.linux.volumes) {
        if (!v) continue;
        const mount = String(v.mount_point || '').trim();
        const sizeKb = Number(v.size || 0);
        const availBlocksKb = Number(v.available ?? 0);
        const usedKb = Number(v.used ?? 0);
        if (sizeKb <= 0 || !mount) continue;
        const totalGb = Number(((sizeKb * 1024) / (1024 * 1024 * 1024)).toFixed(2));
        const freeGb = Number(((availBlocksKb * 1024) / (1024 * 1024 * 1024)).toFixed(2));
        const usedPct = sizeKb > 0 ? Number((((usedKb || Math.max(0, sizeKb - availBlocksKb)) / sizeKb) * 100).toFixed(1)) : 0;
        details.storage.volumes.push({
          mount: mount.slice(0, 64),
          label: '',
          filesystem: String(v.type || '').slice(0, 24),
          totalGb,
          freeGb,
          usedPct
        });
        if (mount === '/') {
          rootTotalGb = totalGb;
          rootFreeGb = freeGb;
        }
        if (!mount.startsWith('/boot') && !mount.startsWith('/snap')) {
          sumTotalGb += totalGb;
          sumFreeGb += freeGb;
        }
      }
      if (!out.diskTotalGb && (rootTotalGb > 0 || sumTotalGb > 0)) {
        out.diskTotalGb = Number((rootTotalGb || sumTotalGb).toFixed(2));
      }
      if (out.diskFreeGb == null && (rootTotalGb > 0 || sumTotalGb > 0)) {
        out.diskFreeGb = Number((rootTotalGb > 0 ? rootFreeGb : sumFreeGb).toFixed(2));
      }
    }
  }

  if (netinfo && typeof netinfo === 'object' && netinfo.netif2 && typeof netinfo.netif2 === 'object') {
    let bestScore = -1;
    const isCgnat = (addr: string) => {
      const parts = addr.split('.').map(Number);
      return parts.length === 4 && parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127;
    };
    const isVirtIf = (name: string) =>
      /\b(tailscale|zerotier|wireguard|wg\d*|utun\d*|tun\d*|tap\d*|docker\d*|br-[0-9a-f]+|veth|vethernet|hyper-v|wsl|vmware|vmnet|vbox|virtualbox|loopback)\b/i.test(name);
    for (const [ifName, ifArr] of Object.entries(netinfo.netif2) as Array<[string, any]>) {
      if (!Array.isArray(ifArr)) continue;
      let nicMac = '';
      let nicIp4 = '';
      let nicIp6 = '';
      for (const item of ifArr) {
        if (!item) continue;
        const mac = String(item.mac || '').trim();
        if (mac && !mac.startsWith('00:00:00:00')) {
          if (!nicMac) nicMac = mac.toUpperCase();
        }
        const addr = String(item.address || '').trim();
        if (item.family === 'IPv4' && addr && !addr.startsWith('127.') && !addr.startsWith('169.254.')) {
          if (!nicIp4) nicIp4 = addr;
        } else if (item.family === 'IPv6' && addr && !addr.startsWith('::1') && !nicIp6) {
          nicIp6 = addr;
        }
      }
      if (nicIp4 || nicMac) {
        details.networkAdapters.push({
          name: String(ifName).slice(0, 64),
          mac: nicMac || undefined,
          ipv4: nicIp4 || undefined,
          ipv6: nicIp6 || undefined
        });
        const sc =
          (nicIp4 ? (isCgnat(nicIp4) || isVirtIf(ifName) ? 1 : 4) : 0) +
          (nicMac ? (isVirtIf(ifName) ? 1 : 2) : 0);
        if (sc > bestScore) {
          bestScore = sc;
          if (nicIp4) out.ipAddress = nicIp4;
          if (nicMac) out.macAddress = nicMac;
        }
      }
    }
  }

  const hasDetails =
    Object.keys(details.system).length > 0 ||
    Object.keys(details.cpu).length > 0 ||
    details.memory.modules.length > 0 ||
    details.storage.physicalDisks.length > 0 ||
    details.storage.volumes.length > 0 ||
    details.gpus.length > 0 ||
    details.networkAdapters.length > 0;
  if (hasDetails) {
    out.hardwareDetails = details;
  }

  return out;
}

/**
 * Migration-only MeshCentral 2 bridge.
 * Intentionally does NOT connect on server boot; it is opened lazily only when an
 * administrator uses the Agent Migration Wizard (/api/migrations/meshcentral/*).
 */
export class MeshCentralBridge {
  private meshWs: WebSocket | null = null;
  private isConnected = false;
  private isConfigured = false;
  private connectedServerUrl: string | null = null;
  private lastConnectionError: string | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempts = 0;
  private configEpoch = 0;
  private onlineMeshNodeIds = new Set<string>();
  private migrationMonitorTimer: ReturnType<typeof setInterval> | null = null;
  private processingQueueDevices = new Set<string>();
  private lastServerUrlHint: string | undefined = undefined;
  private pendingCmdWaiters = new Map<
    string,
    {
      nodeId: string;
      buffer: string;
      resolve: (res: { output: string; exitCode: number }) => void;
      timer: ReturnType<typeof setTimeout>;
      idleTimer: ReturnType<typeof setTimeout> | null;
    }
  >();
  private connectWaiters: Array<{ resolve: (ok: boolean) => void; timer: ReturnType<typeof setTimeout> }> = [];

  constructor() {
    // Migration-only on boot unless pending queued migrations exist in DB
    if (process.env.NODE_ENV !== 'test') {
      const t = setTimeout(() => {
        try {
          this.start();
        } catch {}
      }, 1500);
      if (typeof t.unref === 'function') t.unref();
    }
  }

  public start(): void {
    this.recoverStaleMigrationQueue();
  }

  public recoverStaleMigrationQueue(): void {
    try {
      db.prepare(
        `UPDATE mesh_migration_queue
         SET status = 'pending_online',
             updated_at = CURRENT_TIMESTAMP
         WHERE status = 'deploying'`
      ).run();
      const pending = db
        .prepare("SELECT 1 FROM mesh_migration_queue WHERE status = 'pending_online' LIMIT 1")
        .get();
      if (pending) {
        this.ensureMigrationQueueMonitor();
      }
    } catch {
      // Ignore if DB is not initialized yet
    }
  }

  private closeExistingSocket() {
    this.configEpoch++;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.meshWs) {
      const oldWs = this.meshWs;
      this.meshWs = null;
      try {
        oldWs.removeAllListeners();
        oldWs.on('error', () => {});
        if (oldWs.readyState === WebSocket.OPEN) oldWs.close();
        else if (oldWs.readyState === WebSocket.CONNECTING) oldWs.terminate();
      } catch {}
    }
    for (const [, waiter] of this.pendingCmdWaiters) {
      clearTimeout(waiter.timer);
      if (waiter.idleTimer) clearTimeout(waiter.idleTimer);
      waiter.resolve({ output: '', exitCode: 1 });
    }
    this.pendingCmdWaiters.clear();
  }

  private resolveConnectWaiters(ok: boolean) {
    const waiters = this.connectWaiters.splice(0, this.connectWaiters.length);
    for (const w of waiters) {
      clearTimeout(w.timer);
      w.resolve(ok);
    }
  }

  public disconnect(): void {
    this.isConfigured = false;
    this.isConnected = false;
    this.connectedServerUrl = null;
    this.lastConnectionError = null;
    this.reconnectAttempts = 0;
    this.onlineMeshNodeIds.clear();
    this.stopMigrationQueueMonitor();
    this.closeExistingSocket();
    this.resolveConnectWaiters(false);
  }

  public stopMigrationQueueMonitor(): void {
    if (this.migrationMonitorTimer) {
      clearInterval(this.migrationMonitorTimer);
      this.migrationMonitorTimer = null;
    }
  }

  public ensureMigrationQueueMonitor(): void {
    if (this.migrationMonitorTimer || process.env.NODE_ENV === 'test') return;
    this.migrationMonitorTimer = setInterval(() => {
      void this.pollQueuedMigrationsTick();
    }, 15_000);
    if (typeof this.migrationMonitorTimer.unref === 'function') {
      this.migrationMonitorTimer.unref();
    }
  }

  public hasPendingMigrationQueue(): boolean {
    try {
      const pending = db
        .prepare("SELECT 1 FROM mesh_migration_queue WHERE status IN ('pending_online', 'deploying') LIMIT 1")
        .get();
      return Boolean(pending);
    } catch {
      return false;
    }
  }

  public syncDiscoveredOnlineStates(
    agents: Array<{ nodeId: string; online?: boolean }>
  ): { onlineCount: number; offlineCount: number; updatedCount: number } {
    const discoveredMap = new Map<string, boolean>();
    let onlineCount = 0;
    let offlineCount = 0;
    for (const a of agents || []) {
      const nid = String(a?.nodeId || '').trim();
      if (!nid) continue;
      const isOn = Boolean(a.online);
      discoveredMap.set(nid, isOn);
      if (isOn) {
        this.onlineMeshNodeIds.add(nid);
        onlineCount += 1;
      } else {
        this.onlineMeshNodeIds.delete(nid);
        offlineCount += 1;
      }
    }

    let updatedCount = 0;
    try {
      const importedRows = db
        .prepare(
          `SELECT id, mesh_node_id, status
           FROM devices
           WHERE COALESCE(lifecycle_state, 'active') = 'active'
             AND mesh_node_id IS NOT NULL AND TRIM(mesh_node_id) != ''
             AND mesh_node_id NOT LIKE 'native-migrated-%'
             AND COALESCE(companion_installed, 0) = 0`
        )
        .all() as Array<{ id: string; mesh_node_id: string; status: string }>;

      const setOnline = db.prepare(
        "UPDATE devices SET status = 'online', last_seen = CURRENT_TIMESTAMP WHERE id = ?"
      );
      const setOffline = db.prepare("UPDATE devices SET status = 'offline' WHERE id = ?");

      for (const row of importedRows) {
        const nid = String(row.mesh_node_id || '').trim();
        const isOnline = discoveredMap.get(nid) === true;
        if (!discoveredMap.has(nid)) {
          this.onlineMeshNodeIds.delete(nid);
        }
        const nextStatus = isOnline ? 'online' : 'offline';
        if (row.status !== nextStatus) {
          if (isOnline) setOnline.run(row.id);
          else setOffline.run(row.id);
          updatedCount += 1;
        }
      }
    } catch {
      // Ignore transient DB errors during status sync
    }

    if (onlineCount > 0 && this.hasPendingMigrationQueue()) {
      void this.processQueuedMigrations();
    }
    return { onlineCount, offlineCount, updatedCount };
  }

  private async pollQueuedMigrationsTick(): Promise<void> {
    let pending: Array<{ device_id: string; mesh_node_id: string }> = [];
    try {
      pending = db
        .prepare(
          `SELECT q.device_id, q.mesh_node_id
           FROM mesh_migration_queue q
           JOIN devices d ON d.id = q.device_id
           WHERE q.status = 'pending_online'
             AND COALESCE(d.lifecycle_state, 'active') = 'active'
           ORDER BY q.updated_at ASC
           LIMIT 25`
        )
        .all() as Array<{ device_id: string; mesh_node_id: string }>;
    } catch {
      return;
    }
    if (pending.length === 0) {
      this.stopMigrationQueueMonitor();
      return;
    }
    if (!this.isConnected) {
      if (!this.isConfigured || !this.reconnectTimer) {
        this.checkConfig();
      }
      return;
    }
    if (this.meshWs && this.meshWs.readyState === WebSocket.OPEN) {
      try {
        this.meshWs.send(JSON.stringify({ action: 'nodes' }));
      } catch {}
    }
    await this.processQueuedMigrations();
  }

  public queueOfflineMigration(params: {
    deviceId: string;
    meshNodeId: string;
    tenantId?: string | null;
    createdBy?: string | null;
    lastError?: string | null;
    vitrineServerUrl?: string;
  }): void {
    if (params.vitrineServerUrl) {
      this.lastServerUrlHint = params.vitrineServerUrl;
    }
    db.transaction(() => {
      db.prepare(
        `INSERT INTO mesh_migration_queue (
           device_id, mesh_node_id, tenant_id, status, attempts, last_error, created_by, created_at, updated_at
         ) VALUES (?, ?, ?, 'pending_online', 0, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
         ON CONFLICT(device_id) DO UPDATE SET
           mesh_node_id = excluded.mesh_node_id,
           tenant_id = COALESCE(excluded.tenant_id, mesh_migration_queue.tenant_id),
           status = 'pending_online',
           last_error = excluded.last_error,
           updated_at = CURRENT_TIMESTAMP`
      ).run(
        params.deviceId,
        params.meshNodeId,
        params.tenantId || null,
        params.lastError || null,
        params.createdBy || null
      );
      db.prepare('UPDATE devices SET companion_deploy_pending = 1 WHERE id = ?').run(params.deviceId);
    })();
    if (process.env.NODE_ENV !== 'test' && !this.isConnected && !this.isConfigured) {
      this.checkConfig();
    }
    this.ensureMigrationQueueMonitor();
  }

  public markMigrationCompleted(deviceId: string): void {
    try {
      db.transaction(() => {
        db.prepare(
          `UPDATE mesh_migration_queue
           SET status = 'completed',
               last_error = NULL,
               updated_at = CURRENT_TIMESTAMP
           WHERE device_id = ? AND status IN ('pending_online', 'deploying')`
        ).run(deviceId);
        db.prepare('UPDATE devices SET companion_deploy_pending = 0 WHERE id = ?').run(deviceId);
      })();
      if (!this.hasPendingMigrationQueue()) {
        this.stopMigrationQueueMonitor();
      }
    } catch {}
  }

  public listMigrationQueue(): Array<{
    device_id: string;
    mesh_node_id: string;
    tenant_id: string | null;
    hostname?: string;
    os_type?: string;
    status: string;
    attempts: number;
    last_attempt_at: string | null;
    last_error: string | null;
    created_by: string | null;
    created_at: string;
    updated_at: string;
  }> {
    return db
      .prepare(
        `SELECT q.*, d.hostname, d.os_type
         FROM mesh_migration_queue q
         LEFT JOIN devices d ON d.id = q.device_id
         ORDER BY q.updated_at DESC
         LIMIT 200`
      )
      .all() as any[];
  }

  public cancelQueuedMigration(deviceId: string): boolean {
    let changed = false;
    db.transaction(() => {
      const res = db
        .prepare(
          `UPDATE mesh_migration_queue
           SET status = 'cancelled',
               updated_at = CURRENT_TIMESTAMP
           WHERE device_id = ? AND status IN ('pending_online', 'deploying')`
        )
        .run(deviceId);
      db.prepare('UPDATE devices SET companion_deploy_pending = 0 WHERE id = ?').run(deviceId);
      changed = res.changes > 0;
    })();
    if (!this.hasPendingMigrationQueue()) {
      this.stopMigrationQueueMonitor();
    }
    return changed;
  }

  public async processQueuedMigrationForDevice(
    deviceId: string,
    vitrineServerUrl?: string,
    opts?: { bypassBackoff?: boolean }
  ): Promise<{ processed: boolean; status: string; message?: string }> {
    if (this.processingQueueDevices.has(deviceId)) {
      return { processed: false, status: 'deploying' };
    }
    this.processingQueueDevices.add(deviceId);
    try {
      const row = db
        .prepare(
          `SELECT q.device_id, q.mesh_node_id, q.status, q.attempts, q.last_attempt_at,
                  d.hostname, d.status AS device_status, d.companion_installed, d.lifecycle_state
           FROM mesh_migration_queue q
           JOIN devices d ON d.id = q.device_id
           WHERE q.device_id = ?`
        )
        .get(deviceId) as any;
      if (!row || row.status !== 'pending_online' || row.lifecycle_state === 'archived') {
        return { processed: false, status: row?.status || 'none' };
      }
      if (Number(row.companion_installed || 0) === 1) {
        this.markMigrationCompleted(deviceId);
        return { processed: true, status: 'completed', message: 'Native agent already installed.' };
      }
      const meshNodeId = String(row.mesh_node_id || '');
      const isOnline =
        row.device_status === 'online' ||
        row.device_status === 'isolated' ||
        (meshNodeId && this.onlineMeshNodeIds.has(meshNodeId));
      if (!isOnline) {
        return { processed: false, status: 'pending_online' };
      }

      const prevAttempts = Number(row.attempts || 0);
      if (!opts?.bypassBackoff && prevAttempts > 0 && row.last_attempt_at) {
        const lastMs = Date.parse(String(row.last_attempt_at).includes('T') ? row.last_attempt_at : `${row.last_attempt_at.replace(' ', 'T')}Z`);
        const backoffMs = Math.min(300_000, 15_000 * Math.pow(2, Math.min(4, prevAttempts - 1)));
        if (Number.isFinite(lastMs) && Date.now() - lastMs < backoffMs) {
          return { processed: false, status: 'pending_online' };
        }
      }

      const nextAttempts = prevAttempts + 1;
      const claimRes = db
        .prepare(
          `UPDATE mesh_migration_queue
           SET status = 'deploying',
               attempts = ?,
               last_attempt_at = CURRENT_TIMESTAMP,
               updated_at = CURRENT_TIMESTAMP
           WHERE device_id = ? AND status = 'pending_online'`
        )
        .run(nextAttempts, deviceId);
      if (claimRes.changes === 0) {
        return { processed: false, status: 'cancelled' };
      }

      const deployRes = await this.deployCompanionOverMesh(deviceId, vitrineServerUrl || this.lastServerUrlHint);
      if (deployRes.dispatched) {
        db.transaction(() => {
          const upd = db
            .prepare(
              `UPDATE mesh_migration_queue
               SET status = 'completed',
                   last_error = NULL,
                   updated_at = CURRENT_TIMESTAMP
               WHERE device_id = ? AND status = 'deploying'`
            )
            .run(deviceId);
          if (upd.changes > 0) {
            db.prepare('UPDATE devices SET companion_deploy_pending = 0 WHERE id = ?').run(deviceId);
            db.prepare(
              `INSERT INTO audit_logs (id, username, device_id, action, details)
               VALUES (?, 'mesh-auto-push', ?, 'Queued Native Agent Push Dispatched', ?)`
            ).run(
              `aud-mpush-${crypto.randomUUID().slice(0, 8)}`,
              deviceId,
              `Automatically pushed native Vitrine agent to ${row.hostname || deviceId} upon coming online.`
            );
          }
        })();
        return { processed: true, status: 'completed', message: deployRes.output };
      }

      const terminalFail = !deployRes.queuedOffline && nextAttempts >= 5;
      const nextStatus = terminalFail ? 'failed' : 'pending_online';
      db.transaction(() => {
        const upd = db
          .prepare(
            `UPDATE mesh_migration_queue
             SET status = ?,
                 last_error = ?,
                 updated_at = CURRENT_TIMESTAMP
             WHERE device_id = ? AND status = 'deploying'`
          )
          .run(nextStatus, String(deployRes.output || 'Push failed').slice(0, 500), deviceId);
        if (upd.changes > 0 && terminalFail) {
          db.prepare('UPDATE devices SET companion_deploy_pending = 0 WHERE id = ?').run(deviceId);
        }
      })();
      return { processed: true, status: nextStatus, message: deployRes.output };
    } finally {
      this.processingQueueDevices.delete(deviceId);
    }
  }

  public async processQueuedMigrations(vitrineServerUrl?: string): Promise<number> {
    if (vitrineServerUrl) {
      this.lastServerUrlHint = vitrineServerUrl;
    }
    const rows = db
      .prepare(
        `SELECT q.device_id, q.mesh_node_id, d.status AS device_status
         FROM mesh_migration_queue q
         JOIN devices d ON d.id = q.device_id
         WHERE q.status = 'pending_online'
           AND COALESCE(d.lifecycle_state, 'active') = 'active'
         ORDER BY q.updated_at ASC
         LIMIT 25`
      )
      .all() as Array<{ device_id: string; mesh_node_id: string; device_status: string }>;

    let processedCount = 0;
    for (const r of rows) {
      const online =
        r.device_status === 'online' ||
        r.device_status === 'isolated' ||
        this.onlineMeshNodeIds.has(String(r.mesh_node_id || ''));
      if (!online) continue;
      const res = await this.processQueuedMigrationForDevice(r.device_id, vitrineServerUrl);
      if (res.processed) processedCount += 1;
    }
    return processedCount;
  }

  public isMeshNodeOnline(meshNodeId: string): boolean {
    return this.onlineMeshNodeIds.has(meshNodeId);
  }

  public handleNodeOnlineStateChange(meshNodeId: string, online: boolean): void {
    const cleanId = String(meshNodeId || '').trim();
    if (!cleanId) return;
    if (online) {
      this.onlineMeshNodeIds.add(cleanId);
      try {
        db.prepare(
          `UPDATE devices
           SET status = 'online', last_seen = CURRENT_TIMESTAMP
           WHERE mesh_node_id = ? AND status = 'offline' AND COALESCE(companion_installed, 0) = 0`
        ).run(cleanId);
        const queued = db
          .prepare(
            `SELECT device_id FROM mesh_migration_queue
             WHERE mesh_node_id = ? AND status = 'pending_online'`
          )
          .all(cleanId) as Array<{ device_id: string }>;
        for (const q of queued) {
          void this.processQueuedMigrationForDevice(q.device_id, undefined, { bypassBackoff: true });
        }
      } catch {}
    } else {
      this.onlineMeshNodeIds.delete(cleanId);
      try {
        db.prepare(
          `UPDATE devices
           SET status = 'offline'
           WHERE mesh_node_id = ?
             AND status IN ('online', 'isolated')
             AND COALESCE(companion_installed, 0) = 0`
        ).run(cleanId);
      } catch {}
    }
  }

  public getStatus() {
    return {
      configured: this.isConfigured,
      connected: this.isConnected,
      serverUrl: this.connectedServerUrl,
      error: this.lastConnectionError
    };
  }

  public checkConfig() {
    this.closeExistingSocket();
    this.reconnectAttempts = 0;
    try {
      const settings = (db.prepare('SELECT meshcentral_url, meshcentral_api_token, meshcentral_allow_self_signed FROM settings WHERE id = 1').get() || {}) as any;
      const serverUrl = String(settings.meshcentral_url || '').trim();
      const apiToken = decryptVaultSecret(settings.meshcentral_api_token);
      const allowSelfSigned = Boolean(settings.meshcentral_allow_self_signed);

      const isPlaceholderUrl =
        !serverUrl ||
        serverUrl === 'https://mesh.vitrine.local' ||
        serverUrl === 'https://mesh.yourdomain.com';

      if (!isPlaceholderUrl && apiToken) {
        this.isConfigured = true;
        this.initLiveConnection(serverUrl, apiToken, allowSelfSigned);
      } else {
        this.isConfigured = false;
        this.isConnected = false;
        this.connectedServerUrl = serverUrl || null;
        this.lastConnectionError = null;
        this.resolveConnectWaiters(false);
      }
    } catch (e: any) {
      this.isConfigured = false;
      this.isConnected = false;
      this.lastConnectionError = e?.message || 'Database not initialized';
      this.resolveConnectWaiters(false);
    }
  }

  public async reconnectAndWait(timeoutMs = 3500): Promise<boolean> {
    this.checkConfig();
    if (!this.isConfigured) return false;
    if (this.isConnected) return true;
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        const idx = this.connectWaiters.findIndex((w) => w.resolve === resolve);
        if (idx >= 0) this.connectWaiters.splice(idx, 1);
        resolve(this.isConnected);
      }, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
      this.connectWaiters.push({ resolve, timer });
    });
  }

  private schedulePrimaryReconnect(serverUrl: string, apiToken: string, allowSelfSigned: boolean) {
    if (!this.isConfigured || this.reconnectTimer) return;
    const delayMs = Math.min(30000, 2000 * Math.pow(2, Math.min(4, this.reconnectAttempts++)));
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.isConfigured) {
        this.initLiveConnection(serverUrl, apiToken, allowSelfSigned);
      }
    }, delayMs);
    if (typeof this.reconnectTimer.unref === 'function') this.reconnectTimer.unref();
  }

  private initLiveConnection(serverUrl: string, apiToken: string, allowSelfSigned = false) {
    const check = validateMeshServerUrl(serverUrl);
    if (!check.ok || !check.normalized) {
      this.isConnected = false;
      this.lastConnectionError = check.error || 'Invalid MeshCentral URL';
      return;
    }

    const normalizedUrl = check.normalized;
    const epoch = this.configEpoch;
    this.connectedServerUrl = normalizedUrl;

    void (async () => {
      const dnsSafety = await validateOutboundHostSafety(normalizedUrl, {
        allowLoopback: isLoopbackIntegrationAllowed(),
        allowPrivateLan: true
      });
      if (epoch !== this.configEpoch || !this.isConfigured) return;
      if (!dnsSafety.safe) {
        this.isConnected = false;
        this.lastConnectionError = dnsSafety.reason || 'MeshCentral URL blocked by outbound safety policy';
        this.resolveConnectWaiters(false);
        return;
      }

      try {
        const { wsUrl, headers } = buildMeshWsAuthParams(normalizedUrl, apiToken, check.loginKey);
        const allowInsecure = shouldAllowInsecureMeshTls(allowSelfSigned, normalizedUrl);
        const ws = new WebSocket(wsUrl, {
          headers,
          lookup: buildPinnedWsLookup(dnsSafety.resolvedAddresses) as any,
          rejectUnauthorized: !allowInsecure,
          handshakeTimeout: 5000
        });
        this.meshWs = ws;

        ws.on('open', () => {
          if (this.meshWs !== ws) return;
          (ws as any)._socket?.unref?.();
          this.isConnected = true;
          this.reconnectAttempts = 0;
          this.lastConnectionError = null;
          try {
            ws.send(JSON.stringify({ action: 'nodes' }));
          } catch {}
          const openAckTimer = setTimeout(() => {
            if (this.meshWs === ws && this.isConnected) {
              this.resolveConnectWaiters(true);
            }
          }, 150);
          if (typeof openAckTimer.unref === 'function') openAckTimer.unref();
        });

        ws.on('message', (raw) => this.handleIncomingMeshFrame(raw));

        ws.on('error', (err) => {
          if (this.meshWs !== ws) return;
          this.isConnected = false;
          this.lastConnectionError = err.message;
          this.resolveConnectWaiters(false);
        });

        ws.on('close', () => {
          if (this.meshWs !== ws) return;
          this.isConnected = false;
          this.resolveConnectWaiters(false);
          this.schedulePrimaryReconnect(serverUrl, apiToken, allowSelfSigned);
        });
      } catch (e: any) {
        this.isConnected = false;
        this.lastConnectionError = e?.message || 'Failed to initialize WebSocket';
        this.resolveConnectWaiters(false);
        this.schedulePrimaryReconnect(serverUrl, apiToken, allowSelfSigned);
      }
    })();
  }

  private handleIncomingMeshFrame(raw: WebSocket.RawData) {
    try {
      const msg = JSON.parse(raw.toString());
      if (!msg || typeof msg !== 'object') return;

      if (
        msg.action === 'close' &&
        (msg.cause === 'noauth' || msg.cause === 'notools' || msg.cause === 'emailvalidation')
      ) {
        this.isConnected = false;
        this.lastConnectionError =
          msg.msg === 'tokenrequired'
            ? 'MeshCentral requires 2FA/TOTP for this account. Generate a MeshCentral Login Token (~t:TokenUser:TokenPass) in the Migration Wizard.'
            : `MeshCentral rejected WebSocket authentication (${msg.msg || msg.cause}).`;
        this.resolveConnectWaiters(false);
        return;
      }

      if (
        msg.action === 'nodes' ||
        msg.action === 'meshes' ||
        msg.action === 'userinfo' ||
        msg.action === 'serverinfo'
      ) {
        this.resolveConnectWaiters(true);
      }

      if (msg.action === 'nodes' && msg.nodes && typeof msg.nodes === 'object') {
        for (const arr of Object.values(msg.nodes)) {
          if (!Array.isArray(arr)) continue;
          for (const n of arr as any[]) {
            const nid = String(n?._id || '').trim();
            if (!nid) continue;
            const online = Boolean(n?.conn && (Number(n.conn) & 1) !== 0);
            this.handleNodeOnlineStateChange(nid, online);
          }
        }
      }

      if (msg.action === 'event' && msg.event && typeof msg.event === 'object') {
        const ev = msg.event as any;
        if (ev.etype === 'node') {
          const nid = String(ev.nodeid || ev.node?._id || '').trim();
          const evAction = String(ev.action || '').toLowerCase();
          const connVal = ev.conn ?? ev.node?.conn;
          if (nid) {
            if (evAction === 'nodeconnect' || (connVal !== undefined && (Number(connVal) & 1) !== 0)) {
              this.handleNodeOnlineStateChange(nid, true);
            } else if (evAction === 'nodedisconnect' || (connVal !== undefined && (Number(connVal) & 1) === 0)) {
              this.handleNodeOnlineStateChange(nid, false);
            }
          }
        }
      }

      if (msg.action === 'msg' && msg.type === 'console' && msg.value) {
        const text = String(msg.value);
        for (const [id, waiter] of this.pendingCmdWaiters.entries()) {
          if (msg.nodeid && waiter.nodeId && String(msg.nodeid) !== waiter.nodeId) continue;
          waiter.buffer += text;
          const markerIdx = waiter.buffer.indexOf(`__VITRINE_RC:`);
          if (markerIdx !== -1) {
            const match = waiter.buffer.match(/__VITRINE_RC:(-?\d+):([A-Za-z0-9-]+)/);
            if (match && match[2] === id) {
              clearTimeout(waiter.timer);
              if (waiter.idleTimer) clearTimeout(waiter.idleTimer);
              this.pendingCmdWaiters.delete(id);
              const cleaned = waiter.buffer.replace(/\r?\n?__VITRINE_RC:-?\d+:[A-Za-z0-9-]+\r?\n?/g, '').trim();
              waiter.resolve({ output: cleaned, exitCode: Number(match[1]) });
              break;
            }
          }
          if (waiter.idleTimer) clearTimeout(waiter.idleTimer);
          waiter.idleTimer = setTimeout(() => {
            if (!this.pendingCmdWaiters.has(id)) return;
            clearTimeout(waiter.timer);
            this.pendingCmdWaiters.delete(id);
            waiter.resolve({ output: waiter.buffer.trim(), exitCode: 0 });
          }, 2500);
        }
      }
    } catch {
      // Ignore non-JSON frames
    }
  }

  private async runCommandOverMeshWs(
    meshNodeId: string,
    osType: 'windows' | 'linux' | 'macos',
    command: string,
    timeoutMs = 25000
  ): Promise<{ live: boolean; output: string; exitCode: number }> {
    const ws = this.meshWs;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      return { live: false, output: 'MeshCentral migration WebSocket is not connected.', exitCode: 1 };
    }

    const responseId = `cmd-${crypto.randomUUID()}`;
    const cmdType = osType === 'windows' ? 2 : 3;
    let sentinelCommand: string;

    if (osType === 'windows') {
      const utf8BomBytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(command, 'utf8')]);
      const psB64 = utf8BomBytes.toString('base64');
      sentinelCommand = `$__vTmp = Join-Path $env:TEMP ('vitrine-mig-' + [guid]::NewGuid().ToString('N') + '.ps1'); $__vRc = 0; try { [IO.File]::WriteAllBytes($__vTmp, [Convert]::FromBase64String('${psB64}')); & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $__vTmp; $__vRc = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { if (-not $?) { 1 } else { 0 } } } catch { $__vRc = 1; [Console]::Error.WriteLine($_.Exception.Message) } finally { if (Test-Path -LiteralPath $__vTmp) { Remove-Item -LiteralPath $__vTmp -Force -ErrorAction SilentlyContinue } }; Write-Output ('__VITRINE_RC:' + $__vRc + ':${responseId}')`;
    } else {
      sentinelCommand = `(\n${command}\n); __vitrine_rc=$?; echo "__VITRINE_RC:$__vitrine_rc:${responseId}"`;
    }

    const result = await new Promise<{ output: string; exitCode: number }>((resolve) => {
      const timer = setTimeout(() => {
        const waiter = this.pendingCmdWaiters.get(responseId);
        if (waiter?.idleTimer) clearTimeout(waiter.idleTimer);
        this.pendingCmdWaiters.delete(responseId);
        resolve({ output: waiter?.buffer?.trim() || 'Timed out waiting for MeshCentral command output.', exitCode: 124 });
      }, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
      this.pendingCmdWaiters.set(responseId, {
        nodeId: meshNodeId,
        buffer: '',
        resolve,
        timer,
        idleTimer: null
      });
      try {
        ws.send(
          JSON.stringify({
            action: 'runcommands',
            nodeids: [meshNodeId],
            type: cmdType,
            cmds: sentinelCommand,
            runAsUser: 0,
            responseid: responseId
          })
        );
      } catch (err: any) {
        clearTimeout(timer);
        this.pendingCmdWaiters.delete(responseId);
        resolve({ output: err?.message || 'Failed to dispatch MeshCentral runcommands frame.', exitCode: 1 });
      }
    });

    return { live: true, output: result.output, exitCode: result.exitCode };
  }

  public async deployCompanionOverMesh(
    deviceId: string,
    vitrineServerUrl?: string
  ): Promise<{ dispatched: boolean; queuedOffline?: boolean; output: string }> {
    const dev = db
      .prepare('SELECT id, tenant_id, site_id, hostname, ip_address, os_type, status, lifecycle_state, device_role, mesh_node_id FROM devices WHERE id = ?')
      .get(deviceId) as any;
    if (!dev || dev.lifecycle_state === 'archived') {
      return { dispatched: false, output: 'Device not found or archived.' };
    }
    if (!dev.mesh_node_id) {
      return { dispatched: false, output: 'Device is not linked to a MeshCentral node ID.' };
    }

    if (dev.status !== 'online' && dev.status !== 'isolated' && !this.onlineMeshNodeIds.has(String(dev.mesh_node_id))) {
      return {
        dispatched: false,
        queuedOffline: true,
        output: `Endpoint '${dev.hostname}' is offline; queued for automatic push when it comes online.`
      };
    }

    if (!this.meshWs || this.meshWs.readyState !== WebSocket.OPEN) {
      return {
        dispatched: false,
        queuedOffline: true,
        output: `MeshCentral control tunnel is not connected; queued '${dev.hostname}' for automatic push when online.`
      };
    }

    const settings = (db.prepare('SELECT custom_domain, meshcentral_allow_self_signed, tls_mode FROM settings WHERE id = 1').get() || {}) as any;
    let resolvedServerUrl = String(vitrineServerUrl || '').trim();
    if (!resolvedServerUrl) {
      if (settings.custom_domain) {
        const dom = String(settings.custom_domain).trim();
        resolvedServerUrl = dom.startsWith('http') ? dom : `https://${dom}`;
      } else if (process.env.VITRINE_PUBLIC_URL || process.env.PUBLIC_URL) {
        resolvedServerUrl = String(process.env.VITRINE_PUBLIC_URL || process.env.PUBLIC_URL).trim();
      } else {
        const devIp = String(dev.ip_address || '').trim().toLowerCase();
        const isLoopbackTarget = devIp === '127.0.0.1' || devIp === '::1' || devIp === 'localhost';
        if (!isLoopbackTarget) {
          return {
            dispatched: false,
            output: `Cannot deploy Vitrine agent to '${dev.hostname}': configure Settings -> Public Domain or VITRINE_PUBLIC_URL first.`
          };
        }
        resolvedServerUrl = `http://127.0.0.1:${process.env.PORT || 8080}`;
      }
    }

    const tokenId = `tok-mig-${crypto.randomUUID().slice(0, 12)}`;
    const expiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
    const osType: 'windows' | 'linux' | 'macos' =
      dev.os_type === 'linux' || dev.os_type === 'macos' ? dev.os_type : 'windows';

    db.prepare(`
      INSERT INTO installer_audit_log (
        id, token_id, tenant_id, site_id, device_role, technician, ticket_number, platform, expires_at, max_uses, use_count
      ) VALUES (?, ?, ?, ?, ?, 'ms2-migration-wizard', 'MS2-MIGRATION', ?, ?, 1, 0)
    `).run(
      `ia-${crypto.randomUUID().slice(0, 8)}`,
      tokenId,
      dev.tenant_id || 't-default',
      dev.site_id || null,
      dev.device_role || 'Workstation',
      osType,
      expiresAt
    );

    const bootstrapScript = await installerGenerator.generateCompanionOnlyBootstrap({
      os: osType,
      deviceId: dev.id,
      tenantId: dev.tenant_id || 't-default',
      enrollmentToken: tokenId,
      vitrineServerUrl: resolvedServerUrl,
      allowSelfSignedTls:
        settings.tls_mode === 'self_signed' ||
        Boolean(settings.meshcentral_allow_self_signed) ||
        resolvedServerUrl.startsWith('https://127.0.0.1')
    });

    const execRes = await this.runCommandOverMeshWs(String(dev.mesh_node_id), osType, bootstrapScript, 65000);
    if (execRes.live && execRes.exitCode === 0) {
      return { dispatched: true, output: execRes.output || 'Vitrine native agent bootstrap dispatched.' };
    }
    return { dispatched: false, output: execRes.output || 'Failed to dispatch Vitrine native agent over MeshCentral.' };
  }

  public async discoverServerResources(params: {
    url: string;
    apiToken?: string;
    allowSelfSigned?: boolean;
  }): Promise<MeshDiscoveryReport> {
    const startMs = Date.now();
    const urlCheck = validateMeshServerUrl(params.url || '');
    if (!urlCheck.ok || !urlCheck.normalized) {
      return {
        reachable: false,
        authenticated: false,
        source: 'unreachable',
        serverUrl: params.url || '',
        latencyMs: Date.now() - startMs,
        error: urlCheck.error || 'Invalid MeshCentral server URL.',
        groups: [],
        agents: []
      };
    }

    const normalizedUrl = urlCheck.normalized;
    const dnsSafety = await validateOutboundHostSafety(normalizedUrl, {
      allowLoopback: isLoopbackIntegrationAllowed(),
      allowPrivateLan: true
    });
    if (!dnsSafety.safe) {
      return {
        reachable: false,
        authenticated: false,
        source: 'unreachable',
        serverUrl: normalizedUrl,
        latencyMs: Date.now() - startMs,
        error: dnsSafety.reason || 'MeshCentral URL blocked by SSRF policy.',
        groups: [],
        agents: []
      };
    }

    const cleanToken = params.apiToken ? decryptVaultSecret(params.apiToken) || params.apiToken : '';
    let wsAuthError = '';

    if (cleanToken) {
      try {
        const wsReport = await new Promise<{
          ok: boolean;
          meshes: MeshGroup[];
          nodes: DiscoveredMeshAgent[];
          error?: string;
        }>((resolve) => {
          const { wsUrl, headers } = buildMeshWsAuthParams(normalizedUrl, cleanToken, urlCheck.loginKey);
          const allowInsecure = shouldAllowInsecureMeshTls(Boolean(params.allowSelfSigned), normalizedUrl);

          let settled = false;
          const meshes: MeshGroup[] = [];
          const nodes: DiscoveredMeshAgent[] = [];
          const meshNameById = new Map<string, string>();
          const sysInfoByNode = new Map<string, any>();
          const netInfoByNode = new Map<string, any>();
          let gotMeshes = false;
          let gotNodes = false;
          let enrichmentStarted = false;
          let expectedSysReplies = 0;
          let gotSysReplies = 0;
          let expectedNetReplies = 0;
          let gotNetReplies = 0;
          let timer: ReturnType<typeof setTimeout> | null = null;
          let openTimer: ReturnType<typeof setTimeout> | null = null;
          let enrichTimer: ReturnType<typeof setTimeout> | null = null;

          const parsedWs = new URL(wsUrl);
          if (parsedWs.protocol !== 'wss:' && parsedWs.protocol !== 'ws:') {
            resolve({ ok: false, meshes: [], nodes: [], error: 'Invalid MeshCentral WebSocket protocol.' });
            return;
          }
          parsedWs.pathname = '/control.ashx';
          const safeWsUrl = parsedWs.toString();

          const ws = new WebSocket(safeWsUrl, {
            headers,
            lookup: buildPinnedWsLookup(dnsSafety.resolvedAddresses) as any,
            rejectUnauthorized: !allowInsecure,
            handshakeTimeout: 4000
          });

          const mergeAndFinish = (ok: boolean, error?: string) => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);
            if (openTimer) clearTimeout(openTimer);
            if (enrichTimer) clearTimeout(enrichTimer);
            for (const ag of nodes) {
              const extra = extractSysInfoAndNetInfo(sysInfoByNode.get(ag.nodeId), netInfoByNode.get(ag.nodeId));
              Object.assign(ag, extra);
            }
            try {
              ws.removeAllListeners();
              ws.on('error', () => {});
              if (ws.readyState === WebSocket.OPEN) ws.close();
              else if (ws.readyState === WebSocket.CONNECTING) ws.terminate();
            } catch {}
            resolve({ ok, meshes, nodes, error });
          };

          timer = setTimeout(() => {
            mergeAndFinish(ws.readyState === WebSocket.OPEN);
          }, 6000);

          ws.on('open', () => {
            try {
              ws.send(JSON.stringify({ action: 'meshes' }));
              ws.send(JSON.stringify({ action: 'nodes' }));
            } catch {}
            openTimer = setTimeout(() => {
              mergeAndFinish(true);
            }, 3000);
          });

          ws.on('message', (raw) => {
            try {
              const msg = JSON.parse(raw.toString());
              if (msg.action === 'close') {
                const authErr =
                  msg.msg === 'tokenrequired'
                    ? 'MeshCentral requires 2FA/TOTP for this account. Use "Auto-Generate Token" with your 6-digit authenticator code.'
                    : msg.cause === 'notools'
                      ? 'This MeshCentral account has "notools" enabled and cannot access the control WebSocket API.'
                      : `MeshCentral rejected authentication (${msg.msg || msg.cause || 'noauth'}).`;
                mergeAndFinish(false, authErr);
                return;
              }
              if (msg.action === 'meshes' && msg.meshes) {
                gotMeshes = true;
                const list = Array.isArray(msg.meshes) ? msg.meshes : Object.values(msg.meshes);
                for (const m of list as any[]) {
                  const id = String(m._id || m.meshid || '');
                  const name = String(m.name || id);
                  if (id) {
                    meshNameById.set(id, name);
                    meshes.push({ meshid: id, name, desc: m.desc || '', deviceCount: 0 });
                  }
                }
              } else if (msg.action === 'nodes' && msg.nodes && typeof msg.nodes === 'object') {
                gotNodes = true;
                for (const [meshKey, arr] of Object.entries(msg.nodes)) {
                  if (!Array.isArray(arr)) continue;
                  for (const n of arr as any[]) {
                    const osDesc = String(n.osdesc || n.ostype || 'Windows');
                    const osType = detectOsTypeFromMeshNode(n);
                    const base = extractBaseNodeFields(n);
                    nodes.push({
                      nodeId: String(n._id || ''),
                      hostname: String(n.name || n.rname || 'endpoint'),
                      meshId: meshKey,
                      meshName: meshNameById.get(meshKey) || meshKey,
                      osDesc,
                      osType,
                      ipAddress: String(n.ip || ''),
                      online: Boolean(n.conn && (Number(n.conn) & 1) !== 0),
                      ...base
                    });
                  }
                }
                for (const g of meshes) {
                  g.deviceCount = nodes.filter((n) => n.meshId === g.meshid).length;
                }
              } else if (msg.action === 'getsysinfo' && msg.nodeid) {
                gotSysReplies++;
                if (!msg.noinfo) sysInfoByNode.set(String(msg.nodeid), msg);
                if (gotSysReplies >= expectedSysReplies && gotNetReplies >= expectedNetReplies) {
                  mergeAndFinish(true);
                }
                return;
              } else if (msg.action === 'getnetworkinfo' && msg.nodeid) {
                gotNetReplies++;
                if (!msg.noinfo) netInfoByNode.set(String(msg.nodeid), msg);
                if (gotSysReplies >= expectedSysReplies && gotNetReplies >= expectedNetReplies) {
                  mergeAndFinish(true);
                }
                return;
              }

              if (gotMeshes && gotNodes && !enrichmentStarted) {
                enrichmentStarted = true;
                const toQuery = nodes.filter((n) => n.nodeId).slice(0, 50);
                if (toQuery.length === 0) {
                  mergeAndFinish(true);
                  return;
                }
                expectedSysReplies = toQuery.length;
                expectedNetReplies = toQuery.length;
                try {
                  for (const ag of toQuery) {
                    ws.send(JSON.stringify({ action: 'getsysinfo', nodeid: ag.nodeId, nodeinfo: true }));
                    ws.send(JSON.stringify({ action: 'getnetworkinfo', nodeid: ag.nodeId }));
                  }
                } catch {}
                enrichTimer = setTimeout(() => {
                  mergeAndFinish(true);
                }, 2500);
              }
            } catch {}
          });

          ws.on('error', (err) => {
            mergeAndFinish(false, err.message);
          });

          ws.on('close', (code) => {
            if (!settled) {
              mergeAndFinish(
                false,
                code >= 4000
                  ? `MeshCentral rejected auth credentials (code ${code})`
                  : 'MeshCentral closed the WebSocket connection before authentication succeeded.'
              );
            }
          });
        });

        if (wsReport.ok) {
          return {
            reachable: true,
            authenticated: true,
            source: 'live_ws_control',
            serverUrl: normalizedUrl,
            latencyMs: Date.now() - startMs,
            groups: wsReport.meshes,
            agents: wsReport.nodes
          };
        }
        if (wsReport.error) {
          wsAuthError = wsReport.error;
        }
      } catch {}
    }

    // Reachability fallback probe
    try {
      const allowInsecure = shouldAllowInsecureMeshTls(Boolean(params.allowSelfSigned), normalizedUrl);
      const rootRes = await safeOutboundFetch(normalizedUrl, {
        method: 'GET',
        timeoutMs: 4000,
        maxBytes: 64 * 1024,
        allowInsecureTls: allowInsecure,
        safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
      });
      if (rootRes.status > 0 && rootRes.status < 500) {
        return {
          reachable: true,
          authenticated: false,
          source: 'http_rest_api',
          serverUrl: normalizedUrl,
          latencyMs: Date.now() - startMs,
          error: wsAuthError || 'Server is reachable, but WebSocket control authentication did not succeed.',
          groups: [],
          agents: []
        };
      }
      return {
        reachable: false,
        authenticated: false,
        source: 'unreachable',
        serverUrl: normalizedUrl,
        latencyMs: Date.now() - startMs,
        error: wsAuthError || `MeshCentral returned HTTP ${rootRes.status}.`,
        groups: [],
        agents: []
      };
    } catch (err: any) {
      return {
        reachable: false,
        authenticated: false,
        source: 'unreachable',
        serverUrl: normalizedUrl,
        latencyMs: Date.now() - startMs,
        error: wsAuthError || err?.message || 'Unable to reach MeshCentral server.',
        groups: [],
        agents: []
      };
    }
  }
}

export async function generateMeshLoginToken(params: {
  url: string;
  username: string;
  password: string;
  totp?: string;
  tokenName?: string;
  allowSelfSigned?: boolean;
}): Promise<{
  success: boolean;
  tokenName?: string;
  tokenUser?: string;
  tokenPass?: string;
  combinedToken?: string;
  totpRequired?: boolean;
  error?: string;
}> {
  const urlCheck = validateMeshServerUrl(params.url);
  if (!urlCheck.ok || !urlCheck.normalized) {
    return { success: false, error: urlCheck.error || 'Invalid MeshCentral server URL.' };
  }

  const normalizedUrl = urlCheck.normalized;
  const dnsSafety = await validateOutboundHostSafety(normalizedUrl, {
    allowLoopback: isLoopbackIntegrationAllowed(),
    allowPrivateLan: true
  });
  if (!dnsSafety.safe) {
    return { success: false, error: dnsSafety.reason || 'MeshCentral URL blocked by outbound safety policy.' };
  }

  const username = String(params.username || '').trim();
  const password = String(params.password || '');
  if (!username || !password) {
    return { success: false, error: 'MeshCentral username and password are required.' };
  }

  const authParts = [
    Buffer.from(username, 'utf8').toString('base64'),
    Buffer.from(password, 'utf8').toString('base64')
  ];
  const totp = String(params.totp || '').trim();
  if (totp) {
    authParts.push(Buffer.from(totp, 'utf8').toString('base64'));
  }

  const baseWs = normalizedUrl.replace(/^http/i, 'ws');
  const wsUrl = `${baseWs}/control.ashx${urlCheck.loginKey ? `?key=${encodeURIComponent(urlCheck.loginKey)}` : ''}`;
  const allowInsecure = shouldAllowInsecureMeshTls(Boolean(params.allowSelfSigned), normalizedUrl);
  const desiredTokenName = String(params.tokenName || 'Vitrine RMM').trim().slice(0, 64) || 'Vitrine RMM';

  return await new Promise((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const ws = new WebSocket(wsUrl, {
      headers: { 'x-meshauth': authParts.join(',') },
      lookup: buildPinnedWsLookup(dnsSafety.resolvedAddresses) as any,
      rejectUnauthorized: !allowInsecure,
      handshakeTimeout: 5000
    });

    const finish = (res: {
      success: boolean;
      tokenName?: string;
      tokenUser?: string;
      tokenPass?: string;
      combinedToken?: string;
      totpRequired?: boolean;
      error?: string;
    }) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try {
        ws.removeAllListeners();
        ws.on('error', () => {});
        if (ws.readyState === WebSocket.OPEN) ws.close();
        else if (ws.readyState === WebSocket.CONNECTING) ws.terminate();
      } catch {}
      resolve(res);
    };

    timer = setTimeout(() => {
      finish({ success: false, error: 'Timed out waiting for MeshCentral Login Token response.' });
    }, 8000);

    ws.on('open', () => {
      try {
        ws.send(
          JSON.stringify({
            action: 'createLoginToken',
            name: desiredTokenName,
            expire: 0,
            responseid: 'vitrine-tok'
          })
        );
      } catch (err: any) {
        finish({ success: false, error: err?.message || 'Failed to send createLoginToken command.' });
      }
    });

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        if (!msg || typeof msg !== 'object') return;

        if (msg.action === 'close') {
          if (msg.msg === 'tokenrequired') {
            finish({
              success: false,
              totpRequired: true,
              error: '2FA / TOTP verification required. Enter your current 6-digit authenticator code and try again.'
            });
            return;
          }
          if (msg.cause === 'notools') {
            finish({
              success: false,
              error: 'This MeshCentral account has "notools" restricted and cannot generate Login Tokens.'
            });
            return;
          }
          finish({
            success: false,
            error: `MeshCentral rejected login (${msg.msg || msg.cause || 'invalid credentials'}).`
          });
          return;
        }

        if (msg.action === 'createLoginToken') {
          if (msg.result) {
            finish({
              success: false,
              error: `MeshCentral declined Login Token creation: ${String(msg.result)}`
            });
            return;
          }
          if (msg.tokenUser && msg.tokenPass) {
            const tokenUser = String(msg.tokenUser);
            const tokenPass = String(msg.tokenPass);
            finish({
              success: true,
              tokenName: String(msg.name || desiredTokenName),
              tokenUser,
              tokenPass,
              combinedToken: `${tokenUser}:${tokenPass}`
            });
          }
        }
      } catch {
        // Ignore non-JSON frames
      }
    });

    ws.on('error', (err) => {
      finish({ success: false, error: err?.message || 'Failed to connect to MeshCentral server.' });
    });

    ws.on('close', (code) => {
      if (!settled) {
        finish({
          success: false,
          error:
            code >= 4000
              ? `MeshCentral closed connection with auth error code ${code}.`
              : 'MeshCentral closed the WebSocket connection before generating a Login Token.'
        });
      }
    });
  });
}

export const meshBridge = new MeshCentralBridge();
