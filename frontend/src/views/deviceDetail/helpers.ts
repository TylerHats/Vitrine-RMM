import type { Device } from '../../types/index.js';
import type { LiveMetricsSnapshot } from './types.js';

const PCI_VENDORS: Record<string, string> = {
  '0x802C': 'Micron / Crucial Technology',
  '0x144D': 'Samsung Electronics',
  '0x10DE': 'NVIDIA Corporation',
  '0x8086': 'Intel Corporation',
  '0x1002': 'AMD / Radeon Technologies',
  '0x15B7': 'Western Digital / SanDisk',
  '0x10EC': 'Realtek Semiconductor',
  '0x14E4': 'Broadcom'
};

export const DEVICE_ROLE_OPTIONS = [
  'Desktop',
  'Laptop',
  'Server',
  'Domain Controller',
  'Hypervisor',
  'Virtual Machine',
  'Virtual Server',
  'Workstation',
  'QuickSupport'
] as const;

export function parseFieldOptions(raw?: string | null): string[] {
  if (!raw) return [];
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) return parsed.map((v) => String(v));
    } catch {
      // Fallback to comma-separated parsing if JSON is malformed
    }
  }
  return trimmed
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function formatVendor(vendorId?: string): string {
  if (!vendorId) return 'Generic OEM';
  return PCI_VENDORS[vendorId] || `Vendor ID ${vendorId}`;
}

export function formatUptime(seconds?: number | null): string {
  const s = Number(seconds ?? 0);
  if (!Number.isFinite(s) || s <= 0) return 'Not reported';
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function formatFixed(val: unknown, digits = 1): string {
  const num = Number(val ?? 0);
  return Number.isFinite(num) ? num.toFixed(digits) : (0).toFixed(digits);
}

export function formatUpper(val: unknown, fallback = ''): string {
  return String(val ?? fallback).toUpperCase();
}

export function getErrorMessage(err: unknown, fallback = 'Unexpected error'): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err.trim()) return err;
  if (err && typeof err === 'object' && 'message' in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === 'string' && msg.trim()) return msg;
  }
  return fallback;
}

export function isMfaError(err: unknown): boolean {
  return getErrorMessage(err, '').toLowerCase().includes('mfa');
}

export function readStr(record: Record<string, unknown>, ...keys: string[]): string {
  for (const k of keys) {
    const val = record[k];
    if (typeof val === 'string' && val.trim()) return val;
    if (typeof val === 'number' && Number.isFinite(val)) return String(val);
  }
  return '';
}

export function readNum(record: Record<string, unknown>, ...keys: string[]): number | null {
  for (const k of keys) {
    const val = record[k];
    if (typeof val === 'number' && Number.isFinite(val)) return val;
    if (typeof val === 'string' && val.trim() !== '') {
      const parsed = Number(val);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return null;
}

export function readBool(record: Record<string, unknown>, key: string): boolean | undefined {
  const val = record[key];
  return typeof val === 'boolean' ? val : undefined;
}

export function liveMetricsFromDevice(dev: Device): LiveMetricsSnapshot {
  const rx = Number(dev.net_rx_mbps ?? 0);
  const tx = Number(dev.net_tx_mbps ?? 0);
  const safeRx = Number.isFinite(rx) ? rx : 0;
  const safeTx = Number.isFinite(tx) ? tx : 0;
  return {
    cpu: Number(dev.cpu_usage ?? 0),
    ram: Number(dev.ram_used_gb ?? 0),
    ramTotal: Number(dev.ram_total_gb ?? 0),
    diskFree: Number(dev.disk_free_gb ?? 0),
    diskTotal: Number(dev.disk_total_gb ?? 0),
    netRxMbps: safeRx,
    netTxMbps: safeTx,
    netMbpsStr: (safeRx + safeTx).toFixed(2)
  };
}

export function isDeviceWolEnabled(device: Device): boolean {
  const wolStatusNorm = String(device.wol_status || '').trim().toLowerCase();
  return (
    wolStatusNorm === 'configured' ||
    (wolStatusNorm.startsWith('enabled') && Boolean(device.wol_configured_at)) ||
    (wolStatusNorm !== 'pending' &&
      !wolStatusNorm.includes('pending') &&
      wolStatusNorm !== 'queued' &&
      !wolStatusNorm.startsWith('failed') &&
      wolStatusNorm !== 'not configured' &&
      wolStatusNorm !== 'unavailable' &&
      Boolean(device.wol_configured_at))
  );
}

const JEDEC_RAM_VENDORS: Readonly<Record<string, string>> = {
  '00CE': 'Samsung',
  '80CE': 'Samsung',
  '04CE': 'Samsung',
  '00AD': 'SK Hynix',
  '80AD': 'SK Hynix',
  '002C': 'Micron',
  '802C': 'Micron',
  '00C1': 'Infineon',
  '80C1': 'Infineon',
  '0098': 'Toshiba',
  '8098': 'Toshiba',
  '0040': 'Mosel Vitelic',
  '8040': 'Mosel Vitelic',
  '000B': 'Nanya',
  '800B': 'Nanya',
  '00B5': 'SpecTek',
  '80B5': 'SpecTek',
  '0198': 'Kingston',
  '8198': 'Kingston',
  '014F': 'Transcend',
  '814F': 'Transcend',
  '017A': 'Apacer',
  '817A': 'Apacer',
  '0194': 'Smart Modular',
  '8194': 'Smart Modular',
  '0132': 'ADATA',
  '8132': 'ADATA',
  '01BA': 'Micron',
  '81BA': 'Micron',
  '029E': 'Corsair',
  '829E': 'Corsair',
  '02FE': 'Elpida',
  '82FE': 'Elpida',
  '02BA': 'Qimonda',
  '82BA': 'Qimonda',
  '030B': 'Nanya',
  '830B': 'Nanya',
  '04CD': 'G.Skill',
  '84CD': 'G.Skill',
  '04CB': 'ADATA',
  '84CB': 'ADATA',
  '04EF': 'TeamGroup',
  '84EF': 'TeamGroup',
  '0443': 'Ramaxel',
  '8443': 'Ramaxel',
  '0420': 'G.Skill',
  '8420': 'G.Skill',
  '04B0': 'OCZ',
  '84B0': 'OCZ',
  '059B': 'Crucial',
  '859B': 'Crucial',
  '0502': 'Patriot',
  '8502': 'Patriot',
  '0551': 'Qimonda',
  '8551': 'Qimonda',
  '06C1': 'ASint',
  '86C1': 'ASint',
  '0634': 'Mushkin',
  '8634': 'Mushkin',
  '06F1': 'Innodisk',
  '86F1': 'Innodisk',
  '0707': 'Smart Modular',
  '8707': 'Smart Modular',
  '0763': 'Kingston',
  '8763': 'Kingston',
  '0B9B': 'Crucial',
  '8B9B': 'Crucial'
};

const UNKNOWN_RAM_STRINGS = new Set([
  '',
  'unknown',
  'undefined',
  'not specified',
  'to be filled by o.e.m.',
  'default string',
  'none',
  'n/a',
  '0',
  '0000',
  '0x0000',
  'ffff',
  '0xffff',
  'bank 0',
  'manufacturer0',
  'manufacturer1',
  'manufacturer2',
  'manufacturer3',
  'manufacturer',
  'no dimm',
  'empty'
]);

const PART_NUMBER_PREFIXES: ReadonlyArray<readonly [string, string]> = [
  ['M393', 'Samsung'],
  ['M378', 'Samsung'],
  ['M471', 'Samsung'],
  ['M323', 'Samsung'],
  ['M324', 'Samsung'],
  ['M391', 'Samsung'],
  ['HMAA', 'SK Hynix'],
  ['HMCG', 'SK Hynix'],
  ['HMA', 'SK Hynix'],
  ['HMC', 'SK Hynix'],
  ['HMT', 'SK Hynix'],
  ['MTA', 'Micron'],
  ['MTC', 'Micron'],
  ['MT18', 'Micron'],
  ['MT36', 'Micron'],
  ['MT16', 'Micron'],
  ['MT8', 'Micron'],
  ['CP2K', 'Crucial'],
  ['BLS', 'Crucial'],
  ['BLT', 'Crucial'],
  ['CT', 'Crucial'],
  ['BL', 'Crucial'],
  ['KVR', 'Kingston'],
  ['KHX', 'Kingston'],
  ['KSM', 'Kingston'],
  ['KTD', 'Kingston'],
  ['KTH', 'Kingston'],
  ['KCP', 'Kingston'],
  ['KF', 'Kingston'],
  ['CBD', 'Kingston'],
  ['CMK', 'Corsair'],
  ['CMW', 'Corsair'],
  ['CMH', 'Corsair'],
  ['CMT', 'Corsair'],
  ['CMS', 'Corsair'],
  ['CMV', 'Corsair'],
  ['CMP', 'Corsair'],
  ['F3-', 'G.Skill'],
  ['F4-', 'G.Skill'],
  ['F5-', 'G.Skill'],
  ['AD4', 'ADATA'],
  ['AD5', 'ADATA'],
  ['AX4', 'ADATA'],
  ['AX5', 'ADATA'],
  ['FF3D', 'TeamGroup'],
  ['FF4D', 'TeamGroup'],
  ['TED', 'TeamGroup'],
  ['TLZ', 'TeamGroup'],
  ['TPD', 'TeamGroup'],
  ['TF', 'TeamGroup'],
  ['PSD', 'Patriot'],
  ['PVS', 'Patriot'],
  ['PVB', 'Patriot'],
  ['PV', 'Patriot'],
  ['NMUD', 'Nanya'],
  ['NT', 'Nanya'],
  ['TS', 'Transcend'],
  ['JM', 'Transcend'],
  ['SQR', 'Advantech'],
  ['SNP', 'Dell'],
  ['V-COLOR', 'v-color']
];

export function resolveRamManufacturer(rawManufacturer?: unknown, rawPartNumber?: unknown): string {
  const mfg = String(rawManufacturer ?? '').trim();
  const part = String(rawPartNumber ?? '').trim().toUpperCase();
  const mfgLower = mfg.toLowerCase();

  if (mfg && !UNKNOWN_RAM_STRINGS.has(mfgLower)) {
    const cleanHex = mfg.toUpperCase().replace(/^0X/, '').replace(/\s+/g, '');
    if (/^[0-9A-F]{4}$/.test(cleanHex)) {
      if (JEDEC_RAM_VENDORS[cleanHex]) return JEDEC_RAM_VENDORS[cleanHex];
      const lastByte = cleanHex.slice(2);
      const bank = (parseInt(cleanHex.slice(0, 2), 16) & 0x7f).toString(16).padStart(2, '0').toUpperCase();
      const normKey = `${bank}${lastByte}`;
      if (JEDEC_RAM_VENDORS[normKey]) return JEDEC_RAM_VENDORS[normKey];
    }
    if (mfgLower === 'samsung electronics') return 'Samsung';
    if (mfgLower === 'hynix' || mfgLower === 'hyundai electronics' || mfgLower === 'sk hynix inc.') return 'SK Hynix';
    if (mfgLower === 'micron technology' || mfgLower === 'micron tech') return 'Micron';
    if (mfgLower === 'a-data technology' || mfgLower === 'adata technology') return 'ADATA';
    if (mfgLower === 'g skill intl' || mfgLower === 'g.skill intl') return 'G.Skill';
    if (mfgLower === 'kingston technology') return 'Kingston';
    if (mfgLower === 'team group inc' || mfgLower === 'teamgroup inc.') return 'TeamGroup';
    return mfg;
  }

  if (part) {
    for (const [prefix, brand] of PART_NUMBER_PREFIXES) {
      if (part.startsWith(prefix)) return brand;
    }
  }

  return 'Unknown';
}
