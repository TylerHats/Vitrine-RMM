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
