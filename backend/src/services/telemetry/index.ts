import { db } from '../../db/index.js';
import {
  extractSignalsFromHardwareDetails,
  inferDeviceRole,
  shouldAutoUpdateDeviceRole
} from '../../utils/deviceRole.js';
import { parseUtcSqlTimestampMs } from '../../utils/time.js';

export interface TelemetryNicSnapshot {
  name: string;
  mac?: string;
  connected: boolean;
  rxMbps: number;
  txMbps: number;
}

export interface TelemetryKnownNic {
  name: string;
  mac?: string;
  connected?: boolean;
  ipv4?: string;
  ipv6?: string;
}

export interface TelemetrySampleInput {
  cpuUsage?: number | null;
  ramUsedGb?: number | null;
  ramTotalGb?: number | null;
  diskFreeGb?: number | null;
  diskTotalGb?: number | null;
  netRxMbps?: number | null;
  netTxMbps?: number | null;
  nics?: TelemetryNicSnapshot[] | null;
  uptimeSeconds?: number | null;
  loggedInUser?: string | null;
  hardwareDetails?: Record<string, any> | null;
  recordedAt?: string;
  forceHistoryInsert?: boolean;
}

export interface TelemetryVolumeSnapshot {
  mount: string;
  label?: string;
  totalGb: number;
  freeGb: number;
  usedPct: number;
}

export interface TelemetryUptimeSegment {
  state: 'online' | 'offline' | 'no_data';
  start: string;
  end: string;
  durationMs: number;
  actualStart?: string;
  actualEnd?: string;
  actualDurationMs?: number;
}

export interface TelemetryOfflineInterval {
  start: string;
  end: string;
}

export interface TelemetryHistoryPoint {
  recorded_at: string;
  cpu_usage: number;
  ram_used_gb: number;
  ram_total_gb: number;
  ram_used_pct: number;
  disk_used_pct: number;
  disk_free_gb: number;
  disk_total_gb: number;
  net_rx_mbps: number;
  net_tx_mbps: number;
  net_total_mbps: number;
  volumes?: TelemetryVolumeSnapshot[];
  nics?: TelemetryNicSnapshot[];
}

export interface TelemetrySeriesStats {
  current: number;
  avg: number;
  max: number;
  min: number;
}

export interface TelemetryHistoryResponse {
  deviceId: string;
  range: string;
  sampleCount: number;
  retentionDays: number;
  windowStart: string;
  windowEnd: string;
  gapThresholdMs: number;
  uptimePct: number | null;
  uptimeSegments: TelemetryUptimeSegment[];
  offlineIntervals: TelemetryOfflineInterval[];
  knownNics: TelemetryKnownNic[];
  current: {
    cpu_usage: number;
    ram_used_gb: number;
    ram_total_gb: number;
    ram_used_pct: number;
    disk_free_gb: number;
    disk_total_gb: number;
    disk_used_pct: number;
    net_rx_mbps: number;
    net_tx_mbps: number;
    uptime_seconds: number;
    logged_in_user: string;
    last_seen: string;
  } | null;
  summary: {
    cpu: TelemetrySeriesStats;
    ramPct: TelemetrySeriesStats;
    ramUsedGb: TelemetrySeriesStats;
    diskUsedPct: TelemetrySeriesStats;
    netMbps: TelemetrySeriesStats;
  };
  points: TelemetryHistoryPoint[];
}

function clamp(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return min;
  return Math.min(max, Math.max(min, val));
}

function roundTo(val: number, decimals = 2): number {
  const factor = Math.pow(10, decimals);
  return Math.round(val * factor) / factor;
}

function isPlainObject(v: unknown): v is Record<string, any> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function extractCompactVolumes(hardwareDetailsJson: string | null | undefined): TelemetryVolumeSnapshot[] {
  if (!hardwareDetailsJson) return [];
  try {
    const parsed = JSON.parse(hardwareDetailsJson);
    const vols = parsed?.storage?.volumes;
    if (!Array.isArray(vols)) return [];
    const out: TelemetryVolumeSnapshot[] = [];
    for (const v of vols.slice(0, 24)) {
      if (!v || typeof v !== 'object') continue;
      const mount = String(v.mount || '').trim();
      const totalGb = Number(v.totalGb ?? 0);
      const freeGb = Number(v.freeGb ?? 0);
      if (!mount || !Number.isFinite(totalGb) || totalGb <= 0) continue;
      const safeFree = Number.isFinite(freeGb) ? Math.max(0, Math.min(freeGb, totalGb)) : 0;
      const rawPct = v.usedPct != null ? Number(v.usedPct) : ((totalGb - safeFree) / totalGb) * 100;
      const label = v.label ? String(v.label).trim().slice(0, 64) : undefined;
      out.push({
        mount: mount.slice(0, 64),
        ...(label ? { label } : {}),
        totalGb: roundTo(totalGb, 2),
        freeGb: roundTo(safeFree, 2),
        usedPct: roundTo(clamp(rawPct, 0, 100), 1)
      });
    }
    return out;
  } catch {
    return [];
  }
}

function parseVolumesJson(raw: string | null | undefined): TelemetryVolumeSnapshot[] | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed) || parsed.length === 0) return undefined;
    return parsed as TelemetryVolumeSnapshot[];
  } catch {
    return undefined;
  }
}

function normalizeNicSnapshots(raw: unknown): TelemetryNicSnapshot[] {
  if (!Array.isArray(raw)) return [];
  const out: TelemetryNicSnapshot[] = [];
  const seen = new Set<string>();
  for (const item of raw.slice(0, 24)) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const name = String(rec.name || rec.interface || '').trim().slice(0, 64);
    if (!name) continue;
    const key = name.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const mac = rec.mac ? String(rec.mac).trim().slice(0, 32) : undefined;
    const connected = rec.connected !== undefined ? Boolean(rec.connected) : true;
    const rx = Number(rec.rxMbps ?? 0);
    const tx = Number(rec.txMbps ?? 0);
    out.push({
      name,
      ...(mac ? { mac } : {}),
      connected,
      rxMbps: connected && Number.isFinite(rx) ? roundTo(Math.max(0, rx), 3) : 0,
      txMbps: connected && Number.isFinite(tx) ? roundTo(Math.max(0, tx), 3) : 0
    });
    if (out.length >= 16) break;
  }
  return out;
}

function parseNicsJson(raw: string | null | undefined): TelemetryNicSnapshot[] | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  try {
    const parsed = JSON.parse(raw);
    const norm = normalizeNicSnapshots(parsed);
    return norm.length > 0 ? norm : undefined;
  } catch {
    return undefined;
  }
}

export function recordDeviceAvailabilityTransition(
  deviceId: string,
  state: 'online' | 'offline',
  recordedAtIso?: string
): boolean {
  if (!deviceId) return false;
  try {
    const latest = db
      .prepare(
        'SELECT state FROM device_availability_events WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 1'
      )
      .get(deviceId) as { state?: string } | undefined;
    if (latest?.state === state) return false;
    const ts = normalizeIsoRecordedAt(recordedAtIso);
    db.prepare(
      'INSERT INTO device_availability_events (device_id, state, recorded_at) VALUES (?, ?, ?)'
    ).run(deviceId, state, ts);
    return true;
  } catch {
    return false;
  }
}

export function getTelemetryRetentionDays(): number {
  let retentionDays = 90;
  try {
    const globalPol = db
      .prepare("SELECT telemetry_history_retention_days FROM policies WHERE tier = 'global' LIMIT 1")
      .get() as { telemetry_history_retention_days?: number } | undefined;
    if (globalPol?.telemetry_history_retention_days && Number.isFinite(globalPol.telemetry_history_retention_days)) {
      retentionDays = Math.max(1, Math.min(3650, Math.floor(globalPol.telemetry_history_retention_days)));
    }
  } catch {}
  return retentionDays;
}

/**
 * Deep-merges incoming hardware metadata without overwriting previously discovered
 * sections (e.g., DIMM modules, storage drives, network adapters) with empty values.
 */
export function mergeHardwareDetailsJson(
  existingJson: string | null | undefined,
  incoming: Record<string, any> | null | undefined
): string {
  let existing: Record<string, any> = {};
  if (existingJson) {
    try {
      const parsed = JSON.parse(existingJson);
      if (isPlainObject(parsed)) existing = parsed;
    } catch {
      existing = {};
    }
  }
  if (!incoming || !isPlainObject(incoming)) {
    return JSON.stringify(existing);
  }

  const MAX_DEPTH = 8;
  const MAX_KEYS = 64;
  const MAX_ARRAY_LEN = 128;
  const MAX_STR_LEN = 2048;
  const MAX_HARDWARE_JSON_BYTES = 262144;

  const sanitizeValue = (val: unknown, depth: number, maxArr = MAX_ARRAY_LEN): any => {
    if (typeof val === 'string') return val.length > MAX_STR_LEN ? val.slice(0, MAX_STR_LEN) : val;
    if (Array.isArray(val)) {
      return val.slice(0, maxArr).map((item) => sanitizeValue(item, depth + 1, maxArr));
    }
    if (isPlainObject(val)) {
      if (depth >= MAX_DEPTH) return {};
      const out: Record<string, any> = {};
      let count = 0;
      for (const [k, v] of Object.entries(val)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        if (count >= MAX_KEYS) break;
        out[k] = sanitizeValue(v, depth + 1, maxArr);
        count++;
      }
      return out;
    }
    return val;
  };

  const mergeObj = (base: Record<string, any>, patch: Record<string, any>, depth = 0): Record<string, any> => {
    const out: Record<string, any> = {};
    let count = 0;
    for (const [key, val] of Object.entries(base)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      if (count >= MAX_KEYS) break;
      out[key] = sanitizeValue(val, depth + 1);
      count++;
    }
    for (const [key, val] of Object.entries(patch)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      if (val === undefined || val === null || val === '') continue;
      if (out[key] === undefined && count >= MAX_KEYS) continue;
      if (Array.isArray(val)) {
        if (val.length > 0 || !Array.isArray(out[key])) {
          if (out[key] === undefined) count++;
          out[key] = sanitizeValue(val, depth + 1);
        }
      } else if (isPlainObject(val)) {
        if (depth < MAX_DEPTH) {
          if (out[key] === undefined) count++;
          out[key] = mergeObj(isPlainObject(out[key]) ? out[key] : {}, val, depth + 1);
        } else if (!isPlainObject(out[key])) {
          if (out[key] === undefined) count++;
          out[key] = sanitizeValue(val, depth + 1);
        }
      } else {
        if (out[key] === undefined) count++;
        out[key] = sanitizeValue(val, depth + 1);
      }
    }
    return out;
  };

  const merged = mergeObj(existing, incoming, 0);
  let serialized = JSON.stringify(merged);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_HARDWARE_JSON_BYTES) {
    const compact = sanitizeValue(merged, 0, 24);
    serialized = JSON.stringify(compact);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_HARDWARE_JSON_BYTES) {
      const minimal = sanitizeValue(incoming, 0, 16);
      serialized = JSON.stringify(minimal);
      if (Buffer.byteLength(serialized, 'utf8') > MAX_HARDWARE_JSON_BYTES) {
        serialized = JSON.stringify({ truncated: true, lastHardwareScanAt: new Date().toISOString() });
      }
    }
  }
  return serialized;
}

function normalizeIsoRecordedAt(raw?: string | null): string {
  if (raw) {
    const ms = parseUtcSqlTimestampMs(String(raw));
    if (Number.isFinite(ms)) return new Date(ms).toISOString();
  }
  return new Date().toISOString();
}

export function recordDeviceTelemetrySample(
  deviceId: string,
  sample: TelemetrySampleInput
): {
  recorded: boolean;
  insertedHistory: boolean;
  point?: TelemetryHistoryPoint;
} {
  const dev = db
    .prepare(`
      SELECT id, os_type, os_version, manufacturer, model, bios_version, device_role, device_role_manual,
             cpu_usage, ram_used_gb, ram_total_gb, disk_free_gb, disk_total_gb,
             net_rx_mbps, net_tx_mbps, uptime_seconds, logged_in_user, hardware_details_json
      FROM devices
      WHERE id = ?
    `)
    .get(deviceId) as any;

  if (!dev) {
    return { recorded: false, insertedHistory: false };
  }

  const nextCpu =
    sample.cpuUsage != null && Number.isFinite(Number(sample.cpuUsage))
      ? roundTo(clamp(Number(sample.cpuUsage), 0, 100), 1)
      : Number(dev.cpu_usage || 0);

  const nextRamTotal =
    sample.ramTotalGb != null && Number.isFinite(Number(sample.ramTotalGb)) && Number(sample.ramTotalGb) > 0
      ? roundTo(Number(sample.ramTotalGb), 2)
      : Number(dev.ram_total_gb || 0);

  const rawRamUsed =
    sample.ramUsedGb != null && Number.isFinite(Number(sample.ramUsedGb)) && Number(sample.ramUsedGb) >= 0
      ? roundTo(Number(sample.ramUsedGb), 2)
      : Number(dev.ram_used_gb || 0);
  const nextRamUsed = nextRamTotal > 0 ? roundTo(Math.min(rawRamUsed, nextRamTotal), 2) : rawRamUsed;

  const mergedHardwareJson = sample.hardwareDetails
    ? mergeHardwareDetailsJson(dev.hardware_details_json, {
        ...sample.hardwareDetails,
        lastHardwareScanAt: new Date().toISOString()
      })
    : dev.hardware_details_json || '{}';

  const volumesForDiskFallback = extractCompactVolumes(mergedHardwareJson);
  const incomingDiskTotalValid =
    sample.diskTotalGb != null && Number.isFinite(Number(sample.diskTotalGb)) && Number(sample.diskTotalGb) > 0;
  const incomingDiskFreeValid =
    sample.diskFreeGb != null &&
    Number.isFinite(Number(sample.diskFreeGb)) &&
    Number(sample.diskFreeGb) >= 0 &&
    // Never accept a transient 0/0 sample as "0 GB free" against a previous non-zero total (causes 100% spikes)
    !(Number(sample.diskFreeGb) === 0 && !incomingDiskTotalValid);

  let nextDiskTotal = incomingDiskTotalValid
    ? roundTo(Number(sample.diskTotalGb), 2)
    : Number(dev.disk_total_gb || 0);
  let rawDiskFree = incomingDiskFreeValid
    ? roundTo(Number(sample.diskFreeGb), 2)
    : Number(dev.disk_free_gb || 0);

  if (nextDiskTotal <= 0 && volumesForDiskFallback.length > 0) {
    const sumTotal = volumesForDiskFallback.reduce((acc, v) => acc + v.totalGb, 0);
    const sumFree = volumesForDiskFallback.reduce((acc, v) => acc + v.freeGb, 0);
    if (sumTotal > 0) {
      nextDiskTotal = roundTo(sumTotal, 2);
      rawDiskFree = roundTo(Math.min(sumFree, sumTotal), 2);
    }
  }
  const nextDiskFree = nextDiskTotal > 0 ? roundTo(Math.min(rawDiskFree, nextDiskTotal), 2) : rawDiskFree;

  const diskUsedPct =
    nextDiskTotal > 0
      ? roundTo(clamp(((nextDiskTotal - nextDiskFree) / nextDiskTotal) * 100, 0, 100), 1)
      : 0;

  const nextNetRx =
    sample.netRxMbps != null && Number.isFinite(Number(sample.netRxMbps))
      ? roundTo(Math.max(0, Number(sample.netRxMbps)), 3)
      : Number(dev.net_rx_mbps || 0);

  const nextNetTx =
    sample.netTxMbps != null && Number.isFinite(Number(sample.netTxMbps))
      ? roundTo(Math.max(0, Number(sample.netTxMbps)), 3)
      : Number(dev.net_tx_mbps || 0);

  const nextUptime =
    sample.uptimeSeconds != null && Number.isFinite(Number(sample.uptimeSeconds)) && Number(sample.uptimeSeconds) >= 0
      ? Math.floor(Number(sample.uptimeSeconds))
      : Number(dev.uptime_seconds || 0);

  const nextLoggedInUser =
    sample.loggedInUser !== undefined && sample.loggedInUser !== null
      ? String(sample.loggedInUser).trim().slice(0, 128)
      : String(dev.logged_in_user || '');

  const hwSys = (sample.hardwareDetails?.system || {}) as Record<string, any>;
  const nextManufacturer = String(hwSys.manufacturer || dev.manufacturer || '').trim();
  const nextModel = String(hwSys.model || dev.model || '').trim();
  const nextBiosVersion = String(hwSys.biosVersion || dev.bios_version || '').trim();

  const roleSignals = extractSignalsFromHardwareDetails(mergedHardwareJson, {
    os_type: dev.os_type,
    os_version: dev.os_version,
    manufacturer: nextManufacturer,
    model: nextModel,
    bios_version: nextBiosVersion
  });
  const inferredRole = inferDeviceRole(roleSignals);
  const nextDeviceRole = shouldAutoUpdateDeviceRole(dev.device_role, dev.device_role_manual, inferredRole)
    ? (inferredRole as string)
    : dev.device_role;

  const recordedAt = normalizeIsoRecordedAt(sample.recordedAt);

  db.prepare(`
    UPDATE devices
    SET cpu_usage = ?,
        ram_used_gb = ?,
        ram_total_gb = ?,
        disk_free_gb = ?,
        disk_total_gb = ?,
        net_rx_mbps = ?,
        net_tx_mbps = ?,
        uptime_seconds = ?,
        logged_in_user = ?,
        manufacturer = ?,
        model = ?,
        bios_version = ?,
        device_role = ?,
        hardware_details_json = ?,
        last_seen = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(
    nextCpu,
    nextRamUsed,
    nextRamTotal,
    nextDiskFree,
    nextDiskTotal,
    nextNetRx,
    nextNetTx,
    nextUptime,
    nextLoggedInUser,
    nextManufacturer,
    nextModel,
    nextBiosVersion,
    nextDeviceRole,
    mergedHardwareJson,
    deviceId
  );

  // Deduplicate rapid back-to-back history writes (< 10 seconds) unless forced
  let shouldInsert = Boolean(sample.forceHistoryInsert);
  if (!shouldInsert) {
    const latest = db
      .prepare(
        'SELECT recorded_at FROM device_telemetry_history WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 1'
      )
      .get(deviceId) as { recorded_at?: string } | undefined;
    if (!latest?.recorded_at) {
      shouldInsert = true;
    } else {
      const latestMs = parseUtcSqlTimestampMs(String(latest.recorded_at));
      const curMs = parseUtcSqlTimestampMs(recordedAt);
      if (Number.isNaN(latestMs) || Number.isNaN(curMs) || Math.abs(curMs - latestMs) >= 10_000) {
        shouldInsert = true;
      }
    }
  }

  const volumes = extractCompactVolumes(mergedHardwareJson);
  const volumesJson = volumes.length > 0 ? JSON.stringify(volumes) : null;
  const nics = normalizeNicSnapshots(sample.nics);
  const nicsJson = nics.length > 0 ? JSON.stringify(nics) : null;

  if (shouldInsert) {
    db.prepare(`
      INSERT INTO device_telemetry_history (
        device_id, cpu_usage, ram_used_gb, ram_total_gb,
        disk_used_pct, disk_free_gb, disk_total_gb,
        net_rx_mbps, net_tx_mbps, volumes_json, nics_json, recorded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      deviceId,
      nextCpu,
      nextRamUsed,
      nextRamTotal,
      diskUsedPct,
      nextDiskFree,
      nextDiskTotal,
      nextNetRx,
      nextNetTx,
      volumesJson,
      nicsJson,
      recordedAt
    );
  }

  const ramUsedPct =
    nextRamTotal > 0 ? roundTo(clamp((nextRamUsed / nextRamTotal) * 100, 0, 100), 1) : 0;

  return {
    recorded: true,
    insertedHistory: shouldInsert,
    point: {
      recorded_at: recordedAt,
      cpu_usage: nextCpu,
      ram_used_gb: nextRamUsed,
      ram_total_gb: nextRamTotal,
      ram_used_pct: ramUsedPct,
      disk_used_pct: diskUsedPct,
      disk_free_gb: nextDiskFree,
      disk_total_gb: nextDiskTotal,
      net_rx_mbps: nextNetRx,
      net_tx_mbps: nextNetTx,
      net_total_mbps: roundTo(nextNetRx + nextNetTx, 3),
      ...(volumes.length > 0 ? { volumes } : {}),
      ...(nics.length > 0 ? { nics } : {})
    }
  };
}

const RANGE_HOURS_MAP: Record<string, number> = {
  '1h': 1,
  '6h': 6,
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30,
  '90d': 24 * 90,
  '180d': 24 * 180,
  '360d': 24 * 360
};

function computeStats(values: number[], currentVal: number): TelemetrySeriesStats {
  if (values.length === 0) {
    const c = roundTo(currentVal, 2);
    return { current: c, avg: c, max: c, min: c };
  }
  let sum = 0;
  let max = -Infinity;
  let min = Infinity;
  for (const v of values) {
    sum += v;
    if (v > max) max = v;
    if (v < min) min = v;
  }
  return {
    current: roundTo(currentVal, 2),
    avg: roundTo(sum / values.length, 2),
    max: roundTo(max, 2),
    min: roundTo(min, 2)
  };
}

function buildUptimeSegments(
  timestampsMs: number[],
  windowStartMs: number,
  windowEndMs: number,
  gapThresholdMs: number,
  earliestEverMs: number | null,
  priorSampleMs: number | null,
  deviceCurrentlyOnline: boolean
): { segments: TelemetryUptimeSegment[]; uptimePct: number | null } {
  const raw: TelemetryUptimeSegment[] = [];
  const pushSeg = (state: 'online' | 'offline' | 'no_data', startMs: number, endMs: number) => {
    const s = Math.max(windowStartMs, Math.min(windowEndMs, startMs));
    const e = Math.max(s, Math.min(windowEndMs, endMs));
    if (e - s <= 0) return;
    const prev = raw[raw.length - 1];
    if (prev && prev.state === state) {
      prev.end = new Date(e).toISOString();
      prev.durationMs += e - s;
      return;
    }
    raw.push({
      state,
      start: new Date(s).toISOString(),
      end: new Date(e).toISOString(),
      durationMs: e - s
    });
  };

  if (timestampsMs.length === 0) {
    if (priorSampleMs !== null && windowEndMs - priorSampleMs > gapThresholdMs) {
      pushSeg('offline', windowStartMs, windowEndMs);
    } else if (earliestEverMs !== null && earliestEverMs <= windowStartMs) {
      pushSeg(deviceCurrentlyOnline ? 'online' : 'offline', windowStartMs, windowEndMs);
    } else {
      pushSeg('no_data', windowStartMs, windowEndMs);
    }
  } else {
    const first = timestampsMs[0];
    if (earliestEverMs !== null && earliestEverMs < first && first - (priorSampleMs ?? earliestEverMs) <= gapThresholdMs) {
      pushSeg('online', windowStartMs, first);
    } else if (priorSampleMs !== null) {
      pushSeg('offline', windowStartMs, first);
    } else if (first > windowStartMs) {
      pushSeg('no_data', windowStartMs, first);
    }

    let segStart = first;
    let prevTs = first;
    for (let i = 1; i < timestampsMs.length; i++) {
      const ts = timestampsMs[i];
      if (ts - prevTs > gapThresholdMs) {
        pushSeg('online', segStart, prevTs);
        pushSeg('offline', prevTs, ts);
        segStart = ts;
      }
      prevTs = ts;
    }

    if (deviceCurrentlyOnline || windowEndMs - prevTs <= gapThresholdMs) {
      pushSeg('online', segStart, windowEndMs);
    } else {
      pushSeg('online', segStart, prevTs);
      pushSeg('offline', prevTs, windowEndMs);
    }
  }

  let onlineMs = 0;
  let offlineMs = 0;
  for (const s of raw) {
    if (s.state === 'online') onlineMs += s.durationMs;
    else if (s.state === 'offline') offlineMs += s.durationMs;
  }
  const trackedMs = onlineMs + offlineMs;
  const uptimePct = trackedMs > 0 ? roundTo((onlineMs / trackedMs) * 100, 2) : null;
  return { segments: raw, uptimePct };
}

export function queryDeviceTelemetryHistory(
  deviceId: string,
  rawRange?: string,
  customWindow?: { start?: string | null; end?: string | null }
): TelemetryHistoryResponse {
  const retentionDays = getTelemetryRetentionDays();
  const range = rawRange && RANGE_HOURS_MAP[rawRange] ? rawRange : '24h';
  const nowMs = Date.now();
  let windowEndMs = nowMs;
  let windowStartMs = nowMs - RANGE_HOURS_MAP[range] * 3600_000;
  let isCustomWindow = false;

  if (customWindow?.start && customWindow?.end) {
    const sMs = parseUtcSqlTimestampMs(String(customWindow.start));
    const eMs = parseUtcSqlTimestampMs(String(customWindow.end));
    if (Number.isFinite(sMs) && Number.isFinite(eMs) && eMs > sMs) {
      const minAllowedMs = nowMs - retentionDays * 86400_000;
      windowStartMs = Math.max(minAllowedMs, sMs);
      windowEndMs = Math.min(nowMs, Math.max(windowStartMs + 1000, eMs));
      isCustomWindow = true;
    }
  }
  const hours = Math.max(1 / 60, (windowEndMs - windowStartMs) / 3600_000);
  const cutoffIso = new Date(windowStartMs).toISOString();
  const windowEndIso = new Date(windowEndMs).toISOString();

  const dev = db
    .prepare(`
      SELECT id, status, cpu_usage, ram_used_gb, ram_total_gb, disk_free_gb, disk_total_gb,
             net_rx_mbps, net_tx_mbps, uptime_seconds, logged_in_user, last_seen, hardware_details_json
      FROM devices
      WHERE id = ?
    `)
    .get(deviceId) as any;

  const MAX_POINTS = 180;
  const MAX_RAW_QUERY_ROWS = 10000;
  let points: TelemetryHistoryPoint[];
  let rawTsList: number[] = [];
  let sampleCount: number;
  let cpuStats: TelemetrySeriesStats;
  let ramPctStats: TelemetrySeriesStats;
  let ramUsedStats: TelemetrySeriesStats;
  let diskPctStats: TelemetrySeriesStats;
  let netStats: TelemetrySeriesStats;
  let usedBucketSeconds = 0;

  const curCpu = Number(dev?.cpu_usage || 0);
  const curRamTotal = Number(dev?.ram_total_gb || 0);
  const curRamUsed = Number(dev?.ram_used_gb || 0);
  const curRamPct = curRamTotal > 0 ? roundTo(clamp((curRamUsed / curRamTotal) * 100, 0, 100), 1) : 0;
  const curDiskTotal = Number(dev?.disk_total_gb || 0);
  const curDiskFree = Number(dev?.disk_free_gb || 0);
  const curDiskPct =
    curDiskTotal > 0 ? roundTo(clamp(((curDiskTotal - curDiskFree) / curDiskTotal) * 100, 0, 100), 1) : 0;
  const curNetRx = Number(dev?.net_rx_mbps || 0);
  const curNetTx = Number(dev?.net_tx_mbps || 0);

  const runBucketedQuery = (bucketSeconds: number) => {
    const safeBucket = Math.max(60, Math.floor(bucketSeconds));
    usedBucketSeconds = safeBucket;
    const bucketRows = db
      .prepare(`
        SELECT
          MAX(recorded_at) AS recorded_at,
          COUNT(*) AS bucket_cnt,
          AVG(COALESCE(cpu_usage, 0)) AS avg_cpu, MIN(COALESCE(cpu_usage, 0)) AS min_cpu, MAX(COALESCE(cpu_usage, 0)) AS max_cpu,
          AVG(COALESCE(ram_used_gb, 0)) AS avg_ram_used, MIN(COALESCE(ram_used_gb, 0)) AS min_ram_used, MAX(COALESCE(ram_used_gb, 0)) AS max_ram_used,
          AVG(COALESCE(ram_total_gb, 0)) AS avg_ram_total,
          AVG(CASE WHEN COALESCE(ram_total_gb, 0) > 0 THEN MIN(100.0, MAX(0.0, (COALESCE(ram_used_gb, 0) / ram_total_gb) * 100.0)) ELSE 0.0 END) AS avg_ram_pct,
          MIN(CASE WHEN COALESCE(ram_total_gb, 0) > 0 THEN MIN(100.0, MAX(0.0, (COALESCE(ram_used_gb, 0) / ram_total_gb) * 100.0)) ELSE 0.0 END) AS min_ram_pct,
          MAX(CASE WHEN COALESCE(ram_total_gb, 0) > 0 THEN MIN(100.0, MAX(0.0, (COALESCE(ram_used_gb, 0) / ram_total_gb) * 100.0)) ELSE 0.0 END) AS max_ram_pct,
          AVG(COALESCE(disk_used_pct, 0)) AS avg_disk_pct, MIN(COALESCE(disk_used_pct, 0)) AS min_disk_pct, MAX(COALESCE(disk_used_pct, 0)) AS max_disk_pct,
          AVG(COALESCE(disk_free_gb, 0)) AS avg_disk_free,
          AVG(COALESCE(disk_total_gb, 0)) AS avg_disk_total,
          AVG(COALESCE(net_rx_mbps, 0)) AS avg_net_rx,
          AVG(COALESCE(net_tx_mbps, 0)) AS avg_net_tx,
          AVG(COALESCE(net_rx_mbps, 0) + COALESCE(net_tx_mbps, 0)) AS avg_net_tot,
          MIN(COALESCE(net_rx_mbps, 0) + COALESCE(net_tx_mbps, 0)) AS min_net_tot,
          MAX(COALESCE(net_rx_mbps, 0) + COALESCE(net_tx_mbps, 0)) AS max_net_tot,
          MAX(CASE WHEN volumes_json IS NOT NULL AND volumes_json != '' THEN recorded_at || '|' || volumes_json END) AS latest_volumes_tagged,
          MAX(CASE WHEN nics_json IS NOT NULL AND nics_json != '' THEN recorded_at || '|' || nics_json END) AS latest_nics_tagged
        FROM device_telemetry_history
        WHERE device_id = ? AND recorded_at >= ? AND recorded_at <= ?
        GROUP BY CAST(COALESCE(CAST(strftime('%s', recorded_at) AS INTEGER), 0) / ? AS INTEGER)
        ORDER BY MIN(recorded_at) ASC
        LIMIT 500
      `)
      .all(deviceId, cutoffIso, windowEndIso, safeBucket) as any[];

    let totalBucketSamples = 0;
    let cpuSum = 0;
    let cpuMin = Infinity;
    let cpuMax = -Infinity;
    let ramPctSum = 0;
    let ramPctMin = Infinity;
    let ramPctMax = -Infinity;
    let ramUsedSum = 0;
    let ramUsedMin = Infinity;
    let ramUsedMax = -Infinity;
    let diskPctSum = 0;
    let diskPctMin = Infinity;
    let diskPctMax = -Infinity;
    let netSum = 0;
    let netMin = Infinity;
    let netMax = -Infinity;

    const bucketPoints = bucketRows.map((b) => {
      const cnt = Math.max(1, Number(b.bucket_cnt || 1));
      totalBucketSamples += cnt;

      const avgCpu = Number(b.avg_cpu || 0);
      cpuSum += avgCpu * cnt;
      cpuMin = Math.min(cpuMin, Number(b.min_cpu ?? avgCpu));
      cpuMax = Math.max(cpuMax, Number(b.max_cpu ?? avgCpu));

      const avgRamUsed = Number(b.avg_ram_used || 0);
      const avgRamTotal = Number(b.avg_ram_total || 0);
      const avgRamPct = Number(b.avg_ram_pct || 0);
      ramPctSum += avgRamPct * cnt;
      ramPctMin = Math.min(ramPctMin, Number(b.min_ram_pct ?? avgRamPct));
      ramPctMax = Math.max(ramPctMax, Number(b.max_ram_pct ?? avgRamPct));
      ramUsedSum += avgRamUsed * cnt;
      ramUsedMin = Math.min(ramUsedMin, Number(b.min_ram_used ?? avgRamUsed));
      ramUsedMax = Math.max(ramUsedMax, Number(b.max_ram_used ?? avgRamUsed));

      const avgDiskPct = Number(b.avg_disk_pct || 0);
      diskPctSum += avgDiskPct * cnt;
      diskPctMin = Math.min(diskPctMin, Number(b.min_disk_pct ?? avgDiskPct));
      diskPctMax = Math.max(diskPctMax, Number(b.max_disk_pct ?? avgDiskPct));

      const avgNetRx = Number(b.avg_net_rx || 0);
      const avgNetTx = Number(b.avg_net_tx || 0);
      const avgNetTot = Number(b.avg_net_tot ?? avgNetRx + avgNetTx);
      netSum += avgNetTot * cnt;
      netMin = Math.min(netMin, Number(b.min_net_tot ?? avgNetTot));
      netMax = Math.max(netMax, Number(b.max_net_tot ?? avgNetTot));

      const taggedVol = typeof b.latest_volumes_tagged === 'string' ? b.latest_volumes_tagged : '';
      const pipeIdx = taggedVol.indexOf('|');
      const volumes = pipeIdx >= 0 ? parseVolumesJson(taggedVol.slice(pipeIdx + 1)) : undefined;
      const taggedNic = typeof b.latest_nics_tagged === 'string' ? b.latest_nics_tagged : '';
      const nicPipeIdx = taggedNic.indexOf('|');
      const nics = nicPipeIdx >= 0 ? parseNicsJson(taggedNic.slice(nicPipeIdx + 1)) : undefined;

      return {
        recorded_at: normalizeIsoRecordedAt(b.recorded_at),
        cpu_usage: roundTo(avgCpu, 1),
        ram_used_gb: roundTo(avgRamUsed, 2),
        ram_total_gb: roundTo(avgRamTotal, 2),
        ram_used_pct: roundTo(clamp(avgRamPct, 0, 100), 1),
        disk_used_pct: roundTo(avgDiskPct, 1),
        disk_free_gb: roundTo(Number(b.avg_disk_free || 0), 2),
        disk_total_gb: roundTo(Number(b.avg_disk_total || 0), 2),
        net_rx_mbps: roundTo(avgNetRx, 3),
        net_tx_mbps: roundTo(avgNetTx, 3),
        net_total_mbps: roundTo(avgNetRx + avgNetTx, 3),
        ...(volumes ? { volumes } : {}),
        ...(nics ? { nics } : {})
      };
    });

    const finalizeBucketStats = (cur: number, sum: number, min: number, max: number): TelemetrySeriesStats =>
      totalBucketSamples === 0
        ? computeStats([], cur)
        : {
            current: roundTo(cur, 2),
            avg: roundTo(sum / totalBucketSamples, 2),
            max: roundTo(max, 2),
            min: roundTo(min, 2)
          };

    return {
      points: bucketPoints,
      sampleCount: totalBucketSamples,
      cpuStats: finalizeBucketStats(curCpu, cpuSum, cpuMin, cpuMax),
      ramPctStats: finalizeBucketStats(curRamPct, ramPctSum, ramPctMin, ramPctMax),
      ramUsedStats: finalizeBucketStats(curRamUsed, ramUsedSum, ramUsedMin, ramUsedMax),
      diskPctStats: finalizeBucketStats(curDiskPct, diskPctSum, diskPctMin, diskPctMax),
      netStats: finalizeBucketStats(curNetRx + curNetTx, netSum, netMin, netMax)
    };
  };

  if (hours >= 24 * 30) {
    // Downsample 30d/90d/180d/360d history in SQLite buckets (<= 180 buckets)
    ({ points, sampleCount, cpuStats, ramPctStats, ramUsedStats, diskPctStats, netStats } = runBucketedQuery(
      Math.max(14400, Math.floor((hours * 3600) / MAX_POINTS))
    ));
    rawTsList = points
      .map((p) => parseUtcSqlTimestampMs(p.recorded_at))
      .filter((ms) => Number.isFinite(ms))
      .sort((a, b) => a - b);
  } else {
    const rawRows = db
      .prepare(`
        SELECT cpu_usage, ram_used_gb, ram_total_gb, disk_used_pct, disk_free_gb, disk_total_gb,
               net_rx_mbps, net_tx_mbps, volumes_json, nics_json, recorded_at
        FROM device_telemetry_history
        WHERE device_id = ? AND recorded_at >= ? AND recorded_at <= ?
        ORDER BY recorded_at ASC, id ASC
        LIMIT ?
      `)
      .all(deviceId, cutoffIso, windowEndIso, MAX_RAW_QUERY_ROWS + 1) as any[];

    if (rawRows.length > MAX_RAW_QUERY_ROWS) {
      ({ points, sampleCount, cpuStats, ramPctStats, ramUsedStats, diskPctStats, netStats } = runBucketedQuery(
        Math.max(60, Math.floor((hours * 3600) / MAX_POINTS))
      ));
      rawTsList = points
        .map((p) => parseUtcSqlTimestampMs(p.recorded_at))
        .filter((ms) => Number.isFinite(ms))
        .sort((a, b) => a - b);
    } else {
      const mapped: TelemetryHistoryPoint[] = rawRows.map((r) => {
        const ramTotal = Number(r.ram_total_gb || 0);
        const ramUsed = Number(r.ram_used_gb || 0);
        const netRx = Number(r.net_rx_mbps || 0);
        const netTx = Number(r.net_tx_mbps || 0);
        const volumes = parseVolumesJson(r.volumes_json);
        const nics = parseNicsJson(r.nics_json);
        return {
          recorded_at: normalizeIsoRecordedAt(r.recorded_at),
          cpu_usage: roundTo(Number(r.cpu_usage || 0), 1),
          ram_used_gb: roundTo(ramUsed, 2),
          ram_total_gb: roundTo(ramTotal, 2),
          ram_used_pct: ramTotal > 0 ? roundTo(clamp((ramUsed / ramTotal) * 100, 0, 100), 1) : 0,
          disk_used_pct: roundTo(Number(r.disk_used_pct || 0), 1),
          disk_free_gb: roundTo(Number(r.disk_free_gb || 0), 2),
          disk_total_gb: roundTo(Number(r.disk_total_gb || 0), 2),
          net_rx_mbps: roundTo(netRx, 3),
          net_tx_mbps: roundTo(netTx, 3),
          net_total_mbps: roundTo(netRx + netTx, 3),
          ...(volumes ? { volumes } : {}),
          ...(nics ? { nics } : {})
        };
      });

      rawTsList = mapped
        .map((p) => parseUtcSqlTimestampMs(p.recorded_at))
        .filter((ms) => Number.isFinite(ms))
        .sort((a, b) => a - b);
      sampleCount = mapped.length;
      points = mapped;
      if (mapped.length > MAX_POINTS) {
        const bucketSize = Math.ceil(mapped.length / MAX_POINTS);
        const downsampled: TelemetryHistoryPoint[] = [];
        for (let i = 0; i < mapped.length; i += bucketSize) {
          const slice = mapped.slice(i, i + bucketSize);
          const mid = slice[Math.floor(slice.length / 2)];
          const avgField = (getter: (p: TelemetryHistoryPoint) => number, dec = 2) =>
            roundTo(slice.reduce((acc, p) => acc + getter(p), 0) / slice.length, dec);
          let latestVolumes: TelemetryVolumeSnapshot[] | undefined;
          let latestNics: TelemetryNicSnapshot[] | undefined;
          for (let j = slice.length - 1; j >= 0; j--) {
            if (!latestVolumes && slice[j].volumes && slice[j].volumes!.length > 0) {
              latestVolumes = slice[j].volumes;
            }
            if (!latestNics && slice[j].nics && slice[j].nics!.length > 0) {
              latestNics = slice[j].nics;
            }
            if (latestVolumes && latestNics) break;
          }
          downsampled.push({
            recorded_at: mid.recorded_at,
            cpu_usage: avgField((p) => p.cpu_usage, 1),
            ram_used_gb: avgField((p) => p.ram_used_gb, 2),
            ram_total_gb: avgField((p) => p.ram_total_gb, 2),
            ram_used_pct: avgField((p) => p.ram_used_pct, 1),
            disk_used_pct: avgField((p) => p.disk_used_pct, 1),
            disk_free_gb: avgField((p) => p.disk_free_gb, 2),
            disk_total_gb: avgField((p) => p.disk_total_gb, 2),
            net_rx_mbps: avgField((p) => p.net_rx_mbps, 3),
            net_tx_mbps: avgField((p) => p.net_tx_mbps, 3),
            net_total_mbps: avgField((p) => p.net_total_mbps, 3),
            ...(latestVolumes ? { volumes: latestVolumes } : {}),
            ...(latestNics ? { nics: latestNics } : {})
          });
        }
        points = downsampled;
      }

      cpuStats = computeStats(mapped.map((p) => p.cpu_usage), curCpu);
      ramPctStats = computeStats(mapped.map((p) => p.ram_used_pct), curRamPct);
      ramUsedStats = computeStats(mapped.map((p) => p.ram_used_gb), curRamUsed);
      diskPctStats = computeStats(mapped.map((p) => p.disk_used_pct), curDiskPct);
      netStats = computeStats(mapped.map((p) => p.net_total_mbps), curNetRx + curNetTx);
    }
  }

  // Determine policy polling interval so offline gap detection matches actual endpoint cadence
  let pollIntervalSec = 60;
  try {
    const polRow = db
      .prepare("SELECT telemetry_interval_sec FROM policies WHERE tier = 'global' LIMIT 1")
      .get() as { telemetry_interval_sec?: number } | undefined;
    if (polRow?.telemetry_interval_sec && Number.isFinite(polRow.telemetry_interval_sec)) {
      pollIntervalSec = Math.max(15, Math.min(3600, Number(polRow.telemetry_interval_sec)));
    }
  } catch {}
  const retryStepSec = Math.min(60, Math.max(5, Math.round(pollIntervalSec / 4)));
  const baseOfflineGapMs = Math.max(90_000, (pollIntervalSec + retryStepSec * 2) * 1000);
  const gapThresholdMs =
    usedBucketSeconds > 0
      ? Math.max(usedBucketSeconds * 1000 * 2.2, hours >= 24 * 30 ? 6 * 3600_000 : baseOfflineGapMs)
      : hours >= 24 * 7
        ? Math.max(baseOfflineGapMs, 30 * 60_000)
        : baseOfflineGapMs;

  let earliestEverMs: number | null = null;
  let priorSampleMs: number | null = null;
  let availEvents: Array<{ state: 'online' | 'offline'; tsMs: number }> = [];
  let priorAvailEvent: { state: 'online' | 'offline'; tsMs: number } | null = null;
  try {
    const earliestRow = db
      .prepare('SELECT MIN(recorded_at) AS min_ts FROM device_telemetry_history WHERE device_id = ?')
      .get(deviceId) as { min_ts?: string | null } | undefined;
    if (earliestRow?.min_ts) {
      const ms = parseUtcSqlTimestampMs(String(earliestRow.min_ts));
      if (Number.isFinite(ms)) earliestEverMs = ms;
    }
    const earliestAvailRow = db
      .prepare('SELECT MIN(recorded_at) AS min_ts FROM device_availability_events WHERE device_id = ?')
      .get(deviceId) as { min_ts?: string | null } | undefined;
    if (earliestAvailRow?.min_ts) {
      const ms = parseUtcSqlTimestampMs(String(earliestAvailRow.min_ts));
      if (Number.isFinite(ms)) {
        earliestEverMs = earliestEverMs !== null ? Math.min(earliestEverMs, ms) : ms;
      }
    }
    const priorRow = db
      .prepare('SELECT MAX(recorded_at) AS max_ts FROM device_telemetry_history WHERE device_id = ? AND recorded_at < ?')
      .get(deviceId, cutoffIso) as { max_ts?: string | null } | undefined;
    if (priorRow?.max_ts) {
      const ms = parseUtcSqlTimestampMs(String(priorRow.max_ts));
      if (Number.isFinite(ms)) priorSampleMs = ms;
    }
    const priorEvRow = db
      .prepare(
        'SELECT state, recorded_at FROM device_availability_events WHERE device_id = ? AND recorded_at < ? ORDER BY recorded_at DESC, id DESC LIMIT 1'
      )
      .get(deviceId, cutoffIso) as { state?: string; recorded_at?: string } | undefined;
    if (priorEvRow?.state && priorEvRow?.recorded_at) {
      const ms = parseUtcSqlTimestampMs(String(priorEvRow.recorded_at));
      if (Number.isFinite(ms)) {
        priorAvailEvent = { state: priorEvRow.state === 'online' ? 'online' : 'offline', tsMs: ms };
      }
    }
    const evRows = db
      .prepare(
        'SELECT state, recorded_at FROM device_availability_events WHERE device_id = ? AND recorded_at >= ? AND recorded_at <= ? ORDER BY recorded_at ASC, id ASC LIMIT 2000'
      )
      .all(deviceId, cutoffIso, windowEndIso) as Array<{ state?: string; recorded_at?: string }>;
    availEvents = evRows
      .map((r) => ({
        state: (r.state === 'online' ? 'online' : 'offline') as 'online' | 'offline',
        tsMs: parseUtcSqlTimestampMs(String(r.recorded_at || ''))
      }))
      .filter((e) => Number.isFinite(e.tsMs));
  } catch {}

  const tsList = rawTsList.length > 0
    ? rawTsList
    : points
        .map((p) => parseUtcSqlTimestampMs(p.recorded_at))
        .filter((ms) => Number.isFinite(ms))
        .sort((a, b) => a - b);

  // Compute chartGapThresholdMs using the actual spacing of the returned (possibly downsampled) points
  // so healthy 6h/24h downsampled lines NEVER break into disconnected blobs!
  let medianPointStepMs = 0;
  if (points.length >= 2) {
    const pTs = points
      .map((p) => parseUtcSqlTimestampMs(p.recorded_at))
      .filter((ms) => Number.isFinite(ms))
      .sort((a, b) => a - b);
    const deltas: number[] = [];
    for (let i = 1; i < pTs.length; i++) {
      const d = pTs[i] - pTs[i - 1];
      if (d > 0) deltas.push(d);
    }
    if (deltas.length > 0) {
      deltas.sort((a, b) => a - b);
      medianPointStepMs = deltas[Math.floor(deltas.length / 2)];
    }
  }
  const chartGapThresholdMs = Math.max(gapThresholdMs, Math.round(medianPointStepMs * 2.6));

  // Build truthful timeline segments preserving true unclipped actualStart / actualEnd
  const devCurrentlyOnline = String(dev?.status || '').toLowerCase() === 'online';
  let uptimeSegments: TelemetryUptimeSegment[] = [];
  let uptimePct: number | null = null;

  if (availEvents.length > 0 || priorAvailEvent) {
    const raw: TelemetryUptimeSegment[] = [];
    const pushSeg = (
      state: 'online' | 'offline' | 'no_data',
      startMs: number,
      endMs: number,
      actualStartMs = startMs,
      actualEndMs = endMs
    ) => {
      const cs = Math.max(windowStartMs, Math.min(windowEndMs, startMs));
      const ce = Math.max(cs, Math.min(windowEndMs, endMs));
      if (ce - cs <= 0) return;
      const prev = raw[raw.length - 1];
      if (prev && prev.state === state) {
        prev.end = new Date(ce).toISOString();
        prev.durationMs += ce - cs;
        prev.actualEnd = new Date(Math.max(parseUtcSqlTimestampMs(prev.actualEnd || prev.end), actualEndMs)).toISOString();
        const prevActS = parseUtcSqlTimestampMs(prev.actualStart || prev.start);
        const curActE = parseUtcSqlTimestampMs(prev.actualEnd);
        prev.actualDurationMs = Math.max(prev.durationMs, curActE - prevActS);
        return;
      }
      raw.push({
        state,
        start: new Date(cs).toISOString(),
        end: new Date(ce).toISOString(),
        durationMs: ce - cs,
        actualStart: new Date(actualStartMs).toISOString(),
        actualEnd: new Date(actualEndMs).toISOString(),
        actualDurationMs: Math.max(ce - cs, actualEndMs - actualStartMs)
      });
    };

    if (priorAvailEvent) {
      let curState = priorAvailEvent.state;
      let curActualStart = priorAvailEvent.tsMs;
      let cursor = windowStartMs;
      for (const ev of availEvents) {
        if (ev.tsMs > cursor) {
          pushSeg(curState, cursor, ev.tsMs, curActualStart, ev.tsMs);
        }
        curState = ev.state;
        curActualStart = ev.tsMs;
        cursor = Math.max(cursor, ev.tsMs);
      }
      pushSeg(curState, cursor, windowEndMs, curActualStart, windowEndMs);
    } else {
      const firstEv = availEvents[0];
      if (firstEv.tsMs > windowStartMs) {
        const preEnd = earliestEverMs !== null && earliestEverMs < firstEv.tsMs ? earliestEverMs : firstEv.tsMs;
        if (preEnd > windowStartMs) {
          pushSeg('no_data', windowStartMs, preEnd, windowStartMs, preEnd);
        }
        if (firstEv.tsMs > preEnd) {
          pushSeg('online', preEnd, firstEv.tsMs, preEnd, firstEv.tsMs);
        }
      }
      let curState = firstEv.state;
      let curActualStart = firstEv.tsMs;
      let cursor = firstEv.tsMs;
      for (let i = 1; i < availEvents.length; i++) {
        const ev = availEvents[i];
        if (ev.tsMs > cursor) {
          pushSeg(curState, cursor, ev.tsMs, curActualStart, ev.tsMs);
        }
        curState = ev.state;
        curActualStart = ev.tsMs;
        cursor = Math.max(cursor, ev.tsMs);
      }
      pushSeg(curState, cursor, windowEndMs, curActualStart, windowEndMs);
    }

    // Also split any online segment that spans a real telemetry gap (> gapThresholdMs) when not explicitly custom-zoomed out
    const merged: TelemetryUptimeSegment[] = [];
    for (const seg of raw) {
      if (seg.state !== 'online') {
        merged.push(seg);
        continue;
      }
      const sMs = parseUtcSqlTimestampMs(seg.start);
      const eMs = parseUtcSqlTimestampMs(seg.end);
      const innerTs = tsList.filter((t) => t >= sMs && t <= eMs);
      if (innerTs.length < 2) {
        merged.push(seg);
        continue;
      }
      let curStart = sMs;
      let curActStart = parseUtcSqlTimestampMs(seg.actualStart || seg.start);
      for (let i = 1; i < innerTs.length; i++) {
        if (innerTs[i] - innerTs[i - 1] > gapThresholdMs) {
          if (innerTs[i - 1] > curStart) {
            merged.push({
              state: 'online',
              start: new Date(curStart).toISOString(),
              end: new Date(innerTs[i - 1]).toISOString(),
              durationMs: innerTs[i - 1] - curStart,
              actualStart: new Date(curActStart).toISOString(),
              actualEnd: new Date(innerTs[i - 1]).toISOString(),
              actualDurationMs: Math.max(innerTs[i - 1] - curStart, innerTs[i - 1] - curActStart)
            });
          }
          merged.push({
            state: 'offline',
            start: new Date(innerTs[i - 1]).toISOString(),
            end: new Date(innerTs[i]).toISOString(),
            durationMs: innerTs[i] - innerTs[i - 1],
            actualStart: new Date(innerTs[i - 1]).toISOString(),
            actualEnd: new Date(innerTs[i]).toISOString(),
            actualDurationMs: innerTs[i] - innerTs[i - 1]
          });
          curStart = innerTs[i];
          curActStart = innerTs[i];
        }
      }
      if (eMs > curStart) {
        merged.push({
          state: 'online',
          start: new Date(curStart).toISOString(),
          end: new Date(eMs).toISOString(),
          durationMs: eMs - curStart,
          actualStart: new Date(curActStart).toISOString(),
          actualEnd: seg.actualEnd || new Date(eMs).toISOString(),
          actualDurationMs: Math.max(eMs - curStart, parseUtcSqlTimestampMs(seg.actualEnd || new Date(eMs).toISOString()) - curActStart)
        });
      }
    }

    uptimeSegments = merged;
    let onlineMs = 0;
    let offlineMs = 0;
    for (const s of merged) {
      if (s.state === 'online') onlineMs += s.durationMs;
      else if (s.state === 'offline') offlineMs += s.durationMs;
    }
    uptimePct = onlineMs + offlineMs > 0 ? roundTo((onlineMs / (onlineMs + offlineMs)) * 100, 2) : null;
  } else {
    const fallback = buildUptimeSegments(
      tsList,
      windowStartMs,
      windowEndMs,
      gapThresholdMs,
      earliestEverMs,
      priorSampleMs,
      devCurrentlyOnline
    );
    uptimeSegments = fallback.segments.map((s) => ({
      ...s,
      actualStart: s.start,
      actualEnd: s.end,
      actualDurationMs: s.durationMs
    }));
    uptimePct = fallback.uptimePct;
  }

  const offlineIntervals: TelemetryOfflineInterval[] = uptimeSegments
    .filter((s) => s.state === 'offline')
    .map((s) => ({ start: s.start, end: s.end }));

  // Build knownNics list from hardware_details_json adapters + observed telemetry point NICs
  const knownNicMap = new Map<string, TelemetryKnownNic>();
  try {
    const hwObj = dev?.hardware_details_json ? JSON.parse(String(dev.hardware_details_json)) : {};
    const adapters = Array.isArray(hwObj?.networkAdapters)
      ? hwObj.networkAdapters
      : Array.isArray(hwObj?.network?.adapters)
        ? hwObj.network.adapters
        : [];
    for (const ad of adapters) {
      if (!ad || typeof ad !== 'object') continue;
      const name = String(ad.name || ad.description || '').trim();
      if (!name) continue;
      knownNicMap.set(name.toLowerCase(), {
        name,
        ...(ad.mac ? { mac: String(ad.mac).trim() } : {}),
        ...(ad.ipv4 ? { ipv4: String(ad.ipv4).trim() } : {}),
        ...(ad.ipv6 ? { ipv6: String(ad.ipv6).trim() } : {}),
        ...(ad.connected !== undefined ? { connected: Boolean(ad.connected) } : {})
      });
    }
  } catch {}
  for (const pt of points) {
    for (const nic of pt.nics || []) {
      const k = nic.name.toLowerCase();
      const prev = knownNicMap.get(k);
      knownNicMap.set(k, {
        ...(prev || { name: nic.name }),
        name: prev?.name || nic.name,
        mac: nic.mac || prev?.mac,
        connected: nic.connected
      });
    }
  }

  return {
    deviceId,
    range: isCustomWindow ? 'custom' : range,
    sampleCount,
    retentionDays,
    windowStart: new Date(windowStartMs).toISOString(),
    windowEnd: new Date(windowEndMs).toISOString(),
    gapThresholdMs: chartGapThresholdMs,
    uptimePct,
    uptimeSegments,
    offlineIntervals,
    knownNics: Array.from(knownNicMap.values()),
    current: dev
      ? {
          cpu_usage: roundTo(curCpu, 1),
          ram_used_gb: roundTo(curRamUsed, 2),
          ram_total_gb: roundTo(curRamTotal, 2),
          ram_used_pct: curRamPct,
          disk_free_gb: roundTo(curDiskFree, 2),
          disk_total_gb: roundTo(curDiskTotal, 2),
          disk_used_pct: curDiskPct,
          net_rx_mbps: roundTo(curNetRx, 3),
          net_tx_mbps: roundTo(curNetTx, 3),
          uptime_seconds: Number(dev.uptime_seconds || 0),
          logged_in_user: String(dev.logged_in_user || ''),
          last_seen: String(dev.last_seen || '')
        }
      : null,
    summary: {
      cpu: cpuStats,
      ramPct: ramPctStats,
      ramUsedGb: ramUsedStats,
      diskUsedPct: diskPctStats,
      netMbps: netStats
    },
    points
  };
}

export function pruneTelemetryHistory(): number {
  const retentionDays = getTelemetryRetentionDays();
  const cutoffIso = new Date(Date.now() - retentionDays * 86400_000).toISOString();
  const deleteChunk = db.prepare(
    'DELETE FROM device_telemetry_history WHERE id IN (SELECT id FROM device_telemetry_history WHERE recorded_at <= ? LIMIT 10000)'
  );
  let totalDeleted = 0;
  for (let i = 0; i < 20; i++) {
    const res = deleteChunk.run(cutoffIso);
    totalDeleted += res.changes;
    if (res.changes < 10000) break;
  }
  return totalDeleted;
}

