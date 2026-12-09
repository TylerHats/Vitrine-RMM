import { db } from '../../db/index.js';
import {
  extractSignalsFromHardwareDetails,
  inferDeviceRole,
  shouldAutoUpdateDeviceRole
} from '../../utils/deviceRole.js';
import { parseUtcSqlTimestampMs } from '../../utils/time.js';

export interface TelemetrySampleInput {
  cpuUsage?: number | null;
  ramUsedGb?: number | null;
  ramTotalGb?: number | null;
  diskFreeGb?: number | null;
  diskTotalGb?: number | null;
  netRxMbps?: number | null;
  netTxMbps?: number | null;
  uptimeSeconds?: number | null;
  loggedInUser?: string | null;
  hardwareDetails?: Record<string, any> | null;
  recordedAt?: string;
  forceHistoryInsert?: boolean;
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

  const nextDiskTotal =
    sample.diskTotalGb != null && Number.isFinite(Number(sample.diskTotalGb)) && Number(sample.diskTotalGb) > 0
      ? roundTo(Number(sample.diskTotalGb), 2)
      : Number(dev.disk_total_gb || 0);

  const rawDiskFree =
    sample.diskFreeGb != null && Number.isFinite(Number(sample.diskFreeGb)) && Number(sample.diskFreeGb) >= 0
      ? roundTo(Number(sample.diskFreeGb), 2)
      : Number(dev.disk_free_gb || 0);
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

  const mergedHardwareJson = sample.hardwareDetails
    ? mergeHardwareDetailsJson(dev.hardware_details_json, {
        ...sample.hardwareDetails,
        lastHardwareScanAt: new Date().toISOString()
      })
    : dev.hardware_details_json || '{}';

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
        "SELECT recorded_at FROM device_telemetry_history WHERE device_id = ? ORDER BY REPLACE(recorded_at, ' ', 'T') DESC, id DESC LIMIT 1"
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

  if (shouldInsert) {
    db.prepare(`
      INSERT INTO device_telemetry_history (
        device_id, cpu_usage, ram_used_gb, ram_total_gb,
        disk_used_pct, disk_free_gb, disk_total_gb,
        net_rx_mbps, net_tx_mbps, recorded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
      net_total_mbps: roundTo(nextNetRx + nextNetTx, 3)
    }
  };
}

const RANGE_HOURS_MAP: Record<string, number> = {
  '1h': 1,
  '6h': 6,
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30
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

export function queryDeviceTelemetryHistory(
  deviceId: string,
  rawRange?: string
): TelemetryHistoryResponse {
  const range = rawRange && RANGE_HOURS_MAP[rawRange] ? rawRange : '24h';
  const hours = RANGE_HOURS_MAP[range];
  const cutoffIso = new Date(Date.now() - hours * 3600_000).toISOString();

  const dev = db
    .prepare(`
      SELECT id, cpu_usage, ram_used_gb, ram_total_gb, disk_free_gb, disk_total_gb,
             net_rx_mbps, net_tx_mbps, uptime_seconds, logged_in_user, last_seen
      FROM devices
      WHERE id = ?
    `)
    .get(deviceId) as any;

  const MAX_POINTS = 180;
  const MAX_RAW_QUERY_ROWS = 10000;
  let points: TelemetryHistoryPoint[];
  let sampleCount: number;
  let cpuStats: TelemetrySeriesStats;
  let ramPctStats: TelemetrySeriesStats;
  let ramUsedStats: TelemetrySeriesStats;
  let diskPctStats: TelemetrySeriesStats;
  let netStats: TelemetrySeriesStats;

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
    const bucketRows = db
      .prepare(`
        SELECT
          MAX(REPLACE(recorded_at, ' ', 'T')) AS recorded_at,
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
          MAX(COALESCE(net_rx_mbps, 0) + COALESCE(net_tx_mbps, 0)) AS max_net_tot
        FROM device_telemetry_history
        WHERE device_id = ? AND REPLACE(recorded_at, ' ', 'T') >= ?
        GROUP BY CAST(COALESCE(CAST(strftime('%s', REPLACE(recorded_at, ' ', 'T')) AS INTEGER), 0) / ? AS INTEGER)
        ORDER BY MIN(REPLACE(recorded_at, ' ', 'T')) ASC
        LIMIT 500
      `)
      .all(deviceId, cutoffIso, Math.max(60, Math.floor(bucketSeconds))) as any[];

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
        net_total_mbps: roundTo(avgNetRx + avgNetTx, 3)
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

  if (range === '30d') {
    // Downsample 30d history in SQLite 4-hour buckets (<= 180 buckets) to avoid transferring tens of thousands of raw rows
    ({ points, sampleCount, cpuStats, ramPctStats, ramUsedStats, diskPctStats, netStats } = runBucketedQuery(14400));
  } else {
    const rawRows = db
      .prepare(`
        SELECT cpu_usage, ram_used_gb, ram_total_gb, disk_used_pct, disk_free_gb, disk_total_gb,
               net_rx_mbps, net_tx_mbps, recorded_at
        FROM device_telemetry_history
        WHERE device_id = ? AND REPLACE(recorded_at, ' ', 'T') >= ?
        ORDER BY REPLACE(recorded_at, ' ', 'T') ASC, id ASC
        LIMIT ?
      `)
      .all(deviceId, cutoffIso, MAX_RAW_QUERY_ROWS + 1) as any[];

    if (rawRows.length > MAX_RAW_QUERY_ROWS) {
      ({ points, sampleCount, cpuStats, ramPctStats, ramUsedStats, diskPctStats, netStats } = runBucketedQuery(
        Math.max(60, Math.floor((hours * 3600) / MAX_POINTS))
      ));
    } else {
      const mapped: TelemetryHistoryPoint[] = rawRows.map((r) => {
        const ramTotal = Number(r.ram_total_gb || 0);
        const ramUsed = Number(r.ram_used_gb || 0);
        const netRx = Number(r.net_rx_mbps || 0);
        const netTx = Number(r.net_tx_mbps || 0);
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
          net_total_mbps: roundTo(netRx + netTx, 3)
        };
      });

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
            net_total_mbps: avgField((p) => p.net_total_mbps, 3)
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

  return {
    deviceId,
    range,
    sampleCount,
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
  let retentionDays = 90;
  try {
    const globalPol = db
      .prepare("SELECT telemetry_history_retention_days FROM policies WHERE tier = 'global' LIMIT 1")
      .get() as { telemetry_history_retention_days?: number } | undefined;
    if (globalPol?.telemetry_history_retention_days && globalPol.telemetry_history_retention_days > 0) {
      retentionDays = globalPol.telemetry_history_retention_days;
    }
  } catch {}
  const cutoffIso = new Date(Date.now() - retentionDays * 86400_000).toISOString();
  const deleteChunk = db.prepare(
    "DELETE FROM device_telemetry_history WHERE id IN (SELECT id FROM device_telemetry_history WHERE REPLACE(recorded_at, ' ', 'T') <= ? LIMIT 10000)"
  );
  let totalDeleted = 0;
  for (let i = 0; i < 20; i++) {
    const res = deleteChunk.run(cutoffIso);
    totalDeleted += res.changes;
    if (res.changes < 10000) break;
  }
  return totalDeleted;
}

