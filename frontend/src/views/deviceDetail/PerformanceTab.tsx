import React, { useState } from 'react';
import { RotateCw } from 'lucide-react';
import type { Device, DeviceHardwareDetails, TelemetryHistoryResponse } from '../../types/index.js';
import { TelemetryChartCard, UptimeTimelineCard } from '../../components/TelemetryCharts.js';
import type { TelemetryRange } from './types.js';
import { formatFixed, formatUpper } from './helpers.js';

interface PerformanceTabProps {
  device: Device;
  deviceStatus: Device['status'];
  canMutate: boolean;
  telemetryRange: TelemetryRange;
  onChangeTelemetryRange: (range: TelemetryRange) => void;
  customTelemetryWindow?: { start: string; end: string } | null;
  onSelectCustomTelemetryWindow?: (startIso: string, endIso: string) => void;
  onResetTelemetryZoom?: () => void;
  telemetryHistory: TelemetryHistoryResponse | null;
  loadingTelemetry: boolean;
  samplingTelemetry: boolean;
  telemetryNotice: string | null;
  onSampleTelemetry: () => void;
  liveCpu: number;
  liveRam: number;
  liveRamTotal: number;
  liveDiskFree: number;
  liveDiskTotal: number;
  liveNetRxMbps: number;
  liveNetTxMbps: number;
  hardwareDetails?: DeviceHardwareDetails | null;
}

const BASE_TELEMETRY_RANGES: readonly TelemetryRange[] = ['1h', '6h', '24h', '7d', '30d'];

export const PerformanceTab: React.FC<PerformanceTabProps> = ({
  device,
  deviceStatus,
  canMutate,
  telemetryRange,
  onChangeTelemetryRange,
  customTelemetryWindow,
  onSelectCustomTelemetryWindow,
  onResetTelemetryZoom,
  telemetryHistory,
  loadingTelemetry,
  samplingTelemetry,
  onSampleTelemetry,
  liveCpu,
  liveRam,
  liveRamTotal,
  liveDiskFree,
  liveDiskTotal,
  liveNetRxMbps,
  liveNetTxMbps,
  hardwareDetails
}) => {
  const [selectedVolumeMount, setSelectedVolumeMount] = useState<string | null>(null);
  const [selectedNicName, setSelectedNicName] = useState<string | null>(null);
  const safeRamTotal = Number(liveRamTotal ?? 0);
  const safeRam = Number(liveRam ?? 0);
  const safeDiskFree = Number(liveDiskFree ?? 0);
  const safeDiskTotal = Number(liveDiskTotal ?? 0);
  const safeNetRx = Number(liveNetRxMbps ?? 0);
  const safeNetTx = Number(liveNetTxMbps ?? 0);
  const volumes = hardwareDetails?.storage?.volumes || [];

  const retentionDays = telemetryHistory?.retentionDays ?? 90;
  const availableRanges: TelemetryRange[] = [...BASE_TELEMETRY_RANGES];
  if (retentionDays >= 60 || telemetryRange === '90d') availableRanges.push('90d');
  if (retentionDays >= 120 || telemetryRange === '180d') availableRanges.push('180d');
  if (retentionDays >= 240 || telemetryRange === '360d') availableRanges.push('360d');

  const selectedVol = selectedVolumeMount
    ? volumes.find((v) => String(v.mount || '').toLowerCase() === selectedVolumeMount.toLowerCase()) ?? null
    : null;

  const storagePoints = (telemetryHistory?.points || []).flatMap((p) => {
    if (selectedVolumeMount) {
      const match = p.volumes?.find(
        (v) => String(v.mount || '').toLowerCase() === selectedVolumeMount.toLowerCase()
      );
      if (!match) return [];
      return [{ timestamp: p.recorded_at, primary: Number(match.usedPct ?? 0) }];
    }
    const pTotal = Number(p.disk_total_gb ?? 0);
    const pFree = Number(p.disk_free_gb ?? 0);
    const pPct = Number(p.disk_used_pct ?? 0);
    return [
      {
        timestamp: p.recorded_at,
        primary:
          pPct > 0
            ? pPct
            : pTotal > 0
              ? Number((((pTotal - pFree) / pTotal) * 100).toFixed(1))
              : 0
      }
    ];
  });

  const selectedVolStats =
    selectedVolumeMount && storagePoints.length > 0
      ? {
          current: storagePoints[storagePoints.length - 1].primary,
          avg: storagePoints.reduce((acc, pt) => acc + pt.primary, 0) / storagePoints.length,
          max: Math.max(...storagePoints.map((pt) => pt.primary))
        }
      : null;

  // Build unified NIC list from telemetryHistory.knownNics + hardwareDetails.network.adapters
  const nicList = (() => {
    const map = new Map<string, { name: string; mac?: string; connected?: boolean; ipv4?: string; ipv6?: string }>();
    for (const ad of hardwareDetails?.network?.adapters || []) {
      const name = String(ad.name || '').trim();
      if (!name) continue;
      map.set(name.toLowerCase(), {
        name,
        mac: ad.mac,
        ipv4: ad.ipv4,
        ipv6: ad.ipv6,
        connected: ad.connected
      });
    }
    for (const kn of telemetryHistory?.knownNics || []) {
      const name = String(kn.name || '').trim();
      if (!name) continue;
      const k = name.toLowerCase();
      const prev = map.get(k);
      map.set(k, {
        ...(prev || { name }),
        name: prev?.name || name,
        mac: kn.mac || prev?.mac,
        ipv4: kn.ipv4 || prev?.ipv4,
        ipv6: kn.ipv6 || prev?.ipv6,
        connected: kn.connected !== undefined ? kn.connected : prev?.connected
      });
    }
    return Array.from(map.values());
  })();

  const selectedNic = selectedNicName
    ? nicList.find((n) => n.name.toLowerCase() === selectedNicName.toLowerCase()) ?? null
    : null;

  const { networkPoints, nicOfflineIntervals, selectedNicStats } = (() => {
    const pts = telemetryHistory?.points || [];
    if (!selectedNicName) {
      return {
        networkPoints: pts.map((p) => ({
          timestamp: p.recorded_at,
          primary: Number(p.net_rx_mbps ?? 0),
          secondary: Number(p.net_tx_mbps ?? 0)
        })),
        nicOfflineIntervals: telemetryHistory?.offlineIntervals || [],
        selectedNicStats: null
      };
    }

    const key = selectedNicName.toLowerCase();
    const outPts: Array<{ timestamp: string; primary: number; secondary: number }> = [];
    const disconnIntervals: Array<{ start: string; end: string }> = [...(telemetryHistory?.offlineIntervals || [])];
    let discStart: string | null = null;
    let lastConnectedTs: string | null = null;

    for (const p of pts) {
      const match = p.nics?.find((n) => n.name.toLowerCase() === key);
      const hasNicArray = Array.isArray(p.nics) && p.nics.length > 0;
      const isConnected = match ? Boolean(match.connected) : !hasNicArray ? null : false;
      if (isConnected === false) {
        if (!discStart) discStart = lastConnectedTs || p.recorded_at;
        continue;
      }
      if (isConnected === null) continue;
      if (discStart) {
        disconnIntervals.push({ start: discStart, end: p.recorded_at });
        discStart = null;
      }
      lastConnectedTs = p.recorded_at;
      outPts.push({
        timestamp: p.recorded_at,
        primary: Number(match?.rxMbps ?? 0),
        secondary: Number(match?.txMbps ?? 0)
      });
    }
    if (discStart && pts.length > 0) {
      disconnIntervals.push({ start: discStart, end: telemetryHistory?.windowEnd || pts[pts.length - 1].recorded_at });
    }

    const totals = outPts.map((pt) => pt.primary + pt.secondary);
    const lastPt = outPts.length > 0 ? outPts[outPts.length - 1] : null;
    return {
      networkPoints: outPts,
      nicOfflineIntervals: disconnIntervals,
      selectedNicStats:
        outPts.length > 0
          ? {
              rx: lastPt!.primary,
              tx: lastPt!.secondary,
              avg: totals.reduce((a, b) => a + b, 0) / totals.length,
              max: Math.max(...totals)
            }
          : null
    };
  })();

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div
        className="glass-card"
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '0.85rem'
        }}
      >
        <div>
          <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
            Tracked Resource Usage &amp; Telemetry History
          </h3>
          <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
            {customTelemetryWindow
              ? `Zoomed: ${new Date(customTelemetryWindow.start).toLocaleString()} → ${new Date(customTelemetryWindow.end).toLocaleString()} (${telemetryHistory?.sampleCount ?? 0} samples)`
              : telemetryHistory?.sampleCount
                ? (() => {
                    const rawTs = String(telemetryHistory.current?.last_seen || device.last_seen || '').trim();
                    const norm = rawTs.includes('T') ? rawTs : rawTs.replace(' ', 'T');
                    const withTz = norm && !/([zZ]|[+-]\d{2}:?\d{2})$/.test(norm) ? `${norm}Z` : norm;
                    const ts = withTz ? new Date(withTz).getTime() : NaN;
                    return Number.isNaN(ts)
                      ? `${telemetryHistory.sampleCount} persisted samples in selected window`
                      : `${telemetryHistory.sampleCount} persisted samples in selected window • Last check-in ${new Date(ts).toLocaleString()}`;
                  })()
                : 'Waiting for endpoint telemetry samples'}
            {!customTelemetryWindow && ' • Drag across any graph to zoom'}
          </span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
          {availableRanges.map((r) => (
            <button
              key={r}
              type="button"
              disabled={Boolean(customTelemetryWindow)}
              className={`btn-glass ${!customTelemetryWindow && telemetryRange === r ? 'btn-primary' : ''}`}
              style={{
                fontSize: '0.74rem',
                padding: '0.3rem 0.65rem',
                opacity: customTelemetryWindow ? 0.4 : 1
              }}
              onClick={() => onChangeTelemetryRange(r)}
            >
              {formatUpper(r)}
            </button>
          ))}
          {customTelemetryWindow && onResetTelemetryZoom && (
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.74rem', padding: '0.3rem 0.7rem' }}
              onClick={onResetTelemetryZoom}
            >
              Reset Zoom (24H)
            </button>
          )}
          {canMutate && (
            <button
              type="button"
              className="btn-glass"
              style={{
                fontSize: '0.76rem',
                borderColor: 'rgba(56, 189, 248, 0.35)',
                color: 'var(--primary)'
              }}
              onClick={onSampleTelemetry}
              disabled={samplingTelemetry || deviceStatus !== 'online'}
              title={
                deviceStatus !== 'online'
                  ? 'Device must be online to run a live telemetry probe'
                  : 'Query live CPU, memory, disk, and network counters now'
              }
            >
              <RotateCw size={13} className={samplingTelemetry ? 'spin' : ''} />{' '}
              {samplingTelemetry ? 'Sampling...' : 'Sample Now'}
            </button>
          )}
        </div>
      </div>

      {loadingTelemetry && !telemetryHistory ? (
        <div
          className="glass-card"
          style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}
        >
          Loading telemetry history...
        </div>
      ) : (
        <>
          <UptimeTimelineCard
            segments={telemetryHistory?.uptimeSegments || []}
            uptimePct={telemetryHistory?.uptimePct ?? null}
            windowStart={telemetryHistory?.windowStart}
            windowEnd={telemetryHistory?.windowEnd}
            range={telemetryRange}
          />
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))',
            gap: '1.25rem'
          }}
        >
          <TelemetryChartCard
            title="CPU Utilization"
            subtitle={`${device.cpu_model || 'Processor'} (${device.cpu_cores || 0} logical cores)`}
            unit="%"
            range={telemetryRange}
            windowStart={telemetryHistory?.windowStart}
            windowEnd={telemetryHistory?.windowEnd}
            gapThresholdMs={telemetryHistory?.gapThresholdMs}
            offlineIntervals={telemetryHistory?.offlineIntervals}
            onSelectTimeRange={onSelectCustomTelemetryWindow}
            primaryLabel="CPU %"
            primaryColor="var(--primary)"
            maxY={100}
            points={(telemetryHistory?.points || []).map((p) => ({
              timestamp: p.recorded_at,
              primary: Number(p.cpu_usage ?? 0)
            }))}
            currentText={`${formatFixed(telemetryHistory?.summary?.cpu?.current ?? liveCpu, 1)}%`}
            avgText={`${formatFixed(telemetryHistory?.summary?.cpu?.avg, 1)}%`}
            peakText={`${formatFixed(telemetryHistory?.summary?.cpu?.max, 1)}%`}
            emptyMessage="No CPU samples recorded yet. Online endpoints sample periodically or via Sample Now."
          />

          <TelemetryChartCard
            title="Physical Memory Usage"
            subtitle={`Installed RAM: ${safeRamTotal > 0 ? `${formatFixed(safeRamTotal, 1)} GB` : 'Unknown'}`}
            unit=" GB"
            range={telemetryRange}
            windowStart={telemetryHistory?.windowStart}
            windowEnd={telemetryHistory?.windowEnd}
            gapThresholdMs={telemetryHistory?.gapThresholdMs}
            offlineIntervals={telemetryHistory?.offlineIntervals}
            onSelectTimeRange={onSelectCustomTelemetryWindow}
            primaryLabel="RAM Used"
            primaryColor="var(--secondary)"
            maxY={Math.max(safeRamTotal || 1, 1)}
            points={(telemetryHistory?.points || []).map((p) => ({
              timestamp: p.recorded_at,
              primary: Number(p.ram_used_gb ?? 0)
            }))}
            currentText={
              safeRam > 0
                ? `${formatFixed(safeRam, 1)} GB${
                    safeRamTotal > 0 ? ` (${Math.round((safeRam / safeRamTotal) * 100)}%)` : ''
                  }`
                : 'Not sampled'
            }
            avgText={`${formatFixed(telemetryHistory?.summary?.ramUsedGb?.avg, 1)} GB`}
            peakText={`${formatFixed(telemetryHistory?.summary?.ramUsedGb?.max, 1)} GB`}
            formatValue={(v) => `${formatFixed(v, 1)} GB`}
            emptyMessage="No memory utilization samples recorded yet."
          />

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <TelemetryChartCard
              title={
                selectedVol
                  ? `Storage Utilization — ${selectedVol.mount || '/'}${selectedVol.label ? ` (${selectedVol.label})` : ''}`
                  : 'Storage Utilization'
              }
              subtitle={
                selectedVol
                  ? `${formatFixed(Number(selectedVol.freeGb ?? 0), 1)} GB free of ${formatFixed(Number(selectedVol.totalGb ?? 0), 1)} GB`
                  : volumes.length > 1
                    ? `${volumes.length} volumes • ${formatFixed(safeDiskFree, 0)} GB free of ${formatFixed(safeDiskTotal, 0)} GB total`
                    : `${formatFixed(safeDiskFree, 0)} GB free of ${formatFixed(safeDiskTotal, 0)} GB total`
              }
              unit="%"
              range={telemetryRange}
              windowStart={telemetryHistory?.windowStart}
              windowEnd={telemetryHistory?.windowEnd}
              gapThresholdMs={telemetryHistory?.gapThresholdMs}
              offlineIntervals={telemetryHistory?.offlineIntervals}
              onSelectTimeRange={onSelectCustomTelemetryWindow}
              primaryLabel={selectedVol ? `${selectedVol.mount || '/'} Used %` : 'Aggregate Disk Used %'}
              primaryColor="var(--accent-warning)"
              maxY={100}
              points={storagePoints}
              currentText={
                selectedVol
                  ? `${formatFixed(
                      selectedVol.usedPct != null
                        ? Number(selectedVol.usedPct)
                        : Number(selectedVol.totalGb ?? 0) > 0
                          ? ((Number(selectedVol.totalGb ?? 0) - Number(selectedVol.freeGb ?? 0)) / Number(selectedVol.totalGb ?? 0)) * 100
                          : 0,
                      1
                    )}%`
                  : `${formatFixed(
                      telemetryHistory?.summary?.diskUsedPct?.current ??
                        (safeDiskTotal > 0 ? ((safeDiskTotal - safeDiskFree) / safeDiskTotal) * 100 : 0),
                      1
                    )}%`
              }
              avgText={
                selectedVol
                  ? selectedVolStats
                    ? `${formatFixed(selectedVolStats.avg, 1)}%`
                    : '—'
                  : `${formatFixed(telemetryHistory?.summary?.diskUsedPct?.avg, 1)}%`
              }
              peakText={
                selectedVol
                  ? selectedVolStats
                    ? `${formatFixed(selectedVolStats.max, 1)}%`
                    : '—'
                  : `${formatFixed(telemetryHistory?.summary?.diskUsedPct?.max, 1)}%`
              }
              emptyMessage={
                selectedVol
                  ? 'Per-volume history begins recording on the next telemetry sample or Sample Now.'
                  : 'No disk utilization history recorded yet.'
              }
            />
            {volumes.length > 0 && (
              <div
                className="glass-card"
                style={{
                  padding: '0.75rem 0.95rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.55rem'
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '0.5rem'
                  }}
                >
                  <div
                    style={{
                      fontSize: '0.72rem',
                      fontWeight: 600,
                      textTransform: 'uppercase',
                      letterSpacing: '0.04em',
                      color: 'var(--text-dim)'
                    }}
                  >
                    Per-Volume Storage Utilization ({volumes.length})
                  </div>
                  {selectedVolumeMount && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.68rem', padding: '0.14rem 0.45rem' }}
                      onClick={() => setSelectedVolumeMount(null)}
                    >
                      All Volumes
                    </button>
                  )}
                </div>
                {volumes.map((vol, idx) => {
                  const total = Number(vol.totalGb ?? 0);
                  const free = Number(vol.freeGb ?? 0);
                  const used = Math.max(0, total - free);
                  const pct =
                    vol.usedPct != null
                      ? Number(vol.usedPct)
                      : total > 0
                        ? Number(((used / total) * 100).toFixed(1))
                        : 0;
                  const blStatus = String(vol.bitlockerStatus || '').trim();
                  const isEncrypted =
                    blStatus.toLowerCase().includes('encrypted') && !blStatus.toLowerCase().includes('not');
                  const mountKey = String(vol.mount || '/');
                  const isSelected = Boolean(
                    selectedVolumeMount && selectedVolumeMount.toLowerCase() === mountKey.toLowerCase()
                  );
                  return (
                    <div
                      key={`${mountKey}-${idx}`}
                      role="button"
                      tabIndex={0}
                      onClick={() => setSelectedVolumeMount(isSelected ? null : mountKey)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedVolumeMount(isSelected ? null : mountKey);
                        }
                      }}
                      title={isSelected ? 'Showing this volume above — click to return to all volumes' : 'Click to view historical utilization for this volume'}
                      style={{
                        fontSize: '0.76rem',
                        cursor: 'pointer',
                        padding: '0.35rem 0.48rem',
                        borderRadius: '6px',
                        border: isSelected ? '1px solid rgba(251, 191, 36, 0.5)' : '1px solid transparent',
                        background: isSelected ? 'rgba(251, 191, 36, 0.08)' : 'transparent',
                        transition: 'background 0.15s ease, border-color 0.15s ease'
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '0.5rem',
                          flexWrap: 'wrap',
                          marginBottom: '0.2rem'
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                          <strong>{vol.mount || '/'}</strong>
                          {vol.label && <span style={{ color: 'var(--text-dim)' }}>({vol.label})</span>}
                          {vol.filesystem && (
                            <span style={{ color: 'var(--text-dim)', fontSize: '0.7rem' }}>• {vol.filesystem}</span>
                          )}
                          {blStatus && (
                            <span
                              className={`status-pill ${isEncrypted ? 'status-online' : 'status-reboot'}`}
                              style={{ fontSize: '0.62rem', padding: '0.06rem 0.4rem' }}
                            >
                              {blStatus}
                            </span>
                          )}
                        </div>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem' }}>
                          {formatFixed(free, 1)} GB free / {formatFixed(total, 1)} GB ({formatFixed(pct, 1)}%)
                        </span>
                      </div>
                      <div
                        style={{
                          width: '100%',
                          height: '6px',
                          background: 'rgba(148, 163, 184, 0.16)',
                          borderRadius: '999px',
                          overflow: 'hidden'
                        }}
                      >
                        <div
                          style={{
                            width: `${Math.min(100, Math.max(0, pct))}%`,
                            height: '100%',
                            background: pct > 88 ? 'var(--accent-danger)' : pct > 75 ? 'var(--accent-warning)' : 'var(--primary)'
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <TelemetryChartCard
              title={selectedNic ? `Network Throughput — ${selectedNic.name}` : 'Network Throughput'}
              subtitle={
                selectedNic
                  ? `${selectedNic.ipv4 || selectedNic.ipv6 || 'No IP'}${selectedNic.mac ? ` • MAC: ${selectedNic.mac}` : ''}${selectedNic.connected === false ? ' • Disconnected' : ''}`
                  : `Primary NIC: ${device.ip_address || 'Unknown IP'} • MAC: ${device.mac_address || 'Unknown'}`
              }
              unit=" Mbps"
              range={telemetryRange}
              windowStart={telemetryHistory?.windowStart}
              windowEnd={telemetryHistory?.windowEnd}
              gapThresholdMs={telemetryHistory?.gapThresholdMs}
              offlineIntervals={nicOfflineIntervals}
              onSelectTimeRange={onSelectCustomTelemetryWindow}
              primaryLabel="Download (Rx)"
              primaryColor="var(--accent-success)"
              secondaryLabel="Upload (Tx)"
              secondaryColor="var(--accent-info)"
              points={networkPoints}
              currentText={
                selectedNic
                  ? selectedNic.connected === false
                    ? 'Disconnected'
                    : selectedNicStats
                      ? `${formatFixed(selectedNicStats.rx + selectedNicStats.tx, 2)} Mbps (${formatFixed(selectedNicStats.rx, 2)}↓ / ${formatFixed(selectedNicStats.tx, 2)}↑)`
                      : 'No data'
                  : `${formatFixed(safeNetRx + safeNetTx, 2)} Mbps (${formatFixed(safeNetRx, 2)}↓ / ${formatFixed(safeNetTx, 2)}↑)`
              }
              avgText={
                selectedNic
                  ? selectedNicStats
                    ? `${formatFixed(selectedNicStats.avg, 2)} Mbps`
                    : '—'
                  : `${formatFixed(telemetryHistory?.summary?.netMbps?.avg, 2)} Mbps`
              }
              peakText={
                selectedNic
                  ? selectedNicStats
                    ? `${formatFixed(selectedNicStats.max, 2)} Mbps`
                    : '—'
                  : `${formatFixed(telemetryHistory?.summary?.netMbps?.max, 2)} Mbps`
              }
              formatValue={(v) => `${formatFixed(v, 2)} Mbps`}
              emptyMessage={
                selectedNic
                  ? 'Per-interface history begins recording on the next telemetry sample (disconnected periods stay blank).'
                  : 'No network throughput samples recorded yet.'
              }
            />
            {nicList.length > 0 && (
              <div
                className="glass-card"
                style={{
                  padding: '0.75rem 0.95rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.45rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                  <div
                    style={{
                      fontSize: '0.72rem',
                      fontWeight: 600,
                      textTransform: 'uppercase',
                      letterSpacing: '0.04em',
                      color: 'var(--text-dim)'
                    }}
                  >
                    Per-Interface Network Activity ({nicList.length})
                  </div>
                  {selectedNicName && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.68rem', padding: '0.14rem 0.45rem' }}
                      onClick={() => setSelectedNicName(null)}
                    >
                      All Interfaces
                    </button>
                  )}
                </div>
                {nicList.map((nic, idx) => {
                  const isSelected = Boolean(selectedNicName && selectedNicName.toLowerCase() === nic.name.toLowerCase());
                  const isUp = nic.connected !== false;
                  return (
                    <div
                      key={`${nic.name}-${idx}`}
                      role="button"
                      tabIndex={0}
                      onClick={() => setSelectedNicName(isSelected ? null : nic.name)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedNicName(isSelected ? null : nic.name);
                        }
                      }}
                      title={isSelected ? 'Showing this interface above — click to return to all interfaces' : 'Click to view historical throughput for this interface'}
                      style={{
                        fontSize: '0.76rem',
                        cursor: 'pointer',
                        padding: '0.32rem 0.48rem',
                        borderRadius: '6px',
                        border: isSelected ? '1px solid rgba(16, 185, 129, 0.5)' : '1px solid transparent',
                        background: isSelected ? 'rgba(16, 185, 129, 0.08)' : 'transparent',
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: '0.5rem',
                        flexWrap: 'wrap'
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                        <span
                          style={{
                            width: '7px',
                            height: '7px',
                            borderRadius: '50%',
                            background: isUp ? '#22c55e' : 'rgba(148,163,184,0.45)',
                            display: 'inline-block'
                          }}
                        />
                        <strong>{nic.name}</strong>
                        {nic.mac && (
                          <span style={{ color: 'var(--text-dim)', fontFamily: 'var(--font-mono)', fontSize: '0.68rem' }}>
                            {nic.mac}
                          </span>
                        )}
                      </div>
                      <span style={{ fontSize: '0.71rem', color: isUp ? 'var(--text-muted)' : 'var(--text-dim)' }}>
                        {isUp ? nic.ipv4 || nic.ipv6 || 'Connected' : 'Disconnected'}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
        </>
      )}
    </div>
  );
};
