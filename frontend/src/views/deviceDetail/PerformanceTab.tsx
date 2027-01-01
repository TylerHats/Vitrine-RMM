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
            {telemetryHistory?.sampleCount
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
          </span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
          {availableRanges.map((r) => (
            <button
              key={r}
              type="button"
              className={`btn-glass ${telemetryRange === r ? 'btn-primary' : ''}`}
              style={{ fontSize: '0.74rem', padding: '0.3rem 0.65rem' }}
              onClick={() => onChangeTelemetryRange(r)}
            >
              {formatUpper(r)}
            </button>
          ))}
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

          <TelemetryChartCard
            title="Network Throughput"
            subtitle={`Primary NIC: ${device.ip_address || 'Unknown IP'} • MAC: ${device.mac_address || 'Unknown'}`}
            unit=" Mbps"
            range={telemetryRange}
            windowStart={telemetryHistory?.windowStart}
            windowEnd={telemetryHistory?.windowEnd}
            gapThresholdMs={telemetryHistory?.gapThresholdMs}
            primaryLabel="Download (Rx)"
            primaryColor="var(--accent-success)"
            secondaryLabel="Upload (Tx)"
            secondaryColor="var(--accent-info)"
            points={(telemetryHistory?.points || []).map((p) => ({
              timestamp: p.recorded_at,
              primary: Number(p.net_rx_mbps ?? 0),
              secondary: Number(p.net_tx_mbps ?? 0)
            }))}
            currentText={`${formatFixed(safeNetRx + safeNetTx, 2)} Mbps (${formatFixed(safeNetRx, 2)}↓ / ${formatFixed(safeNetTx, 2)}↑)`}
            avgText={`${formatFixed(telemetryHistory?.summary?.netMbps?.avg, 2)} Mbps`}
            peakText={`${formatFixed(telemetryHistory?.summary?.netMbps?.max, 2)} Mbps`}
            formatValue={(v) => `${formatFixed(v, 2)} Mbps`}
            emptyMessage="No network throughput samples recorded yet."
          />
        </div>
        </>
      )}
    </div>
  );
};
