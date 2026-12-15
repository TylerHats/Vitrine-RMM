import React from 'react';
import { RotateCw } from 'lucide-react';
import type { Device, TelemetryHistoryResponse } from '../../types/index.js';
import { TelemetryChartCard } from '../../components/TelemetryCharts.js';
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
}

const TELEMETRY_RANGES: readonly TelemetryRange[] = ['1h', '6h', '24h', '7d', '30d'];

export const PerformanceTab: React.FC<PerformanceTabProps> = ({
  device,
  deviceStatus,
  canMutate,
  telemetryRange,
  onChangeTelemetryRange,
  telemetryHistory,
  loadingTelemetry,
  samplingTelemetry,
  telemetryNotice,
  onSampleTelemetry,
  liveCpu,
  liveRam,
  liveRamTotal,
  liveDiskFree,
  liveDiskTotal,
  liveNetRxMbps,
  liveNetTxMbps
}) => {
  const safeRamTotal = Number(liveRamTotal ?? 0);
  const safeRam = Number(liveRam ?? 0);
  const safeDiskFree = Number(liveDiskFree ?? 0);
  const safeDiskTotal = Number(liveDiskTotal ?? 0);
  const safeNetRx = Number(liveNetRxMbps ?? 0);
  const safeNetTx = Number(liveNetTxMbps ?? 0);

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
          {TELEMETRY_RANGES.map((r) => (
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

      {telemetryNotice && (
        <div
          style={{
            padding: '0.6rem 0.9rem',
            borderRadius: '8px',
            fontSize: '0.78rem',
            background: telemetryNotice.startsWith('✓')
              ? 'rgba(16, 185, 129, 0.12)'
              : 'rgba(245, 158, 11, 0.12)',
            border: `1px solid ${
              telemetryNotice.startsWith('✓')
                ? 'rgba(16, 185, 129, 0.35)'
                : 'rgba(245, 158, 11, 0.35)'
            }`,
            color: telemetryNotice.startsWith('✓') ? 'var(--accent-success)' : 'var(--accent-warning)'
          }}
        >
          {telemetryNotice}
        </div>
      )}

      {loadingTelemetry && !telemetryHistory ? (
        <div
          className="glass-card"
          style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}
        >
          Loading telemetry history...
        </div>
      ) : (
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

          <TelemetryChartCard
            title="Storage Utilization"
            subtitle={`${formatFixed(safeDiskFree, 0)} GB free of ${formatFixed(safeDiskTotal, 0)} GB total`}
            unit="%"
            range={telemetryRange}
            primaryLabel="Disk Used %"
            primaryColor="var(--accent-warning)"
            maxY={100}
            points={(telemetryHistory?.points || []).map((p) => {
              const pTotal = Number(p.disk_total_gb ?? 0);
              const pFree = Number(p.disk_free_gb ?? 0);
              const pPct = Number(p.disk_used_pct ?? 0);
              return {
                timestamp: p.recorded_at,
                primary:
                  pPct > 0
                    ? pPct
                    : pTotal > 0
                      ? Number((((pTotal - pFree) / pTotal) * 100).toFixed(1))
                      : 0
              };
            })}
            currentText={`${formatFixed(
              telemetryHistory?.summary?.diskUsedPct?.current ??
                (safeDiskTotal > 0 ? ((safeDiskTotal - safeDiskFree) / safeDiskTotal) * 100 : 0),
              1
            )}%`}
            avgText={`${formatFixed(telemetryHistory?.summary?.diskUsedPct?.avg, 1)}%`}
            peakText={`${formatFixed(telemetryHistory?.summary?.diskUsedPct?.max, 1)}%`}
            emptyMessage="No disk utilization history recorded yet."
          />

          <TelemetryChartCard
            title="Network Throughput"
            subtitle={`Primary NIC: ${device.ip_address || 'Unknown IP'} • MAC: ${device.mac_address || 'Unknown'}`}
            unit=" Mbps"
            range={telemetryRange}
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
      )}
    </div>
  );
};
