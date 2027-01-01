import React, { useState, useId } from 'react';
import { Activity } from 'lucide-react';
import type { TelemetryOfflineInterval, TelemetryUptimeSegment } from '../types/index.js';

export interface TelemetryChartPoint {
  timestamp: string;
  primary: number;
  secondary?: number;
}

interface TelemetryChartCardProps {
  title: string;
  subtitle?: string;
  unit: string;
  range?: '1h' | '6h' | '24h' | '7d' | '30d' | '90d' | '180d' | '360d' | string;
  windowStart?: string;
  windowEnd?: string;
  gapThresholdMs?: number;
  offlineIntervals?: TelemetryOfflineInterval[];
  onSelectTimeRange?: (startIso: string, endIso: string) => void;
  points: TelemetryChartPoint[];
  primaryLabel: string;
  primaryColor: string;
  secondaryLabel?: string;
  secondaryColor?: string;
  minY?: number;
  maxY?: number;
  currentText?: string;
  avgText?: string;
  peakText?: string;
  height?: number;
  emptyMessage?: string;
  formatValue?: (val: number) => string;
}

function parseTelemetryDate(iso: string): Date | null {
  if (!iso) return null;
  const d = new Date(iso.includes('T') ? iso : iso.replace(' ', 'T') + 'Z');
  return Number.isNaN(d.getTime()) ? null : d;
}

function formatAxisTime(iso: string, range?: string, spanMs = 0, crossDay = false): string {
  if (!iso) return '';
  const d = parseTelemetryDate(iso);
  if (!d) return iso.slice(11, 16);
  if (range === '180d' || range === '360d' || spanMs > 120 * 86400_000) {
    return d.toLocaleDateString([], { month: 'short', day: 'numeric', year: '2-digit' });
  }
  if (range === '30d' || range === '90d' || spanMs > 10 * 86400_000) {
    return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
  }
  if (range === '7d' || spanMs > 28 * 3600_000 || crossDay) {
    return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function formatDurationMs(ms: number): string {
  const totalSec = Math.max(0, Math.round(ms / 1000));
  if (totalSec < 60) return `${totalSec}s`;
  const days = Math.floor(totalSec / 86400);
  const hrs = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  if (days > 0) return hrs > 0 ? `${days}d ${hrs}h ${mins}m` : `${days}d ${mins}m`;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  return `${mins}m`;
}

export const TelemetryChartCard: React.FC<TelemetryChartCardProps> = ({
  title,
  subtitle,
  unit,
  range,
  windowStart,
  windowEnd,
  gapThresholdMs,
  offlineIntervals,
  onSelectTimeRange,
  points,
  primaryLabel,
  primaryColor,
  secondaryLabel,
  secondaryColor,
  minY = 0,
  maxY,
  currentText,
  avgText,
  peakText,
  height = 200,
  emptyMessage = 'No recorded telemetry samples yet for this timeframe.',
  formatValue
}) => {
  const gradId = useId().replace(/:/g, '_');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [dragStartX, setDragStartX] = useState<number | null>(null);
  const [dragCurrentX, setDragCurrentX] = useState<number | null>(null);

  const svgWidth = 640;
  const svgHeight = height;
  const padLeft = unit.trim().length > 1 ? 54 : 46;
  const padRight = 14;
  const padTop = 14;
  const padBottom = 26;
  const plotW = svgWidth - padLeft - padRight;
  const plotH = svgHeight - padTop - padBottom;

  const winStartDate = windowStart ? parseTelemetryDate(windowStart) : null;
  const winEndDate = windowEnd ? parseTelemetryDate(windowEnd) : null;
  const firstDate = points.length > 0 ? parseTelemetryDate(points[0].timestamp) : null;
  const lastDate = points.length > 1 ? parseTelemetryDate(points[points.length - 1].timestamp) : firstDate;
  const domainStartMs =
    winStartDate && winEndDate && winEndDate.getTime() > winStartDate.getTime()
      ? winStartDate.getTime()
      : firstDate
        ? firstDate.getTime()
        : 0;
  const domainEndMs =
    winStartDate && winEndDate && winEndDate.getTime() > winStartDate.getTime()
      ? winEndDate.getTime()
      : lastDate
        ? lastDate.getTime()
        : domainStartMs;
  const spanMs = Math.max(0, domainEndMs - domainStartMs);
  const crossDay =
    spanMs > 0 && new Date(domainStartMs).toLocaleDateString() !== new Date(domainEndMs).toLocaleDateString();

  const hasSecondary = Boolean(secondaryLabel && secondaryColor);
  const allVals: number[] = [];
  for (const p of points) {
    if (Number.isFinite(p.primary)) allVals.push(p.primary);
    if (hasSecondary && p.secondary != null && Number.isFinite(p.secondary)) {
      allVals.push(p.secondary);
    }
  }

  const rawMax = allVals.length > 0 ? Math.max(...allVals) : 100;
  const computedMaxY =
    maxY !== undefined
      ? maxY
      : rawMax <= 1
        ? 2
        : rawMax <= 10
          ? Math.ceil(rawMax * 1.25)
          : rawMax <= 100
            ? Math.min(100, Math.ceil(rawMax * 1.15))
            : Math.ceil(rawMax * 1.15);
  const yFloor = minY;
  const ySpan = Math.max(0.01, computedMaxY - yFloor);

  const fmtVal = (v: number) => (formatValue ? formatValue(v) : `${v.toFixed(v >= 10 ? 1 : 2)}${unit}`);

  const pointTimestamps = points.map((p) => parseTelemetryDate(p.timestamp)?.getTime() ?? NaN);
  const pointDeltas: number[] = [];
  for (let i = 1; i < pointTimestamps.length; i++) {
    const d = pointTimestamps[i] - pointTimestamps[i - 1];
    if (Number.isFinite(d) && d > 0) pointDeltas.push(d);
  }
  let medianStepMs = 0;
  if (pointDeltas.length > 0) {
    pointDeltas.sort((a, b) => a - b);
    medianStepMs = pointDeltas[Math.floor(pointDeltas.length / 2)];
  }
  const fallbackGapMs =
    range === '360d' || range === '180d' || range === '90d' || range === '30d'
      ? Math.max(6 * 3600_000, spanMs / 80)
      : range === '7d'
        ? 30 * 60_000
        : 15 * 60_000;
  const effectiveGapMs = Math.max(
    gapThresholdMs && gapThresholdMs > 0 ? gapThresholdMs : 0,
    medianStepMs * 2.6,
    fallbackGapMs
  );

  const toX = (idx: number) => {
    const ts = pointTimestamps[idx];
    if (spanMs > 0 && Number.isFinite(ts)) {
      const clamped = Math.min(domainEndMs, Math.max(domainStartMs, ts));
      return padLeft + ((clamped - domainStartMs) / spanMs) * plotW;
    }
    if (points.length <= 1) return padLeft + plotW / 2;
    return padLeft + (idx / (points.length - 1)) * plotW;
  };
  const toY = (val: number) => {
    const clamped = Math.min(computedMaxY, Math.max(yFloor, val));
    return padTop + plotH - ((clamped - yFloor) / ySpan) * plotH;
  };

  const primaryCoords = points.map((p, i) => ({ x: toX(i), y: toY(p.primary), ts: pointTimestamps[i] }));
  const secondaryCoords = hasSecondary
    ? points.map((p, i) => ({ x: toX(i), y: toY(p.secondary ?? 0), ts: pointTimestamps[i] }))
    : [];

  const parsedOfflineIntervals = (offlineIntervals || [])
    .map((iv) => ({
      s: parseTelemetryDate(iv.start)?.getTime() ?? NaN,
      e: parseTelemetryDate(iv.end)?.getTime() ?? NaN
    }))
    .filter((iv) => Number.isFinite(iv.s) && Number.isFinite(iv.e) && iv.e > iv.s);

  const straddlesOffline = (prevTs: number, curTs: number): boolean => {
    if (parsedOfflineIntervals.length === 0) return false;
    for (const iv of parsedOfflineIntervals) {
      if (iv.s < curTs && iv.e > prevTs) return true;
    }
    return false;
  };

  // Split paths across offline intervals & telemetry gaps (> effectiveGapMs) so downtime renders blank
  const buildSegments = (coords: Array<{ x: number; y: number; ts: number }>) => {
    const segs: Array<Array<{ x: number; y: number; ts: number }>> = [];
    for (let i = 0; i < coords.length; i++) {
      const cur = coords[i];
      const prevSeg = segs[segs.length - 1];
      if (!prevSeg) {
        segs.push([cur]);
        continue;
      }
      const prev = prevSeg[prevSeg.length - 1];
      if (
        Number.isFinite(cur.ts) &&
        Number.isFinite(prev.ts) &&
        (cur.ts - prev.ts > effectiveGapMs || straddlesOffline(prev.ts, cur.ts))
      ) {
        segs.push([cur]);
      } else {
        prevSeg.push(cur);
      }
    }
    return segs;
  };

  const primarySegments = buildSegments(primaryCoords);
  const secondarySegments = hasSecondary ? buildSegments(secondaryCoords) : [];

  const hoveredPoint = hoverIdx != null && hoverIdx >= 0 && hoverIdx < points.length ? points[hoverIdx] : null;
  const gridTicks = [0, 0.25, 0.5, 0.75, 1];
  const baseLineY = (padTop + plotH).toFixed(1);
  const axisStartIso = spanMs > 0 ? new Date(domainStartMs).toISOString() : points[0]?.timestamp || '';
  const axisMidIso = spanMs > 0 ? new Date(domainStartMs + spanMs / 2).toISOString() : '';
  const axisEndIso = spanMs > 0 ? new Date(domainEndMs).toISOString() : points[points.length - 1]?.timestamp || '';

  return (
    <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem', padding: '1.15rem 1.25rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <div style={{ fontSize: '0.96rem', fontWeight: 700, color: 'var(--text-main)' }}>{title}</div>
          {subtitle && <div style={{ fontSize: '0.73rem', color: 'var(--text-dim)', marginTop: '0.1rem' }}>{subtitle}</div>}
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center', fontSize: '0.72rem' }}>
          {currentText && (
            <span className="status-pill status-online" style={{ fontSize: '0.7rem' }}>
              Now: {currentText}
            </span>
          )}
          {avgText && (
            <span style={{ color: 'var(--text-muted)', padding: '0.15rem 0.45rem', borderRadius: '6px', background: 'rgba(148,163,184,0.08)' }}>
              Avg: <strong>{avgText}</strong>
            </span>
          )}
          {peakText && (
            <span style={{ color: 'var(--text-muted)', padding: '0.15rem 0.45rem', borderRadius: '6px', background: 'rgba(148,163,184,0.08)' }}>
              Peak: <strong>{peakText}</strong>
            </span>
          )}
        </div>
      </div>

      {points.length === 0 ? (
        <div
          style={{
            height: `${height}px`,
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.4rem',
            borderRadius: '10px',
            background: 'var(--surface-panel)',
            border: '1px dashed var(--border-glass)',
            color: 'var(--text-dim)',
            fontSize: '0.8rem',
            padding: '1rem',
            textAlign: 'center'
          }}
        >
          <Activity size={20} style={{ opacity: 0.55 }} />
          <span>{emptyMessage}</span>
        </div>
      ) : (
        <div style={{ position: 'relative' }}>
          <svg
            viewBox={`0 0 ${svgWidth} ${svgHeight}`}
            style={{
              width: '100%',
              height: `${height}px`,
              display: 'block',
              overflow: 'visible',
              cursor: onSelectTimeRange && spanMs > 0 ? 'crosshair' : 'default',
              userSelect: 'none'
            }}
            onMouseDown={(e) => {
              if (!onSelectTimeRange || spanMs <= 0 || e.button !== 0) return;
              const rect = e.currentTarget.getBoundingClientRect();
              const relX = ((e.clientX - rect.left) / Math.max(1, rect.width)) * svgWidth;
              const clamped = Math.min(padLeft + plotW, Math.max(padLeft, relX));
              setDragStartX(clamped);
              setDragCurrentX(clamped);
              setHoverIdx(null);
            }}
            onMouseUp={() => {
              if (dragStartX !== null && dragCurrentX !== null && onSelectTimeRange && spanMs > 0) {
                const minX = Math.min(dragStartX, dragCurrentX);
                const maxX = Math.max(dragStartX, dragCurrentX);
                if (maxX - minX >= 8) {
                  const sMs = domainStartMs + ((minX - padLeft) / Math.max(1, plotW)) * spanMs;
                  const eMs = domainStartMs + ((maxX - padLeft) / Math.max(1, plotW)) * spanMs;
                  if (eMs - sMs >= 15_000) {
                    onSelectTimeRange(new Date(sMs).toISOString(), new Date(eMs).toISOString());
                  }
                }
              }
              setDragStartX(null);
              setDragCurrentX(null);
            }}
            onMouseLeave={() => {
              setHoverIdx(null);
              setDragStartX(null);
              setDragCurrentX(null);
            }}
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              const relX = ((e.clientX - rect.left) / Math.max(1, rect.width)) * svgWidth;
              const clamped = Math.min(padLeft + plotW, Math.max(padLeft, relX));
              if (dragStartX !== null) {
                setDragCurrentX(clamped);
                return;
              }
              if (points.length === 1) {
                setHoverIdx(0);
                return;
              }
              if (spanMs > 0) {
                const ratio = (clamped - padLeft) / Math.max(1, plotW);
                const hoverMs = domainStartMs + ratio * spanMs;
                let bestIdx = -1;
                let bestDiff = Infinity;
                for (let i = 0; i < pointTimestamps.length; i++) {
                  const ts = pointTimestamps[i];
                  if (!Number.isFinite(ts)) continue;
                  const diff = Math.abs(ts - hoverMs);
                  if (diff < bestDiff) {
                    bestDiff = diff;
                    bestIdx = i;
                  }
                }
                setHoverIdx(bestIdx >= 0 && bestDiff <= Math.max(effectiveGapMs * 0.65, spanMs * 0.04) ? bestIdx : null);
                return;
              }
              const ratio = (clamped - padLeft) / Math.max(1, plotW);
              const idx = Math.round(ratio * (points.length - 1));
              setHoverIdx(Math.min(points.length - 1, Math.max(0, idx)));
            }}
          >
            <defs>
              <linearGradient id={`area-${gradId}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={primaryColor} stopOpacity="0.34" />
                <stop offset="100%" stopColor={primaryColor} stopOpacity="0.02" />
              </linearGradient>
            </defs>

            {gridTicks.map((t) => {
              const y = padTop + plotH - t * plotH;
              const val = yFloor + t * ySpan;
              return (
                <g key={t}>
                  <line
                    x1={padLeft}
                    y1={y}
                    x2={padLeft + plotW}
                    y2={y}
                    stroke="var(--border-glass)"
                    strokeDasharray={t === 0 ? undefined : '3 3'}
                    strokeWidth="1"
                  />
                  <text
                    x={padLeft - 6}
                    y={y + 3.5}
                    textAnchor="end"
                    fill="var(--text-muted)"
                    fontSize="10"
                  >
                    {val >= 10 || Number.isInteger(val) ? Math.round(val) : val.toFixed(1)}
                    {unit}
                  </text>
                </g>
              );
            })}

            {primarySegments.map((seg, sIdx) => {
              if (seg.length === 1) {
                return <circle key={`p-dot-${sIdx}`} cx={seg[0].x} cy={seg[0].y} r="3.5" fill={primaryColor} />;
              }
              const linePath = seg
                .map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
                .join(' ');
              const areaPath = `${linePath} L ${seg[seg.length - 1].x.toFixed(1)} ${baseLineY} L ${seg[0].x.toFixed(1)} ${baseLineY} Z`;
              return (
                <g key={`p-seg-${sIdx}`}>
                  <path d={areaPath} fill={`url(#area-${gradId})`} />
                  <path
                    d={linePath}
                    fill="none"
                    stroke={primaryColor}
                    strokeWidth="2.2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </g>
              );
            })}
            {secondarySegments.map((seg, sIdx) => {
              if (seg.length === 1) {
                return <circle key={`s-dot-${sIdx}`} cx={seg[0].x} cy={seg[0].y} r="3" fill={secondaryColor} />;
              }
              const linePath = seg
                .map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
                .join(' ');
              return (
                <path
                  key={`s-seg-${sIdx}`}
                  d={linePath}
                  fill="none"
                  stroke={secondaryColor}
                  strokeWidth="2"
                  strokeDasharray="4 2"
                  strokeLinecap="round"
                />
              );
            })}

            {/* X-axis timestamp labels */}
            {axisStartIso && (
              <>
                <text x={padLeft} y={svgHeight - 6} textAnchor="start" fill="var(--text-muted)" fontSize="10">
                  {formatAxisTime(axisStartIso, range, spanMs, crossDay)}
                </text>
                {axisMidIso && (
                  <text
                    x={padLeft + plotW / 2}
                    y={svgHeight - 6}
                    textAnchor="middle"
                    fill="var(--text-muted)"
                    fontSize="10"
                  >
                    {formatAxisTime(axisMidIso, range, spanMs, crossDay)}
                  </text>
                )}
                {axisEndIso && axisEndIso !== axisStartIso && (
                  <text
                    x={padLeft + plotW}
                    y={svgHeight - 6}
                    textAnchor="end"
                    fill="var(--text-muted)"
                    fontSize="10"
                  >
                    {formatAxisTime(axisEndIso, range, spanMs, crossDay)}
                  </text>
                )}
              </>
            )}

            {/* Drag-to-Zoom Selection Band */}
            {dragStartX !== null && dragCurrentX !== null && Math.abs(dragCurrentX - dragStartX) > 2 && (
              <rect
                x={Math.min(dragStartX, dragCurrentX)}
                y={padTop}
                width={Math.abs(dragCurrentX - dragStartX)}
                height={plotH}
                fill="rgba(56, 189, 248, 0.22)"
                stroke="rgba(56, 189, 248, 0.85)"
                strokeWidth="1"
              />
            )}

            {/* Interactive Hover Crosshair */}
            {hoverIdx !== null && primaryCoords[hoverIdx] && (
              <g>
                <line
                  x1={primaryCoords[hoverIdx].x}
                  y1={padTop}
                  x2={primaryCoords[hoverIdx].x}
                  y2={padTop + plotH}
                  stroke="var(--text-dim)"
                  strokeOpacity="0.6"
                  strokeWidth="1"
                />
                <circle
                  cx={primaryCoords[hoverIdx].x}
                  cy={primaryCoords[hoverIdx].y}
                  r="4.5"
                  fill={primaryColor}
                  stroke="var(--surface-base)"
                  strokeWidth="1.5"
                />
                {hasSecondary && secondaryCoords[hoverIdx] && (
                  <circle
                    cx={secondaryCoords[hoverIdx].x}
                    cy={secondaryCoords[hoverIdx].y}
                    r="4"
                    fill={secondaryColor}
                    stroke="var(--surface-base)"
                    strokeWidth="1.5"
                  />
                )}
              </g>
            )}
          </svg>

          {hoveredPoint && hoverIdx !== null && primaryCoords[hoverIdx] && (
            <div
              style={{
                position: 'absolute',
                top: '6px',
                right: '10px',
                background: 'var(--surface-elevated)',
                color: 'var(--text-main)',
                border: '1px solid var(--border-glass)',
                borderRadius: '8px',
                padding: '0.4rem 0.65rem',
                fontSize: '0.73rem',
                pointerEvents: 'none',
                boxShadow: '0 8px 20px rgba(0,0,0,0.4)'
              }}
            >
              <div style={{ color: 'var(--text-dim)', marginBottom: '0.15rem' }}>
                {new Date(
                  hoveredPoint.timestamp.includes('T')
                    ? hoveredPoint.timestamp
                    : hoveredPoint.timestamp.replace(' ', 'T') + 'Z'
                ).toLocaleString()}
              </div>
              <div style={{ color: primaryColor, fontWeight: 700 }}>
                {primaryLabel}: {fmtVal(hoveredPoint.primary)}
              </div>
              {hasSecondary && hoveredPoint.secondary != null && (
                <div style={{ color: secondaryColor, fontWeight: 700 }}>
                  {secondaryLabel}: {fmtVal(hoveredPoint.secondary)}
                </div>
              )}
            </div>
          )}

          {hasSecondary && (
            <div style={{ display: 'flex', gap: '1rem', fontSize: '0.72rem', color: 'var(--text-dim)', marginTop: '0.25rem' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                <span style={{ width: '10px', height: '3px', background: primaryColor, display: 'inline-block' }} />
                {primaryLabel}
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                <span style={{ width: '10px', height: '3px', background: secondaryColor, display: 'inline-block' }} />
                {secondaryLabel}
              </span>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

interface UptimeTimelineCardProps {
  segments: TelemetryUptimeSegment[];
  uptimePct?: number | null;
  windowStart?: string;
  windowEnd?: string;
  range?: string;
}

export const UptimeTimelineCard: React.FC<UptimeTimelineCardProps> = ({
  segments,
  uptimePct,
  windowStart,
  windowEnd,
  range
}) => {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const startMs = windowStart ? parseTelemetryDate(windowStart)?.getTime() ?? 0 : 0;
  const endMs = windowEnd ? parseTelemetryDate(windowEnd)?.getTime() ?? 0 : 0;
  const totalMs = Math.max(
    1,
    endMs > startMs ? endMs - startMs : segments.reduce((acc, s) => acc + Math.max(0, s.durationMs), 0)
  );
  const crossDay =
    endMs > startMs && new Date(startMs).toLocaleDateString() !== new Date(endMs).toLocaleDateString();

  const hovered = hoveredIdx !== null && hoveredIdx >= 0 && hoveredIdx < segments.length ? segments[hoveredIdx] : null;
  const labelForState = (state: TelemetryUptimeSegment['state']) =>
    state === 'online' ? 'Online' : state === 'offline' ? 'Offline' : 'Before First Check-in';
  const colorForState = (state: TelemetryUptimeSegment['state']) =>
    state === 'online'
      ? '#22c55e'
      : state === 'offline'
        ? 'rgba(30, 41, 59, 0.92)'
        : 'rgba(148, 163, 184, 0.16)';

  return (
    <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', padding: '1rem 1.25rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '0.96rem', fontWeight: 700, color: 'var(--text-main)' }}>
            Endpoint Availability / Uptime
          </span>
          {uptimePct != null && (
            <span
              className={`status-pill ${uptimePct >= 99 ? 'status-online' : uptimePct >= 90 ? 'status-reboot' : 'status-critical'}`}
              style={{ fontSize: '0.7rem' }}
            >
              {uptimePct.toFixed(uptimePct >= 99.9 ? 2 : 1)}% online
            </span>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.9rem', fontSize: '0.72rem', color: 'var(--text-dim)' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
            <span style={{ width: '10px', height: '10px', borderRadius: '2px', background: '#22c55e', display: 'inline-block' }} />
            Online
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
            <span style={{ width: '10px', height: '10px', borderRadius: '2px', background: 'rgba(30, 41, 59, 0.92)', border: '1px solid rgba(148,163,184,0.28)', display: 'inline-block' }} />
            Offline
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
            <span style={{ width: '10px', height: '10px', borderRadius: '2px', background: 'rgba(148, 163, 184, 0.16)', display: 'inline-block' }} />
            No Data
          </span>
        </div>
      </div>

      <div style={{ position: 'relative' }}>
        <div
          style={{
            display: 'flex',
            width: '100%',
            height: '28px',
            borderRadius: '6px',
            overflow: 'hidden',
            border: '1px solid var(--border-glass)',
            background: 'rgba(148, 163, 184, 0.08)'
          }}
          onMouseLeave={() => setHoveredIdx(null)}
        >
          {segments.length === 0 ? (
            <div style={{ width: '100%', height: '100%', background: 'rgba(148, 163, 184, 0.12)' }} />
          ) : (
            segments.map((seg, idx) => {
              const pct = Math.max(0.2, (seg.durationMs / totalMs) * 100);
              const isHov = hoveredIdx === idx;
              return (
                <div
                  key={`${seg.state}-${seg.start}-${idx}`}
                  style={{
                    width: `${pct}%`,
                    height: '100%',
                    background: colorForState(seg.state),
                    opacity: hoveredIdx !== null && !isHov ? 0.6 : 1,
                    transition: 'opacity 0.12s ease',
                    cursor: 'crosshair',
                    boxShadow: isHov ? 'inset 0 0 0 1px rgba(255,255,255,0.45)' : undefined
                  }}
                  onMouseEnter={() => setHoveredIdx(idx)}
                />
              );
            })
          )}
        </div>

        {hovered && (
          <div
            style={{
              marginTop: '0.4rem',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: '0.5rem',
              fontSize: '0.73rem',
              padding: '0.35rem 0.65rem',
              borderRadius: '6px',
              background: 'var(--surface-elevated)',
              border: '1px solid var(--border-glass)'
            }}
          >
            <span style={{ fontWeight: 700, color: hovered.state === 'online' ? '#4ade80' : hovered.state === 'offline' ? '#94a3b8' : 'var(--text-dim)' }}>
              {labelForState(hovered.state)} • {formatDurationMs(hovered.actualDurationMs ?? hovered.durationMs)}
            </span>
            <span style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: '0.7rem' }}>
              {(() => {
                const effStart = hovered.actualStart || hovered.start;
                const effEnd = hovered.actualEnd || hovered.end;
                const sDate = parseTelemetryDate(effStart);
                const eDate = parseTelemetryDate(effEnd);
                const startedBefore = Boolean(sDate && startMs > 0 && sDate.getTime() < startMs - 1000);
                return `${sDate ? sDate.toLocaleString() : effStart}${startedBefore ? ' (before view)' : ''} → ${
                  eDate ? eDate.toLocaleString() : effEnd
                }`;
              })()}
            </span>
          </div>
        )}

        {windowStart && windowEnd && (
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '0.28rem' }}>
            <span>{formatAxisTime(windowStart, range, totalMs, crossDay)}</span>
            <span>{formatAxisTime(new Date(startMs + totalMs / 2).toISOString(), range, totalMs, crossDay)}</span>
            <span>{formatAxisTime(windowEnd, range, totalMs, crossDay)}</span>
          </div>
        )}
      </div>
    </div>
  );
};

