import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  Clock,
  Copy,
  RefreshCw,
  Terminal,
  X
} from 'lucide-react';
import { cancelDeviceTask, fetchTaskActivity, type TaskActivityItem } from '../services/api.js';
import {
  formatTaskTimestamp,
  getTaskKindMeta,
  renderTaskSeverityPill,
  renderTaskStatusPill
} from '../utils/taskActivityMeta.js';

interface TaskDetailModalProps {
  task: TaskActivityItem | null;
  onClose: () => void;
  onSelectDevice?: (deviceId: string) => void;
  onTaskUpdated?: (updated: TaskActivityItem) => void;
}

const SOURCE_FALLBACK_LABELS: Record<TaskActivityItem['source'], string> = {
  agent_task: 'Agent Task Queue',
  script_execution: 'Script Execution',
  backup_job: 'Backup Job',
  cis_scan: 'CIS Compliance Scan',
  system_update: 'Server / System Update',
  software_deployment: 'Software Deployment',
  remediation: 'Self-Healing Watchdog',
  patch: 'OS Patch Management',
  device_condition: 'Endpoint Condition',
  scheduled_automation: 'Scheduled Automation'
};

function parseIsoMs(raw?: string | null): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)
    ? `${trimmed.replace(' ', 'T')}Z`
    : trimmed;
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : null;
}

function formatDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const totalSec = Math.floor(ms / 1000);
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  if (totalSec < 10) return `${(ms / 1000).toFixed(1)}s`;
  return `${totalSec}s`;
}

export const TaskDetailModal: React.FC<TaskDetailModalProps> = ({
  task,
  onClose,
  onSelectDevice,
  onTaskUpdated
}) => {
  const [polledTask, setPolledTask] = useState<TaskActivityItem | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [copiedTaskId, setCopiedTaskId] = useState<string | null>(null);
  const [nowTick, setNowTick] = useState<number>(() => Date.now());

  const liveTask = task ? (polledTask && polledTask.id === task.id ? polledTask : task) : null;
  const copied = Boolean(liveTask && copiedTaskId === liveTask.id);

  const pollLatest = useCallback(
    async (manual = false) => {
      if (!task) return;
      if (manual) setRefreshing(true);
      try {
        const res = await fetchTaskActivity({
          id: task.id,
          deviceId: task.deviceId || undefined,
          limit: 5
        });
        const found = res.items?.find((it) => it.id === task.id);
        if (found) {
          setPolledTask(found);
          onTaskUpdated?.(found);
        }
      } catch {
        // Ignore transient poll errors while modal is open
      } finally {
        if (manual) setRefreshing(false);
      }
    },
    [task, onTaskUpdated]
  );

  // Live poll output & status while task is pending or running
  const isLiveStatus = liveTask?.status === 'running' || liveTask?.status === 'pending';
  useEffect(() => {
    if (!task || !isLiveStatus) return;
    const pollTimer = window.setInterval(() => {
      void pollLatest(false);
    }, 2500);
    return () => window.clearInterval(pollTimer);
  }, [task, isLiveStatus, pollLatest]);

  // 1-second elapsed timer for running tasks
  useEffect(() => {
    if (!task || liveTask?.status !== 'running') return;
    const tickTimer = window.setInterval(() => {
      setNowTick(Date.now());
    }, 1000);
    return () => window.clearInterval(tickTimer);
  }, [task, liveTask?.status]);

  // Escape key dismissal
  useEffect(() => {
    if (!task) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [task, onClose]);

  const displayDuration = useMemo(() => {
    if (!liveTask) return '—';
    if (liveTask.status === 'running') {
      const startMs = parseIsoMs(liveTask.startedAt || liveTask.createdAt);
      if (startMs !== null && nowTick >= startMs) {
        return `${formatDurationMs(nowTick - startMs)} (running)`;
      }
      return 'Running…';
    }
    if (typeof liveTask.durationMs === 'number' && liveTask.durationMs >= 0) {
      return formatDurationMs(liveTask.durationMs);
    }
    const startMs = parseIsoMs(liveTask.startedAt || liveTask.createdAt);
    const endMs = parseIsoMs(liveTask.completedAt);
    if (startMs !== null && endMs !== null && endMs >= startMs) {
      return formatDurationMs(endMs - startMs);
    }
    return '—';
  }, [liveTask, nowTick]);

  if (!task || !liveTask) return null;

  const { Icon, label, palette } = getTaskKindMeta(liveTask);
  const sourceLabel = liveTask.sourceLabel || SOURCE_FALLBACK_LABELS[liveTask.source] || liveTask.source;
  const hasOutput = Boolean(liveTask.output && liveTask.output.trim());

  const handleCopyOutput = async () => {
    if (!hasOutput) return;
    try {
      await navigator.clipboard.writeText(liveTask.output);
      const id = liveTask.id;
      setCopiedTaskId(id);
      window.setTimeout(() => setCopiedTaskId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Task details: ${liveTask.action}`}
      onClick={onClose}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 1200,
        background: 'rgba(2, 6, 23, 0.72)',
        backdropFilter: 'blur(6px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '1rem'
      }}
    >
      <div
        className="glass-card"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: '100%',
          maxWidth: '720px',
          maxHeight: '88vh',
          display: 'flex',
          flexDirection: 'column',
          gap: '1rem',
          padding: '1.25rem',
          overflow: 'hidden',
          border: '1px solid var(--glass-border-highlight)',
          boxShadow: '0 24px 64px rgba(0, 0, 0, 0.55)'
        }}
      >
        {/* Header */}
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            gap: '0.85rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.75rem', minWidth: 0, flex: 1 }}>
            <div
              title={label}
              style={{
                width: '40px',
                height: '40px',
                minWidth: '40px',
                borderRadius: '10px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                background: palette.bg,
                border: `1px solid ${palette.border}`,
                color: palette.color
              }}
            >
              <Icon size={20} />
            </div>
            <div style={{ minWidth: 0, flex: 1 }}>
              <h3
                style={{
                  margin: 0,
                  fontSize: '1.08rem',
                  fontWeight: 700,
                  color: 'var(--text-main)',
                  wordBreak: 'break-word'
                }}
              >
                {liveTask.action}
              </h3>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.45rem',
                  flexWrap: 'wrap',
                  marginTop: '0.35rem'
                }}
              >
                {renderTaskStatusPill(liveTask.status)}
                {renderTaskSeverityPill(liveTask.severity, liveTask.status)}
                <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>{label}</span>
              </div>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close task details"
            className="btn-glass btn-icon"
            onClick={onClose}
            style={{ width: '32px', height: '32px', padding: 0, flexShrink: 0 }}
          >
            <X size={16} />
          </button>
        </div>

        {/* Scrollable body */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', overflowY: 'auto', paddingRight: '0.15rem' }}>
          {/* Metadata grid */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
              gap: '0.65rem',
              padding: '0.85rem',
              borderRadius: '10px',
              background: 'var(--surface-panel-muted)',
              border: '1px solid var(--glass-border)'
            }}
          >
            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Source
              </div>
              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-main)', marginTop: '0.15rem' }}>
                {sourceLabel}
              </div>
              {liveTask.taskType && (
                <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                  {liveTask.taskType}
                </div>
              )}
            </div>

            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Triggered By
              </div>
              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-main)', marginTop: '0.15rem' }}>
                {liveTask.triggeredBy || '—'}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Endpoint / Client
              </div>
              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-main)', marginTop: '0.15rem' }}>
                {liveTask.deviceId && onSelectDevice ? (
                  <button
                    type="button"
                    className="hover-underline"
                    onClick={() => {
                      onSelectDevice(liveTask.deviceId!);
                      onClose();
                    }}
                    style={{ background: 'none', border: 'none', color: 'var(--primary)', cursor: 'pointer', padding: 0, font: 'inherit' }}
                  >
                    {liveTask.hostname || liveTask.deviceId}
                  </button>
                ) : (
                  <span>{liveTask.hostname || '—'}</span>
                )}
              </div>
              {liveTask.tenantName && (
                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{liveTask.tenantName}</div>
              )}
            </div>

            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Run Duration
              </div>
              <div
                style={{
                  fontSize: '0.8rem',
                  fontWeight: 600,
                  color: liveTask.status === 'running' ? '#38bdf8' : 'var(--text-main)',
                  marginTop: '0.15rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.3rem',
                  fontFamily: 'var(--font-mono)'
                }}
              >
                <Clock size={12} />
                <span>{displayDuration}</span>
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                {liveTask.status === 'scheduled' ? 'Next Run / Created' : 'Queued / Created'}
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-main)', marginTop: '0.15rem' }}>
                {formatTaskTimestamp(liveTask.createdAt)}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Started
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-main)', marginTop: '0.15rem' }}>
                {liveTask.startedAt ? formatTaskTimestamp(liveTask.startedAt) : '—'}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Completed
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-main)', marginTop: '0.15rem' }}>
                {liveTask.completedAt ? formatTaskTimestamp(liveTask.completedAt) : '—'}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Raw Status / Exit Code
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-main)', marginTop: '0.15rem', fontFamily: 'var(--font-mono)' }}>
                {liveTask.rawStatus}
                {liveTask.exitCode !== null && liveTask.exitCode !== undefined ? (
                  <span
                    style={{
                      marginLeft: '0.45rem',
                      padding: '0.06rem 0.35rem',
                      borderRadius: '4px',
                      fontSize: '0.7rem',
                      background: liveTask.exitCode === 0 ? 'rgba(16,185,129,0.16)' : 'rgba(239,68,68,0.18)',
                      color: liveTask.exitCode === 0 ? '#34d399' : '#f87171',
                      border: `1px solid ${liveTask.exitCode === 0 ? 'rgba(16,185,129,0.35)' : 'rgba(239,68,68,0.4)'}`
                    }}
                  >
                    exit {liveTask.exitCode}
                  </span>
                ) : null}
              </div>
            </div>

            {liveTask.schedule && (
              <div style={{ gridColumn: '1 / -1' }}>
                <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                  Schedule
                </div>
                <div style={{ fontSize: '0.78rem', color: '#a78bfa', fontFamily: 'var(--font-mono)', marginTop: '0.15rem' }}>
                  {liveTask.schedule}
                </div>
              </div>
            )}
          </div>

          {/* Output & Logs */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-main)' }}>
                <Terminal size={14} color="var(--primary)" />
                <span>Log &amp; Output</span>
                {isLiveStatus && (
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.3rem',
                      fontSize: '0.68rem',
                      fontWeight: 600,
                      padding: '0.1rem 0.45rem',
                      borderRadius: '999px',
                      background: 'rgba(56, 189, 248, 0.14)',
                      border: '1px solid rgba(56, 189, 248, 0.35)',
                      color: '#38bdf8'
                    }}
                  >
                    <span
                      style={{
                        width: '6px',
                        height: '6px',
                        borderRadius: '50%',
                        background: '#38bdf8',
                        display: 'inline-block'
                      }}
                    />
                    Live Output
                  </span>
                )}
              </div>
              <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.72rem', padding: '0.24rem 0.55rem' }}
                  disabled={refreshing}
                  onClick={() => void pollLatest(true)}
                >
                  <RefreshCw size={12} className={refreshing ? 'spin' : ''} />
                  <span>Refresh</span>
                </button>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.72rem', padding: '0.24rem 0.55rem' }}
                  disabled={!hasOutput}
                  onClick={() => void handleCopyOutput()}
                >
                  {copied ? <Check size={12} color="#34d399" /> : <Copy size={12} />}
                  <span>{copied ? 'Copied' : 'Copy Output'}</span>
                </button>
              </div>
            </div>

            <div
              style={{
                borderRadius: '8px',
                background: 'rgba(2, 6, 23, 0.72)',
                border: '1px solid var(--glass-border)',
                padding: '0.75rem 0.85rem'
              }}
            >
              {hasOutput ? (
                <pre
                  style={{
                    margin: 0,
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-word',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.74rem',
                    lineHeight: 1.5,
                    maxHeight: '340px',
                    overflowY: 'auto',
                    color: 'var(--text-main)'
                  }}
                >
                  {liveTask.output}
                </pre>
              ) : (
                <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)', fontStyle: 'italic' }}>
                  {isLiveStatus
                    ? 'Waiting for output from endpoint…'
                    : 'No output was recorded for this action.'}
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Footer */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', borderTop: '1px solid var(--glass-border)', paddingTop: '0.75rem', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
            ID: {liveTask.id}
          </span>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
            {liveTask.source === 'agent_task' && liveTask.deviceId && (liveTask.status === 'pending' || liveTask.status === 'running') && (
              <button
                type="button"
                className="btn-glass btn-danger"
                style={{ fontSize: '0.76rem', padding: '0.32rem 0.75rem' }}
                disabled={cancelling}
                onClick={async () => {
                  if (!liveTask.deviceId || cancelling) return;
                  setCancelling(true);
                  try {
                    const res = await cancelDeviceTask(liveTask.deviceId, liveTask.id);
                    if (res.success) {
                      const updated: TaskActivityItem = {
                        ...liveTask,
                        status: 'failed',
                        rawStatus: 'cancelled',
                        output: liveTask.output || 'Cancelled by technician.'
                      };
                      setPolledTask(updated);
                      onTaskUpdated?.(updated);
                    }
                  } finally {
                    setCancelling(false);
                  }
                }}
              >
                {cancelling ? 'Cancelling...' : 'Cancel Pending Task'}
              </button>
            )}
            <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.78rem', padding: '0.35rem 0.9rem' }} onClick={onClose}>
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
