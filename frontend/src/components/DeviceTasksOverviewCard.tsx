import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronRight,
  ExternalLink,
  ListChecks,
  RefreshCw,
  XCircle
} from 'lucide-react';
import {
  cancelDeviceTask,
  fetchTaskActivity,
  type TaskActivityItem,
  type TaskActivitySummary
} from '../services/api.js';
import {
  formatTaskTimestamp,
  getTaskKindMeta,
  renderTaskSeverityPill,
  renderTaskStatusPill
} from '../utils/taskActivityMeta.js';
import { TaskDetailModal } from './TaskDetailModal.js';

interface DeviceTasksOverviewCardProps {
  deviceId: string;
  hostname: string;
  onOpenFullTaskLog?: () => void;
}

type StatusFilterKey = 'all' | 'scheduled' | 'pending' | 'running' | 'complete';
type CategoryFilterKey = 'all' | 'updates' | 'patches' | 'scripts' | 'backups' | 'compliance' | 'remote';

const CATEGORY_CHIPS: ReadonlyArray<{ id: CategoryFilterKey; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'updates', label: 'Updates & Reboot' },
  { id: 'patches', label: 'Patches & Software' },
  { id: 'scripts', label: 'Scripts' },
  { id: 'backups', label: 'Backups' },
  { id: 'compliance', label: 'Compliance' },
  { id: 'remote', label: 'Remote' }
];

const GROUP_META: ReadonlyArray<{
  key: Exclude<StatusFilterKey, 'all'>;
  label: string;
  color: string;
}> = [
  { key: 'scheduled', label: 'Scheduled', color: '#a78bfa' },
  { key: 'pending', label: 'Pending', color: '#fbbf24' },
  { key: 'running', label: 'Running', color: '#38bdf8' },
  { key: 'complete', label: 'Complete', color: '#34d399' }
];

function getBucketForStatus(status: TaskActivityItem['status']): Exclude<StatusFilterKey, 'all'> {
  if (status === 'scheduled') return 'scheduled';
  if (status === 'pending') return 'pending';
  if (status === 'running') return 'running';
  return 'complete';
}

export const DeviceTasksOverviewCard: React.FC<DeviceTasksOverviewCardProps> = ({
  deviceId,
  hostname,
  onOpenFullTaskLog
}) => {
  const [items, setItems] = useState<TaskActivityItem[]>([]);
  const [summary, setSummary] = useState<TaskActivitySummary>({
    total: 0,
    scheduled: 0,
    pending: 0,
    running: 0,
    completed: 0,
    failed: 0,
    byCategory: { scripts: 0, updates: 0, patches: 0, backups: 0, compliance: 0, remote: 0 }
  });
  const [statusFilter, setStatusFilter] = useState<StatusFilterKey>('all');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilterKey>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedTask, setSelectedTask] = useState<TaskActivityItem | null>(null);

  const loadTasks = useCallback(
    async (silent = false) => {
      if (!silent) {
        setLoading(true);
        setError(null);
      }
      try {
        const res = await fetchTaskActivity({ deviceId, limit: 120 });
        setItems(res.items || []);
        if (res.summary) setSummary(res.summary);
        if (!silent) setError(null);
      } catch (err) {
        if (!silent) {
          setError(err instanceof Error ? err.message : 'Failed to load device tasks.');
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [deviceId]
  );

  useEffect(() => {
    let active = true;
    const init = async () => {
      try {
        const res = await fetchTaskActivity({ deviceId, limit: 120 });
        if (!active) return;
        setItems(res.items || []);
        if (res.summary) setSummary(res.summary);
        setError(null);
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Failed to load device tasks.');
      } finally {
        if (active) setLoading(false);
      }
    };
    void init();

    const timer = window.setInterval(() => {
      void fetchTaskActivity({ deviceId, limit: 120 })
        .then((res) => {
          if (!active) return;
          setItems(res.items || []);
          if (res.summary) setSummary(res.summary);
        })
        .catch(() => {
          // Silent background refresh failure
        });
    }, 15000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [deviceId]);

  const filteredItems = useMemo(() => {
    return items.filter((item) => {
      const bucket = getBucketForStatus(item.status);
      if (statusFilter !== 'all' && bucket !== statusFilter) return false;
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      return true;
    });
  }, [items, statusFilter, categoryFilter]);

  const groupedItems = useMemo(() => {
    const groups: Record<Exclude<StatusFilterKey, 'all'>, TaskActivityItem[]> = {
      scheduled: [],
      pending: [],
      running: [],
      complete: []
    };
    for (const item of filteredItems) {
      groups[getBucketForStatus(item.status)].push(item);
    }
    return groups;
  }, [filteredItems]);

  const scheduledCount = summary.scheduled ?? groupedItems.scheduled.length;
  const completeTotal = summary.completed + summary.failed;

  const statusButtons: ReadonlyArray<{
    key: Exclude<StatusFilterKey, 'all'>;
    label: string;
    count: number;
    failedSub?: number;
    color: string;
    activeBg: string;
  }> = [
    {
      key: 'scheduled',
      label: 'Scheduled',
      count: scheduledCount,
      color: '#a78bfa',
      activeBg: 'rgba(139, 92, 246, 0.16)'
    },
    {
      key: 'pending',
      label: 'Pending',
      count: summary.pending,
      color: '#fbbf24',
      activeBg: 'rgba(245, 158, 11, 0.16)'
    },
    {
      key: 'running',
      label: 'Running',
      count: summary.running,
      color: '#38bdf8',
      activeBg: 'rgba(56, 189, 248, 0.16)'
    },
    {
      key: 'complete',
      label: 'Complete',
      count: completeTotal,
      failedSub: summary.failed,
      color: '#34d399',
      activeBg: 'rgba(16, 185, 129, 0.16)'
    }
  ];

  const renderTaskRow = (item: TaskActivityItem) => {
    const { Icon, label, palette } = getTaskKindMeta(item);
    return (
      <div
        key={item.id}
        role="button"
        tabIndex={0}
        onClick={() => setSelectedTask(item)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setSelectedTask(item);
          }
        }}
        title="Click to view full task details & logs"
        style={{
          flexShrink: 0,
          borderRadius: '8px',
          cursor: 'pointer',
          background: 'var(--surface-panel-muted)',
          border: `1px solid ${
            item.status === 'failed' || item.severity === 'critical'
              ? 'rgba(239, 68, 68, 0.34)'
              : item.severity === 'high'
                ? 'rgba(249, 115, 22, 0.3)'
                : item.severity === 'warning' && item.status === 'pending'
                  ? 'rgba(245, 158, 11, 0.3)'
                  : 'var(--glass-border)'
          }`,
          overflow: 'hidden',
          transition: 'border-color 0.15s ease, background 0.15s ease'
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.7rem',
            padding: '0.55rem 0.75rem',
            flexWrap: 'wrap'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', minWidth: 0, flex: '1 1 240px' }}>
            <div
              title={label}
              style={{
                width: '32px',
                height: '32px',
                minWidth: '32px',
                borderRadius: '8px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                background: palette.bg,
                border: `1px solid ${palette.border}`,
                color: palette.color
              }}
            >
              <Icon size={16} />
            </div>
            <div style={{ minWidth: 0, flex: 1 }}>
              <div
                style={{
                  fontSize: '0.82rem',
                  fontWeight: 600,
                  color: 'var(--text-main)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap'
                }}
                title={item.action}
              >
                {item.action}
              </div>
              <div style={{ fontSize: '0.71rem', color: 'var(--text-dim)', display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                <span>{label}</span>
                {item.triggeredBy && <span>• {item.triggeredBy}</span>}
                <span>• {formatTaskTimestamp(item.createdAt)}</span>
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexShrink: 0 }}>
            {renderTaskSeverityPill(item.severity, item.status)}
            {renderTaskStatusPill(item.status)}
            {item.source === 'agent_task' && item.deviceId && (item.status === 'pending' || item.status === 'running') && (
              <button
                type="button"
                className="btn-glass btn-icon"
                title="Cancel queued task"
                style={{ width: '24px', height: '24px', padding: 0, color: '#f87171' }}
                onClick={(e) => {
                  e.stopPropagation();
                  void cancelDeviceTask(item.deviceId!, item.id).then((res) => {
                    if (res.success) {
                      setItems((prev) =>
                        prev.map((it) =>
                          it.id === item.id ? { ...it, status: 'failed', rawStatus: 'cancelled' } : it
                        )
                      );
                    }
                  });
                }}
              >
                <XCircle size={13} />
              </button>
            )}
            <ChevronRight size={14} color="var(--text-dim)" />
          </div>
        </div>
      </div>
    );
  };

  return (
    <div
      className="glass-card"
      id="device-tasks-overview-card"
      style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}
    >
      {/* Header */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '0.65rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <ListChecks size={19} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>
              Device Tasks &amp; Activity ({summary.total})
            </h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
              Scheduled, pending, running, and completed/failed tasks for {hostname}
            </span>
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem' }}
            disabled={loading}
            onClick={() => void loadTasks(false)}
          >
            <RefreshCw size={13} className={loading ? 'spin' : ''} />
            <span>Refresh</span>
          </button>
          {onOpenFullTaskLog && (
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem' }}
              onClick={onOpenFullTaskLog}
            >
              <ExternalLink size={13} />
              <span>Full Task Log</span>
            </button>
          )}
        </div>
      </div>

      {/* Status filter pills */}
      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
        {statusButtons.map((sb) => {
          const isActive = statusFilter === sb.key;
          return (
            <button
              key={sb.key}
              type="button"
              onClick={() => setStatusFilter((prev) => (prev === sb.key ? 'all' : sb.key))}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.45rem',
                padding: '0.32rem 0.72rem',
                borderRadius: '999px',
                cursor: 'pointer',
                fontSize: '0.76rem',
                fontWeight: 600,
                color: isActive ? sb.color : 'var(--text-main)',
                background: isActive ? sb.activeBg : 'var(--surface-panel-muted)',
                border: `1px solid ${isActive ? sb.color : 'var(--glass-border)'}`,
                transition: 'all 0.15s ease'
              }}
            >
              <span
                style={{
                  width: '7px',
                  height: '7px',
                  borderRadius: '50%',
                  background: sb.color,
                  display: 'inline-block'
                }}
              />
              <span>{sb.label}</span>
              <span
                style={{
                  fontFamily: 'var(--font-mono)',
                  color: sb.count > 0 || isActive ? sb.color : 'var(--text-dim)'
                }}
              >
                {sb.count}
              </span>
              {sb.failedSub ? (
                <span style={{ fontSize: '0.68rem', color: '#f87171', fontFamily: 'var(--font-mono)' }}>
                  ({sb.failedSub} failed)
                </span>
              ) : null}
            </button>
          );
        })}
        {statusFilter !== 'all' && (
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
            onClick={() => setStatusFilter('all')}
          >
            Show All
          </button>
        )}
      </div>

      {/* Compact category filter chips */}
      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
        {CATEGORY_CHIPS.map((chip) => {
          const count = chip.id === 'all' ? summary.total : summary.byCategory[chip.id] || 0;
          const active = categoryFilter === chip.id;
          return (
            <button
              key={chip.id}
              type="button"
              className={`btn-glass ${active ? 'btn-primary' : ''}`}
              style={{ fontSize: '0.71rem', padding: '0.2rem 0.55rem' }}
              onClick={() => setCategoryFilter(chip.id)}
            >
              {chip.label} ({count})
            </button>
          );
        })}
      </div>

      {error && (
        <div
          style={{
            padding: '0.55rem 0.8rem',
            borderRadius: '8px',
            background: 'rgba(239, 68, 68, 0.12)',
            border: '1px solid rgba(239, 68, 68, 0.35)',
            color: 'var(--accent-danger)',
            fontSize: '0.78rem'
          }}
        >
          {error}
        </div>
      )}

      {/* Scrollable grouped task sections (flexShrink: 0 prevents row crushing) */}
      <div
        style={{
          display: 'block',
          maxHeight: '380px',
          overflowY: 'auto',
          paddingRight: '0.25rem'
        }}
      >
        {loading && items.length === 0 ? (
          <div style={{ padding: '1rem', fontSize: '0.8rem', color: 'var(--text-muted)', textAlign: 'center' }}>
            Loading device tasks...
          </div>
        ) : filteredItems.length === 0 ? (
          <div
            style={{
              padding: '0.85rem 1rem',
              borderRadius: '8px',
              background: 'var(--surface-panel-muted)',
              border: '1px solid var(--glass-border)',
              fontSize: '0.8rem',
              color: 'var(--text-muted)',
              textAlign: 'center'
            }}
          >
            No {statusFilter !== 'all' ? `${statusFilter} ` : ''}tasks match the current filters for this device.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            {GROUP_META.map((group) => {
              const rows = groupedItems[group.key];
              if (rows.length === 0) return null;
              const failedInGroup =
                group.key === 'complete' ? rows.filter((r) => r.status === 'failed').length : 0;
              return (
                <div
                  key={group.key}
                  style={{
                    flexShrink: 0,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.45rem'
                  }}
                >
                  <div
                    style={{
                      flexShrink: 0,
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.45rem',
                      fontSize: '0.72rem',
                      fontWeight: 700,
                      textTransform: 'uppercase',
                      letterSpacing: '0.05em',
                      color: group.color,
                      paddingBottom: '0.2rem',
                      borderBottom: '1px solid var(--glass-border)'
                    }}
                  >
                    <span
                      style={{
                        width: '6px',
                        height: '6px',
                        borderRadius: '50%',
                        background: group.color,
                        display: 'inline-block'
                      }}
                    />
                    <span>{group.label}</span>
                    <span style={{ color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                      ({rows.length}
                      {failedInGroup > 0 ? ` · ${failedInGroup} failed` : ''})
                    </span>
                  </div>
                  {rows.map(renderTaskRow)}
                </div>
              );
            })}
          </div>
        )}
      </div>
      <TaskDetailModal
        task={selectedTask}
        onClose={() => setSelectedTask(null)}
        onTaskUpdated={(updated) => {
          setItems((prev) => prev.map((it) => (it.id === updated.id ? updated : it)));
        }}
      />
    </div>
  );
};
