import React, { useState, useEffect, useCallback } from 'react';
import {
  ListChecks,
  RefreshCw,
  Search,
  ChevronRight
} from 'lucide-react';
import {
  fetchTaskActivity,
  type TaskActivityItem,
  type TaskActivitySummary
} from '../services/api.js';
import { usePersistedTab } from '../utils/uiPersistence.js';
import {
  formatTaskTimestamp,
  getTaskKindMeta,
  renderTaskSeverityPill,
  renderTaskStatusPill
} from '../utils/taskActivityMeta.js';
import { TaskDetailModal } from '../components/TaskDetailModal.js';

const TASK_CATEGORIES = ['all', 'scripts', 'updates', 'patches', 'backups', 'compliance', 'remote'] as const;
const TASK_STATUSES = ['all', 'scheduled', 'pending', 'running', 'completed', 'failed'] as const;

interface TaskActivityViewProps {
  selectedTenantId?: string;
  initialSearch?: string;
  onSelectDevice?: (deviceId: string) => void;
}

const CATEGORY_TABS: Array<{
  id: 'all' | 'scripts' | 'updates' | 'patches' | 'backups' | 'compliance' | 'remote';
  label: string;
}> = [
  { id: 'all', label: 'All' },
  { id: 'scripts', label: 'Scripts & Schedules' },
  { id: 'updates', label: 'Agent & Server Updates' },
  { id: 'patches', label: 'Patches & Software' },
  { id: 'backups', label: 'Backups' },
  { id: 'compliance', label: 'Compliance' },
  { id: 'remote', label: 'System & Remote' }
];

const CATEGORY_LABELS: Record<string, string> = {
  scripts: 'Scripts',
  updates: 'Updates',
  patches: 'Patches',
  backups: 'Backups',
  compliance: 'Compliance',
  remote: 'System / Remote'
};

export const TaskActivityView: React.FC<TaskActivityViewProps> = ({
  selectedTenantId = 'all',
  initialSearch = '',
  onSelectDevice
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
  const [category, setCategory] = usePersistedTab('tasks:category', TASK_CATEGORIES, 'all');
  const [statusFilter, setStatusFilter] = usePersistedTab('tasks:status', TASK_STATUSES, 'all');
  const [search, setSearch] = useState(initialSearch);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(false);
  const [selectedTask, setSelectedTask] = useState<TaskActivityItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadActivity = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchTaskActivity({
        category,
        status: statusFilter,
        tenantId: selectedTenantId,
        search: search.trim() || undefined,
        limit: 200
      });
      setItems(res.items || []);
      if (res.summary) setSummary(res.summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load task activity.');
    } finally {
      setLoading(false);
    }
  }, [category, statusFilter, selectedTenantId, search]);

  useEffect(() => {
    const id = window.setTimeout(() => {
      void loadActivity();
    }, 0);
    return () => window.clearTimeout(id);
  }, [loadActivity]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadActivity();
    }, 10000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadActivity]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }} id="task-activity-view">
      <div className="glass-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700, margin: 0, display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <ListChecks size={23} color="var(--primary)" />
            <span>Task &amp; Activity Log</span>
          </h2>
          <span style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
            Unified history of pending, running, completed, and failed scripts, updates, patches, backups, compliance scans, and system tasks.
          </span>
        </div>
        <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'center' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', color: 'var(--text-muted)', cursor: 'pointer' }}>
            <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
            <span>Auto-refresh (10s)</span>
          </label>
          <button type="button" className="btn-glass btn-primary" disabled={loading} onClick={() => void loadActivity()}>
            <RefreshCw size={14} className={loading ? 'spin' : ''} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '0.85rem' }}>
        {[
          { key: 'scheduled' as const, label: 'SCHEDULED', count: summary.scheduled ?? 0, color: '#a78bfa' },
          { key: 'pending' as const, label: 'PENDING', count: summary.pending, color: 'var(--accent-warning)' },
          { key: 'running' as const, label: 'RUNNING', count: summary.running, color: 'var(--primary)' },
          { key: 'completed' as const, label: 'COMPLETED', count: summary.completed, color: 'var(--accent-success)' },
          { key: 'failed' as const, label: 'FAILED', count: summary.failed, color: 'var(--accent-danger)' }
        ].map((card) => {
          const active = statusFilter === card.key;
          return (
            <button
              key={card.key}
              type="button"
              className="glass-card"
              onClick={() => setStatusFilter(statusFilter === card.key ? 'all' : card.key)}
              style={{
                padding: '0.9rem 1rem',
                textAlign: 'left',
                cursor: 'pointer',
                border: active ? `1px solid ${card.color}` : undefined
              }}
            >
              <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', letterSpacing: '0.04em' }}>{card.label}</div>
              <div style={{ fontSize: '1.65rem', fontWeight: 700, color: card.color }}>{card.count}</div>
            </button>
          );
        })}
      </div>

      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
            {CATEGORY_TABS.map((tab) => {
              const count = tab.id === 'all' ? summary.total : summary.byCategory[tab.id] || 0;
              const active = category === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  className={`btn-glass ${active ? 'btn-primary' : ''}`}
                  style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem' }}
                  onClick={() => setCategory(tab.id)}
                >
                  {tab.label} ({count})
                </button>
              );
            })}
          </div>
          <div style={{ position: 'relative', minWidth: '220px', maxWidth: '300px', flex: '0 1 260px' }}>
            <Search size={14} style={{ position: 'absolute', left: '0.6rem', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-dim)' }} />
            <input
              type="text"
              className="glass-input"
              placeholder="Filter tasks, endpoints, output..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ paddingLeft: '1.95rem', fontSize: '0.78rem' }}
            />
          </div>
        </div>

        {error && (
          <div style={{ padding: '0.65rem 0.85rem', borderRadius: '6px', background: 'rgba(239,68,68,0.12)', border: '1px solid rgba(239,68,68,0.35)', color: 'var(--accent-danger)', fontSize: '0.8rem' }}>
            {error}
          </div>
        )}

        <div style={{ overflowX: 'auto', border: '1px solid var(--glass-border)', borderRadius: '8px' }}>
          <table className="glass-table" style={{ fontSize: '0.8rem' }}>
            <thead>
              <tr>
                <th style={{ width: '32px' }} />
                <th>Status</th>
                <th>Category</th>
                <th>Action</th>
                <th>Endpoint</th>
                <th>Client</th>
                <th>Triggered By</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '2rem' }}>
                    {loading ? 'Loading task activity...' : 'No tasks match the current filters.'}
                  </td>
                </tr>
              ) : (
                items.map((item) => {
                  const { Icon, label, palette } = getTaskKindMeta(item);
                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedTask(item)}
                      title="Click to view full task details & logs"
                      style={{ cursor: 'pointer' }}
                    >
                      <td style={{ color: 'var(--text-dim)' }}>
                        <ChevronRight size={14} />
                      </td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                          {renderTaskStatusPill(item.status)}
                          {renderTaskSeverityPill(item.severity, item.status)}
                        </div>
                      </td>
                      <td style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{CATEGORY_LABELS[item.category] || item.category}</td>
                      <td style={{ fontWeight: 500 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
                          <span
                            title={label}
                            style={{
                              width: '26px',
                              height: '26px',
                              minWidth: '26px',
                              borderRadius: '6px',
                              display: 'inline-flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              background: palette.bg,
                              border: `1px solid ${palette.border}`,
                              color: palette.color
                            }}
                          >
                            <Icon size={14} />
                          </span>
                          <span>{item.action}</span>
                        </div>
                      </td>
                      <td>
                        {item.deviceId && onSelectDevice ? (
                          <button
                            type="button"
                            className="hover-underline"
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectDevice(item.deviceId!);
                            }}
                            style={{ background: 'none', border: 'none', color: 'var(--primary)', cursor: 'pointer', padding: 0, fontSize: 'inherit' }}
                          >
                            {item.hostname || item.deviceId}
                          </button>
                        ) : (
                          <span>{item.hostname || '—'}</span>
                        )}
                      </td>
                      <td style={{ color: 'var(--text-muted)' }}>{item.tenantName || '—'}</td>
                      <td style={{ color: 'var(--text-muted)' }}>{item.triggeredBy || '—'}</td>
                      <td style={{ color: 'var(--text-dim)', whiteSpace: 'nowrap', fontSize: '0.74rem' }}>
                        {formatTaskTimestamp(item.createdAt)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
      <TaskDetailModal
        task={selectedTask}
        onClose={() => setSelectedTask(null)}
        onSelectDevice={onSelectDevice}
        onTaskUpdated={(updated) => {
          setItems((prev) => prev.map((it) => (it.id === updated.id ? updated : it)));
        }}
      />
    </div>
  );
};
