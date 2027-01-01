import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Play, Zap, Clock, Ticket, Plus, Trash2, RefreshCw, X } from 'lucide-react';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { SelfHealingMonitor, RemediationLog, ScriptItem, AuthUser } from '../types/index.js';
import {
  fetchSelfHealing,
  fetchRemediationLogs,
  createSelfHealingMonitor,
  updateSelfHealingMonitor,
  deleteSelfHealingMonitor,
  evaluateSelfHealingMonitors,
  fetchScripts,
  fetchPolicies
} from '../services/api.js';
import { canMutateFleet } from '../utils/permissions.js';

interface SelfHealingViewProps {
  selectedTenantId?: string;
  currentUser?: AuthUser | null;
}

export const SelfHealingView: React.FC<SelfHealingViewProps> = ({ currentUser }) => {
  const canMutate = canMutateFleet(currentUser);
  const [monitors, setMonitors] = useState<SelfHealingMonitor[]>([]);
  const [logs, setLogs] = useState<RemediationLog[]>([]);
  const [scripts, setScripts] = useState<ScriptItem[]>([]);
  const [maxHourlyRuns, setMaxHourlyRuns] = useState<number>(3);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [statusIsError, setStatusIsError] = useState(false);
  const [evaluating, setEvaluating] = useState(false);
  const [pendingDeleteMonitor, setPendingDeleteMonitor] = useState<SelfHealingMonitor | null>(null);
  const [deletingMonitor, setDeletingMonitor] = useState(false);
  const statusTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (statusTimerRef.current !== null) clearTimeout(statusTimerRef.current);
    };
  }, []);

  // Create Monitor Modal
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newName, setNewName] = useState('');
  const [newConditionType, setNewConditionType] = useState('Service Stopped');
  const [newConditionValue, setNewConditionValue] = useState('Spooler (Print Spooler)');
  const [newScriptId, setNewScriptId] = useState('');
  const [newCooldown, setNewCooldown] = useState(15);

  const effectiveScriptId = scripts.some((s) => s.id === newScriptId) ? newScriptId : scripts[0]?.id || '';

  const loadAll = useCallback(async () => {
    try {
      const [mList, lList, sList, pols] = await Promise.all([
        fetchSelfHealing(),
        fetchRemediationLogs(),
        fetchScripts(),
        fetchPolicies()
      ]);
      if (!mountedRef.current) return;
      setMonitors(mList);
      setLogs(lList);
      setScripts(sList);
      const globalPol = pols.find((p) => p.tier === 'global');
      if (globalPol?.self_healing_max_hourly_runs != null) {
        setMaxHourlyRuns(Number(globalPol.self_healing_max_hourly_runs) || 3);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        setStatusIsError(true);
        setStatusMessage(
          `Failed to load self-healing data: ${err instanceof Error ? err.message : 'Request failed'}`
        );
      }
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAll();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadAll]);

  const scheduleStatusClear = useCallback(() => {
    if (statusTimerRef.current !== null) clearTimeout(statusTimerRef.current);
    statusTimerRef.current = setTimeout(() => {
      if (mountedRef.current) {
        setStatusMessage(null);
        setStatusIsError(false);
      }
    }, 5000);
  }, []);

  const handleEvaluateNow = async () => {
    setEvaluating(true);
    setStatusIsError(false);
    setStatusMessage(null);
    try {
      const res = await evaluateSelfHealingMonitors();
      if (!mountedRef.current) return;
      setStatusIsError(false);
      setStatusMessage(
        `Evaluated ${res.evaluatedMonitors} monitors across ${res.evaluatedDevices} devices: ${res.remediationsTriggered} remediations executed.`
      );
      await loadAll();
      scheduleStatusClear();
    } catch (err: unknown) {
      if (mountedRef.current) {
        setStatusIsError(true);
        setStatusMessage(
          err instanceof Error ? err.message : 'Failed to evaluate self-healing monitors.'
        );
      }
    } finally {
      if (mountedRef.current) setEvaluating(false);
    }
  };

  const handleCreateMonitor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !effectiveScriptId) return;
    setStatusIsError(false);
    setStatusMessage(null);
    try {
      const res = (await createSelfHealingMonitor({
        name: newName.trim(),
        condition_type: newConditionType,
        condition_value: newConditionValue.trim(),
        remediation_script_id: effectiveScriptId,
        cooldown_min: newCooldown
      })) as { success?: boolean; error?: string };
      if (res?.success === false || res?.error) {
        setStatusIsError(true);
        setStatusMessage(res.error || 'Failed to create watchdog monitor.');
        return;
      }
      setStatusIsError(false);
      setStatusMessage(`Watchdog monitor "${newName.trim()}" created.`);
      await loadAll();
      setShowCreateModal(false);
      setNewName('');
      scheduleStatusClear();
    } catch (err: unknown) {
      setStatusIsError(true);
      setStatusMessage(
        err instanceof Error ? err.message : 'Failed to create watchdog monitor.'
      );
    }
  };

  const handleToggleMonitor = async (m: SelfHealingMonitor) => {
    setStatusIsError(false);
    setStatusMessage(null);
    try {
      const res = (await updateSelfHealingMonitor(m.id, { enabled: m.enabled ? 0 : 1 })) as { success?: boolean; error?: string };
      if (res?.success === false || res?.error) {
        setStatusIsError(true);
        setStatusMessage(res.error || 'Failed to toggle watchdog monitor.');
        return;
      }
      await loadAll();
    } catch (err: unknown) {
      setStatusIsError(true);
      setStatusMessage(
        err instanceof Error ? err.message : 'Failed to toggle watchdog monitor.'
      );
    }
  };

  const executeDeleteMonitor = async () => {
    if (!pendingDeleteMonitor) return;
    setDeletingMonitor(true);
    setStatusIsError(false);
    setStatusMessage(null);
    try {
      const res = (await deleteSelfHealingMonitor(pendingDeleteMonitor.id)) as { success?: boolean; error?: string };
      if (res?.success === false) {
        setStatusIsError(true);
        setStatusMessage(res.error || 'Failed to delete watchdog monitor.');
        return;
      }
      setStatusIsError(false);
      setStatusMessage('Watchdog monitor deleted.');
      await loadAll();
      scheduleStatusClear();
    } catch (err: unknown) {
      setStatusIsError(true);
      setStatusMessage(err instanceof Error ? err.message : 'Failed to delete watchdog monitor.');
    } finally {
      setDeletingMonitor(false);
      setPendingDeleteMonitor(null);
    }
  };

  const minCooldownMin =
    monitors.length > 0 ? Math.min(...monitors.map((m) => Number(m.cooldown_min) || 15)) : 15;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }} id="self-healing-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700 }}>
            Self-Healing &amp; Automation Rules
          </h2>
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Automated monitoring rules for stopped services, low disk space, and high load with repeat-trigger cooldown protection
          </span>
        </div>
        {canMutate && (
          <div style={{ display: 'flex', gap: '0.65rem' }}>
            <button className="btn-glass" onClick={handleEvaluateNow} disabled={evaluating}>
              <RefreshCw size={15} /> {evaluating ? 'Evaluating Fleet...' : 'Evaluate Fleet Now'}
            </button>
            <button className="btn-glass btn-primary" onClick={() => setShowCreateModal(true)}>
              <Plus size={15} /> New Monitor Rule
            </button>
          </div>
        )}
      </div>

      {statusMessage && (
        <div
          className="glass-card"
          style={{
            padding: '0.75rem 1.25rem',
            background: statusIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            borderColor: statusIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)',
            color: statusIsError ? 'var(--accent-danger)' : 'var(--accent-success)',
            fontSize: '0.85rem'
          }}
        >
          {statusIsError ? '⚠ ' : '✓ '}{statusMessage}
        </div>
      )}

      <div className="metrics-grid">
        <div className="glass-card">
          <div className="metric-title">ACTIVE MONITORS</div>
          <div className="metric-value" style={{ color: 'var(--primary)' }}>
            {monitors.filter((m) => m.enabled).length} / {monitors.length}
          </div>
          <div className="metric-subtext">Evaluating fleet health continuously</div>
        </div>

        <div className="glass-card">
          <div className="metric-title">RECORDED REMEDIATIONS</div>
          <div className="metric-value" style={{ color: 'var(--accent-success)' }}>{logs.length}</div>
          <div className="metric-subtext">Issues resolved automatically</div>
        </div>

        <div className="glass-card">
          <div className="metric-title">MINIMUM COOLDOWN</div>
          <div className="metric-value">{minCooldownMin}m</div>
          <div className="metric-subtext">Cooldown between automated runs</div>
        </div>

        <div className="glass-card">
          <div className="metric-title">COOLDOWN TRIGGER LIMIT</div>
          <div className="metric-value" style={{ color: '#a855f7' }}>{maxHourlyRuns}/hr</div>
          <div className="metric-subtext">Hourly limit before escalating to support ticket</div>
        </div>
      </div>

      {/* Safeguard Banner */}
      <div
        className="glass-card"
        style={{
          background: 'linear-gradient(135deg, rgba(168, 85, 247, 0.08) 0%, rgba(56, 189, 248, 0.05) 100%)',
          border: '1px solid rgba(168, 85, 247, 0.25)',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.75rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <Zap size={20} color="#a855f7" />
          <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
            Policy-Governed Automation Safeguards
          </h3>
        </div>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-dim)', margin: 0, lineHeight: 1.5 }}>
          To prevent infinite retry loops or resource exhaustion on failing endpoints, Vitrine enforces repeat-trigger cooldown limits configured per Policy tier. If an automated remediation fails or triggers more than the hourly limit, an incident ticket is created and further execution is paused.
        </p>
        <div style={{ display: 'flex', gap: '1.5rem', flexWrap: 'wrap', fontSize: '0.78rem', color: 'var(--text-main)', paddingTop: '0.35rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <Clock size={15} color="var(--primary)" />
            <span><strong>Maintenance Mode Suppression:</strong> Auto-remediations silently muted during scheduled maintenance.</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <Ticket size={15} color="var(--accent-success)" />
            <span><strong>Automated PSA Ticketing:</strong> Immediate dispatch with execution transcript upon circuit breaker trip.</span>
          </div>
        </div>
      </div>

      <div className="glass-card" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{ padding: '1rem 1.5rem', borderBottom: '1px solid var(--glass-border)' }}>
          <h3 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 600 }}>Configured Watchdog Monitors</h3>
        </div>
        <div className="table-wrapper" style={{ border: 'none', borderRadius: 0 }}>
          <table className="glass-table">
            <thead>
              <tr>
                <th>Monitor Name</th>
                <th>Trigger Condition</th>
                <th>Threshold Value</th>
                <th>Remediation Runbook</th>
                <th>Cooldown</th>
                <th>Status</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {monitors.map((m) => (
                <tr key={m.id}>
                  <td><strong>{m.name}</strong></td>
                  <td>
                    <span className="status-pill status-reboot" style={{ fontSize: '0.72rem' }}>
                      {m.condition_type}
                    </span>
                  </td>
                  <td><code>{m.condition_value}</code></td>
                  <td>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', color: 'var(--primary)', fontSize: '0.82rem' }}>
                      <Play size={12} /> {scripts.find((s) => s.id === m.remediation_script_id)?.name || m.remediation_script_id}
                    </span>
                  </td>
                  <td>{m.cooldown_min} minutes</td>
                  <td>
                    <span
                      className={`status-pill ${m.enabled ? 'status-online' : 'status-offline'}`}
                      style={{ cursor: canMutate ? 'pointer' : 'default' }}
                      onClick={canMutate ? () => handleToggleMonitor(m) : undefined}
                      title={canMutate ? 'Click to toggle monitor state' : undefined}
                    >
                      <div className="pulse-dot" /> {m.enabled ? 'Guarding' : 'Paused'}
                    </span>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    {canMutate ? (
                      <button
                        className="btn-glass btn-icon"
                        title="Delete Watchdog Monitor"
                        onClick={() => setPendingDeleteMonitor(m)}
                      >
                        <Trash2 size={14} color="var(--accent-danger)" />
                      </button>
                    ) : (
                      <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Remediation Execution Logs */}
      <div className="glass-card" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{ padding: '1rem 1.5rem', borderBottom: '1px solid var(--glass-border)' }}>
          <h3 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 600 }}>
            Live Self-Healing Remediation &amp; Circuit Breaker Log ({logs.length})
          </h3>
        </div>
        <div className="table-wrapper" style={{ border: 'none', borderRadius: 0 }}>
          <table className="glass-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Watchdog Monitor</th>
                <th>Endpoint</th>
                <th>Outcome</th>
                <th>Execution Transcript / PSA Escalation</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((log) => (
                <tr key={log.id}>
                  <td style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>{log.executed_at ? new Date(log.executed_at).toLocaleString() : 'Unknown'}</td>
                  <td><strong>{log.monitor_name}</strong></td>
                  <td><code>{log.hostname}</code></td>
                  <td>
                    <span
                      className={`status-pill ${
                        log.status === 'Remediated' || log.status === 'Success' ? 'status-online' : 'status-isolated'
                      }`}
                    >
                      {log.status}
                    </span>
                  </td>
                  <td style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                    {log.output}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div className="glass-modal" style={{ maxWidth: '480px', padding: '1.5rem' }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Create Self-Healing Watchdog</h3>
              <button className="btn-glass btn-icon" onClick={() => setShowCreateModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleCreateMonitor} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div>
                <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  Monitor Name
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  placeholder="e.g. DNS Client Service Auto-Restart"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Condition Type
                  </label>
                  <select
                    className="glass-select"
                    value={newConditionType}
                    onChange={(e) => setNewConditionType(e.target.value)}
                  >
                    <option value="Service Stopped">Service Stopped</option>
                    <option value="Disk Free Space">Disk Free Space</option>
                    <option value="CPU Load Sustained">CPU Load Sustained</option>
                    <option value="Memory Pressure">Memory Pressure</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Threshold / Service Name
                  </label>
                  <input
                    type="text"
                    required
                    className="glass-input"
                    value={newConditionValue}
                    onChange={(e) => setNewConditionValue(e.target.value)}
                  />
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 1fr', gap: '0.85rem' }}>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Remediation Runbook Script
                  </label>
                  <select
                    className="glass-select"
                    value={effectiveScriptId}
                    onChange={(e) => setNewScriptId(e.target.value)}
                  >
                    {scripts.length === 0 && <option value="">No scripts available</option>}
                    {scripts.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.language})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Cooldown (Min)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={240}
                    className="glass-input"
                    value={newCooldown}
                    onChange={(e) => setNewCooldown(Number(e.target.value))}
                  />
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-glass" onClick={() => setShowCreateModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-glass btn-primary" disabled={!effectiveScriptId}>
                  Create Watchdog
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmActionModal
        isOpen={Boolean(pendingDeleteMonitor)}
        onClose={() => {
          if (!deletingMonitor) setPendingDeleteMonitor(null);
        }}
        onConfirm={executeDeleteMonitor}
        title="Delete Self-Healing Watchdog Monitor"
        description={`Delete watchdog monitor "${pendingDeleteMonitor?.name || ''}"? Automated remediation for this condition will stop immediately.`}
        confirmLabel="Delete Monitor"
        variant="danger"
        loading={deletingMonitor}
      />
    </div>
  );
};
