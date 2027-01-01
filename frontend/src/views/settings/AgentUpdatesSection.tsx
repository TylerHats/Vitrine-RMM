import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Cpu,
  Edit3,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Trash2
} from 'lucide-react';
import type {
  AgentFleetUpdateItem,
  AgentUpdatePolicy,
  Tenant,
  UpdaterStatus
} from '../../types/index.js';
import {
  deleteAgentUpdatePolicy,
  fetchAgentFleetUpdateStatus,
  fetchAgentUpdatePolicies,
  pushAgentUpdates,
  saveAgentUpdatePolicy
} from '../../services/api.js';
import { getErrorMessage, isErrorMessage } from './helpers.js';
import type { RequestConfirmFn } from './types.js';

interface AgentUpdatesSectionProps {
  tenants: Tenant[];
  serverCompatibility?: UpdaterStatus['serverCompatibility'];
  requestConfirm: RequestConfirmFn;
  refreshNonce?: number;
}

const DAY_OPTIONS = [
  { id: 'sun', label: 'Sun' },
  { id: 'mon', label: 'Mon' },
  { id: 'tue', label: 'Tue' },
  { id: 'wed', label: 'Wed' },
  { id: 'thu', label: 'Thu' },
  { id: 'fri', label: 'Fri' },
  { id: 'sat', label: 'Sat' }
] as const;

const MODE_LABELS: Record<AgentUpdatePolicy['mode'], string> = {
  auto_immediate: 'Auto Push on Server Upgrade',
  scheduled_window: 'Scheduled Maintenance Window',
  manual_only: 'Manual Push Only',
  pinned: 'Pinned Version (Frozen)'
};

const COMPAT_BADGES: Record<
  AgentFleetUpdateItem['compatibility'],
  { label: string; bg: string; color: string; border: string }
> = {
  up_to_date: {
    label: 'Up to Date',
    bg: 'rgba(16, 185, 129, 0.14)',
    color: 'var(--accent-success)',
    border: 'rgba(16, 185, 129, 0.35)'
  },
  update_available: {
    label: 'Update Available',
    bg: 'rgba(56, 189, 248, 0.14)',
    color: 'var(--primary)',
    border: 'rgba(56, 189, 248, 0.35)'
  },
  forward_compat: {
    label: 'Forward Compat (Newer)',
    bg: 'rgba(192, 132, 252, 0.15)',
    color: 'var(--secondary)',
    border: 'rgba(192, 132, 252, 0.4)'
  },
  legacy_compat: {
    label: 'Legacy Compat',
    bg: 'rgba(245, 158, 11, 0.14)',
    color: 'var(--accent-warning)',
    border: 'rgba(245, 158, 11, 0.38)'
  },
  unsupported: {
    label: 'Unsupported (<Min)',
    bg: 'rgba(239, 68, 68, 0.14)',
    color: 'var(--accent-danger)',
    border: 'rgba(239, 68, 68, 0.38)'
  },
  unknown: {
    label: 'Unknown',
    bg: 'rgba(148, 163, 184, 0.14)',
    color: 'var(--text-muted)',
    border: 'var(--glass-border)'
  }
};

export const AgentUpdatesSection: React.FC<AgentUpdatesSectionProps> = ({
  tenants,
  serverCompatibility,
  requestConfirm,
  refreshNonce = 0
}) => {
  const [policies, setPolicies] = useState<AgentUpdatePolicy[]>([]);
  const [fleet, setFleet] = useState<AgentFleetUpdateItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [pushingScope, setPushingScope] = useState(false);
  const [pushingDeviceId, setPushingDeviceId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Policy Editor state
  const [editingPolicyId, setEditingPolicyId] = useState<string | undefined>(undefined);
  const [scopeTier, setScopeTier] = useState<AgentUpdatePolicy['scope_tier']>('global');
  const [targetId, setTargetId] = useState<string>('');
  const [mode, setMode] = useState<AgentUpdatePolicy['mode']>('scheduled_window');
  const [pinnedVersion, setPinnedVersion] = useState<string>('');
  const [updateTray, setUpdateTray] = useState<boolean>(true);
  const [autoRollback, setAutoRollback] = useState<boolean>(true);
  const [allowNewerAgents, setAllowNewerAgents] = useState<boolean>(true);
  const [windowDays, setWindowDays] = useState<string[]>(['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat']);
  const [windowStartUtc, setWindowStartUtc] = useState<string>('02:00');
  const [windowEndUtc, setWindowEndUtc] = useState<string>('05:00');

  // Fleet table filters
  const [searchQuery, setSearchQuery] = useState('');
  const [compatFilter, setCompatFilter] = useState<'all' | AgentFleetUpdateItem['compatibility']>('all');

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [polRes, fleetRes] = await Promise.all([
          fetchAgentUpdatePolicies(),
          fetchAgentFleetUpdateStatus()
        ]);
        if (!active) return;
        setPolicies(Array.isArray(polRes.policies) ? polRes.policies : []);
        setFleet(Array.isArray(fleetRes.fleet) ? fleetRes.fleet : []);
      } catch (err: unknown) {
        if (active) {
          setNotice(`Failed to load agent rollout status: ${getErrorMessage(err)}`);
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [refreshNonce]);

  const refreshData = useCallback(async () => {
    setLoading(true);
    try {
      const [polRes, fleetRes] = await Promise.all([
        fetchAgentUpdatePolicies(),
        fetchAgentFleetUpdateStatus()
      ]);
      setPolicies(Array.isArray(polRes.policies) ? polRes.policies : []);
      setFleet(Array.isArray(fleetRes.fleet) ? fleetRes.fleet : []);
    } catch (err: unknown) {
      setNotice(`Failed to refresh fleet status: ${getErrorMessage(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  const allSites = useMemo(() => {
    const out: Array<{ id: string; label: string }> = [];
    for (const t of tenants) {
      for (const s of t.sites || []) {
        out.push({ id: s.id, label: `${t.name} / ${s.name}` });
      }
    }
    return out;
  }, [tenants]);

  const handleScopeTierChange = (nextTier: AgentUpdatePolicy['scope_tier']) => {
    setEditingPolicyId(undefined);
    setScopeTier(nextTier);
    if (nextTier === 'global') {
      setTargetId('');
    } else if (nextTier === 'client') {
      setTargetId(tenants[0]?.id || '');
    } else if (nextTier === 'site') {
      setTargetId(allSites[0]?.id || '');
    } else {
      setTargetId(fleet[0]?.id || '');
    }
  };

  const handleLoadPolicyIntoEditor = (pol: AgentUpdatePolicy) => {
    setEditingPolicyId(pol.id);
    setScopeTier(pol.scope_tier);
    setTargetId(pol.target_id || '');
    setMode(pol.mode);
    setPinnedVersion(pol.pinned_version || '');
    setUpdateTray(Boolean(pol.update_tray));
    setAutoRollback(Boolean(pol.auto_rollback));
    setAllowNewerAgents(Boolean(pol.allow_newer_agents));
    setWindowDays(
      Array.isArray(pol.window_days) && pol.window_days.length > 0
        ? pol.window_days
        : ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat']
    );
    setWindowStartUtc(pol.window_start_utc || '02:00');
    setWindowEndUtc(pol.window_end_utc || '05:00');
    setNotice(null);
  };

  const toggleDay = (dayId: string) => {
    setWindowDays((prev) =>
      prev.includes(dayId)
        ? prev.length > 1
          ? prev.filter((d) => d !== dayId)
          : prev
        : [...prev, dayId]
    );
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (scopeTier !== 'global' && !targetId) {
      setNotice('Please select a target client, site, or device before saving this override rule.');
      return;
    }
    setSavingPolicy(true);
    setNotice(null);
    try {
      const res = await saveAgentUpdatePolicy({
        id: editingPolicyId,
        scope_tier: scopeTier,
        target_id: scopeTier === 'global' ? null : targetId,
        mode,
        update_tray: updateTray,
        auto_rollback: autoRollback,
        allow_newer_agents: allowNewerAgents,
        pinned_version: mode === 'pinned' ? pinnedVersion.trim() || null : null,
        window_days: windowDays,
        window_start_utc: windowStartUtc,
        window_end_utc: windowEndUtc
      });
      if (!res.success) {
        setNotice(`Failed to save policy: ${res.error || 'Unknown validation error'}`);
        return;
      }
      setEditingPolicyId(undefined);
      setNotice(`✓ Saved ${scopeTier} agent update rollout rule.`);
      await refreshData();
    } catch (err: unknown) {
      setNotice(`Failed to save policy: ${getErrorMessage(err)}`);
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleDeletePolicy = (pol: AgentUpdatePolicy) => {
    requestConfirm({
      title: `Remove ${pol.scope_tier} Rollout Override`,
      description: `Remove the agent rollout policy for "${pol.target_name || pol.target_id || pol.id}"? Devices in this scope will inherit their parent client or global rollout policy.`,
      confirmLabel: 'Remove Override',
      variant: 'danger',
      onConfirm: async () => {
        setNotice(null);
        try {
          const res = await deleteAgentUpdatePolicy(pol.id);
          if (!res.success) {
            setNotice(`Failed to remove policy: ${res.error || 'Cannot delete rule'}`);
            return;
          }
          if (editingPolicyId === pol.id) {
            setEditingPolicyId(undefined);
          }
          setNotice('✓ Removed override rule; devices now inherit parent scope.');
          await refreshData();
        } catch (err: unknown) {
          setNotice(`Failed to remove policy: ${getErrorMessage(err)}`);
        }
      }
    });
  };

  const handlePushScope = (tier: 'all' | 'client' | 'site' | 'device', tId?: string | null, force = false) => {
    const scopeDesc =
      tier === 'all'
        ? 'all eligible active endpoints across the fleet'
        : tier === 'client'
          ? `eligible endpoints in client "${tenants.find((t) => t.id === tId)?.name || tId}"`
          : tier === 'site'
            ? `eligible endpoints in site "${allSites.find((s) => s.id === tId)?.label || tId}"`
            : `device "${fleet.find((d) => d.id === tId)?.hostname || tId}"`;

    const clientName = tier === 'client' && tId ? tenants.find((t) => t.id === tId)?.name : null;
    const atRisk = fleet.filter((d) => {
      if (d.compatibility !== 'unsupported') return false;
      if (tier === 'device' && tId) return d.id === tId;
      if (tier === 'client' && clientName) return d.tenant_name === clientName;
      return true;
    });
    const compatWarning =
      atRisk.length > 0
        ? `\n\n⚠️ Compatibility warning: ${atRisk.length} active endpoint(s) are below the minimum supported agent version (or legacy protocol) and may fail OTA updates and lose connection: ${atRisk
            .slice(0, 5)
            .map((d) => `${d.hostname} (${d.agent_version || 'unknown'})`)
            .join(', ')}${atRisk.length > 5 ? ', …' : ''}.`
        : '';

    requestConfirm({
      title: force ? 'Force Push Agent & Tray OTA Update' : 'Push Agent & Tray OTA Updates',
      description: `Queue and dispatch live WSS self-update tasks to ${scopeDesc}? Endpoints keep a verified rollback copy (.ota.prev) and automatically revert if startup or handshake fails.${compatWarning}`,
      confirmLabel: force ? 'Force Push Update' : 'Push Eligible Updates',
      variant: 'warning',
      onConfirm: async () => {
        setPushingScope(true);
        setNotice(null);
        try {
          const res = (await pushAgentUpdates({
            scopeTier: tier,
            targetId: tId || null,
            force
          })) as {
            success?: boolean;
            mfaRequired?: boolean;
            approvalRequired?: boolean;
            message?: string;
            queuedCount?: number;
            liveDispatchedCount?: number;
            skippedCount?: number;
            error?: string;
          };
          if (res.approvalRequired) {
            setNotice(`⏳ ${res.message || 'Agent update push submitted for Dual-Control approval.'}`);
            return;
          }
          if (res.mfaRequired) {
            setNotice('Step-Up MFA verification is required to push agent updates. Verify your MFA code and retry.');
            return;
          }
          if (!res.success) {
            setNotice(`Agent push failed: ${res.error || 'Unknown error'}`);
            return;
          }
          setNotice(
            `✓ Agent rollout queued ${res.queuedCount} endpoint(s) (${res.liveDispatchedCount} dispatched immediately via live WSS, ${res.skippedCount} skipped by policy/compatibility).`
          );
          await refreshData();
        } catch (err: unknown) {
          setNotice(`Agent push failed: ${getErrorMessage(err)}`);
        } finally {
          setPushingScope(false);
        }
      }
    });
  };

  const handlePushSingleDevice = async (dev: AgentFleetUpdateItem, force: boolean) => {
    setPushingDeviceId(dev.id);
    setNotice(null);
    try {
      const res = (await pushAgentUpdates({
        scopeTier: 'device',
        targetId: dev.id,
        deviceIds: [dev.id],
        force
      })) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        queuedCount: number;
        liveDispatchedCount: number;
        results: Array<{ reason?: string }>;
        error?: string;
      };
      if (res.approvalRequired) {
        setNotice(`⏳ ${res.message || `Agent update push for ${dev.hostname} submitted for Dual-Control approval.`}`);
      } else if (res.mfaRequired) {
        setNotice(`Step-Up MFA verification is required to push agent updates for ${dev.hostname}.`);
      } else if (!res.success) {
        setNotice(`Push failed for ${dev.hostname}: ${res.error || 'Rejected'}`);
      } else if (res.queuedCount > 0) {
        setNotice(
          `✓ Queued OTA update for ${dev.hostname} (${res.liveDispatchedCount > 0 ? 'live WSS dispatched immediately' : 'queued for next check-in'}).`
        );
      } else {
        setNotice(`Skipped ${dev.hostname}: ${res.results[0]?.reason || 'Blocked by effective policy'}`);
      }
      await refreshData();
    } catch (err: unknown) {
      setNotice(`Push failed for ${dev.hostname}: ${getErrorMessage(err)}`);
    } finally {
      setPushingDeviceId(null);
    }
  };

  const compatSummary = useMemo(() => {
    const counts = {
      up_to_date: 0,
      update_available: 0,
      forward_compat: 0,
      legacy_compat: 0,
      unsupported: 0,
      unknown: 0
    };
    for (const d of fleet) {
      counts[d.compatibility] = (counts[d.compatibility] || 0) + 1;
    }
    return counts;
  }, [fleet]);

  const filteredFleet = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return fleet.filter((d) => {
      if (compatFilter !== 'all' && d.compatibility !== compatFilter) return false;
      if (!q) return true;
      return (
        d.hostname.toLowerCase().includes(q) ||
        d.tenant_name.toLowerCase().includes(q) ||
        (d.site_name || '').toLowerCase().includes(q) ||
        d.os_type.toLowerCase().includes(q)
      );
    });
  }, [fleet, compatFilter, searchQuery]);

  return (
    <div className="glass-card" id="agent-fleet-rollout-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <Cpu size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
              Endpoint Agent &amp; Tray Rollout Orchestration (Client / Site / Device)
            </h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.2rem 0 0 0' }}>
              Configure when and if agents update per hierarchy (Device overrides Site &gt; Client &gt; Global) with bidirectional rollback watchdogs &amp; forward/backward protocol compatibility.
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.78rem' }}
            disabled={loading}
            onClick={() => void refreshData()}
          >
            <RefreshCw size={13} className={loading ? 'spin' : ''} /> Refresh Fleet
          </button>
          <button
            type="button"
            className="btn-glass btn-primary"
            style={{ fontSize: '0.78rem' }}
            disabled={pushingScope || fleet.length === 0}
            onClick={() => handlePushScope('all', null, false)}
          >
            <Send size={13} /> {pushingScope ? 'Dispatching OTA...' : 'Push Eligible Updates to Fleet'}
          </button>
        </div>
      </div>

      {/* Server <-> Agent Compatibility Status Bar */}
      <div
        style={{
          padding: '0.75rem 1rem',
          borderRadius: '8px',
          background: 'rgba(16, 185, 129, 0.08)',
          border: '1px solid rgba(16, 185, 129, 0.28)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '0.6rem',
          fontSize: '0.78rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
          <ShieldCheck size={16} color="var(--accent-success)" />
          <span>
            <strong>Control Plane:</strong> v{serverCompatibility?.serverVersion || '3.8.0'}
          </span>
          <span style={{ color: 'var(--text-dim)' }}>•</span>
          <span>
            <strong>Wire Protocol:</strong> v{serverCompatibility?.protocolVersion ?? 3} (Backward compat: v
            {(serverCompatibility?.supportedProtocolVersions || [1, 2, 3]).join(', v')})
          </span>
          <span style={{ color: 'var(--text-dim)' }}>•</span>
          <span>
            <strong>Min Agent Version:</strong> v{serverCompatibility?.minSupportedAgentVersion || '2.4.0'}
          </span>
        </div>
        <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
          Forward-Compat Enabled (Newer Test Agents Permitted)
        </span>
      </div>

      {/* Policy Editor */}
      <form
        onSubmit={handleSavePolicy}
        style={{
          padding: '0.95rem 1.1rem',
          borderRadius: '8px',
          background: 'var(--glass-bg)',
          border: '1px solid var(--glass-border)',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.85rem'
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <strong style={{ fontSize: '0.86rem', color: 'var(--text-main)' }}>
            {editingPolicyId ? 'Edit Agent Rollout Policy Rule' : 'Add or Update Scope Rollout Rule'}
          </strong>
          {editingPolicyId && (
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.72rem', padding: '0.22rem 0.55rem' }}
              onClick={() => handleScopeTierChange('global')}
            >
              Cancel Edit
            </button>
          )}
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.75rem' }}>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ fontSize: '0.73rem' }}>Scope Hierarchy Tier</label>
            <select
              className="glass-select"
              value={scopeTier}
              disabled={Boolean(editingPolicyId)}
              onChange={(e) => handleScopeTierChange(e.target.value as AgentUpdatePolicy['scope_tier'])}
            >
              <option value="global">Global MSP Default (Fallback)</option>
              <option value="client">Client / Tenant Override</option>
              <option value="site">Site / Location Override</option>
              <option value="device">Individual Device Override</option>
            </select>
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ fontSize: '0.73rem' }}>Target Scope</label>
            {scopeTier === 'global' ? (
              <input type="text" className="glass-input" value="Global MSP Default (All Devices)" readOnly />
            ) : scopeTier === 'client' ? (
              <select
                className="glass-select"
                value={targetId}
                disabled={Boolean(editingPolicyId)}
                onChange={(e) => setTargetId(e.target.value)}
              >
                {tenants.length === 0 && <option value="">No clients available</option>}
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            ) : scopeTier === 'site' ? (
              <select
                className="glass-select"
                value={targetId}
                disabled={Boolean(editingPolicyId)}
                onChange={(e) => setTargetId(e.target.value)}
              >
                {allSites.length === 0 && <option value="">No sites configured</option>}
                {allSites.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </select>
            ) : (
              <select
                className="glass-select"
                value={targetId}
                disabled={Boolean(editingPolicyId)}
                onChange={(e) => setTargetId(e.target.value)}
              >
                {fleet.length === 0 && <option value="">No enrolled devices</option>}
                {fleet.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname} ({d.tenant_name})
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ fontSize: '0.73rem' }}>Update Rollout Behavior</label>
            <select
              className="glass-select"
              value={mode}
              onChange={(e) => setMode(e.target.value as AgentUpdatePolicy['mode'])}
            >
              <option value="auto_immediate">Auto Push Immediately After Server Upgrade</option>
              <option value="scheduled_window">Update During Maintenance Window Only</option>
              <option value="manual_only">Manual Push Only (Hold Automatic Updates)</option>
              <option value="pinned">Pin / Freeze Agent Version</option>
            </select>
          </div>

          {mode === 'pinned' && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label" style={{ fontSize: '0.73rem' }}>Pinned Agent Version</label>
              <input
                type="text"
                className="glass-input"
                placeholder="e.g. 3.8.0"
                value={pinnedVersion}
                onChange={(e) => setPinnedVersion(e.target.value)}
              />
            </div>
          )}
        </div>

        {mode === 'scheduled_window' && (
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              gap: '0.85rem',
              padding: '0.65rem 0.8rem',
              borderRadius: '6px',
              background: 'rgba(56, 189, 248, 0.06)',
              border: '1px solid rgba(56, 189, 248, 0.22)'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.76rem', color: 'var(--primary)', fontWeight: 600 }}>
              <Clock size={14} /> Window (UTC):
            </div>
            <input
              type="time"
              className="glass-input"
              style={{ width: 'auto', fontSize: '0.76rem', padding: '0.28rem 0.5rem' }}
              value={windowStartUtc}
              onChange={(e) => setWindowStartUtc(e.target.value)}
            />
            <span style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>to</span>
            <input
              type="time"
              className="glass-input"
              style={{ width: 'auto', fontSize: '0.76rem', padding: '0.28rem 0.5rem' }}
              value={windowEndUtc}
              onChange={(e) => setWindowEndUtc(e.target.value)}
            />
            <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
              {DAY_OPTIONS.map((d) => {
                const active = windowDays.includes(d.id);
                return (
                  <button
                    key={d.id}
                    type="button"
                    className={`btn-glass ${active ? 'btn-primary' : ''}`}
                    style={{ fontSize: '0.68rem', padding: '0.2rem 0.45rem' }}
                    onClick={() => toggleDay(d.id)}
                  >
                    {d.label}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        <div style={{ display: 'flex', gap: '1.15rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
            <input type="checkbox" checked={updateTray} onChange={(e) => setUpdateTray(e.target.checked)} />
            <span>Update Tray / Helper App Alongside Service</span>
          </label>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
            <input type="checkbox" checked={autoRollback} onChange={(e) => setAutoRollback(e.target.checked)} />
            <span>Auto-Rollback Endpoint Binary on Handshake Failure</span>
          </label>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
            <input type="checkbox" checked={allowNewerAgents} onChange={(e) => setAllowNewerAgents(e.target.checked)} />
            <span>Allow Newer Test Agents Without Downgrading</span>
          </label>
        </div>

        <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <button type="submit" className="btn-glass btn-primary" style={{ fontSize: '0.78rem' }} disabled={savingPolicy}>
            <CheckCircle2 size={14} /> {savingPolicy ? 'Saving Rule...' : 'Save Rollout Policy'}
          </button>
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.78rem' }}
            disabled={pushingScope || (scopeTier !== 'global' && !targetId)}
            onClick={() =>
              handlePushScope(scopeTier === 'global' ? 'all' : scopeTier, scopeTier === 'global' ? null : targetId, false)
            }
          >
            <Send size={13} /> Push Updates to Selected Scope Now
          </button>
        </div>
      </form>

      {notice && (
        <div
          style={{
            padding: '0.7rem 0.95rem',
            borderRadius: '8px',
            background: isErrorMessage(notice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            border: `1px solid ${isErrorMessage(notice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
            fontSize: '0.78rem',
            color: isErrorMessage(notice) ? 'var(--accent-danger)' : 'var(--accent-success)'
          }}
        >
          {notice}
        </div>
      )}

      {/* Configured Policy Hierarchy Rules */}
      {policies.length > 0 && (
        <div className="table-wrapper">
          <table className="glass-table">
            <thead>
              <tr>
                <th>Tier &amp; Scope Target</th>
                <th>Rollout Mode</th>
                <th>Schedule / Pin</th>
                <th>Safety &amp; Compat Flags</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {policies.map((pol) => (
                <tr key={pol.id}>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                      <span
                        className="status-pill"
                        style={{
                          fontSize: '0.66rem',
                          background: pol.scope_tier === 'global' ? 'rgba(16, 185, 129, 0.14)' : 'rgba(56, 189, 248, 0.14)',
                          color: pol.scope_tier === 'global' ? 'var(--accent-success)' : 'var(--primary)'
                        }}
                      >
                        {pol.scope_tier.toUpperCase()}
                      </span>
                      <strong style={{ fontSize: '0.78rem' }}>{pol.target_name || pol.target_id || 'Global MSP Default'}</strong>
                    </div>
                  </td>
                  <td style={{ fontSize: '0.76rem' }}>{MODE_LABELS[pol.mode] || pol.mode}</td>
                  <td style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                    {pol.mode === 'pinned'
                      ? `Pinned to v${pol.pinned_version || '?'}`
                      : pol.mode === 'scheduled_window'
                        ? `${pol.window_start_utc}-${pol.window_end_utc} UTC (${(pol.window_days || []).join(', ')})`
                        : '—'}
                  </td>
                  <td style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                    {pol.update_tray ? 'Tray+Service' : 'Service Only'} • {pol.auto_rollback ? 'Auto-Rollback' : 'No Rollback'} •{' '}
                    {pol.allow_newer_agents ? 'Allow Newer' : 'Strict Match'}
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.35rem' }}>
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ padding: '0.22rem 0.5rem', fontSize: '0.72rem' }}
                        onClick={() => handleLoadPolicyIntoEditor(pol)}
                      >
                        <Edit3 size={12} /> Edit
                      </button>
                      {pol.id !== 'aup-global' && pol.scope_tier !== 'global' && (
                        <button
                          type="button"
                          className="btn-glass btn-icon"
                          title="Delete override"
                          onClick={() => handleDeletePolicy(pol)}
                        >
                          <Trash2 size={12} color="var(--accent-danger)" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Fleet Agent Status Filter & Compatibility Table */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.65rem', marginTop: '0.25rem' }}>
        <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', alignItems: 'center' }}>
          {(
            [
              ['all', `All (${fleet.length})`],
              ['up_to_date', `Up to Date (${compatSummary.up_to_date})`],
              ['update_available', `Update Available (${compatSummary.update_available})`],
              ['forward_compat', `Forward Compat (${compatSummary.forward_compat})`],
              ['legacy_compat', `Legacy Compat (${compatSummary.legacy_compat})`],
              ['unsupported', `Unsupported (${compatSummary.unsupported})`]
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`btn-glass ${compatFilter === key ? 'btn-primary' : ''}`}
              style={{ fontSize: '0.71rem', padding: '0.25rem 0.6rem' }}
              onClick={() => setCompatFilter(key)}
            >
              {label}
            </button>
          ))}
        </div>

        <div style={{ position: 'relative', minWidth: '220px' }}>
          <Search
            size={13}
            style={{ position: 'absolute', left: '0.65rem', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-dim)' }}
          />
          <input
            type="text"
            className="glass-input"
            style={{ paddingLeft: '1.9rem', fontSize: '0.76rem' }}
            placeholder="Filter hostname, client, OS..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="table-wrapper">
        <table className="glass-table">
          <thead>
            <tr>
              <th>Endpoint / Client</th>
              <th>OS &amp; Transport</th>
              <th>Agent / Tray / Proto</th>
              <th>Compatibility &amp; Policy</th>
              <th>Last OTA Status</th>
              <th style={{ textAlign: 'right' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {filteredFleet.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', padding: '1.25rem', color: 'var(--text-dim)', fontSize: '0.8rem' }}>
                  {loading ? 'Loading endpoint agent versions...' : 'No active endpoints match the current filter.'}
                </td>
              </tr>
            ) : (
              filteredFleet.map((d) => {
                const badge = COMPAT_BADGES[d.compatibility] || COMPAT_BADGES.unknown;
                const busy = pushingDeviceId === d.id;
                return (
                  <tr key={d.id}>
                    <td>
                      <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>{d.hostname}</div>
                      <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                        {d.tenant_name}
                        {d.site_name ? ` / ${d.site_name}` : ''}
                      </div>
                    </td>
                    <td>
                      <div style={{ fontSize: '0.76rem', textTransform: 'capitalize' }}>
                        {d.os_type}
                        {d.agent_binary_variant ? ` (${d.agent_binary_variant})` : ''}
                      </div>
                      <div style={{ fontSize: '0.69rem', color: d.ws_connected ? 'var(--accent-success)' : 'var(--text-dim)' }}>
                        {d.ws_connected ? 'WSS Live Connected' : d.status === 'online' ? 'Polling' : 'Offline'}
                      </div>
                    </td>
                    <td>
                      <div style={{ fontSize: '0.76rem', fontFamily: 'var(--font-mono)' }}>
                        Agent: {d.agent_version || '—'}
                        {d.target_version ? (
                          <span style={{ fontSize: '0.67rem', color: 'var(--text-dim)', marginLeft: '0.35rem' }}>
                            (target v{d.target_version})
                          </span>
                        ) : null}
                      </div>
                      <div style={{ fontSize: '0.69rem', color: 'var(--text-muted)' }}>
                        Tray: {d.tray_version || '—'} • Proto v{d.protocol_version}
                      </div>
                    </td>
                    <td>
                      <span
                        className="status-pill"
                        style={{
                          fontSize: '0.66rem',
                          background: badge.bg,
                          color: badge.color,
                          border: `1px solid ${badge.border}`
                        }}
                      >
                        {badge.label}
                      </span>
                      <div style={{ fontSize: '0.69rem', color: 'var(--text-dim)', marginTop: '0.2rem' }}>
                        {d.effective_policy.scope_tier.toUpperCase()}: {MODE_LABELS[d.effective_policy.mode]}
                      </div>
                    </td>
                    <td>
                      <div style={{ fontSize: '0.75rem', color: d.last_ota_error ? 'var(--accent-danger)' : 'var(--text-muted)' }}>
                        {d.last_ota_status || '—'}
                      </div>
                      {d.last_ota_error && (
                        <div style={{ fontSize: '0.68rem', color: 'var(--accent-danger)', maxWidth: '210px' }}>{d.last_ota_error}</div>
                      )}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.35rem' }}>
                        <button
                          type="button"
                          className={`btn-glass ${d.update_eligible ? 'btn-primary' : ''}`}
                          style={{ padding: '0.22rem 0.55rem', fontSize: '0.71rem' }}
                          disabled={busy || !d.artifact_available}
                          title={
                            d.artifact_available
                              ? d.update_eligible
                                ? 'Push update now'
                                : 'Force push current signed build'
                              : 'Compile agent artifact first'
                          }
                          onClick={() => void handlePushSingleDevice(d, !d.update_eligible)}
                        >
                          <Send size={11} /> {busy ? 'Sending...' : d.update_eligible ? 'Push' : 'Force'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
