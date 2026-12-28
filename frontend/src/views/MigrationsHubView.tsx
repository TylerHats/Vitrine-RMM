import React, { useState, useEffect, useCallback } from 'react';
import { ArrowRightLeft, Search, Rocket, ShieldCheck, Trash2, CheckCircle2, AlertTriangle } from 'lucide-react';
import { AuthUser, Tenant } from '../types/index.js';
import {
  fetchMigrationProviders,
  scanMigrationProvider,
  deployMigrationNativeAgents,
  verifyMigrationHealth,
  uninstallLegacyMigrationAgents
} from '../services/api.js';
import { formatMigrationStage, formatOsLabel } from '../utils/displayFormatters.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';

interface MigrationProviderItem {
  id: string;
  name?: string;
  description?: string;
}

interface MigrationEndpointItem {
  deviceId: string;
  hostname: string;
  ipAddress?: string | null;
  tenantName?: string | null;
  osType?: string | null;
  agentTransport?: string | null;
  nativeWssConnected?: boolean;
  stage: string;
}

interface MigrationStepResult {
  hostname: string;
  dispatched?: boolean;
  message?: string;
  verified?: boolean;
  detail?: string;
  removed?: boolean;
}

interface MigrationsHubViewProps {
  tenants: Tenant[];
  selectedTenantId?: string;
  currentUser?: AuthUser | null;
}

export const MigrationsHubView: React.FC<MigrationsHubViewProps> = ({ selectedTenantId = 'all' }) => {
  const [providers, setProviders] = useState<MigrationProviderItem[]>([]);
  const [providersLoaded, setProvidersLoaded] = useState(false);
  const [providerId, setProviderId] = useState('meshcentral2');
  const [items, setItems] = useState<MigrationEndpointItem[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [confirmUninstallOpen, setConfirmUninstallOpen] = useState(false);
  const [resultsLog, setResultsLog] = useState<string[]>([]);
  const [serverOverrideUrl, setServerOverrideUrl] = useState('');

  const handleScan = useCallback(async (pid = providerId) => {
    if (!pid) return;
    setBusyAction('scan');
    try {
      const list = await scanMigrationProvider(pid, selectedTenantId);
      setItems(list as unknown as MigrationEndpointItem[]);
    } catch (err: unknown) {
      setResultsLog((prev) => [
        `⚠ Migration scan failed: ${err instanceof Error ? err.message : 'Request failed'}`,
        ...prev
      ]);
    } finally {
      setBusyAction(null);
    }
  }, [providerId, selectedTenantId]);

  useEffect(() => {
    let cancelled = false;
    fetchMigrationProviders()
      .then((list) => {
        if (cancelled) return;
        const typedList = list as MigrationProviderItem[];
        setProviders(typedList);
        if (typedList.length > 0) {
          setProviderId((prev) => (typedList.some((p) => p.id === prev) ? prev : typedList[0].id));
        }
        setProvidersLoaded(true);
      })
      .catch(() => {
        if (!cancelled) setProvidersLoaded(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!providersLoaded || !providerId) return;
    let cancelled = false;
    setSelectedIds([]);
    scanMigrationProvider(providerId, selectedTenantId)
      .then((list) => {
        if (!cancelled) setItems(list as unknown as MigrationEndpointItem[]);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setResultsLog((prev) => [
            `⚠ Migration scan failed: ${err instanceof Error ? err.message : 'Request failed'}`,
            ...prev
          ]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [providersLoaded, providerId, selectedTenantId]);

  const toggleId = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const selectByStage = (stages: string | string[]) => {
    const allowed = Array.isArray(stages) ? stages : [stages];
    setSelectedIds(items.filter((i) => allowed.includes(i.stage)).map((i) => i.deviceId));
  };

  const executeStep = async (action: 'deploy' | 'verify' | 'uninstall') => {
    if (selectedIds.length === 0) return;
    setBusyAction(action);
    try {
      let res: MigrationStepResult[] = [];
      if (action === 'deploy') {
        res = (await deployMigrationNativeAgents(providerId, selectedIds, serverOverrideUrl.trim() || undefined)) as unknown as MigrationStepResult[];
        setResultsLog(res.map((r) => `${r.hostname}: ${r.dispatched ? '✓' : '⚠'} ${r.message || ''}`));
      } else if (action === 'verify') {
        res = (await verifyMigrationHealth(providerId, selectedIds)) as unknown as MigrationStepResult[];
        setResultsLog(res.map((r) => `${r.hostname}: ${r.verified ? '✓ HEALTHY' : '⚠ FAILED'} — ${r.detail || ''}`));
      } else {
        res = (await uninstallLegacyMigrationAgents(providerId, selectedIds)) as unknown as MigrationStepResult[];
        setResultsLog(res.map((r) => `${r.hostname}: ${r.removed ? '✓ UNINSTALLED' : '⚠ SKIPPED'} — ${r.detail || ''}`));
      }
      await handleScan(providerId);
    } catch (err: unknown) {
      setResultsLog((prev) => [
        `⚠ Migration action failed: ${err instanceof Error ? err.message : 'Request failed'}`,
        ...prev
      ]);
    } finally {
      setBusyAction(null);
    }
  };

  const runStep = async (action: 'deploy' | 'verify' | 'uninstall') => {
    if (selectedIds.length === 0) return;
    if (action === 'uninstall') {
      setConfirmUninstallOpen(true);
      return;
    }
    await executeStep(action);
  };

  const activeProvider = providers.find((p) => p.id === providerId);
  const legacyCount = items.filter((i) => i.stage === 'legacy_only').length;
  const offlineCount = items.filter((i) => i.stage === 'native_offline').length;
  const dualCount = items.filter((i) => i.stage === 'dual_stack_unverified' || i.stage === 'native_verified' || i.stage === 'native_offline').length;
  const cleanCount = items.filter((i) => i.stage === 'migrated_clean').length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }} id="migrations-hub-view">
      <div className="glass-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.55rem', fontWeight: 700, margin: 0, display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <ArrowRightLeft size={24} color="var(--primary)" />
            <span>Agent Migrations Hub</span>
          </h2>
          <span style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>
            {activeProvider?.description || 'Phased migration workflow with automatic agent health verification before removing legacy remote access software.'}
          </span>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <select className="glass-select" value={providerId} onChange={(e) => setProviderId(e.target.value)} style={{ width: 'auto', minWidth: '240px' }}>
            {providers.length === 0 ? (
              <option value="meshcentral2">MeshCentral to Vitrine Agent</option>
            ) : (
              providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))
            )}
          </select>
          <button type="button" className="btn-glass btn-primary" disabled={Boolean(busyAction)} onClick={() => handleScan(providerId)}>
            <Search size={14} /> {busyAction === 'scan' ? 'Scanning...' : 'Rescan Fleet'}
          </button>
        </div>
      </div>

      <div className="grid-3" style={{ gap: '1rem' }}>
        <div className="glass-card" style={{ padding: '1rem', cursor: 'pointer' }} onClick={() => selectByStage('legacy_only')}>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-dim)' }}>LEGACY AGENT ONLY (READY TO DEPLOY)</div>
          <div style={{ fontSize: '1.8rem', fontWeight: 700, color: 'var(--accent-warning)' }}>{legacyCount}</div>
        </div>
        <div className="glass-card" style={{ padding: '1rem', cursor: 'pointer' }} onClick={() => selectByStage(['dual_stack_unverified', 'native_verified', 'native_offline'])}>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-dim)' }}>TRANSITIONING (DUAL AGENT){offlineCount > 0 ? ` • ${offlineCount} Offline` : ''}</div>
          <div style={{ fontSize: '1.8rem', fontWeight: 700, color: 'var(--primary)' }}>{dualCount}</div>
        </div>
        <div className="glass-card" style={{ padding: '1rem', cursor: 'pointer' }} onClick={() => selectByStage('migrated_clean')}>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-dim)' }}>VITRINE NATIVE MIGRATED</div>
          <div style={{ fontSize: '1.8rem', fontWeight: 700, color: 'var(--accent-success)' }}>{cleanCount}</div>
        </div>
      </div>

      <div className="glass-card" style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <span style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
            Selected: <strong>{selectedIds.length}</strong> / {items.length}
          </span>
          <button type="button" className="btn-glass" style={{ fontSize: '0.75rem' }} onClick={() => setSelectedIds(items.map((i) => i.deviceId))}>
            Select All
          </button>
          <button type="button" className="btn-glass" style={{ fontSize: '0.75rem' }} onClick={() => setSelectedIds([])}>
            Clear
          </button>
          <input
            type="text"
            className="glass-input"
            style={{ width: '250px', fontSize: '0.78rem', padding: '0.35rem 0.65rem' }}
            placeholder="Vitrine URL override (optional)"
            value={serverOverrideUrl}
            onChange={(e) => setServerOverrideUrl(e.target.value)}
          />
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button type="button" className="btn-glass" disabled={selectedIds.length === 0 || Boolean(busyAction)} onClick={() => runStep('deploy')}>
            <Rocket size={14} /> {busyAction === 'deploy' ? 'Deploying...' : '1. Batch Deploy Agent'}
          </button>
          <button type="button" className="btn-glass btn-primary" disabled={selectedIds.length === 0 || Boolean(busyAction)} onClick={() => runStep('verify')}>
            <ShieldCheck size={14} /> {busyAction === 'verify' ? 'Verifying Health...' : '2. Verify Agent Health'}
          </button>
          <button type="button" className="btn-glass btn-danger" disabled={selectedIds.length === 0 || Boolean(busyAction)} onClick={() => runStep('uninstall')}>
            <Trash2 size={14} /> {busyAction === 'uninstall' ? 'Removing...' : '3. Remove Legacy Agent'}
          </button>
        </div>
      </div>

      {resultsLog.length > 0 && (
        <div className="glass-card" style={{ padding: '0.9rem 1.15rem' }}>
          <div style={{ fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.4rem' }}>Migration Batch Results</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', fontSize: '0.76rem', fontFamily: 'var(--font-mono)' }}>
            {resultsLog.map((line, idx) => (
              <div key={idx} style={{ color: line.includes('✓') ? 'var(--accent-success)' : 'var(--accent-danger)' }}>
                {line}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="glass-card" style={{ padding: 0 }}>
        <div className="table-wrapper" style={{ border: 'none', borderRadius: 0 }}>
          <table className="glass-table">
            <thead>
              <tr>
                <th style={{ width: '36px' }}></th>
                <th>Hostname</th>
                <th>Client / OS</th>
                <th>Connection Mode</th>
                <th>Agent Status</th>
                <th>Migration Stage</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                    No managed endpoints discovered in fleet.
                  </td>
                </tr>
              ) : (
                items.map((item) => {
                  const checked = selectedIds.includes(item.deviceId);
                  const transportLabel =
                    item.agentTransport === 'native_wss' || item.agentTransport === 'native'
                      ? 'Vitrine Native'
                      : item.agentTransport === 'dual' || item.agentTransport === 'dual_stack'
                        ? 'Dual Agent (Legacy + Native)'
                        : item.agentTransport === 'meshcentral' || item.agentTransport === 'legacy'
                          ? 'Legacy MeshCentral'
                          : item.agentTransport
                            ? String(item.agentTransport)
                            : 'Not Enrolled';
                  return (
                    <tr key={item.deviceId}>
                      <td>
                        <input type="checkbox" checked={checked} onChange={() => toggleId(item.deviceId)} />
                      </td>
                      <td>
                        <strong>{item.hostname}</strong>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>{item.ipAddress || '—'}</div>
                      </td>
                      <td style={{ fontSize: '0.82rem' }}>
                        {item.tenantName} • {formatOsLabel(item.osType)}
                      </td>
                      <td style={{ fontSize: '0.82rem' }}>
                        {transportLabel}
                      </td>
                      <td>
                        {item.nativeWssConnected ? (
                          <span className="status-pill status-online" style={{ fontSize: '0.7rem' }}>
                            <CheckCircle2 size={11} /> Online
                          </span>
                        ) : (
                          <span className="status-pill status-offline" style={{ fontSize: '0.7rem' }}>
                            <AlertTriangle size={11} /> Offline
                          </span>
                        )}
                      </td>
                      <td>
                        <span
                          className={`status-pill ${item.stage === 'migrated_clean' ? 'status-online' : item.stage === 'native_verified' ? 'status-info' : item.stage === 'native_offline' ? 'status-offline' : 'status-reboot'}`}
                          style={{ fontSize: '0.7rem' }}
                        >
                          {formatMigrationStage(item.stage)}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
      <ConfirmActionModal
        isOpen={confirmUninstallOpen}
        onClose={() => {
          if (busyAction !== 'uninstall') setConfirmUninstallOpen(false);
        }}
        onConfirm={async () => {
          await executeStep('uninstall');
          setConfirmUninstallOpen(false);
        }}
        title="Uninstall Legacy Remote Agent"
        description={`Remove the legacy remote access agent on ${selectedIds.length} endpoint(s)? Only endpoints verified online with the native Vitrine agent will proceed.`}
        confirmLabel="Uninstall Legacy Agent"
        variant="danger"
        loading={busyAction === 'uninstall'}
      />
    </div>
  );
};
