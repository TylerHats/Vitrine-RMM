import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Server, Play, Square, RotateCcw, Camera, Plus, Trash2, X, RefreshCw } from 'lucide-react';
import {
  fetchVirtualization,
  manageVmPower,
  addVirtualizationHost,
  updateVirtualizationHost,
  deleteVirtualizationHost,
  syncVirtualizationHost,
  fetchRelays
} from '../services/api.js';
import { AuthUser, RelayDeviceCandidate } from '../types/index.js';
import { canMutateFleet } from '../utils/permissions.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';

interface GuestVm {
  vmid: number | string;
  name: string;
  os: string;
  cpu: number | string;
  ramGb: number | string;
  status: string;
  lastSnapshot?: string;
}

interface HypervisorHost {
  id: string;
  tenantId?: string | null;
  relayDeviceId?: string | null;
  linkedDeviceId?: string | null;
  name: string;
  hostType: string;
  ipAddress?: string;
  apiPort?: number;
  apiUsername?: string;
  hasApiToken?: boolean;
  status?: string;
  cpuUsagePct: number;
  ramUsageGb: number;
  ramTotalGb: number;
  storageFreeTb: number;
  storageTotalTb: number;
  vms: GuestVm[];
}

interface VirtualizationViewProps {
  selectedTenantId?: string;
  currentUser?: AuthUser | null;
}

export const VirtualizationView: React.FC<VirtualizationViewProps> = ({ currentUser }) => {
  const canMutate = canMutateFleet(currentUser);
  const [hosts, setHosts] = useState<HypervisorHost[]>([]);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [syncingHostId, setSyncingHostId] = useState<string | null>(null);

  const [showAddHost, setShowAddHost] = useState(false);
  const [addHostError, setAddHostError] = useState<string | null>(null);
  const [newHostName, setNewHostName] = useState('');
  const [newHostType, setNewHostType] = useState('Proxmox VE 8.2');
  const [newIpAddress, setNewIpAddress] = useState('');
  const [newApiPort, setNewApiPort] = useState(8006);
  const [newApiUsername, setNewApiUsername] = useState('root@pam');
  const [newApiToken, setNewApiToken] = useState('');
  const [newRelayDeviceId, setNewRelayDeviceId] = useState('');
  const [relayCandidates, setRelayCandidates] = useState<RelayDeviceCandidate[]>([]);

  const actionTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);
  const [pendingDeleteHost, setPendingDeleteHost] = useState<{ id: string; name: string } | null>(null);
  const [deletingHost, setDeletingHost] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (actionTimerRef.current !== null) clearTimeout(actionTimerRef.current);
    };
  }, []);

  const loadHosts = useCallback(() => {
    fetchVirtualization().then((res) => setHosts(res as unknown as HypervisorHost[])).catch(() => {});
    fetchRelays().then((r) => setRelayCandidates(r.candidates || [])).catch(() => {});
  }, []);

  useEffect(() => {
    loadHosts();
  }, [loadHosts]);

  const handleVmPower = async (hostId: string, vmid: number | string, action: 'start' | 'stop' | 'reboot' | 'snapshot') => {
    try {
      const res = await manageVmPower(hostId, vmid, action);
      if (res.success !== false) {
        setActionMsg(`Dispatched ${action.toUpperCase()} command to VM #${vmid} on ${hostId}.`);
        loadHosts();
        if (actionTimerRef.current !== null) clearTimeout(actionTimerRef.current);
        actionTimerRef.current = setTimeout(() => {
          if (mountedRef.current) setActionMsg(null);
        }, 4000);
      } else {
        const errMsg = 'error' in res && typeof res.error === 'string' ? res.error : 'Command rejected';
        setActionMsg(`Hypervisor error: ${errMsg}`);
      }
    } catch (err: unknown) {
      setActionMsg(`Hypervisor error: ${err instanceof Error ? err.message : 'Command failed'}`);
    }
  };

  const handleSyncHost = async (host: HypervisorHost) => {
    setSyncingHostId(host.id);
    try {
      const res = await syncVirtualizationHost(host.id);
      setActionMsg(
        res.message ||
          (res.success
            ? `Synchronized ${host.name} (${res.vmCount ?? 0} guest VMs indexed).`
            : `Sync issue on ${host.name}: ${res.error || 'Unreachable'}`)
      );
      loadHosts();
    } catch (err: unknown) {
      setActionMsg(`Hypervisor sync error on ${host.name}: ${err instanceof Error ? err.message : 'Unreachable'}`);
    } finally {
      setSyncingHostId(null);
    }
  };

  const handleAddHost = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newHostName.trim()) return;
    setAddHostError(null);
    try {
      const res = await addVirtualizationHost({
        name: newHostName.trim(),
        hostType: newHostType,
        ipAddress: newIpAddress.trim() || undefined,
        apiPort: newApiPort,
        apiUsername: newApiUsername.trim() || undefined,
        apiToken: newApiToken.trim() || undefined,
        relayDeviceId: newRelayDeviceId || null
      });
      if (!res.success) {
        const msg = `Hypervisor error: ${res.error || 'Unable to add host'}`;
        setAddHostError(msg);
        setActionMsg(msg);
        return;
      }
      loadHosts();
      setShowAddHost(false);
      setAddHostError(null);
      setNewHostName('');
      setNewIpAddress('');
      setNewApiToken('');
      setNewRelayDeviceId('');
    } catch (err: unknown) {
      const msg = `Hypervisor error: ${err instanceof Error ? err.message : 'Unable to add host'}`;
      setAddHostError(msg);
      setActionMsg(msg);
    }
  };

  const executeDeleteHost = async () => {
    if (!pendingDeleteHost) return;
    const { id, name } = pendingDeleteHost;
    setDeletingHost(true);
    try {
      const res = (await deleteVirtualizationHost(id)) as { success?: boolean; error?: string };
      if (res?.success === false) {
        setActionMsg(`Hypervisor error: ${res.error || 'Unable to remove host'}`);
        return;
      }
      setActionMsg(`Removed hypervisor host "${name}".`);
      loadHosts();
    } catch (err: unknown) {
      setActionMsg(`Hypervisor error: ${err instanceof Error ? err.message : 'Unable to remove host'}`);
    } finally {
      setDeletingHost(false);
      setPendingDeleteHost(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }} id="virtualization-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700 }}>
            Hypervisor &amp; Virtualization Host Monitoring
          </h2>
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Agentless integration for Proxmox VE, Hyper-V, and VMware ESXi clusters with encrypted credential storage
          </span>
        </div>
        {canMutate && (
          <button className="btn-glass btn-primary" onClick={() => setShowAddHost(true)}>
            <Plus size={15} /> Add Hypervisor Host
          </button>
        )}
      </div>

      {actionMsg && (() => {
        const isVirtErr = /error|issue|fail|unreach|reject/i.test(actionMsg);
        return (
          <div
            className="glass-card"
            style={{
              padding: '0.75rem 1.25rem',
              background: isVirtErr ? 'rgba(239, 68, 68, 0.12)' : 'rgba(16, 185, 129, 0.12)',
              borderColor: isVirtErr ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)',
              color: isVirtErr ? 'var(--accent-danger)' : 'var(--accent-success)',
              fontSize: '0.85rem'
            }}
          >
            {isVirtErr ? '⚠ ' : '✓ '}{actionMsg}
          </div>
        );
      })()}

      {hosts.length === 0 && (
        <div className="glass-card" style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-muted)' }}>
          No hypervisor hosts registered yet. Click <strong>Add Hypervisor Host</strong> to connect Proxmox VE, ESXi, or Hyper-V.
        </div>
      )}

      {hosts.map((h) => {
        const isOnline = !h.status || h.status.toLowerCase() === 'online' || h.status.toLowerCase() === 'connected';
        return (
          <div key={h.id} className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
                <Server size={24} color="var(--primary)" />
                <div>
                  <h3 style={{ fontSize: '1.15rem', fontWeight: 600 }}>{h.name}</h3>
                  <span style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
                    {h.hostType}
                    {h.ipAddress ? ` • ${h.ipAddress}:${h.apiPort || 8006}` : ''}
                    {h.hasApiToken ? ' • Vault API Token Stored' : ''}
                    {h.relayDeviceId ? ` • Relay: ${relayCandidates.find((c) => c.id === h.relayDeviceId)?.hostname || h.relayDeviceId}` : ' • Direct LAN'}
                  </span>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                {canMutate && (
                  <select
                    className="glass-select"
                    style={{ fontSize: '0.73rem', padding: '0.22rem 0.5rem', minHeight: 'auto', width: 'auto' }}
                    value={h.relayDeviceId || ''}
                    title="Optional Relay Agent tunnel for reaching isolated client hypervisors"
                    onChange={async (e) => {
                      const val = e.target.value || null;
                      try {
                        const res = await updateVirtualizationHost(h.id, { relayDeviceId: val });
                        if (!res.success) {
                          setActionMsg(`Hypervisor error: ${res.error || 'Failed to update relay agent.'}`);
                          return;
                        }
                        setActionMsg(`Updated relay agent for "${h.name}".`);
                        loadHosts();
                      } catch (err: unknown) {
                        setActionMsg(`Hypervisor error: ${err instanceof Error ? err.message : 'Failed to update relay agent.'}`);
                      }
                    }}
                  >
                    <option value="">Direct Server Connection (or Client Relay)</option>
                    {relayCandidates
                      .filter((c) => !h.tenantId || c.tenantId === h.tenantId)
                      .map((c) => (
                        <option key={c.id} value={c.id}>
                          Relay: {c.hostname} ({c.status})
                        </option>
                      ))}
                  </select>
                )}
                <span className={`status-pill ${isOnline ? 'status-online' : 'status-offline'}`}>
                  {h.status || 'Connected'}
                </span>
                {canMutate && (
                  <>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.75rem', padding: '0.3rem 0.65rem' }}
                      disabled={syncingHostId === h.id}
                      title="Poll Live Hypervisor API (Proxmox VE / vSphere / TCP Probe)"
                      onClick={() => handleSyncHost(h)}
                    >
                      <RefreshCw size={13} className={syncingHostId === h.id ? 'spin' : ''} />
                      <span>{syncingHostId === h.id ? 'Syncing...' : 'Sync Host'}</span>
                    </button>
                    <button
                      className="btn-glass btn-icon"
                      title="Remove Hypervisor Host"
                      onClick={() => setPendingDeleteHost({ id: h.id, name: h.name })}
                    >
                      <Trash2 size={14} color="var(--accent-danger)" />
                    </button>
                  </>
                )}
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '1rem' }}>
              <div className="glass-card" style={{ padding: '0.85rem' }}>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>CPU UTILIZATION</div>
                <div style={{ fontSize: '1.3rem', fontWeight: 700, color: 'var(--primary)' }}>{h.cpuUsagePct}%</div>
              </div>
              <div className="glass-card" style={{ padding: '0.85rem' }}>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>MEMORY ALLOCATED</div>
                <div style={{ fontSize: '1.3rem', fontWeight: 700 }}>{h.ramUsageGb} / {h.ramTotalGb} GB</div>
              </div>
              <div className="glass-card" style={{ padding: '0.85rem' }}>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>STORAGE POOL FREE</div>
                <div style={{ fontSize: '1.3rem', fontWeight: 700, color: 'var(--accent-success)' }}>{h.storageFreeTb} TB / {h.storageTotalTb} TB</div>
              </div>
            </div>

            <div>
              <h4 style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '0.65rem' }}>GUEST VIRTUAL MACHINES ({h.vms.length})</h4>
              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <th>VMID</th>
                      <th>Virtual Machine Name</th>
                      <th>Guest OS</th>
                      <th>Allocated vCPUs</th>
                      <th>RAM</th>
                      <th>Status</th>
                      <th style={{ textAlign: 'right' }}>Power &amp; Snapshots</th>
                    </tr>
                  </thead>
                  <tbody>
                    {h.vms.map((vm: GuestVm) => (
                      <tr key={vm.vmid}>
                        <td><strong>{vm.vmid}</strong></td>
                        <td>{vm.name}</td>
                        <td>{vm.os}</td>
                        <td>{vm.cpu} cores</td>
                        <td>{vm.ramGb} GB</td>
                        <td>
                          <span className={`status-pill ${vm.status === 'Running' ? 'status-online' : 'status-offline'}`}>
                            {vm.status}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          {canMutate ? (
                            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.35rem' }}>
                              {vm.status !== 'Running' ? (
                                <button className="btn-glass btn-icon" title="Start VM" onClick={() => handleVmPower(h.id, vm.vmid, 'start')}>
                                  <Play size={13} color="var(--accent-success)" />
                                </button>
                              ) : (
                                <button className="btn-glass btn-icon" title="Stop VM" onClick={() => handleVmPower(h.id, vm.vmid, 'stop')}>
                                  <Square size={13} color="var(--accent-danger)" />
                                </button>
                              )}
                              <button className="btn-glass btn-icon" title="Reboot VM" onClick={() => handleVmPower(h.id, vm.vmid, 'reboot')}>
                                <RotateCcw size={13} color="var(--accent-warning)" />
                              </button>
                              <button className="btn-glass btn-icon" title="Take Snapshot" onClick={() => handleVmPower(h.id, vm.vmid, 'snapshot')}>
                                <Camera size={13} color="var(--primary)" />
                              </button>
                            </div>
                          ) : (
                            <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Read-Only</span>
                          )}
                        </td>
                      </tr>
                    ))}
                    {h.vms.length === 0 && (
                      <tr>
                        <td colSpan={7} style={{ textAlign: 'center', padding: '1.25rem', color: 'var(--text-muted)' }}>
                          No virtual machines indexed on this host yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        );
      })}

      {showAddHost && (
        <div className="modal-overlay" onClick={() => { setShowAddHost(false); setAddHostError(null); }}>
          <div className="glass-modal" style={{ maxWidth: '480px', padding: '1.5rem' }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Connect Hypervisor Host</h3>
              <button className="btn-glass btn-icon" onClick={() => { setShowAddHost(false); setAddHostError(null); }}>
                <X size={16} />
              </button>
            </div>
            {addHostError && (
              <div style={{ padding: '0.65rem 0.85rem', marginBottom: '0.85rem', borderRadius: '8px', background: 'rgba(239, 68, 68, 0.12)', border: '1px solid rgba(239, 68, 68, 0.35)', color: 'var(--accent-danger)', fontSize: '0.8rem' }}>
                {addHostError}
              </div>
            )}
            <form onSubmit={handleAddHost} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div>
                <label className="form-label">Hypervisor Hostname *</label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  placeholder="e.g. PVE-CLUSTER-NODE-01"
                  value={newHostName}
                  onChange={(e) => setNewHostName(e.target.value)}
                />
              </div>
              <div>
                <label className="form-label">Hypervisor Platform</label>
                <select
                  className="glass-select"
                  value={newHostType}
                  onChange={(e) => {
                    setNewHostType(e.target.value);
                    if (e.target.value.includes('ESXi')) setNewApiPort(443);
                    else if (e.target.value.includes('Hyper-V')) setNewApiPort(5986);
                    else setNewApiPort(8006);
                  }}
                >
                  <option value="Proxmox VE 8.2">Proxmox VE</option>
                  <option value="VMware ESXi 8.0">VMware ESXi</option>
                  <option value="Microsoft Hyper-V 2022">Microsoft Hyper-V</option>
                </select>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '0.75rem' }}>
                <div>
                  <label className="form-label">Management IP / FQDN</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="10.0.10.50"
                    value={newIpAddress}
                    onChange={(e) => setNewIpAddress(e.target.value)}
                  />
                </div>
                <div>
                  <label className="form-label">API Port</label>
                  <input
                    type="number"
                    className="glass-input"
                    value={newApiPort}
                    onChange={(e) => setNewApiPort(Number(e.target.value))}
                  />
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
                <div>
                  <label className="form-label">API Username / Realm</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="root@pam!vitrine"
                    value={newApiUsername}
                    onChange={(e) => setNewApiUsername(e.target.value)}
                  />
                </div>
                <div>
                  <label className="form-label">API Secret / Token (Vaulted)</label>
                  <input
                    type="password"
                    className="glass-input"
                    placeholder="Encrypted at rest"
                    value={newApiToken}
                    onChange={(e) => setNewApiToken(e.target.value)}
                  />
                </div>
              </div>
              <div>
                <label className="form-label">Site Relay Agent (Optional)</label>
                <select
                  className="glass-select"
                  value={newRelayDeviceId}
                  onChange={(e) => setNewRelayDeviceId(e.target.value)}
                >
                  <option value="">Auto (Direct Server or Client Default Relay)</option>
                  {relayCandidates.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.hostname} ({c.ipAddress || c.osType}) — {String(c.status || '').replace(/\b\w/g, (ch) => ch.toUpperCase())}
                    </option>
                  ))}
                </select>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-glass" onClick={() => setShowAddHost(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-glass btn-primary">
                  Connect Host
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      <ConfirmActionModal
        isOpen={Boolean(pendingDeleteHost)}
        onClose={() => {
          if (!deletingHost) setPendingDeleteHost(null);
        }}
        onConfirm={executeDeleteHost}
        title="Remove Hypervisor Host"
        description={`Remove hypervisor host "${pendingDeleteHost?.name || ''}" from Vitrine monitoring?`}
        confirmLabel="Remove Host"
        variant="danger"
        loading={deletingHost}
      />
    </div>
  );
};
