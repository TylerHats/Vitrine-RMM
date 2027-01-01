import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  CheckCircle2,
  Play,
  Clock,
  Undo2,
  ShieldAlert,
  Sparkles,
  Package,
  Ban,
  Plus,
  Trash2,
  X,
  Cpu,
  RefreshCw
} from 'lucide-react';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { FloatingToastStack } from '../components/FloatingToastStack.js';
import { usePersistedTab } from '../utils/uiPersistence.js';
import { SortableTh, useTableSort } from '../utils/tableSort.js';

const PATCH_TABS = ['patches', 'catalog', 'blacklist', 'oem'] as const;
import {
  Patch,
  Settings,
  SoftwarePackage,
  SoftwareDeployment,
  KbBlacklistEntry,
  Device,
  Tenant,
  AuthUser
} from '../types/index.js';
import {
  fetchPatches,
  approvePatch,
  approvePatchesBulk,
  scanPatches,
  rollbackPatch,
  updateSettings,
  fetchSoftwarePackages,
  createSoftwarePackage,
  deleteSoftwarePackage,
  deploySoftwarePackage,
  fetchSoftwareDeployments,
  fetchPatchBlacklist,
  addPatchBlacklist,
  removePatchBlacklist,
  fetchDevices,
  fetchTenants,
  triggerThirdPartyAutoPatch,
  fetchDeviceOemDriverUpdates,
  scanDeviceOemDriverUpdates,
  applyDeviceOemDriverUpdates,
  type OemDriverUpdatesResponse
} from '../services/api.js';
import { hasPermission, isSuperAdmin } from '../utils/permissions.js';

interface PatchManagementViewProps {
  settings?: Settings | null;
  selectedTenantId?: string;
  onSettingsUpdated?: (s: Settings) => void;
  currentUser?: AuthUser | null;
}

export const PatchManagementView: React.FC<PatchManagementViewProps> = ({
  settings,
  selectedTenantId,
  onSettingsUpdated,
  currentUser
}) => {
  const canApprovePatches = hasPermission(currentUser, 'patches:approve');
  const canDeploySoftware = hasPermission(currentUser, 'software:deploy');
  const isSuper = isSuperAdmin(currentUser);
  const [activeTab, setActiveTab] = usePersistedTab('patching', PATCH_TABS, 'patches');
  const [autoPatching, setAutoPatching] = useState(false);
  const [scanningPatches, setScanningPatches] = useState(false);
  const [selectedOemDeviceId, setSelectedOemDeviceId] = useState('');
  const [oemAutoInstallTool, setOemAutoInstallTool] = useState(false);
  const [oemIncludeBios, setOemIncludeBios] = useState(false);
  const [oemScanRes, setOemScanRes] = useState<OemDriverUpdatesResponse | null>(null);
  const [oemSelectedIds, setOemSelectedIds] = useState<string[]>([]);
  const [oemBusy, setOemBusy] = useState(false);
  const [patches, setPatches] = useState<Patch[]>([]);
  const [filterCategory, setFilterCategory] = useState('all');
  const [autoApproveOverride, setAutoApproveOverride] = useState<boolean | null>(null);
  const [canaryDelayOverride, setCanaryDelayOverride] = useState<number | null>(null);
  const autoApproveThirdParty =
    autoApproveOverride ??
    (settings?.patch_auto_approve_third_party !== undefined ? Boolean(settings.patch_auto_approve_third_party) : true);
  const canaryDelayDays =
    canaryDelayOverride ??
    (settings?.patch_canary_delay_days !== undefined ? Number(settings.patch_canary_delay_days) : 3);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  // Software Package Catalog & Deployments
  const [packages, setPackages] = useState<SoftwarePackage[]>([]);
  const [deployments, setDeployments] = useState<SoftwareDeployment[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [selectedDeployDevices, setSelectedDeployDevices] = useState<string[]>([]);
  const [showAddPkgModal, setShowAddPkgModal] = useState(false);
  const [pkgName, setPkgName] = useState('');
  const [pkgVendor, setPkgVendor] = useState('');
  const [pkgVersion, setPkgVersion] = useState('latest');
  const [pkgOs, setPkgOs] = useState<SoftwarePackage['os_type']>('windows');
  const [pkgManager, setPkgManager] = useState<SoftwarePackage['package_manager']>('winget');
  const [pkgIdentifier, setPkgIdentifier] = useState('');
  const [pkgInstallArgs, setPkgInstallArgs] = useState('--silent --accept-package-agreements');
  const [pkgSha256, setPkgSha256] = useState('');

  // KB / Package Blocklist
  const [blacklist, setBlacklist] = useState<KbBlacklistEntry[]>([]);
  const [blockKbId, setBlockKbId] = useState('');
  const [blockReason, setBlockReason] = useState('');
  const [blockTenantId, setBlockTenantId] = useState(selectedTenantId && selectedTenantId !== 'all' ? selectedTenantId : '');
  const [pendingConfirm, setPendingConfirm] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    variant: 'danger' | 'warning';
    onConfirm: () => Promise<void>;
  } | null>(null);
  const patchSort = useTableSort<'host' | 'title' | 'kb' | 'cvss' | 'category' | 'severity' | 'status'>();
  const pkgSort = useTableSort<'name' | 'os' | 'identifier' | 'version'>();
  const blSort = useTableSort<'kb' | 'scope' | 'reason' | 'createdBy'>();
  const oemSort = useTableSort<'id' | 'title' | 'category' | 'urgency' | 'version' | 'reboot'>();
  const [confirmLoading, setConfirmLoading] = useState(false);
  const actionTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (actionTimerRef.current !== null) clearTimeout(actionTimerRef.current);
    };
  }, []);

  const isClientAdmin = currentUser?.role === 'client_admin';
  const loadAll = useCallback(() => {
    fetchPatches(selectedTenantId).then(setPatches).catch(() => {});
    if (!isClientAdmin) {
      fetchSoftwarePackages().then(setPackages).catch(() => {});
      fetchSoftwareDeployments().then((deps) => {
        if (selectedTenantId && selectedTenantId !== 'all') {
          setDeployments(deps.filter((dep) => !('tenant_id' in dep) || (dep as { tenant_id?: string }).tenant_id === selectedTenantId));
        } else {
          setDeployments(deps);
        }
      }).catch(() => {});
      fetchPatchBlacklist().then((bl) => {
        if (selectedTenantId && selectedTenantId !== 'all') {
          setBlacklist(bl.filter((b) => !b.tenant_id || b.tenant_id === selectedTenantId));
        } else {
          setBlacklist(bl);
        }
      }).catch(() => {});
    }
    fetchDevices().then((allDevs) => {
      const scoped =
        selectedTenantId && selectedTenantId !== 'all'
          ? allDevs.filter((x) => x.tenant_id === selectedTenantId)
          : allDevs;
      setDevices(scoped);
      setSelectedDeployDevices((prev) => {
        const valid = prev.filter((id) => scoped.some((x) => x.id === id));
        return valid.length > 0 ? valid : scoped.slice(0, 1).map((x) => x.id);
      });
      setSelectedOemDeviceId((prev) => {
        if (prev && scoped.some((x) => x.id === prev)) return prev;
        const firstWinOrLinux = scoped.find((x) => x.os_type === 'windows' || x.os_type === 'linux') || scoped[0];
        return firstWinOrLinux ? firstWinOrLinux.id : '';
      });
    }).catch(() => {});
    fetchTenants().then(setTenants).catch(() => {});
  }, [isClientAdmin, selectedTenantId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (activeTab !== 'oem' || !selectedOemDeviceId) return;
    let cancelled = false;
    fetchDeviceOemDriverUpdates(selectedOemDeviceId)
      .then((res) => {
        if (!cancelled) setOemScanRes(res);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [activeTab, selectedOemDeviceId]);

  const showNotification = useCallback((msg: string) => {
    setActionMessage(msg);
    if (actionTimerRef.current !== null) clearTimeout(actionTimerRef.current);
    actionTimerRef.current = setTimeout(() => {
      if (mountedRef.current) setActionMessage(null);
    }, 4500);
  }, []);

  const handleApprove = async (id: string) => {
    try {
      const res = await approvePatch(id);
      if (res.success === false) {
        showNotification(`⚠ Error approving patch ${id}: ${res.error || 'Request rejected'}`);
        return;
      }
      setPatches((prev) => prev.map((p) => (p.id === id ? { ...p, status: 'Approved' } : p)));
      showNotification(`Patch ${id} approved for the next scheduled maintenance window.`);
    } catch (err: unknown) {
      showNotification(`⚠ Error approving patch ${id}: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const handleBulkApprovePending = async () => {
    const pendingIds = filteredPatches.filter((p) => p.status === 'Pending').map((p) => p.id);
    if (pendingIds.length === 0) return;
    try {
      const res = await approvePatchesBulk(pendingIds);
      if (res.success === false) {
        showNotification(`⚠ Error approving patches: ${res.error || 'Request rejected'}`);
        return;
      }
      loadAll();
      showNotification(`Approved ${res.approvedCount} pending updates for staged deployment.`);
    } catch (err: unknown) {
      showNotification(`⚠ Error approving patches: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const handleFleetScan = async () => {
    if (scanningPatches) return;
    setScanningPatches(true);
    try {
      const res = await scanPatches(undefined, selectedTenantId);
      if (res.success === false) {
        showNotification(`⚠ Error running patch scan: ${res.error || 'Request rejected'}`);
        return;
      }
      loadAll();
      const online = res.dispatchedProbes ?? 0;
      const queued = res.queuedOffline ?? 0;
      const found = res.discoveredCount ?? 0;
      showNotification(
        `Scanned ${online} online endpoint(s)${queued > 0 ? `, queued ${queued} offline` : ''} — ${found} new update(s) indexed.`
      );
    } catch (err: unknown) {
      showNotification(`⚠ Error running patch scan: ${err instanceof Error ? err.message : 'Request failed'}`);
    } finally {
      setScanningPatches(false);
    }
  };

  const handleRollback = (id: string, kbId: string) => {
    setPendingConfirm({
      title: `Roll Back Patch ${kbId}`,
      description: `Are you sure you want to uninstall and roll back ${kbId}? Affected endpoints may require a reboot.`,
      confirmLabel: 'Roll Back Patch',
      variant: 'warning',
      onConfirm: async () => {
        try {
          const res = await rollbackPatch(id);
          if (res.success !== false) {
            setPatches((prev) => prev.map((p) => (p.id === id ? { ...p, status: 'Rolled Back' } : p)));
            showNotification(`Rollback initiated for ${kbId}: ${res.message || 'Queued'}`);
          } else {
            showNotification(`⚠ Error rolling back ${kbId}: ${res.error || 'Request rejected'}`);
          }
        } catch (err: unknown) {
          showNotification(`⚠ Error rolling back ${kbId}: ${err instanceof Error ? err.message : 'Request failed'}`);
        }
      }
    });
  };

  const handleCreatePackage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pkgName.trim() || !pkgIdentifier.trim()) return;
    try {
      const res = await createSoftwarePackage({
        name: pkgName.trim(),
        vendor: pkgVendor.trim() || 'Enterprise Catalog',
        version: pkgVersion.trim() || 'latest',
        os_type: pkgOs,
        package_manager: pkgManager,
        package_identifier: pkgIdentifier.trim(),
        install_args: pkgInstallArgs.trim(),
        sha256_hash: pkgSha256.trim() || undefined
      });
      if (res.success !== false) {
        setShowAddPkgModal(false);
        setPkgName('');
        setPkgIdentifier('');
        setPkgSha256('');
        loadAll();
        showNotification(`Added "${pkgName.trim()}" to Software Deployment Catalog.`);
      } else {
        showNotification(`⚠ Failed to create software package: ${'error' in res && typeof res.error === 'string' ? res.error : 'Request rejected'}`);
      }
    } catch (err: unknown) {
      showNotification(`⚠ Failed to create software package: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const handleDeployPackage = async (pkg: SoftwarePackage, action: 'install' | 'upgrade' | 'uninstall') => {
    if (selectedDeployDevices.length === 0) {
      showNotification('⚠ Select at least one target endpoint above to deploy software.');
      return;
    }
    try {
      const res = (await deploySoftwarePackage(pkg.id, { deviceIds: selectedDeployDevices, action })) as {
        success?: boolean;
        approvalRequired?: boolean;
        message?: string;
        deployedCount?: number;
        error?: string;
      };
      if (res.approvalRequired) {
        showNotification(`⏳ ${res.message || 'Software deployment submitted for Dual-Control approval.'}`);
      } else if (res.success !== false) {
        loadAll();
        showNotification(`Dispatched ${action.toUpperCase()} of "${pkg.name}" across ${res.deployedCount ?? selectedDeployDevices.length} endpoint(s).`);
      } else {
        showNotification(`⚠ Error dispatching ${action} of "${pkg.name}": ${res.error || 'Request rejected'}`);
      }
    } catch (err: unknown) {
      showNotification(`⚠ Error dispatching ${action} of "${pkg.name}": ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const handleAddBlacklist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blockKbId.trim()) return;
    try {
      const res = await addPatchBlacklist({
        kb_or_pkg_id: blockKbId.trim(),
        reason: blockReason.trim() || 'Blocked by MSP patch governance',
        tenant_id: blockTenantId || null
      });
      if (res.success !== false) {
        setBlockKbId('');
        setBlockReason('');
        loadAll();
        showNotification(`Blocked update "${blockKbId.trim()}" from automated approval & deployment.`);
      } else {
        showNotification(`⚠ Failed to add blocklist entry: ${'error' in res && typeof res.error === 'string' ? res.error : 'Request rejected'}`);
      }
    } catch (err: unknown) {
      showNotification(`⚠ Failed to add blocklist entry: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const filteredPatches = patches.filter((p) => {
    const category = p.category || '';
    if (filterCategory === 'all') return true;
    if (filterCategory === 'os') {
      return (
        category.includes('Security') ||
        category.includes('Critical') ||
        category.includes('Rollup') ||
        category.includes('Driver') ||
        category.includes('OS')
      );
    }
    if (filterCategory === 'third_party') {
      return category.includes('Winget') || category.includes('Third-Party') || category.includes('Choco');
    }
    return true;
  });

  const handleToggleAutoApprove = async (checked: boolean) => {
    if (!isSuper) return;
    setAutoApproveOverride(checked);
    try {
      const res = await updateSettings({ patch_auto_approve_third_party: checked ? 1 : 0 });
      if (res.success && res.settings) {
        onSettingsUpdated?.(res.settings);
        if (onSettingsUpdated) setAutoApproveOverride(null);
      } else if (!res.success) {
        setAutoApproveOverride(null);
        setActionMessage(`⚠️ Failed to save auto-approve setting: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setAutoApproveOverride(null);
      setActionMessage(`⚠️ Failed to save auto-approve setting: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const handleCanaryChange = async (days: number) => {
    if (!isSuper) return;
    setCanaryDelayOverride(days);
    try {
      const res = await updateSettings({ patch_canary_delay_days: days });
      if (res.success && res.settings) {
        onSettingsUpdated?.(res.settings);
        if (onSettingsUpdated) setCanaryDelayOverride(null);
      } else if (!res.success) {
        setCanaryDelayOverride(null);
        setActionMessage(`⚠️ Failed to save canary delay setting: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setCanaryDelayOverride(null);
      setActionMessage(`⚠️ Failed to save canary delay setting: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  };

  const pendingCount = filteredPatches.filter((p) => p.status === 'Pending').length;

  const getCvssBadgeStyle = (score?: number): { color: string; border: string; bg: string } => {
    if (!score) return { color: 'var(--text-muted)', border: 'var(--glass-border)', bg: 'var(--surface-panel-muted)' };
    if (score >= 9.0) return { color: 'var(--accent-danger)', border: 'rgba(239, 68, 68, 0.35)', bg: 'rgba(239, 68, 68, 0.14)' };
    if (score >= 4.0) return { color: 'var(--accent-warning)', border: 'rgba(245, 158, 11, 0.35)', bg: 'rgba(245, 158, 11, 0.14)' };
    return { color: 'var(--accent-success)', border: 'rgba(16, 185, 129, 0.35)', bg: 'rgba(16, 185, 129, 0.14)' };
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }} id="patch-management-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700 }}>
            Patch &amp; Software Management
          </h2>
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Manage OS updates, application deployments, and update approval rules across managed endpoints
          </span>
        </div>
        <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
          <button
            className={`btn-glass ${activeTab === 'patches' ? 'btn-primary' : ''}`}
            onClick={() => setActiveTab('patches')}
          >
            OS &amp; 3rd-Party Updates ({patches.length})
          </button>
          <button
            className={`btn-glass ${activeTab === 'catalog' ? 'btn-primary' : ''}`}
            onClick={() => setActiveTab('catalog')}
          >
            <Package size={14} /> Software Catalog ({packages.length})
          </button>
          <button
            className={`btn-glass ${activeTab === 'blacklist' ? 'btn-primary' : ''}`}
            onClick={() => setActiveTab('blacklist')}
          >
            <Ban size={14} /> KB Blocklist ({blacklist.length})
          </button>
          <button
            className={`btn-glass ${activeTab === 'oem' ? 'btn-primary' : ''}`}
            onClick={() => setActiveTab('oem')}
          >
            <Cpu size={14} /> OEM Drivers &amp; Firmware
          </button>
          {canApprovePatches && activeTab === 'patches' && (
            <>
              {pendingCount > 0 && (
                <button className="btn-glass" onClick={handleBulkApprovePending}>
                  <CheckCircle2 size={15} color="var(--accent-success)" /> Approve Pending ({pendingCount})
                </button>
              )}
              <button
                className="btn-glass"
                disabled={autoPatching}
                onClick={async () => {
                  setAutoPatching(true);
                  try {
                    const res = await triggerThirdPartyAutoPatch(undefined, selectedTenantId);
                    showNotification(
                      res.success !== false
                        ? `Dispatched 3rd-party updates to ${res.processed} online endpoint(s) (${res.blacklistedExcluded} blocklist entry/entries respected).`
                        : `⚠ ${res.error || '3rd-party auto-patch failed'}`
                    );
                  } catch (err: unknown) {
                    showNotification(`⚠ 3rd-party auto-patch failed: ${err instanceof Error ? err.message : 'Request failed'}`);
                  } finally {
                    setAutoPatching(false);
                  }
                }}
              >
                <Sparkles size={15} color="var(--primary)" /> {autoPatching ? 'Patching...' : 'Auto-Patch 3rd-Party'}
              </button>
              <button className="btn-glass btn-primary" disabled={scanningPatches} onClick={handleFleetScan}>
                {scanningPatches ? <RefreshCw size={15} className="spin" /> : <Play size={15} />} {scanningPatches ? 'Scanning...' : 'Trigger Fleet Scan'}
              </button>
            </>
          )}
          {canDeploySoftware && activeTab === 'catalog' && (
            <button className="btn-glass btn-primary" onClick={() => setShowAddPkgModal(true)}>
              <Plus size={15} /> Add Software Package
            </button>
          )}
        </div>
      </div>

      <FloatingToastStack
        items={
          actionMessage
            ? [
                {
                  id: 'patch-mgmt-toast',
                  message: actionMessage,
                  tone:
                    actionMessage.startsWith('⚠') || /^error/i.test(actionMessage)
                      ? 'error'
                      : actionMessage.startsWith('⏳')
                        ? 'warning'
                        : 'info',
                  onDismiss: () => setActionMessage(null)
                }
              ]
            : []
        }
      />

      {activeTab === 'patches' && (
        <>
          <div className="glass-card" style={{ padding: '1.25rem 1.5rem', background: 'var(--surface-panel-muted)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '1rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <Sparkles size={20} color="var(--primary)" />
                <div>
                  <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>Automated Patch Approval Rules (Ring-Staged)</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    Stage deployments gradually across Canary &rarr; Pilot &rarr; Production rings while respecting the KB Blocklist.
                  </div>
                </div>
              </div>

              {isSuper && (
                <div style={{ display: 'flex', gap: '1.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={autoApproveThirdParty}
                      onChange={(e) => handleToggleAutoApprove(e.target.checked)}
                    />
                    <span>Auto-approve 3rd-party apps (Winget/Choco/APT/Brew)</span>
                  </label>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem' }}>
                    <span style={{ color: 'var(--text-muted)' }}>OS Canary Deferral:</span>
                    <select
                      className="glass-select"
                      style={{ padding: '0.2rem 0.5rem', fontSize: '0.75rem', width: 'auto' }}
                      value={canaryDelayDays}
                      onChange={(e) => handleCanaryChange(Number(e.target.value))}
                    >
                      <option value={0}>Immediate (0 Days)</option>
                      <option value={3}>3 Days (Canary Stage)</option>
                      <option value={7}>7 Days (Pilot Batch)</option>
                      <option value={14}>14 Days (Conservative)</option>
                    </select>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.65rem' }}>
            <button
              className={`btn-glass ${filterCategory === 'all' ? 'btn-primary' : ''}`}
              onClick={() => setFilterCategory('all')}
            >
              All Updates ({patches.length})
            </button>
            <button
              className={`btn-glass ${filterCategory === 'os' ? 'btn-primary' : ''}`}
              onClick={() => setFilterCategory('os')}
            >
              OS &amp; Security KBs
            </button>
            <button
              className={`btn-glass ${filterCategory === 'third_party' ? 'btn-primary' : ''}`}
              onClick={() => setFilterCategory('third_party')}
            >
              Third-Party Packages (Winget / Chocolatey / APT / Homebrew)
            </button>
          </div>

          <div className="glass-card glass-card-table">
            <div className="table-wrapper" style={{ border: 'none' }}>
              <table className="glass-table">
                <thead>
                  <tr>
                    <SortableTh label="Target Host" columnKey="host" activeKey={patchSort.sortKey} direction={patchSort.sortDir} onSort={patchSort.toggleSort} />
                    <SortableTh label="Update Title / Package" columnKey="title" activeKey={patchSort.sortKey} direction={patchSort.sortDir} onSort={patchSort.toggleSort} />
                    <SortableTh label="KB / Version" columnKey="kb" activeKey={patchSort.sortKey} direction={patchSort.sortDir} onSort={patchSort.toggleSort} />
                    <SortableTh label="CVE / CVSS Score" columnKey="cvss" activeKey={patchSort.sortKey} direction={patchSort.sortDir} onSort={patchSort.toggleSort} />
                    <SortableTh label="Category" columnKey="category" activeKey={patchSort.sortKey} direction={patchSort.sortDir} onSort={patchSort.toggleSort} />
                    <SortableTh label="Severity" columnKey="severity" activeKey={patchSort.sortKey} direction={patchSort.sortDir} onSort={patchSort.toggleSort} />
                    <SortableTh label="Approval Status" columnKey="status" activeKey={patchSort.sortKey} direction={patchSort.sortDir} onSort={patchSort.toggleSort} />
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {patchSort.sortItems(filteredPatches, (p, key) => {
                    switch (key) {
                      case 'host': return p.hostname || p.device_id || '';
                      case 'title': return p.title || '';
                      case 'kb': return p.kb_id || '';
                      case 'cvss': return Number(p.cvss_score ?? 0);
                      case 'category': return p.category || '';
                      case 'severity': return p.severity || '';
                      case 'status': return p.status || '';
                    }
                  }).map((p) => (
                    <tr key={p.id}>
                      <td><strong>{p.hostname || p.device_id || 'Managed Endpoint'}</strong></td>
                      <td>{p.title}</td>
                      <td><code>{p.kb_id}</code></td>
                      <td>
                        {p.cve_id ? (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                            <span style={{ fontSize: '0.72rem', fontFamily: 'monospace', color: '#93c5fd' }}>
                              {p.cve_id}
                            </span>
                            {p.cvss_score && (() => {
                              const badge = getCvssBadgeStyle(p.cvss_score);
                              return (
                                <span
                                  style={{
                                    fontSize: '0.65rem',
                                    fontWeight: 700,
                                    padding: '1px 5px',
                                    borderRadius: '4px',
                                    background: badge.bg,
                                    color: badge.color,
                                    border: `1px solid ${badge.border}`
                                  }}
                                >
                                  {p.cvss_score.toFixed(1)}
                                </span>
                              );
                            })()}
                          </div>
                        ) : (
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>—</span>
                        )}
                      </td>
                      <td>{p.category}</td>
                      <td>
                        <span className={`status-pill ${p.severity === 'Critical' ? 'status-isolated' : 'status-reboot'}`}>
                          {p.severity === 'Critical' && <ShieldAlert size={11} style={{ marginRight: 3 }} />}
                          {p.severity}
                        </span>
                      </td>
                      <td>
                        <span
                          className={`status-pill ${
                            p.status === 'Installed'
                              ? 'status-online'
                              : p.status === 'Approved'
                              ? 'status-reboot'
                              : p.status === 'Rolled Back'
                              ? 'status-isolated'
                              : 'status-offline'
                          }`}
                        >
                          {p.status}
                        </span>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div style={{ display: 'flex', gap: '0.5rem', justifyContent: 'flex-end', alignItems: 'center' }}>
                          {p.status === 'Pending' && canApprovePatches && (
                            <button
                              className="btn-glass btn-primary"
                              style={{ padding: '0.25rem 0.65rem', fontSize: '0.75rem' }}
                              onClick={() => handleApprove(p.id)}
                            >
                              <CheckCircle2 size={13} /> Approve
                            </button>
                          )}
                          {p.status === 'Pending' && !canApprovePatches && (
                            <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Awaiting Approval</span>
                          )}
                          {p.status === 'Approved' && (
                            <span style={{ fontSize: '0.75rem', color: 'var(--accent-success)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                              <Clock size={13} /> Staged for Window
                            </span>
                          )}
                          {p.status === 'Installed' && (
                            <>
                              <span style={{ fontSize: '0.75rem', color: 'var(--primary)' }}>✓ Up to date</span>
                              {canApprovePatches && (
                                <button
                                  className="btn-glass"
                                  style={{ padding: '0.25rem 0.5rem', fontSize: '0.72rem', color: 'var(--accent-danger)' }}
                                  onClick={() => handleRollback(p.id, p.kb_id)}
                                >
                                  <Undo2 size={12} /> Rollback
                                </button>
                              )}
                            </>
                          )}
                          {p.status === 'Rolled Back' && (
                            <span style={{ fontSize: '0.72rem', color: 'var(--accent-danger)' }}>Rolled Back</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {filteredPatches.length === 0 && (
                    <tr>
                      <td colSpan={8} style={{ textAlign: 'center', padding: '2.25rem', color: 'var(--text-muted)' }}>
                        No pending or historical OS updates recorded yet. Click &quot;Trigger Fleet Scan&quot; to index updates across online endpoints.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {activeTab === 'catalog' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {/* Target Endpoints Selector for 1-Click Deployment */}
          <div className="glass-card" style={{ padding: '1rem 1.25rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.6rem' }}>
              <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-dim)' }}>
                DEPLOYMENT TARGET ENDPOINTS ({selectedDeployDevices.length} selected)
              </span>
              <div style={{ display: 'flex', gap: '0.4rem' }}>
                <button className="btn-glass" style={{ fontSize: '0.72rem', padding: '0.2rem 0.5rem' }} onClick={() => setSelectedDeployDevices(devices.map((d) => d.id))}>
                  Select All
                </button>
                <button className="btn-glass" style={{ fontSize: '0.72rem', padding: '0.2rem 0.5rem' }} onClick={() => setSelectedDeployDevices([])}>
                  Clear
                </button>
              </div>
            </div>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              {devices.map((d) => {
                const checked = selectedDeployDevices.includes(d.id);
                return (
                  <label
                    key={d.id}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.4rem',
                      padding: '0.35rem 0.65rem',
                      borderRadius: '6px',
                      background: checked ? 'var(--glass-bg-active)' : 'var(--surface-panel-muted)',
                      border: `1px solid ${checked ? 'var(--primary)' : 'var(--glass-border)'}`,
                      fontSize: '0.78rem',
                      cursor: 'pointer'
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setSelectedDeployDevices((prev) =>
                          prev.includes(d.id) ? prev.filter((x) => x !== d.id) : [...prev, d.id]
                        )
                      }
                    />
                    <span>{d.hostname} ({d.os_type})</span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="glass-card glass-card-table">
            <div className="table-wrapper" style={{ border: 'none' }}>
              <table className="glass-table">
                <thead>
                  <tr>
                    <SortableTh label="Application" columnKey="name" activeKey={pkgSort.sortKey} direction={pkgSort.sortDir} onSort={pkgSort.toggleSort} />
                    <SortableTh label="OS / Manager" columnKey="os" activeKey={pkgSort.sortKey} direction={pkgSort.sortDir} onSort={pkgSort.toggleSort} />
                    <SortableTh label="Package ID / URL" columnKey="identifier" activeKey={pkgSort.sortKey} direction={pkgSort.sortDir} onSort={pkgSort.toggleSort} />
                    <SortableTh label="Version" columnKey="version" activeKey={pkgSort.sortKey} direction={pkgSort.sortDir} onSort={pkgSort.toggleSort} />
                    <th>Silent Flags</th>
                    <th style={{ textAlign: 'right' }}>Deploy</th>
                  </tr>
                </thead>
                <tbody>
                  {pkgSort.sortItems(packages, (pkg, key) => {
                    switch (key) {
                      case 'name': return pkg.name || '';
                      case 'os': return `${pkg.os_type || pkg.platform || ''} ${pkg.package_manager || pkg.package_type || ''}`;
                      case 'identifier': return pkg.package_identifier || '';
                      case 'version': return pkg.version || '';
                    }
                  }).map((pkg) => (
                    <tr key={pkg.id}>
                      <td>
                        <strong>{pkg.name}</strong>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>{pkg.vendor}</div>
                      </td>
                      <td>
                        <span className="status-pill status-online" style={{ fontSize: '0.7rem' }}>
                          {(pkg.os_type || pkg.platform || 'any').toUpperCase()} • {pkg.package_manager || pkg.package_type}
                        </span>
                      </td>
                      <td><code>{pkg.package_identifier}</code></td>
                      <td><code>{pkg.version || 'latest'}</code></td>
                      <td style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                        <code>{pkg.install_args || '—'}</code>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        {canDeploySoftware ? (
                          <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                            <button
                              className="btn-glass btn-primary"
                              style={{ padding: '0.22rem 0.6rem', fontSize: '0.74rem' }}
                              onClick={() => handleDeployPackage(pkg, 'install')}
                            >
                              <Play size={12} /> Install
                            </button>
                            <button
                              className="btn-glass"
                              style={{ padding: '0.22rem 0.55rem', fontSize: '0.74rem' }}
                              onClick={() => handleDeployPackage(pkg, 'upgrade')}
                            >
                              Upgrade
                            </button>
                            <button
                              className="btn-glass btn-icon"
                              onClick={() =>
                                setPendingConfirm({
                                  title: `Remove "${pkg.name}" from Catalog`,
                                  description: `Remove software package "${pkg.name}" from the deployment catalog? Existing scheduled references may fail.`,
                                  confirmLabel: 'Remove Package',
                                  variant: 'danger',
                                  onConfirm: async () => {
                                    try {
                                      const res = (await deleteSoftwarePackage(pkg.id)) as { success?: boolean; error?: string };
                                      if (res?.success === false) {
                                        showNotification(`⚠ Failed to remove package: ${res.error || 'Request rejected'}`);
                                        return;
                                      }
                                      showNotification(`Removed "${pkg.name}" from Software Deployment Catalog.`);
                                      loadAll();
                                    } catch (err: unknown) {
                                      showNotification(`⚠ Failed to remove package: ${err instanceof Error ? err.message : 'Request failed'}`);
                                    }
                                  }
                                })
                              }
                              title="Remove from Catalog"
                            >
                              <Trash2 size={13} color="var(--accent-danger)" />
                            </button>
                          </div>
                        ) : (
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Read-Only</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {deployments.length > 0 && (
            <div className="glass-card">
              <div style={{ fontSize: '0.82rem', fontWeight: 700, color: 'var(--text-dim)', marginBottom: '0.6rem' }}>
                RECENT SOFTWARE DEPLOYMENT JOBS ({deployments.length})
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', maxHeight: '190px', overflowY: 'auto' }}>
                {deployments.slice(0, 12).map((dep) => (
                  <div
                    key={dep.id}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      padding: '0.5rem 0.75rem',
                      borderRadius: '6px',
                      background: 'var(--surface-panel-muted)',
                      fontSize: '0.76rem'
                    }}
                  >
                    <span>
                      <strong>{dep.package_name || dep.package_id}</strong> ({dep.action.toUpperCase()}) &rarr;{' '}
                      <code>{dep.hostname || dep.device_id}</code>
                    </span>
                    <span style={{ color: dep.status === 'completed' ? 'var(--accent-success)' : 'var(--accent-warning)' }}>
                      {dep.status} • {dep.created_at ? new Date(dep.created_at).toLocaleTimeString() : ''}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'blacklist' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {canApprovePatches && (
            <form onSubmit={handleAddBlacklist} className="glass-card" style={{ display: 'grid', gridTemplateColumns: '1fr 1.5fr 1fr auto', gap: '0.75rem', alignItems: 'end' }}>
              <div>
                <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  KB ID or Package Identifier *
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  placeholder="e.g. KB5034441"
                  value={blockKbId}
                  onChange={(e) => setBlockKbId(e.target.value)}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  Block Reason / Advisory Reference
                </label>
                <input
                  type="text"
                  className="glass-input"
                  placeholder="e.g. Known WinRE partition resize failure"
                  value={blockReason}
                  onChange={(e) => setBlockReason(e.target.value)}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  Client Scope
                </label>
                <select className="glass-select" value={blockTenantId} onChange={(e) => setBlockTenantId(e.target.value)}>
                  <option value="">Global (All Clients)</option>
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
              </div>
              <button type="submit" className="btn-glass btn-primary">
                <Ban size={14} /> Block Update
              </button>
            </form>
          )}

          <div className="glass-card glass-card-table">
            <div className="table-wrapper" style={{ border: 'none' }}>
              <table className="glass-table">
                <thead>
                  <tr>
                    <SortableTh label="Blocked KB / Package" columnKey="kb" activeKey={blSort.sortKey} direction={blSort.sortDir} onSort={blSort.toggleSort} />
                    <SortableTh label="Scope" columnKey="scope" activeKey={blSort.sortKey} direction={blSort.sortDir} onSort={blSort.toggleSort} />
                    <SortableTh label="Reason" columnKey="reason" activeKey={blSort.sortKey} direction={blSort.sortDir} onSort={blSort.toggleSort} />
                    <SortableTh label="Created By" columnKey="createdBy" activeKey={blSort.sortKey} direction={blSort.sortDir} onSort={blSort.toggleSort} />
                    <th style={{ textAlign: 'right' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {blSort.sortItems(blacklist, (b, key) => {
                    switch (key) {
                      case 'kb': return b.kb_or_pkg_id || b.kb_id || '';
                      case 'scope': return b.tenant_id ? tenants.find((t) => t.id === b.tenant_id)?.name || b.tenant_id : 'Global Fleet';
                      case 'reason': return b.reason || '';
                      case 'createdBy': return b.created_by || '';
                    }
                  }).map((b) => (
                    <tr key={b.id}>
                      <td><code>{b.kb_or_pkg_id || b.kb_id}</code></td>
                      <td>{b.tenant_id ? tenants.find((t) => t.id === b.tenant_id)?.name || b.tenant_id : 'Global Fleet'}</td>
                      <td>{b.reason}</td>
                      <td style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>{b.created_by}</td>
                      <td style={{ textAlign: 'right' }}>
                        {canApprovePatches ? (
                          <button
                            className="btn-glass btn-icon"
                            onClick={() =>
                              setPendingConfirm({
                                title: `Unblock "${b.kb_or_pkg_id || b.kb_id}"`,
                                description: `Remove "${b.kb_or_pkg_id || b.kb_id}" from the patch governance blocklist?`,
                                confirmLabel: 'Unblock Update',
                                variant: 'warning',
                                onConfirm: async () => {
                                  try {
                                    const res = (await removePatchBlacklist(b.id)) as { success?: boolean; error?: string };
                                    if (res?.success === false) {
                                      showNotification(`⚠ Failed to remove blocklist entry: ${res.error || 'Request rejected'}`);
                                      return;
                                    }
                                    showNotification(`Unblocked "${b.kb_or_pkg_id || b.kb_id}".`);
                                    loadAll();
                                  } catch (err: unknown) {
                                    showNotification(`⚠ Failed to remove blocklist entry: ${err instanceof Error ? err.message : 'Request failed'}`);
                                  }
                                }
                              })
                            }
                            title="Unblock Update"
                          >
                            <Trash2 size={13} color="var(--accent-danger)" />
                          </button>
                        ) : (
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {blacklist.length === 0 && (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-muted)' }}>
                        No KBs or packages are currently blocklisted.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'oem' && (
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }} id="oem-driver-platform-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 600 }}>
                OEM Driver &amp; Firmware Updates (Dell / Lenovo / HP / Linux Firmware)
              </h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                Scan and deploy vendor hardware drivers and BIOS/UEFI firmware across managed endpoints
              </span>
            </div>
            <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <select
                className="glass-select"
                value={selectedOemDeviceId}
                onChange={(e) => {
                  const id = e.target.value;
                  setSelectedOemDeviceId(id);
                  setOemSelectedIds([]);
                  if (id) fetchDeviceOemDriverUpdates(id).then(setOemScanRes).catch(() => {});
                }}
              >
                {devices.filter((d) => d.os_type !== 'macos').map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname} ({d.manufacturer || d.os_type}) — {String(d.status || '').replace(/\b\w/g, (c) => c.toUpperCase())}
                  </option>
                ))}
              </select>
              <label style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.3rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={oemAutoInstallTool} onChange={(e) => setOemAutoInstallTool(e.target.checked)} />
                Auto-install vendor utility
              </label>
              <label style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.3rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={oemIncludeBios} onChange={(e) => setOemIncludeBios(e.target.checked)} />
                Include BIOS
              </label>
              {canApprovePatches && (
                <button
                  type="button"
                  className="btn-glass btn-primary"
                  disabled={oemBusy || !selectedOemDeviceId}
                  onClick={async () => {
                    setOemBusy(true);
                    try {
                      const res = await scanDeviceOemDriverUpdates(selectedOemDeviceId, { autoInstallTool: oemAutoInstallTool });
                      const updates = Array.isArray(res?.updates) ? res.updates : [];
                      setOemScanRes(res);
                      setOemSelectedIds(updates.map((u) => u.id));
                      const platformLabel = (res?.platform || 'oem').toUpperCase();
                      const resError = res && 'error' in res && typeof res.error === 'string' ? res.error : '';
                      showNotification(
                        res?.toolStatus?.message ||
                          (res?.success === false ? `⚠ ${resError || 'OEM scan failed'}` : `Completed ${platformLabel} OEM scan.`)
                      );
                    } catch (err: unknown) {
                      showNotification(`⚠ OEM scan error: ${err instanceof Error ? err.message : 'Request failed'}`);
                    } finally {
                      setOemBusy(false);
                    }
                  }}
                >
                  <RefreshCw size={14} className={oemBusy ? 'spin' : ''} /> {oemBusy ? 'Scanning...' : 'Scan OEM Updates'}
                </button>
              )}
              {canApprovePatches && (Array.isArray(oemScanRes?.updates) ? oemScanRes.updates.length : 0) > 0 && (
                <button
                  type="button"
                  className="btn-glass"
                  style={{ color: 'var(--accent-success)' }}
                  disabled={oemBusy || oemSelectedIds.length === 0}
                  onClick={async () => {
                    setOemBusy(true);
                    try {
                      const res = await applyDeviceOemDriverUpdates(selectedOemDeviceId, {
                        updateIds: oemSelectedIds,
                        includeBios: oemIncludeBios,
                        autoInstallTool: oemAutoInstallTool
                      });
                      const platformLabel = (res?.platform || 'oem').toUpperCase();
                      showNotification(
                        res?.success
                          ? `Applied ${oemSelectedIds.length} ${platformLabel} OEM update(s).`
                          : `⚠ OEM install error: ${res?.error || res?.output || 'Request rejected'}`
                      );
                    } catch (err: unknown) {
                      showNotification(`⚠ OEM install error: ${err instanceof Error ? err.message : 'Request failed'}`);
                    } finally {
                      setOemBusy(false);
                    }
                  }}
                >
                  Install Selected ({oemSelectedIds.length})
                </button>
              )}
            </div>
          </div>

          {oemScanRes && (
            <div style={{ fontSize: '0.78rem', padding: '0.65rem 0.9rem', borderRadius: '8px', background: 'rgba(148,163,184,0.06)', display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem' }}>
              <span>
                Provider: <strong>{oemScanRes.toolStatus?.toolName || 'OEM Provider'}</strong> ({(oemScanRes.platform || 'unknown').toUpperCase()}) • Tool Detected:{' '}
                <strong style={{ color: oemScanRes.toolStatus?.installed ? 'var(--accent-success)' : 'var(--accent-warning)' }}>
                  {oemScanRes.toolStatus?.installed ? 'Yes' : 'No'}
                </strong>
              </span>
              <span style={{ color: 'var(--text-dim)' }}>
                {oemScanRes.toolStatus?.message ||
                  ('error' in oemScanRes && typeof oemScanRes.error === 'string' ? oemScanRes.error : '')}
              </span>
            </div>
          )}

          <div className="table-wrapper">
            <table className="glass-table">
              <thead>
                <tr>
                  <th style={{ width: '36px' }}>Sel</th>
                  <SortableTh label="Release ID" columnKey="id" activeKey={oemSort.sortKey} direction={oemSort.sortDir} onSort={oemSort.toggleSort} />
                  <SortableTh label="Driver / Firmware Package" columnKey="title" activeKey={oemSort.sortKey} direction={oemSort.sortDir} onSort={oemSort.toggleSort} />
                  <SortableTh label="Category" columnKey="category" activeKey={oemSort.sortKey} direction={oemSort.sortDir} onSort={oemSort.toggleSort} />
                  <SortableTh label="Urgency" columnKey="urgency" activeKey={oemSort.sortKey} direction={oemSort.sortDir} onSort={oemSort.toggleSort} />
                  <SortableTh label="Version" columnKey="version" activeKey={oemSort.sortKey} direction={oemSort.sortDir} onSort={oemSort.toggleSort} />
                  <SortableTh label="Reboot" columnKey="reboot" activeKey={oemSort.sortKey} direction={oemSort.sortDir} onSort={oemSort.toggleSort} />
                </tr>
              </thead>
              <tbody>
                {oemSort.sortItems(Array.isArray(oemScanRes?.updates) ? oemScanRes.updates : [], (u, key) => {
                  switch (key) {
                    case 'id': return u.id || '';
                    case 'title': return u.name || '';
                    case 'category': return u.category || '';
                    case 'urgency': return u.urgency || '';
                    case 'version': return u.version || '';
                    case 'reboot': return Boolean(u.rebootRequired);
                  }
                }).map((u) => {
                  const checked = oemSelectedIds.includes(u.id);
                  return (
                    <tr key={u.id}>
                      <td>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setOemSelectedIds((prev) =>
                              e.target.checked ? Array.from(new Set([...prev, u.id])) : prev.filter((x) => x !== u.id)
                            )
                          }
                        />
                      </td>
                      <td><code>{u.id}</code></td>
                      <td><strong>{u.name}</strong></td>
                      <td>{u.category}</td>
                      <td>{u.urgency}</td>
                      <td><code>{u.version}</code></td>
                      <td>{u.rebootRequired ? <span className="status-pill status-reboot">Yes</span> : 'No'}</td>
                    </tr>
                  );
                })}
                {(Array.isArray(oemScanRes?.updates) ? oemScanRes.updates.length : 0) === 0 && (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '1.75rem', color: 'var(--text-muted)' }}>
                      Select an endpoint and click <strong>Scan OEM Updates</strong> to inspect Dell Command | Update, Lenovo LSUClient, HP Image Assistant, or Linux fwupd updates.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add Software Package Modal */}
      {showAddPkgModal && (
        <div className="modal-overlay" onClick={() => setShowAddPkgModal(false)}>
          <div className="glass-modal" style={{ maxWidth: '520px', padding: '1.5rem' }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Add Package to Deployment Catalog</h3>
              <button className="btn-glass btn-icon" onClick={() => setShowAddPkgModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleCreatePackage} style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 1fr', gap: '0.8rem' }}>
                <div>
                  <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Package Name *
                  </label>
                  <input type="text" required className="glass-input" placeholder="e.g. Tailscale VPN Client" value={pkgName} onChange={(e) => setPkgName(e.target.value)} />
                </div>
                <div>
                  <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Vendor
                  </label>
                  <input type="text" className="glass-input" placeholder="e.g. Tailscale Inc." value={pkgVendor} onChange={(e) => setPkgVendor(e.target.value)} />
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.8rem' }}>
                <div>
                  <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Target OS
                  </label>
                  <select className="glass-select" value={pkgOs} onChange={(e) => setPkgOs(e.target.value as SoftwarePackage['os_type'])}>
                    <option value="windows">Windows</option>
                    <option value="linux">Linux</option>
                    <option value="macos">macOS</option>
                    <option value="any">Cross-Platform</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Installer Engine
                  </label>
                  <select className="glass-select" value={pkgManager} onChange={(e) => setPkgManager(e.target.value as SoftwarePackage['package_manager'])}>
                    <option value="winget">Winget</option>
                    <option value="choco">Chocolatey</option>
                    <option value="msi">Custom MSI URL</option>
                    <option value="exe">Custom EXE URL</option>
                    <option value="apt">APT (Debian/Ubuntu)</option>
                    <option value="dnf">DNF (RHEL/Rocky)</option>
                    <option value="brew">Homebrew (macOS)</option>
                    <option value="pkg">Custom PKG URL</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Version
                  </label>
                  <input type="text" className="glass-input" value={pkgVersion} onChange={(e) => setPkgVersion(e.target.value)} />
                </div>
              </div>
              <div>
                <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  Package ID or HTTPS Download URL *
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  placeholder="e.g. Tailscale.Tailscale or https://pkgs.vendor.com/agent.msi"
                  value={pkgIdentifier}
                  onChange={(e) => setPkgIdentifier(e.target.value)}
                />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.8rem' }}>
                <div>
                  <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Silent Install Flags
                  </label>
                  <input type="text" className="glass-input" value={pkgInstallArgs} onChange={(e) => setPkgInstallArgs(e.target.value)} />
                </div>
                <div>
                  <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Expected SHA-256 (Optional)
                  </label>
                  <input type="text" className="glass-input" placeholder="64-hex SHA-256" value={pkgSha256} onChange={(e) => setPkgSha256(e.target.value)} />
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-glass" onClick={() => setShowAddPkgModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-glass btn-primary">
                  Save Package
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      <ConfirmActionModal
        isOpen={Boolean(pendingConfirm)}
        onClose={() => {
          if (!confirmLoading) setPendingConfirm(null);
        }}
        onConfirm={async () => {
          if (!pendingConfirm || confirmLoading) return;
          setConfirmLoading(true);
          try {
            await pendingConfirm.onConfirm();
          } finally {
            if (mountedRef.current) {
              setConfirmLoading(false);
              setPendingConfirm(null);
            }
          }
        }}
        title={pendingConfirm?.title || ''}
        description={pendingConfirm?.description || ''}
        confirmLabel={pendingConfirm?.confirmLabel || 'Confirm'}
        variant={pendingConfirm?.variant || 'danger'}
        loading={confirmLoading}
      />
    </div>
  );
};
