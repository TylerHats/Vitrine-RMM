import React, { useState, useEffect, useCallback } from 'react';
import { ArrowRightLeft, Search, Rocket, ShieldCheck, Trash2, CheckCircle2, AlertTriangle, ChevronDown, ChevronUp, KeyRound, Plug, Unplug, Download, Clock, X, RefreshCw, RotateCw } from 'lucide-react';
import { AuthUser, MeshMigrationQueueItem, Tenant } from '../types/index.js';
import {
  fetchMigrationProviders,
  scanMigrationProvider,
  deployMigrationNativeAgents,
  verifyMigrationHealth,
  uninstallLegacyMigrationAgents,
  fetchMeshMigrationConfig,
  generateMeshMigrationToken,
  testDiscoverMeshMigration,
  importMeshMigrationNodes,
  disconnectMeshMigration,
  fetchMeshMigrationQueue,
  cancelMeshMigrationQueueItem,
  deleteImportedMeshMigrationDevice,
  refreshMeshMigrationStatus,
  resyncMeshMigrationEndpoints,
  type MeshMigrationDiscoveredAgent,
  type MeshMigrationDiscoveredGroup,
  type MeshMigrationGroupMapping
} from '../services/api.js';
import { formatMigrationStage, formatOsLabel } from '../utils/displayFormatters.js';
import { isSuperAdmin as checkIsSuperAdmin } from '../utils/permissions.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { SortableTh, useTableSort } from '../utils/tableSort.js';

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
  meshNodeId?: string | null;
  meshOnline?: boolean;
  hasLegacyAgent?: boolean;
  companionInstalled?: boolean;
  agentTransport?: string | null;
  nativeWssConnected?: boolean;
  stage: string;
  migrationStatus?: 'vitrine_verified' | 'vitrine_deployed' | 'vitrine_offline' | 'pending_deploy' | 'mesh_online' | 'offline';
  queueStatus?: string | null;
  queueAttempts?: number;
  queueLastError?: string | null;
}

function shortenMeshNodeId(raw?: string | null): string {
  const s = String(raw || '').trim();
  if (!s || s.startsWith('native-migrated-')) return '';
  if (s.length <= 16) return s;
  return `${s.slice(0, 8)}…${s.slice(-6)}`;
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
  onFleetChanged?: () => void;
}

export const MigrationsHubView: React.FC<MigrationsHubViewProps> = ({
  tenants,
  selectedTenantId = 'all',
  currentUser,
  onFleetChanged
}) => {
  const [providers, setProviders] = useState<MigrationProviderItem[]>([]);
  const [providersLoaded, setProvidersLoaded] = useState(false);
  const [providerId, setProviderId] = useState('meshcentral2');
  const [items, setItems] = useState<MigrationEndpointItem[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [confirmUninstallOpen, setConfirmUninstallOpen] = useState(false);
  const [resultsLog, setResultsLog] = useState<string[]>([]);
  const [serverOverrideUrl, setServerOverrideUrl] = useState('');

  // Self-contained MeshCentral 2 connection & import state (Super Admin only)
  const isSuperAdmin = checkIsSuperAdmin(currentUser);
  const [mcPanelOpen, setMcPanelOpen] = useState(true);
  const [mcUrl, setMcUrl] = useState('');
  const [mcToken, setMcToken] = useState('');
  const [mcHasSavedToken, setMcHasSavedToken] = useState(false);
  const [mcAllowSelfSigned, setMcAllowSelfSigned] = useState(false);
  const [mcConnected, setMcConnected] = useState(false);
  const [mcStatusMsg, setMcStatusMsg] = useState<string | null>(null);
  const [mcStatusErr, setMcStatusErr] = useState(false);
  const [mcBusy, setMcBusy] = useState<string | null>(null);
  const [mcShowTokenGen, setMcShowTokenGen] = useState(false);
  const [mcGenUser, setMcGenUser] = useState('');
  const [mcGenPass, setMcGenPass] = useState('');
  const [mcGenTotp, setMcGenTotp] = useState('');
  const [mcGroups, setMcGroups] = useState<MeshMigrationDiscoveredGroup[]>([]);
  const [mcAgents, setMcAgents] = useState<MeshMigrationDiscoveredAgent[]>([]);
  const [mcSelectedNodes, setMcSelectedNodes] = useState<string[]>([]);
  const [mcGroupMappings, setMcGroupMappings] = useState<Record<string, MeshMigrationGroupMapping>>({});
  const [meshQueue, setMeshQueue] = useState<MeshMigrationQueueItem[]>([]);
  const [cancellingQueueId, setCancellingQueueId] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<MigrationEndpointItem | null>(null);
  const [cleanupTarget, setCleanupTarget] = useState<MigrationEndpointItem | null>(null);
  const [confirmResyncOpen, setConfirmResyncOpen] = useState(false);
  const tableSort = useTableSort<'hostname' | 'client' | 'transport' | 'status' | 'stage'>();

  useEffect(() => {
    if (!isSuperAdmin || providerId !== 'meshcentral2') return;
    let cancelled = false;
    fetchMeshMigrationConfig()
      .then((cfg) => {
        if (cancelled) return;
        setMcUrl(cfg.url || '');
        setMcHasSavedToken(Boolean(cfg.hasToken));
        setMcAllowSelfSigned(Boolean(cfg.allowSelfSigned));
        setMcConnected(Boolean(cfg.connected));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isSuperAdmin, providerId]);

  const handleMcGenerateToken = async () => {
    if (!mcUrl.trim() || !mcGenUser.trim() || !mcGenPass) {
      setMcStatusErr(true);
      setMcStatusMsg('Enter MeshCentral URL, username, and password to generate a Login Token.');
      return;
    }
    setMcBusy('token');
    setMcStatusMsg(null);
    try {
      const res = await generateMeshMigrationToken({
        url: mcUrl.trim(),
        username: mcGenUser.trim(),
        password: mcGenPass,
        totp: mcGenTotp.trim() || undefined,
        tokenName: 'Vitrine Migration',
        allowSelfSigned: mcAllowSelfSigned
      });
      if (res.success && res.combined) {
        setMcToken(res.combined);
        setMcHasSavedToken(true);
        setMcGenPass('');
        setMcGenTotp('');
        setMcShowTokenGen(false);
        setMcStatusErr(false);
        setMcStatusMsg('Generated persistent Login Token. Click "Test & Discover" to list groups and endpoints.');
      } else {
        setMcStatusErr(true);
        setMcStatusMsg(res.error || 'Failed to generate Login Token.');
      }
    } catch (err) {
      setMcStatusErr(true);
      setMcStatusMsg(err instanceof Error ? err.message : 'Failed to generate Login Token.');
    } finally {
      setMcBusy(null);
    }
  };

  const handleMcDiscover = async () => {
    setMcBusy('discover');
    setMcStatusMsg(null);
    try {
      const report = await testDiscoverMeshMigration({
        url: mcUrl.trim() || undefined,
        apiToken: mcToken.trim() || undefined,
        allowSelfSigned: mcAllowSelfSigned
      });
      if (!report.reachable || !report.authenticated) {
        setMcStatusErr(true);
        setMcStatusMsg(report.error || 'Unable to authenticate with MeshCentral 2.');
        setMcGroups([]);
        setMcAgents([]);
        return;
      }
      const discoveredGroups = report.groups || [];
      const discoveredAgents = report.agents || [];
      setMcGroups(discoveredGroups);
      setMcAgents(discoveredAgents);
      setMcSelectedNodes(discoveredAgents.map((a) => a.nodeId));
      const initialMappings: Record<string, MeshMigrationGroupMapping> = {};
      const seenMeshIds = new Set<string>();
      for (const g of discoveredGroups) {
        if (!g.meshid) continue;
        seenMeshIds.add(g.meshid);
        const match = tenants.find((t) => t.name.trim().toLowerCase() === String(g.name || '').trim().toLowerCase());
        initialMappings[g.meshid] = match
          ? { mode: 'existing', tenantId: match.id }
          : { mode: 'create', newTenantName: g.name || 'Imported Client' };
      }
      for (const a of discoveredAgents) {
        if (!a.meshId || seenMeshIds.has(a.meshId)) continue;
        seenMeshIds.add(a.meshId);
        const match = tenants.find((t) => t.name.trim().toLowerCase() === String(a.meshName || '').trim().toLowerCase());
        initialMappings[a.meshId] = match
          ? { mode: 'existing', tenantId: match.id }
          : { mode: 'create', newTenantName: a.meshName || 'Imported Client' };
      }
      setMcGroupMappings(initialMappings);
      setMcStatusErr(false);
      setMcStatusMsg(`Discovered ${discoveredGroups.length} group(s) and ${discoveredAgents.length} endpoint(s) in ${report.latencyMs}ms.`);
    } catch (err) {
      setMcStatusErr(true);
      setMcStatusMsg(err instanceof Error ? err.message : 'Discovery failed.');
    } finally {
      setMcBusy(null);
    }
  };

  const setGroupMapping = (meshId: string, patch: Partial<MeshMigrationGroupMapping>) => {
    setMcGroupMappings((prev) => {
      const current = prev[meshId] || { mode: 'create', newTenantName: '' };
      const next: MeshMigrationGroupMapping = { ...current, ...patch };
      return { ...prev, [meshId]: next };
    });
    if (patch.mode === 'skip') {
      const groupNodeIds = new Set(mcAgents.filter((a) => a.meshId === meshId).map((a) => a.nodeId));
      setMcSelectedNodes((prev) => prev.filter((id) => !groupNodeIds.has(id)));
    } else if (patch.mode) {
      const groupNodeIds = mcAgents.filter((a) => a.meshId === meshId).map((a) => a.nodeId);
      setMcSelectedNodes((prev) => Array.from(new Set([...prev, ...groupNodeIds])));
    }
  };

  const unifiedDiscoveredGroups = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of mcAgents) {
      if (a.meshId) counts.set(a.meshId, (counts.get(a.meshId) || 0) + 1);
    }
    const map = new Map<string, { meshid: string; name: string; count: number }>();
    for (const g of mcGroups) {
      if (!g.meshid) continue;
      map.set(g.meshid, {
        meshid: g.meshid,
        name: g.name || g.meshid,
        count: counts.get(g.meshid) ?? g.deviceCount ?? 0
      });
    }
    for (const a of mcAgents) {
      if (!a.meshId || map.has(a.meshId)) continue;
      map.set(a.meshId, {
        meshid: a.meshId,
        name: a.meshName || a.meshId,
        count: counts.get(a.meshId) || 0
      });
    }
    return Array.from(map.values());
  }, [mcGroups, mcAgents]);

  const handleMcImport = async () => {
    setMcBusy('import');
    setMcStatusMsg(null);
    try {
      const res = await importMeshMigrationNodes({
        url: mcUrl.trim() || undefined,
        apiToken: mcToken.trim() || undefined,
        allowSelfSigned: mcAllowSelfSigned,
        selectedNodeIds: mcSelectedNodes,
        groupMappings: mcGroupMappings
      });
      if (res.success) {
        setMcConnected(true);
        setMcHasSavedToken(true);
        setMcToken('');
        setMcStatusErr(false);
        const createdPart =
          res.createdTenants && res.createdTenants > 0 ? ` and created ${res.createdTenants} new client(s)` : '';
        const skippedPart =
          res.skippedCount && res.skippedCount > 0 ? ` (${res.skippedCount} skipped)` : '';
        setMcStatusMsg(
          `Imported ${res.importedCount || 0} of ${res.totalDiscovered || 0} endpoint(s)${createdPart}${skippedPart} into the migration queue.`
        );
        onFleetChanged?.();
        await handleScan(providerId);
      } else {
        setMcStatusErr(true);
        setMcStatusMsg(res.error || 'Import failed.');
      }
    } catch (err) {
      setMcStatusErr(true);
      setMcStatusMsg(err instanceof Error ? err.message : 'Import failed.');
    } finally {
      setMcBusy(null);
    }
  };

  const handleMcDisconnect = async (clearCredentials: boolean) => {
    setMcBusy('disconnect');
    try {
      await disconnectMeshMigration(clearCredentials);
      setMcConnected(false);
      if (clearCredentials) {
        setMcUrl('');
        setMcToken('');
        setMcHasSavedToken(false);
        setMcGroups([]);
        setMcAgents([]);
        setMcSelectedNodes([]);
        setMcGroupMappings({});
      }
      setMcStatusErr(false);
      setMcStatusMsg(clearCredentials ? 'Disconnected and cleared saved MeshCentral credentials.' : 'Disconnected from MeshCentral.');
    } catch (err) {
      setMcStatusErr(true);
      setMcStatusMsg(err instanceof Error ? err.message : 'Disconnect failed.');
    } finally {
      setMcBusy(null);
    }
  };

  const handleScan = useCallback(async (pid = providerId) => {
    if (!pid) return;
    setBusyAction('scan');
    try {
      const [list, queueItems] = await Promise.all([
        scanMigrationProvider(pid, selectedTenantId),
        pid === 'meshcentral2' ? fetchMeshMigrationQueue().catch(() => [] as MeshMigrationQueueItem[]) : Promise.resolve([] as MeshMigrationQueueItem[])
      ]);
      setItems(list as unknown as MigrationEndpointItem[]);
      if (pid === 'meshcentral2') {
        setMeshQueue(Array.isArray(queueItems) ? queueItems : []);
      } else {
        setMeshQueue([]);
      }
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
    Promise.all([
      scanMigrationProvider(providerId, selectedTenantId),
      providerId === 'meshcentral2'
        ? fetchMeshMigrationQueue().catch(() => [] as MeshMigrationQueueItem[])
        : Promise.resolve([] as MeshMigrationQueueItem[])
    ])
      .then(([list, queueItems]) => {
        if (cancelled) return;
        setItems(list as unknown as MigrationEndpointItem[]);
        setMeshQueue(providerId === 'meshcentral2' && Array.isArray(queueItems) ? queueItems : []);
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

  const queueByDeviceId = React.useMemo(() => {
    const map = new Map<string, MeshMigrationQueueItem>();
    for (const q of meshQueue) {
      if (q.status === 'pending_online' || q.status === 'deploying') {
        map.set(q.device_id, q);
      }
    }
    return map;
  }, [meshQueue]);

  const handleCancelQueueItem = async (deviceId: string, hostname?: string) => {
    setCancellingQueueId(deviceId);
    try {
      const res = await cancelMeshMigrationQueueItem(deviceId);
      if (res.success) {
        setMeshQueue((prev) => prev.filter((q) => q.device_id !== deviceId));
        setResultsLog((prev) => [
          `${hostname || deviceId}: ✓ Cancelled queued auto-push`,
          ...prev
        ]);
        onFleetChanged?.();
      } else {
        setResultsLog((prev) => [
          `${hostname || deviceId}: ⚠ ${res.error || 'Failed to cancel queued push'}`,
          ...prev
        ]);
      }
    } catch (err: unknown) {
      setResultsLog((prev) => [
        `${hostname || deviceId}: ⚠ ${err instanceof Error ? err.message : 'Failed to cancel queued push'}`,
        ...prev
      ]);
    } finally {
      setCancellingQueueId(null);
    }
  };

  const handleRefreshMeshStatus = async () => {
    setBusyAction('refresh-mesh');
    try {
      const res = await refreshMeshMigrationStatus({
        url: mcUrl.trim() || undefined,
        apiToken: mcToken.trim() || undefined,
        allowSelfSigned: mcAllowSelfSigned
      });
      if (!res.success) {
        setResultsLog((prev) => [`⚠ MeshCentral status refresh failed: ${res.error || 'Request failed'}`, ...prev]);
        return;
      }
      const staleHint =
        res.staleCount && res.staleCount > 0
          ? ` • ${res.staleCount} stale imported endpoint(s) no longer in MeshCentral (use Resync to remove)`
          : '';
      const queueHint =
        res.triggeredQueueCount && res.triggeredQueueCount > 0
          ? ` • Triggered ${res.triggeredQueueCount} pending auto-deploy(s)`
          : '';
      setResultsLog((prev) => [
        `✓ Refreshed MeshCentral status: ${res.onlineCount ?? 0} online, ${res.offlineCount ?? 0} offline${staleHint}${queueHint}`,
        ...prev
      ]);
      await handleScan(providerId);
    } catch (err: unknown) {
      setResultsLog((prev) => [
        `⚠ MeshCentral status refresh failed: ${err instanceof Error ? err.message : 'Request failed'}`,
        ...prev
      ]);
    } finally {
      setBusyAction(null);
    }
  };

  const handleResyncMeshEndpoints = async () => {
    setBusyAction('resync-mesh');
    try {
      const res = await resyncMeshMigrationEndpoints({
        url: mcUrl.trim() || undefined,
        apiToken: mcToken.trim() || undefined,
        allowSelfSigned: mcAllowSelfSigned
      });
      if (!res.success) {
        setResultsLog((prev) => [`⚠ MeshCentral resync failed: ${res.error || 'Request failed'}`, ...prev]);
        return;
      }
      const removedIds = new Set(res.removedDeviceIds || []);
      if (removedIds.size > 0) {
        setSelectedIds((prev) => prev.filter((id) => !removedIds.has(id)));
      }
      const summary =
        res.removedCount && res.removedCount > 0
          ? `Removed ${res.removedCount} stale endpoint(s) (${(res.removedHostnames || []).join(', ')})`
          : 'All imported endpoints still exist in MeshCentral';
      setResultsLog((prev) => [
        `✓ Resync complete: ${summary} • ${res.onlineCount ?? 0} online, ${res.offlineCount ?? 0} offline`,
        ...prev
      ]);
      await handleScan(providerId);
      onFleetChanged?.();
    } catch (err: unknown) {
      setResultsLog((prev) => [
        `⚠ MeshCentral resync failed: ${err instanceof Error ? err.message : 'Request failed'}`,
        ...prev
      ]);
    } finally {
      setBusyAction(null);
    }
  };

  const handleRemoveImportedDevice = async (target: MigrationEndpointItem) => {
    setBusyAction('remove-device');
    try {
      const res = await deleteImportedMeshMigrationDevice(target.deviceId);
      if (!res.success) {
        setResultsLog((prev) => [
          `${target.hostname}: ⚠ ${res.error || 'Failed to remove imported endpoint'}`,
          ...prev
        ]);
        return;
      }
      setSelectedIds((prev) => prev.filter((id) => id !== target.deviceId));
      setResultsLog((prev) => [
        `${target.hostname}: ✓ Removed imported endpoint from migration list`,
        ...prev
      ]);
      await handleScan(providerId);
      onFleetChanged?.();
    } catch (err: unknown) {
      setResultsLog((prev) => [
        `${target.hostname}: ⚠ ${err instanceof Error ? err.message : 'Failed to remove imported endpoint'}`,
        ...prev
      ]);
    } finally {
      setBusyAction(null);
    }
  };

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
      onFleetChanged?.();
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
  const activeMigrationItems = items.filter((i) => i.stage !== 'migrated_clean');
  const legacyCount = items.filter((i) => i.stage === 'legacy_only').length;
  const offlineCount = items.filter((i) => i.stage === 'native_offline').length;
  const dualCount = items.filter((i) => i.stage === 'dual_stack_unverified' || i.stage === 'native_verified' || i.stage === 'native_offline').length;
  const cleanCount = items.filter((i) => i.stage === 'migrated_clean').length;

  const runSingleDeviceStep = async (action: 'deploy' | 'verify' | 'uninstall', target: MigrationEndpointItem) => {
    setBusyAction(`${action}-${target.deviceId}`);
    try {
      if (action === 'deploy') {
        const res = (await deployMigrationNativeAgents(providerId, [target.deviceId], serverOverrideUrl.trim() || undefined)) as unknown as MigrationStepResult[];
        setResultsLog((prev) => [...res.map((r) => `${r.hostname}: ${r.dispatched ? '✓' : '⚠'} ${r.message || ''}`), ...prev]);
      } else if (action === 'verify') {
        const res = (await verifyMigrationHealth(providerId, [target.deviceId])) as unknown as MigrationStepResult[];
        setResultsLog((prev) => [...res.map((r) => `${r.hostname}: ${r.verified ? '✓ HEALTHY' : '⚠ FAILED'} — ${r.detail || ''}`), ...prev]);
      } else {
        const res = (await uninstallLegacyMigrationAgents(providerId, [target.deviceId])) as unknown as MigrationStepResult[];
        setResultsLog((prev) => [...res.map((r) => `${r.hostname}: ${r.removed ? '✓ UNINSTALLED' : '⚠ SKIPPED'} — ${r.detail || ''}`), ...prev]);
        setSelectedIds((prev) => prev.filter((id) => id !== target.deviceId));
      }
      await handleScan(providerId);
      onFleetChanged?.();
    } catch (err: unknown) {
      setResultsLog((prev) => [`${target.hostname}: ⚠ ${err instanceof Error ? err.message : 'Request failed'}`, ...prev]);
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }} id="migrations-hub-view">
      <div className="glass-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.55rem', fontWeight: 700, margin: 0, display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <ArrowRightLeft size={24} color="var(--primary)" />
            <span>Agent Migrations Hub</span>
          </h2>
          <span style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>
            {activeProvider?.description || 'Phased migration workflow from MeshCentral to the native Vitrine agent with automatic health verification before removing legacy software.'}
          </span>
        </div>
      </div>

      {isSuperAdmin && providerId === 'meshcentral2' && (
        <div className="glass-card" style={{ padding: '1rem 1.25rem' }}>
          <button
            type="button"
            onClick={() => setMcPanelOpen((v) => !v)}
            style={{
              width: '100%',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              background: 'none',
              border: 'none',
              color: 'inherit',
              padding: 0,
              cursor: 'pointer',
              textAlign: 'left'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
              <Plug size={17} color="var(--primary)" />
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>Connect &amp; Import from MeshCentral 2</div>
                <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                  Connect to an existing MeshCentral 2 server to discover groups, import endpoints, monitor online status, and deploy the native Vitrine agent.
                </div>
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
              <span className={`status-pill ${mcConnected ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.7rem' }}>
                {mcConnected ? 'Connected' : 'Disconnected'}
              </span>
              {mcPanelOpen ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
            </div>
          </button>

          {mcPanelOpen && (
            <div style={{ marginTop: '1rem', paddingTop: '1rem', borderTop: '1px solid var(--glass-border)', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 1fr auto', gap: '0.75rem', alignItems: 'end' }}>
                <div className="form-group">
                  <label className="form-label" style={{ fontSize: '0.76rem' }}>MeshCentral Server URL</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="https://mesh.example.com"
                    value={mcUrl}
                    onChange={(e) => setMcUrl(e.target.value)}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label" style={{ fontSize: '0.76rem' }}>API Login Token</label>
                  <input
                    type="password"
                    className="glass-input"
                    placeholder={mcHasSavedToken ? 'Saved (leave blank to keep)' : '~t:TokenUser:TokenPass or user:pass'}
                    value={mcToken}
                    onChange={(e) => setMcToken(e.target.value)}
                  />
                </div>
                <button type="button" className="btn-glass" style={{ height: '38px', fontSize: '0.78rem' }} onClick={() => setMcShowTokenGen((v) => !v)}>
                  <KeyRound size={14} /> {mcShowTokenGen ? 'Hide' : 'Auto-Generate Token'}
                </button>
              </div>

              {mcShowTokenGen && (
                <div style={{ background: 'rgba(148, 163, 184, 0.07)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.85rem', display: 'grid', gridTemplateColumns: '1fr 1fr 0.7fr auto', gap: '0.6rem', alignItems: 'end' }}>
                  <div className="form-group">
                    <label className="form-label" style={{ fontSize: '0.72rem' }}>Admin Username</label>
                    <input type="text" className="glass-input" value={mcGenUser} onChange={(e) => setMcGenUser(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label className="form-label" style={{ fontSize: '0.72rem' }}>Admin Password</label>
                    <input type="password" className="glass-input" placeholder="Not stored" value={mcGenPass} onChange={(e) => setMcGenPass(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label className="form-label" style={{ fontSize: '0.72rem' }}>2FA OTP (optional)</label>
                    <input type="text" className="glass-input" placeholder="123456" value={mcGenTotp} onChange={(e) => setMcGenTotp(e.target.value)} />
                  </div>
                  <button type="button" className="btn-glass btn-primary" disabled={Boolean(mcBusy)} onClick={handleMcGenerateToken} style={{ height: '38px', fontSize: '0.76rem' }}>
                    {mcBusy === 'token' ? 'Generating...' : 'Generate'}
                  </button>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                  <input type="checkbox" checked={mcAllowSelfSigned} onChange={(e) => setMcAllowSelfSigned(e.target.checked)} />
                  <span>Allow self-signed TLS certificate</span>
                </label>
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <button type="button" className="btn-glass btn-primary" disabled={Boolean(mcBusy)} onClick={handleMcDiscover}>
                    <Search size={14} /> {mcBusy === 'discover' ? 'Discovering...' : 'Test & Discover'}
                  </button>
                  <button type="button" className="btn-glass" disabled={Boolean(mcBusy) || (!mcConnected && !mcHasSavedToken)} onClick={() => handleMcDisconnect(true)}>
                    <Unplug size={14} /> Disconnect &amp; Clear
                  </button>
                </div>
              </div>

              {mcStatusMsg && (
                <div style={{ fontSize: '0.78rem', color: mcStatusErr ? 'var(--accent-danger)' : 'var(--accent-success)', fontWeight: 500 }}>
                  {mcStatusMsg}
                </div>
              )}

              {mcAgents.length > 0 && (
                <div style={{ borderTop: '1px solid var(--glass-border)', paddingTop: '0.85rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                  {unifiedDiscoveredGroups.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                        <div>
                          <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>Group &rarr; Vitrine Client Mapping Matrix</div>
                          <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>
                            Choose how each MeshCentral group maps to a Vitrine client. Tip: giving two groups the same new client name merges them into one client.
                          </div>
                        </div>
                        <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ fontSize: '0.72rem', padding: '0.28rem 0.6rem' }}
                            onClick={() => {
                              const next: Record<string, MeshMigrationGroupMapping> = {};
                              for (const g of unifiedDiscoveredGroups) {
                                next[g.meshid] = { mode: 'create', newTenantName: g.name };
                              }
                              setMcGroupMappings(next);
                              setMcSelectedNodes(mcAgents.map((a) => a.nodeId));
                            }}
                          >
                            Create New Client for All
                          </button>
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ fontSize: '0.72rem', padding: '0.28rem 0.6rem' }}
                            onClick={() => {
                              const next: Record<string, MeshMigrationGroupMapping> = {};
                              for (const g of unifiedDiscoveredGroups) {
                                next[g.meshid] = { mode: 'unassigned' };
                              }
                              setMcGroupMappings(next);
                              setMcSelectedNodes(mcAgents.map((a) => a.nodeId));
                            }}
                          >
                            Unassigned for All
                          </button>
                        </div>
                      </div>
                      <div style={{ border: '1px solid var(--glass-border)', borderRadius: '6px', overflowX: 'auto' }}>
                        <table className="glass-table" style={{ fontSize: '0.78rem' }}>
                          <thead>
                            <tr>
                              <th>MeshCentral Group</th>
                              <th style={{ width: '215px' }}>Import Action</th>
                              <th>Target Vitrine Client</th>
                            </tr>
                          </thead>
                          <tbody>
                            {unifiedDiscoveredGroups.map((g) => {
                              const mapping = mcGroupMappings[g.meshid] || { mode: 'create', newTenantName: g.name };
                              return (
                                <tr key={g.meshid}>
                                  <td>
                                    <div style={{ fontWeight: 600 }}>{g.name}</div>
                                    <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>{g.count} endpoint(s)</div>
                                  </td>
                                  <td>
                                    <select
                                      className="glass-select"
                                      style={{ fontSize: '0.76rem', padding: '0.28rem 0.5rem' }}
                                      value={mapping.mode}
                                      onChange={(e) => {
                                        const mode = e.target.value as MeshMigrationGroupMapping['mode'];
                                        setGroupMapping(g.meshid, {
                                          mode,
                                          newTenantName: mode === 'create' ? mapping.newTenantName || g.name : mapping.newTenantName,
                                          tenantId: mode === 'existing' ? mapping.tenantId || tenants[0]?.id || '' : mapping.tenantId
                                        });
                                      }}
                                    >
                                      <option value="create">Create New Vitrine Client</option>
                                      <option value="existing" disabled={tenants.length === 0}>
                                        Map to Existing Client
                                      </option>
                                      <option value="unassigned">Unassigned Endpoints</option>
                                      <option value="skip">Skip Group</option>
                                    </select>
                                  </td>
                                  <td>
                                    {mapping.mode === 'create' && (
                                      <input
                                        type="text"
                                        className="glass-input"
                                        style={{ fontSize: '0.76rem', padding: '0.28rem 0.55rem' }}
                                        placeholder="New client name"
                                        value={mapping.newTenantName ?? g.name}
                                        onChange={(e) => setGroupMapping(g.meshid, { newTenantName: e.target.value })}
                                      />
                                    )}
                                    {mapping.mode === 'existing' && (
                                      <select
                                        className="glass-select"
                                        style={{ fontSize: '0.76rem', padding: '0.28rem 0.5rem' }}
                                        value={mapping.tenantId || ''}
                                        onChange={(e) => setGroupMapping(g.meshid, { tenantId: e.target.value })}
                                      >
                                        <option value="">-- Select Existing Client --</option>
                                        {tenants.map((t) => (
                                          <option key={t.id} value={t.id}>
                                            {t.name}
                                          </option>
                                        ))}
                                      </select>
                                    )}
                                    {mapping.mode === 'unassigned' && (
                                      <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>
                                        Will import under &ldquo;Unassigned Endpoints&rdquo;
                                      </span>
                                    )}
                                    {mapping.mode === 'skip' && (
                                      <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>
                                        Endpoints in this group will be skipped
                                      </span>
                                    )}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                    <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      {unifiedDiscoveredGroups.length} group(s) • Selected {mcSelectedNodes.length} / {mcAgents.length} endpoint(s)
                    </span>
                    <button type="button" className="btn-glass btn-primary" disabled={Boolean(mcBusy) || mcSelectedNodes.length === 0} onClick={handleMcImport}>
                      <Download size={14} /> {mcBusy === 'import' ? 'Importing...' : `Import Selected (${mcSelectedNodes.length})`}
                    </button>
                  </div>
                  <div style={{ maxHeight: '220px', overflowY: 'auto', border: '1px solid var(--glass-border)', borderRadius: '6px' }}>
                    <table className="glass-table" style={{ fontSize: '0.78rem' }}>
                      <thead>
                        <tr>
                          <th style={{ width: '32px' }}>
                            <input
                              type="checkbox"
                              checked={mcSelectedNodes.length === mcAgents.length}
                              onChange={(e) => setMcSelectedNodes(e.target.checked ? mcAgents.map((a) => a.nodeId) : [])}
                            />
                          </th>
                          <th>Hostname</th>
                          <th>Group</th>
                          <th>Target Client</th>
                          <th>OS</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {mcAgents.map((a) => {
                          const gm = a.meshId ? mcGroupMappings[a.meshId] : undefined;
                          const targetLabel =
                            gm?.mode === 'skip'
                              ? 'Skipped'
                              : gm?.mode === 'unassigned'
                                ? 'Unassigned Endpoints'
                                : gm?.mode === 'existing'
                                  ? tenants.find((t) => t.id === gm.tenantId)?.name || 'Existing Client'
                                  : gm?.newTenantName || a.meshName || 'Imported Client';
                          return (
                            <tr key={a.nodeId}>
                              <td>
                                <input
                                  type="checkbox"
                                  checked={mcSelectedNodes.includes(a.nodeId)}
                                  onChange={(e) =>
                                    setMcSelectedNodes((prev) =>
                                      e.target.checked ? [...prev, a.nodeId] : prev.filter((id) => id !== a.nodeId)
                                    )
                                  }
                                />
                              </td>
                              <td>
                                <div>{a.hostname}</div>
                                {a.nodeId && (
                                  <div style={{ fontSize: '0.66rem', color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }} title={a.nodeId}>
                                    ID: {shortenMeshNodeId(a.nodeId)}
                                  </div>
                                )}
                              </td>
                              <td>{a.meshName}</td>
                              <td style={{ color: gm?.mode === 'skip' ? 'var(--text-dim)' : 'var(--primary)' }}>{targetLabel}</td>
                              <td>{formatOsLabel(a.osType)}</td>
                              <td>{a.online ? 'Online' : 'Offline'}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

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
          {isSuperAdmin && providerId === 'meshcentral2' && (
            <>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.75rem' }}
                disabled={Boolean(busyAction)}
                onClick={() => void handleRefreshMeshStatus()}
                title="Refresh live online/offline status from MeshCentral for imported endpoints"
              >
                <RefreshCw size={13} className={busyAction === 'refresh-mesh' ? 'spin' : ''} />{' '}
                {busyAction === 'refresh-mesh' ? 'Refreshing...' : 'Refresh Mesh Status'}
              </button>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.75rem' }}
                disabled={Boolean(busyAction)}
                onClick={() => setConfirmResyncOpen(true)}
                title="Check imported endpoints against MeshCentral and automatically remove stale un-enrolled entries"
              >
                <RotateCw size={13} className={busyAction === 'resync-mesh' ? 'spin' : ''} />{' '}
                {busyAction === 'resync-mesh' ? 'Resyncing...' : 'Resync'}
              </button>
            </>
          )}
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

      <div className="glass-card glass-card-table">
        <div className="table-wrapper" style={{ border: 'none' }}>
          <table className="glass-table">
            <thead>
              <tr>
                <th style={{ width: '36px' }}></th>
                <SortableTh label="Hostname" columnKey="hostname" activeKey={tableSort.sortKey} direction={tableSort.sortDir} onSort={tableSort.toggleSort} />
                <SortableTh label="Client / OS" columnKey="client" activeKey={tableSort.sortKey} direction={tableSort.sortDir} onSort={tableSort.toggleSort} />
                <SortableTh label="Connection Mode" columnKey="transport" activeKey={tableSort.sortKey} direction={tableSort.sortDir} onSort={tableSort.toggleSort} />
                <SortableTh label="Agent Status" columnKey="status" activeKey={tableSort.sortKey} direction={tableSort.sortDir} onSort={tableSort.toggleSort} />
                <SortableTh label="Migration Stage" columnKey="stage" activeKey={tableSort.sortKey} direction={tableSort.sortDir} onSort={tableSort.toggleSort} />
                {isSuperAdmin && providerId === 'meshcentral2' && <th style={{ textAlign: 'right', width: '96px' }}>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {activeMigrationItems.length === 0 ? (
                <tr>
                  <td colSpan={isSuperAdmin && providerId === 'meshcentral2' ? 7 : 6} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                    No endpoints pending migration.
                  </td>
                </tr>
              ) : (
                tableSort.sortItems(activeMigrationItems, (item, key) => {
                  switch (key) {
                    case 'hostname': return item.hostname || '';
                    case 'client': return `${item.tenantName || ''} ${item.osType || ''}`;
                    case 'transport': return item.agentTransport || '';
                    case 'status': return item.migrationStatus || (item.nativeWssConnected ? 'vitrine_verified' : item.meshOnline ? 'mesh_online' : 'offline');
                    case 'stage': return item.stage || '';
                  }
                }).map((item) => {
                  const checked = selectedIds.includes(item.deviceId);
                  const queuedEntry = queueByDeviceId.get(item.deviceId);
                  const canRemoveImported =
                    isSuperAdmin &&
                    providerId === 'meshcentral2' &&
                    item.stage === 'legacy_only' &&
                    !item.nativeWssConnected &&
                    !item.companionInstalled;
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
                  const shortNode = shortenMeshNodeId(item.meshNodeId);
                  return (
                    <tr key={item.deviceId}>
                      <td>
                        <input type="checkbox" checked={checked} onChange={() => toggleId(item.deviceId)} />
                      </td>
                      <td>
                        <strong>{item.hostname}</strong>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
                          <span>{item.ipAddress || '—'}</span>
                          {shortNode && (
                            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.67rem', opacity: 0.85 }} title={item.meshNodeId || undefined}>
                              ID: {shortNode}
                            </span>
                          )}
                        </div>
                      </td>
                      <td style={{ fontSize: '0.82rem' }}>
                        {item.tenantName} • {formatOsLabel(item.osType)}
                      </td>
                      <td style={{ fontSize: '0.82rem' }}>
                        {transportLabel}
                      </td>
                      <td>
                        {item.migrationStatus === 'vitrine_verified' || (item.nativeWssConnected && item.stage !== 'dual_stack_unverified') ? (
                          <span className="status-pill status-online" style={{ fontSize: '0.7rem' }}>
                            <CheckCircle2 size={11} /> Vitrine Verified
                          </span>
                        ) : item.migrationStatus === 'vitrine_deployed' || item.stage === 'dual_stack_unverified' ? (
                          <span className="status-pill status-info" style={{ fontSize: '0.7rem' }}>
                            <ShieldCheck size={11} /> Vitrine Deployed
                          </span>
                        ) : item.migrationStatus === 'vitrine_offline' || item.stage === 'native_offline' ? (
                          <span className="status-pill status-offline" style={{ fontSize: '0.7rem' }}>
                            <AlertTriangle size={11} /> Vitrine Offline
                          </span>
                        ) : queuedEntry || item.migrationStatus === 'pending_deploy' ? (
                          <span
                            className="status-pill status-info"
                            style={{ fontSize: '0.7rem' }}
                            title={
                              queuedEntry?.last_error
                                ? `Pending Auto-Push (Attempts: ${queuedEntry.attempts}) — Last error: ${queuedEntry.last_error}`
                                : 'Vitrine monitors MeshCentral periodically and automatically deploys once this endpoint comes online.'
                            }
                          >
                            <Clock size={11} />{' '}
                            {queuedEntry?.status === 'deploying'
                              ? 'Deploying Vitrine'
                              : item.meshOnline
                                ? 'Pending Deploy (Mesh Online)'
                                : 'Pending Deploy (Mesh Offline)'}
                          </span>
                        ) : item.migrationStatus === 'mesh_online' || item.meshOnline ? (
                          <span className="status-pill status-reboot" style={{ fontSize: '0.7rem' }}>
                            <CheckCircle2 size={11} /> MeshCentral Online
                          </span>
                        ) : (
                          <span className="status-pill status-offline" style={{ fontSize: '0.7rem' }}>
                            <AlertTriangle size={11} /> Offline
                          </span>
                        )}
                      </td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                          <span
                            className={`status-pill ${item.stage === 'migrated_clean' ? 'status-online' : item.stage === 'native_verified' ? 'status-info' : item.stage === 'native_offline' ? 'status-offline' : 'status-reboot'}`}
                            style={{ fontSize: '0.7rem' }}
                          >
                            {formatMigrationStage(item.stage)}
                          </span>
                          {queuedEntry && (
                            <button
                              type="button"
                              className="btn-glass"
                              style={{ fontSize: '0.66rem', padding: '0.12rem 0.42rem', color: 'var(--accent-danger)' }}
                              disabled={cancellingQueueId === item.deviceId}
                              onClick={() => void handleCancelQueueItem(item.deviceId, item.hostname)}
                              title="Cancel queued auto-push"
                            >
                              <X size={10} /> {cancellingQueueId === item.deviceId ? 'Cancelling...' : 'Cancel Queue'}
                            </button>
                          )}
                        </div>
                      </td>
                      {isSuperAdmin && providerId === 'meshcentral2' && (
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <div style={{ display: 'inline-flex', gap: '0.35rem', alignItems: 'center', justifyContent: 'flex-end' }}>
                            {item.stage === 'legacy_only' && (
                              <button
                                type="button"
                                className="btn-glass"
                                style={{ fontSize: '0.68rem', padding: '0.2rem 0.5rem', color: 'var(--primary)' }}
                                disabled={Boolean(busyAction)}
                                onClick={() => void runSingleDeviceStep('deploy', item)}
                                title="Deploy native Vitrine agent to this endpoint"
                              >
                                <Rocket size={12} /> {busyAction === `deploy-${item.deviceId}` ? 'Deploying...' : 'Deploy'}
                              </button>
                            )}
                            {item.stage === 'dual_stack_unverified' && (
                              <button
                                type="button"
                                className="btn-glass btn-primary"
                                style={{ fontSize: '0.68rem', padding: '0.2rem 0.55rem' }}
                                disabled={Boolean(busyAction)}
                                onClick={() => void runSingleDeviceStep('verify', item)}
                                title="Test bidirectional WSS, command, and telemetry communication"
                              >
                                <ShieldCheck size={12} /> {busyAction === `verify-${item.deviceId}` ? 'Verifying...' : 'Verify'}
                              </button>
                            )}
                            {item.stage === 'native_verified' && (
                              <button
                                type="button"
                                className="btn-glass btn-danger"
                                style={{ fontSize: '0.68rem', padding: '0.2rem 0.5rem' }}
                                disabled={Boolean(busyAction)}
                                onClick={() => setCleanupTarget(item)}
                                title="Uninstall legacy MeshAgent and remove this completed device from the migration list"
                              >
                                <CheckCircle2 size={12} /> Cleanup
                              </button>
                            )}
                            {canRemoveImported && (
                              <button
                                type="button"
                                className="btn-glass"
                                style={{ fontSize: '0.68rem', padding: '0.2rem 0.5rem', color: 'var(--accent-danger)' }}
                                disabled={Boolean(busyAction)}
                                onClick={() => setRemoveTarget(item)}
                                title={queuedEntry ? 'Remove imported endpoint and cancel pending auto-deploy' : 'Remove imported endpoint from migration list'}
                              >
                                <Trash2 size={12} /> Remove
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
      <ConfirmActionModal
        isOpen={Boolean(removeTarget)}
        onClose={() => {
          if (busyAction !== 'remove-device') setRemoveTarget(null);
        }}
        onConfirm={async () => {
          if (removeTarget) {
            await handleRemoveImportedDevice(removeTarget);
          }
          setRemoveTarget(null);
        }}
        title="Remove Imported Endpoint"
        description={
          removeTarget
            ? `Remove "${removeTarget.hostname}" from the migration list?${
                queueByDeviceId.has(removeTarget.deviceId)
                  ? ' This will also cancel its pending automatic Vitrine deployment.'
                  : ''
              } Endpoints with a deployed or verified Vitrine agent cannot be removed here.`
            : ''
        }
        confirmLabel="Remove Endpoint"
        variant="danger"
        loading={busyAction === 'remove-device'}
      />
      <ConfirmActionModal
        isOpen={Boolean(cleanupTarget)}
        onClose={() => {
          if (!busyAction?.startsWith('uninstall-')) setCleanupTarget(null);
        }}
        onConfirm={async () => {
          if (cleanupTarget) {
            await runSingleDeviceStep('uninstall', cleanupTarget);
          }
          setCleanupTarget(null);
        }}
        title="Cleanup Legacy Agent & Complete Migration"
        description={
          cleanupTarget
            ? `Uninstall legacy MeshAgent on "${cleanupTarget.hostname}" and remove it from the migration list? Its native Vitrine agent has already been verified.`
            : ''
        }
        confirmLabel="Cleanup & Complete"
        variant="danger"
        loading={Boolean(busyAction?.startsWith('uninstall-'))}
      />
      <ConfirmActionModal
        isOpen={confirmResyncOpen}
        onClose={() => {
          if (busyAction !== 'resync-mesh') setConfirmResyncOpen(false);
        }}
        onConfirm={async () => {
          await handleResyncMeshEndpoints();
          setConfirmResyncOpen(false);
        }}
        title="Resync with MeshCentral"
        description="Check all imported endpoints without a Vitrine agent against the connected MeshCentral server. Any endpoint that no longer exists in MeshCentral will be removed automatically (and any pending deploy cancelled). Online/offline statuses will also be refreshed."
        confirmLabel="Resync Now"
        variant="warning"
        loading={busyAction === 'resync-mesh'}
      />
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
