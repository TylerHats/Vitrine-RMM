import React, { useState, useEffect, useCallback } from 'react';
import { ShieldAlert, Search, Trash2, CheckCircle2, Eye } from 'lucide-react';
import { AuthUser } from '../types/index.js';
import {
  fetchShadowItDetections,
  scanShadowIt,
  updateShadowItStatus,
  remediateShadowItItem
} from '../services/api.js';
import { canMutateFleet } from '../utils/permissions.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { FloatingToastStack } from '../components/FloatingToastStack.js';
import { SortableTh, useTableSort } from '../utils/tableSort.js';

interface ShadowItDetection {
  id: string;
  risk_level: string;
  app_name: string;
  detected_path?: string;
  category?: string;
  hostname?: string;
  device_id: string;
  tenant_name?: string;
  status: string;
}

interface ShadowItViewProps {
  selectedTenantId?: string;
  currentUser?: AuthUser | null;
}

export const ShadowItView: React.FC<ShadowItViewProps> = ({ selectedTenantId = 'all', currentUser }) => {
  const canMutate = canMutateFleet(currentUser);
  const [detections, setDetections] = useState<ShadowItDetection[]>([]);
  const [scanning, setScanning] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [noticeIsError, setNoticeIsError] = useState(false);
  const [uninstallConfirmTarget, setUninstallConfirmTarget] = useState<ShadowItDetection | null>(null);
  const detSort = useTableSort<'risk' | 'app' | 'category' | 'endpoint' | 'client' | 'status'>();
  const riskOrder = (r?: string) => (r === 'high' ? 3 : r === 'medium' ? 2 : r === 'low' ? 1 : 0);
  const sortedDetections = detSort.sortItems(detections, (d, key) => {
    switch (key) {
      case 'risk': return riskOrder(d.risk_level);
      case 'app': return d.app_name || '';
      case 'category': return d.category || '';
      case 'endpoint': return d.hostname || d.device_id || '';
      case 'client': return d.tenant_name || 'Global';
      case 'status': return d.status || '';
    }
  });

  const load = useCallback(async () => {
    try {
      const rows = await fetchShadowItDetections(selectedTenantId);
      setDetections(rows as unknown as ShadowItDetection[]);
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to load detections: ${err instanceof Error ? err.message : 'Request failed'}`);
    }
  }, [selectedTenantId]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(timer);
  }, [load]);

  const handleScan = async () => {
    setScanning(true);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await scanShadowIt(selectedTenantId);
      if (!res || (res as { success?: boolean }).success === false) {
        setNoticeIsError(true);
        setNotice(`Shadow IT scan failed: ${(res as { error?: string })?.error || 'Request failed'}`);
        return;
      }
      setDetections((res.detections || []) as unknown as ShadowItDetection[]);
      setNoticeIsError(false);
      const qCount = (res as { queuedOfflineCount?: number }).queuedOfflineCount ?? 0;
      setNotice(
        `Scanned ${res.scannedDevices ?? 0} online endpoint(s)${qCount > 0 ? `, queued ${qCount} offline` : ''} — flagged ${res.flaggedCount ?? 0} new unapproved tool(s).`
      );
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Shadow IT scan failed: ${err instanceof Error ? err.message : 'Request failed'}`);
    } finally {
      setScanning(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }} id="shadow-it-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700 }}>
            Rogue Tool &amp; Shadow IT Detector
          </h2>
          <span style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>
            Lightweight detection of unapproved remote access tools, unauthorized VPN tunnels, and P2P utilities across endpoints
          </span>
        </div>
        {canMutate && (
          <button type="button" className="btn-glass btn-primary" onClick={handleScan} disabled={scanning}>
            <Search size={15} /> {scanning ? 'Scanning Fleet...' : 'Scan Inventory Now'}
          </button>
        )}
      </div>

      <FloatingToastStack
        items={
          notice
            ? [
                {
                  id: 'shadow-it-notice',
                  message: notice,
                  tone: noticeIsError ? 'error' : 'info',
                  onDismiss: () => setNotice(null)
                }
              ]
            : []
        }
      />

      <div className="glass-card">
        <div className="table-wrapper">
          <table className="glass-table">
            <thead>
              <tr>
                <SortableTh label="Risk" columnKey="risk" activeKey={detSort.sortKey} direction={detSort.sortDir} onSort={detSort.toggleSort} />
                <SortableTh label="Detected Application" columnKey="app" activeKey={detSort.sortKey} direction={detSort.sortDir} onSort={detSort.toggleSort} />
                <SortableTh label="Category" columnKey="category" activeKey={detSort.sortKey} direction={detSort.sortDir} onSort={detSort.toggleSort} />
                <SortableTh label="Endpoint" columnKey="endpoint" activeKey={detSort.sortKey} direction={detSort.sortDir} onSort={detSort.toggleSort} />
                <SortableTh label="Client" columnKey="client" activeKey={detSort.sortKey} direction={detSort.sortDir} onSort={detSort.toggleSort} />
                <SortableTh label="Status" columnKey="status" activeKey={detSort.sortKey} direction={detSort.sortDir} onSort={detSort.toggleSort} />
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {sortedDetections.map((d) => (
                <tr key={d.id}>
                  <td>
                    <span
                      className={`status-pill ${
                        d.risk_level === 'high' ? 'status-isolated' : d.risk_level === 'medium' ? 'status-reboot' : 'status-online'
                      }`}
                      style={{ fontSize: '0.68rem', textTransform: 'uppercase' }}
                    >
                      {String(d.risk_level || '').replace(/\b\w/g, (c) => c.toUpperCase())}
                    </span>
                  </td>
                  <td>
                    <strong>{d.app_name}</strong>
                    <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>{d.detected_path}</div>
                  </td>
                  <td style={{ fontSize: '0.76rem' }}>{String(d.category || '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())}</td>
                  <td><strong>{d.hostname || d.device_id}</strong></td>
                  <td style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{d.tenant_name || 'Global'}</td>
                  <td>
                    <span className={`status-pill ${d.status === 'approved' || d.status === 'remediated' ? 'status-online' : 'status-reboot'}`} style={{ fontSize: '0.68rem' }}>
                      {String(d.status || '').replace(/\b\w/g, (c) => c.toUpperCase())}
                    </span>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    {canMutate && (
                      <div style={{ display: 'flex', gap: '0.35rem', justifyContent: 'flex-end' }}>
                        {d.status !== 'approved' && (
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem', color: 'var(--accent-success)' }}
                            disabled={busyId === d.id}
                            onClick={async () => {
                              setBusyId(d.id);
                              setNotice(null);
                              setNoticeIsError(false);
                              try {
                                await updateShadowItStatus(d.id, 'approved');
                                await load();
                              } catch (err: unknown) {
                                setNoticeIsError(true);
                                setNotice(`Failed to approve tool: ${err instanceof Error ? err.message : 'Request failed'}`);
                              } finally {
                                setBusyId(null);
                              }
                            }}
                          >
                            <CheckCircle2 size={12} /> Approve
                          </button>
                        )}
                        {d.status === 'detected' && (
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem' }}
                            disabled={busyId === d.id}
                            onClick={async () => {
                              setBusyId(d.id);
                              setNotice(null);
                              setNoticeIsError(false);
                              try {
                                await updateShadowItStatus(d.id, 'acknowledged');
                                await load();
                              } catch (err: unknown) {
                                setNoticeIsError(true);
                                setNotice(`Failed to acknowledge detection: ${err instanceof Error ? err.message : 'Request failed'}`);
                              } finally {
                                setBusyId(null);
                              }
                            }}
                          >
                            <Eye size={12} /> Acknowledge
                          </button>
                        )}
                        {d.status !== 'remediated' && (
                          <button
                            type="button"
                            className="btn-glass btn-danger"
                            style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem' }}
                            disabled={busyId === d.id}
                            onClick={() => setUninstallConfirmTarget(d)}
                          >
                            <Trash2 size={12} /> Uninstall
                          </button>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {detections.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-muted)' }}>
                    <ShieldAlert size={20} style={{ verticalAlign: 'middle', marginRight: '0.5rem' }} />
                    No unapproved tools detected. Click <strong>Scan Inventory Now</strong> to inspect installed software across the fleet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmActionModal
        isOpen={Boolean(uninstallConfirmTarget)}
        onClose={() => {
          if (!busyId) setUninstallConfirmTarget(null);
        }}
        onConfirm={async () => {
          if (!uninstallConfirmTarget || busyId) return;
          const target = uninstallConfirmTarget;
          setBusyId(target.id);
          try {
            const res = await remediateShadowItItem(target.id);
            const ok = res.success !== false;
            setNoticeIsError(!ok);
            setNotice(
              ok
                ? `Dispatched silent uninstall for "${target.app_name}" on ${target.hostname || target.device_id}.`
                : `Uninstall issue: ${res.error || res.output || 'Failed'}`
            );
            await load();
          } catch (err: unknown) {
            setNoticeIsError(true);
            setNotice(`Uninstall issue: ${err instanceof Error ? err.message : 'Failed'}`);
          } finally {
            setBusyId(null);
            setUninstallConfirmTarget(null);
          }
        }}
        title="Confirm Silent Software Uninstall"
        description={`Dispatch a silent uninstall command for "${uninstallConfirmTarget?.app_name || ''}" on endpoint "${uninstallConfirmTarget?.hostname || uninstallConfirmTarget?.device_id || ''}"?`}
        confirmLabel="Uninstall Now"
        variant="danger"
        loading={Boolean(uninstallConfirmTarget && busyId === uninstallConfirmTarget.id)}
      />
    </div>
  );
};
