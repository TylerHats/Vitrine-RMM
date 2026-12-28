import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { HardDrive, Plus, Trash2, Play, RotateCcw, FolderArchive } from 'lucide-react';
import { AuthUser, Device } from '../types/index.js';
import {
  fetchBackupStorageTargets,
  createBackupStorageTarget,
  deleteBackupStorageTarget,
  runDeviceResticBackup,
  fetchDeviceResticSnapshots,
  fetchDeviceResticSnapshotFiles,
  restoreDeviceResticSnapshot
} from '../services/api.js';
import { hasPermission } from '../utils/permissions.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';

interface BackupStorageTarget {
  id: string;
  name: string;
  target_type: 'local' | 'smb' | 'nfs' | 's3' | 'rest' | string;
  endpoint_or_path?: string;
  bucket_or_share?: string;
  retention_daily?: number;
  retention_weekly?: number;
}

interface ResticSnapshotItem {
  id: string;
  short_id?: string;
  hostname?: string;
  time?: string;
  paths?: string[];
}

function normalizeResticRestorePath(rawPath: string, osType?: Device['os_type']): string {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return osType === 'windows' ? 'C:\\VitrineRestore' : '/tmp/vitrine-restore';
  }
  if (/^[a-zA-Z]:/.test(trimmed) || /^\\\\/.test(trimmed)) {
    return trimmed;
  }
  if (osType !== 'windows' && !trimmed.startsWith('/')) {
    return `/${trimmed}`;
  }
  return trimmed;
}

interface BackupsViewProps {
  devices: Device[];
  selectedTenantId?: string;
  currentUser?: AuthUser | null;
}

export const BackupsView: React.FC<BackupsViewProps> = ({ devices, selectedTenantId = 'all', currentUser }) => {
  const canMutate = hasPermission(currentUser, 'backups:manage');
  const [targets, setTargets] = useState<BackupStorageTarget[]>([]);
  const [name, setName] = useState('');
  const [targetType, setTargetType] = useState<'local' | 'smb' | 'nfs' | 's3' | 'rest'>('s3');
  const [endpointOrPath, setEndpointOrPath] = useState('');
  const [bucketOrShare, setBucketOrShare] = useState('');
  const [username, setUsername] = useState('');
  const [secret, setSecret] = useState('');
  const [resticPw, setResticPw] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedDeviceId, setSelectedDeviceId] = useState('');
  const [selectedTargetId, setSelectedTargetId] = useState('');
  const [snapshots, setSnapshots] = useState<ResticSnapshotItem[]>([]);
  const [restorePathOverride, setRestorePathOverride] = useState<string | null>(null);
  const [browsingSnapshotId, setBrowsingSnapshotId] = useState<string | null>(null);
  const [snapshotFiles, setSnapshotFiles] = useState<Array<{ path: string; name: string; type: string; size?: number }>>([]);
  const [selectedFiles, setSelectedFiles] = useState<string[]>([]);
  const [fileFilter, setFileFilter] = useState('');
  const [busy, setBusy] = useState(false);
  const [deleteTargetConfirm, setDeleteTargetConfirm] = useState<BackupStorageTarget | null>(null);
  const [deletingTarget, setDeletingTarget] = useState(false);

  const scopedOnlineDevices = useMemo(
    () =>
      devices.filter(
        (d) =>
          d.status === 'online' &&
          (d.lifecycle_state || 'active') !== 'archived' &&
          (selectedTenantId === 'all' || d.tenant_id === selectedTenantId)
      ),
    [devices, selectedTenantId]
  );

  const effectiveDeviceId = scopedOnlineDevices.some((d) => d.id === selectedDeviceId)
    ? selectedDeviceId
    : scopedOnlineDevices[0]?.id || '';
  const selectedDevice = scopedOnlineDevices.find((d) => d.id === effectiveDeviceId) || null;
  const effectiveTargetId = targets.some((t) => t.id === selectedTargetId)
    ? selectedTargetId
    : targets[0]?.id || '';
  const defaultRestorePath = selectedDevice?.os_type === 'windows' ? 'C:\\VitrineRestore' : '/tmp/vitrine-restore';
  const restorePath = restorePathOverride ?? defaultRestorePath;

  const load = useCallback(async () => {
    try {
      const list = await fetchBackupStorageTargets(selectedTenantId);
      setTargets(list as unknown as BackupStorageTarget[]);
    } catch {
      // Non-fatal
    }
  }, [selectedTenantId]);

  useEffect(() => {
    let active = true;
    fetchBackupStorageTargets(selectedTenantId)
      .then((list) => {
        if (active) setTargets(list as unknown as BackupStorageTarget[]);
      })
      .catch(() => {
        // Non-fatal
      });
    return () => {
      active = false;
    };
  }, [selectedTenantId]);

  const handleAddTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    const res = await createBackupStorageTarget({
      tenant_id: selectedTenantId !== 'all' ? selectedTenantId : null,
      name: name.trim(),
      target_type: targetType,
      endpoint_or_path: endpointOrPath.trim(),
      bucket_or_share: bucketOrShare.trim(),
      username: username.trim(),
      secret: secret.trim(),
      restic_password: resticPw.trim()
    });
    if (!res.success) {
      setNotice(`Error: ${res.error || 'Unable to create storage target'}`);
      return;
    }
    setName('');
    setEndpointOrPath('');
    setBucketOrShare('');
    setSecret('');
    setResticPw('');
    setNotice('✓ Encrypted backup target saved.');
    load();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }} id="endpoint-backups-view">
      <div>
        <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700 }}>
          Endpoint File &amp; Folder Backups
        </h2>
        <span style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>
          Configure local storage, SMB/NFS shares, S3/B2 cloud buckets, or append-only backup servers with encrypted snapshots and file recovery
        </span>
      </div>

      {notice && (
        <div
          className="glass-card"
          style={{
            padding: '0.75rem 1.15rem',
            borderColor: notice.startsWith('Error') ? 'rgba(239,68,68,0.4)' : 'rgba(16,185,129,0.4)',
            color: notice.startsWith('Error') ? 'var(--accent-danger)' : 'var(--accent-success)',
            fontSize: '0.84rem'
          }}
        >
          {notice}
        </div>
      )}

      {canMutate && (
        <div className="glass-card">
          <h3 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '0.85rem' }}>
            Add Backup Storage Target
          </h3>
          <form onSubmit={handleAddTarget} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '0.65rem', alignItems: 'end' }}>
            <div>
              <label className="form-label">Target Name</label>
              <input className="glass-input" required value={name} onChange={(e) => setName(e.target.value)} placeholder="Primary Cloud Vault" />
            </div>
            <div>
              <label className="form-label">Storage Provider</label>
              <select
                className="glass-select"
                value={targetType}
                onChange={(e) => setTargetType(e.target.value as 'local' | 'smb' | 'nfs' | 's3' | 'rest')}
              >
                <option value="s3">S3 / Backblaze / MinIO</option>
                <option value="rest">Append-Only Backup Server</option>
                <option value="smb">SMB / CIFS Network Share</option>
                <option value="nfs">NFS Export / Mount Path</option>
                <option value="local">Local / USB Path</option>
              </select>
            </div>
            <div>
              <label className="form-label">{targetType === 's3' || targetType === 'rest' ? 'Endpoint Host' : 'Repository Path'}</label>
              <input
                className="glass-input"
                required
                value={endpointOrPath}
                onChange={(e) => setEndpointOrPath(e.target.value)}
                placeholder={
                  targetType === 's3'
                    ? 's3.us-west-004.backblazeb2.com'
                    : targetType === 'rest'
                      ? 'backup.example.com:8000'
                      : targetType === 'smb'
                        ? '//fileserver.local/backups'
                        : '/mnt/backups/endpoints'
                }
              />
            </div>
            <div>
              <label className="form-label">Bucket / Subfolder</label>
              <input className="glass-input" value={bucketOrShare} onChange={(e) => setBucketOrShare(e.target.value)} placeholder="client-endpoint-backups" />
            </div>
            <div>
              <label className="form-label">Access Key / Username</label>
              <input className="glass-input" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Optional" />
            </div>
            <div>
              <label className="form-label">Secret Key / Share Password</label>
              <input type="password" className="glass-input" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="Encrypted at rest" />
            </div>
            <div>
              <label className="form-label">Repository Encryption Password *</label>
              <input type="password" required className="glass-input" value={resticPw} onChange={(e) => setResticPw(e.target.value)} placeholder="Required" />
            </div>
            <button type="submit" className="btn-glass btn-primary">
              <Plus size={14} /> Add Target
            </button>
          </form>
        </div>
      )}

      <div className="glass-card">
        <h3 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '0.75rem' }}>
          Configured Repositories ({targets.length})
        </h3>
        <div className="table-wrapper">
          <table className="glass-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Endpoint / Path</th>
                <th>Retention</th>
                <th style={{ textAlign: 'right' }}>Manage</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id}>
                  <td><strong>{t.name}</strong></td>
                  <td><span className="status-pill status-online" style={{ textTransform: 'uppercase', fontSize: '0.68rem' }}>{t.target_type}</span></td>
                  <td><code>{t.endpoint_or_path}{t.bucket_or_share ? `/${t.bucket_or_share}` : ''}</code></td>
                  <td style={{ fontSize: '0.76rem' }}>{t.retention_daily}d daily / {t.retention_weekly}w weekly</td>
                  <td style={{ textAlign: 'right' }}>
                    {canMutate && (
                      <button
                        type="button"
                        className="btn-glass btn-danger btn-icon"
                        onClick={() => setDeleteTargetConfirm(t)}
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {targets.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-muted)' }}>
                    <HardDrive size={18} style={{ verticalAlign: 'middle', marginRight: '0.45rem' }} />
                    No storage targets configured yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
        <h3 style={{ fontSize: '1rem', fontWeight: 600, margin: 0 }}>
          On-Demand Snapshot &amp; Restore Console
        </h3>
        <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <select
            className="glass-select"
            style={{ flex: 1, minWidth: '180px' }}
            value={effectiveDeviceId}
            onChange={(e) => {
              setSelectedDeviceId(e.target.value);
              setRestorePathOverride(null);
            }}
          >
            {scopedOnlineDevices.map((d) => (
              <option key={d.id} value={d.id}>{d.hostname} ({d.os_type})</option>
            ))}
          </select>
          <select className="glass-select" style={{ flex: 1, minWidth: '180px' }} value={effectiveTargetId} onChange={(e) => setSelectedTargetId(e.target.value)}>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>{t.name} ({t.target_type})</option>
            ))}
          </select>
          {canMutate && (
            <>
              <button
                type="button"
                className="btn-glass btn-primary"
                disabled={busy || !effectiveDeviceId || !effectiveTargetId}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await runDeviceResticBackup(effectiveDeviceId, { targetId: effectiveTargetId });
                    setNotice(res.success ? `Backup ${res.status}: ${res.output?.slice(0, 120) || 'OK'}` : `Error: ${res.error || 'Backup failed'}`);
                  } catch (err: unknown) {
                    setNotice(`Error: ${err instanceof Error ? err.message : 'Backup failed'}`);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <Play size={14} /> Run Snapshot Now
              </button>
              <button
                type="button"
                className="btn-glass"
                disabled={busy || !effectiveDeviceId || !effectiveTargetId}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await fetchDeviceResticSnapshots(effectiveDeviceId, effectiveTargetId);
                    if (res.error) {
                      setSnapshots([]);
                      setNotice(`Error: ${res.error}`);
                    } else {
                      setSnapshots((res.snapshots || []) as unknown as ResticSnapshotItem[]);
                      setNotice(`Loaded ${res.snapshots?.length || 0} snapshot(s).`);
                    }
                  } catch (err: unknown) {
                    setNotice(`Error: ${err instanceof Error ? err.message : 'Failed to load snapshots'}`);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <FolderArchive size={14} /> List Snapshots
              </button>
            </>
          )}
        </div>
        {snapshots.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              <span style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>Restore destination path:</span>
              <input
                className="glass-input"
                style={{ maxWidth: '280px', fontSize: '0.78rem' }}
                value={restorePath}
                onChange={(e) => setRestorePathOverride(e.target.value)}
              />
            </div>
            {snapshots.map((s) => (
              <div key={s.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.55rem 0.75rem', borderRadius: '6px', background: 'rgba(148,163,184,0.06)', fontSize: '0.78rem' }}>
                <div>
                  <code>{s.short_id || String(s.id).slice(0, 8)}</code> • <strong>{s.hostname}</strong> • {s.time}
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>{(s.paths || []).join(', ')}</div>
                </div>
                {canMutate && (
                  <div style={{ display: 'flex', gap: '0.4rem' }}>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.72rem' }}
                      disabled={busy}
                      onClick={async () => {
                        setBusy(true);
                        setBrowsingSnapshotId(s.short_id || s.id);
                        setSelectedFiles([]);
                        try {
                          const fRes = await fetchDeviceResticSnapshotFiles(effectiveDeviceId, s.short_id || s.id, effectiveTargetId);
                          if (fRes.error) {
                            setSnapshotFiles([]);
                            setNotice(`Error: ${fRes.error}`);
                          } else {
                            setSnapshotFiles(fRes.files || []);
                            setNotice(`Indexed ${fRes.files?.length || 0} item(s) in snapshot ${s.short_id || s.id}.`);
                          }
                        } catch (err: unknown) {
                          setNotice(`Error: ${err instanceof Error ? err.message : 'Failed to browse snapshot files'}`);
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      Browse Files
                    </button>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.72rem' }}
                      disabled={busy}
                      onClick={async () => {
                        const normalizedTarget = normalizeResticRestorePath(restorePath, selectedDevice?.os_type);
                        setBusy(true);
                        try {
                          const r = await restoreDeviceResticSnapshot(effectiveDeviceId, {
                            targetId: effectiveTargetId,
                            snapshotId: s.id,
                            restorePath: normalizedTarget
                          });
                          setNotice(r.success ? `✓ Snapshot restored to ${normalizedTarget}` : `Error: ${r.error || 'Restore failed'}`);
                        } catch (err: unknown) {
                          setNotice(`Error: ${err instanceof Error ? err.message : 'Restore failed'}`);
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      <RotateCcw size={12} /> Restore All
                    </button>
                  </div>
                )}
              </div>
            ))}
            {browsingSnapshotId && (
              <div style={{ marginTop: '0.5rem', padding: '0.75rem', borderRadius: '8px', background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <strong style={{ fontSize: '0.82rem' }}>
                    Granular File Browser — Snapshot <code>{browsingSnapshotId}</code>
                  </strong>
                  <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center' }}>
                    <input
                      className="glass-input"
                      style={{ padding: '0.2rem 0.5rem', fontSize: '0.74rem', width: '180px' }}
                      placeholder="Filter paths..."
                      value={fileFilter}
                      onChange={(e) => setFileFilter(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn-glass btn-primary"
                      style={{ fontSize: '0.72rem', padding: '0.22rem 0.6rem' }}
                      disabled={busy || selectedFiles.length === 0}
                      onClick={async () => {
                        const normalizedTarget = normalizeResticRestorePath(restorePath, selectedDevice?.os_type);
                        setBusy(true);
                        try {
                          const r = await restoreDeviceResticSnapshot(effectiveDeviceId, {
                            targetId: effectiveTargetId,
                            snapshotId: browsingSnapshotId,
                            restorePath: normalizedTarget,
                            includePaths: selectedFiles
                          });
                          setNotice(r.success ? `✓ Restored ${selectedFiles.length} item(s) to ${normalizedTarget}` : `Error: ${r.error || 'Restore failed'}`);
                        } catch (err: unknown) {
                          setNotice(`Error: ${err instanceof Error ? err.message : 'Restore failed'}`);
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      Restore Selected ({selectedFiles.length})
                    </button>
                  </div>
                </div>
                <div style={{ maxHeight: '190px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                  {snapshotFiles
                    .filter((f) => !fileFilter.trim() || f.path.toLowerCase().includes(fileFilter.toLowerCase()))
                    .slice(0, 120)
                    .map((f) => {
                      const checked = selectedFiles.includes(f.path);
                      return (
                        <label key={f.path} style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.74rem', cursor: 'pointer' }}>
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) =>
                              setSelectedFiles((prev) =>
                                e.target.checked ? Array.from(new Set([...prev, f.path])) : prev.filter((x) => x !== f.path)
                              )
                            }
                          />
                          <code>{f.path}</code>
                          <span style={{ color: 'var(--text-dim)', marginLeft: 'auto' }}>
                            {f.type}{typeof f.size === 'number' ? ` • ${Math.round(f.size / 1024)} KB` : ''}
                          </span>
                        </label>
                      );
                    })}
                  {snapshotFiles.length === 0 && (
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No file nodes indexed in snapshot.</div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      <ConfirmActionModal
        isOpen={Boolean(deleteTargetConfirm)}
        onClose={() => {
          if (!deletingTarget) setDeleteTargetConfirm(null);
        }}
        onConfirm={async () => {
          if (!deleteTargetConfirm || deletingTarget) return;
          setDeletingTarget(true);
          try {
            const delRes = await deleteBackupStorageTarget(deleteTargetConfirm.id);
            if ((delRes as { success?: boolean; error?: string })?.success === false) {
              setNotice(`Error: ${(delRes as { error?: string })?.error || 'Unable to delete backup target.'}`);
              return;
            }
            setNotice(`Removed backup storage target "${deleteTargetConfirm.name}".`);
            await load();
          } catch (err: unknown) {
            setNotice(`Error: ${err instanceof Error ? err.message : 'Unable to delete backup target.'}`);
          } finally {
            setDeletingTarget(false);
            setDeleteTargetConfirm(null);
          }
        }}
        title="Delete Backup Storage Target"
        description={`Remove backup storage target "${deleteTargetConfirm?.name || ''}" from Vitrine RMM? Existing snapshots in the remote repository are preserved, but endpoints can no longer back up to this target.`}
        confirmLabel="Delete Target"
        variant="danger"
        loading={deletingTarget}
      />
    </div>
  );
};
