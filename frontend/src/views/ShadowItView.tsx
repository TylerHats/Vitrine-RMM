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

interface ShadowItViewProps {
  selectedTenantId?: string;
  currentUser?: AuthUser | null;
}

export const ShadowItView: React.FC<ShadowItViewProps> = ({ selectedTenantId = 'all', currentUser }) => {
  const canMutate = canMutateFleet(currentUser);
  const [detections, setDetections] = useState<any[]>([]);
  const [scanning, setScanning] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(() => {
    fetchShadowItDetections(selectedTenantId).then(setDetections).catch(() => {});
  }, [selectedTenantId]);

  useEffect(() => {
    load();
  }, [load]);

  const handleScan = async () => {
    setScanning(true);
    setNotice(null);
    try {
      const res = await scanShadowIt(selectedTenantId);
      setDetections(res.detections || []);
      setNotice(`Scanned ${res.scannedDevices} active endpoint(s) — flagged ${res.flaggedCount} new unapproved tool(s).`);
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

      {notice && (
        <div className="glass-card" style={{ padding: '0.75rem 1.15rem', borderColor: 'rgba(56, 189, 248, 0.35)', color: '#38bdf8', fontSize: '0.84rem' }}>
          ✓ {notice}
        </div>
      )}

      <div className="glass-card">
        <div className="table-wrapper">
          <table className="glass-table">
            <thead>
              <tr>
                <th>Risk</th>
                <th>Detected Application</th>
                <th>Category</th>
                <th>Endpoint</th>
                <th>Client</th>
                <th>Status</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {detections.map((d) => (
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
                            style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem', color: '#34d399' }}
                            disabled={busyId === d.id}
                            onClick={async () => {
                              setBusyId(d.id);
                              try {
                                await updateShadowItStatus(d.id, 'approved');
                                load();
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
                              try {
                                await updateShadowItStatus(d.id, 'acknowledged');
                                load();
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
                            onClick={async () => {
                              setBusyId(d.id);
                              try {
                                const res = await remediateShadowItItem(d.id);
                                setNotice(
                                  res.success
                                    ? `Dispatched silent uninstall for "${d.app_name}" on ${d.hostname || d.device_id}.`
                                    : `Uninstall issue: ${res.error || res.output || 'Failed'}`
                                );
                                load();
                              } finally {
                                setBusyId(null);
                              }
                            }}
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
    </div>
  );
};
