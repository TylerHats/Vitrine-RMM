import React from 'react';
import { RotateCw, Trash2 } from 'lucide-react';
import type { Device, SoftwareItem } from '../../types/index.js';
import { formatFixed } from './helpers.js';

interface SoftwareTabProps {
  deviceStatus: Device['status'];
  canMutate: boolean;
  softwareItems: SoftwareItem[];
  runningDeepScan: boolean;
  onDeepTelemetryScan: () => void;
  softActionMsg: string | null;
  upgradingSoftId: string | null;
  uninstallingSoftId: string | null;
  onUpgradeSoftware: (soft: SoftwareItem) => void;
  onRequestUninstallSoftware: (soft: SoftwareItem) => void;
}

interface NormalizedCveEntry {
  id: string;
  severity?: string;
}

function normalizeCveList(raw: unknown): NormalizedCveEntry[] {
  if (!raw) return [];
  let items: unknown[] = [];
  if (Array.isArray(raw)) {
    items = raw;
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    if (trimmed.startsWith('[')) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (Array.isArray(parsed)) items = parsed;
      } catch {
        items = trimmed.split(',');
      }
    } else {
      items = trimmed.split(',');
    }
  }
  const out: NormalizedCveEntry[] = [];
  for (const entry of items) {
    if (typeof entry === 'string') {
      const id = entry.trim();
      if (id) out.push({ id });
    } else if (entry && typeof entry === 'object') {
      const rec = entry as Record<string, unknown>;
      const rawId = rec.id ?? rec.cve ?? rec.cve_id;
      const id = typeof rawId === 'string' ? rawId.trim() : '';
      if (id) {
        const sev = typeof rec.severity === 'string' ? rec.severity : undefined;
        out.push({ id, severity: sev });
      }
    }
  }
  return out;
}

export const SoftwareTab: React.FC<SoftwareTabProps> = ({
  deviceStatus,
  canMutate,
  softwareItems,
  runningDeepScan,
  onDeepTelemetryScan,
  softActionMsg,
  upgradingSoftId,
  uninstallingSoftId,
  onUpgradeSoftware,
  onRequestUninstallSoftware
}) => {
  const highCveCount = softwareItems.filter((s) => Number(s.highest_cvss ?? 0) >= 7.0).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div className="glass-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>
            Installed Software
          </h3>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
            Applications and packages reported by the agent. Vulnerability (CVE) matching is not available yet, so packages are not checked against CVE databases.
          </span>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
          {canMutate && deviceStatus === 'online' && (
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.74rem' }}
              disabled={runningDeepScan}
              onClick={onDeepTelemetryScan}
            >
              <RotateCw size={12} className={runningDeepScan ? 'spin' : ''} />{' '}
              {runningDeepScan ? 'Scanning Packages...' : 'Rescan Packages'}
            </button>
          )}
          {softwareItems.some((s) => Number(s.cve_count ?? 0) > 0) ? (
            <span className="status-pill status-isolated" style={{ fontSize: '0.72rem' }}>
              {highCveCount} High/Critical CVEs
            </span>
          ) : (
            <span className="status-pill" style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
              CVE check not available
            </span>
          )}
        </div>
      </div>

      {softActionMsg && (
        <div
          style={{
            padding: '0.65rem 0.9rem',
            borderRadius: '8px',
            fontSize: '0.8rem',
            background: softActionMsg.startsWith('✓') ? 'rgba(16,185,129,0.12)' : 'rgba(239,68,68,0.12)',
            border: `1px solid ${softActionMsg.startsWith('✓') ? 'rgba(16,185,129,0.35)' : 'rgba(239,68,68,0.35)'}`,
            color: softActionMsg.startsWith('✓') ? 'var(--accent-success)' : 'var(--accent-danger)'
          }}
        >
          {softActionMsg}
        </div>
      )}

      <div className="glass-card" style={{ padding: 0 }}>
        <div className="table-wrapper" style={{ border: 'none', borderRadius: 0 }}>
          <table className="glass-table">
            <thead>
              <tr>
                <th>Application</th>
                <th>Publisher</th>
                <th>Installed Version</th>
                <th>Known CVEs</th>
                <th>Auto-Patchable</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {softwareItems.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                    No software inventory collected yet.
                  </td>
                </tr>
              ) : (
                softwareItems.map((soft) => {
                  const cvss = Number(soft.highest_cvss ?? 0);
                  const hasHighCve = cvss >= 7.0;
                  const cves = normalizeCveList((soft as unknown as { cve_list?: unknown }).cve_list);
                  return (
                    <tr key={soft.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                          <strong>{soft.name}</strong>
                          {soft.package_manager && (
                            <span
                              className="status-pill"
                              style={{
                                fontSize: '0.65rem',
                                background: 'rgba(56,189,248,0.1)',
                                color: 'var(--primary)',
                                border: '1px solid rgba(56,189,248,0.25)'
                              }}
                            >
                              {soft.package_manager}
                            </span>
                          )}
                        </div>
                      </td>
                      <td style={{ color: 'var(--text-dim)', fontSize: '0.82rem' }}>
                        {soft.publisher && soft.publisher !== 'Installed Package' ? soft.publisher : 'Not reported'}
                      </td>
                      <td>
                        <code>{soft.version}</code>
                      </td>
                      <td>
                        {soft.cve_count > 0 ? (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <span
                              className="status-pill"
                              style={{
                                background: hasHighCve ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)',
                                color: hasHighCve ? 'var(--accent-danger)' : 'var(--accent-warning)',
                                border: `1px solid ${hasHighCve ? 'rgba(239, 68, 68, 0.4)' : 'rgba(245, 158, 11, 0.4)'}`,
                                fontSize: '0.72rem'
                              }}
                            >
                              CVSS {formatFixed(soft.highest_cvss, 1)} ({soft.cve_count} CVEs)
                            </span>
                            {cves[0] && (
                              <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                                {cves[0].id}
                                {cves[0].severity ? ` (${cves[0].severity})` : ''}
                              </span>
                            )}
                          </div>
                        ) : (
                          <span style={{ color: 'var(--text-dim)', fontSize: '0.78rem' }} title="This package has not been checked against a CVE database.">
                            Not checked
                          </span>
                        )}
                      </td>
                      <td>
                        {soft.auto_patchable ? (
                          <span style={{ color: 'var(--accent-success)', fontSize: '0.78rem' }}>
                            Supported{soft.package_manager ? ` (${soft.package_manager})` : ''}
                          </span>
                        ) : (
                          <span style={{ color: 'var(--text-dim)', fontSize: '0.78rem' }}>Manual update</span>
                        )}
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                          {soft.cve_count > 0 && canMutate && (
                            <button
                              type="button"
                              className="btn-glass btn-primary"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              disabled={upgradingSoftId === soft.id}
                              onClick={() => onUpgradeSoftware(soft)}
                            >
                              {upgradingSoftId === soft.id ? 'Patching...' : 'Auto-Remediate'}
                            </button>
                          )}
                          {canMutate && (
                            <button
                              type="button"
                              className="btn-glass btn-danger"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              disabled={uninstallingSoftId === soft.id}
                              onClick={() => onRequestUninstallSoftware(soft)}
                            >
                              <Trash2 size={11} />{' '}
                              {uninstallingSoftId === soft.id ? 'Uninstalling...' : 'Silent Uninstall'}
                            </button>
                          )}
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
    </div>
  );
};
