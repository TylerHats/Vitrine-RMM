import React, { useState } from 'react';
import { RotateCw, ShieldCheck, Trash2 } from 'lucide-react';
import type { Device, DeviceCveStatus, SoftwareItem } from '../../types/index.js';
import { formatFixed } from './helpers.js';

interface SoftwareTabProps {
  deviceStatus: Device['status'];
  canMutate: boolean;
  softwareItems: SoftwareItem[];
  cveStatus: DeviceCveStatus | null;
  checkingCves: boolean;
  onCheckCves: () => void;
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
  cveStatus,
  checkingCves,
  onCheckCves,
  runningDeepScan,
  onDeepTelemetryScan,
  softActionMsg,
  upgradingSoftId,
  uninstallingSoftId,
  onUpgradeSoftware,
  onRequestUninstallSoftware
}) => {
  const [expandedSoftId, setExpandedSoftId] = useState<string | null>(null);
  const isChecked = (s: SoftwareItem) => s.cve_check_status === 'checked';
  const vulnerableCount = softwareItems.filter((s) => isChecked(s) && Number(s.cve_count ?? 0) > 0).length;
  const highCveCount = softwareItems.filter((s) => isChecked(s) && Number(s.highest_cvss ?? 0) >= 7.0).length;
  const checkedCount = softwareItems.filter(isChecked).length;
  const lastChecked = cveStatus?.lastCheckedAt ? new Date(cveStatus.lastCheckedAt).toLocaleString() : null;

  let cveSummary: string;
  if (!cveStatus) {
    cveSummary = 'Vulnerability status unavailable.';
  } else if (!cveStatus.enabled) {
    cveSummary = (cveStatus as { disabledReason?: string | null }).disabledReason || 'CVE checks are turned off.';
  } else if (!cveStatus.supported) {
    cveSummary = cveStatus.reason || 'Packages on this system are not checked for CVEs.';
  } else if (cveStatus.running || cveStatus.queued) {
    cveSummary = `Checking packages against OSV.dev (${cveStatus.ecosystems.join(', ')})...`;
  } else if (checkedCount === 0) {
    cveSummary = cveStatus.offline
      ? `OSV.dev can't be reached right now, so packages haven't been checked yet.${cveStatus.lastError ? ` (${cveStatus.lastError})` : ''}`
      : `Packages haven't been checked against OSV.dev (${cveStatus.ecosystems.join(', ')}) yet.`;
  } else {
    cveSummary = `CVE data from OSV.dev (${cveStatus.ecosystems.join(', ')}), last checked ${lastChecked}. CVSS is shown only when OSV publishes a score.${
      cveStatus.offline ? " OSV.dev can't be reached right now; showing the last results." : ''
    }`;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div className="glass-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>
            Installed Software
          </h3>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
            Applications and packages reported by the agent. {cveSummary}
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
          {canMutate && cveStatus?.enabled && cveStatus.supported && softwareItems.length > 0 && (
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.74rem' }}
              disabled={checkingCves}
              onClick={onCheckCves}
              title="Check installed packages against OSV.dev now"
            >
              <ShieldCheck size={12} className={checkingCves ? 'spin' : ''} /> {checkingCves ? 'Checking CVEs...' : 'Check CVEs now'}
            </button>
          )}
          {vulnerableCount > 0 ? (
            <span className="status-pill status-isolated" style={{ fontSize: '0.72rem' }}>
              {vulnerableCount} package{vulnerableCount === 1 ? '' : 's'} with known CVEs
              {highCveCount > 0 ? ` (${highCveCount} CVSS 7+)` : ''}
            </span>
          ) : checkedCount > 0 ? (
            <span className="status-pill status-online" style={{ fontSize: '0.72rem' }}>
              No known CVEs
            </span>
          ) : (
            <span className="status-pill" style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
              Not checked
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
                        {!isChecked(soft) ? (
                          <span
                            style={{ color: 'var(--text-dim)', fontSize: '0.78rem' }}
                            title={soft.cve_check_note || (soft.cve_check_status === 'unsupported' ? 'OSV.dev has no data for this system.' : 'Waiting for the next CVE check.')}
                          >
                            Not checked
                          </span>
                        ) : soft.cve_count > 0 ? (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                            <button
                              type="button"
                              className="status-pill"
                              onClick={() => setExpandedSoftId(expandedSoftId === soft.id ? null : soft.id)}
                              title="Show the advisories"
                              style={{
                                cursor: 'pointer',
                                background: hasHighCve ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)',
                                color: hasHighCve ? 'var(--accent-danger)' : 'var(--accent-warning)',
                                border: `1px solid ${hasHighCve ? 'rgba(239, 68, 68, 0.4)' : 'rgba(245, 158, 11, 0.4)'}`,
                                fontSize: '0.72rem'
                              }}
                            >
                              {soft.cve_count} CVE{soft.cve_count === 1 ? '' : 's'}
                              {cvss > 0 ? ` · CVSS ${formatFixed(soft.highest_cvss, 1)}` : ' · no CVSS from OSV'}
                            </button>
                            {cves[0] && (
                              <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                                {cves[0].id}
                                {cves.length > 1 ? ` +${cves.length - 1} more` : ''}
                              </span>
                            )}
                          </div>
                        ) : (
                          <span style={{ color: 'var(--accent-success)', fontSize: '0.78rem' }} title={soft.cve_check_note || undefined}>
                            None known
                          </span>
                        )}
                        {expandedSoftId === soft.id && (soft.cve_details?.length ?? 0) > 0 && (
                          <ul style={{ margin: '0.4rem 0 0', paddingLeft: '1rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                            {soft.cve_details!.map((d) => (
                              <li key={d.id}>
                                <a href={`https://osv.dev/vulnerability/${encodeURIComponent(d.id)}`} target="_blank" rel="noreferrer">
                                  {d.cves[0] || d.id}
                                </a>
                                {d.cvss != null ? ` CVSS ${formatFixed(d.cvss, 1)}` : ''}
                                {d.severity ? ` (${d.severity})` : ''}
                                {d.summary ? ` – ${d.summary}` : ''}
                              </li>
                            ))}
                          </ul>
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
                          {isChecked(soft) && soft.cve_count > 0 && canMutate && (
                            <button
                              type="button"
                              className="btn-glass btn-primary"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              disabled={upgradingSoftId === soft.id}
                              onClick={() => onUpgradeSoftware(soft)}
                            >
                              {upgradingSoftId === soft.id ? 'Updating...' : 'Update package'}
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
