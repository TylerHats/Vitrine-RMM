import React, { useState } from 'react';
import { RotateCw, ShieldCheck, Trash2 } from 'lucide-react';
import type { Device, DeviceCveStatus, SoftwareItem } from '../../types/index.js';
import { formatFixed } from './helpers.js';
import { SortableTh, useTableSort } from '../../utils/tableSort.js';

interface SoftwareTabProps {
  deviceStatus: Device['status'];
  canMutate: boolean;
  softwareItems: SoftwareItem[];
  cveStatus: DeviceCveStatus | null;
  checkingCves: boolean;
  onCheckCves: () => void;
  refreshingLive: boolean;
  onLiveRefresh: () => void;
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
  refreshingLive,
  onLiveRefresh,
  softActionMsg,
  upgradingSoftId,
  uninstallingSoftId,
  onUpgradeSoftware,
  onRequestUninstallSoftware
}) => {
  const [expandedSoftId, setExpandedSoftId] = useState<string | null>(null);
  const softSort = useTableSort<'name' | 'publisher' | 'version' | 'cves' | 'autopatch'>();
  const sortedSoftwareItems = softSort.sortItems(softwareItems, (s, key) => {
    switch (key) {
      case 'name': return s.name || '';
      case 'publisher': return s.publisher || '';
      case 'version': return s.version || '';
      case 'cves': return Number(s.cve_count ?? 0);
      case 'autopatch': return Boolean(s.auto_patchable && s.update_provider);
    }
  });
  const isChecked = (s: SoftwareItem) => s.cve_check_status === 'checked';
  const vulnerableCount = softwareItems.filter((s) => isChecked(s) && Number(s.cve_count ?? 0) > 0).length;
  const highCveCount = softwareItems.filter((s) => isChecked(s) && Number(s.highest_cvss ?? 0) >= 7.0).length;
  const kevTotalCount = softwareItems.reduce((sum, s) => sum + Number(s.kev_count ?? 0), 0);
  const checkedCount = softwareItems.filter(isChecked).length;
  const lastChecked = cveStatus?.lastCheckedAt ? new Date(cveStatus.lastCheckedAt).toLocaleString() : null;
  const feedLabel = cveStatus?.source || 'OSV.dev / NIST NVD';
  const ecosystemsLabel = (cveStatus?.ecosystems || []).join(', ');

  let cveSummary: string;
  if (!cveStatus) {
    cveSummary = 'Vulnerability status unavailable.';
  } else if (!cveStatus.enabled) {
    cveSummary = (cveStatus as { disabledReason?: string | null }).disabledReason || 'CVE checks are turned off.';
  } else if (!cveStatus.supported) {
    cveSummary = cveStatus.reason || 'Packages on this system are not checked for CVEs.';
  } else if (cveStatus.running || cveStatus.queued) {
    cveSummary = `Checking packages against ${feedLabel}${ecosystemsLabel ? ` (${ecosystemsLabel})` : ''}...`;
  } else if (checkedCount === 0) {
    cveSummary = cveStatus.offline
      ? `${feedLabel} can't be reached right now, so packages haven't been checked yet.${cveStatus.lastError ? ` (${cveStatus.lastError})` : ''}`
      : `Packages haven't been checked against ${feedLabel}${ecosystemsLabel ? ` (${ecosystemsLabel})` : ''} yet.`;
  } else {
    cveSummary = `CVE data from ${feedLabel}${ecosystemsLabel ? ` (${ecosystemsLabel})` : ''}, last checked ${lastChecked}. CVSS is shown when published by the advisory feed.${
      cveStatus.offline ? ` ${feedLabel} can't be reached right now; showing the last results.` : ''
    }`;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div className="glass-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div>
          <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>
            Installed Software
          </h3>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
            Applications and packages reported by the agent. {cveSummary}
          </span>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
          {canMutate && deviceStatus === 'online' && (
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.74rem' }}
              disabled={refreshingLive}
              onClick={onLiveRefresh}
              id="software-live-refresh-btn"
            >
              <RotateCw size={12} className={refreshingLive ? 'spin' : ''} />{' '}
              {refreshingLive ? 'Refreshing Telemetry & Inventory...' : 'Refresh Live Telemetry & Inventory'}
            </button>
          )}
          {canMutate && cveStatus?.enabled && cveStatus.supported && softwareItems.length > 0 && (
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.74rem' }}
              disabled={checkingCves}
              onClick={onCheckCves}
              title={`Check installed packages against ${feedLabel} now`}
            >
              <ShieldCheck size={12} className={checkingCves ? 'spin' : ''} /> {checkingCves ? 'Checking CVEs...' : 'Check CVEs now'}
            </button>
          )}
          {vulnerableCount > 0 ? (
            <span className="status-pill status-isolated" style={{ fontSize: '0.72rem' }}>
              {vulnerableCount} package{vulnerableCount === 1 ? '' : 's'} with known CVEs
              {highCveCount > 0 ? ` (${highCveCount} CVSS 7+)` : ''}
              {kevTotalCount > 0 ? ` · ${kevTotalCount} CISA KEV` : ''}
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

      <div className="glass-card glass-card-table">
        <div className="table-wrapper" style={{ border: 'none' }}>
          <table className="glass-table">
            <thead>
              <tr>
                <SortableTh label="Application" columnKey="name" activeKey={softSort.sortKey} direction={softSort.sortDir} onSort={softSort.toggleSort} />
                <SortableTh label="Publisher" columnKey="publisher" activeKey={softSort.sortKey} direction={softSort.sortDir} onSort={softSort.toggleSort} />
                <SortableTh label="Installed Version" columnKey="version" activeKey={softSort.sortKey} direction={softSort.sortDir} onSort={softSort.toggleSort} />
                <SortableTh label="Known CVEs" columnKey="cves" activeKey={softSort.sortKey} direction={softSort.sortDir} onSort={softSort.toggleSort} />
                <SortableTh label="Auto-Patchable" columnKey="autopatch" activeKey={softSort.sortKey} direction={softSort.sortDir} onSort={softSort.toggleSort} />
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {sortedSoftwareItems.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                    No software inventory collected yet.
                  </td>
                </tr>
              ) : (
                sortedSoftwareItems.map((soft) => {
                  const cvss = Number(soft.highest_cvss ?? 0);
                  const hasHighCve = cvss >= 7.0;
                  const kevCount = Number(soft.kev_count ?? 0);
                  const cves = normalizeCveList((soft as unknown as { cve_list?: unknown }).cve_list);
                  const currentVer = String(soft.version || '').trim();
                  const availVer = String(soft.available_version || '').trim();
                  const hasAvailableUpdate = Boolean(availVer && availVer !== currentVer);
                  const providerName = soft.update_provider || soft.package_manager || '';
                  const isAutoPatchable = Boolean(soft.auto_patchable && soft.update_provider);
                  const canSilentUninstall = Boolean(soft.silent_uninstall_supported);
                  const showUpdateBtn = canMutate && (hasAvailableUpdate || (isChecked(soft) && soft.cve_count > 0));

                  return (
                    <tr key={soft.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                          <strong>{soft.name}</strong>
                          {(soft.update_provider || soft.package_manager) && (
                            <span
                              className="status-pill"
                              style={{
                                fontSize: '0.65rem',
                                background: 'rgba(56,189,248,0.1)',
                                color: 'var(--primary)',
                                border: '1px solid rgba(56,189,248,0.25)'
                              }}
                            >
                              {soft.update_provider || soft.package_manager}
                            </span>
                          )}
                        </div>
                      </td>
                      <td style={{ color: 'var(--text-dim)', fontSize: '0.82rem' }}>
                        {soft.publisher && soft.publisher !== 'Installed Package' ? soft.publisher : 'Not reported'}
                      </td>
                      <td>
                        {hasAvailableUpdate ? (
                          <span
                            className="version-diff-wrap"
                            title={`Installed: ${currentVer} → Available via ${providerName || 'package provider'}: ${availVer}`}
                          >
                            <code>{currentVer || '—'}</code>
                            <span className="version-arrow" aria-hidden="true">&gt;</span>
                            <code className="new-version-subtle">{availVer}</code>
                          </span>
                        ) : (
                          <code>{currentVer || '—'}</code>
                        )}
                      </td>
                      <td>
                        {!isChecked(soft) ? (
                          <span
                            style={{ color: 'var(--text-dim)', fontSize: '0.78rem' }}
                            title={soft.cve_check_note || (soft.cve_check_status === 'unsupported' ? 'Vulnerability feed has no data for this system.' : 'Waiting for the next CVE check.')}
                          >
                            Not checked
                          </span>
                        ) : soft.cve_count > 0 ? (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                            <button
                              type="button"
                              className="status-pill"
                              onClick={() => setExpandedSoftId(expandedSoftId === soft.id ? null : soft.id)}
                              title="Show matching vulnerability advisories"
                              style={{
                                cursor: 'pointer',
                                background: hasHighCve ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)',
                                color: hasHighCve ? 'var(--accent-danger)' : 'var(--accent-warning)',
                                border: `1px solid ${hasHighCve ? 'rgba(239, 68, 68, 0.4)' : 'rgba(245, 158, 11, 0.4)'}`,
                                fontSize: '0.72rem'
                              }}
                            >
                              {soft.cve_count} CVE{soft.cve_count === 1 ? '' : 's'}
                              {cvss > 0 ? ` · CVSS ${formatFixed(soft.highest_cvss, 1)}` : ''}
                            </button>
                            {kevCount > 0 && (
                              <span
                                className="status-pill status-isolated"
                                style={{ fontSize: '0.65rem', padding: '0.12rem 0.45rem' }}
                                title={`${kevCount} advisory/advisories listed in CISA Known Exploited Vulnerabilities (KEV) catalog`}
                              >
                                CISA KEV ({kevCount})
                              </span>
                            )}
                            {soft.cve_source && (
                              <span
                                className="status-pill"
                                style={{
                                  fontSize: '0.63rem',
                                  padding: '0.1rem 0.42rem',
                                  background: 'rgba(148, 163, 184, 0.12)',
                                  color: 'var(--text-muted)',
                                  border: '1px solid var(--glass-border)'
                                }}
                              >
                                {soft.cve_source.toUpperCase()}
                              </span>
                            )}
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
                            {soft.cve_details!.map((d) => {
                              const advisoryId = d.cves[0] || d.id;
                              const advisoryHref =
                                /^CVE-\d{4}-\d+$/i.test(advisoryId) && (d.source === 'nvd' || soft.cve_source === 'nvd')
                                  ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(advisoryId)}`
                                  : `https://osv.dev/vulnerability/${encodeURIComponent(d.id)}`;
                              return (
                                <li key={d.id}>
                                  <a href={advisoryHref} target="_blank" rel="noreferrer">
                                    {advisoryId}
                                  </a>
                                  {d.cvss != null ? ` CVSS ${formatFixed(d.cvss, 1)}` : ''}
                                  {d.severity ? ` (${d.severity})` : ''}
                                  {d.kev ? ' [CISA KEV]' : ''}
                                  {d.summary ? ` – ${d.summary}` : ''}
                                </li>
                              );
                            })}
                          </ul>
                        )}
                      </td>
                      <td>
                        {isAutoPatchable ? (
                          <span
                            style={{ color: 'var(--accent-success)', fontSize: '0.78rem', cursor: 'help' }}
                            title={`Automatically patchable via ${soft.update_provider}. When third-party auto-patching is enabled and not blocked by KB/Package Blocklist, Vitrine upgrades this package during scheduled patch windows or manual Auto-Patch runs.`}
                          >
                            Supported ({soft.update_provider})
                          </span>
                        ) : (
                          <span
                            style={{ color: 'var(--text-dim)', fontSize: '0.78rem' }}
                            title="No supported automated package provider mapping (winget/choco/apt/dnf/brew) matched this application."
                          >
                            Manual update
                          </span>
                        )}
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                          {showUpdateBtn && (
                            <button
                              type="button"
                              className="btn-glass btn-primary"
                              style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                              disabled={upgradingSoftId === soft.id}
                              onClick={() => onUpgradeSoftware(soft)}
                              title={
                                hasAvailableUpdate
                                  ? `Upgrade ${soft.name} from ${currentVer} to ${availVer}${providerName ? ` via ${providerName}` : ''}`
                                  : `Upgrade / remediate ${soft.name}`
                              }
                            >
                              {upgradingSoftId === soft.id ? 'Updating...' : 'Update'}
                            </button>
                          )}
                          {canMutate && canSilentUninstall && (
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
