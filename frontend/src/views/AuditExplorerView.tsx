import React, { useState, useEffect, useCallback } from 'react';
import { ScrollText, Search, Download, RefreshCw, ShieldCheck, AlertTriangle, Anchor } from 'lucide-react';
import { AuditChainAnchor, AuditLogRecord, AuditVerifyResult } from '../types/index.js';
import {
  fetchAuditAnchors,
  fetchAuditLogs,
  fetchAuthStatus,
  getAuditExportUrl,
  triggerAuditChainAnchor,
  verifyAuditLogChain
} from '../services/api.js';
import { isSuperAdmin } from '../utils/permissions.js';
import { MfaChallengeModal } from '../components/MfaChallengeModal.js';
import { SortableTh, useTableSort } from '../utils/tableSort.js';

export const AuditExplorerView: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [search, setSearch] = useState('');
  const [username, setUsername] = useState('');
  const [action, setAction] = useState('');
  const [limit, setLimit] = useState(200);
  const [loading, setLoading] = useState(false);
  const [verifyRes, setVerifyRes] = useState<AuditVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [latestAnchor, setLatestAnchor] = useState<AuditChainAnchor | null>(null);
  const [canAnchor, setCanAnchor] = useState(false);
  const [anchoring, setAnchoring] = useState(false);
  const [anchorNotice, setAnchorNotice] = useState<string | null>(null);
  const [anchorNoticeIsError, setAnchorNoticeIsError] = useState(false);
  const [showAnchorMfa, setShowAnchorMfa] = useState(false);
  const logSort = useTableSort<'timestamp' | 'actor' | 'action' | 'endpoint' | 'details'>();
  const sortedLogs = logSort.sortItems(logs, (row, key) => {
    switch (key) {
      case 'timestamp': return new Date(row.timestamp).getTime() || 0;
      case 'actor': return row.username || '';
      case 'action': return row.action || '';
      case 'endpoint': return row.hostname || row.device_id || 'System';
      case 'details': return row.details || '';
    }
  });

  const runVerifyChain = useCallback(async () => {
    setVerifying(true);
    try {
      const [res, anchorsRes] = await Promise.all([
        verifyAuditLogChain().catch(() => null),
        fetchAuditAnchors(5).catch(() => ({ anchors: [] as AuditChainAnchor[], latest: null }))
      ]);
      setVerifyRes(res);
      setLatestAnchor(anchorsRes.latest);
    } finally {
      setVerifying(false);
    }
  }, []);

  const handleAnchorNow = async () => {
    setAnchoring(true);
    setAnchorNotice(null);
    setAnchorNoticeIsError(false);
    try {
      const res = await triggerAuditChainAnchor();
      if (res.mfaRequired) {
        setShowAnchorMfa(true);
        return;
      }
      if (!res.success) {
        setAnchorNoticeIsError(true);
        setAnchorNotice(res.error || res.message || 'Failed to anchor audit chain tip.');
        return;
      }
      const [anchorsRes, verify] = await Promise.all([
        fetchAuditAnchors(5).catch(() => ({ anchors: [] as AuditChainAnchor[], latest: res.anchor || null })),
        verifyAuditLogChain().catch(() => null)
      ]);
      setLatestAnchor(anchorsRes.latest || res.anchor || null);
      if (verify) setVerifyRes(verify);
      setAnchorNoticeIsError(false);
      setAnchorNotice(
        res.message ||
          `✓ Anchored chain tip at sequence #${res.anchor?.seq_num ?? '?'} (${res.anchor?.head_hash ? `${res.anchor.head_hash.slice(0, 14)}…` : 'sealed'}).`
      );
    } catch (err: unknown) {
      setAnchorNoticeIsError(true);
      setAnchorNotice(err instanceof Error ? err.message : 'Failed to anchor audit chain tip.');
    } finally {
      setAnchoring(false);
    }
  };

  const logsReqSeqRef = React.useRef(0);
  const loadLogs = useCallback(async () => {
    const seq = ++logsReqSeqRef.current;
    setLoading(true);
    try {
      const rows = await fetchAuditLogs({
        search: search.trim() || undefined,
        username: username.trim() || undefined,
        action: action.trim() || undefined,
        limit
      });
      if (seq === logsReqSeqRef.current) {
        setLogs(rows);
      }
    } finally {
      if (seq === logsReqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [search, username, action, limit]);

  useEffect(() => {
    let cancelled = false;
    fetchAuthStatus()
      .catch(() => null)
      .then((authData) => {
        if (cancelled) return;
        const user = authData?.user || null;
        const superAdmin = isSuperAdmin(user);
        setCanAnchor(superAdmin);
        if (!superAdmin) return;
        Promise.all([
          verifyAuditLogChain().catch(() => null),
          fetchAuditAnchors(5).catch(() => ({ anchors: [] as AuditChainAnchor[], latest: null }))
        ]).then(([verifyData, anchorsData]) => {
          if (cancelled) return;
          setVerifyRes(verifyData);
          setLatestAnchor(anchorsData.latest);
        });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadLogs();
    }, 250);
    return () => clearTimeout(timer);
  }, [loadLogs]);

  const currentFilters = {
    search: search.trim() || undefined,
    username: username.trim() || undefined,
    action: action.trim() || undefined
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }} id="audit-explorer-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700, margin: 0 }}>
            Compliance Audit Log
          </h2>
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Tamper-evident record of technician actions, credential access, role changes, and automation activity
          </span>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <span
            id="audit-latest-anchor-pill"
            className={`status-pill ${
              latestAnchor
                ? latestAnchor.status === 'anchored' ||
                  latestAnchor.status === 'succeeded' ||
                  latestAnchor.status === 'success'
                  ? 'status-online'
                  : latestAnchor.status === 'failed' || latestAnchor.status === 'error'
                    ? 'status-critical'
                    : 'status-info'
                : 'status-offline'
            }`}
            style={{ fontSize: '0.74rem', padding: '0.35rem 0.72rem' }}
            title={
              latestAnchor
                ? `Anchor Seq #${latestAnchor.seq_num} • Hash: ${latestAnchor.head_hash} • Status: ${latestAnchor.status} • ${new Date(latestAnchor.created_at).toLocaleString()}`
                : 'No external audit chain anchor recorded yet'
            }
          >
            <Anchor size={13} />
            <span>
              {latestAnchor
                ? `Anchor #${latestAnchor.seq_num} · ${latestAnchor.head_hash ? `${latestAnchor.head_hash.slice(0, 10)}…` : 'sealed'} (${latestAnchor.status})`
                : 'No External Anchor'}
            </span>
          </span>
          {canAnchor && (
            <button
              type="button"
              className="btn-glass"
              onClick={() => void handleAnchorNow()}
              disabled={anchoring}
              id="btn-anchor-audit-now"
              style={{ fontSize: '0.78rem' }}
              title="Publish current audit log chain tip to external anchor destination"
            >
              <Anchor size={14} />
              <span>{anchoring ? 'Anchoring Tip...' : 'Anchor Chain Tip Now'}</span>
            </button>
          )}
          <button
            type="button"
            className="btn-glass"
            onClick={runVerifyChain}
            disabled={verifying}
            id="btn-verify-audit-chain"
            style={{
              fontSize: '0.78rem',
              borderColor: verifyRes ? (verifyRes.valid ? 'rgba(16,185,129,0.4)' : 'rgba(239,68,68,0.45)') : undefined,
              color: verifyRes ? (verifyRes.valid ? 'var(--accent-success)' : 'var(--accent-danger)') : undefined
            }}
            title={verifyRes?.headHash ? `Signature: ${verifyRes.headHash}` : 'Verify audit log integrity'}
          >
            {verifyRes && !verifyRes.valid ? <AlertTriangle size={14} /> : <ShieldCheck size={14} />}
            <span>
              {verifying
                ? 'Verifying Integrity...'
                : verifyRes
                  ? verifyRes.valid
                    ? `Integrity Verified (${verifyRes.totalChecked} events)`
                    : `Integrity Issue at Entry #${verifyRes.brokenAtSeq ?? '?'}`
                  : 'Verify Log Integrity'}
            </span>
          </button>
          <a
            href={getAuditExportUrl('csv', currentFilters)}
            download="vitrine-audit-logs.csv"
            className="btn-glass btn-primary"
            style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.8rem' }}
            id="btn-export-audit-csv"
          >
            <Download size={14} /> Export CSV
          </a>
          <a
            href={getAuditExportUrl('json', currentFilters)}
            download="vitrine-audit-logs.json"
            className="btn-glass"
            style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.8rem' }}
            id="btn-export-audit-json"
          >
            <Download size={14} /> Export JSON
          </a>
        </div>
      </div>

      {anchorNotice && (
        <div
          className="glass-card"
          style={{
            padding: '0.75rem 1.15rem',
            fontSize: '0.8rem',
            background: anchorNoticeIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            borderColor: anchorNoticeIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)',
            color: anchorNoticeIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
          }}
        >
          {anchorNotice}
        </div>
      )}

      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        <div style={{ display: 'grid', gridTemplateColumns: '1.6fr 1fr 1fr auto auto', gap: '0.75rem', alignItems: 'center' }}>
          <div style={{ position: 'relative' }}>
            <Search size={14} style={{ position: 'absolute', left: '0.75rem', top: '0.68rem', color: 'var(--text-dim)' }} />
            <input
              type="text"
              className="glass-input"
              style={{ paddingLeft: '2.1rem', fontSize: '0.8rem' }}
              placeholder="Search details, hostnames, ticket numbers..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <input
            type="text"
            className="glass-input"
            style={{ fontSize: '0.8rem' }}
            placeholder="Filter Actor / Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
          <input
            type="text"
            className="glass-input"
            style={{ fontSize: '0.8rem' }}
            placeholder="Filter Action Type"
            value={action}
            onChange={(e) => setAction(e.target.value)}
          />
          <select
            className="glass-select"
            style={{ width: 'auto', fontSize: '0.8rem' }}
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value))}
          >
            <option value={100}>100 rows</option>
            <option value={200}>200 rows</option>
            <option value={500}>500 rows</option>
          </select>
          <button type="button" className="btn-glass" onClick={loadLogs}>
            <RefreshCw size={14} className={loading ? 'spin' : ''} /> Refresh
          </button>
        </div>

        <div className="table-wrapper">
          <table className="glass-table">
            <thead>
              <tr>
                <SortableTh label="Timestamp" columnKey="timestamp" activeKey={logSort.sortKey} direction={logSort.sortDir} onSort={logSort.toggleSort} />
                <SortableTh label="Actor" columnKey="actor" activeKey={logSort.sortKey} direction={logSort.sortDir} onSort={logSort.toggleSort} />
                <SortableTh label="Action" columnKey="action" activeKey={logSort.sortKey} direction={logSort.sortDir} onSort={logSort.toggleSort} />
                <SortableTh label="Endpoint" columnKey="endpoint" activeKey={logSort.sortKey} direction={logSort.sortDir} onSort={logSort.toggleSort} />
                <SortableTh label="Audit Trail Details" columnKey="details" activeKey={logSort.sortKey} direction={logSort.sortDir} onSort={logSort.toggleSort} />
              </tr>
            </thead>
            <tbody>
              {sortedLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                    <ScrollText size={24} style={{ opacity: 0.4, marginBottom: '0.4rem' }} />
                    <div>No audit records match the current filter.</div>
                  </td>
                </tr>
              ) : (
                sortedLogs.map((row) => (
                  <tr key={row.id}>
                    <td style={{ whiteSpace: 'nowrap', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                      {new Date(row.timestamp).toLocaleString()}
                    </td>
                    <td>
                      <span style={{ fontWeight: 600, fontSize: '0.8rem', color: 'var(--primary)' }}>
                        {row.username}
                      </span>
                    </td>
                    <td>
                      <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                        {String(row.action || '').replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.78rem' }}>{row.hostname || row.device_id || 'System'}</td>
                    <td style={{ fontSize: '0.78rem', color: 'var(--text-main)', wordBreak: 'break-word' }}>
                      {row.details}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <MfaChallengeModal
        isOpen={showAnchorMfa}
        onClose={() => setShowAnchorMfa(false)}
        onSuccess={() => {
          setShowAnchorMfa(false);
          void handleAnchorNow();
        }}
        title="Verify Identity: Anchor Audit Chain Tip"
        description="Enter your 6-digit authenticator code or recovery code to publish a signed audit log chain tip anchor."
        secretType="audit_chain_anchor"
      />
    </div>
  );
};

