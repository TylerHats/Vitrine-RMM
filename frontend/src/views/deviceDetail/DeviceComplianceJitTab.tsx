import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCheck,
  XCircle
} from 'lucide-react';
import type { Device, DeviceCisResponse, JitElevationGrant, JitEligibleUser } from '../../types/index.js';
import {
  clearDeviceCis,
  fetchJitEligibleUsers,
  getDeviceCis,
  listDeviceJitGrants,
  requestDeviceJitGrant,
  revokeDeviceJitGrant,
  scanDeviceCis
} from '../../services/api.js';
import { MfaChallengeModal } from '../../components/MfaChallengeModal.js';
import { isTemporaryOrNonServiceAgent } from '../../utils/deviceHelpers.js';
import { getErrorMessage } from './helpers.js';

interface DeviceComplianceJitTabProps {
  device: Device;
  canMutate: boolean;
  onDeviceDataChanged?: () => void;
}

function formatCountdown(expiresAtIso: string, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((new Date(expiresAtIso).getTime() - nowMs) / 1000));
  if (!Number.isFinite(diffSec) || diffSec <= 0) return 'Expiring...';
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  return `${mins}m ${secs}s`;
}

export const DeviceComplianceJitTab: React.FC<DeviceComplianceJitTabProps> = ({
  device,
  canMutate,
  onDeviceDataChanged
}) => {
  const [cisData, setCisData] = useState<DeviceCisResponse | null>(null);
  const [cisFilter, setCisFilter] = useState<'all' | 'fail' | 'warn' | 'pass'>('all');
  const [loadingCis, setLoadingCis] = useState(true);
  const [scanningCis, setScanningCis] = useState(false);
  const [clearingCis, setClearingCis] = useState(false);
  const [cisNotice, setCisNotice] = useState<string | null>(null);
  const [cisNoticeIsError, setCisNoticeIsError] = useState(false);

  const [jitGrants, setJitGrants] = useState<JitElevationGrant[]>([]);
  const [loadingJit, setLoadingJit] = useState(true);
  const [eligibleUsers, setEligibleUsers] = useState<JitEligibleUser[]>([]);
  const [loadingEligibleUsers, setLoadingEligibleUsers] = useState(false);
  const [eligibleUsersError, setEligibleUsersError] = useState<string | null>(null);
  const [targetUsername, setTargetUsername] = useState('');
  const [durationMinutes, setDurationMinutes] = useState(30);
  const [jitReason, setJitReason] = useState('');
  const [submittingJit, setSubmittingJit] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [jitNotice, setJitNotice] = useState<string | null>(null);
  const [jitNoticeIsError, setJitNoticeIsError] = useState(false);
  const [pendingMfaAction, setPendingMfaAction] = useState<{
    title: string;
    secretType: string;
    retry: () => Promise<void>;
  } | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const isQuickSupport = isTemporaryOrNonServiceAgent(device);

  const refreshAll = useCallback(async () => {
    try {
      const [cRes, jRes] = await Promise.all([
        getDeviceCis(device.id).catch(() => null),
        listDeviceJitGrants(device.id).catch(() => ({ success: true, grants: [] as JitElevationGrant[] }))
      ]);
      if (cRes) setCisData(cRes);
      setJitGrants(Array.isArray(jRes?.grants) ? jRes.grants : []);
    } finally {
      setLoadingCis(false);
      setLoadingJit(false);
    }
  }, [device.id]);

  const loadEligibleUsers = useCallback(async () => {
    if (isQuickSupport || device.lifecycle_state === 'archived') {
      setEligibleUsers([]);
      setTargetUsername('');
      return;
    }
    setLoadingEligibleUsers(true);
    setEligibleUsersError(null);
    try {
      const res = await fetchJitEligibleUsers(device.id);
      const list = Array.isArray(res?.users) ? res.users : [];
      setEligibleUsers(list);
      if (res?.error && list.length === 0) {
        setEligibleUsersError(res.error);
      }
      setTargetUsername((prev) => {
        if (prev && list.some((u) => u.username === prev)) return prev;
        const loggedIn = String(device.logged_in_user || '').trim();
        const shortLogged = loggedIn.includes('\\') ? loggedIn.split('\\').pop() || '' : loggedIn;
        const matched = list.find((u) => u.username.toLowerCase() === shortLogged.toLowerCase());
        return matched ? matched.username : list[0]?.username || '';
      });
    } catch (err: unknown) {
      setEligibleUsers([]);
      setTargetUsername('');
      setEligibleUsersError(getErrorMessage(err, 'Failed to query eligible local accounts.'));
    } finally {
      setLoadingEligibleUsers(false);
    }
  }, [device.id, device.lifecycle_state, device.logged_in_user, isQuickSupport]);

  useEffect(() => {
    void refreshAll();
    if (isQuickSupport || device.lifecycle_state === 'archived') {
      return;
    }
    let cancelled = false;
    fetchJitEligibleUsers(device.id)
      .then((res) => {
        if (cancelled) return;
        const list = Array.isArray(res?.users) ? res.users : [];
        setEligibleUsers(list);
        setEligibleUsersError(res?.error && list.length === 0 ? res.error : null);
        setTargetUsername((prev) => {
          if (prev && list.some((u) => u.username === prev)) return prev;
          const loggedIn = String(device.logged_in_user || '').trim();
          const shortLogged = loggedIn.includes('\\') ? loggedIn.split('\\').pop() || '' : loggedIn;
          const matched = list.find((u) => u.username.toLowerCase() === shortLogged.toLowerCase());
          return matched ? matched.username : list[0]?.username || '';
        });
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setEligibleUsers([]);
        setTargetUsername('');
        setEligibleUsersError(getErrorMessage(err, 'Failed to query eligible local accounts.'));
      });
    return () => {
      cancelled = true;
    };
  }, [refreshAll, device.id, device.lifecycle_state, device.logged_in_user, isQuickSupport]);

  const hasLiveGrantOrQueuedRun =
    jitGrants.some((g) => g.status === 'active' || g.status === 'pending_dispatch' || g.status === 'revoking') ||
    cisData?.latestRun?.status === 'queued';

  useEffect(() => {
    if (!hasLiveGrantOrQueuedRun) return;
    let inFlight = false;
    const countdownTimer = window.setInterval(() => {
      if (!document.hidden) setNowMs(Date.now());
    }, 5000);
    const pollTimer = window.setInterval(() => {
      if (document.hidden || inFlight) return;
      inFlight = true;
      void refreshAll().finally(() => {
        inFlight = false;
      });
    }, 8000);
    return () => {
      window.clearInterval(countdownTimer);
      window.clearInterval(pollTimer);
    };
  }, [hasLiveGrantOrQueuedRun, refreshAll]);

  const handleRunCisScan = async () => {
    setScanningCis(true);
    setCisNotice(null);
    setCisNoticeIsError(false);
    try {
      const res = await scanDeviceCis(device.id);
      if (!res.success) {
        setCisNoticeIsError(true);
        setCisNotice(res.error || 'Failed to queue CIS Level 1 audit.');
        return;
      }
      setCisNoticeIsError(false);
      setCisNotice(
        res.dispatchedLive
          ? `✓ Dispatched read-only CIS Level 1 audit (${res.benchmarkId || 'OS L1'}). Results will populate automatically on check-in.`
          : `Queued CIS Level 1 audit (${res.benchmarkId || 'OS L1'}) for next device check-in.`
      );
      await refreshAll();
      onDeviceDataChanged?.();
    } catch (err: unknown) {
      setCisNoticeIsError(true);
      setCisNotice(`Failed to trigger CIS audit: ${getErrorMessage(err)}`);
    } finally {
      setScanningCis(false);
    }
  };

  const handleClearCisResults = async () => {
    setClearingCis(true);
    setCisNotice(null);
    setCisNoticeIsError(false);
    try {
      const res = await clearDeviceCis(device.id);
      if (!res.success) {
        setCisNoticeIsError(true);
        setCisNotice(res.error || 'Failed to clear CIS Level 1 results.');
        return;
      }
      setCisData({
        success: true,
        summary: {
          cis_score_pct: null,
          cis_last_scan_at: null,
          cis_benchmark_id: null,
          cis_failed_count: null
        },
        latestRun: null,
        latestCompletedRun: null,
        checks: [],
        history: []
      });
      setCisNoticeIsError(false);
      setCisNotice('✓ Cleared stored CIS Level 1 audit results.');
      await refreshAll();
      onDeviceDataChanged?.();
    } catch (err: unknown) {
      setCisNoticeIsError(true);
      setCisNotice(`Failed to clear CIS results: ${getErrorMessage(err)}`);
    } finally {
      setClearingCis(false);
    }
  };

  const submitJitElevation = async () => {
    const cleanUser = targetUsername.trim();
    const cleanReason = jitReason.trim();
    if (!cleanUser || !cleanReason) {
      setJitNoticeIsError(true);
      setJitNotice('Both target local username and reason are required.');
      return;
    }
    setSubmittingJit(true);
    setJitNotice(null);
    setJitNoticeIsError(false);
    try {
      const res = await requestDeviceJitGrant(device.id, {
        targetUsername: cleanUser,
        durationMinutes,
        reason: cleanReason
      });
      if (res.mfaRequired) {
        setPendingMfaAction({
          title: 'Step-Up MFA: Request JIT Local Admin Elevation',
          secretType: 'jit_elevation',
          retry: () => submitJitElevation()
        });
        return;
      }
      if (res.approvalRequired) {
        setJitNoticeIsError(false);
        setJitNotice(
          res.message ||
            'Dual-Control peer approval requested. Elevation will automatically dispatch once approved by another administrator.'
        );
        return;
      }
      if (!res.success) {
        setJitNoticeIsError(true);
        setJitNotice(res.error || 'Unable to create JIT admin elevation grant.');
        return;
      }
      setJitReason('');
      setJitNoticeIsError(false);
      setJitNotice(
        `✓ Time-boxed JIT elevation queued for "${cleanUser}" (${durationMinutes} min). Auto-revokes at expiration or on manual revoke.`
      );
      await refreshAll();
    } catch (err: unknown) {
      setJitNoticeIsError(true);
      setJitNotice(`JIT request failed: ${getErrorMessage(err)}`);
    } finally {
      setSubmittingJit(false);
    }
  };

  const handleRevokeJit = async (grant: JitElevationGrant) => {
    setRevokingId(grant.id);
    setJitNotice(null);
    setJitNoticeIsError(false);
    try {
      const res = await revokeDeviceJitGrant(device.id, grant.id, 'Technician manual revocation from Device Detail UI');
      if (res.mfaRequired) {
        setPendingMfaAction({
          title: 'Step-Up MFA: Revoke JIT Elevation Grant',
          secretType: 'jit_revoke',
          retry: () => handleRevokeJit(grant)
        });
        return;
      }
      if (!res.success) {
        setJitNoticeIsError(true);
        setJitNotice(res.error || 'Failed to revoke JIT elevation grant.');
        return;
      }
      setJitNoticeIsError(false);
      setJitNotice(`✓ Revocation dispatched for "${grant.target_username}".`);
      await refreshAll();
    } catch (err: unknown) {
      setJitNoticeIsError(true);
      setJitNotice(`Failed to revoke JIT grant: ${getErrorMessage(err)}`);
    } finally {
      setRevokingId(null);
    }
  };

  const activeGrants = jitGrants.filter(
    (g) => g.status === 'active' || g.status === 'pending_dispatch' || g.status === 'revoking'
  );
  const completedRun = cisData?.latestCompletedRun;
  const latestRun = cisData?.latestRun;
  const scorePct = completedRun?.score_pct ?? cisData?.summary?.cis_score_pct ?? device.cis_score_pct ?? null;
  const checks = Array.isArray(cisData?.checks) ? cisData.checks : [];
  const filteredChecks = checks.filter((c) => {
    if (cisFilter === 'all') return true;
    return c.status === cisFilter;
  });

  const scoreTone =
    scorePct === null || scorePct === undefined
      ? 'status-offline'
      : scorePct >= 80
        ? 'status-online'
        : scorePct >= 50
          ? 'status-reboot'
          : 'status-critical';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      {/* Section 1: CIS Level 1 Compliance Scorecard */}
      <div className="glass-card" id="device-cis-card">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '0.85rem',
            flexWrap: 'wrap',
            marginBottom: '1rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <ShieldCheck size={22} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.08rem', fontWeight: 600, margin: 0 }}>
                CIS Level 1 Security Baseline Audit
              </h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                {completedRun
                  ? `${completedRun.benchmark_id} · Last completed ${new Date(completedRun.completed_at || completedRun.started_at).toLocaleString()}`
                  : latestRun?.status === 'queued'
                    ? `${latestRun.benchmark_id} audit queued — awaiting agent completion...`
                    : 'Read-only OS configuration audit for CIS Level 1 controls'}
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
            <span className={`status-pill ${scoreTone}`} style={{ fontSize: '0.82rem', fontWeight: 700, padding: '0.28rem 0.7rem' }}>
              {scorePct !== null && scorePct !== undefined ? `CIS Score: ${scorePct}%` : 'Not Scanned'}
            </span>
            <button
              type="button"
              className="btn-glass"
              onClick={() => void refreshAll()}
              disabled={loadingCis}
              title="Refresh Compliance Results"
            >
              <RefreshCw size={14} /> Refresh
            </button>
            {canMutate && !isQuickSupport && (scorePct !== null && scorePct !== undefined || checks.length > 0) && (
              <button
                type="button"
                className="btn-glass btn-danger"
                onClick={() => void handleClearCisResults()}
                disabled={clearingCis}
                id="btn-clear-cis-results"
                title="Clear stored CIS Level 1 results and score badge"
              >
                <Trash2 size={14} /> {clearingCis ? 'Clearing...' : 'Clear Results'}
              </button>
            )}
            {canMutate && !isQuickSupport && (
              <button
                type="button"
                className="btn-glass btn-primary"
                onClick={() => void handleRunCisScan()}
                disabled={scanningCis || device.lifecycle_state === 'archived'}
                id="btn-run-cis-scan"
              >
                <Play size={14} /> {scanningCis ? 'Dispatching...' : 'Run CIS L1 Audit'}
              </button>
            )}
          </div>
        </div>

        {cisNotice && (
          <div
            style={{
              marginBottom: '0.85rem',
              padding: '0.65rem 0.85rem',
              borderRadius: '8px',
              fontSize: '0.8rem',
              background: cisNoticeIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${cisNoticeIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
              color: cisNoticeIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
            }}
          >
            {cisNotice}
          </div>
        )}

        {latestRun?.status === 'failed' && latestRun.error_message && (
          <div
            style={{
              marginBottom: '0.85rem',
              padding: '0.65rem 0.85rem',
              borderRadius: '8px',
              fontSize: '0.8rem',
              background: 'rgba(239, 68, 68, 0.12)',
              border: '1px solid rgba(239, 68, 68, 0.3)',
              color: 'var(--accent-danger)'
            }}
          >
            Latest scan failed: {latestRun.error_message}
          </div>
        )}

        {completedRun && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(135px, 1fr))',
              gap: '0.75rem',
              marginBottom: '1rem'
            }}
          >
            <div style={{ padding: '0.65rem 0.85rem', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.08)', border: '1px solid rgba(16, 185, 129, 0.25)' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Passed Controls</div>
              <div style={{ fontSize: '1.2rem', fontWeight: 700, color: 'var(--accent-success)' }}>{completedRun.passed_checks}</div>
            </div>
            <div style={{ padding: '0.65rem 0.85rem', borderRadius: '8px', background: 'rgba(239, 68, 68, 0.08)', border: '1px solid rgba(239, 68, 68, 0.25)' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Failed Controls</div>
              <div style={{ fontSize: '1.2rem', fontWeight: 700, color: 'var(--accent-danger)' }}>{completedRun.failed_checks}</div>
            </div>
            <div style={{ padding: '0.65rem 0.85rem', borderRadius: '8px', background: 'rgba(245, 158, 11, 0.08)', border: '1px solid rgba(245, 158, 11, 0.25)' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Warnings / Manual</div>
              <div style={{ fontSize: '1.2rem', fontWeight: 700, color: 'var(--accent-warning)' }}>{completedRun.warn_checks}</div>
            </div>
            <div style={{ padding: '0.65rem 0.85rem', borderRadius: '8px', background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Total Evaluated</div>
              <div style={{ fontSize: '1.2rem', fontWeight: 700 }}>{completedRun.total_checks}</div>
            </div>
          </div>
        )}

        <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
          {(['all', 'fail', 'warn', 'pass'] as const).map((f) => (
            <button
              key={f}
              type="button"
              className={`btn-glass ${cisFilter === f ? 'btn-primary' : ''}`}
              style={{ fontSize: '0.74rem', padding: '0.25rem 0.65rem', textTransform: 'capitalize' }}
              onClick={() => setCisFilter(f)}
            >
              {f === 'all' ? `All (${checks.length})` : `${f} (${checks.filter((c) => c.status === f).length})`}
            </button>
          ))}
        </div>

        <div className="table-wrapper">
          <table className="glass-table glass-table-compact">
            <thead>
              <tr>
                <th>Control ID</th>
                <th>Category / Title</th>
                <th>Status</th>
                <th>Observed Value</th>
                <th>Expected &amp; Remediation</th>
              </tr>
            </thead>
            <tbody>
              {loadingCis ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '1rem', color: 'var(--text-dim)' }}>
                    Loading CIS benchmark results...
                  </td>
                </tr>
              ) : filteredChecks.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '1.2rem', color: 'var(--text-dim)' }}>
                    {checks.length === 0
                      ? 'No CIS Level 1 audit results recorded yet. Click "Run CIS L1 Audit" to evaluate this endpoint.'
                      : `No controls match filter "${cisFilter}".`}
                  </td>
                </tr>
              ) : (
                filteredChecks.map((chk) => {
                  const pillClass =
                    chk.status === 'pass'
                      ? 'status-online'
                      : chk.status === 'fail'
                        ? 'status-critical'
                        : 'status-reboot';
                  return (
                    <tr key={chk.id}>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', whiteSpace: 'nowrap' }}>
                        {chk.control_id}
                      </td>
                      <td>
                        <div style={{ fontWeight: 600, fontSize: '0.82rem' }}>{chk.title}</div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{chk.section}</div>
                      </td>
                      <td>
                        <span className={`status-pill ${pillClass}`} style={{ fontSize: '0.67rem', textTransform: 'uppercase' }}>
                          {chk.status === 'pass' && <CheckCircle2 size={11} style={{ marginRight: 3 }} />}
                          {chk.status === 'fail' && <XCircle size={11} style={{ marginRight: 3 }} />}
                          {chk.status !== 'pass' && chk.status !== 'fail' && <AlertTriangle size={11} style={{ marginRight: 3 }} />}
                          {chk.status}
                        </span>
                      </td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.73rem', maxWidth: '220px', wordBreak: 'break-word' }}>
                        {chk.observed_value || '—'}
                      </td>
                      <td style={{ fontSize: '0.74rem', maxWidth: '300px' }}>
                        <div style={{ color: 'var(--text-main)' }}>
                          <strong>Expected:</strong> {chk.expected_value || '—'}
                        </div>
                        {chk.status !== 'pass' && chk.remediation_hint && (
                          <div style={{ color: 'var(--text-muted)', marginTop: '2px' }}>
                            <strong>Fix:</strong> {chk.remediation_hint}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Section 2: Just-In-Time (JIT) Endpoint Admin Elevation */}
      <div className="glass-card" id="device-jit-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1rem' }}>
          <UserCheck size={22} color="var(--accent-warning)" />
          <div>
            <h3 style={{ fontSize: '1.08rem', fontWeight: 600, margin: 0 }}>
              Just-In-Time (JIT) Temporary Local Admin Elevation
            </h3>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Grant least-privilege users temporary local Administrator / sudo rights with Dual-Control gating, automatic server expiry, and offline endpoint self-revocation.
            </span>
          </div>
        </div>

        {isQuickSupport ? (
          <div
            style={{
              padding: '0.75rem 0.95rem',
              borderRadius: '8px',
              background: 'rgba(245, 158, 11, 0.1)',
              border: '1px solid rgba(245, 158, 11, 0.35)',
              color: 'var(--accent-warning)',
              fontSize: '0.8rem',
              marginBottom: '1rem'
            }}
          >
            JIT Local Admin Elevation is disabled on QuickSupport sandbox devices by security policy. Promote to a permanent enrolled agent first if recurring managed admin access is required.
          </div>
        ) : (
          <>
            {jitNotice && (
              <div
                style={{
                  marginBottom: '0.85rem',
                  padding: '0.65rem 0.85rem',
                  borderRadius: '8px',
                  fontSize: '0.8rem',
                  background: jitNoticeIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                  border: `1px solid ${jitNoticeIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                  color: jitNoticeIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
                }}
              >
                {jitNotice}
              </div>
            )}

            {activeGrants.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', marginBottom: '1rem' }}>
                {activeGrants.map((g) => (
                  <div
                    key={g.id}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '0.75rem',
                      flexWrap: 'wrap',
                      padding: '0.75rem 0.95rem',
                      borderRadius: '8px',
                      background: 'rgba(245, 158, 11, 0.12)',
                      border: '1px solid rgba(245, 158, 11, 0.4)'
                    }}
                  >
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                        <ShieldAlert size={16} color="var(--accent-warning)" />
                        <strong style={{ fontSize: '0.86rem' }}>
                          {g.target_username} ({g.status.replace('_', ' ')})
                        </strong>
                        <span className="status-pill status-reboot" style={{ fontSize: '0.68rem' }}>
                          <Clock size={11} style={{ marginRight: 3 }} />
                          Expires in {formatCountdown(g.expires_at, nowMs)}
                        </span>
                      </div>
                      <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                        Requested by {g.requested_by} · Reason: {g.reason}
                      </span>
                    </div>
                    {canMutate && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{
                          borderColor: 'rgba(239, 68, 68, 0.45)',
                          color: 'var(--accent-danger)',
                          fontSize: '0.76rem'
                        }}
                        disabled={revokingId === g.id}
                        onClick={() => void handleRevokeJit(g)}
                      >
                        <Lock size={13} /> {revokingId === g.id ? 'Revoking...' : 'Revoke Now'}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}

            {canMutate && device.lifecycle_state !== 'archived' && (
              <div
                style={{
                  padding: '0.9rem',
                  borderRadius: '8px',
                  background: 'var(--surface-panel-muted)',
                  border: '1px solid var(--glass-border)',
                  marginBottom: '1rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.55rem'
                }}
              >
                <div style={{ display: 'grid', gridTemplateColumns: '1.35fr 0.85fr 2fr auto', gap: '0.65rem', alignItems: 'end' }}>
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.45rem' }}>
                      <label className="form-label" style={{ marginBottom: 0 }}>Target Local Account</label>
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ padding: '0.1rem 0.4rem', fontSize: '0.66rem' }}
                        disabled={loadingEligibleUsers}
                        onClick={() => void loadEligibleUsers()}
                        title="Refresh eligible non-admin local accounts"
                      >
                        <RefreshCw size={10} className={loadingEligibleUsers ? 'spin' : ''} /> Refresh
                      </button>
                    </div>
                    <select
                      className="glass-select"
                      style={{ height: '38px' }}
                      value={targetUsername}
                      disabled={loadingEligibleUsers || eligibleUsers.length === 0}
                      onChange={(e) => setTargetUsername(e.target.value)}
                      id="jit-target-username"
                    >
                      {loadingEligibleUsers ? (
                        <option value="">Loading non-admin users...</option>
                      ) : eligibleUsers.length === 0 ? (
                        <option value="">
                          {device.status !== 'online'
                            ? 'Endpoint offline — cannot query users'
                            : 'No eligible non-admin accounts'}
                        </option>
                      ) : (
                        eligibleUsers.map((u) => (
                          <option key={u.username} value={u.username}>
                            {u.username}
                            {u.fullName && u.fullName !== u.username ? ` (${u.fullName})` : ''}
                          </option>
                        ))
                      )}
                    </select>
                  </div>
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label">Duration</label>
                    <select
                      className="glass-select"
                      style={{ height: '38px' }}
                      value={durationMinutes}
                      onChange={(e) => setDurationMinutes(Number(e.target.value))}
                      id="jit-duration-select"
                    >
                      <option value={15}>15 Minutes</option>
                      <option value={30}>30 Minutes</option>
                      <option value={60}>1 Hour</option>
                      <option value={120}>2 Hours</option>
                      <option value={240}>4 Hours</option>
                    </select>
                  </div>
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label">Business Justification / Ticket #</label>
                    <input
                      type="text"
                      className="glass-input"
                      style={{ height: '38px' }}
                      placeholder="Ticket #4821 — Install CAD software update"
                      value={jitReason}
                      onChange={(e) => setJitReason(e.target.value)}
                      id="jit-reason-input"
                    />
                  </div>
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    style={{ height: '38px', whiteSpace: 'nowrap' }}
                    disabled={submittingJit || loadingEligibleUsers || eligibleUsers.length === 0 || !targetUsername.trim() || !jitReason.trim()}
                    onClick={() => void submitJitElevation()}
                    id="btn-request-jit-elevation"
                  >
                    <UserCheck size={14} /> {submittingJit ? 'Requesting...' : 'Grant Temp Admin'}
                  </button>
                </div>
                <div style={{ fontSize: '0.72rem', color: eligibleUsersError ? 'var(--accent-warning)' : 'var(--text-dim)' }}>
                  {eligibleUsersError
                    ? `⚠ ${eligibleUsersError}`
                    : eligibleUsers.length === 0 && !loadingEligibleUsers
                      ? device.status !== 'online'
                        ? 'Endpoint must be online to enumerate eligible non-admin local accounts.'
                        : 'No non-admin local accounts were found (existing Administrators / sudoers are excluded automatically).'
                      : 'Dropdown excludes existing local administrators, sudoers, and built-in system accounts.'}
                </div>
              </div>
            )}

            <div className="table-wrapper">
              <table className="glass-table glass-table-compact">
                <thead>
                  <tr>
                    <th>Account</th>
                    <th>Status</th>
                    <th>Duration</th>
                    <th>Requested By</th>
                    <th>Reason</th>
                    <th>Expires / Revoked</th>
                  </tr>
                </thead>
                <tbody>
                  {loadingJit ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', padding: '1rem', color: 'var(--text-dim)' }}>
                        Loading JIT elevation history...
                      </td>
                    </tr>
                  ) : jitGrants.length === 0 ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', padding: '1rem', color: 'var(--text-dim)' }}>
                        No JIT elevation grants recorded on this device.
                      </td>
                    </tr>
                  ) : (
                    jitGrants.map((g) => {
                      const tone =
                        g.status === 'active'
                          ? 'status-reboot'
                          : g.status === 'revoked' || g.status === 'expired'
                            ? 'status-online'
                            : g.status === 'failed'
                              ? 'status-critical'
                              : 'status-offline';
                      return (
                        <tr key={g.id}>
                          <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{g.target_username}</td>
                          <td>
                            <span className={`status-pill ${tone}`} style={{ fontSize: '0.67rem' }}>
                              {g.status}
                            </span>
                          </td>
                          <td>{g.duration_minutes}m</td>
                          <td style={{ fontSize: '0.76rem' }}>{g.requested_by}</td>
                          <td style={{ fontSize: '0.75rem', maxWidth: '240px', wordBreak: 'break-word' }}>
                            {g.reason}
                            {g.last_error && (
                              <div style={{ color: 'var(--accent-danger)', fontSize: '0.7rem' }}>{g.last_error}</div>
                            )}
                          </td>
                          <td style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                            {g.revoked_at
                              ? `Revoked ${new Date(g.revoked_at).toLocaleString()} (${g.revoked_by || 'system'})`
                              : new Date(g.expires_at).toLocaleString()}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>

      <MfaChallengeModal
        isOpen={Boolean(pendingMfaAction)}
        onClose={() => setPendingMfaAction(null)}
        title={pendingMfaAction?.title || 'Verify Your Identity'}
        secretType={pendingMfaAction?.secretType || 'jit_elevation'}
        deviceId={device.id}
        onSuccess={() => {
          const action = pendingMfaAction;
          setPendingMfaAction(null);
          if (action) void action.retry();
        }}
      />
    </div>
  );
};
