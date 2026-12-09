import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Clock,
  Lock,
  RefreshCw,
  ShieldCheck,
  X,
  XCircle
} from 'lucide-react';
import type {
  ApprovalMode,
  ApprovalPeerCounts,
  ApprovalRequest,
  ApprovalRule,
  ApprovalVote
} from '../../types/index.js';
import {
  cancelApprovalRequest,
  fetchApprovalRequests,
  fetchApprovalRules,
  updateApprovalRule,
  voteApprovalRequest
} from '../../services/api.js';
import { formatSafeLocaleDate, getErrorMessage, isErrorMessage } from './helpers.js';
import type { RequestConfirmFn, RequestMfaRetryFn } from './types.js';

interface DualControlSectionProps {
  requestMfaRetry: RequestMfaRetryFn;
  requestConfirm?: RequestConfirmFn;
}

interface RuleDraft {
  enabled: boolean;
  approval_mode: ApprovalMode;
  required_approvals: number;
  expiry_minutes: number;
  min_target_count: number;
}

const MODE_LABELS: Record<string, string> = {
  none: 'No Approval Required',
  single_super_admin: 'Single Super Admin',
  multi_admin: 'Multiple Admins',
  multi_super_admin: 'Multiple Super Admins'
};

const REQUEST_STATUS_FILTERS: Array<{ value: string; label: string }> = [
  { value: 'all', label: 'All Requests' },
  { value: 'pending', label: 'Pending' },
  { value: 'approved', label: 'Approved' },
  { value: 'executed', label: 'Executed' },
  { value: 'rejected', label: 'Rejected' },
  { value: 'cancelled', label: 'Cancelled' },
  { value: 'expired', label: 'Expired' }
];

function buildRuleDraft(rule: ApprovalRule): RuleDraft {
  return {
    enabled: Boolean(rule.enabled),
    approval_mode: rule.approval_mode || 'none',
    required_approvals: Math.max(1, Number(rule.required_approvals) || 1),
    expiry_minutes: Math.max(5, Number(rule.expiry_minutes) || 60),
    min_target_count: Math.max(1, Number(rule.min_target_count) || 1)
  };
}

function parseApprovalsList(req: ApprovalRequest): ApprovalVote[] {
  if (Array.isArray(req.approvals)) return req.approvals;
  if (req.approvals_json) {
    try {
      const parsed: unknown = JSON.parse(req.approvals_json);
      if (Array.isArray(parsed)) return parsed as ApprovalVote[];
    } catch {
      // Ignore malformed JSON
    }
  }
  return [];
}

function getStatusPillClass(status: string): string {
  const s = String(status || '').toLowerCase();
  if (s === 'approved' || s === 'executed') return 'status-pill status-online';
  if (s === 'pending') return 'status-pill status-reboot';
  if (s === 'rejected' || s === 'failed') return 'status-pill status-critical';
  return 'status-pill status-offline';
}

export const DualControlSection: React.FC<DualControlSectionProps> = ({
  requestMfaRetry,
  requestConfirm
}) => {
  const [rules, setRules] = useState<ApprovalRule[]>([]);
  const [ruleDrafts, setRuleDrafts] = useState<Record<string, RuleDraft>>({});
  const [peerCounts, setPeerCounts] = useState<ApprovalPeerCounts | null>(null);
  const [canConfigure, setCanConfigure] = useState(false);
  const [requests, setRequests] = useState<ApprovalRequest[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [voteComment, setVoteComment] = useState('');
  const [loading, setLoading] = useState(true);
  const [savingRuleKey, setSavingRuleKey] = useState<string | null>(null);
  const [actingRequestId, setActingRequestId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [noticeIsError, setNoticeIsError] = useState(false);

  const applyRulesPayload = useCallback(
    (res: { rules: ApprovalRule[]; peerCounts: ApprovalPeerCounts; canConfigure: boolean }) => {
      setRules(res.rules);
      setPeerCounts(res.peerCounts);
      setCanConfigure(Boolean(res.canConfigure));
      const drafts: Record<string, RuleDraft> = {};
      for (const r of res.rules) {
        drafts[r.action_key] = buildRuleDraft(r);
      }
      setRuleDrafts(drafts);
    },
    []
  );

  const reloadData = useCallback(
    async (filter = statusFilter) => {
      try {
        const [rulesRes, reqRes] = await Promise.all([
          fetchApprovalRules().catch((err: unknown) => {
            setNoticeIsError(true);
            setNotice(`Failed to load Dual-Control rules: ${getErrorMessage(err)}`);
            return {
              rules: [] as ApprovalRule[],
              peerCounts: { activeSuperAdmins: 0, activeAdminsAndSuperAdmins: 0 },
              canConfigure: false
            };
          }),
          fetchApprovalRequests(filter === 'all' ? undefined : filter).catch(() => ({
            requests: [] as ApprovalRequest[],
            pendingCount: 0
          }))
        ]);
        applyRulesPayload(rulesRes);
        setRequests(reqRes.requests);
      } finally {
        setLoading(false);
      }
    },
    [applyRulesPayload, statusFilter]
  );

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      fetchApprovalRules().catch(() => ({
        rules: [] as ApprovalRule[],
        peerCounts: { activeSuperAdmins: 0, activeAdminsAndSuperAdmins: 0 },
        canConfigure: false
      })),
      fetchApprovalRequests(statusFilter === 'all' ? undefined : statusFilter).catch(() => ({
        requests: [] as ApprovalRequest[],
        pendingCount: 0
      }))
    ])
      .then(([rulesRes, reqRes]) => {
        if (cancelled) return;
        applyRulesPayload(rulesRes);
        setRequests(reqRes.requests);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [applyRulesPayload, statusFilter]);

  const updateDraft = (actionKey: string, patch: Partial<RuleDraft>) => {
    setRuleDrafts((prev) => {
      const base = prev[actionKey] || {
        enabled: false,
        approval_mode: 'none' as ApprovalMode,
        required_approvals: 1,
        expiry_minutes: 60,
        min_target_count: 1
      };
      const next = { ...base, ...patch };
      if (patch.approval_mode !== undefined) {
        if (patch.approval_mode === 'none') {
          next.enabled = false;
          next.required_approvals = 1;
        } else if (patch.approval_mode === 'single_super_admin') {
          next.enabled = true;
          next.required_approvals = 1;
        } else {
          next.enabled = true;
          next.required_approvals = Math.max(1, next.required_approvals);
        }
      }
      return { ...prev, [actionKey]: next };
    });
  };

  const handleSaveRule = async (rule: ApprovalRule) => {
    if (!canConfigure) return;
    const draft = ruleDrafts[rule.action_key] || buildRuleDraft(rule);
    setSavingRuleKey(rule.action_key);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await updateApprovalRule(rule.action_key, {
        enabled: draft.enabled,
        approval_mode: draft.approval_mode,
        required_approvals: draft.required_approvals,
        expiry_minutes: draft.expiry_minutes,
        min_target_count: draft.min_target_count
      });
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Verify Identity: Update "${rule.label}" Policy`,
          secretType: 'dual_control_config',
          onVerified: () => handleSaveRule(rule)
        });
        return;
      }
      if (res.approvalRequired) {
        setNoticeIsError(false);
        setNotice(
          `Dual-Control Approval Required: Policy change queued as Request ${res.approvalRequest?.id || 'pending'} (${MODE_LABELS[res.approvalRequest?.approval_mode || 'multi_super_admin'] || res.approvalRequest?.approval_mode}). Approve it in the queue below.`
        );
        await reloadData();
        return;
      }
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || `Failed to update "${rule.label}".`);
        return;
      }
      setNoticeIsError(false);
      setNotice(`✓ Saved Dual-Control rule for "${rule.label}".`);
      await reloadData();
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to update "${rule.label}": ${getErrorMessage(err)}`);
    } finally {
      setSavingRuleKey(null);
    }
  };

  const handleVote = async (requestId: string, decision: 'approve' | 'reject') => {
    setActingRequestId(requestId);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await voteApprovalRequest(requestId, decision, voteComment);
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Verify Identity: ${decision === 'approve' ? 'Approve' : 'Reject'} Request ${requestId}`,
          secretType: 'approval_vote',
          onVerified: () => handleVote(requestId, decision)
        });
        return;
      }
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || `Failed to ${decision} approval request.`);
        return;
      }
      setVoteComment('');
      setNoticeIsError(false);
      setNotice(
        res.message ||
          (res.executed
            ? `✓ Request ${requestId} approved and executed.`
            : `✓ Recorded ${decision} vote for request ${requestId}.`)
      );
      await reloadData();
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to ${decision} request: ${getErrorMessage(err)}`);
    } finally {
      setActingRequestId(null);
    }
  };

  const performCancel = async (requestId: string) => {
    setActingRequestId(requestId);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await cancelApprovalRequest(requestId);
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to cancel approval request.');
        return;
      }
      setNoticeIsError(false);
      setNotice(`✓ Cancelled approval request ${requestId}.`);
      await reloadData();
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to cancel request: ${getErrorMessage(err)}`);
    } finally {
      setActingRequestId(null);
    }
  };

  const handleCancelRequest = (req: ApprovalRequest) => {
    if (requestConfirm) {
      requestConfirm({
        title: `Cancel Approval Request ${req.id}`,
        description: `Cancel pending "${req.action_label || req.action_key}" request (${req.target_summary})?`,
        confirmLabel: 'Cancel Request',
        variant: 'warning',
        onConfirm: () => performCancel(req.id)
      });
    } else {
      void performCancel(req.id);
    }
  };

  const activeSuperAdmins = peerCounts?.activeSuperAdmins ?? 0;
  const activeAdminsAndSuperAdmins =
    peerCounts?.activeAdminsAndSuperAdmins ??
    peerCounts?.totalEligibleAdmins ??
    peerCounts?.activeAdmins ??
    activeSuperAdmins;
  const pendingCount = requests.filter((r) => r.status === 'pending').length;

  return (
    <div className="glass-card" id="dual-control-section" style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.85rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <ShieldCheck size={21} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.08rem', fontWeight: 600, margin: 0 }}>
              Dual-Control Peer Approvals &amp; Guardrails
            </h3>
            <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
              Require peer administrator sign-off before high-risk scripts, LAPS reveals, offboarding, or control-plane mutations execute
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <span
            className={`status-pill ${activeSuperAdmins < 2 ? 'status-reboot' : 'status-online'}`}
            style={{ fontSize: '0.72rem' }}
            id="badge-active-super-admins"
          >
            Active Super Admins: {activeSuperAdmins}
          </span>
          <span
            className="status-pill status-info"
            style={{ fontSize: '0.72rem' }}
            id="badge-active-admins-total"
          >
            Active Admins + Super Admins: {activeAdminsAndSuperAdmins}
          </span>
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.74rem', padding: '0.32rem 0.68rem' }}
            onClick={() => void reloadData()}
            disabled={loading}
          >
            <RefreshCw size={13} className={loading ? 'spin' : ''} /> Refresh
          </button>
        </div>
      </div>

      {peerCounts && activeSuperAdmins < 2 && (
        <div
          id="dual-control-anti-lockout-warning"
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            gap: '0.65rem',
            padding: '0.75rem 0.95rem',
            borderRadius: '8px',
            background: 'rgba(245, 158, 11, 0.12)',
            border: '1px solid rgba(245, 158, 11, 0.4)',
            color: 'var(--accent-warning)',
            fontSize: '0.78rem'
          }}
        >
          <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: '0.1rem' }} />
          <div>
            <strong>Anti-Lockout Warning ({activeSuperAdmins} Active Super Admin):</strong>{' '}
            At least <strong>2 active Super Admin</strong> accounts are required for peer sign-off under{' '}
            <code>Multiple Super Admins</code> rules. Provision a second MSP Super Admin in{' '}
            <strong>Users, Clients &amp; Roles</strong> before enforcing multi-Super-Admin approvals to prevent lockout.
          </div>
        </div>
      )}

      {!loading && !canConfigure && (
        <div
          id="dual-control-lock-banner"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.65rem',
            padding: '0.75rem 0.95rem',
            borderRadius: '8px',
            background: 'rgba(239, 68, 68, 0.12)',
            border: '1px solid rgba(239, 68, 68, 0.35)',
            color: 'var(--accent-danger)',
            fontSize: '0.8rem',
            fontWeight: 600
          }}
        >
          <Lock size={16} style={{ flexShrink: 0 }} />
          <span>
            Super Admin privileges required — Dual-Control approval rules cannot be viewed/modified for editing by standard Admins or Technicians
          </span>
        </div>
      )}

      {notice && (
        <div
          style={{
            fontSize: '0.78rem',
            color: noticeIsError || isErrorMessage(notice) ? 'var(--accent-danger)' : 'var(--accent-success)',
            padding: '0.6rem 0.85rem',
            borderRadius: '8px',
            background: noticeIsError || isErrorMessage(notice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            border: `1px solid ${noticeIsError || isErrorMessage(notice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`
          }}
        >
          {notice}
        </div>
      )}

      {/* Action Rules Table */}
      <div className="table-wrapper">
        <table className="glass-table glass-table-compact">
          <thead>
            <tr>
              <th>Protected Action</th>
              <th>Enabled</th>
              <th>Approval Mode</th>
              <th>Approvers</th>
              <th>Expiry (min)</th>
              <th>Min Targets</th>
              <th style={{ textAlign: 'right' }}>Action</th>
            </tr>
          </thead>
          <tbody>
            {rules.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                  {loading
                    ? 'Loading Dual-Control policy matrix...'
                    : canConfigure
                      ? 'No Dual-Control approval rules returned.'
                      : 'Rule configuration is restricted to Super Admin human sessions.'}
                </td>
              </tr>
            ) : (
              rules.map((rule) => {
                const draft = ruleDrafts[rule.action_key] || buildRuleDraft(rule);
                const isSuperOnly = rule.category === 'super_admin_only';
                const modeOptions: Array<{ value: ApprovalMode; label: string }> = isSuperOnly
                  ? [
                      { value: 'none', label: 'No Approval Required' },
                      { value: 'multi_super_admin', label: 'Multiple Super Admins' }
                    ]
                  : [
                      { value: 'none', label: 'No Approval Required' },
                      { value: 'single_super_admin', label: 'Single Super Admin' },
                      { value: 'multi_admin', label: 'Multiple Admins' },
                      { value: 'multi_super_admin', label: 'Multiple Super Admins' }
                    ];
                const isMulti =
                  draft.approval_mode === 'multi_admin' || draft.approval_mode === 'multi_super_admin';
                const isDirty =
                  draft.enabled !== Boolean(rule.enabled) ||
                  draft.approval_mode !== rule.approval_mode ||
                  draft.required_approvals !== Number(rule.required_approvals) ||
                  draft.expiry_minutes !== Number(rule.expiry_minutes) ||
                  draft.min_target_count !== Number(rule.min_target_count);

                return (
                  <tr key={rule.action_key}>
                    <td style={{ minWidth: '220px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                        <strong style={{ fontSize: '0.82rem' }}>{rule.label}</strong>
                        <span
                          className={`status-pill ${isSuperOnly ? 'status-critical' : 'status-info'}`}
                          style={{ fontSize: '0.62rem', padding: '0.1rem 0.45rem' }}
                        >
                          {isSuperOnly ? 'Super Admin Only' : 'Admin Action'}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
                        {rule.description}
                      </div>
                    </td>
                    <td>
                      <input
                        type="checkbox"
                        checked={draft.enabled}
                        disabled={!canConfigure}
                        aria-label={`Enable ${rule.label}`}
                        onChange={(e) => updateDraft(rule.action_key, { enabled: e.target.checked })}
                      />
                    </td>
                    <td>
                      <select
                        className="glass-select"
                        style={{ fontSize: '0.75rem', padding: '0.35rem 0.55rem', minWidth: '175px' }}
                        disabled={!canConfigure}
                        value={draft.approval_mode}
                        aria-label={`Approval mode for ${rule.label}`}
                        onChange={(e) =>
                          updateDraft(rule.action_key, { approval_mode: e.target.value as ApprovalMode })
                        }
                      >
                        {modeOptions.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <input
                        type="number"
                        className="glass-input"
                        style={{ width: '68px', fontSize: '0.75rem', padding: '0.35rem 0.5rem' }}
                        min={1}
                        max={20}
                        disabled={!canConfigure || !isMulti}
                        value={draft.required_approvals}
                        aria-label={`Required approvers for ${rule.label}`}
                        onChange={(e) =>
                          updateDraft(rule.action_key, {
                            required_approvals: Math.max(1, Math.min(20, Number(e.target.value) || 1))
                          })
                        }
                      />
                    </td>
                    <td>
                      <input
                        type="number"
                        className="glass-input"
                        style={{ width: '78px', fontSize: '0.75rem', padding: '0.35rem 0.5rem' }}
                        min={1}
                        max={43200}
                        disabled={!canConfigure}
                        value={draft.expiry_minutes}
                        aria-label={`Expiry minutes for ${rule.label}`}
                        onChange={(e) =>
                          updateDraft(rule.action_key, {
                            expiry_minutes: Math.max(1, Math.min(43200, Number(e.target.value) || 60))
                          })
                        }
                      />
                    </td>
                    <td>
                      <input
                        type="number"
                        className="glass-input"
                        style={{ width: '68px', fontSize: '0.75rem', padding: '0.35rem 0.5rem' }}
                        min={1}
                        max={1000}
                        disabled={!canConfigure}
                        value={draft.min_target_count}
                        aria-label={`Minimum target count for ${rule.label}`}
                        onChange={(e) =>
                          updateDraft(rule.action_key, {
                            min_target_count: Math.max(1, Math.min(1000, Number(e.target.value) || 1))
                          })
                        }
                      />
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        type="button"
                        className={`btn-glass ${isDirty && canConfigure ? 'btn-primary' : ''}`}
                        style={{ fontSize: '0.72rem', padding: '0.32rem 0.7rem' }}
                        disabled={!canConfigure || savingRuleKey === rule.action_key}
                        onClick={() => void handleSaveRule(rule)}
                      >
                        {savingRuleKey === rule.action_key ? 'Saving...' : 'Save Rule'}
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Inline Pending & Recent Approval Requests Queue */}
      <div
        style={{
          borderTop: '1px solid var(--glass-border)',
          paddingTop: '1rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.75rem'
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.65rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Clock size={16} color="var(--accent-warning)" />
            <h4 style={{ margin: 0, fontSize: '0.94rem', fontWeight: 600 }}>
              Pending &amp; Recent Approval Requests
            </h4>
            {pendingCount > 0 && (
              <span className="status-pill status-reboot" style={{ fontSize: '0.68rem' }}>
                {pendingCount} Pending
              </span>
            )}
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <input
              type="text"
              className="glass-input"
              style={{ width: '210px', fontSize: '0.74rem', padding: '0.32rem 0.6rem' }}
              placeholder="Optional decision comment..."
              value={voteComment}
              onChange={(e) => setVoteComment(e.target.value)}
            />
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.74rem', padding: '0.32rem 0.6rem' }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter approval requests by status"
            >
              {REQUEST_STATUS_FILTERS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {requests.length === 0 ? (
          <div
            style={{
              padding: '1.15rem',
              borderRadius: '8px',
              background: 'var(--surface-panel-muted)',
              border: '1px solid var(--glass-border)',
              textAlign: 'center',
              fontSize: '0.78rem',
              color: 'var(--text-dim)'
            }}
          >
            No approval requests match the selected filter.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '320px', overflowY: 'auto' }}>
            {requests.map((req) => {
              const approvals = parseApprovalsList(req).filter((v) => v.decision !== 'reject');
              const isPending = req.status === 'pending';
              const isBusy = actingRequestId === req.id;

              return (
                <div
                  key={req.id}
                  style={{
                    padding: '0.75rem 0.95rem',
                    borderRadius: '8px',
                    background: 'var(--surface-panel-muted)',
                    border: '1px solid var(--glass-border)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: '0.75rem'
                  }}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', flex: 1, minWidth: '260px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                      <code style={{ fontSize: '0.72rem', color: 'var(--primary)', fontWeight: 600 }}>{req.id}</code>
                      <strong style={{ fontSize: '0.82rem' }}>{req.action_label || req.action_key}</strong>
                      <span className={getStatusPillClass(req.status)} style={{ fontSize: '0.65rem', padding: '0.12rem 0.5rem' }}>
                        {req.status.toUpperCase()}
                      </span>
                      <span className="status-pill status-info" style={{ fontSize: '0.65rem', padding: '0.12rem 0.5rem' }}>
                        {MODE_LABELS[req.approval_mode] || req.approval_mode}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.76rem', color: 'var(--text-main)' }}>
                      Target: <strong>{req.target_summary}</strong>
                    </div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
                      <span>
                        Requester: <strong>{req.requester_username}</strong> ({req.requester_role})
                      </span>
                      <span>
                        Progress: <strong>{approvals.length} / {req.required_approvals}</strong>
                        {approvals.length > 0 ? ` (${approvals.map((v) => v.username).join(', ')})` : ''}
                      </span>
                      <span>Expires: {formatSafeLocaleDate(req.expires_at)}</span>
                    </div>
                  </div>

                  {isPending && (
                    <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="btn-glass btn-primary"
                        style={{ fontSize: '0.73rem', padding: '0.32rem 0.7rem' }}
                        disabled={isBusy}
                        onClick={() => void handleVote(req.id, 'approve')}
                      >
                        <Check size={13} /> {isBusy ? 'Processing...' : 'Approve'}
                      </button>
                      <button
                        type="button"
                        className="btn-glass btn-danger"
                        style={{ fontSize: '0.73rem', padding: '0.32rem 0.7rem' }}
                        disabled={isBusy}
                        onClick={() => void handleVote(req.id, 'reject')}
                      >
                        <XCircle size={13} /> Reject
                      </button>
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.73rem', padding: '0.32rem 0.65rem' }}
                        disabled={isBusy}
                        onClick={() => handleCancelRequest(req)}
                      >
                        <X size={13} /> Cancel
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
