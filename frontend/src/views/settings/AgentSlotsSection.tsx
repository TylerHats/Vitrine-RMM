import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  AlertTriangle,
  ArrowUpCircle,
  CheckCircle2,
  Clock,
  Cpu,
  Download,
  Hammer,
  Package,
  RefreshCw,
  RotateCcw,
  Send,
  Upload,
  X
} from 'lucide-react';
import type {
  AgentFamily,
  AgentSlotChannel,
  AgentSlotsOverview,
  AgentSlotStatusView,
  AgentUpdatePreflight
} from '../../types/index.js';
import {
  fetchAgentSlotProgress,
  fetchAgentSlotsStatus,
  pushAgentUpdates,
  rollbackAgentSlot,
  setAgentSlotChannel,
  updateAgentSlot,
  uploadAgentSlotBundle,
  type AgentSlotProgress
} from '../../services/api.js';
import { AgentCompatibilityWarningModal } from './AgentCompatibilityWarningModal.js';
import { getErrorMessage, isErrorMessage } from './helpers.js';
import type { RequestConfirmFn, RequestMfaRetryFn } from './types.js';

interface AgentSlotsSectionProps {
  requestConfirm: RequestConfirmFn;
  requestMfaRetry: RequestMfaRetryFn;
  onSlotsChanged?: () => void;
}

function formatBuildLabel(version: string | null | undefined, commit: string | null | undefined, isAlpha: boolean): string {
  if (!version) return 'Not installed';
  const rawSha = String(commit || '').trim().toLowerCase();
  const sha7 = /^[0-9a-f]{7,40}$/.test(rawSha) ? rawSha.slice(0, 7) : '';
  if (isAlpha) {
    const cleanBase = version.replace(/^v/i, '').split('-')[0].trim();
    const m = cleanBase.match(/^(\d+)\.(\d+)\.(\d+)/);
    const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : cleanBase;
    return `v${nextVer}-alpha${sha7 ? `.${sha7}` : ''}`;
  }
  return `v${version}${sha7 ? ` (${sha7})` : ''}`;
}

const SOURCE_LABELS: Record<AgentSlotStatusView['source'], { text: string; color: string; bg: string; border: string }> = {
  slot_github: {
    text: 'GitHub Slot',
    color: 'var(--primary)',
    bg: 'rgba(56, 189, 248, 0.14)',
    border: 'rgba(56, 189, 248, 0.35)'
  },
  slot_upload: {
    text: 'Manual Bundle',
    color: 'var(--secondary)',
    bg: 'rgba(192, 132, 252, 0.15)',
    border: 'rgba(192, 132, 252, 0.38)'
  },
  slot_local: {
    text: 'Local Compile',
    color: 'var(--accent-success)',
    bg: 'rgba(16, 185, 129, 0.14)',
    border: 'rgba(16, 185, 129, 0.35)'
  },
  bundled: {
    text: 'Bundled w/ Server',
    color: 'var(--text-muted)',
    bg: 'rgba(148, 163, 184, 0.14)',
    border: 'var(--glass-border)'
  },
  legacy_cache: {
    text: 'Cached Release',
    color: 'var(--accent-success)',
    bg: 'rgba(16, 185, 129, 0.14)',
    border: 'rgba(16, 185, 129, 0.35)'
  },
  missing: {
    text: 'Not Downloaded',
    color: 'var(--accent-danger)',
    bg: 'rgba(239, 68, 68, 0.14)',
    border: 'rgba(239, 68, 68, 0.35)'
  }
};

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const idx = result.indexOf(',');
      resolve(idx >= 0 ? result.slice(idx + 1) : result);
    };
    reader.onerror = () => reject(new Error('Failed reading selected archive file.'));
    reader.readAsDataURL(file);
  });
}

export const AgentSlotsSection: React.FC<AgentSlotsSectionProps> = ({
  requestConfirm,
  requestMfaRetry,
  onSlotsChanged
}) => {
  const [overview, setOverview] = useState<AgentSlotsOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [busyFamily, setBusyFamily] = useState<AgentFamily | null>(null);
  const [slotProgressMap, setSlotProgressMap] = useState<Partial<Record<AgentFamily, AgentSlotProgress>>>({});
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!busyFamily) return;
    let active = true;
    const poll = async () => {
      try {
        const res = await fetchAgentSlotProgress();
        if (active && res?.slots) {
          setSlotProgressMap(res.slots);
        }
      } catch {
        // Ignore transient poll errors
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 600);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [busyFamily]);

  // Compatibility Risk Warning Modal state
  const [warningModal, setWarningModal] = useState<{
    title: string;
    actionSummary: string;
    confirmLabel: string;
    preflight: AgentUpdatePreflight;
    onProceed: () => Promise<void>;
  } | null>(null);

  // Manual Bundle Upload Modal state
  const [uploadModalFamily, setUploadModalFamily] = useState<AgentFamily | null>(null);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadVersion, setUploadVersion] = useState('');
  const [uploadCommit, setUploadCommit] = useState('');
  const uploadInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetchAgentSlotsStatus(false);
        if (active) setOverview(res);
      } catch (err: unknown) {
        if (active) setNotice(`Failed loading agent update slots: ${getErrorMessage(err)}`);
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const reloadSlots = async (forceRefresh = false) => {
    setRefreshing(true);
    try {
      const res = await fetchAgentSlotsStatus(forceRefresh);
      setOverview(res);
    } catch (err: unknown) {
      setNotice(`Failed refreshing agent slots: ${getErrorMessage(err)}`);
    } finally {
      setRefreshing(false);
    }
  };

  const handleChannelChange = async (family: AgentFamily, nextChannel: AgentSlotChannel) => {
    setBusyFamily(family);
    setNotice(null);
    try {
      const res = await setAgentSlotChannel(family, nextChannel);
      if (res.success && res.slotsOverview) {
        setOverview(res.slotsOverview);
        setNotice(`✓ Switched ${family} agent slot to ${nextChannel === 'alpha' ? 'Alpha' : 'Stable'} channel.`);
      } else {
        setNotice(`Failed switching ${family} channel: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setNotice(`Failed switching ${family} channel: ${getErrorMessage(err)}`);
    } finally {
      setBusyFamily(null);
    }
  };

  const runSlotActionWithRiskCheck = (
    slot: AgentSlotStatusView,
    title: string,
    actionSummary: string,
    confirmLabel: string,
    onExecute: () => Promise<void>,
    overridePreflight?: AgentUpdatePreflight
  ) => {
    const pf = overridePreflight || slot.preflight;
    if (pf && pf.atRiskCount > 0) {
      setWarningModal({
        title,
        actionSummary,
        confirmLabel,
        preflight: pf,
        onProceed: async () => {
          setWarningModal(null);
          void onExecute();
        }
      });
      return;
    }

    requestConfirm({
      title,
      description: actionSummary,
      confirmLabel,
      variant: 'warning',
      onConfirm: () => {
        void onExecute();
      }
    });
  };

  const executeSlotUpdate = async (
    family: AgentFamily,
    source: 'github' | 'local',
    channel?: AgentSlotChannel
  ) => {
    setBusyFamily(family);
    setNotice(null);
    try {
      const res = (await updateAgentSlot(family, { source, channel })) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        slotsOverview?: typeof overview;
        error?: string;
      };
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Step-Up MFA: Update ${family.toUpperCase()} Agent Slot`,
          secretType: 'agent_slot_update',
          onVerified: () => void executeSlotUpdate(family, source, channel)
        });
        return;
      }
      if (res.approvalRequired) {
        setNotice(`⏳ ${res.message || `${family} agent slot update submitted for Dual-Control approval.`}`);
        return;
      }
      if (!res.success) {
        setNotice(`Failed updating ${family} agent slot: ${res.error || 'Unknown error'}`);
        return;
      }
      if (res.slotsOverview) setOverview(res.slotsOverview);
      const updatedSlot = res.slotsOverview?.slots?.[family];
      const activeVer = updatedSlot?.installedVersion;
      const isAlphaUpd = updatedSlot?.channel === 'alpha' || updatedSlot?.releaseTag === 'alpha-agents';
      const activeSha = updatedSlot?.installedCommit?.slice(0, 7);
      const fmtAlpha = (ver: string, sha?: string) => {
        const m = ver.replace(/^v/i, '').match(/^(\d+)\.(\d+)\.(\d+)/);
        const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : ver.replace(/^v/i, '');
        return `v${nextVer}-alpha${sha && sha !== 'alpha' ? `.${sha}` : ''}`;
      };
      const buildDesc = activeVer
        ? isAlphaUpd
          ? fmtAlpha(activeVer, activeSha)
          : `v${activeVer}${activeSha ? ` (${activeSha})` : ''}`
        : '';
      setNotice(
        `✓ Updated ${family} agent slot${buildDesc ? ` to ${buildDesc}` : ''} (${source === 'local' ? 'local build' : 'verified GitHub release'}). Existing endpoints can now receive OTA updates.`
      );
      onSlotsChanged?.();
    } catch (err: unknown) {
      setNotice(`Failed updating ${family} agent slot: ${getErrorMessage(err)}`);
    } finally {
      setBusyFamily(null);
    }
  };

  const executeSlotPush = async (family: AgentFamily) => {
    setBusyFamily(family);
    setNotice(null);
    try {
      const res = (await pushAgentUpdates({ scopeTier: 'all', osFamily: family, force: true })) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        queuedCount?: number;
        liveDispatchedCount?: number;
        skippedCount?: number;
        error?: string;
      };
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Step-Up MFA: Push ${family.toUpperCase()} Agent Updates`,
          secretType: 'agent_push',
          onVerified: () => void executeSlotPush(family)
        });
        return;
      }
      if (res.approvalRequired) {
        setNotice(`⏳ ${res.message || `${family} agent update push submitted for Dual-Control approval.`}`);
        return;
      }
      if (!res.success) {
        setNotice(`Failed pushing ${family} agent updates: ${res.error || 'Unknown error'}`);
        return;
      }
      setNotice(
        `✓ Dispatched ${family} OTA rollout: ${res.queuedCount} queued (${res.liveDispatchedCount} live WSS immediately, ${res.skippedCount} skipped by policy/already current).`
      );
      onSlotsChanged?.();
    } catch (err: unknown) {
      setNotice(`Failed pushing ${family} updates: ${getErrorMessage(err)}`);
    } finally {
      setBusyFamily(null);
    }
  };

  const executeSlotRollback = async (slot: AgentSlotStatusView, mode: 'previous' | 'bundled') => {
    setBusyFamily(slot.family);
    setNotice(null);
    try {
      const res = (await rollbackAgentSlot(slot.family, mode)) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        slotsOverview?: typeof overview;
        activeVersion?: string;
        error?: string;
      };
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Step-Up MFA: Roll Back ${slot.label}`,
          secretType: 'agent_slot_rollback',
          onVerified: () => void executeSlotRollback(slot, mode)
        });
        return;
      }
      if (res.approvalRequired) {
        setNotice(`⏳ ${res.message || `${slot.label} rollback submitted for Dual-Control approval.`}`);
        return;
      }
      if (!res.success) {
        setNotice(`Rollback failed for ${slot.label}: ${res.error || 'Unknown error'}`);
        return;
      }
      if (res.slotsOverview) setOverview(res.slotsOverview);
      setNotice(
        `✓ Rolled back ${slot.label} (${mode === 'bundled' ? 'restored bundled server binaries' : 'restored previous slot'}${res.activeVersion ? `, active v${res.activeVersion}` : ''}).`
      );
      onSlotsChanged?.();
    } catch (err: unknown) {
      setNotice(`Rollback failed for ${slot.label}: ${getErrorMessage(err)}`);
    } finally {
      setBusyFamily(null);
    }
  };

  const handleOpenUploadModal = (slot: AgentSlotStatusView) => {
    setUploadModalFamily(slot.family);
    setUploadFile(null);
    setUploadVersion(slot.latestAvailable?.version || slot.installedVersion || overview?.serverVersion || '3.8.1');
    setUploadCommit('');
  };

  const submitManualUpload = async () => {
    if (!uploadModalFamily || !uploadFile) return;
    const fam = uploadModalFamily;
    setBusyFamily(fam);
    setNotice(null);
    try {
      const base64Data = await readFileAsBase64(uploadFile);
      const res = (await uploadAgentSlotBundle(fam, {
        base64Data,
        filename: uploadFile.name,
        version: uploadVersion.trim() || undefined,
        commit: uploadCommit.trim() || undefined
      })) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        slotsOverview?: typeof overview;
        error?: string;
      };
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Step-Up MFA: Upload ${fam.toUpperCase()} Agent Bundle`,
          secretType: 'agent_slot_upload',
          onVerified: () => void submitManualUpload()
        });
        return;
      }
      if (res.approvalRequired) {
        setUploadModalFamily(null);
        setNotice(`⏳ ${res.message || `${fam} agent bundle upload submitted for Dual-Control approval.`}`);
        return;
      }
      if (!res.success) {
        setNotice(`Bundle upload failed for ${fam}: ${res.error || 'Invalid archive'}`);
        return;
      }
      if (res.slotsOverview) setOverview(res.slotsOverview);
      setUploadModalFamily(null);
      setNotice(`✓ Verified and installed ${uploadFile.name} into persistent ${fam} agent slot.`);
      onSlotsChanged?.();
    } catch (err: unknown) {
      setNotice(`Bundle upload failed for ${fam}: ${getErrorMessage(err)}`);
    } finally {
      setBusyFamily(null);
    }
  };

  const handleSubmitUploadClick = (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadModalFamily || !uploadFile || !overview) return;
    const slot = overview.slots[uploadModalFamily];
    if (slot.preflight.atRiskCount > 0) {
      setWarningModal({
        title: `Upload & Activate ${slot.label} Bundle`,
        actionSummary: `Activating ${uploadFile.name} (${uploadVersion || slot.installedVersion || 'custom'}) for ${slot.label}.`,
        confirmLabel: 'Upload & Activate Anyway',
        preflight: slot.preflight,
        onProceed: async () => {
          setWarningModal(null);
          await submitManualUpload();
        }
      });
      return;
    }
    void submitManualUpload();
  };

  const orderedSlots: AgentSlotStatusView[] = overview
    ? [overview.slots.windows, overview.slots.linux, overview.slots.macos]
    : [];

  return (
    <div className="glass-card" id="agent-slots-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <Package size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
              Endpoint Agent Binary Slots (Independent Per-OS Updates)
            </h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.2rem 0 0 0' }}>
              Update Windows, Linux, and macOS agent binaries independently of the Control Plane — stored persistently under{' '}
              <code>/data/agent-slots</code> so both Docker containers and Bare-Metal servers can update agents without rebuilding or redeploying the server.
            </p>
          </div>
        </div>

        <button
          type="button"
          className="btn-glass"
          style={{ fontSize: '0.78rem' }}
          disabled={loading || refreshing}
          onClick={() => void reloadSlots(true)}
        >
          <RefreshCw size={13} className={refreshing ? 'spin' : ''} />{' '}
          {refreshing ? 'Checking GitHub...' : 'Refresh Agent Catalog'}
        </button>
      </div>

      {overview?.catalogError && (() => {
        const err = overview.catalogError;
        const resetTime =
          err.resetAt && !Number.isNaN(Date.parse(err.resetAt))
            ? new Date(err.resetAt).toLocaleTimeString()
            : null;
        const cachedTime =
          overview.catalogFetchedAt && !Number.isNaN(Date.parse(overview.catalogFetchedAt))
            ? new Date(overview.catalogFetchedAt).toLocaleTimeString()
            : null;
        const isRateLimit = err.kind === 'rate_limit';
        return (
          <div
            style={{
              padding: '0.7rem 0.95rem',
              borderRadius: '8px',
              background: 'rgba(245, 158, 11, 0.12)',
              border: '1px solid rgba(245, 158, 11, 0.35)',
              fontSize: '0.78rem',
              color: 'var(--accent-warning)',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '0.5rem',
              lineHeight: 1.4
            }}
          >
            <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong>{isRateLimit ? 'GitHub API rate limit reached' : 'Unable to refresh GitHub agent catalog'}</strong>
              <div style={{ marginTop: '0.15rem', opacity: 0.92 }}>
                {isRateLimit ? (
                  <>
                    {resetTime ? `Resets around ${resetTime}. ` : 'Please wait for the rate-limit window to reset. '}
                    {cachedTime ? `Showing cached agent catalog from ${cachedTime}. ` : ''}
                    {!err.authenticated && (
                      <>
                        Set <code>VITRINE_GITHUB_TOKEN</code> on the server to increase the limit from 60 to 5,000 req/hr.
                      </>
                    )}
                  </>
                ) : (
                  <>
                    {err.message}
                    {cachedTime ? ` (showing cached catalog from ${cachedTime})` : ''}
                  </>
                )}
              </div>
            </div>
          </div>
        );
      })()}

      {notice && (
        <div
          style={{
            padding: '0.75rem 1rem',
            borderRadius: '8px',
            background: isErrorMessage(notice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            border: `1px solid ${isErrorMessage(notice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
            fontSize: '0.8rem',
            color: isErrorMessage(notice) ? 'var(--accent-danger)' : 'var(--accent-success)'
          }}
        >
          {notice}
        </div>
      )}

      {loading && !overview ? (
        <div style={{ padding: '1rem', fontSize: '0.82rem', color: 'var(--text-muted)' }}>
          Loading Windows, Linux, and macOS agent binary slots...
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: '0.9rem' }}>
          {orderedSlots.map((slot) => {
            const srcBadge = SOURCE_LABELS[slot.source] || SOURCE_LABELS.missing;
            const isBusy = busyFamily === slot.family;

            return (
              <div
                key={slot.family}
                id={`agent-slot-${slot.family}`}
                style={{
                  padding: '1rem',
                  borderRadius: '10px',
                  background: 'var(--glass-bg)',
                  border: '1px solid var(--glass-border)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.75rem',
                  justifyContent: 'space-between'
                }}
              >
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                      <Cpu size={16} color="var(--primary)" />
                      <strong style={{ fontSize: '0.94rem' }}>{slot.label}</strong>
                    </div>
                    <span
                      className="status-pill"
                      style={{
                        fontSize: '0.68rem',
                        background: srcBadge.bg,
                        color: srcBadge.color,
                        border: `1px solid ${srcBadge.border}`
                      }}
                    >
                      {srcBadge.text}
                    </span>
                  </div>

                  {/* Version metrics */}
                  {(() => {
                    const renderBuild = (
                      version: string | null | undefined,
                      commit: string | null | undefined,
                      isAlpha: boolean
                    ) => {
                      if (!version) return <span>Missing</span>;
                      const sha7 = commit && commit !== 'alpha' ? commit.slice(0, 7) : '';
                      if (isAlpha) {
                        const cleanBase = version.replace(/^v/i, '');
                        const m = cleanBase.match(/^(\d+)\.(\d+)\.(\d+)/);
                        const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : cleanBase;
                        return (
                          <span title={`Pre-release alpha targeting v${nextVer} (based on v${cleanBase})`}>
                            <span>v{nextVer}-alpha{sha7 ? `.${sha7}` : ''}</span>
                            <span style={{ color: 'var(--text-dim)', fontWeight: 400, marginLeft: '0.3rem', fontSize: '0.7rem' }}>
                              base v{cleanBase}
                            </span>
                          </span>
                        );
                      }
                      return (
                        <>
                          <span>v{version}</span>
                          {sha7 ? (
                            <span style={{ color: 'var(--text-dim)', fontWeight: 400, marginLeft: '0.3rem', fontSize: '0.73rem' }}>
                              ({sha7})
                            </span>
                          ) : null}
                        </>
                      );
                    };
                    const slotIsAlpha = slot.channel === 'alpha' || slot.releaseTag === 'alpha-agents';
                    const serverIsAlpha = overview?.serverChannel === 'alpha';
                    return (
                  <div style={{ fontSize: '0.8rem', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <span style={{ color: 'var(--text-muted)' }}>Active Version:</span>
                      <strong>
                        {renderBuild(slot.installedVersion, slot.installedCommit, slotIsAlpha)}
                      </strong>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <span style={{ color: 'var(--text-muted)' }}>Running Server:</span>
                      <span style={{ fontSize: '0.76rem' }}>
                        <strong>
                          {overview?.serverVersion
                            ? renderBuild(overview.serverVersion, overview.serverCommit, serverIsAlpha)
                            : '—'}
                        </strong>
                      </span>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <span style={{ color: 'var(--text-muted)' }}>Available ({slot.channel}):</span>
                      <span>
                        {slot.latestAvailable ? (
                          <strong
                            style={{
                              color:
                                slot.alignment?.status === 'remote_older_than_installed'
                                  ? 'var(--accent-danger)'
                                  : slot.alignment?.canOfferPrimaryUpdate
                                    ? 'var(--primary)'
                                    : slot.alignment?.status === 'up_to_date'
                                      ? 'var(--accent-success)'
                                      : 'var(--accent-warning)'
                            }}
                          >
                            {renderBuild(slot.latestAvailable.version, slot.latestAvailable.commit, slot.channel === 'alpha')}
                          </strong>
                        ) : overview?.catalogError?.kind === 'rate_limit' ? (
                          <span style={{ color: 'var(--accent-warning)' }}>Rate-limited by GitHub</span>
                        ) : overview?.catalogError ? (
                          <span style={{ color: 'var(--accent-warning)' }}>Catalog unavailable</span>
                        ) : (
                          <span style={{ color: 'var(--text-dim)' }}>No published bundle</span>
                        )}
                      </span>
                    </div>
                    {slot.releaseTag && (
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.73rem', color: 'var(--text-dim)' }}>
                        <span>Release / Source Tag:</span>
                        <code>{slot.releaseTag}</code>
                      </div>
                    )}
                  </div>
                    );
                  })()}

                  {/* 3-Way Alignment Status (Installed vs GitHub vs Running Server) */}
                  {slot.alignment && slot.alignment.status !== 'no_remote_bundle' && (() => {
                    const st = slot.alignment.status;
                    const isDanger = st === 'remote_older_than_installed';
                    const isOk = st === 'up_to_date';
                    const isReady = st === 'update_ready';
                    const isAhead = st === 'remote_ahead_of_server';
                    const bg = isDanger
                      ? 'rgba(239, 68, 68, 0.14)'
                      : isOk
                        ? 'rgba(16, 185, 129, 0.12)'
                        : isReady
                          ? 'rgba(56, 189, 248, 0.12)'
                          : isAhead
                            ? 'rgba(99, 102, 241, 0.14)'
                            : 'rgba(245, 158, 11, 0.12)';
                    const border = isDanger
                      ? 'rgba(239, 68, 68, 0.4)'
                      : isOk
                        ? 'rgba(16, 185, 129, 0.35)'
                        : isReady
                          ? 'rgba(56, 189, 248, 0.35)'
                          : isAhead
                            ? 'rgba(99, 102, 241, 0.4)'
                            : 'rgba(245, 158, 11, 0.35)';
                    const color = isDanger
                      ? 'var(--accent-danger)'
                      : isOk
                        ? 'var(--accent-success)'
                        : isReady
                          ? 'var(--primary)'
                          : isAhead
                            ? '#a5b4fc'
                            : 'var(--accent-warning)';
                    return (
                      <div
                        style={{
                          padding: '0.5rem 0.65rem',
                          borderRadius: '6px',
                          background: bg,
                          border: `1px solid ${border}`,
                          color,
                          fontSize: '0.72rem',
                          display: 'flex',
                          alignItems: 'flex-start',
                          gap: '0.4rem',
                          lineHeight: 1.38
                        }}
                      >
                        {isOk ? (
                          <CheckCircle2 size={14} style={{ flexShrink: 0, marginTop: '1px' }} />
                        ) : isAhead ? (
                          <ArrowUpCircle size={14} style={{ flexShrink: 0, marginTop: '1px' }} />
                        ) : (
                          <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: '1px' }} />
                        )}
                        <div>
                          <div style={{ fontWeight: 700 }}>{slot.alignment.headline}</div>
                          <div style={{ opacity: 0.9 }}>{slot.alignment.detail}</div>
                        </div>
                      </div>
                    );
                  })()}

                  {/* Live Download / Compile / Upload Progress Bar */}
                  {isBusy && (() => {
                    const prog = slotProgressMap[slot.family];
                    const pct = prog?.active ? Math.max(4, Math.min(100, prog.percent)) : 8;
                    const dlMb = prog && prog.downloadedBytes > 0 ? (prog.downloadedBytes / (1024 * 1024)).toFixed(1) : null;
                    const totMb = prog && prog.totalBytes && prog.totalBytes > 0 ? (prog.totalBytes / (1024 * 1024)).toFixed(1) : null;
                    return (
                      <div
                        style={{
                          padding: '0.5rem 0.65rem',
                          borderRadius: '6px',
                          background: 'rgba(56, 189, 248, 0.08)',
                          border: '1px solid rgba(56, 189, 248, 0.28)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.35rem',
                          fontSize: '0.71rem'
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.4rem' }}>
                          <span style={{ color: 'var(--text-main)', fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {prog?.label || `Processing ${slot.label}...`}
                          </span>
                          <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--primary)', flexShrink: 0 }}>
                            {pct}%
                          </span>
                        </div>
                        <div style={{ width: '100%', height: '6px', borderRadius: '999px', background: 'rgba(148, 163, 184, 0.2)', overflow: 'hidden' }}>
                          <div
                            style={{
                              width: `${pct}%`,
                              height: '100%',
                              borderRadius: '999px',
                              background: 'var(--primary)',
                              transition: 'width 0.25s ease'
                            }}
                          />
                        </div>
                        {dlMb && (
                          <div style={{ fontSize: '0.67rem', color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                            {totMb ? `${dlMb} MB / ${totMb} MB` : `${dlMb} MB downloaded`}
                          </div>
                        )}
                      </div>
                    );
                  })()}

                  {/* Per-Slot Stable / Alpha toggle */}
                  <div style={{ display: 'flex', gap: '0.35rem' }}>
                    <button
                      type="button"
                      className={`btn-glass ${slot.channel === 'stable' ? 'btn-primary' : ''}`}
                      style={{ flex: 1, fontSize: '0.72rem', padding: '0.3rem 0.5rem', justifyContent: 'center' }}
                      disabled={isBusy}
                      onClick={() => void handleChannelChange(slot.family, 'stable')}
                    >
                      Stable Releases
                    </button>
                    <button
                      type="button"
                      className={`btn-glass ${slot.channel === 'alpha' ? 'btn-primary' : ''}`}
                      style={{ flex: 1, fontSize: '0.72rem', padding: '0.3rem 0.5rem', justifyContent: 'center' }}
                      disabled={isBusy}
                      onClick={() => void handleChannelChange(slot.family, 'alpha')}
                    >
                      Alpha Agents
                    </button>
                  </div>

                  {/* Pending CI Build notice (especially helpful when macOS runner is queued) */}
                  {slot.pendingCiBuild && (
                    <div
                      style={{
                        padding: '0.55rem 0.7rem',
                        borderRadius: '6px',
                        background: 'rgba(245, 158, 11, 0.12)',
                        border: '1px solid rgba(245, 158, 11, 0.35)',
                        fontSize: '0.73rem',
                        color: 'var(--accent-warning)',
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: '0.4rem',
                        lineHeight: 1.4
                      }}
                    >
                      <Clock size={14} style={{ flexShrink: 0, marginTop: '1px' }} />
                      <span>
                        CI bundle for <code>{slot.pendingReleaseTag}</code> is still building or queued on GitHub. Keeping{' '}
                        {slot.installedVersion ? `v${slot.installedVersion}` : 'fallback'} active with zero OTA churn.
                      </span>
                    </div>
                  )}

                  {/* Legacy / Unsupported agent compatibility warning pill */}
                  {slot.preflight.atRiskCount > 0 && (
                    <button
                      type="button"
                      onClick={() =>
                        setWarningModal({
                          title: `${slot.label} Compatibility Risk Report`,
                          actionSummary: `Review ${slot.preflight.atRiskCount} older or unsupported ${slot.label.toLowerCase()} endpoint(s) before updating.`,
                          confirmLabel: 'Acknowledge',
                          preflight: slot.preflight,
                          onProceed: async () => setWarningModal(null)
                        })
                      }
                      style={{
                        padding: '0.5rem 0.65rem',
                        borderRadius: '6px',
                        background:
                          slot.preflight.criticalCount > 0
                            ? 'rgba(239, 68, 68, 0.14)'
                            : 'rgba(245, 158, 11, 0.13)',
                        border: `1px solid ${
                          slot.preflight.criticalCount > 0 ? 'rgba(239, 68, 68, 0.4)' : 'rgba(245, 158, 11, 0.4)'
                        }`,
                        fontSize: '0.73rem',
                        color:
                          slot.preflight.criticalCount > 0 ? 'var(--accent-danger)' : 'var(--accent-warning)',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.4rem',
                        textAlign: 'left',
                        cursor: 'pointer'
                      }}
                    >
                      <AlertTriangle size={14} style={{ flexShrink: 0 }} />
                      <span>
                        <strong>{slot.preflight.atRiskCount} at-risk endpoint(s)</strong> below v
                        {slot.preflight.minSupportedAgentVersion} or legacy protocol — click to inspect
                      </span>
                    </button>
                  )}

                  {slot.preflight.atRiskCount === 0 && !slot.pendingCiBuild && slot.installedVersion && (
                    <div
                      style={{
                        fontSize: '0.73rem',
                        color: 'var(--accent-success)',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.35rem'
                      }}
                    >
                      <CheckCircle2 size={13} />
                      <span>
                        {slot.preflight.totalDevices} {slot.family} native endpoint(s) compatible (&ge; v
                        {slot.preflight.minSupportedAgentVersion}, Protocol v3)
                      </span>
                    </div>
                  )}
                  {(() => {
                    const unmigratedCount =
                      (slot.preflight as AgentUpdatePreflight & { unmigratedDevicesCount?: number }).unmigratedDevicesCount ?? 0;
                    if (unmigratedCount <= 0) return null;
                    return (
                      <div style={{ fontSize: '0.69rem', color: 'var(--text-dim)' }}>
                        {unmigratedCount} unmigrated MeshCentral node(s) excluded until native agent deployed
                      </div>
                    );
                  })()}
                </div>

                {/* Slot Actions */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', paddingTop: '0.25rem' }}>
                  <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className={`btn-glass ${(slot.alignment ? slot.alignment.canOfferPrimaryUpdate : slot.updateAvailable || !slot.installedVersion) ? 'btn-primary' : ''}`}
                      style={{ flex: 1, fontSize: '0.75rem', padding: '0.4rem 0.65rem', justifyContent: 'center' }}
                      disabled={isBusy || !slot.latestAvailable}
                      onClick={() => {
                        if (!slot.latestAvailable) return;
                        const targetBuildLabel = formatBuildLabel(
                          slot.latestAvailable.version,
                          slot.latestAvailable.commit,
                          slot.channel === 'alpha'
                        );
                        runSlotActionWithRiskCheck(
                          slot,
                          `Update ${slot.label} Slot (${targetBuildLabel})`,
                          `Download and verify ${slot.label} bundle ${slot.latestAvailable.releaseTag} (${slot.channel}) into persistent server storage.`,
                          slot.preflight.atRiskCount > 0 ? 'Update Slot Anyway' : 'Download & Activate',
                          () => executeSlotUpdate(slot.family, 'github', slot.channel)
                        );
                      }}
                    >
                      <Download size={13} />{' '}
                      {isBusy
                        ? 'Updating...'
                        : slot.latestAvailable
                          ? (() => {
                              const targetBuildLabel = formatBuildLabel(
                                slot.latestAvailable.version,
                                slot.latestAvailable.commit,
                                slot.channel === 'alpha'
                              );
                              if (slot.alignment?.status === 'update_ready') return `Update to ${targetBuildLabel}`;
                              if (slot.alignment?.status === 'remote_older_than_installed') return `Install Older ${targetBuildLabel}`;
                              if (slot.alignment?.status === 'remote_ahead_of_server') return `Install Ahead Build (${targetBuildLabel})`;
                              if (slot.alignment?.status === 'newer_not_matching_server') return `Install Intermediate ${targetBuildLabel}`;
                              return `Re-Sync ${targetBuildLabel}`;
                            })()
                          : 'No GitHub Bundle'}
                    </button>

                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.75rem', padding: '0.4rem 0.65rem' }}
                      disabled={isBusy}
                      onClick={() => handleOpenUploadModal(slot)}
                      title="Upload .tar.gz bundle manually (useful when offline or CI runner is delayed)"
                    >
                      <Upload size={13} /> Upload
                    </button>
                  </div>

                  <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                    {slot.preflight.totalDevices > 0 && slot.installedVersion && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ flex: 1, fontSize: '0.73rem', padding: '0.35rem 0.6rem', justifyContent: 'center' }}
                        disabled={isBusy}
                        onClick={() =>
                          runSlotActionWithRiskCheck(
                            slot,
                            `Push ${slot.label} v${slot.installedVersion} to Fleet`,
                            `Immediately dispatch live OTA updates across ${slot.preflight.totalDevices} compatible ${slot.label.toLowerCase()} native endpoint(s) targeting v${slot.installedVersion}.`,
                            'Dispatch Updates',
                            () => executeSlotPush(slot.family)
                          )
                        }
                      >
                        <Send size={12} /> Push to {slot.family === 'macos' ? 'macOS' : slot.family === 'windows' ? 'Windows' : 'Linux'} Fleet
                      </button>
                    )}

                    {slot.canLocalCompile && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.73rem', padding: '0.35rem 0.6rem' }}
                        disabled={isBusy}
                        onClick={() =>
                          runSlotActionWithRiskCheck(
                            slot,
                            `Compile ${slot.label} From Local Source`,
                            `Run the native cross-compiler build script on this server host and activate the newly compiled ${slot.label.toLowerCase()} binaries.`,
                            'Compile & Activate',
                            () => executeSlotUpdate(slot.family, 'local')
                          )
                        }
                      >
                        <Hammer size={12} /> Compile
                      </button>
                    )}

                    {(slot.hasRollback || slot.hasOverride) && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.73rem', padding: '0.35rem 0.6rem', color: 'var(--accent-warning)' }}
                        disabled={isBusy}
                        onClick={() =>
                          requestConfirm({
                            title: `Roll Back ${slot.label} Slot`,
                            description: slot.hasRollback
                              ? `Restore the previous ${slot.label.toLowerCase()} slot snapshot?`
                              : `Remove the ${slot.label.toLowerCase()} slot override and revert to the binaries bundled with the server?`,
                            confirmLabel: 'Roll Back Slot',
                            variant: 'warning',
                            onConfirm: () =>
                              void executeSlotRollback(slot, slot.hasRollback ? 'previous' : 'bundled')
                          })
                        }
                      >
                        <RotateCcw size={12} /> {slot.hasRollback ? 'Revert' : 'Use Bundled'}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Manual Bundle Upload Modal */}
      {uploadModalFamily && overview && typeof document !== 'undefined' && createPortal(
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          style={{ zIndex: 1200 }}
          onClick={() => !busyFamily && setUploadModalFamily(null)}
        >
          <div
            className="glass-modal glass-modal-sm"
            style={{ width: '95vw' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div className="modal-title">
                <Upload size={18} style={{ color: 'var(--primary)' }} />
                <span>Upload {overview.slots[uploadModalFamily].label} Bundle (.tar.gz)</span>
              </div>
              <button
                type="button"
                className="btn-glass btn-icon"
                disabled={Boolean(busyFamily)}
                onClick={() => setUploadModalFamily(null)}
              >
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleSubmitUploadClick} className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: 0, lineHeight: 1.5 }}>
                Upload a CI artifact or locally built archive (<code>.tar.gz</code>). Vitrine validates archive paths, binary magic headers (MZ/ELF/Mach-O), and re-signs Windows templates automatically when code signing is active.
              </p>
              <input
                ref={uploadInputRef}
                type="file"
                accept=".tar.gz,.tgz,application/gzip"
                className="glass-input"
                onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                required
              />
              <div className="grid-2" style={{ gap: '0.75rem' }}>
                <div className="form-group" style={{ marginBottom: 0 }}>
                  <label className="form-label" style={{ fontSize: '0.74rem' }}>Bundle Semver Version</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="3.8.1"
                    value={uploadVersion}
                    onChange={(e) => setUploadVersion(e.target.value)}
                  />
                </div>
                <div className="form-group" style={{ marginBottom: 0 }}>
                  <label className="form-label" style={{ fontSize: '0.74rem' }}>Commit / Label (Optional)</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="manual"
                    value={uploadCommit}
                    onChange={(e) => setUploadCommit(e.target.value)}
                  />
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                <button
                  type="button"
                  className="btn-glass"
                  disabled={Boolean(busyFamily)}
                  onClick={() => setUploadModalFamily(null)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn-glass btn-primary"
                  disabled={Boolean(busyFamily) || !uploadFile}
                >
                  {busyFamily ? 'Validating & Installing...' : 'Validate & Activate Bundle'}
                </button>
              </div>
            </form>
          </div>
        </div>,
        document.body
      )}

      {/* Minimum Supported Agent Pre-Update Warning Modal */}
      <AgentCompatibilityWarningModal
        open={Boolean(warningModal)}
        title={warningModal?.title || ''}
        actionSummary={warningModal?.actionSummary || ''}
        confirmLabel={warningModal?.confirmLabel || 'Proceed Anyway'}
        preflight={warningModal?.preflight || null}
        busy={Boolean(busyFamily)}
        onCancel={() => setWarningModal(null)}
        onConfirm={() => {
          if (warningModal) void warningModal.onProceed();
        }}
      />
    </div>
  );
};
