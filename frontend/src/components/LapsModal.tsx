import React, { useState, useEffect, useCallback, useRef } from 'react';
import { KeyRound, ShieldAlert, Copy, RotateCcw, X, CheckCircle, Eye, Clock, AlertCircle } from 'lucide-react';
import { AuthUser, Device, LapsCredential } from '../types/index.js';
import { fetchLapsPassword, rotateLapsPassword } from '../services/api.js';
import { MfaChallengeModal } from './MfaChallengeModal.js';
import { ConfirmActionModal } from './ConfirmActionModal.js';
import { copyToClipboard } from '../utils/clipboard.js';
import { hasPermission } from '../utils/permissions.js';

interface LapsModalProps {
  device: Device;
  currentUser?: AuthUser | null;
  onClose: () => void;
}

const LapsModalDialog: React.FC<LapsModalProps> = ({ device, currentUser, onClose }) => {
  const canRevealLaps = hasPermission(currentUser, 'laps:reveal');
  const canRotateLaps = hasPermission(currentUser, 'laps:rotate');
  const [lapsData, setLapsData] = useState<LapsCredential | null>(null);
  const [isRevealed, setIsRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  const [countdown, setCountdown] = useState(900);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showMfa, setShowMfa] = useState(false);
  const [pendingActionAfterMfa, setPendingActionAfterMfa] = useState<'reveal' | 'rotate'>('reveal');
  const [rotateConfirmPrompt, setRotateConfirmPrompt] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (showMfa || rotateConfirmPrompt) return;
      onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showMfa, rotateConfirmPrompt, onClose]);

  const isPasswordCleartext = (val?: string | null) => Boolean(val && !val.includes('••'));

  const loadLaps = useCallback(
    async (reveal: boolean) => {
      setLoading(true);
      setError(null);
      try {
        const data = await fetchLapsPassword(device.id, reveal);
        if (data.mfaRequired) {
          setPendingActionAfterMfa('reveal');
          setShowMfa(true);
          return;
        }
        if (data.approvalRequired) {
          setError(data.message || 'LAPS credential access queued for Dual-Control approval.');
          return;
        }
        if (data.error) {
          setError(data.error);
          if (!data.accountName) return;
        }
        setLapsData(data);
        if (reveal && isPasswordCleartext(data.password)) {
          setIsRevealed(true);
          setCountdown(900);
        } else if (!reveal) {
          setIsRevealed(false);
        }
      } catch (err: unknown) {
        setError(err instanceof Error ? err.message : 'Failed to load LAPS vault record.');
      } finally {
        setLoading(false);
      }
    },
    [device.id]
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await fetchLapsPassword(device.id, false);
        if (cancelled) return;
        if (data.mfaRequired) {
          setPendingActionAfterMfa('reveal');
          setShowMfa(true);
          return;
        }
        setLapsData(data);
        setError(data.error || null);
        setIsRevealed(false);
      } catch (err: unknown) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load LAPS vault record.');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [device.id]);

  useEffect(() => {
    if (!isRevealed) return;
    const interval = setInterval(() => {
      setCountdown((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => clearInterval(interval);
  }, [isRevealed]);

  useEffect(() => {
    if (!isRevealed || countdown > 0) return;
    const timer = setTimeout(() => {
      setIsRevealed(false);
      setCountdown(900);
      void loadLaps(false);
    }, 0);
    return () => clearTimeout(timer);
  }, [isRevealed, countdown, loadLaps]);

  const executeRotation = async (revealAfterRotate: boolean) => {
    setLoading(true);
    setError(null);
    try {
      const data = await rotateLapsPassword(device.id, revealAfterRotate);
      if (data.mfaRequired) {
        setPendingActionAfterMfa('rotate');
        setShowMfa(true);
        return;
      }
      if ((data as { approvalRequired?: boolean; message?: string }).approvalRequired) {
        setError(null);
        setLapsData((prev) => ({
          ...(prev || {}),
          ...data
        }));
        setIsRevealed(false);
        return;
      }
      setLapsData(data);
      if (data.error) {
        setError(data.error);
      }
      if (revealAfterRotate && isPasswordCleartext(data.password)) {
        setIsRevealed(true);
        setCountdown(900);
      } else {
        setIsRevealed(false);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to rotate LAPS password.');
    } finally {
      setLoading(false);
    }
  };

  const handleRevealClick = () => {
    loadLaps(true);
  };

  const isProvisioned = Boolean(
    lapsData &&
      lapsData.provisioned !== false &&
      lapsData.rotationStatus !== 'not_provisioned' &&
      lapsData.rotationStatus !== 'push_failed' &&
      (lapsData.lastRotated || lapsData.password)
  );

  const handleRotate = () => {
    const acc = lapsData?.accountName || 'LocalAdmin';
    const promptMsg = !isProvisioned
      ? `Provision local admin account '${acc}' and set a verified LAPS password on ${device.hostname}?`
      : device.lifecycle_state === 'pending_offboard'
        ? `${device.hostname} is queued in Pending Offboarding. Scheduled/manual rotations are skipped so the current local admin password is never lost before offboarding completes.`
        : device.status !== 'online'
          ? `${device.hostname} is currently OFFLINE. Queue a deferred rotation that will ONLY execute once the endpoint returns online (keeping the current working password intact in Vitrine so you are never locked out)?`
          : `Immediately rotate the local administrator (${acc}) password on ${device.hostname}?`;
    setRotateConfirmPrompt(promptMsg);
  };

  const handleCopy = () => {
    if (lapsData?.password && isRevealed && isPasswordCleartext(lapsData.password)) {
      copyToClipboard(lapsData.password);
      setCopied(true);
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopied(false), 2000);
    }
  };

  const formatTime = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}:${s < 10 ? '0' : ''}${s}`;
  };

  return (
    <>
      <div className="modal-backdrop" id="laps-modal" onClick={onClose}>
        <div
          className="glass-modal glass-modal-sm"
          role="dialog"
          aria-modal="true"
          aria-label="Automated LAPS Vault"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="modal-header">
            <div className="modal-title">
              <KeyRound size={20} style={{ color: 'var(--primary)' }} />
              <span>Automated LAPS Vault</span>
            </div>
            <button type="button" className="btn-glass btn-icon" onClick={onClose} id="close-laps-btn" aria-label="Close LAPS modal">
              <X size={18} />
            </button>
          </div>

          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
            <div
              style={{
                background: 'rgba(0, 242, 254, 0.08)',
                border: '1px solid rgba(0, 242, 254, 0.2)',
                padding: '0.85rem 1rem',
                borderRadius: '8px'
              }}
            >
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--primary)', marginBottom: '0.2rem' }}>
                Endpoint: {device.hostname}
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Stored securely in the encrypted credential vault. Every access or rotation is recorded in the audit log.
              </div>
            </div>

            {error && (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.45rem',
                  background: 'rgba(239, 68, 68, 0.14)',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  padding: '0.65rem 0.85rem',
                  borderRadius: '6px',
                  fontSize: '0.78rem',
                  color: 'var(--accent-danger)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <AlertCircle size={15} style={{ flexShrink: 0 }} />
                  <span>{error}</span>
                </div>
                {lapsData?.pushOutput && (
                  <details style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                    <summary style={{ cursor: 'pointer' }}>Agent Verification Output</summary>
                    <pre style={{ marginTop: '0.35rem', whiteSpace: 'pre-wrap', wordBreak: 'break-word', fontFamily: 'var(--font-mono)' }}>
                      {lapsData.pushOutput}
                    </pre>
                  </details>
                )}
              </div>
            )}

            {lapsData && !isProvisioned && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: '0.6rem',
                  background: 'rgba(245, 158, 11, 0.14)',
                  border: '1px solid rgba(245, 158, 11, 0.38)',
                  padding: '0.75rem 0.9rem',
                  borderRadius: '8px',
                  fontSize: '0.77rem',
                  color: 'var(--text-main)',
                  lineHeight: 1.45
                }}
              >
                <ShieldAlert size={16} style={{ flexShrink: 0, marginTop: '0.1rem', color: 'var(--accent-warning)' }} />
                <div>
                  <strong>Account &apos;{lapsData.accountName}&apos; Not Yet Provisioned on Endpoint:</strong>{' '}
                  {lapsData.pendingRotationReason ||
                    `No verified local admin credential has been created on ${device.hostname} yet. Click "Provision Account & Set Password Now" below once the device is online.`}
                </div>
              </div>
            )}

            {lapsData?.autoRotateScheduled && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.6rem',
                  background: 'rgba(245, 158, 11, 0.12)',
                  border: '1px solid rgba(245, 158, 11, 0.3)',
                  padding: '0.65rem 0.85rem',
                  borderRadius: '6px',
                  fontSize: '0.75rem',
                  color: 'var(--accent-warning)'
                }}
              >
                <Clock size={16} />
                <span>
                  <strong>Rotate-On-Access Active:</strong> Password will auto-rotate upon grace window expiry.
                </span>
              </div>
            )}

            {(lapsData as { approvalRequired?: boolean; message?: string } | null)?.approvalRequired && (
              <div
                style={{
                  background: 'rgba(56, 189, 248, 0.12)',
                  border: '1px solid rgba(56, 189, 248, 0.4)',
                  color: 'var(--text-main)',
                  padding: '0.65rem 0.9rem',
                  borderRadius: '8px',
                  fontSize: '0.8rem'
                }}
              >
                <strong>Dual-Control Approval Required:</strong>{' '}
                {(lapsData as { message?: string }).message || 'Request submitted for peer approval.'}
              </div>
            )}

            {isProvisioned &&
              (device.status !== 'online' ||
                lapsData?.rotationPendingOnline ||
                device.lifecycle_state === 'pending_offboard') && (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '0.6rem',
                    background: 'rgba(56, 189, 248, 0.12)',
                    border: '1px solid rgba(56, 189, 248, 0.35)',
                    padding: '0.7rem 0.9rem',
                    borderRadius: '8px',
                    fontSize: '0.75rem',
                    color: 'var(--text-main)',
                    lineHeight: 1.45
                  }}
                >
                  <Clock size={16} style={{ flexShrink: 0, marginTop: '0.1rem', color: 'var(--primary)' }} />
                  <div>
                    <strong>
                      {device.lifecycle_state === 'pending_offboard'
                        ? 'Pending Offboarding Guard Active (Scheduled Rotations Skipped):'
                        : 'Offline Lockout Protection Active (Rotation Deferred Until Online):'}
                    </strong>{' '}
                    {lapsData?.pendingRotationReason ||
                      (device.lifecycle_state === 'pending_offboard'
                        ? 'Because this endpoint is pending offboarding, scheduled LAPS rotations are skipped so the current local admin password remains intact.'
                        : 'Because this endpoint is currently offline, Vitrine preserves the last confirmed working password in the vault and defers any scheduled rotation until the agent reconnects.')}
                  </div>
                </div>
              )}

            <div className="form-group" style={{ marginBottom: 0 }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: '0.3rem'
                }}
              >
                <label className="form-label" style={{ margin: 0 }}>
                  Local Admin Username
                </label>
                {device.os_type === 'windows' && lapsData?.sid500BuiltinDisabled === true && (
                  <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                    Built-in Administrator Account Disabled
                  </span>
                )}
              </div>
              <input type="text" className="glass-input" readOnly value={lapsData?.accountName || 'LocalAdmin'} />
              {lapsData?.previousAccountName && lapsData.previousAccountName !== lapsData.accountName && (
                <div style={{ fontSize: '0.72rem', color: 'var(--primary)', marginTop: '0.3rem' }}>
                  Previous Username: <code>{lapsData.previousAccountName}</code>
                </div>
              )}
            </div>

            <div className="form-group" style={{ marginBottom: 0 }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: '0.35rem'
                }}
              >
                <label className="form-label" style={{ margin: 0 }}>
                  Current Password
                </label>
                {isRevealed && (
                  <span style={{ fontSize: '0.75rem', color: 'var(--accent-warning)', fontWeight: 600 }}>
                    Auto-Masking in {formatTime(countdown)}
                  </span>
                )}
              </div>

              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <input
                  type="text"
                  className="glass-input"
                  style={{
                    fontFamily: isProvisioned ? 'var(--font-mono)' : undefined,
                    letterSpacing: !isProvisioned ? 'normal' : isRevealed ? '0.05em' : '0.2em',
                    color: !isProvisioned ? 'var(--text-dim)' : undefined
                  }}
                  readOnly
                  value={
                    !isProvisioned
                      ? 'Not yet provisioned — no password stored in vault'
                      : isRevealed && isPasswordCleartext(lapsData?.password)
                        ? lapsData?.password
                        : '••••••••••••••••••••'
                  }
                />
                {(lapsData as { approvalRequired?: boolean; message?: string } | null)?.approvalRequired && (
              <div
                style={{
                  background: 'rgba(56, 189, 248, 0.12)',
                  border: '1px solid rgba(56, 189, 248, 0.4)',
                  color: 'var(--text-main)',
                  padding: '0.65rem 0.9rem',
                  borderRadius: '8px',
                  fontSize: '0.8rem'
                }}
              >
                <strong>Dual-Control Approval Required:</strong>{' '}
                {(lapsData as { message?: string }).message || 'Request submitted for peer approval.'}
              </div>
            )}

            {isProvisioned && isRevealed && isPasswordCleartext(lapsData?.password) ? (
                  <button type="button" className="btn-glass" onClick={handleCopy} title="Copy to clipboard">
                    {copied ? <CheckCircle size={16} style={{ color: 'var(--accent-success)' }} /> : <Copy size={16} />}
                  </button>
                ) : canRevealLaps ? (
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    onClick={handleRevealClick}
                    disabled={loading || !isProvisioned}
                    title={!isProvisioned ? 'Provision account on endpoint first' : 'Reveal vaulted password'}
                    id="reveal-laps-btn"
                  >
                    <Eye size={16} /> Reveal
                  </button>
                ) : null}
              </div>
            </div>

            {isRevealed && isPasswordCleartext(lapsData?.previousPassword) && (
              <div
                className="form-group"
                style={{
                  marginBottom: 0,
                  background: 'var(--input-bg)',
                  padding: '0.65rem 0.85rem',
                  borderRadius: '8px',
                  border: '1px solid var(--glass-border)'
                }}
              >
                <label
                  className="form-label"
                  style={{ fontSize: '0.74rem', color: 'var(--text-dim)', marginBottom: '0.25rem' }}
                >
                  Previous Password ({lapsData?.previousAccountName || lapsData?.accountName})
                </label>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.82rem', userSelect: 'all' }}>
                  {lapsData?.previousPassword}
                </div>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', color: 'var(--text-dim)' }}>
              <span>
                Last Rotated: {isProvisioned && lapsData?.lastRotated ? new Date(lapsData.lastRotated).toLocaleDateString() : 'Not provisioned'}
              </span>
              <span>
                Expires: {isProvisioned && lapsData?.expiresAt ? new Date(lapsData.expiresAt).toLocaleDateString() : 'Pending Provisioning'}
              </span>
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                background: 'rgba(239, 68, 68, 0.1)',
                border: '1px solid rgba(239, 68, 68, 0.25)',
                padding: '0.65rem 0.85rem',
                borderRadius: '6px'
              }}
            >
              <ShieldAlert size={16} style={{ color: 'var(--accent-danger)' }} />
              <span style={{ fontSize: '0.72rem', color: 'var(--accent-danger)' }}>
                Viewing passwords records an immutable audit entry bound to your authenticated user session.
              </span>
            </div>
          </div>

          <div className="modal-footer" style={{ display: 'flex', justifyContent: canRotateLaps ? 'space-between' : 'flex-end' }}>
            {canRotateLaps && (
              <button
                type="button"
                className="btn-glass"
                onClick={handleRotate}
                disabled={loading || device.lifecycle_state === 'archived' || (!isProvisioned && device.status !== 'online')}
                title={!isProvisioned && device.status !== 'online' ? 'Endpoint must be online to provision and verify a new local admin account' : undefined}
                style={{ color: 'var(--primary)' }}
              >
                <RotateCcw size={14} />{' '}
                {!isProvisioned
                  ? device.status !== 'online'
                    ? 'Endpoint Offline — Cannot Provision'
                    : 'Provision Account & Set Password Now'
                  : device.lifecycle_state === 'pending_offboard'
                    ? 'Rotation Skipped (Pending Offboard)'
                    : device.status !== 'online'
                      ? 'Queue Rotation for Next Check-In'
                      : 'Rotate Password Now'}
              </button>
            )}
            <button type="button" className="btn-glass btn-primary" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      </div>

      <ConfirmActionModal
        isOpen={Boolean(rotateConfirmPrompt)}
        onClose={() => !loading && setRotateConfirmPrompt(null)}
        onConfirm={async () => {
          setRotateConfirmPrompt(null);
          await executeRotation(device.status === 'online' && device.lifecycle_state !== 'pending_offboard');
        }}
        title={!isProvisioned ? 'Provision Local Admin LAPS' : 'Rotate LAPS Password'}
        description={rotateConfirmPrompt || ''}
        confirmLabel={!isProvisioned ? 'Provision & Set' : device.status !== 'online' ? 'Queue Rotation' : 'Rotate Password'}
        variant="warning"
        loading={loading}
      />

      <MfaChallengeModal
        isOpen={showMfa}
        onClose={() => setShowMfa(false)}
        onSuccess={() => {
          if (pendingActionAfterMfa === 'rotate') {
            executeRotation(device.status === 'online' && device.lifecycle_state !== 'pending_offboard');
          } else {
            loadLaps(true);
          }
        }}
        title="Verify Identity: View Local Admin Password"
        description={`Verify your identity to view the local administrator credentials for ${device.hostname}.`}
        secretType="laps_credential"
        deviceId={device.id}
      />
    </>
  );
};

export const LapsModal: React.FC<LapsModalProps> = (props) => (
  <LapsModalDialog key={props.device.id} {...props} />
);
