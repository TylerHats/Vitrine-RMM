import React, { useEffect, useState } from 'react';
import { ShieldCheck, Lock, AlertCircle, X, Check, KeyRound } from 'lucide-react';
import { verifyMfa, getPasskeyStepUpOptions, verifyPasskeyStepUp } from '../services/api.js';
import { requestJson } from '../services/api/client.js';
import { authenticatePasskeyInBrowser, isWebAuthnSupported } from '../utils/webauthn.js';
import { formatSsoErrorCode } from '../utils/ssoErrors.js';

interface MfaChallengeModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: () => void;
  title?: string;
  description?: string;
  secretType?: string;
  deviceId?: string;
}

const MfaChallengeModalDialog: React.FC<Omit<MfaChallengeModalProps, 'isOpen'>> = ({
  onClose,
  onSuccess,
  title = 'Verify Your Identity',
  description = 'Enter your 6-digit authenticator code or a single-use recovery code to continue.',
  secretType = 'laps_credential',
  deviceId
}) => {
  const [code, setCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // SSO sessions confirm with the identity provider (live sign-in) instead of a Vitrine code.
  const [authMethod, setAuthMethod] = useState<'password' | 'oidc' | 'passkey' | null>(null);
  const [passkeyCount, setPasskeyCount] = useState(0);
  const [passkeysEnabled, setPasskeysEnabled] = useState(true);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [waitingForSso, setWaitingForSso] = useState(false);
  const popupRef = React.useRef<Window | null>(null);

  useEffect(() => {
    let cancelled = false;
    requestJson<{
      authMethod?: 'password' | 'oidc' | 'passkey' | null;
      userPasskeyCount?: number;
      passkeysEnabled?: boolean;
    }>('/auth/status', { suppressAuthEvent: true })
      .then((st) => {
        if (!cancelled) {
          setAuthMethod(st.authMethod === 'oidc' ? 'oidc' : st.authMethod === 'passkey' ? 'passkey' : 'password');
          setPasskeyCount(Number(st.userPasskeyCount || 0));
          setPasskeysEnabled(st.passkeysEnabled !== false);
        }
      })
      .catch(() => {
        if (!cancelled) setAuthMethod('password');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const canVerifyWithPasskey = passkeyCount > 0 && passkeysEnabled && isWebAuthnSupported();

  const handlePasskeyStepUp = async () => {
    setError(null);
    setPasskeyBusy(true);
    try {
      const opts = await getPasskeyStepUpOptions();
      if (!opts.success || !opts.challengeId || !opts.options) {
        setError(opts.error || 'Unable to start passkey verification.');
        return;
      }
      const assertion = await authenticatePasskeyInBrowser(opts.options);
      const res = await verifyPasskeyStepUp(opts.challengeId, assertion);
      if (res.success) {
        onSuccess();
        onClose();
      } else {
        setError(res.error || 'Passkey verification failed.');
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Passkey verification was cancelled or failed.');
    } finally {
      setPasskeyBusy(false);
    }
  };

  useEffect(() => {
    if (!waitingForSso) return;
    let pollInFlight = false;
    let settled = false;
    const finishOk = () => {
      if (settled) return;
      settled = true;
      window.clearInterval(timer);
      try {
        popupRef.current?.close();
      } catch {
        // The pop-up may already be closed or on another origin.
      }
      setWaitingForSso(false);
      onSuccess();
      onClose();
    };
    const finishErr = (message: string) => {
      if (settled) return;
      settled = true;
      window.clearInterval(timer);
      try {
        popupRef.current?.close();
      } catch {
        // Ignore close error
      }
      setWaitingForSso(false);
      setError(message);
    };
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const data = event.data as { type?: string; ok?: boolean; errorCode?: string | null } | null;
      if (!data || data.type !== 'vitrine_sso_stepup') return;
      if (data.ok) {
        finishOk();
      } else {
        finishErr(formatSsoErrorCode(data.errorCode));
      }
    };
    window.addEventListener('message', onMessage);
    const timer = window.setInterval(async () => {
      if (pollInFlight || settled) return;
      pollInFlight = true;
      try {
        const st = await requestJson<{ mfaVerified?: boolean }>('/auth/status', { suppressAuthEvent: true });
        if (st.mfaVerified) {
          finishOk();
        } else if (popupRef.current && popupRef.current.closed) {
          finishErr('The sign-in window was closed before you finished. Try again.');
        }
      } catch {
        // Network hiccup: keep polling until the pop-up closes.
      } finally {
        pollInFlight = false;
      }
    }, 1200);
    return () => {
      settled = true;
      window.removeEventListener('message', onMessage);
      window.clearInterval(timer);
    };
  }, [waitingForSso, onSuccess, onClose]);

  const startSsoStepUp = () => {
    setError(null);
    const url = `/api/auth/oidc/step-up?popup=1&returnTo=${encodeURIComponent('/?sso_stepup_popup=1')}`;
    const w = window.open(url, 'vitrine-sso-stepup', 'width=520,height=720');
    if (!w) {
      // Pop-ups blocked: do it in this tab and come back here afterwards.
      window.location.assign(`/api/auth/oidc/step-up?returnTo=${encodeURIComponent(window.location.pathname + window.location.search)}`);
      return;
    }
    popupRef.current = w;
    setWaitingForSso(true);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !loading) {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [loading, onClose]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = code.trim();
    if (cleaned.length < 6) {
      setError('Enter a valid 6-digit authenticator code or 8-character recovery code.');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const res = await verifyMfa(cleaned, secretType, deviceId);
      if (res.success) {
        setCode('');
        onSuccess();
        onClose();
      } else {
        setError(res.error || 'Invalid authentication or recovery code. Please try again.');
      }
    } catch {
      setError('Failed to communicate with authentication service.');
    } finally {
      setLoading(false);
    }
  };

  if (authMethod === 'oidc') {
    return (
      <div className="modal-backdrop" id="mfa-challenge-modal" style={{ zIndex: 9999 }} onClick={() => !waitingForSso && onClose()}>
        <div className="glass-modal glass-modal-sm" role="dialog" aria-modal="true" aria-label={title} style={{ border: '1px solid var(--primary)' }} onClick={(e) => e.stopPropagation()}>
          <div className="modal-header">
            <div className="modal-title">
              <Lock size={20} style={{ color: 'var(--primary)' }} />
              <span>{title}</span>
            </div>
            <button type="button" className="btn-glass btn-icon" onClick={onClose} aria-label="Close">
              <X size={18} />
            </button>
          </div>
          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1rem', fontSize: '0.85rem' }}>
            <span>
              You signed in with single sign-on (SSO). To continue, sign in again with your sign-in provider. A new window opens, and this
              window continues on its own when you are done. This unlocks protected actions for 5 minutes.
            </span>
            {error && (
              <span style={{ color: 'var(--accent-danger)', display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                <AlertCircle size={14} /> {error}
              </span>
            )}
            {waitingForSso && <span style={{ color: 'var(--text-muted)' }}>Waiting for you to finish signing in...</span>}
          </div>
          <div className="modal-footer" style={{ flexWrap: 'wrap', gap: '0.5rem' }}>
            <button type="button" className="btn-glass" onClick={onClose}>
              Cancel
            </button>
            {canVerifyWithPasskey && (
              <button
                type="button"
                className="btn-glass"
                id="mfa-passkey-stepup-btn"
                onClick={() => void handlePasskeyStepUp()}
                disabled={passkeyBusy || waitingForSso}
              >
                <KeyRound size={15} /> {passkeyBusy ? 'Verifying...' : 'Verify with Passkey'}
              </button>
            )}
            <button type="button" className="btn-glass btn-primary" id="sso-stepup-btn" onClick={startSsoStepUp} disabled={waitingForSso || passkeyBusy}>
              <ShieldCheck size={16} /> Confirm with SSO
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="modal-backdrop" id="mfa-challenge-modal" style={{ zIndex: 9999 }} onClick={() => !loading && onClose()}>
      <div
        className="glass-modal glass-modal-sm"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        style={{ border: '1px solid var(--primary)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title">
            <Lock size={20} style={{ color: 'var(--primary)' }} />
            <span>{title}</span>
          </div>
          <button type="button" className="btn-glass btn-icon" onClick={onClose} id="close-mfa-btn" disabled={loading} aria-label="Close MFA challenge">
            <X size={18} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            <div
              style={{
                background: 'rgba(0, 242, 254, 0.08)',
                border: '1px solid rgba(0, 242, 254, 0.2)',
                padding: '0.85rem 1rem',
                borderRadius: '8px',
                fontSize: '0.8rem',
                color: 'var(--text-muted)',
                lineHeight: 1.45
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                  fontWeight: 600,
                  color: 'var(--primary)',
                  marginBottom: '0.3rem'
                }}
              >
                <ShieldCheck size={16} />
                Protected Action Verification
              </div>
              {description}
            </div>

            {error && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                  background: 'rgba(239, 68, 68, 0.15)',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  padding: '0.65rem 0.85rem',
                  borderRadius: '6px',
                  fontSize: '0.78rem',
                  color: 'var(--accent-danger)'
                }}
              >
                <AlertCircle size={16} />
                <span>{error}</span>
              </div>
            )}

            <div className="form-group">
              <label className="form-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span>Authenticator or Recovery Code</span>
                <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)', textTransform: 'none' }}>
                  123456 or XXXX-XXXX
                </span>
              </label>
              <input
                type="text"
                className="glass-input"
                maxLength={12}
                autoFocus
                placeholder="000000"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^0-9a-zA-Z-]/g, '').toUpperCase())}
                style={{
                  fontSize: '1.35rem',
                  letterSpacing: '0.25em',
                  textAlign: 'center',
                  fontFamily: 'var(--font-mono)',
                  fontWeight: 700,
                  color: 'var(--primary)'
                }}
              />
            </div>
          </div>

          <div className="modal-footer" style={{ marginTop: '0.5rem', flexWrap: 'wrap', gap: '0.5rem' }}>
            <button type="button" className="btn-glass" onClick={onClose} disabled={loading || passkeyBusy}>
              Cancel
            </button>
            {canVerifyWithPasskey && (
              <button
                type="button"
                className="btn-glass"
                id="mfa-passkey-stepup-btn"
                disabled={loading || passkeyBusy}
                onClick={() => void handlePasskeyStepUp()}
              >
                <KeyRound size={15} /> {passkeyBusy ? 'Waiting...' : 'Verify with Passkey'}
              </button>
            )}
            <button
              type="submit"
              className="btn-glass btn-primary"
              disabled={loading || passkeyBusy || code.trim().length < 6}
              id="confirm-mfa-btn"
            >
              {loading ? (
                'Verifying...'
              ) : (
                <>
                  <Check size={16} /> Verify &amp; Unlock
                </>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export const MfaChallengeModal: React.FC<MfaChallengeModalProps> = ({ isOpen, ...rest }) => {
  if (!isOpen) return null;
  return <MfaChallengeModalDialog {...rest} />;
};
