import React, { useEffect, useState } from 'react';
import { KeyRound, Mail, ArrowLeft } from 'lucide-react';
import { requestJson } from '../services/api/client.js';

/** Reads ?reset_token= or ?invite_token= from the address bar. */
export function getPasswordLinkTokenFromUrl(): { token: string; kind: 'reset' | 'invite' } | null {
  const p = new URLSearchParams(window.location.search);
  const reset = p.get('reset_token');
  if (reset) return { token: reset, kind: 'reset' };
  const invite = p.get('invite_token');
  if (invite) return { token: invite, kind: 'invite' };
  return null;
}

function clearTokenFromUrl() {
  const p = new URLSearchParams(window.location.search);
  p.delete('reset_token');
  p.delete('invite_token');
  const q = p.toString();
  window.history.replaceState({}, '', `${window.location.pathname}${q ? `?${q}` : ''}`);
}

const pageWrapStyle: React.CSSProperties = {
  minHeight: '100vh',
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  padding: '1.5rem'
};

const cardStyle: React.CSSProperties = {
  maxWidth: 440,
  width: '100%',
  padding: '2rem',
  display: 'flex',
  flexDirection: 'column',
  gap: '0.85rem'
};

/** Set a new password from an emailed reset or invite link. */
export const SetPasswordFromLinkView: React.FC<{ token: string; kind: 'reset' | 'invite'; brandName: string; onDone: () => void }> = ({ token, kind, brandName, onDone }) => {
  const [check, setCheck] = useState<{ valid: boolean; username?: string } | null>(null);
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  useEffect(() => {
    requestJson<{ valid: boolean; username?: string }>(`/auth/password-reset/check?token=${encodeURIComponent(token)}`, { suppressAuthEvent: true })
      .then(setCheck)
      .catch(() => setCheck({ valid: false }));
  }, [token]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pw.length < 10) return setMsg('The password must be at least 10 characters.');
    if (pw !== pw2) return setMsg('The two passwords do not match.');
    setBusy(true);
    setMsg(null);
    try {
      const res = await requestJson<{ success: boolean; error?: string; message?: string }>('/auth/password-reset/complete', {
        method: 'POST',
        body: JSON.stringify({ token, password: pw }),
        returnErrorPayload: true,
        suppressAuthEvent: true
      });
      if (res.success) {
        setDone(true);
        setMsg(res.message || 'Your password is set. You can sign in now.');
      } else setMsg(res.error || 'Could not set the password.');
    } catch {
      setMsg('Could not reach the server. Try again.');
    } finally {
      setBusy(false);
    }
  };

  const title = kind === 'invite' ? `Welcome to ${brandName}` : 'Choose a new password';
  return (
    <div style={pageWrapStyle}>
      <div className="glass-card" style={cardStyle} id="password-link-view">
        <h2 style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', margin: 0 }}>
          <KeyRound size={18} /> {title}
        </h2>
        {check === null && <span>Checking your link...</span>}
        {check && !check.valid && !done && (
          <span style={{ color: 'var(--accent-danger)' }}>This link is invalid, was already used, or has expired. Ask for a new one.</span>
        )}
        {check?.valid && !done && (
          <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
            <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              {kind === 'invite' ? `Choose a password for your account "${check.username}".` : `Choose a new password for "${check.username}".`} Use at least 10 characters.
            </span>
            <input className="glass-input" type="password" autoComplete="new-password" placeholder="New password" value={pw} onChange={(e) => setPw(e.target.value)} />
            <input className="glass-input" type="password" autoComplete="new-password" placeholder="Type it again" value={pw2} onChange={(e) => setPw2(e.target.value)} />
            <button className="btn-glass btn-primary" type="submit" disabled={busy}>
              {busy ? 'Saving...' : 'Save password'}
            </button>
          </form>
        )}
        {msg && <span style={{ fontSize: '0.85rem', color: done ? 'var(--accent-success)' : 'var(--accent-danger)' }}>{msg}</span>}
        <button
          type="button"
          className="btn-glass"
          onClick={() => {
            clearTokenFromUrl();
            onDone();
          }}
        >
          <ArrowLeft size={14} /> Go to sign in
        </button>
      </div>
    </div>
  );
};

/** "Forgot your password?" form shown from the sign-in page. */
export const ForgotPasswordView: React.FC<{ onBack: () => void }> = ({ onBack }) => {
  const [email, setEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    try {
      const res = await requestJson<{ success: boolean; message?: string; error?: string }>('/auth/password-reset/request', {
        method: 'POST',
        body: JSON.stringify({ email }),
        returnErrorPayload: true,
        suppressAuthEvent: true
      });
      setMsg({ ok: Boolean(res.success), text: res.success ? res.message || 'Check your email.' : res.error || 'Something went wrong.' });
    } catch {
      setMsg({ ok: false, text: 'Could not reach the server. Try again.' });
    } finally {
      setBusy(false);
    }
  };
  return (
    <div style={pageWrapStyle}>
      <div className="glass-card" style={cardStyle} id="forgot-password-view">
        <h2 style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', margin: 0 }}>
          <Mail size={18} /> Reset your password
        </h2>
        <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
          Enter the email address on your account. If it matches an account, we will email a link to choose a new password. If you sign in with SSO, use "Sign in with SSO" instead.
        </span>
        <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
          <input className="glass-input" type="email" autoComplete="email" placeholder="you@example.com" value={email} onChange={(e) => setEmail(e.target.value)} required />
          <button className="btn-glass btn-primary" type="submit" disabled={busy || !email}>
            {busy ? 'Sending...' : 'Email me a reset link'}
          </button>
        </form>
        {msg && <span style={{ fontSize: '0.85rem', color: msg.ok ? 'var(--accent-success)' : 'var(--accent-danger)' }}>{msg.text}</span>}
        <button type="button" className="btn-glass" onClick={onBack}>
          <ArrowLeft size={14} /> Back to sign in
        </button>
      </div>
    </div>
  );
};
