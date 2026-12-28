import React, { useCallback, useEffect, useState } from 'react';
import { Check, Edit3, KeyRound, Plus, ShieldCheck, Trash2, X } from 'lucide-react';
import type { Settings, UserPasskey } from '../../types/index.js';
import {
  deletePasskey,
  getPasskeyRegisterOptions,
  listPasskeys,
  renamePasskey,
  updateSettings,
  verifyPasskeyRegister
} from '../../services/api.js';
import { isWebAuthnSupported, registerPasskeyInBrowser } from '../../utils/webauthn.js';
import { formatSafeLocaleDate, getErrorMessage } from './helpers.js';
import type { RequestConfirmFn, RequestMfaRetryFn } from './types.js';

interface PasskeysSectionProps {
  requestConfirm: RequestConfirmFn;
  requestMfaRetry: RequestMfaRetryFn;
  onSettingsUpdated?: (updated: Settings) => void;
}

export const PasskeysSection: React.FC<PasskeysSectionProps> = ({
  requestConfirm,
  requestMfaRetry,
  onSettingsUpdated
}) => {
  const [passkeysEnabled, setPasskeysEnabled] = useState(true);
  const [credentials, setCredentials] = useState<UserPasskey[]>([]);
  const [newName, setNewName] = useState('');
  const [busy, setBusy] = useState(false);
  const [toggling, setToggling] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingName, setEditingName] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [noticeIsError, setNoticeIsError] = useState(false);

  const webAuthnSupported = isWebAuthnSupported();

  const refreshPasskeys = useCallback(async () => {
    try {
      const pkRes = await listPasskeys();
      setCredentials(Array.isArray(pkRes.credentials) ? pkRes.credentials : []);
      setPasskeysEnabled(Boolean(pkRes.enabled));
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to load passkeys: ${getErrorMessage(err)}`);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    listPasskeys()
      .then((pkRes) => {
        if (cancelled) return;
        setCredentials(Array.isArray(pkRes.credentials) ? pkRes.credentials : []);
        setPasskeysEnabled(Boolean(pkRes.enabled));
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setNoticeIsError(true);
        setNotice(`Failed to load passkeys: ${getErrorMessage(err)}`);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleTogglePasskeysEnabled = async (nextVal: boolean) => {
    setToggling(true);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await updateSettings({ passkeys_enabled: nextVal ? 1 : 0 });
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Update Global Passkeys Setting',
          secretType: 'passkeys_setting',
          onVerified: () => handleTogglePasskeysEnabled(nextVal)
        });
        return;
      }
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to update passkey policy.');
        return;
      }
      setPasskeysEnabled(nextVal);
      if (res.settings) onSettingsUpdated?.(res.settings);
      setNoticeIsError(false);
      setNotice(`✓ Passkey authentication ${nextVal ? 'enabled' : 'disabled'} globally.`);
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to update passkey setting: ${getErrorMessage(err)}`);
    } finally {
      setToggling(false);
    }
  };

  const handleRegisterPasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!webAuthnSupported) {
      setNoticeIsError(true);
      setNotice('This browser does not support WebAuthn / FIDO2 passkeys.');
      return;
    }
    const runRegister = async () => {
      setBusy(true);
      setNotice(null);
      setNoticeIsError(false);
      try {
        const optsRes = await getPasskeyRegisterOptions();
        if ((optsRes as { mfaRequired?: boolean }).mfaRequired) {
          requestMfaRetry({
            title: 'Verify MFA to Register Passkey',
            secretType: 'passkey_register',
            onVerified: () => runRegister()
          });
          return;
        }
        if (!optsRes.success || !optsRes.challengeId || !optsRes.options) {
          setNoticeIsError(true);
          setNotice(optsRes.error || 'Unable to start passkey registration.');
          return;
        }
        const attResponse = await registerPasskeyInBrowser(optsRes.options);
        const label = newName.trim() || `${navigator.platform || 'Browser'} Passkey`;
        const verRes = await verifyPasskeyRegister(optsRes.challengeId, attResponse, label);
        if ((verRes as { mfaRequired?: boolean }).mfaRequired) {
          requestMfaRetry({
            title: 'Verify MFA to Complete Passkey Registration',
            secretType: 'passkey_register',
            onVerified: () => runRegister()
          });
          return;
        }
        if (!verRes.success) {
          setNoticeIsError(true);
          setNotice(verRes.error || 'Failed to verify registered passkey.');
          return;
        }
        setNewName('');
        setNoticeIsError(false);
        setNotice(`✓ Registered passkey "${label}". You can now use it for sign-in and Step-Up MFA.`);
        await refreshPasskeys();
      } catch (err: unknown) {
        setNoticeIsError(true);
        setNotice(err instanceof Error ? err.message : 'Passkey registration was cancelled or failed.');
      } finally {
        setBusy(false);
      }
    };
    await runRegister();
  };

  const handleSaveRename = async (id: string) => {
    const clean = editingName.trim();
    if (!clean) return;
    try {
      const res = await renamePasskey(id, clean);
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to rename passkey.');
        return;
      }
      setEditingId(null);
      setEditingName('');
      await refreshPasskeys();
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to rename passkey: ${getErrorMessage(err)}`);
    }
  };

  const handleDelete = (pk: UserPasskey) => {
    requestConfirm({
      title: 'Remove Passkey',
      description: `Remove "${pk.name}" from your account? It will no longer work for passwordless sign-in or Step-Up MFA.`,
      confirmLabel: 'Remove Passkey',
      variant: 'danger',
      onConfirm: async () => {
        const doDelete = async (): Promise<void> => {
          const res = await deletePasskey(pk.id);
          if ((res as { mfaRequired?: boolean }).mfaRequired) {
            requestMfaRetry({
              title: 'Verify MFA to Remove Passkey',
              secretType: 'passkey_delete',
              onVerified: () => doDelete()
            });
            return;
          }
          if (!res.success) {
            setNoticeIsError(true);
            setNotice(res.error || 'Failed to delete passkey.');
            return;
          }
          setNoticeIsError(false);
          setNotice(`✓ Removed passkey "${pk.name}".`);
          await refreshPasskeys();
        };
        await doDelete();
      }
    });
  };

  return (
    <div className="glass-card" id="passkeys-management-card">
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '0.75rem',
          flexWrap: 'wrap',
          marginBottom: '1rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <KeyRound size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 600 }}>Passkeys (WebAuthn / FIDO2)</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Register hardware security keys or platform passkeys (Touch ID, Windows Hello, 1Password) for phishing-resistant login and Step-Up MFA.
            </p>
          </div>
        </div>
        <label
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            cursor: toggling ? 'not-allowed' : 'pointer',
            fontSize: '0.8rem',
            padding: '0.35rem 0.7rem',
            borderRadius: '8px',
            border: '1px solid var(--glass-border)',
            background: 'var(--surface-panel-muted)'
          }}
        >
          <input
            type="checkbox"
            checked={passkeysEnabled}
            disabled={toggling}
            onChange={(e) => void handleTogglePasskeysEnabled(e.target.checked)}
            id="toggle-passkeys-enabled"
          />
          <span>Allow Passkey Sign-In Globally</span>
        </label>
      </div>

      {notice && (
        <div
          style={{
            marginBottom: '0.85rem',
            padding: '0.65rem 0.85rem',
            borderRadius: '8px',
            fontSize: '0.8rem',
            background: noticeIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            border: `1px solid ${noticeIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
            color: noticeIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
          }}
        >
          {notice}
        </div>
      )}

      {!webAuthnSupported && (
        <div
          style={{
            marginBottom: '0.85rem',
            padding: '0.6rem 0.85rem',
            borderRadius: '8px',
            fontSize: '0.78rem',
            background: 'rgba(245, 158, 11, 0.12)',
            border: '1px solid rgba(245, 158, 11, 0.35)',
            color: 'var(--accent-warning)'
          }}
        >
          WebAuthn requires HTTPS (or localhost) in a modern browser. Passkey registration is unavailable in the current browser context.
        </div>
      )}

      <form
        onSubmit={(e) => void handleRegisterPasskey(e)}
        style={{ display: 'flex', gap: '0.65rem', alignItems: 'center', flexWrap: 'wrap', marginBottom: '1rem' }}
      >
        <input
          type="text"
          className="glass-input"
          style={{ flex: '1 1 240px', maxWidth: '360px' }}
          placeholder="Passkey label (e.g., MacBook Touch ID, YubiKey 5)"
          value={newName}
          onChange={(e) => setNewName(e.target.value)}
          disabled={busy || !webAuthnSupported}
          id="passkey-name-input"
        />
        <button
          type="submit"
          className="btn-glass btn-primary"
          disabled={busy || !webAuthnSupported || !passkeysEnabled}
          id="btn-register-passkey"
        >
          <Plus size={14} /> {busy ? 'Waiting for Authenticator...' : 'Register New Passkey'}
        </button>
      </form>

      <div className="table-wrapper">
        <table className="glass-table glass-table-compact">
          <thead>
            <tr>
              <th>Name</th>
              <th>Type / Sync</th>
              <th>Created</th>
              <th>Last Used</th>
              <th style={{ width: '120px' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {credentials.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', padding: '1rem', color: 'var(--text-dim)' }}>
                  No passkeys registered for your account yet.
                </td>
              </tr>
            ) : (
              credentials.map((pk) => (
                <tr key={pk.id}>
                  <td>
                    {editingId === pk.id ? (
                      <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center' }}>
                        <input
                          type="text"
                          className="glass-input"
                          style={{ padding: '0.2rem 0.45rem', fontSize: '0.78rem' }}
                          value={editingName}
                          onChange={(e) => setEditingName(e.target.value)}
                        />
                        <button
                          type="button"
                          className="btn-glass btn-icon"
                          title="Save Name"
                          onClick={() => void handleSaveRename(pk.id)}
                        >
                          <Check size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn-glass btn-icon"
                          title="Cancel"
                          onClick={() => setEditingId(null)}
                        >
                          <X size={13} />
                        </button>
                      </div>
                    ) : (
                      <span style={{ fontWeight: 600 }}>{pk.name}</span>
                    )}
                  </td>
                  <td>
                    <span className="status-pill status-online" style={{ fontSize: '0.67rem', padding: '0.1rem 0.45rem' }}>
                      <ShieldCheck size={11} style={{ marginRight: '3px' }} />
                      {pk.deviceType || 'multiDevice'}
                      {pk.backedUp ? ' · Synced' : ''}
                    </span>
                  </td>
                  <td style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    {formatSafeLocaleDate(pk.createdAt)}
                  </td>
                  <td style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    {pk.lastUsedAt ? formatSafeLocaleDate(pk.lastUsedAt) : 'Never'}
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: '0.35rem' }}>
                      <button
                        type="button"
                        className="btn-glass btn-icon"
                        title="Rename Passkey"
                        onClick={() => {
                          setEditingId(pk.id);
                          setEditingName(pk.name);
                        }}
                      >
                        <Edit3 size={13} />
                      </button>
                      <button
                        type="button"
                        className="btn-glass btn-icon"
                        title="Delete Passkey"
                        style={{ color: 'var(--accent-danger)' }}
                        onClick={() => handleDelete(pk)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
