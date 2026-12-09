import React, { useEffect, useRef, useState } from 'react';
import { Check, Copy, KeyRound, Lock, Plus, Trash2 } from 'lucide-react';
import {
  createScopedApiKey,
  regenerateMfaRecoveryCodes,
  revokeScopedApiKey,
  verifyMfa
} from '../../services/api.js';
import { copyToClipboard } from '../../utils/clipboard.js';
import { ALL_GRANULAR_PERMISSIONS } from '../../utils/permissions.js';
import { extractApiError, getErrorMessage, isErrorMessage } from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { SecurityMfaApiTabProps } from './types.js';

export const SecurityMfaApiTab: React.FC<SecurityMfaApiTabProps> = ({
  mfaInfo,
  apiKeys,
  tenants,
  refreshResources,
  requestConfirm,
  requestMfaRetry
}) => {
  const [showMfaSecret, setShowMfaSecret] = useState(false);
  const [confirmTotpCode, setConfirmTotpCode] = useState('');
  const [regenTotpCode, setRegenTotpCode] = useState('');
  const [regeneratedCodes, setRegeneratedCodes] = useState<string[] | null>(null);
  const [mfaNotice, setMfaNotice] = useState<string | null>(null);

  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyRole, setNewKeyRole] = useState<'technician' | 'auditor' | 'super_admin'>('technician');
  const [newKeyScopes, setNewKeyScopes] = useState<string[]>(['devices:read', 'alerts:triage', 'scripts:run']);
  const [newKeyTenantId, setNewKeyTenantId] = useState('');
  const [newKeyExpiresDays, setNewKeyExpiresDays] = useState(90);
  const [mintedRawApiKey, setMintedRawApiKey] = useState<string | null>(null);
  const [copiedApiKey, setCopiedApiKey] = useState(false);
  const [apiKeyNotice, setApiKeyNotice] = useState<string | null>(null);

  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleConfirmMfaEnrollment = async () => {
    if (!confirmTotpCode.trim()) return;
    setMfaNotice(null);
    try {
      const res = await verifyMfa(confirmTotpCode.trim(), 'mfa_enrollment_confirm');
      if (res.success) {
        setConfirmTotpCode('');
        setShowMfaSecret(false);
        setMfaNotice('✓ Authenticator verified & locked! Plaintext TOTP secret is now permanently redacted.');
        await refreshResources(['mfaEnrollment']);
      } else {
        setMfaNotice(`Verification failed: ${res.error || 'Invalid 6-digit TOTP code'}`);
      }
    } catch (err: unknown) {
      setMfaNotice(`Verification failed: ${getErrorMessage(err)}`);
    }
  };

  const handleRegenerateRecoveryCodes = async () => {
    if (!regenTotpCode.trim()) return;
    setMfaNotice(null);
    try {
      const res = await regenerateMfaRecoveryCodes(regenTotpCode.trim());
      if (res.success && res.recoveryCodes) {
        setRegeneratedCodes(res.recoveryCodes);
        setRegenTotpCode('');
        setMfaNotice('✓ Generated 8 fresh single-use recovery codes. Store them offline now.');
        await refreshResources(['mfaEnrollment']);
      } else {
        setMfaNotice(`Verification failed: ${res.error || 'Invalid 6-digit TOTP code'}`);
      }
    } catch (err: unknown) {
      setMfaNotice(`Verification failed: ${getErrorMessage(err)}`);
    }
  };

  const handleMintScopedApiKey = async () => {
    setApiKeyNotice(null);
    const validScopes = newKeyScopes.filter((s) =>
      (ALL_GRANULAR_PERMISSIONS as readonly string[]).includes(s)
    );
    if (!newKeyName.trim() || validScopes.length === 0) {
      setApiKeyNotice('Error: API Key label and at least one permission scope are required.');
      return;
    }
    try {
      const res = await createScopedApiKey({
        name: newKeyName.trim(),
        role: newKeyRole,
        scopes: validScopes,
        tenant_id: newKeyTenantId || null,
        expiresInDays: newKeyExpiresDays > 0 ? newKeyExpiresDays : null
      });
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Verify Identity: Create API Key',
          secretType: 'mint_api_key',
          onVerified: () => handleMintScopedApiKey()
        });
        return;
      }
      if (res.success && res.rawKey) {
        setMintedRawApiKey(res.rawKey);
        setNewKeyName('');
        setApiKeyNotice('✓ API key created. Copy it now — it will not be shown again.');
        await refreshResources(['apiKeys']);
      } else {
        setApiKeyNotice(`Failed to create API key: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setApiKeyNotice(`Failed to mint API key: ${getErrorMessage(err)}`);
    }
  };

  const inlineQrSvg = (mfaInfo?.qrSvg || mfaInfo?.qrCodeSvg || '').trim();
  const hasSafeInlineSvg = inlineQrSvg.startsWith('<svg');

  return (
    <>
      <SectionHeader
        title="5. Two-Factor Authentication & API Keys"
        subtitle="Manage authenticator two-factor security, emergency recovery codes, and scoped API keys for integrations."
        accentColor="var(--accent-success)"
      />

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem' }}>
        {/* Two-Factor Authentication & Single-Use Recovery Codes */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Lock size={20} color="var(--accent-success)" />
              <div>
                <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Two-Factor Authentication &amp; Recovery Codes</h3>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  Authenticator verification for protected credentials and recovery exports
                </span>
              </div>
            </div>
            <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
              {mfaInfo ? `${mfaInfo.remainingRecoveryCodes} Recovery Codes Left` : 'Active'}
            </span>
          </div>

          {mfaInfo && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.6rem 0.85rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.08)', border: '1px solid var(--glass-border)', fontSize: '0.78rem' }}>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.7rem', display: 'block' }}>
                    Authenticator Setup Key {mfaInfo.confirmed || mfaInfo.secretRedacted ? '(Confirmed & Locked)' : '(Setup Pending)'}
                  </span>
                  <code style={{ color: 'var(--primary)', fontWeight: 600 }}>
                    {showMfaSecret
                      ? mfaInfo.secretBase32 || 'Hidden after confirmation'
                      : '••••••••••••••••••••••••••••••••'}
                  </code>
                </div>
                <button type="button" className="btn-glass" style={{ fontSize: '0.72rem', padding: '0.25rem 0.6rem' }} onClick={() => setShowMfaSecret(!showMfaSecret)}>
                  {showMfaSecret ? 'Hide Secret' : 'Show QR / Secret'}
                </button>
              </div>
              {showMfaSecret && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', fontSize: '0.72rem', color: 'var(--text-muted)', wordBreak: 'break-all' }}>
                  {mfaInfo.otpAuthUri && !mfaInfo.secretRedacted ? (
                    <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
                      {hasSafeInlineSvg ? (
                        <img
                          src={`data:image/svg+xml;utf8,${encodeURIComponent(inlineQrSvg)}`}
                          alt="TOTP QR Code"
                          style={{ width: '132px', height: '132px', background: '#fff', padding: '6px', borderRadius: '8px' }}
                        />
                      ) : (
                        <div
                          style={{
                            width: '132px',
                            minHeight: '132px',
                            padding: '0.65rem',
                            borderRadius: '8px',
                            background: 'rgba(245, 158, 11, 0.1)',
                            border: '1px solid rgba(245, 158, 11, 0.35)',
                            color: 'var(--accent-warning)',
                            fontSize: '0.7rem',
                            display: 'flex',
                            alignItems: 'center',
                            textAlign: 'center',
                            wordBreak: 'normal'
                          }}
                        >
                          Inline QR SVG unavailable. Enter the Base32 key manually or reset MFA in RBAC to regenerate.
                        </div>
                      )}
                      <div style={{ flex: 1, minWidth: '180px' }}>
                        URI: <code>{mfaInfo.otpAuthUri}</code>
                      </div>
                    </div>
                  ) : (
                    <div>
                      Plaintext TOTP secret is permanently redacted once confirmed. Use Step-Up MFA verification or Reset MFA in RBAC above to provision a new device.
                    </div>
                  )}
                </div>
              )}

              {!mfaInfo.confirmed && !mfaInfo.secretRedacted && (
                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    type="text"
                    className="glass-input"
                    style={{ flex: 1, fontSize: '0.78rem' }}
                    placeholder="Enter 6-digit TOTP code to confirm & lock secret"
                    value={confirmTotpCode}
                    onChange={(e) => setConfirmTotpCode(e.target.value)}
                  />
                  <button type="button" className="btn-glass" style={{ fontSize: '0.76rem', borderColor: 'rgba(16, 185, 129, 0.5)', color: 'var(--accent-success)' }} onClick={handleConfirmMfaEnrollment}>
                    Confirm Enrollment
                  </button>
                </div>
              )}

              <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                <input
                  type="text"
                  className="glass-input"
                  style={{ flex: 1, fontSize: '0.78rem' }}
                  placeholder="Enter current 6-digit TOTP code to rotate recovery codes"
                  value={regenTotpCode}
                  onChange={(e) => setRegenTotpCode(e.target.value)}
                />
                <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.76rem' }} onClick={handleRegenerateRecoveryCodes}>
                  Regenerate Recovery Codes
                </button>
              </div>

              {mfaNotice && (
                <div
                  style={{
                    fontSize: '0.76rem',
                    color: isErrorMessage(mfaNotice) ? 'var(--accent-danger)' : 'var(--accent-success)',
                    padding: '0.5rem 0.75rem',
                    borderRadius: '6px',
                    background: isErrorMessage(mfaNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                    border: `1px solid ${isErrorMessage(mfaNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`
                  }}
                >
                  {mfaNotice}
                </div>
              )}

              {regeneratedCodes && (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '0.35rem', padding: '0.6rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.1)', fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                  {regeneratedCodes.map((c) => (
                    <span key={c} style={{ color: 'var(--primary)', fontWeight: 600 }}>
                      {c}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Scoped Public REST API Keys */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <KeyRound size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Scoped REST API Keys</h3>
              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                SHA-256 hashed bearer keys for CI/CD, SIEM &amp; external automation ({apiKeys.filter((k) => !k.revoked).length} active)
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <input
              type="text"
              className="glass-input"
              style={{ flex: 1.2, fontSize: '0.76rem' }}
              placeholder="Key Label (e.g. HaloPSA Sync Bot)"
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
            />
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.75rem' }}
              value={newKeyRole}
              onChange={(e) => setNewKeyRole(e.target.value as 'technician' | 'auditor' | 'super_admin')}
            >
              <option value="technician">Role: Technician</option>
              <option value="auditor">Role: Auditor</option>
              <option value="super_admin">Role: Super Admin</option>
            </select>
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.75rem' }}
              value={newKeyTenantId}
              onChange={(e) => setNewKeyTenantId(e.target.value)}
            >
              <option value="">All Tenants</option>
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.75rem' }}
              value={newKeyExpiresDays}
              onChange={(e) => setNewKeyExpiresDays(Number(e.target.value))}
            >
              <option value={30}>30 Days</option>
              <option value={90}>90 Days</option>
              <option value={365}>1 Year</option>
              <option value={0}>No Expiry</option>
            </select>
            <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.76rem' }} onClick={handleMintScopedApiKey}>
              <Plus size={13} /> Mint Key
            </button>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', maxHeight: '72px', overflowY: 'auto' }}>
            {(ALL_GRANULAR_PERMISSIONS as readonly string[]).map((scope) => {
              const checked = newKeyScopes.includes(scope);
              return (
                <label key={scope} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem', fontSize: '0.68rem', padding: '0.12rem 0.4rem', borderRadius: '4px', background: checked ? 'rgba(56, 189, 248, 0.18)' : 'rgba(148,163,184,0.06)', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) =>
                      setNewKeyScopes((prev) =>
                        e.target.checked ? [...prev, scope] : prev.filter((s) => s !== scope)
                      )
                    }
                  />
                  <code>{scope}</code>
                </label>
              );
            })}
          </div>

          {mintedRawApiKey && (
            <div style={{ padding: '0.65rem 0.85rem', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.14)', border: '1px solid rgba(16, 185, 129, 0.35)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
              <code style={{ fontSize: '0.74rem', color: 'var(--accent-success)', wordBreak: 'break-all' }}>{mintedRawApiKey}</code>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.72rem', padding: '0.25rem 0.6rem' }}
                onClick={async () => {
                  await copyToClipboard(mintedRawApiKey);
                  setCopiedApiKey(true);
                  if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
                  copyTimerRef.current = setTimeout(() => setCopiedApiKey(false), 2000);
                }}
              >
                {copiedApiKey ? <Check size={12} color="var(--accent-success)" /> : <Copy size={12} />}
                <span>{copiedApiKey ? 'Copied!' : 'Copy'}</span>
              </button>
            </div>
          )}

          {apiKeyNotice && (
            <div
              style={{
                fontSize: '0.74rem',
                color: isErrorMessage(apiKeyNotice) ? 'var(--accent-danger)' : 'var(--accent-success)',
                padding: '0.45rem 0.7rem',
                borderRadius: '6px',
                background: isErrorMessage(apiKeyNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${isErrorMessage(apiKeyNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`
              }}
            >
              {apiKeyNotice}
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', maxHeight: '105px', overflowY: 'auto' }}>
            {apiKeys.map((k) => (
              <div key={k.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.4rem 0.65rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.06)', border: '1px solid var(--glass-border)', fontSize: '0.73rem', opacity: k.revoked ? 0.55 : 1 }}>
                <div>
                  <strong>{k.name}</strong> • <code>{k.key_prefix}...</code> ({k.scopes.length} scopes)
                </div>
                {!k.revoked && (
                  <button
                    type="button"
                    className="btn-glass btn-icon"
                    onClick={() => {
                      requestConfirm({
                        title: `Revoke API Key "${k.name}"`,
                        description: `Revoke scoped API key "${k.name}" (${k.key_prefix}...)? Any integrations using it will immediately stop working.`,
                        confirmLabel: 'Revoke API Key',
                        variant: 'danger',
                        onConfirm: async () => {
                          setApiKeyNotice(null);
                          try {
                            const res = await revokeScopedApiKey(k.id);
                            if (!res.success) {
                              setApiKeyNotice(`Failed to revoke API key: ${extractApiError(res)}`);
                              return;
                            }
                            setApiKeyNotice(`✓ Revoked API key "${k.name}".`);
                            await refreshResources(['apiKeys']);
                          } catch (err: unknown) {
                            setApiKeyNotice(`Failed to revoke API key: ${getErrorMessage(err)}`);
                          }
                        }
                      });
                    }}
                    title="Revoke API Key"
                  >
                    <Trash2 size={12} color="var(--accent-danger)" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
};
