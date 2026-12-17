import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Anchor, Check, Copy, KeyRound, Lock, Plus, Radio, RefreshCw, Send, Trash2 } from 'lucide-react';
import type { AuditChainAnchor, Settings } from '../../types/index.js';
import {
  createScopedApiKey,
  fetchAuditAnchors,
  fetchSettings,
  regenerateMfaRecoveryCodes,
  revokeScopedApiKey,
  testSiemDelivery,
  triggerAuditChainAnchor,
  updateSettings,
  verifyMfa
} from '../../services/api.js';
import { copyToClipboard } from '../../utils/clipboard.js';
import { ALL_GRANULAR_PERMISSIONS } from '../../utils/permissions.js';
import { DualControlSection } from './DualControlSection.js';
import { PasskeysSection } from './PasskeysSection.js';
import { VulnerabilityChecksSection } from './VulnerabilityChecksSection.js';
import { extractApiError, formatSafeLocaleDate, getErrorMessage, isErrorMessage } from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { SecurityMfaApiTabProps } from './types.js';

export const SecurityMfaApiTab: React.FC<SecurityMfaApiTabProps> = ({
  mfaInfo,
  apiKeys,
  tenants,
  refreshResources,
  requestConfirm,
  requestMfaRetry,
  onSettingsUpdated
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

  // WORM SIEM Streaming & External Audit Chain Anchoring
  const [siemEnabled, setSiemEnabled] = useState(false);
  const [siemFormat, setSiemFormat] = useState<'json' | 'cef' | 'splunk_hec'>('json');
  const [siemEndpointUrl, setSiemEndpointUrl] = useState('');
  const [siemAuthHeader, setSiemAuthHeader] = useState('');
  const [siemAuthConfigured, setSiemAuthConfigured] = useState(false);
  const [clearSiemAuth, setClearSiemAuth] = useState(false);
  const [siemAllowSelfSigned, setSiemAllowSelfSigned] = useState(false);
  const [auditAnchorEnabled, setAuditAnchorEnabled] = useState(false);
  const [auditAnchorUrl, setAuditAnchorUrl] = useState('');
  const [auditAnchorAuth, setAuditAnchorAuth] = useState('');
  const [auditAnchorAuthConfigured, setAuditAnchorAuthConfigured] = useState(false);
  const [clearAnchorAuth, setClearAnchorAuth] = useState(false);
  const [auditAnchorIntervalMin, setAuditAnchorIntervalMin] = useState(60);
  const [lastAnchorMeta, setLastAnchorMeta] = useState<{
    at: string | null;
    hash: string | null;
    seq: number | null;
    status: string | null;
  }>({ at: null, hash: null, seq: null, status: null });
  const [anchors, setAnchors] = useState<AuditChainAnchor[]>([]);
  const [savingSiemAnchor, setSavingSiemAnchor] = useState(false);
  const [testingSiem, setTestingSiem] = useState(false);
  const [anchoringNow, setAnchoringNow] = useState(false);
  const [siemAnchorNotice, setSiemAnchorNotice] = useState<string | null>(null);
  const [siemAnchorNoticeIsError, setSiemAnchorNoticeIsError] = useState(false);

  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const applySettingsSnapshot = useCallback((s: Settings) => {
    setSiemEnabled(Boolean(s.siem_enabled));
    setSiemFormat(
      s.siem_format === 'cef' || s.siem_format === 'splunk_hec' ? s.siem_format : 'json'
    );
    setSiemEndpointUrl(s.siem_endpoint_url || '');
    setSiemAuthConfigured(
      Boolean(s.siem_auth_header_configured || (s.siem_auth_header && String(s.siem_auth_header).trim() !== ''))
    );
    setSiemAllowSelfSigned(Boolean(s.siem_allow_self_signed));
    setAuditAnchorEnabled(Boolean(s.audit_anchor_enabled));
    setAuditAnchorUrl(s.audit_anchor_url || '');
    setAuditAnchorAuthConfigured(
      Boolean(s.audit_anchor_auth_configured || (s.audit_anchor_auth && String(s.audit_anchor_auth).trim() !== ''))
    );
    setAuditAnchorIntervalMin(Math.max(5, Number(s.audit_anchor_interval_min) || 60));
    setLastAnchorMeta({
      at: s.last_audit_anchor_at || null,
      hash: s.last_audit_anchor_hash || null,
      seq: s.last_audit_anchor_seq ?? null,
      status: s.last_audit_anchor_status || null
    });
  }, []);

  const refreshSiemAndAnchors = useCallback(async () => {
    const [settingsRes, anchorsRes] = await Promise.all([
      fetchSettings().catch(() => null),
      fetchAuditAnchors(15).catch(() => ({ anchors: [] as AuditChainAnchor[], latest: null }))
    ]);
    if (settingsRes) applySettingsSnapshot(settingsRes);
    setAnchors(anchorsRes.anchors);
  }, [applySettingsSnapshot]);

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      fetchSettings().catch(() => null),
      fetchAuditAnchors(15).catch(() => ({ anchors: [] as AuditChainAnchor[], latest: null }))
    ]).then(([settingsRes, anchorsRes]) => {
      if (cancelled) return;
      if (settingsRes) applySettingsSnapshot(settingsRes);
      setAnchors(anchorsRes.anchors);
    });
    return () => {
      cancelled = true;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [applySettingsSnapshot]);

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

  const handleSaveSiemAnchor = async () => {
    setSavingSiemAnchor(true);
    setSiemAnchorNotice(null);
    setSiemAnchorNoticeIsError(false);
    try {
      const payload: Partial<Settings> = {
        siem_enabled: siemEnabled ? 1 : 0,
        siem_format: siemFormat,
        siem_endpoint_url: siemEndpointUrl.trim(),
        siem_allow_self_signed: siemAllowSelfSigned ? 1 : 0,
        audit_anchor_enabled: auditAnchorEnabled ? 1 : 0,
        audit_anchor_url: auditAnchorUrl.trim(),
        audit_anchor_interval_min: Math.max(5, Math.min(10080, Number(auditAnchorIntervalMin) || 60))
      };
      if (clearSiemAuth) {
        payload.siem_auth_header = '';
      } else if (siemAuthHeader.trim()) {
        payload.siem_auth_header = siemAuthHeader.trim();
      }
      if (clearAnchorAuth) {
        payload.audit_anchor_auth = '';
      } else if (auditAnchorAuth.trim()) {
        payload.audit_anchor_auth = auditAnchorAuth.trim();
      }

      const res = await updateSettings(payload);
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Save WORM SIEM & Audit Anchor Settings',
          secretType: 'siem_audit_anchor_settings',
          onVerified: () => handleSaveSiemAnchor()
        });
        return;
      }
      if (!res.success) {
        setSiemAnchorNoticeIsError(true);
        setSiemAnchorNotice(res.error || 'Failed to save SIEM & Audit Anchor settings.');
        return;
      }
      if (res.settings) {
        applySettingsSnapshot(res.settings);
        onSettingsUpdated?.(res.settings);
      }
      setSiemAuthHeader('');
      setAuditAnchorAuth('');
      setClearSiemAuth(false);
      setClearAnchorAuth(false);
      setSiemAnchorNoticeIsError(false);
      setSiemAnchorNotice('✓ Saved WORM SIEM Streaming & External Audit Chain Anchor configuration.');
    } catch (err: unknown) {
      setSiemAnchorNoticeIsError(true);
      setSiemAnchorNotice(`Failed to save SIEM & Audit Anchor settings: ${getErrorMessage(err)}`);
    } finally {
      setSavingSiemAnchor(false);
    }
  };

  const handleTestSiem = async () => {
    setTestingSiem(true);
    setSiemAnchorNotice(null);
    setSiemAnchorNoticeIsError(false);
    try {
      const testPayload: Partial<Settings> = {
        siem_endpoint_url: siemEndpointUrl.trim(),
        siem_format: siemFormat,
        siem_allow_self_signed: siemAllowSelfSigned ? 1 : 0
      };
      if (clearSiemAuth) {
        testPayload.siem_auth_header = '';
      } else if (siemAuthHeader.trim()) {
        testPayload.siem_auth_header = siemAuthHeader.trim();
      }
      const res = await testSiemDelivery(testPayload);
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Test WORM SIEM Delivery',
          secretType: 'siem_test',
          onVerified: () => handleTestSiem()
        });
        return;
      }
      if (!res.success) {
        setSiemAnchorNoticeIsError(true);
        setSiemAnchorNotice(res.error || res.message || 'SIEM delivery test failed.');
        return;
      }
      setSiemAnchorNoticeIsError(false);
      setSiemAnchorNotice(
        res.message ||
          `✓ SIEM test event delivered${res.statusCode ? ` (HTTP ${res.statusCode})` : ''}${res.latencyMs ? ` in ${res.latencyMs}ms` : ''}.`
      );
    } catch (err: unknown) {
      setSiemAnchorNoticeIsError(true);
      setSiemAnchorNotice(`SIEM delivery test failed: ${getErrorMessage(err)}`);
    } finally {
      setTestingSiem(false);
    }
  };

  const handleAnchorNow = async () => {
    setAnchoringNow(true);
    setSiemAnchorNotice(null);
    setSiemAnchorNoticeIsError(false);
    try {
      const res = await triggerAuditChainAnchor();
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Anchor Audit Chain Tip',
          secretType: 'audit_chain_anchor',
          onVerified: () => handleAnchorNow()
        });
        return;
      }
      if (!res.success) {
        setSiemAnchorNoticeIsError(true);
        setSiemAnchorNotice(res.error || res.message || 'Audit chain anchor failed.');
        return;
      }
      await refreshSiemAndAnchors();
      setSiemAnchorNoticeIsError(false);
      setSiemAnchorNotice(
        res.message ||
          `✓ Anchored audit chain tip at sequence #${res.anchor?.seq_num ?? '?'} (${res.anchor?.head_hash ? `${res.anchor.head_hash.slice(0, 14)}...` : 'sealed'}).`
      );
    } catch (err: unknown) {
      setSiemAnchorNoticeIsError(true);
      setSiemAnchorNotice(`Audit chain anchor failed: ${getErrorMessage(err)}`);
    } finally {
      setAnchoringNow(false);
    }
  };

  const inlineQrSvg = (mfaInfo?.qrSvg || mfaInfo?.qrCodeSvg || '').trim();
  const hasSafeInlineSvg = inlineQrSvg.startsWith('<svg');
  const latestAnchor = anchors[0] || null;
  const effectiveLastSeq = lastAnchorMeta.seq ?? latestAnchor?.seq_num ?? null;
  const effectiveLastHash = lastAnchorMeta.hash ?? latestAnchor?.head_hash ?? null;
  const effectiveLastStatus = lastAnchorMeta.status ?? latestAnchor?.status ?? null;
  const effectiveLastAt = lastAnchorMeta.at ?? latestAnchor?.created_at ?? null;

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

      <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', marginTop: '1.5rem' }}>
        <PasskeysSection
          requestConfirm={requestConfirm}
          requestMfaRetry={requestMfaRetry}
          onSettingsUpdated={onSettingsUpdated}
        />
        <DualControlSection requestMfaRetry={requestMfaRetry} requestConfirm={requestConfirm} />
        <VulnerabilityChecksSection />

        {/* WORM SIEM Streaming & External Audit Chain Anchoring */}
        <div className="glass-card" id="siem-audit-anchor-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.85rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Radio size={20} color="var(--primary)" />
              <div>
                <h3 style={{ fontSize: '1.08rem', fontWeight: 600, margin: 0 }}>
                  WORM SIEM Streaming &amp; External Audit Chain Anchoring
                </h3>
                <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                  Stream append-only audit events to an external SIEM collector and anchor cryptographic audit chain tips to an immutable witness
                </span>
              </div>
            </div>

            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <span
                className={`status-pill ${siemEnabled ? 'status-online' : 'status-offline'}`}
                style={{ fontSize: '0.7rem' }}
              >
                SIEM: {siemEnabled ? `Active (${siemFormat.toUpperCase()})` : 'Disabled'}
              </span>
              <span
                className={`status-pill ${
                  effectiveLastStatus === 'anchored' || effectiveLastStatus === 'succeeded' || effectiveLastStatus === 'success'
                    ? 'status-online'
                    : effectiveLastStatus === 'failed' || effectiveLastStatus === 'error'
                      ? 'status-critical'
                      : 'status-offline'
                }`}
                style={{ fontSize: '0.7rem' }}
                title={effectiveLastHash ? `Head Hash: ${effectiveLastHash}` : undefined}
              >
                <Anchor size={11} />
                {effectiveLastSeq !== null
                  ? `Anchor #${effectiveLastSeq} (${effectiveLastStatus || 'recorded'})`
                  : 'No Anchor Receipt Yet'}
              </span>
            </div>
          </div>

          {siemAnchorNotice && (
            <div
              style={{
                fontSize: '0.78rem',
                color: siemAnchorNoticeIsError || isErrorMessage(siemAnchorNotice) ? 'var(--accent-danger)' : 'var(--accent-success)',
                padding: '0.6rem 0.85rem',
                borderRadius: '8px',
                background:
                  siemAnchorNoticeIsError || isErrorMessage(siemAnchorNotice)
                    ? 'rgba(239, 68, 68, 0.14)'
                    : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${
                  siemAnchorNoticeIsError || isErrorMessage(siemAnchorNotice)
                    ? 'rgba(239, 68, 68, 0.35)'
                    : 'rgba(16, 185, 129, 0.35)'
                }`
              }}
            >
              {siemAnchorNotice}
            </div>
          )}

          <div className="grid-2" style={{ gap: '1.25rem' }}>
            {/* SIEM Streaming Config */}
            <div
              style={{
                padding: '1rem',
                borderRadius: '10px',
                background: 'var(--surface-panel-muted)',
                border: '1px solid var(--glass-border)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.8rem'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.84rem', fontWeight: 600 }}>
                  <input
                    type="checkbox"
                    checked={siemEnabled}
                    onChange={(e) => setSiemEnabled(e.target.checked)}
                    id="chk-siem-enabled"
                  />
                  <span>Enable WORM SIEM Streaming</span>
                </label>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.73rem', padding: '0.28rem 0.65rem' }}
                  disabled={testingSiem || !siemEndpointUrl.trim()}
                  onClick={() => void handleTestSiem()}
                  id="btn-test-siem"
                >
                  <Send size={12} /> {testingSiem ? 'Testing SIEM...' : 'Test SIEM'}
                </button>
              </div>

              <div className="grid-2" style={{ gap: '0.75rem' }}>
                <div>
                  <label className="form-label" style={{ fontSize: '0.72rem' }}>SIEM Format</label>
                  <select
                    className="glass-select"
                    style={{ fontSize: '0.78rem' }}
                    value={siemFormat}
                    onChange={(e) => setSiemFormat(e.target.value as 'json' | 'cef' | 'splunk_hec')}
                    id="select-siem-format"
                  >
                    <option value="json">JSON (Structured Webhook)</option>
                    <option value="cef">CEF (Common Event Format)</option>
                    <option value="splunk_hec">Splunk HEC</option>
                  </select>
                </div>
                <div>
                  <label className="form-label" style={{ fontSize: '0.72rem' }}>SIEM Endpoint URL</label>
                  <input
                    type="url"
                    className="glass-input"
                    style={{ fontSize: '0.78rem' }}
                    placeholder="https://siem.example.com:8088/services/collector"
                    value={siemEndpointUrl}
                    onChange={(e) => setSiemEndpointUrl(e.target.value)}
                    id="input-siem-endpoint-url"
                  />
                </div>
              </div>

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem', gap: '0.5rem' }}>
                  <label className="form-label" style={{ fontSize: '0.72rem', margin: 0 }}>
                    Encrypted Auth Header (Authorization)
                  </label>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <span
                      className={`status-pill ${siemAuthConfigured && !clearSiemAuth ? 'status-online' : 'status-offline'}`}
                      style={{ fontSize: '0.64rem', padding: '0.1rem 0.45rem' }}
                    >
                      {clearSiemAuth
                        ? 'Will Clear on Save'
                        : siemAuthConfigured
                          ? 'Configured'
                          : 'Not Configured'}
                    </span>
                    {siemAuthConfigured && !clearSiemAuth && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.66rem', padding: '0.12rem 0.4rem' }}
                        onClick={() => {
                          setClearSiemAuth(true);
                          setSiemAuthHeader('');
                        }}
                      >
                        Clear
                      </button>
                    )}
                  </div>
                </div>
                <input
                  type="password"
                  className="glass-input"
                  style={{ fontSize: '0.78rem' }}
                  placeholder={siemAuthConfigured && !clearSiemAuth ? '•••••••••••• (leave blank to preserve saved secret)' : 'Bearer <token> or Splunk <hec-token>'}
                  value={siemAuthHeader}
                  onChange={(e) => {
                    setClearSiemAuth(false);
                    setSiemAuthHeader(e.target.value);
                  }}
                  id="input-siem-auth-header"
                />
              </div>

              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.77rem', color: 'var(--text-muted)' }}>
                <input
                  type="checkbox"
                  checked={siemAllowSelfSigned}
                  onChange={(e) => setSiemAllowSelfSigned(e.target.checked)}
                  id="chk-siem-self-signed"
                />
                <span>Allow self-signed TLS certificates for internal SIEM / Anchor endpoints</span>
              </label>
            </div>

            {/* External Audit Chain Anchoring Config */}
            <div
              style={{
                padding: '1rem',
                borderRadius: '10px',
                background: 'var(--surface-panel-muted)',
                border: '1px solid var(--glass-border)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.8rem'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.84rem', fontWeight: 600 }}>
                  <input
                    type="checkbox"
                    checked={auditAnchorEnabled}
                    onChange={(e) => setAuditAnchorEnabled(e.target.checked)}
                    id="chk-audit-anchor-enabled"
                  />
                  <span>Enable External Audit Chain Anchoring</span>
                </label>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.73rem', padding: '0.28rem 0.65rem' }}
                  disabled={anchoringNow}
                  onClick={() => void handleAnchorNow()}
                  id="btn-anchor-chain-now"
                >
                  <Anchor size={12} /> {anchoringNow ? 'Anchoring...' : 'Anchor Chain Tip Now'}
                </button>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.7fr', gap: '0.75rem' }}>
                <div>
                  <label className="form-label" style={{ fontSize: '0.72rem' }}>Anchor Webhook / Witness URL</label>
                  <input
                    type="url"
                    className="glass-input"
                    style={{ fontSize: '0.78rem' }}
                    placeholder="https://witness.example.com/api/v1/anchors"
                    value={auditAnchorUrl}
                    onChange={(e) => setAuditAnchorUrl(e.target.value)}
                    id="input-audit-anchor-url"
                  />
                </div>
                <div>
                  <label className="form-label" style={{ fontSize: '0.72rem' }}>Interval (min)</label>
                  <input
                    type="number"
                    className="glass-input"
                    style={{ fontSize: '0.78rem' }}
                    min={5}
                    max={10080}
                    value={auditAnchorIntervalMin}
                    onChange={(e) => setAuditAnchorIntervalMin(Math.max(5, Number(e.target.value) || 60))}
                    id="input-audit-anchor-interval"
                  />
                </div>
              </div>

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem', gap: '0.5rem' }}>
                  <label className="form-label" style={{ fontSize: '0.72rem', margin: 0 }}>
                    Anchor Auth Header (Optional)
                  </label>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <span
                      className={`status-pill ${auditAnchorAuthConfigured && !clearAnchorAuth ? 'status-online' : 'status-offline'}`}
                      style={{ fontSize: '0.64rem', padding: '0.1rem 0.45rem' }}
                    >
                      {clearAnchorAuth
                        ? 'Will Clear on Save'
                        : auditAnchorAuthConfigured
                          ? 'Configured'
                          : 'Not Configured'}
                    </span>
                    {auditAnchorAuthConfigured && !clearAnchorAuth && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.66rem', padding: '0.12rem 0.4rem' }}
                        onClick={() => {
                          setClearAnchorAuth(true);
                          setAuditAnchorAuth('');
                        }}
                      >
                        Clear
                      </button>
                    )}
                  </div>
                </div>
                <input
                  type="password"
                  className="glass-input"
                  style={{ fontSize: '0.78rem' }}
                  placeholder={auditAnchorAuthConfigured && !clearAnchorAuth ? '•••••••••••• (leave blank to preserve saved secret)' : 'Bearer <anchor-token>'}
                  value={auditAnchorAuth}
                  onChange={(e) => {
                    setClearAnchorAuth(false);
                    setAuditAnchorAuth(e.target.value);
                  }}
                  id="input-audit-anchor-auth"
                />
              </div>

              <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                <span>
                  Last Anchor:{' '}
                  <strong>{effectiveLastAt ? formatSafeLocaleDate(effectiveLastAt) : 'Never'}</strong>
                  {effectiveLastHash ? (
                    <>
                      {' '}• Hash: <code>{effectiveLastHash.slice(0, 14)}…</code>
                    </>
                  ) : null}
                </span>
                <button
                  type="button"
                  className="btn-glass btn-primary"
                  style={{ fontSize: '0.75rem', padding: '0.35rem 0.85rem' }}
                  disabled={savingSiemAnchor}
                  onClick={() => void handleSaveSiemAnchor()}
                  id="btn-save-siem-anchor"
                >
                  <Check size={13} /> {savingSiemAnchor ? 'Saving...' : 'Save SIEM & Anchor Settings'}
                </button>
              </div>
            </div>
          </div>

          {/* Latest Anchor Receipts Table */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)' }}>
                RECENT EXTERNAL AUDIT CHAIN ANCHOR RECEIPTS ({anchors.length})
              </span>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
                onClick={() => void refreshSiemAndAnchors()}
              >
                <RefreshCw size={11} /> Refresh Receipts
              </button>
            </div>
            <div className="table-wrapper">
              <table className="glass-table glass-table-compact">
                <thead>
                  <tr>
                    <th>Seq #</th>
                    <th>Head Hash</th>
                    <th>Rows</th>
                    <th>Destination</th>
                    <th>Status</th>
                    <th>Actor</th>
                    <th>Anchored At</th>
                  </tr>
                </thead>
                <tbody>
                  {anchors.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ textAlign: 'center', padding: '1rem', color: 'var(--text-dim)' }}>
                        No external audit chain anchors recorded yet. Click &ldquo;Anchor Chain Tip Now&rdquo; to publish a signed chain tip receipt.
                      </td>
                    </tr>
                  ) : (
                    anchors.slice(0, 8).map((a) => {
                      const ok = a.status === 'anchored' || a.status === 'succeeded' || a.status === 'success';
                      const failed = a.status === 'failed' || a.status === 'error';
                      return (
                        <tr key={a.id}>
                          <td><strong>#{a.seq_num}</strong></td>
                          <td>
                            <code title={a.head_hash} style={{ fontSize: '0.72rem', color: 'var(--primary)' }}>
                              {a.head_hash ? `${a.head_hash.slice(0, 16)}…` : '—'}
                            </code>
                          </td>
                          <td>{a.total_rows}</td>
                          <td style={{ fontSize: '0.74rem', maxWidth: '220px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={a.destination}>
                            {a.destination || 'Local Witness'}
                          </td>
                          <td>
                            <span
                              className={`status-pill ${ok ? 'status-online' : failed ? 'status-critical' : 'status-offline'}`}
                              style={{ fontSize: '0.65rem', padding: '0.1rem 0.45rem' }}
                              title={a.error_message || undefined}
                            >
                              {a.status}
                            </span>
                          </td>
                          <td style={{ fontSize: '0.74rem' }}>{a.created_by}</td>
                          <td style={{ fontSize: '0.73rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                            {formatSafeLocaleDate(a.created_at)}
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
      </div>
    </>
  );
};
