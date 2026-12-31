import React, { useCallback, useEffect, useRef, useState } from 'react';
import { CheckCircle, Copy, Globe, Mail, Send, ShieldCheck, Webhook } from 'lucide-react';
import { fetchItflowStatus, sendHealthDigestNow, testOidcDiscovery, testSmtp } from '../../services/api.js';
import { ItflowSetupWizardModal } from '../../components/ItflowSetupWizardModal.js';
import { copyToClipboard } from '../../utils/clipboard.js';
import { getErrorMessage, isErrorMessage, resolveOidcCallbackUrl } from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { IntegrationsSmtpWarrantyTabProps } from './types.js';
import { ScimProvisioningSection } from './ScimProvisioningSection.js';
import { SsoRoleMappingSection } from './SsoRoleMappingSection.js';

export const IntegrationsSmtpWarrantyTab: React.FC<IntegrationsSmtpWarrantyTabProps> = ({
  formData,
  dirtyFields,
  updateFormField,
  tenants,
  requestMfaRetry,
  onItflowSetupCompleted
}) => {
  const [showItflowWizard, setShowItflowWizard] = useState(false);
  const [itflowSummary, setItflowSummary] = useState<{
    enabled: boolean;
    setupCompleted: boolean;
    mappedCount: number;
    totalClients: number;
    lastSyncAt: string | null;
  } | null>(null);
  const [testingOidc, setTestingOidc] = useState(false);
  const [oidcTestResult, setOidcTestResult] = useState<string | null>(null);
  const [oidcTestSuccess, setOidcTestSuccess] = useState(true);
  const [copiedOidcCallback, setCopiedOidcCallback] = useState(false);
  const oidcCallbackCopyTimerRef = useRef<number | null>(null);
  const [smtpTestResult, setSmtpTestResult] = useState<string | null>(null);
  const [smtpTestSuccess, setSmtpTestSuccess] = useState(true);
  const [testingSmtp, setTestingSmtp] = useState(false);
  const [sendingDigest, setSendingDigest] = useState(false);
  const [smtpPortDraft, setSmtpPortDraft] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (oidcCallbackCopyTimerRef.current !== null) clearTimeout(oidcCallbackCopyTimerRef.current);
    };
  }, []);

  const refreshItflowSummary = useCallback(async () => {
    try {
      const status = await fetchItflowStatus();
      const mappings = Array.isArray(status.mappings) ? status.mappings : [];
      const mappedCount = mappings.filter((m) => Boolean(m.itflow_client_id)).length;
      setItflowSummary({
        enabled: Boolean(status.enabled),
        setupCompleted: Boolean(status.setupCompleted),
        mappedCount,
        totalClients: mappings.length,
        lastSyncAt: status.lastAssetSyncAt || null
      });
    } catch {
      // ITFlow status summary is optional; ignore when unconfigured/offline
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void refreshItflowSummary();
    }, 0);
    return () => clearTimeout(timer);
  }, [refreshItflowSummary]);

  const handleItflowWizardCompleted = async () => {
    await refreshItflowSummary();
    if (onItflowSetupCompleted) {
      await onItflowSetupCompleted();
    }
  };

  const handleTestOidc = async () => {
    setTestingOidc(true);
    setOidcTestResult(null);
    try {
      const res = await testOidcDiscovery({
        issuerUrl: formData.oidc_issuer_url,
        clientId: formData.oidc_client_id,
        customDomain: formData.custom_domain
      });
      setOidcTestSuccess(Boolean(res.success));
      if (!res.success) {
        setOidcTestResult(
          `OIDC Discovery failed: ${res.error || 'Verify Issuer URL and network connectivity.'}`
        );
      } else if (res.clientCheckStatus === 'skipped') {
        setOidcTestResult(
          res.warning || `✓ OIDC Discovery verified (${res.issuer}) — enter your Client ID and re-test.`
        );
      } else if (res.clientCheckStatus === 'inconclusive') {
        setOidcTestResult(
          `✓ OIDC Discovery verified (${res.issuer}) — Client ID check could not be confirmed automatically. Test a real SSO sign-in after saving.`
        );
      } else {
        setOidcTestResult(
          `✓ OIDC Discovery & Client ID verified (${res.issuer}) — Authorization & Token endpoints active.`
        );
      }
    } catch (err: unknown) {
      setOidcTestSuccess(false);
      setOidcTestResult(`OIDC Discovery failed: ${getErrorMessage(err)}`);
    } finally {
      setTestingOidc(false);
    }
  };

  const handleTestSmtp = async () => {
    setTestingSmtp(true);
    setSmtpTestResult(null);
    try {
      const res = await testSmtp({
        host: formData.smtp_host,
        port: Number(formData.smtp_port) || 587,
        user: formData.smtp_user,
        pass: formData.smtp_pass,
        from: formData.smtp_from,
        tls: Boolean(formData.smtp_tls)
      });
      setSmtpTestSuccess(Boolean(res.success));
      setSmtpTestResult(res.message || (res.success ? 'SMTP test succeeded.' : 'Failed to test SMTP relay.'));
    } catch (err: unknown) {
      setSmtpTestSuccess(false);
      setSmtpTestResult(`Failed to test SMTP relay: ${getErrorMessage(err, 'Connection error')}`);
    } finally {
      setTestingSmtp(false);
    }
  };

  const handleSendDigestNow = async () => {
    setSendingDigest(true);
    setSmtpTestResult(null);
    try {
      const res = await sendHealthDigestNow();
      setSmtpTestSuccess(Boolean(res.success));
      setSmtpTestResult(
        res.success
          ? `Health Digest sent to ${res.recipients ?? 1} recipient(s).`
          : res.error || 'Failed to send health digest.'
      );
    } catch (err: unknown) {
      setSmtpTestSuccess(false);
      setSmtpTestResult(`Failed to send health digest: ${getErrorMessage(err)}`);
    } finally {
      setSendingDigest(false);
    }
  };

  return (
    <>
      <SectionHeader
        title="7. Single Sign-On, PSA & Integrations"
        subtitle="Configure Single Sign-On, external PSA ticket bridges, OEM warranty lookups, and outbound email."
        accentColor="var(--accent-warning)"
      />

      {/* PSA Webhook & OIDC Identity Provider Integration Card */}
      <div className="glass-card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.65rem', marginBottom: '1.15rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Webhook size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>PSA Ticket Integration &amp; Single Sign-On</h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                Configure external ticketing dispatch (ITFlow, HaloPSA, Autotask) and OpenID Connect SSO
              </span>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
            {itflowSummary && (
              <span
                className={`status-pill ${itflowSummary.setupCompleted && itflowSummary.enabled ? 'status-online' : 'status-offline'}`}
                style={{ fontSize: '0.7rem' }}
                title={itflowSummary.lastSyncAt ? `Last asset sync: ${itflowSummary.lastSyncAt}` : undefined}
              >
                {itflowSummary.setupCompleted
                  ? `ITFlow Connected · ${itflowSummary.mappedCount}/${itflowSummary.totalClients} Clients Mapped`
                  : 'ITFlow Setup Incomplete'}
              </span>
            )}
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.78rem', padding: '0.4rem 0.85rem' }}
              onClick={() => setShowItflowWizard(true)}
            >
              Launch Guided ITFlow Setup Wizard
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr 1fr', gap: '1.25rem', marginBottom: '0.75rem' }}>
          <div className="form-group">
            <label className="form-label">PSA / ITFlow Base URL</label>
            <input
              type="text"
              className="glass-input"
              placeholder="https://psa.msp-domain.com/api/v1"
              value={formData.itflow_url ?? ''}
              onChange={(e) => updateFormField('itflow_url', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">PSA Outbound API Key</label>
            <input
              type="password"
              className="glass-input"
              placeholder="••••••••••••••••"
              value={formData.itflow_api_key ?? ''}
              onChange={(e) => updateFormField('itflow_api_key', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Inbound PSA Webhook Signing Secret</label>
            <input
              type="password"
              className="glass-input"
              placeholder="••••••••••••••••"
              value={formData.psa_webhook_secret ?? ''}
              onChange={(e) => updateFormField('psa_webhook_secret', e.target.value)}
            />
          </div>
        </div>

        <div style={{ marginBottom: '1rem' }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
            <input
              type="checkbox"
              checked={Boolean(formData.itflow_allow_self_signed)}
              onChange={(e) => updateFormField('itflow_allow_self_signed', e.target.checked ? 1 : 0)}
            />
            <span>Allow self-signed TLS certificates for internal ITFlow servers</span>
          </label>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem', flexWrap: 'wrap', gap: '0.5rem' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.84rem', fontWeight: 600 }}>
            <input
              type="checkbox"
              checked={Boolean(formData.oidc_enabled)}
              onChange={(e) => updateFormField('oidc_enabled', e.target.checked ? 1 : 0)}
            />
            <span>Enable Single Sign-On (OpenID Connect) on Sign-In Screen</span>
          </label>
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.76rem', padding: '0.32rem 0.75rem' }}
            disabled={testingOidc || !formData.oidc_issuer_url}
            onClick={handleTestOidc}
          >
            <Globe size={13} /> {testingOidc ? 'Testing Discovery...' : 'Test OIDC Discovery'}
          </button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr 1fr', gap: '1.25rem' }}>
          <div className="form-group">
            <label className="form-label">OIDC Issuer URL (Authentik / Entra ID)</label>
            <input
              type="text"
              className="glass-input"
              placeholder="https://auth.msp-domain.com/application/o/vitrine/"
              value={formData.oidc_issuer_url ?? ''}
              onChange={(e) => updateFormField('oidc_issuer_url', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">OIDC Client ID</label>
            <input
              type="text"
              className="glass-input"
              value={formData.oidc_client_id ?? ''}
              onChange={(e) => updateFormField('oidc_client_id', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">OIDC Client Secret</label>
            <input
              type="password"
              className="glass-input"
              placeholder="••••••••••••••••"
              value={formData.oidc_client_secret ?? ''}
              onChange={(e) => updateFormField('oidc_client_secret', e.target.value)}
            />
          </div>
        </div>

        <div className="form-group" style={{ marginTop: '0.85rem', marginBottom: 0 }}>
          <label className="form-label">Redirect / Callback URI</label>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
            <input
              type="text"
              readOnly
              className="glass-input"
              value={resolveOidcCallbackUrl(formData.custom_domain)}
              style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}
            />
            <button
              type="button"
              className="btn-glass"
              style={{ flexShrink: 0, fontSize: '0.76rem', padding: '0.48rem 0.75rem' }}
              onClick={async () => {
                const ok = await copyToClipboard(resolveOidcCallbackUrl(formData.custom_domain));
                if (ok) {
                  setCopiedOidcCallback(true);
                  if (oidcCallbackCopyTimerRef.current !== null) clearTimeout(oidcCallbackCopyTimerRef.current);
                  oidcCallbackCopyTimerRef.current = window.setTimeout(() => setCopiedOidcCallback(false), 2000);
                }
              }}
            >
              {copiedOidcCallback ? (
                <CheckCircle size={14} style={{ color: 'var(--accent-success)' }} />
              ) : (
                <Copy size={14} />
              )}
              <span>{copiedOidcCallback ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
          <span style={{ display: 'block', marginTop: '0.3rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
            Register this exact URL in your identity provider (e.g. Authentik Strict Redirect URI). Scopes: openid profile email · PKCE S256 · IdP must return email_verified=true.
          </span>
        </div>

        {oidcTestResult && (
          <div
            style={{
              marginTop: '0.85rem',
              padding: '0.7rem 0.95rem',
              borderRadius: '8px',
              background: !oidcTestSuccess ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${!oidcTestSuccess ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
              fontSize: '0.78rem',
              color: !oidcTestSuccess ? 'var(--accent-danger)' : 'var(--accent-success)'
            }}
          >
            {oidcTestResult}
          </div>
        )}
        <div
          style={{
            marginTop: '0.85rem',
            padding: '0.75rem 0.95rem',
            borderRadius: '8px',
            background: 'rgba(56, 189, 248, 0.08)',
            border: '1px solid rgba(56, 189, 248, 0.28)',
            fontSize: '0.76rem',
            color: 'var(--text-muted)',
            lineHeight: 1.5
          }}
        >
          <strong style={{ color: 'var(--text-main)' }}>MFA-Only Step-Up (Authentik / Duo / Passkey):</strong>{' '}
          By default, SSO step-up opens a small verification popup and asks your provider to re-check your identity. In Authentik, bind a dedicated Authentication Flow to the Vitrine OAuth2 Provider to skip username/password when already signed in and jump straight to Duo/TOTP/Passkey (or pass through immediately if no MFA device is enrolled).{' '}
          <a
            href="https://github.com/TylerHats/Vitrine-RMM/wiki/Installation-and-Setup#authentik-mfa-only-step-up-authentication"
            target="_blank"
            rel="noopener noreferrer"
            style={{ color: 'var(--primary)', textDecoration: 'underline' }}
          >
            View Authentik Step-Up Setup Guide in Wiki ↗
          </a>
        </div>
        <SsoRoleMappingSection requestMfaRetry={requestMfaRetry} />
      </div>

      <ScimProvisioningSection tenants={tenants} requestMfaRetry={requestMfaRetry} />

      {/* OEM Warranty Lookup & Vulnerability CVE Feed API Keys Card */}
      <div className="glass-card" id="oem-warranty-api-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.65rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <ShieldCheck size={20} color="var(--accent-success)" />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>OEM Warranty Lookup &amp; CVE Feed APIs</h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                Configure OEM warranty credentials and NIST NVD API v2.0 key for Windows CVE matching. Unconfigured vendors preserve manual entries and provide self-check portal links.
              </span>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <span className={`status-pill ${formData.warranty_dell_configured ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.7rem' }}>
              Dell: {formData.warranty_dell_configured ? 'Configured' : 'Not Configured'}
            </span>
            <span className={`status-pill ${formData.warranty_lenovo_configured ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.7rem' }}>
              Lenovo: {formData.warranty_lenovo_configured ? 'Configured' : 'Public / No-Key Fallback'}
            </span>
            <span className={`status-pill ${formData.warranty_hp_configured ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.7rem' }}>
              HP: {formData.warranty_hp_configured ? 'Configured' : 'Not Configured'}
            </span>
            <span className={`status-pill ${formData.warranty_ms_configured ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.7rem' }}>
              Microsoft: {formData.warranty_ms_configured ? 'Configured' : 'Not Configured'}
            </span>
            <span className={`status-pill ${formData.cve_nvd_api_key_configured ? 'status-online' : 'status-info'}`} style={{ fontSize: '0.7rem' }}>
              NVD API: {formData.cve_nvd_api_key_configured ? 'Key Configured (50 req/30s)' : 'Public Tier (5 req/30s)'}
            </span>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '1rem' }}>
          <div className="form-group">
            <label className="form-label">Dell TechDirect Client ID</label>
            <input
              type="text"
              className="glass-input"
              placeholder="Dell TechDirect Client ID"
              value={formData.warranty_dell_client_id ?? ''}
              onChange={(e) => updateFormField('warranty_dell_client_id', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Dell TechDirect Client Secret</label>
            <input
              type="password"
              className="glass-input"
              placeholder={formData.warranty_dell_configured ? '•••••••• (Configured)' : 'Enter Client Secret'}
              value={formData.warranty_dell_client_secret ?? ''}
              onChange={(e) => updateFormField('warranty_dell_client_secret', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Lenovo Support API Key (Optional)</label>
            <input
              type="password"
              className="glass-input"
              placeholder={formData.warranty_lenovo_configured ? '•••••••• (Configured)' : 'Optional — falls back to public lookup'}
              value={formData.warranty_lenovo_api_key ?? ''}
              onChange={(e) => updateFormField('warranty_lenovo_api_key', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">HP Warranty API Key</label>
            <input
              type="password"
              className="glass-input"
              placeholder={formData.warranty_hp_configured ? '•••••••• (Configured)' : 'Enter HP API Key'}
              value={formData.warranty_hp_api_key ?? ''}
              onChange={(e) => updateFormField('warranty_hp_api_key', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">HP Warranty API Secret</label>
            <input
              type="password"
              className="glass-input"
              placeholder={formData.warranty_hp_configured ? '•••••••• (Configured)' : 'Enter HP API Secret'}
              value={formData.warranty_hp_api_secret ?? ''}
              onChange={(e) => updateFormField('warranty_hp_api_secret', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Microsoft Surface Tenant ID</label>
            <input
              type="text"
              className="glass-input"
              placeholder="Entra / Azure AD Tenant ID"
              value={formData.warranty_ms_tenant_id ?? ''}
              onChange={(e) => updateFormField('warranty_ms_tenant_id', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Microsoft Surface Client ID</label>
            <input
              type="text"
              className="glass-input"
              placeholder="App Registration Client ID"
              value={formData.warranty_ms_client_id ?? ''}
              onChange={(e) => updateFormField('warranty_ms_client_id', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Microsoft Surface Client Secret</label>
            <input
              type="password"
              className="glass-input"
              placeholder={formData.warranty_ms_configured ? '•••••••• (Configured)' : 'Enter MS Client Secret'}
              value={formData.warranty_ms_client_secret ?? ''}
              onChange={(e) => updateFormField('warranty_ms_client_secret', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">NIST NVD API Key (Free)</label>
            <input
              type="password"
              className="glass-input"
              placeholder={formData.cve_nvd_api_key_configured ? '•••••••• (Configured)' : 'Optional free key from nvd.nist.gov'}
              value={formData.cve_nvd_api_key ?? ''}
              onChange={(e) => updateFormField('cve_nvd_api_key', e.target.value)}
              id="settings-cve-nvd-api-key"
            />
          </div>
        </div>

        <div
          style={{
            marginTop: '0.35rem',
            padding: '0.7rem 0.9rem',
            borderRadius: '8px',
            background: 'var(--surface-panel-muted)',
            border: '1px solid var(--glass-border)',
            fontSize: '0.74rem',
            color: 'var(--text-muted)',
            lineHeight: 1.5
          }}
        >
          <strong style={{ color: 'var(--text-main)' }}>11-Brand Warranty Support Notes:</strong>{' '}
          <strong>Lenovo</strong> supports automatic no-key public serial lookup (or API v2.5 key above).{' '}
          <strong>Dell</strong> (TechDirect OAuth2), <strong>HP</strong> (Warranty v2 OAuth2), and <strong>Microsoft Surface</strong> (Entra/Intune Warranty API) support automated lookup once free/partner tenant credentials are saved above.{' '}
          <strong>Apple</strong>, <strong>Acer</strong>, <strong>Asus</strong>, <strong>Samsung</strong>, <strong>MSI</strong>, <strong>Razer</strong>, and <strong>Framework</strong> gate warranty portals behind CAPTCHA or owner login — Vitrine provides direct OEM self-check portal links and supports manual purchase/expiry tracking.{' '}
          <strong>Windows CVEs</strong> use NIST NVD API v2.0 + CISA KEV (a free NVD API key increases rate limits from 5 to 50 requests per 30s).
        </div>
      </div>

      {/* Outbound SMTP Notifications Card */}
      <div className="glass-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Mail size={20} color="var(--primary)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Outbound SMTP &amp; Alert Routing</h3>
          </div>
          <button type="button" className="btn-glass" onClick={handleTestSmtp} disabled={testingSmtp}>
            <Send size={14} /> {testingSmtp ? 'Testing SMTP...' : 'Send Test Dispatch'}
          </button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.7fr 1.2fr', gap: '1.25rem' }}>
          <div className="form-group">
            <label className="form-label">SMTP Host</label>
            <input
              type="text"
              className="glass-input"
              placeholder="smtp.office365.com"
              value={formData.smtp_host ?? ''}
              onChange={(e) => updateFormField('smtp_host', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Port</label>
            <input
              type="number"
              min={1}
              max={65535}
              className="glass-input"
              placeholder="587"
              value={
                dirtyFields.has('smtp_port') && smtpPortDraft !== null
                  ? smtpPortDraft
                  : String(formData.smtp_port ?? 587)
              }
              onChange={(e) => {
                const raw = e.target.value;
                setSmtpPortDraft(raw);
                const trimmed = raw.trim();
                if (trimmed === '') {
                  updateFormField('smtp_port', 0);
                } else {
                  const parsed = parseInt(trimmed, 10);
                  updateFormField('smtp_port', Number.isFinite(parsed) ? parsed : 0);
                }
              }}
            />
          </div>
          <div className="form-group">
            <label className="form-label">From Address</label>
            <input
              type="email"
              className="glass-input"
              placeholder="alerts@msp-domain.com"
              value={formData.smtp_from ?? ''}
              onChange={(e) => updateFormField('smtp_from', e.target.value)}
            />
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.25rem', marginTop: '0.85rem' }}>
          <div className="form-group">
            <label className="form-label">Username</label>
            <input
              type="text"
              className="glass-input"
              value={formData.smtp_user ?? ''}
              onChange={(e) => updateFormField('smtp_user', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Password (Vaulted)</label>
            <input
              type="password"
              className="glass-input"
              placeholder="••••••••••••••••"
              value={formData.smtp_pass ?? ''}
              onChange={(e) => updateFormField('smtp_pass', e.target.value)}
            />
          </div>
        </div>

        <div style={{ marginTop: '0.75rem' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.82rem', cursor: 'pointer', color: 'var(--text-main)' }}>
            <input
              type="checkbox"
              checked={Boolean(formData.smtp_tls)}
              onChange={(e) => updateFormField('smtp_tls', e.target.checked ? 1 : 0)}
            />
            <span>Require TLS / Implicit SSL Encryption for Outbound SMTP Relay</span>
          </label>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.25rem', marginTop: '1rem', paddingTop: '1rem', borderTop: '1px solid var(--border-color)' }}>
          <div className="form-group">
            <label className="form-label">High-Priority Direct Alert Recipients (Critical / Warning)</label>
            <input
              type="text"
              className="glass-input"
              placeholder="oncall@msp.com, noc-lead@msp.com"
              value={formData.high_priority_email_recipients ?? ''}
              onChange={(e) => updateFormField('high_priority_email_recipients', e.target.value)}
            />
            <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)', marginTop: '0.25rem', display: 'block' }}>
              Comma-separated addresses alerted immediately for Warning/Critical email rules alongside rule-specific recipients.
            </span>
          </div>

          <div className="form-group">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem' }}>
              <label className="form-label" style={{ marginBottom: 0 }}>Fleet Health Digest Summary</label>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.72rem', padding: '0.22rem 0.55rem' }}
                disabled={sendingDigest}
                onClick={handleSendDigestNow}
              >
                <Send size={12} /> {sendingDigest ? 'Sending Digest...' : 'Send Digest Now'}
              </button>
            </div>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap', marginBottom: '0.45rem' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={Boolean(formData.digest_enabled)}
                  onChange={(e) => updateFormField('digest_enabled', e.target.checked ? 1 : 0)}
                />
                <span>Enable Scheduled Digest</span>
              </label>
              <select
                className="glass-select"
                style={{ width: 'auto', fontSize: '0.76rem', padding: '0.25rem 0.5rem' }}
                value={formData.digest_schedule || 'daily'}
                onChange={(e) => updateFormField('digest_schedule', e.target.value)}
              >
                <option value="daily">Daily Summary</option>
                <option value="weekly">Weekly Summary</option>
              </select>
            </div>
            <input
              type="text"
              className="glass-input"
              placeholder="Digest recipients (defaults to on-call / super admin email)"
              value={formData.digest_recipients ?? ''}
              onChange={(e) => updateFormField('digest_recipients', e.target.value)}
            />
          </div>
        </div>

        {smtpTestResult && (
          <div
            style={{
              background:
                !smtpTestSuccess || isErrorMessage(smtpTestResult)
                  ? 'rgba(239, 68, 68, 0.14)'
                  : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${
                !smtpTestSuccess || isErrorMessage(smtpTestResult)
                  ? 'rgba(239, 68, 68, 0.35)'
                  : 'rgba(16, 185, 129, 0.35)'
              }`,
              padding: '0.75rem 1rem',
              borderRadius: '6px',
              fontSize: '0.8rem',
              color: !smtpTestSuccess || isErrorMessage(smtpTestResult) ? 'var(--accent-danger)' : 'var(--accent-success)'
            }}
          >
            {smtpTestResult}
          </div>
        )}
      </div>

      <ItflowSetupWizardModal
        isOpen={showItflowWizard}
        onClose={() => setShowItflowWizard(false)}
        onCompleted={handleItflowWizardCompleted}
      />
    </>
  );
};
