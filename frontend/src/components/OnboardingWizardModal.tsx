import React, { useEffect, useRef, useState } from 'react';
import {
  Sparkles,
  Globe,
  Palette,
  Shield,
  Mail,
  CheckCircle2,
  X,
  KeyRound,
  HelpCircle,
  HardDrive,
  Lock,
  Copy,
  Check,
  Download,
  Upload,
  AlertTriangle,
  AlertCircle,
  Send
} from 'lucide-react';
import { Settings } from '../types/index.js';
import { HwAccelTestCard } from './HwAccelTestCard.js';
import {
  updateSettings,
  uploadBrandLogo,
  testCodeSigningPipeline,
  runLiveTestSign,
  testSmtp,
  createSystemBackup,
  revealBackupRecoveryKey,
  acknowledgeBackupRecoveryKey,
  testOidcDiscovery
} from '../services/api.js';
import { copyToClipboard } from '../utils/clipboard.js';
import { MfaChallengeModal } from './MfaChallengeModal.js';
import { IconCropModal } from './IconCropModal.js';
import { ReverseProxySelfTestPanel } from './ReverseProxySelfTestPanel.js';
import { SigningApiGuideBox } from './SigningApiGuideBox.js';
import { TlsCertPinningSection } from './TlsCertPinningSection.js';
import { sanitizeSafeUrl } from '../utils/urlSafety.js';
import { resolveOidcCallbackUrl } from '../views/settings/helpers.js';

interface OnboardingWizardModalProps {
  settings: Settings;
  adminEmail?: string;
  onClose: () => void;
  onSaved: (updated: Settings) => void;
}

const STEP_GUIDES: Record<
  number,
  { title: string; subtitle: string; bullets: string[]; codeSnippet: string }
> = {
  1: {
    title: 'Walkthrough: Branding, Adaptive Themes & Public QuickSupport Routing',
    subtitle: 'How Vitrine adapts to OS Light/Dark mode and serves your public client support portal',
    bullets: [
      'System Auto Theme: Setting Web UI and Endpoint Tray Theme to "System Auto" listens to browser prefers-color-scheme and Windows HKCU\\...\\Personalize\\AppsUseLightTheme (plus GNOME/macOS equivalents) automatically.',
      'Guided Installer: Replaces basic command-line prompts with a branded wizard using your custom Windows Service Name.',
      'Dedicated QuickSupport Endpoint: Point a CNAME (e.g., remote.yourdomain.com) or path (/remote, /temporarysession) to Vitrine so clients can launch non-admin temporary sessions.'
    ],
    codeSnippet: `# DNS CNAME Setup for Dedicated Client QuickSupport Portal:
remote.yourdomain.com.  300  IN  CNAME  rmm.yourdomain.com.
# Accessible at: https://remote.yourdomain.com/remote or https://rmm.yourdomain.com/temporarysession`
  },
  2: {
    title: 'Walkthrough: Setting Up Authenticode & Code Signing API',
    subtitle: 'Ensuring the Modern GUI Installer, Companion, and Tray executables stay signed',
    bullets: [
      'Why Code Signing Matters: Antivirus/SmartScreen flags unsigned wrappers or unsigned inner binaries. Vitrine signs the native agent binary, desktop tray, and outer Modern GUI Installer.',
      'Signed Auto-Updates: Vitrine caches signed binaries in signed-agents/ and verifies Authenticode + Ed25519 signatures before deploying updates.',
      'Supported Signers: SignPath.io REST API, Azure KeyVault / DigiCert KeyLocker webhook, or a local osslsigncode / signtool microservice.'
    ],
    codeSnippet: `# Example SignTool / osslsigncode Signing Webhook Endpoint:
POST https://signer.msp-domain.example/sign
Content-Type: multipart/form-data; name="file"
# Returns SHA-256 Authenticode + RFC 3161 Timestamped PE/PS1 binary`
  },
  3: {
    title: 'Walkthrough: Reverse Proxy WebSockets vs. External ACME / Certbot TLS',
    subtitle: 'Preventing WebSocket disconnects while accessing Vitrine locally during initial setup',
    bullets: [
      'Local First-Boot Access: During initial guided setup, access Vitrine directly via http://localhost:8080 or your LAN IP.',
      'Option A (Reverse Proxy Handles TLS — Recommended): If using Nginx, Nginx Proxy Manager, Caddy, Traefik, or Cloudflare Tunnel in front of Vitrine, pass WebSocket Upgrade headers and increase proxy_read_timeout so live PTY shells and KVM streams do not drop every 60 seconds.',
      'Option B (External Let\'s Encrypt / ACME Certificates): Terminate TLS with Caddy/Traefik/Certbot and supply the issued certificate paths in your container or reverse proxy.',
      'Optional GPU Hardware Acceleration: Test Intel, AMD, or NVIDIA encoding below (or later in Settings → Agents & Signing). Live streams relay with zero transcoding even without a GPU.'
    ],
    codeSnippet: `# Critical Reverse Proxy Headers for Vitrine WebSockets:
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_read_timeout 3600s;
proxy_send_timeout 3600s;`
  },
  4: {
    title: 'Walkthrough: Outbound SMTP & Admin Update Notification Routing',
    subtitle: 'Configuring email alerts, login banners, and automated PSA maintenance tickets',
    bullets: [
      'SMTP Relay: Use Mailgun, Amazon SES, Microsoft 365 (smtp.office365.com:587), or an internal postfix relay.',
      'Update Notifications: Choose whether new Vitrine Stable releases or Alpha commits trigger a Web UI banner at login, an email to admins, and/or an automated maintenance ticket in your PSA.'
    ],
    codeSnippet: `# Standard STARTTLS SMTP Configuration:
Host: smtp.office365.com (or smtp.mailgun.org)
Port: 587 (STARTTLS)
From: alerts@yourdomain.com`
  },
  5: {
    title: 'Walkthrough: OIDC Single Sign-On & Automated Self-Backup Retention',
    subtitle: 'Securing technician logins and scheduling automated self-restoring backups',
    bullets: [
      'OpenID Connect (Authentik / Entra ID / Okta): Create an OAuth2/OIDC Provider with Redirect URI https://rmm.yourdomain.com/api/auth/oidc/callback.',
      'MFA-Only Step-Up (Authentik): Bind a dedicated Authentication Flow to the Vitrine provider to jump straight to Duo/TOTP/Passkey during step-up without re-entering username/password (see Wiki: Installation-and-Setup#authentik-mfa-only-step-up-authentication).',
      'Unified Self-Backup System: Every scheduled or pre-update backup bundles vitrine.db, the AES-256 LAPS vault, branding logos, and a schema version manifest into data/backups/.'
    ],
    codeSnippet: `# OIDC Redirect URI to register in Authentik / Keycloak / Entra ID:
https://rmm.yourdomain.com/api/auth/oidc/callback`
  }
};

export const OnboardingWizardModal: React.FC<OnboardingWizardModalProps> = ({
  settings,
  adminEmail,
  onClose,
  onSaved
}) => {
  const [step, setStep] = useState(1);
  const [formData, setFormData] = useState<Partial<Settings>>({
    ...settings,
    theme_mode: settings.theme_mode || 'system',
    tray_theme_mode: settings.tray_theme_mode || 'system',
    installer_gui_style: settings.installer_gui_style || 'modern_glass',
    installer_service_name: settings.installer_service_name || 'VitrineAgent',
    quicksupport_custom_domain: settings.quicksupport_custom_domain ?? '',
    quicksupport_url_path: settings.quicksupport_url_path || '/remote',
    smtp_tls: settings.smtp_tls ?? 1,
    tls_mode: settings.tls_mode || 'reverse_proxy',
    tls_cert_pin_enabled: settings.tls_cert_pin_enabled ?? 0,
    tls_cert_pin_sha256: settings.tls_cert_pin_sha256 ?? '',
    tls_cert_pin_backup_sha256: settings.tls_cert_pin_backup_sha256 ?? '',
    reverse_proxy_type: settings.reverse_proxy_type || 'nginx',
    code_signing_auth_mode: settings.code_signing_auth_mode || 'none',
    code_signing_custom_header: settings.code_signing_custom_header || 'X-API-Key',
    code_signing_timeout_ms: settings.code_signing_timeout_ms || 30000,
    code_signing_allow_self_signed: settings.code_signing_allow_self_signed ?? 0,
    code_signing_auto_resign_on_update: settings.code_signing_auto_resign_on_update ?? 1,
    code_signing_sign_ms2_binary: settings.code_signing_sign_ms2_binary ?? 1,
    code_signing_strict_verify: settings.code_signing_strict_verify ?? 1,
    backup_schedule_enabled: settings.backup_schedule_enabled ?? 1,
    backup_schedule_frequency: settings.backup_schedule_frequency || 'daily',
    backup_retention_count: settings.backup_retention_count || 14
  });

  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [showSaveMfa, setShowSaveMfa] = useState(false);
  const [pendingMfaAction, setPendingMfaAction] = useState<'save' | 'live_sign'>('save');
  const [codeSigningManuallyToggled, setCodeSigningManuallyToggled] = useState(false);
  const [oidcManuallyToggled, setOidcManuallyToggled] = useState(false);
  const [guideOpenForStep, setGuideOpenForStep] = useState<number | null>(null);
  const [copiedProxyConfig, setCopiedProxyConfig] = useState(false);
  const proxyCopyTimerRef = useRef<number | null>(null);
  const backupCopyTimerRef = useRef<number | null>(null);
  const oidcCallbackCopyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (proxyCopyTimerRef.current !== null) clearTimeout(proxyCopyTimerRef.current);
      if (backupCopyTimerRef.current !== null) clearTimeout(backupCopyTimerRef.current);
      if (oidcCallbackCopyTimerRef.current !== null) clearTimeout(oidcCallbackCopyTimerRef.current);
    };
  }, []);

  // Step 1: Brand / Default Companion Tray Icon Upload State
  const logoInputRef = useRef<HTMLInputElement | null>(null);
  const [cropLogoFile, setCropLogoFile] = useState<File | null>(null);
  const [uploadingLogo, setUploadingLogo] = useState(false);
  const [logoUploadMsg, setLogoUploadMsg] = useState<string | null>(null);
  const [logoUploadError, setLogoUploadError] = useState(false);

  const handleWizardLogoSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (logoInputRef.current) logoInputRef.current.value = '';
    if (!file) return;
    setLogoUploadMsg(null);
    setLogoUploadError(false);
    setCropLogoFile(file);
  };

  const handleWizardLogoCropped = async (cropped: { filename: string; base64Data: string }) => {
    setCropLogoFile(null);
    setUploadingLogo(true);
    setLogoUploadMsg(null);
    setLogoUploadError(false);
    try {
      const res = await uploadBrandLogo(cropped.filename, cropped.base64Data);
      if (res.success && res.brand_logo_url) {
        setFormData((prev) => ({ ...prev, brand_logo_url: res.brand_logo_url }));
        setLogoUploadMsg('Square custom icon saved for Web UI, installers & agent tray defaults.');
      } else {
        setLogoUploadError(true);
        setLogoUploadMsg(res.error || 'Failed to upload custom icon.');
      }
    } catch (err: unknown) {
      setLogoUploadError(true);
      setLogoUploadMsg(err instanceof Error ? err.message : 'Failed to upload custom icon.');
    } finally {
      setUploadingLogo(false);
    }
  };

  const [testingSigner, setTestingSigner] = useState(false);
  const [liveTestingSign, setLiveTestingSign] = useState(false);
  const [signerResult, setSignerResult] = useState<string | null>(null);
  const [signerIsError, setSignerIsError] = useState(false);

  // Step 5: Outbound SMTP Credential Verification & Test Email State
  const [smtpTestRecipient, setSmtpTestRecipient] = useState(adminEmail || '');
  const [smtpTestingMode, setSmtpTestingMode] = useState<'verify' | 'send' | null>(null);
  const [smtpTestResult, setSmtpTestResult] = useState<string | null>(null);
  const [smtpTestIsError, setSmtpTestIsError] = useState(false);

  // Step 6: Initial Baseline Backup Option + OIDC Test + Backup Encryption Key Escrow
  const [createInitialBackup, setCreateInitialBackup] = useState(true);
  const [testingOidc, setTestingOidc] = useState(false);
  const [oidcTestMsg, setOidcTestMsg] = useState<string | null>(null);
  const [oidcIsError, setOidcIsError] = useState(false);
  const [copiedOidcCallback, setCopiedOidcCallback] = useState(false);
  const [revealedWizardBackupKey, setRevealedWizardBackupKey] = useState<string | null>(null);
  const [revealingBackupKey, setRevealingBackupKey] = useState(false);
  const [backupKeyError, setBackupKeyError] = useState<string | null>(null);
  const [acknowledgingBackupKey, setAcknowledgingBackupKey] = useState(false);
  const [backupKeyAckNotice, setBackupKeyAckNotice] = useState<string | null>(null);
  const [showWizardBackupKeyMfa, setShowWizardBackupKeyMfa] = useState(false);
  const [copiedWizardBackupKey, setCopiedWizardBackupKey] = useState(false);

  const handleRevealWizardBackupKey = async () => {
    if (revealingBackupKey) return;
    setRevealingBackupKey(true);
    setBackupKeyError(null);
    try {
      const res = await revealBackupRecoveryKey();
      if (res.mfaRequired) {
        setShowWizardBackupKeyMfa(true);
        return;
      }
      if (res.success && res.passphrase) {
        setRevealedWizardBackupKey(res.passphrase);
        setFormData((prev) => ({ ...prev, backup_key_acknowledged: 1 }));
        setBackupKeyAckNotice(null);
      } else {
        setBackupKeyError(
          res.error || 'Unable to reveal the backup recovery passphrase. Please try again.'
        );
      }
    } catch (err: unknown) {
      setBackupKeyError(
        err instanceof Error ? err.message : 'Unable to reach Vitrine server to reveal the backup recovery passphrase.'
      );
    } finally {
      setRevealingBackupKey(false);
    }
  };

  const handleDownloadWizardBackupKit = (passphrase: string) => {
    const content = [
      `${formData.brand_name || 'Vitrine RMM'} — Disaster Recovery Backup Encryption Key`,
      `Generated: ${new Date().toISOString()}`,
      '',
      'IMPORTANT: Store this passphrase in an external password manager (1Password, Bitwarden, Keeper).',
      'You will need this passphrase to decrypt server backup archives during bare-metal or cross-host disaster recovery.',
      '',
      `AES-256-GCM Backup Passphrase:`,
      passphrase
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vitrine-rmm-backup-encryption-key.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleTestCodeSigning = async () => {
    setTestingSigner(true);
    try {
      const res = await testCodeSigningPipeline(formData.code_signing_url);
      if (res.success) {
        if (!codeSigningManuallyToggled) {
          setFormData((prev) => ({ ...prev, code_signing_enabled: 1 }));
        }
        setSignerIsError(false);
        setSignerResult(
          `Verified Code Signing Pipeline (${res.hsmStatus}) • ${res.ms2AutoUpdateProtection}`
        );
      } else {
        setSignerIsError(true);
        setSignerResult(`Signing endpoint check failed: ${res.error || res.hsmStatus || 'Unreachable'}`);
      }
    } catch (err: unknown) {
      setSignerIsError(true);
      setSignerResult(`Signing endpoint check failed: ${err instanceof Error ? err.message : 'Unreachable'}`);
    } finally {
      setTestingSigner(false);
    }
  };

  const handleWizardLiveTestSign = async () => {
    setLiveTestingSign(true);
    setSignerResult(null);
    setSignerIsError(false);
    try {
      const saveCfg = await updateSettings({
        code_signing_enabled: formData.code_signing_enabled ?? 1,
        code_signing_url: formData.code_signing_url,
        code_signing_api_key: formData.code_signing_api_key,
        code_signing_auth_mode: formData.code_signing_auth_mode,
        code_signing_custom_header: formData.code_signing_custom_header,
        code_signing_timeout_ms: formData.code_signing_timeout_ms,
        code_signing_allow_self_signed: formData.code_signing_allow_self_signed
      });
      if (saveCfg.mfaRequired) {
        setPendingMfaAction('live_sign');
        setShowSaveMfa(true);
        return;
      }
      if (!saveCfg.success) {
        setSignerIsError(true);
        setSignerResult(saveCfg.error || 'Failed to save code-signing settings before live sign probe.');
        return;
      }
      const res = await runLiveTestSign();
      if (res.success) {
        setSignerIsError(false);
        setSignerResult(res.detail);
      } else {
        setSignerIsError(true);
        setSignerResult(res.error || res.detail || 'Live sign probe failed.');
      }
    } catch (err: unknown) {
      setSignerIsError(true);
      setSignerResult(err instanceof Error ? err.message : 'Live sign probe failed.');
    } finally {
      setLiveTestingSign(false);
    }
  };

  const runSmtpTest = async (verifyOnly: boolean) => {
    const host = String(formData.smtp_host || '').trim();
    if (!host) {
      setSmtpTestIsError(true);
      setSmtpTestResult('Enter an SMTP Relay Host first.');
      return;
    }
    const recipient = smtpTestRecipient.trim();
    if (!verifyOnly && (!recipient || !recipient.includes('@'))) {
      setSmtpTestIsError(true);
      setSmtpTestResult('Enter a valid recipient email address to send a test email.');
      return;
    }

    setSmtpTestingMode(verifyOnly ? 'verify' : 'send');
    setSmtpTestResult(null);
    setSmtpTestIsError(false);
    try {
      const useTls = Boolean(formData.smtp_tls ?? true);
      const res = await testSmtp({
        host,
        port: Number(formData.smtp_port) || 587,
        tls: useTls,
        user: formData.smtp_user || '',
        pass: formData.smtp_pass || '',
        from: formData.smtp_from || 'alerts@vitrine.local',
        ...(verifyOnly ? { verifyOnly: true } : { to: recipient, verifyOnly: false })
      });
      setSmtpTestIsError(!res.success);
      setSmtpTestResult(
        res.message ||
          (res.success
            ? verifyOnly
              ? 'SMTP connection and credentials verified.'
              : `Test email dispatched to ${recipient}.`
            : res.error || 'SMTP test failed.')
      );
    } catch (err: unknown) {
      setSmtpTestIsError(true);
      setSmtpTestResult(`SMTP test failed: ${err instanceof Error ? err.message : 'Connection error'}`);
    } finally {
      setSmtpTestingMode(null);
    }
  };

  const getGeneratedProxyConfig = () => {
    const rmmDomain = formData.custom_domain || 'rmm.yourdomain.com';
    const qsDomain = formData.quicksupport_custom_domain || 'remote.yourdomain.com';
    const proxyType = formData.reverse_proxy_type || 'nginx';

    if (proxyType === 'caddy') {
      return `${rmmDomain}, ${qsDomain} {
    # Co-existence safe reverse proxy with automatic WebSocket upgrade
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-For {remote_host}
    }
}`;
    }

    if (proxyType === 'traefik') {
      return `# Traefik v3 Dynamic File Provider (http/routes.yml)
http:
  routers:
    vitrine-rmm:
      rule: "Host(\`${rmmDomain}\`) || Host(\`${qsDomain}\`)"
      entryPoints:
        - websecure
      tls:
        certResolver: letsencrypt
      service: vitrine-rmm
  services:
    vitrine-rmm:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8080"`;
    }

    if (proxyType === 'cloudflare') {
      return `# Cloudflare Tunnel (cloudflared config.yml)
tunnel: <YOUR-TUNNEL-UUID>
credentials-file: /etc/cloudflared/<YOUR-TUNNEL-UUID>.json

ingress:
  - hostname: ${rmmDomain}
    service: http://127.0.0.1:8080
  - hostname: ${qsDomain}
    service: http://127.0.0.1:8080
  - service: http_status:404`;
    }

    return `server {
    listen 443 ssl http2;
    server_name ${rmmDomain} ${qsDomain};

    # Redirect root on QuickSupport domain directly to /remote portal
    if ($host = "${qsDomain}") {
        rewrite ^/$ ${formData.quicksupport_url_path || '/remote'} redirect;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}`;
  };

  const handleSave = async () => {
    setSaving(true);
    setSaveError(null);
    try {
      const res = await updateSettings({
        ...formData,
        oobe_completed: 1,
        is_onboarded: 1
      });
      if (res.mfaRequired) {
        setPendingMfaAction('save');
        setShowSaveMfa(true);
        return;
      }
      if (!res.success) {
        setSaveError(res.error || 'Failed to save initial setup configuration.');
        return;
      }
      if (createInitialBackup) {
        await createSystemBackup({
          triggerType: 'manual',
          notes: 'Initial Post-Setup Baseline Backup Snapshot'
        }).catch(() => {});
      }
      onSaved(res.settings);
      onClose();
    } catch (err: unknown) {
      setSaveError(err instanceof Error ? err.message : 'Failed to save initial setup configuration.');
    } finally {
      setSaving(false);
    }
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (showSaveMfa || cropLogoFile || saving) return;
      if (guideOpenForStep !== null) {
        setGuideOpenForStep(null);
        return;
      }
      onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [guideOpenForStep, showSaveMfa, cropLogoFile, saving, onClose]);

  const steps = [
    { num: 1, title: 'Brand & Appearance', icon: Palette },
    { num: 2, title: 'Code Signing', icon: KeyRound },
    { num: 3, title: 'Proxy & Connectivity', icon: Lock },
    { num: 4, title: 'Email & Alerts', icon: Mail },
    { num: 5, title: 'SSO & Backups', icon: HardDrive }
  ];

  return (
    <div className="modal-backdrop" id="onboarding-wizard-modal" style={{ zIndex: 1100 }}>
      <div
        className="glass-modal glass-modal-lg"
        role="dialog"
        aria-modal="true"
        aria-label="Initial Setup Wizard"
        style={{ maxWidth: '940px' }}
      >
        {/* Header */}
        <div className="modal-header">
          <div className="modal-title" style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <Sparkles size={20} style={{ color: 'var(--primary)' }} />
            <span>Initial Setup Wizard</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <button
              type="button"
              className="btn-glass"
              onClick={() => setGuideOpenForStep(step)}
              style={{
                fontSize: '0.76rem',
                display: 'flex',
                alignItems: 'center',
                gap: '0.35rem',
                borderColor: 'var(--primary)',
                color: 'var(--primary)'
              }}
            >
              <HelpCircle size={14} />
              <span>Step {step} Setup Guide</span>
            </button>
            <button type="button" className="btn-glass btn-icon" onClick={onClose} id="close-wizard-btn" aria-label="Close setup wizard">
              <X size={18} />
            </button>
          </div>
        </div>

        {/* Wizard Step Progress */}
        <div style={{ display: 'flex', borderBottom: '1px solid var(--glass-border)', background: 'var(--surface-panel-muted)', overflowX: 'auto' }}>
          {steps.map((s) => {
            const Icon = s.icon;
            const isCurrent = step === s.num;
            const isCompleted = step > s.num;
            return (
              <button
                key={s.num}
                type="button"
                onClick={() => setStep(s.num)}
                style={{
                  flex: 1,
                  minWidth: '130px',
                  padding: '0.75rem 0.65rem',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '0.45rem',
                  background: isCurrent ? 'rgba(0, 242, 254, 0.12)' : 'transparent',
                  border: 'none',
                  borderBottom: isCurrent ? '2px solid var(--primary)' : '2px solid transparent',
                  color: isCurrent ? 'var(--text-main)' : 'var(--text-muted)',
                  cursor: 'pointer',
                  fontSize: '0.76rem',
                  fontWeight: isCurrent ? 700 : 500
                }}
              >
                <div
                  style={{
                    width: '20px',
                    height: '20px',
                    borderRadius: '50%',
                    background: isCompleted ? 'var(--accent-success)' : isCurrent ? 'var(--primary)' : 'var(--surface-panel-muted)',
                    border: !isCompleted && !isCurrent ? '1px solid var(--glass-border)' : 'none',
                    color: isCompleted || isCurrent ? '#ffffff' : 'var(--text-main)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '0.7rem',
                    fontWeight: 800
                  }}
                >
                  {isCompleted ? '✓' : s.num}
                </div>
                <Icon size={13} />
                <span>{s.title}</span>
              </button>
            );
          })}
        </div>

        {/* Body */}
        <div className="modal-body" style={{ minHeight: '420px', maxHeight: '72vh', overflowY: 'auto' }}>
          {/* STEP 1: BRANDING, ADAPTIVE THEME & MODERN INSTALLER GUI */}
          {step === 1 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label">Brand / Application Name</label>
                  <input
                    type="text"
                    className="glass-input"
                    value={formData.brand_name || ''}
                    onChange={(e) => setFormData({ ...formData, brand_name: e.target.value })}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Primary RMM Domain</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="rmm.yourdomain.com"
                    value={formData.custom_domain || ''}
                    onChange={(e) => setFormData({ ...formData, custom_domain: e.target.value })}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Public QuickSupport Domain / Path</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="remote.yourdomain.com"
                    value={formData.quicksupport_custom_domain || ''}
                    onChange={(e) => setFormData({ ...formData, quicksupport_custom_domain: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label">Web UI &amp; Portal Theme Mode</label>
                  <select
                    className="glass-select"
                    value={formData.theme_mode || 'system'}
                    onChange={(e) => setFormData({ ...formData, theme_mode: e.target.value as 'system' | 'dark' | 'light' })}
                  >
                    <option value="system">Match Operating System Theme</option>
                    <option value="dark">Dark</option>
                    <option value="light">Light</option>
                  </select>
                </div>

                <div className="form-group">
                  <label className="form-label">Endpoint Tray &amp; Installer Theme</label>
                  <select
                    className="glass-select"
                    value={formData.tray_theme_mode || 'system'}
                    onChange={(e) => setFormData({ ...formData, tray_theme_mode: e.target.value as 'system' | 'dark' | 'light' })}
                  >
                    <option value="system">Match Operating System Theme</option>
                    <option value="dark">Always Dark</option>
                    <option value="light">Always Light</option>
                  </select>
                </div>

                <div className="form-group">
                  <label className="form-label">Primary Accent Color</label>
                  <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                    <input
                      type="color"
                      value={formData.primary_color || '#00f2fe'}
                      onChange={(e) => setFormData({ ...formData, primary_color: e.target.value })}
                      style={{ width: '42px', height: '36px', borderRadius: '6px', border: 'none', cursor: 'pointer', background: 'transparent' }}
                    />
                    <input
                      type="text"
                      className="glass-input"
                      value={formData.primary_color || '#00f2fe'}
                      onChange={(e) => setFormData({ ...formData, primary_color: e.target.value })}
                    />
                  </div>
                </div>
              </div>

              <div style={{ background: 'rgba(255, 255, 255, 0.03)', border: '1px solid var(--glass-border)', padding: '1rem', borderRadius: '8px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label">Installer Experience</label>
                  <select
                    className="glass-select"
                    value={formData.installer_gui_style || 'modern_glass'}
                    onChange={(e) =>
                      setFormData({
                        ...formData,
                        installer_gui_style: e.target.value as 'modern_glass' | 'silent_headless'
                      })
                    }
                  >
                    <option value="modern_glass">Branded Guided Installer (Recommended)</option>
                    <option value="silent_headless">Silent Background Installer (GPO / MDM)</option>
                  </select>
                </div>

                <div className="form-group">
                  <label className="form-label">Custom Endpoint Service Name</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="VitrineAgent"
                    value={formData.installer_service_name || 'VitrineAgent'}
                    onChange={(e) => setFormData({ ...formData, installer_service_name: e.target.value })}
                  />
                </div>
              </div>

              <div
                style={{
                  background: 'rgba(255, 255, 255, 0.03)',
                  border: '1px solid var(--glass-border)',
                  padding: '0.9rem 1rem',
                  borderRadius: '8px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '1rem',
                  flexWrap: 'wrap'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
                  {sanitizeSafeUrl(formData.brand_logo_url) ? (
                    <img
                      src={sanitizeSafeUrl(formData.brand_logo_url) || undefined}
                      alt="Brand Logo"
                      style={{ height: '38px', width: '38px', borderRadius: '8px', objectFit: 'contain', background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', padding: '3px' }}
                    />
                  ) : (
                    <div
                      style={{
                        height: '38px',
                        width: '38px',
                        borderRadius: '8px',
                        background: 'rgba(0, 242, 254, 0.1)',
                        border: '1px dashed rgba(0, 242, 254, 0.35)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        color: 'var(--primary)'
                      }}
                    >
                      <Palette size={18} />
                    </div>
                  )}
                  <div>
                    <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>Brand Logo &amp; Default Companion Tray Icon</div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                      Used across the Web UI, agent installer GUI, and endpoint system tray (can be overridden per Client, Site, or Role in Policies).
                    </div>
                    {logoUploadMsg && (
                      <div style={{ fontSize: '0.73rem', marginTop: '0.25rem', color: logoUploadError ? 'var(--accent-danger)' : 'var(--accent-success)' }}>
                        {logoUploadMsg}
                      </div>
                    )}
                  </div>
                </div>
                <div>
                  <input
                    ref={logoInputRef}
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/x-icon,.ico"
                    style={{ display: 'none' }}
                    onChange={handleWizardLogoSelect}
                  />
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ fontSize: '0.78rem' }}
                    disabled={uploadingLogo}
                    onClick={() => logoInputRef.current?.click()}
                  >
                    <Upload size={14} /> {uploadingLogo ? 'Uploading...' : formData.brand_logo_url ? 'Change Icon / Logo' : 'Upload Icon / Logo'}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* STEP 2: CODE SIGNING */}
          {step === 2 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.05rem' }}>
              <div className="form-group">
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontWeight: 700 }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.code_signing_enabled)}
                    onChange={(e) => {
                      setCodeSigningManuallyToggled(true);
                      setFormData({ ...formData, code_signing_enabled: e.target.checked ? 1 : 0 });
                    }}
                  />
                  <span>Enable Automated Authenticode &amp; RFC 3161 Code Signing Pipeline</span>
                </label>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 0.85fr 1fr', gap: '0.85rem', alignItems: 'end' }}>
                <div className="form-group">
                  <label className="form-label">Code Signing Server / Webhook URL</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="http://10.10.10.20:5000 or https://signer.internal/sign"
                    value={formData.code_signing_url || ''}
                    onChange={(e) => {
                      const nextUrl = e.target.value;
                      setFormData((prev) => ({
                        ...prev,
                        code_signing_url: nextUrl,
                        ...(!codeSigningManuallyToggled && nextUrl.trim().length > 0 ? { code_signing_enabled: 1 } : {})
                      }));
                    }}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Authentication Mode</label>
                  <select
                    className="glass-select"
                    value={formData.code_signing_auth_mode || 'none'}
                    onChange={(e) =>
                      setFormData({
                        ...formData,
                        code_signing_auth_mode: e.target.value as 'none' | 'bearer' | 'x_api_key' | 'custom_header'
                      })
                    }
                  >
                    <option value="none">None (Trusted LAN)</option>
                    <option value="bearer">Bearer Token</option>
                    <option value="x_api_key">X-API-Key Header</option>
                    <option value="custom_header">Custom Header</option>
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">API Key / Secret Token</label>
                  <input
                    type="password"
                    className="glass-input"
                    placeholder={formData.code_signing_auth_mode === 'none' ? 'Unauthenticated LAN mode' : 'Secret token'}
                    disabled={formData.code_signing_auth_mode === 'none'}
                    value={formData.code_signing_api_key || ''}
                    onChange={(e) => setFormData({ ...formData, code_signing_api_key: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
                {formData.code_signing_auth_mode === 'custom_header' && (
                  <input
                    type="text"
                    className="glass-input"
                    style={{ width: '190px', fontSize: '0.78rem' }}
                    placeholder="Header Name (X-Sign-Key)"
                    value={formData.code_signing_custom_header || 'X-API-Key'}
                    onChange={(e) => setFormData({ ...formData, code_signing_custom_header: e.target.value })}
                  />
                )}
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.76rem' }}>
                  <span>Timeout (ms):</span>
                  <input
                    type="number"
                    className="glass-input"
                    style={{ width: '95px', fontSize: '0.76rem' }}
                    min={3000}
                    max={180000}
                    value={formData.code_signing_timeout_ms ?? 30000}
                    onChange={(e) => setFormData({ ...formData, code_signing_timeout_ms: Number(e.target.value) || 30000 })}
                  />
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.76rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.code_signing_allow_self_signed)}
                    onChange={(e) => setFormData({ ...formData, code_signing_allow_self_signed: e.target.checked ? 1 : 0 })}
                  />
                  <span>Allow Self-Signed TLS</span>
                </label>
                <div style={{ marginLeft: 'auto', display: 'flex', gap: '0.5rem' }}>
                  <button
                    type="button"
                    className="btn-glass"
                    onClick={handleTestCodeSigning}
                    disabled={testingSigner || liveTestingSign}
                    style={{ fontSize: '0.78rem' }}
                  >
                    <Shield size={14} />
                    <span>{testingSigner ? 'Checking...' : 'Check Reachability'}</span>
                  </button>
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    onClick={handleWizardLiveTestSign}
                    disabled={liveTestingSign || testingSigner}
                    style={{ fontSize: '0.78rem' }}
                  >
                    <KeyRound size={14} />
                    <span>{liveTestingSign ? 'Signing Probe...' : 'Run Live Test Sign'}</span>
                  </button>
                </div>
              </div>

              <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.9rem', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.78rem' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.code_signing_sign_agents ?? 1)}
                    onChange={(e) => setFormData({ ...formData, code_signing_sign_agents: e.target.checked ? 1 : 0 })}
                  />
                  <span>Sign Native Agent EXEs, GUI Installer &amp; QuickSupport</span>
                </label>

                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.code_signing_sign_scripts ?? 1)}
                    onChange={(e) => setFormData({ ...formData, code_signing_sign_scripts: e.target.checked ? 1 : 0 })}
                  />
                  <span>Sign PowerShell (.ps1) Companion &amp; Runbook Scripts</span>
                </label>

                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.code_signing_auto_resign_on_update ?? 1)}
                    onChange={(e) => setFormData({ ...formData, code_signing_auto_resign_on_update: e.target.checked ? 1 : 0 })}
                  />
                  <span>Automatically Re-Sign Agent Binaries on Server Updates</span>
                </label>

                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.code_signing_strict_verify ?? 1)}
                    onChange={(e) => setFormData({ ...formData, code_signing_strict_verify: e.target.checked ? 1 : 0 })}
                  />
                  <span>Strict Signature Verification Gate Before Deployment</span>
                </label>
              </div>

              {signerResult && (
                <div
                  style={{
                    background: signerIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                    border: `1px solid ${signerIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                    padding: '0.75rem 1rem',
                    borderRadius: '8px',
                    fontSize: '0.8rem',
                    color: signerIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
                  }}
                >
                  {signerIsError ? '⚠ ' : '✓ '}
                  {signerResult}
                </div>
              )}

              <SigningApiGuideBox />
            </div>
          )}

          {/* STEP 4: REVERSE PROXY & SELF-TEST SUITE */}
          {step === 3 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ background: 'rgba(0, 242, 254, 0.08)', border: '1px solid rgba(0, 242, 254, 0.25)', padding: '0.75rem 1rem', borderRadius: '8px', fontSize: '0.78rem' }}>
                <strong>Reverse Proxy Verification:</strong> Run the live self-test below from your browser to verify WebSocket (<code>wss://</code>) upgrades, binary frame passthrough, large upload body limits (preventing slow/failing file transfers), unbuffered streaming, and long-lived connection timeouts.
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label">TLS Termination Architecture</label>
                  <select
                    className="glass-select"
                    value={formData.tls_mode || 'reverse_proxy'}
                    onChange={(e) =>
                      setFormData({
                        ...formData,
                        tls_mode: e.target.value as 'reverse_proxy' | 'letsencrypt' | 'self_signed'
                      })
                    }
                  >
                    <option value="reverse_proxy">External Reverse Proxy Handles TLS (Nginx / Caddy / Traefik / Cloudflare)</option>
                    <option value="letsencrypt">External Let&apos;s Encrypt / Certbot Certificates</option>
                    <option value="self_signed">Direct LAN / Self-Signed TLS</option>
                  </select>
                </div>

                {formData.tls_mode === 'letsencrypt' ? (
                  <div className="form-group">
                    <label className="form-label">Let&apos;s Encrypt ACME Email</label>
                    <input
                      type="email"
                      className="glass-input"
                      value={formData.letsencrypt_email || ''}
                      onChange={(e) => setFormData({ ...formData, letsencrypt_email: e.target.value })}
                    />
                  </div>
                ) : (
                  <div className="form-group">
                    <label className="form-label">Reverse Proxy Platform</label>
                    <select
                      className="glass-select"
                      value={formData.reverse_proxy_type || 'nginx'}
                      onChange={(e) =>
                        setFormData({
                          ...formData,
                          reverse_proxy_type: e.target.value as 'nginx' | 'npm' | 'caddy' | 'traefik' | 'cloudflare'
                        })
                      }
                    >
                      <option value="nginx">Nginx / Nginx Proxy Manager (NPM)</option>
                      <option value="caddy">Caddy v2 Server</option>
                      <option value="traefik">Traefik v3</option>
                      <option value="cloudflare">Cloudflare Zero Trust Tunnel</option>
                    </select>
                  </div>
                )}
              </div>

              <TlsCertPinningSection
                enabled={Boolean(formData.tls_cert_pin_enabled)}
                primaryPin={String(formData.tls_cert_pin_sha256 || '')}
                backupPin={String(formData.tls_cert_pin_backup_sha256 || '')}
                tlsMode={formData.tls_mode}
                targetHint={formData.custom_domain || window.location.host}
                onChange={(patch) => setFormData((prev) => ({ ...prev, ...patch }))}
              />

              <ReverseProxySelfTestPanel
                tlsMode={formData.tls_mode}
                proxyType={formData.reverse_proxy_type}
                customDomain={formData.custom_domain}
                quickSupportDomain={formData.quicksupport_custom_domain}
              />

              <div style={{ position: 'relative' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem' }}>
                  <span style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-dim)' }}>
                    GENERATED CO-EXISTENCE &amp; WEBSOCKET REVERSE PROXY CONFIG (INCLUDES /remote PORTAL)
                  </span>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ fontSize: '0.72rem', padding: '0.25rem 0.6rem' }}
                    onClick={async () => {
                      const ok = await copyToClipboard(getGeneratedProxyConfig());
                      if (ok) {
                        setCopiedProxyConfig(true);
                        if (proxyCopyTimerRef.current !== null) clearTimeout(proxyCopyTimerRef.current);
                        proxyCopyTimerRef.current = window.setTimeout(() => setCopiedProxyConfig(false), 2000);
                      }
                    }}
                  >
                    {copiedProxyConfig ? <Check size={12} style={{ color: 'var(--accent-success)' }} /> : <Copy size={12} />}
                    <span>{copiedProxyConfig ? 'Copied!' : 'Copy Config'}</span>
                  </button>
                </div>
                <pre
                  style={{
                    background: 'var(--surface-code-bg)',
                    border: '1px solid var(--glass-border)',
                    borderRadius: '8px',
                    padding: '0.75rem',
                    fontSize: '0.73rem',
                    fontFamily: 'var(--font-mono)',
                    overflowX: 'auto',
                    maxHeight: '150px',
                    margin: 0
                  }}
                >
                  {getGeneratedProxyConfig()}
                </pre>
              </div>

              <div style={{ marginTop: '0.85rem' }}>
                <HwAccelTestCard
                  compact
                  formData={formData}
                  updateFormField={(key, val) => setFormData((prev) => ({ ...prev, [key]: val }))}
                />
              </div>
            </div>
          )}

          {/* STEP 5: OUTBOUND SMTP & ADMIN UPDATE NOTIFICATIONS */}
          {step === 4 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label">SMTP Relay Host</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="smtp.office365.com"
                    value={formData.smtp_host || ''}
                    onChange={(e) => setFormData({ ...formData, smtp_host: e.target.value })}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Port</label>
                  <input
                    type="number"
                    className="glass-input"
                    value={formData.smtp_port ?? ''}
                    onChange={(e) =>
                      setFormData({
                        ...formData,
                        smtp_port: e.target.value === '' ? undefined : parseInt(e.target.value, 10)
                      })
                    }
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label">SMTP Username</label>
                  <input
                    type="text"
                    className="glass-input"
                    value={formData.smtp_user || ''}
                    onChange={(e) => setFormData({ ...formData, smtp_user: e.target.value })}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">SMTP Password</label>
                  <input
                    type="password"
                    className="glass-input"
                    value={formData.smtp_pass || ''}
                    onChange={(e) => setFormData({ ...formData, smtp_pass: e.target.value })}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">From Address</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="alerts@yourdomain.com"
                    value={formData.smtp_from || ''}
                    onChange={(e) => setFormData({ ...formData, smtp_from: e.target.value })}
                  />
                </div>
              </div>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer', color: 'var(--text-main)' }}>
                <input
                  type="checkbox"
                  checked={Boolean(formData.smtp_tls ?? true)}
                  onChange={(e) => setFormData({ ...formData, smtp_tls: e.target.checked ? 1 : 0 })}
                />
                <span>Use TLS / STARTTLS encryption for outbound SMTP alert relay</span>
              </label>

              <div
                style={{
                  background: 'rgba(0, 242, 254, 0.05)',
                  border: '1px solid rgba(0, 242, 254, 0.2)',
                  borderRadius: '8px',
                  padding: '1rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.75rem'
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: '0.5rem'
                  }}
                >
                  <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--primary)' }}>
                    VERIFY SMTP CREDENTIALS &amp; TEST DELIVERY
                  </div>
                  <button
                    type="button"
                    id="oobe-smtp-verify-btn"
                    className="btn-glass"
                    style={{ fontSize: '0.78rem', padding: '0.35rem 0.75rem' }}
                    disabled={smtpTestingMode !== null || !String(formData.smtp_host || '').trim()}
                    onClick={() => runSmtpTest(true)}
                  >
                    <Shield size={14} />{' '}
                    {smtpTestingMode === 'verify' ? 'Verifying Credentials...' : 'Test Connection & Credentials'}
                  </button>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: '1fr auto',
                    gap: '0.75rem',
                    alignItems: 'end'
                  }}
                >
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label" htmlFor="oobe-smtp-test-recipient">
                      Send Test Email To (Recipient)
                    </label>
                    <input
                      id="oobe-smtp-test-recipient"
                      type="email"
                      className="glass-input"
                      placeholder="admin@yourdomain.com"
                      value={smtpTestRecipient}
                      onChange={(e) => setSmtpTestRecipient(e.target.value)}
                    />
                  </div>
                  <button
                    type="button"
                    id="oobe-smtp-send-test-btn"
                    className="btn-glass btn-primary"
                    disabled={
                      smtpTestingMode !== null ||
                      !String(formData.smtp_host || '').trim() ||
                      !smtpTestRecipient.trim()
                    }
                    onClick={() => runSmtpTest(false)}
                  >
                    <Send size={14} />{' '}
                    {smtpTestingMode === 'send' ? 'Sending Test Email...' : 'Send Test Email'}
                  </button>
                </div>

                {smtpTestResult && (
                  <div
                    id="oobe-smtp-test-result"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      padding: '0.65rem 0.85rem',
                      borderRadius: '6px',
                      fontSize: '0.78rem',
                      background: smtpTestIsError
                        ? 'rgba(239, 68, 68, 0.14)'
                        : 'rgba(16, 185, 129, 0.12)',
                      border: `1px solid ${
                        smtpTestIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'
                      }`,
                      color: smtpTestIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
                    }}
                  >
                    {smtpTestIsError ? (
                      <AlertCircle size={15} style={{ flexShrink: 0 }} />
                    ) : (
                      <CheckCircle2 size={15} style={{ flexShrink: 0 }} />
                    )}
                    <span>{smtpTestResult}</span>
                  </div>
                )}
              </div>

              <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--primary)' }}>
                  SELF-UPDATER NOTIFICATION CHANNELS
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.update_notify_webui ?? 1)}
                    onChange={(e) => setFormData({ ...formData, update_notify_webui: e.target.checked ? 1 : 0 })}
                  />
                  <span>Show Admin Notification Banner in Web UI &amp; at Login when a new Stable/Alpha update is available</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.update_notify_email ?? 1)}
                    onChange={(e) => setFormData({ ...formData, update_notify_email: e.target.checked ? 1 : 0 })}
                  />
                  <span>Dispatch Email Notification to MSP Super Admins when new updates are published</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.update_create_psa_ticket ?? 1)}
                    onChange={(e) => setFormData({ ...formData, update_create_psa_ticket: e.target.checked ? 1 : 0 })}
                  />
                  <span>Automatically open a Service Desk Maintenance Ticket when an update is ready</span>
                </label>
              </div>
            </div>
          )}

          {/* STEP 6: OIDC SSO & UNIFIED SELF-BACKUP SCHEDULE */}
          {step === 5 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.84rem', fontWeight: 600, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(formData.oidc_enabled)}
                    onChange={(e) => {
                      setOidcManuallyToggled(true);
                      setFormData({ ...formData, oidc_enabled: e.target.checked ? 1 : 0 });
                    }}
                  />
                  <span>Enable OpenID Connect (OIDC + PKCE) Single Sign-On</span>
                </label>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.76rem', padding: '0.3rem 0.7rem' }}
                  disabled={testingOidc || !formData.oidc_issuer_url}
                  onClick={async () => {
                    setTestingOidc(true);
                    setOidcTestMsg(null);
                    setOidcIsError(false);
                    try {
                      const res = await testOidcDiscovery({
                        issuerUrl: formData.oidc_issuer_url,
                        clientId: formData.oidc_client_id,
                        customDomain: formData.custom_domain
                      });
                      if (res.success && !oidcManuallyToggled) {
                        setFormData((prev) => ({ ...prev, oidc_enabled: 1 }));
                      }
                      setOidcIsError(!res.success);
                      if (!res.success) {
                        setOidcTestMsg(
                          `OIDC check failed: ${res.error || 'Unable to fetch .well-known/openid-configuration'}`
                        );
                      } else if (res.clientCheckStatus === 'skipped') {
                        setOidcTestMsg(
                          res.warning || `✓ OIDC Discovery verified (${res.issuer}) — enter your Client ID and re-test.`
                        );
                      } else if (res.clientCheckStatus === 'inconclusive') {
                        setOidcTestMsg(
                          `✓ OIDC Discovery verified (${res.issuer}) — Client ID check could not be confirmed automatically. Test a real SSO sign-in after saving.`
                        );
                      } else {
                        setOidcTestMsg(
                          `✓ OIDC Discovery & Client ID verified (${res.issuer}) — Authorization & Token endpoints ready.`
                        );
                      }
                    } catch (err: unknown) {
                      setOidcIsError(true);
                      setOidcTestMsg(`OIDC check failed: ${err instanceof Error ? err.message : 'Unable to reach OIDC issuer'}`);
                    } finally {
                      setTestingOidc(false);
                    }
                  }}
                >
                  <Globe size={13} /> {testingOidc ? 'Testing OIDC...' : 'Test OIDC Discovery'}
                </button>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr 1fr', gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label">OpenID Connect / Authentik Issuer URL</label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="https://auth.internal/application/o/vitrine/"
                    value={formData.oidc_issuer_url || ''}
                    onChange={(e) => {
                      const nextIssuer = e.target.value;
                      setFormData((prev) => ({
                        ...prev,
                        oidc_issuer_url: nextIssuer,
                        ...(!oidcManuallyToggled && nextIssuer.trim() && String(prev.oidc_client_id || '').trim()
                          ? { oidc_enabled: 1 }
                          : {})
                      }));
                    }}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">OIDC Client ID</label>
                  <input
                    type="text"
                    className="glass-input"
                    value={formData.oidc_client_id || ''}
                    onChange={(e) => {
                      const nextClientId = e.target.value;
                      setFormData((prev) => ({
                        ...prev,
                        oidc_client_id: nextClientId,
                        ...(!oidcManuallyToggled && nextClientId.trim() && String(prev.oidc_issuer_url || '').trim()
                          ? { oidc_enabled: 1 }
                          : {})
                      }));
                    }}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">OIDC Client Secret (Vaulted)</label>
                  <input
                    type="password"
                    className="glass-input"
                    placeholder="Optional for public PKCE"
                    value={formData.oidc_client_secret || ''}
                    onChange={(e) => setFormData({ ...formData, oidc_client_secret: e.target.value })}
                  />
                </div>
              </div>

              <div className="form-group" style={{ marginBottom: 0 }}>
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
                    {copiedOidcCallback ? <Check size={14} style={{ color: 'var(--accent-success)' }} /> : <Copy size={14} />}
                    <span>{copiedOidcCallback ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <span style={{ display: 'block', marginTop: '0.3rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                  Register this exact URL in your identity provider (e.g. Authentik Strict Redirect URI). Scopes: openid profile email · PKCE S256 · IdP must return email_verified=true.
                </span>
              </div>

              {oidcTestMsg && (
                <div
                  style={{
                    padding: '0.6rem 0.9rem',
                    borderRadius: '8px',
                    background: oidcIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                    border: `1px solid ${oidcIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                    color: oidcIsError ? 'var(--accent-danger)' : 'var(--accent-success)',
                    fontSize: '0.78rem'
                  }}
                >
                  {oidcTestMsg}
                </div>
              )}

              {/* Disaster Recovery Backup Encryption Key Reminder & Escrow */}
              <div
                style={{
                  background: 'rgba(245, 158, 11, 0.1)',
                  border: '1px solid rgba(245, 158, 11, 0.42)',
                  borderRadius: '8px',
                  padding: '0.95rem 1.05rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.65rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.82rem', fontWeight: 700, color: 'var(--accent-warning)' }}>
                    <AlertTriangle size={16} />
                    <span>IMPORTANT: Escrow Your Backup Encryption Passphrase Offline</span>
                  </div>
                  <div style={{ display: 'flex', gap: '0.45rem' }}>
                    <button
                      type="button"
                      id="oobe-reveal-backup-key-btn"
                      className="btn-glass"
                      style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem', borderColor: 'rgba(245, 158, 11, 0.45)', color: 'var(--accent-warning)' }}
                      disabled={revealingBackupKey}
                      onClick={handleRevealWizardBackupKey}
                    >
                      <KeyRound size={13} />{' '}
                      {revealingBackupKey ? 'Revealing Key...' : 'Reveal Auto-Generated Recovery Key (MFA)'}
                    </button>
                  </div>
                </div>
                <div style={{ fontSize: '0.77rem', color: 'var(--text-muted)', lineHeight: 1.45 }}>
                  All server backup archives are end-to-end encrypted. Save your recovery passphrase in a secure password manager now — or set a custom passphrase below — so you can restore backups on a replacement server if this host is ever lost.
                </div>

                {backupKeyError && (
                  <div
                    id="oobe-backup-key-error"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      padding: '0.55rem 0.75rem',
                      borderRadius: '6px',
                      background: 'rgba(239, 68, 68, 0.14)',
                      border: '1px solid rgba(239, 68, 68, 0.35)',
                      color: 'var(--accent-danger)',
                      fontSize: '0.76rem'
                    }}
                  >
                    <AlertCircle size={14} style={{ flexShrink: 0 }} />
                    <span>{backupKeyError}</span>
                  </div>
                )}

                {backupKeyAckNotice && (
                  <div
                    id="oobe-backup-key-ack-notice"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      padding: '0.55rem 0.75rem',
                      borderRadius: '6px',
                      background: 'rgba(16, 185, 129, 0.12)',
                      border: '1px solid rgba(16, 185, 129, 0.35)',
                      color: 'var(--accent-success)',
                      fontSize: '0.76rem'
                    }}
                  >
                    <CheckCircle2 size={14} style={{ flexShrink: 0 }} />
                    <span>{backupKeyAckNotice}</span>
                  </div>
                )}

                {revealedWizardBackupKey && (
                  <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center', flexWrap: 'wrap' }}>
                    <input
                      type="text"
                      readOnly
                      className="glass-input"
                      style={{ flex: 1, fontFamily: 'var(--font-mono)', fontSize: '0.78rem', fontWeight: 700, color: 'var(--primary)' }}
                      value={revealedWizardBackupKey}
                    />
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.74rem', padding: '0.35rem 0.65rem' }}
                      onClick={async () => {
                        const ok = await copyToClipboard(revealedWizardBackupKey);
                        if (ok) {
                          setCopiedWizardBackupKey(true);
                          if (backupCopyTimerRef.current !== null) clearTimeout(backupCopyTimerRef.current);
                          backupCopyTimerRef.current = window.setTimeout(() => setCopiedWizardBackupKey(false), 2000);
                        }
                      }}
                    >
                      {copiedWizardBackupKey ? <Check size={13} style={{ color: 'var(--accent-success)' }} /> : <Copy size={13} />}
                      <span>{copiedWizardBackupKey ? 'Copied' : 'Copy'}</span>
                    </button>
                    <button
                      type="button"
                      className="btn-glass btn-primary"
                      style={{ fontSize: '0.74rem', padding: '0.35rem 0.7rem' }}
                      onClick={() => handleDownloadWizardBackupKit(revealedWizardBackupKey)}
                    >
                      <Download size={13} /> Download .txt Kit
                    </button>
                  </div>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: '0.65rem', alignItems: 'end' }}>
                  <div className="form-group" style={{ margin: 0 }}>
                    <label className="form-label" style={{ fontSize: '0.72rem' }}>
                      Or Customize Backup Archive Passphrase (Optional)
                    </label>
                    <input
                      type="password"
                      className="glass-input"
                      style={{ fontSize: '0.78rem' }}
                      placeholder="Leave unchanged to keep auto-generated high-entropy passphrase"
                      value={formData.backup_encryption_passphrase || ''}
                      onChange={(e) =>
                        setFormData({
                          ...formData,
                          backup_encryption_passphrase: e.target.value,
                          backup_key_acknowledged: 1
                        })
                      }
                    />
                  </div>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ fontSize: '0.74rem', padding: '0.45rem 0.75rem' }}
                    disabled={acknowledgingBackupKey}
                    onClick={async () => {
                      if (acknowledgingBackupKey) return;
                      setAcknowledgingBackupKey(true);
                      setBackupKeyError(null);
                      try {
                        const res = await acknowledgeBackupRecoveryKey();
                        if (res.success) {
                          setFormData((prev) => ({ ...prev, backup_key_acknowledged: 1 }));
                          setBackupKeyAckNotice('✓ Backup recovery key marked as escrowed offline.');
                        } else {
                          setBackupKeyError(res.error || 'Failed to mark backup recovery key as escrowed.');
                        }
                      } catch (err: unknown) {
                        setBackupKeyError(
                          err instanceof Error ? err.message : 'Unable to reach Vitrine server while acknowledging backup key.'
                        );
                      } finally {
                        setAcknowledgingBackupKey(false);
                      }
                    }}
                  >
                    <CheckCircle2 size={13} />{' '}
                    {acknowledgingBackupKey ? 'Saving...' : 'Mark Key Escrowed'}
                  </button>
                </div>
              </div>

              <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ fontSize: '0.82rem', fontWeight: 700, color: 'var(--primary)' }}>
                  SYSTEM BACKUP SCHEDULE
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1rem' }}>
                  <div className="form-group">
                    <label className="form-label">Automated Backup Frequency</label>
                    <select
                      className="glass-select"
                      value={formData.backup_schedule_frequency || 'daily'}
                      onChange={(e) =>
                        setFormData({
                          ...formData,
                          backup_schedule_frequency: e.target.value as 'hourly' | 'daily' | 'weekly'
                        })
                      }
                    >
                      <option value="hourly">Hourly</option>
                      <option value="daily">Daily (03:00 AM Recommended)</option>
                      <option value="weekly">Weekly</option>
                    </select>
                  </div>

                  <div className="form-group">
                    <label className="form-label">Backups to Retain</label>
                    <input
                      type="number"
                      className="glass-input"
                      value={formData.backup_retention_count || 14}
                      onChange={(e) => setFormData({ ...formData, backup_retention_count: parseInt(e.target.value, 10) })}
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label">Max Local Backup Storage (MB)</label>
                    <input
                      type="number"
                      className="glass-input"
                      value={formData.backup_max_storage_mb || 2048}
                      onChange={(e) => setFormData({ ...formData, backup_max_storage_mb: parseInt(e.target.value, 10) })}
                    />
                  </div>
                </div>

                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.82rem', cursor: 'pointer', color: 'var(--accent-success)', fontWeight: 600 }}>
                  <input
                    type="checkbox"
                    checked={createInitialBackup}
                    onChange={(e) => setCreateInitialBackup(e.target.checked)}
                  />
                  <span>Create an initial full system backup (database, vault, and branding) after finishing setup</span>
                </label>
              </div>
            </div>
          )}

          {saveError && (
            <div
              style={{
                marginTop: '1rem',
                display: 'flex',
                alignItems: 'center',
                gap: '0.55rem',
                padding: '0.75rem 1rem',
                borderRadius: '8px',
                background: 'rgba(239, 68, 68, 0.14)',
                border: '1px solid rgba(239, 68, 68, 0.35)',
                color: 'var(--accent-danger)',
                fontSize: '0.82rem'
              }}
            >
              <AlertCircle size={16} style={{ flexShrink: 0 }} />
              <span>{saveError}</span>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="modal-footer" style={{ display: 'flex', justifyContent: 'space-between' }}>
          <div>
            {step > 1 && (
              <button type="button" className="btn-glass" onClick={() => setStep(step - 1)}>
                Previous Step
              </button>
            )}
          </div>

          <div style={{ display: 'flex', gap: '0.65rem' }}>
            <button type="button" className="btn-glass" onClick={() => setGuideOpenForStep(step)}>
              <HelpCircle size={15} /> Need Help with Step {step}?
            </button>

            {step < 5 ? (
              <button type="button" className="btn-glass btn-primary" onClick={() => setStep(step + 1)}>
                Continue to Step {step + 1}
              </button>
            ) : (
              <button
                type="button"
                className="btn-glass btn-primary"
                onClick={handleSave}
                disabled={saving}
                id="save-wizard-btn"
              >
                <CheckCircle2 size={16} /> Complete Guided Setup &amp; Save Configuration
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Hand-Held Step-by-Step Guide Popup Modal */}
      {guideOpenForStep !== null && STEP_GUIDES[guideOpenForStep] && (
        <div
          className="modal-backdrop"
          style={{ zIndex: 1200 }}
          onClick={() => setGuideOpenForStep(null)}
        >
          <div
            className="glass-modal glass-modal-md"
            role="dialog"
            aria-modal="true"
            aria-label={STEP_GUIDES[guideOpenForStep].title}
            style={{ maxWidth: '680px' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div className="modal-title">
                <HelpCircle size={20} style={{ color: 'var(--primary)' }} />
                <span>{STEP_GUIDES[guideOpenForStep].title}</span>
              </div>
              <button type="button" className="btn-glass btn-icon" onClick={() => setGuideOpenForStep(null)} aria-label="Close step guide">
                <X size={18} />
              </button>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ fontSize: '0.84rem', color: 'var(--primary)', fontWeight: 600 }}>
                {STEP_GUIDES[guideOpenForStep].subtitle}
              </div>
              <ul style={{ margin: 0, paddingLeft: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.55rem', fontSize: '0.82rem', lineHeight: 1.5 }}>
                {STEP_GUIDES[guideOpenForStep].bullets.map((b, i) => (
                  <li key={i}>{b}</li>
                ))}
              </ul>
              <div>
                <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--text-dim)', marginBottom: '0.35rem' }}>
                  REFERENCE COMMANDS &amp; CONFIGURATION
                </div>
                <pre
                  style={{
                    background: 'var(--surface-code-bg)',
                    border: '1px solid var(--glass-border)',
                    borderRadius: '8px',
                    padding: '0.85rem',
                    fontSize: '0.75rem',
                    fontFamily: 'var(--font-mono)',
                    overflowX: 'auto',
                    margin: 0
                  }}
                >
                  {STEP_GUIDES[guideOpenForStep].codeSnippet}
                </pre>
              </div>
            </div>
            <div className="modal-footer">
              <button className="btn-glass btn-primary" onClick={() => setGuideOpenForStep(null)}>
                Got It — Back to Wizard
              </button>
            </div>
          </div>
        </div>
      )}

      <MfaChallengeModal
        isOpen={showWizardBackupKeyMfa}
        onClose={() => setShowWizardBackupKeyMfa(false)}
        onSuccess={() => {
          setShowWizardBackupKeyMfa(false);
          handleRevealWizardBackupKey();
        }}
        title="Verify Identity: Reveal Backup Recovery Key"
        description="Enter your 6-digit authenticator code or recovery code to view and download the Backup Encryption Passphrase."
        secretType="backup_recovery_key"
      />

      <MfaChallengeModal
        isOpen={showSaveMfa}
        onClose={() => {
          setShowSaveMfa(false);
          setPendingMfaAction('save');
        }}
        onSuccess={() => {
          const action = pendingMfaAction;
          setShowSaveMfa(false);
          setPendingMfaAction('save');
          if (action === 'live_sign') {
            handleWizardLiveTestSign();
          } else {
            handleSave();
          }
        }}
        title={
          pendingMfaAction === 'live_sign'
            ? 'Verify Identity: Save & Run Live Code-Signing Probe'
            : 'Verify Identity: Complete Guided Setup'
        }
        description="Enter your 6-digit authenticator code or recovery code to authorize this configuration update."
        secretType="system_settings"
      />

      <IconCropModal
        isOpen={Boolean(cropLogoFile)}
        file={cropLogoFile}
        title="Crop Brand & Agent Tray Icon"
        onCancel={() => setCropLogoFile(null)}
        onConfirm={handleWizardLogoCropped}
      />
    </div>
  );
};
