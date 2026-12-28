import React, { useEffect, useRef, useState } from 'react';
import { Lock, RefreshCw, Copy, Check, BookOpen, AlertTriangle, CheckCircle2 } from 'lucide-react';
import { extractProxyTlsPin } from '../services/api.js';
import { copyToClipboard } from '../utils/clipboard.js';

interface TlsCertPinningSectionProps {
  enabled: boolean;
  primaryPin: string;
  backupPin: string;
  tlsMode?: string;
  targetHint?: string;
  onChange: (patch: {
    tls_cert_pin_enabled?: number | boolean;
    tls_cert_pin_sha256?: string;
    tls_cert_pin_backup_sha256?: string;
  }) => void;
}

const PIN_FORMAT_RE = /^(?:sha256\/\/)?[A-Za-z0-9+/]{43}=$/;

function getOpenSslCommands(targetHint?: string): { liveCmd: string; fileCmd: string } {
  const cleanHost = String(targetHint || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0] || 'rmm.yourdomain.com';
  const shQuote = (v: string) => `'${v.replace(/'/g, `'\\''`)}'`;
  const hostWithPort = cleanHost.includes(':') ? cleanHost : `${cleanHost}:443`;
  const sniHost = cleanHost.split(':')[0] || 'rmm.yourdomain.com';
  return {
    liveCmd:
      `openssl s_client -servername ${shQuote(sniHost)} -connect ${shQuote(hostWithPort)} </dev/null 2>/dev/null ` +
      `| openssl x509 -pubkey -noout | openssl pkey -pubin -outform der ` +
      `| openssl dgst -sha256 -binary | openssl enc -base64 | awk '{print "sha256//"$0}'`,
    fileCmd:
      `openssl x509 -in /path/to/fullchain.pem -pubkey -noout | openssl pkey -pubin -outform der ` +
      `| openssl dgst -sha256 -binary | openssl enc -base64 | awk '{print "sha256//"$0}'`
  };
}

export const TlsCertPinningSection: React.FC<TlsCertPinningSectionProps> = ({
  enabled,
  primaryPin,
  backupPin,
  tlsMode,
  targetHint,
  onChange
}) => {
  const [detecting, setDetecting] = useState(false);
  const [detectError, setDetectError] = useState<string | null>(null);
  const [detectedInfo, setDetectedInfo] = useState<{
    pin: string;
    subject: string;
    issuer: string;
    validTo: string;
    daysRemaining: number | null;
    authorized: boolean;
    host: string;
    port: number;
  } | null>(null);
  const [guideOpen, setGuideOpen] = useState(false);
  const [copiedKey, setCopiedKey] = useState<'live' | 'file' | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async (kind: 'live' | 'file', text: string) => {
    const ok = await copyToClipboard(text);
    if (!ok) return;
    setCopiedKey(kind);
    if (timerRef.current !== null) clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleDetectPin = async () => {
    setDetecting(true);
    setDetectError(null);
    setDetectedInfo(null);
    try {
      const target = String(targetHint || '').trim() || window.location.host;
      const res = await extractProxyTlsPin(target);
      if (!res.success || !res.pin) {
        setDetectError(res.error || 'Could not extract TLS public key pin from the target host.');
        return;
      }
      setDetectedInfo({
        pin: res.pin,
        subject: res.subject || '',
        issuer: res.issuer || '',
        validTo: res.validTo || '',
        daysRemaining: res.daysRemaining ?? null,
        authorized: Boolean(res.authorized),
        host: res.host || target,
        port: res.port || 443
      });
      onChange({ tls_cert_pin_sha256: res.pin });
    } catch (err: unknown) {
      setDetectError(err instanceof Error ? err.message : 'TLS pin auto-detection failed.');
    } finally {
      setDetecting(false);
    }
  };

  const trimmedPrimary = primaryPin.trim();
  const trimmedBackup = backupPin.trim();
  const primaryInvalid = Boolean(trimmedPrimary) && !PIN_FORMAT_RE.test(trimmedPrimary);
  const backupInvalid = Boolean(trimmedBackup) && !PIN_FORMAT_RE.test(trimmedBackup);
  const { liveCmd, fileCmd } = getOpenSslCommands(targetHint);

  return (
    <div
      style={{
        marginTop: '0.85rem',
        padding: '0.9rem 1rem',
        borderRadius: '10px',
        background: 'rgba(15, 23, 42, 0.55)',
        border: '1px solid var(--glass-border)',
        display: 'flex',
        flexDirection: 'column',
        gap: '0.75rem'
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
          <Lock size={16} color="var(--primary)" />
          <div>
            <div style={{ fontSize: '0.88rem', fontWeight: 600 }}>
              Optional Installer &amp; One-Liner TLS Certificate Pinning (<code>--pinnedpubkey</code>)
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.12rem' }}>
              Embed your server&apos;s SPKI SHA-256 public-key pin into generated installers and <code>curl</code> deployment commands instead of trusting arbitrary TLS certificates.
            </div>
          </div>
        </div>

        <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem', fontWeight: 600 }}>
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => onChange({ tls_cert_pin_enabled: e.target.checked ? 1 : 0 })}
          />
          <span>Enable TLS Pinning</span>
        </label>
      </div>

      {tlsMode === 'self_signed' && !enabled && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            fontSize: '0.75rem',
            padding: '0.45rem 0.65rem',
            borderRadius: '7px',
            background: 'rgba(245, 158, 11, 0.12)',
            border: '1px solid rgba(245, 158, 11, 0.3)',
            color: '#fcd34d'
          }}
        >
          <AlertTriangle size={14} style={{ flexShrink: 0 }} />
          <span>
            <strong>Direct LAN / Self-Signed TLS</strong> is selected. Without pinning enabled, shell installers use <code>--insecure</code>. Enable pinning to require an exact certificate key match.
          </span>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
        <div className="form-group" style={{ marginBottom: 0 }}>
          <label className="form-label" style={{ fontSize: '0.76rem' }}>
            Primary SPKI SHA-256 Pin
          </label>
          <input
            type="text"
            className="glass-input"
            placeholder="sha256//AbCdEf...="
            value={primaryPin}
            onChange={(e) => onChange({ tls_cert_pin_sha256: e.target.value })}
            style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}
          />
          {primaryInvalid && (
            <div style={{ color: '#f87171', fontSize: '0.71rem', marginTop: '0.2rem' }}>
              Expected format: <code>sha256//&lt;44-character base64&gt;</code>
            </div>
          )}
        </div>

        <div className="form-group" style={{ marginBottom: 0 }}>
          <label className="form-label" style={{ fontSize: '0.76rem' }}>
            Backup / Next-Rotation Pin (Recommended)
          </label>
          <input
            type="text"
            className="glass-input"
            placeholder="Optional: sha256//BackupKey...="
            value={backupPin}
            onChange={(e) => onChange({ tls_cert_pin_backup_sha256: e.target.value })}
            style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}
          />
          {backupInvalid && (
            <div style={{ color: '#f87171', fontSize: '0.71rem', marginTop: '0.2rem' }}>
              Expected format: <code>sha256//&lt;44-character base64&gt;</code>
            </div>
          )}
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
        <button
          type="button"
          className="btn-glass"
          style={{ fontSize: '0.76rem', padding: '0.35rem 0.7rem' }}
          disabled={detecting}
          onClick={() => void handleDetectPin()}
        >
          <RefreshCw size={13} className={detecting ? 'animate-spin' : ''} />
          <span>{detecting ? 'Inspecting TLS Certificate...' : 'Auto-Detect Pin from Server'}</span>
        </button>

        <button
          type="button"
          className="btn-glass"
          style={{ fontSize: '0.76rem', padding: '0.35rem 0.7rem' }}
          onClick={() => setGuideOpen((v) => !v)}
        >
          <BookOpen size={13} />
          <span>{guideOpen ? 'Hide How-To & Rotation Guide' : 'How to Configure & Rotate Pins'}</span>
        </button>
      </div>

      {detectError && (
        <div
          style={{
            fontSize: '0.75rem',
            padding: '0.45rem 0.65rem',
            borderRadius: '7px',
            background: 'rgba(239, 68, 68, 0.12)',
            border: '1px solid rgba(239, 68, 68, 0.3)',
            color: '#fca5a5'
          }}
        >
          {detectError}
        </div>
      )}

      {detectedInfo && (
        <div
          style={{
            fontSize: '0.74rem',
            padding: '0.5rem 0.7rem',
            borderRadius: '7px',
            background: 'rgba(16, 185, 129, 0.12)',
            border: '1px solid rgba(16, 185, 129, 0.3)',
            color: '#a7f3d0',
            display: 'flex',
            alignItems: 'flex-start',
            gap: '0.45rem'
          }}
        >
          <CheckCircle2 size={14} style={{ marginTop: '0.1rem', flexShrink: 0 }} />
          <div>
            Detected from <code>{detectedInfo.host}:{detectedInfo.port}</code> ({detectedInfo.authorized ? 'CA-trusted' : 'Self-signed / untrusted CA'}):
            {' '}Subject <code>{detectedInfo.subject || 'N/A'}</code> • Expires {detectedInfo.validTo || 'N/A'}
            {detectedInfo.daysRemaining != null ? ` (${detectedInfo.daysRemaining}d remaining)` : ''}.
          </div>
        </div>
      )}

      {guideOpen && (
        <div
          style={{
            padding: '0.75rem 0.85rem',
            borderRadius: '8px',
            background: 'rgba(2, 6, 23, 0.7)',
            border: '1px solid rgba(148, 163, 184, 0.2)',
            fontSize: '0.76rem',
            lineHeight: 1.55,
            color: '#cbd5e1',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.6rem'
          }}
        >
          <div>
            <strong>How TLS Certificate Pinning Works:</strong> Vitrine computes an RFC 7469 <strong>SPKI SHA-256 hash</strong> of your reverse proxy or self-signed TLS public key and passes it to <code>curl --pinnedpubkey</code> inside generated deployment commands and Linux/macOS installers. If TLS certificates don&apos;t match the pinned public key, <code>curl</code> aborts immediately — even when <code>--insecure</code> is paired for a self-signed LAN cert.
          </div>

          <div>
            <strong>1. Extract from a Live HTTPS Server (via OpenSSL):</strong>
            <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center', marginTop: '0.25rem' }}>
              <code style={{ flex: 1, padding: '0.35rem 0.5rem', background: 'rgba(15,23,42,0.9)', borderRadius: '6px', overflowX: 'auto', whiteSpace: 'nowrap' }}>
                {liveCmd}
              </code>
              <button
                type="button"
                className="btn-glass"
                style={{ padding: '0.3rem 0.5rem' }}
                onClick={() => void handleCopy('live', liveCmd)}
                title="Copy live OpenSSL command"
              >
                {copiedKey === 'live' ? <Check size={13} color="#34d399" /> : <Copy size={13} />}
              </button>
            </div>
          </div>

          <div>
            <strong>2. Extract from a Local Certificate File (<code>fullchain.pem</code> / <code>.crt</code>):</strong>
            <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center', marginTop: '0.25rem' }}>
              <code style={{ flex: 1, padding: '0.35rem 0.5rem', background: 'rgba(15,23,42,0.9)', borderRadius: '6px', overflowX: 'auto', whiteSpace: 'nowrap' }}>
                {fileCmd}
              </code>
              <button
                type="button"
                className="btn-glass"
                style={{ padding: '0.3rem 0.5rem' }}
                onClick={() => void handleCopy('file', fileCmd)}
                title="Copy file OpenSSL command"
              >
                {copiedKey === 'file' ? <Check size={13} color="#34d399" /> : <Copy size={13} />}
              </button>
            </div>
          </div>

          <div>
            <strong>3. Safe Certificate Rotation Workflow (Zero Downtime):</strong>
            <ol style={{ margin: '0.25rem 0 0 0', paddingLeft: '1.25rem' }}>
              <li>Before renewing or swapping certificates, generate your next keypair/CSR (or extract its public key SPKI hash) and paste it into <strong>Backup / Next-Rotation Pin</strong>, then save settings. (Using Certbot <code>--reuse-key</code> keeps the SPKI hash identical across renewals.)</li>
              <li>Both pins (<code>primary;backup</code>) will now be accepted by newly generated installers and one-liners.</li>
              <li>Deploy the new certificate on your reverse proxy, then promote the new pin to <strong>Primary</strong> (and prepare a fresh backup pin for the next cycle).</li>
            </ol>
          </div>

          <div style={{ color: '#94a3b8' }}>
            <strong>Important:</strong> Only enable pinning after entering your exact reverse proxy or LAN TLS public key pin. When behind Cloudflare Universal SSL or frequent automated key rotation without <code>--reuse-key</code>, keep a Backup Pin configured or disable pinning so one-liner scripts do not fail after proxy cert renewal.
          </div>
        </div>
      )}
    </div>
  );
};
