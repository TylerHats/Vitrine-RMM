import React, { useState, useEffect, useRef } from 'react';
import {
  ShieldCheck,
  Download,
  Lock,
  Sparkles,
  Sun,
  Moon,
  Terminal,
  KeyRound,
  Copy,
  Check,
  Info,
  ShieldAlert
} from 'lucide-react';
import { createQuickSupportSession, fetchPublicPortalConfig } from '../services/api.js';
import { PublicPortalConfig, SigningStageReport } from '../types/index.js';
import { sanitizeSafeUrl, escapeShellSingleQuote } from '../utils/urlSafety.js';
import { copyToClipboard } from '../utils/clipboard.js';

function detectVisitorPlatform(): 'windows' | 'macos' | 'linux' | null {
  const nav = navigator as Navigator & { userAgentData?: { platform?: string } };
  const hint = String(nav.userAgentData?.platform || '').toLowerCase();
  const ua = String(navigator.userAgent || '').toLowerCase();
  if (/android|iphone|ipad|ipod|cros/.test(ua)) return null;
  if (hint.includes('windows') || ua.includes('windows nt')) return 'windows';
  if (hint.includes('mac') || ua.includes('macintosh') || ua.includes('mac os x')) return 'macos';
  if (hint.includes('linux') || /linux|x11/.test(ua)) return 'linux';
  return null;
}

export const QuickSupportPortalView: React.FC = () => {
  const [portalConfig, setPortalConfig] = useState<PublicPortalConfig | null>(null);
  const [themePref, setThemePref] = useState<'system' | 'dark' | 'light'>('system');
  const [effectiveTheme, setEffectiveTheme] = useState<'dark' | 'light'>('dark');

  const [clientName, setClientName] = useState('');
  const [sessionCodeInput, setSessionCodeInput] = useState('');
  // Detected desktop OS, or null when the browser doesn't clearly say (then all three are offered).
  const [detectedPlatform] = useState<'windows' | 'macos' | 'linux' | null>(() => detectVisitorPlatform());
  const [showAllPlatforms, setShowAllPlatforms] = useState(false);
  const [platform, setPlatform] = useState<'windows' | 'macos' | 'linux'>(() => detectVisitorPlatform() || 'windows');

  const [preparing, setPreparing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
    };
  }, []);
  const [sessionResult, setSessionResult] = useState<{
    sessionCode: string;
    downloadUrl: string;
    deployUrl?: string;
    tlsPinnedPubKey?: string;
    tlsAllowSelfSigned?: boolean;
    allSigned: boolean;
    stages: SigningStageReport[];
  } | null>(null);

  useEffect(() => {
    fetchPublicPortalConfig()
      .then((cfg) => {
        setPortalConfig(cfg);
        const preferredTheme = cfg?.quicksupport_theme_mode || cfg?.theme_mode;
        if (preferredTheme) setThemePref(preferredTheme);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: light)');
    const updateEffective = () => {
      if (themePref === 'system') {
        setEffectiveTheme(media.matches ? 'light' : 'dark');
      } else {
        setEffectiveTheme(themePref);
      }
    };
    updateEffective();
    media.addEventListener('change', updateEffective);
    return () => media.removeEventListener('change', updateEffective);
  }, [themePref]);

  const requireTechCode = Boolean(portalConfig?.quicksupport_require_tech_code);

  const handlePlatformChange = (nextPlatform: 'windows' | 'macos' | 'linux') => {
    setPlatform(nextPlatform);
    setSessionResult(null);
    setErrorMsg(null);
    setCopiedCmd(false);
  };

  const handleStartQuickSupport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (requireTechCode && !sessionCodeInput.trim()) {
      setErrorMsg('Enter the support code your technician gave you.');
      return;
    }
    setPreparing(true);
    setErrorMsg(null);
    setSessionResult(null);

    try {
      const enteredCode = sessionCodeInput.trim();
      const res = await createQuickSupportSession({
        client_name: clientName.trim() || 'On-Demand Remote Support Guest',
        platform,
        session_code: enteredCode || undefined
      });

      if (!res.success || !res.session) {
        setErrorMsg(res.error || 'Unable to generate QuickSupport launcher at this time.');
        return;
      }

      const appendSessionCode = (rawUrl?: string) => {
        if (!rawUrl || !enteredCode) return rawUrl || '';
        try {
          const parsed = new URL(rawUrl, window.location.origin);
          if (!parsed.searchParams.has('code') && !parsed.searchParams.has('session_code')) {
            parsed.searchParams.set('code', enteredCode);
          }
          return rawUrl.startsWith('/') ? `${parsed.pathname}${parsed.search}` : parsed.href;
        } catch {
          return rawUrl;
        }
      };

      setSessionResult({
        sessionCode: res.session.session_code,
        downloadUrl: appendSessionCode(res.downloadUrl),
        deployUrl: appendSessionCode(res.deployUrl || res.downloadUrl),
        tlsPinnedPubKey: res.tlsPinnedPubKey || portalConfig?.tlsPinnedPubKey || '',
        tlsAllowSelfSigned: Boolean(res.tlsAllowSelfSigned ?? portalConfig?.tlsAllowSelfSigned),
        allSigned: Boolean(res.signingPipeline?.allSigned),
        stages: res.signingPipeline?.stages || []
      });
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Network error generating QuickSupport launcher.');
    } finally {
      setPreparing(false);
    }
  };

  const isLight = effectiveTheme === 'light';
  const brandName = portalConfig?.quicksupport_brand_name || portalConfig?.brand_name || 'Vitrine RMM';
  const brandLogo =
    sanitizeSafeUrl(portalConfig?.quicksupport_icon_url) ||
    sanitizeSafeUrl(portalConfig?.brand_logo_url) ||
    '/branding/logo.png';
  const accent = isLight ? '#0284c7' : portalConfig?.primary_color || '#00f2fe';
  const isPortalDisabled = portalConfig !== null && portalConfig.quicksupport_enabled === false;
  const safeDownloadUrl = sanitizeSafeUrl(sessionResult?.downloadUrl);
  const safeDeployUrl = sanitizeSafeUrl(sessionResult?.deployUrl || sessionResult?.downloadUrl);
  const escapedDeployUrl = safeDeployUrl ? escapeShellSingleQuote(safeDeployUrl) : '';
  const activeTlsPin = sessionResult?.tlsPinnedPubKey || portalConfig?.tlsPinnedPubKey || '';
  const safeTlsPin = /^[A-Za-z0-9+/=;/:]+$/.test(activeTlsPin) && activeTlsPin.includes('sha256//') ? escapeShellSingleQuote(activeTlsPin) : '';
  const pinSelfSigned = Boolean(sessionResult?.tlsAllowSelfSigned ?? portalConfig?.tlsAllowSelfSigned);
  const unixOneLiner = escapedDeployUrl
    ? safeTlsPin && /^https:\/\//i.test(safeDeployUrl || '')
      ? `curl -fsSL ${pinSelfSigned ? '-k ' : ''}--pinnedpubkey '${safeTlsPin}' '${escapedDeployUrl}' | bash`
      : `(command -v curl >/dev/null 2>&1 && curl -fsSL '${escapedDeployUrl}' || wget -qO- '${escapedDeployUrl}') | bash`
    : '';

  return (
    <div
      data-theme={effectiveTheme}
      style={{
        minHeight: '100vh',
        background: isLight
          ? 'radial-gradient(circle at 20% 20%, #e0f2fe 0%, #f8fafc 55%, #f1f5f9 100%)'
          : 'radial-gradient(circle at 20% 20%, rgba(0, 242, 254, 0.12) 0%, #020617 55%, #090d16 100%)',
        color: isLight ? '#0f172a' : '#f8fafc',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '2rem 1.25rem',
        fontFamily: 'var(--font-sans, Inter, system-ui, sans-serif)'
      }}
    >
      {/* Top Bar */}
      <div
        style={{
          width: '100%',
          maxWidth: '720px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '1.5rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <img
            src={brandLogo}
            alt={brandName}
            style={{ width: '40px', height: '40px', borderRadius: '10px', objectFit: 'contain' }}
          />
          <div>
            <div style={{ fontWeight: 700, fontSize: '1.1rem' }}>{brandName} — QuickSupport Portal</div>
            <div style={{ fontSize: '0.75rem', opacity: 0.7 }}>
              On-Demand Temporary Remote Assistance (No Administrator Rights Required)
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <button
            type="button"
            className="btn-glass"
            onClick={() =>
              setThemePref((prev) => (prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'))
            }
            style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.35rem' }}
            title="Cycle System / Light / Dark Mode"
          >
            {effectiveTheme === 'light' ? <Sun size={14} /> : <Moon size={14} />}
            <span>Theme: {themePref.toUpperCase()}</span>
          </button>
        </div>
      </div>

      {/* Main Card */}
      <div
        className="glass-card"
        style={{
          width: '100%',
          maxWidth: '720px',
          padding: '2rem',
          borderRadius: '16px',
          background: isLight ? 'rgba(255, 255, 255, 0.88)' : 'rgba(15, 23, 42, 0.82)',
          border: isLight ? '1px solid rgba(15, 23, 42, 0.12)' : '1px solid rgba(255, 255, 255, 0.12)',
          boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.35)'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.5rem' }}>
          <Sparkles size={20} color={accent} />
          <h1 style={{ fontSize: '1.4rem', fontWeight: 700, margin: 0 }}>
            {isPortalDisabled ? 'QuickSupport Portal Currently Disabled' : 'Start a Temporary Support Session'}
          </h1>
        </div>
        {isPortalDisabled ? (
          <div
            style={{
              marginTop: '1rem',
              padding: '1.25rem',
              borderRadius: '12px',
              background: 'rgba(245, 158, 11, 0.12)',
              border: '1px solid rgba(245, 158, 11, 0.35)',
              fontSize: '0.88rem',
              lineHeight: 1.55
            }}
          >
            Public on-demand QuickSupport launcher downloads have been disabled by your organization&apos;s administrator. Please contact your support technician directly for an authorized session invite link.
          </div>
        ) : (
        <>
        <p style={{ fontSize: '0.85rem', opacity: 0.78, marginBottom: '1.5rem', lineHeight: 1.5 }}>
          Connect with an authorized support technician in seconds. This launcher runs in temporary user mode
          without requiring local administrator permissions.
        </p>

        <form onSubmit={handleStartQuickSupport} style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
            <div>
              <label className="form-label">Your Name or Organization</label>
              <input
                type="text"
                className="glass-input"
                placeholder="e.g. Jane Doe — Finance Dept"
                value={clientName}
                onChange={(e) => setClientName(e.target.value)}
              />
            </div>

            <div>
              <label className="form-label">
                {requireTechCode ? 'Support Code from Your Technician' : 'Support Code (Optional)'}
              </label>
              <input
                type="text"
                className="glass-input"
                placeholder={requireTechCode ? 'Enter code (e.g. 123-456-789)' : 'Optional (e.g. 123-456-789)'}
                required={requireTechCode}
                value={sessionCodeInput}
                onChange={(e) => setSessionCodeInput(e.target.value)}
              />
            </div>
          </div>

          <div>
            <label className="form-label">
              {detectedPlatform && !showAllPlatforms ? 'Your Computer' : 'Choose Your Computer'}
            </label>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: detectedPlatform && !showAllPlatforms ? '1fr' : 'repeat(3, 1fr)',
                gap: '0.75rem'
              }}
            >
              {(
                [
                  { id: 'windows', label: 'Windows 10 / 11', sub: 'Windows App (.exe)' },
                  { id: 'macos', label: 'macOS', sub: 'macOS Quick Support (.sh)' },
                  { id: 'linux', label: 'Linux', sub: 'Linux Support Client (.sh)' }
                ] as const
              )
                .filter((p) => showAllPlatforms || !detectedPlatform || p.id === detectedPlatform)
                .map((p) => (
                <div
                  key={p.id}
                  onClick={() => handlePlatformChange(p.id)}
                  style={{
                    padding: '0.85rem',
                    borderRadius: '10px',
                    cursor: 'pointer',
                    textAlign: 'center',
                    border: `2px solid ${platform === p.id ? accent : 'rgba(148, 163, 184, 0.25)'}`,
                    background: platform === p.id ? 'rgba(0, 242, 254, 0.1)' : 'transparent'
                  }}
                >
                  <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>{p.label}</div>
                  <div style={{ fontSize: '0.72rem', opacity: 0.7, marginTop: '0.2rem' }}>{p.sub}</div>
                </div>
              ))}
            </div>
            {detectedPlatform && !showAllPlatforms && (
              <button
                type="button"
                onClick={() => setShowAllPlatforms(true)}
                style={{
                  marginTop: '0.5rem',
                  background: 'none',
                  border: 'none',
                  padding: 0,
                  color: accent,
                  fontSize: '0.78rem',
                  cursor: 'pointer'
                }}
              >
                Using a different computer? Show all downloads
              </button>
            )}
          </div>

          {errorMsg && (
            <div
              style={{
                padding: '0.85rem 1rem',
                borderRadius: '10px',
                background: 'rgba(239, 68, 68, 0.14)',
                border: '1px solid rgba(239, 68, 68, 0.35)',
                color: isLight ? '#b91c1c' : '#fca5a5',
                fontSize: '0.82rem'
              }}
            >
              {errorMsg}
            </div>
          )}

          {/* Package Status */}
          {(preparing || sessionResult) && (
            <div
              style={{
                padding: '0.9rem 1.15rem',
                borderRadius: '10px',
                background: isLight ? 'rgba(15, 23, 42, 0.04)' : 'rgba(0, 0, 0, 0.35)',
                border: `1px solid ${
                  preparing
                    ? 'rgba(56, 189, 248, 0.28)'
                    : sessionResult?.allSigned
                      ? 'rgba(16, 185, 129, 0.32)'
                      : 'rgba(245, 158, 11, 0.32)'
                }`,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.65rem'
              }}
            >
              <span
                style={{
                  fontSize: '0.82rem',
                  fontWeight: 600,
                  color: preparing
                    ? accent
                    : sessionResult?.allSigned
                      ? isLight ? '#047857' : '#34d399'
                      : isLight ? '#b45309' : '#fbbf24',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.45rem'
                }}
              >
                <ShieldCheck size={16} />
                {preparing
                  ? 'Preparing your support download...'
                  : sessionResult?.allSigned
                    ? 'Verified Support Package Ready'
                    : 'Support Download Ready'}
              </span>
              {sessionResult && !preparing && (
                <span style={{ fontSize: '0.74rem', opacity: 0.78 }}>
                  {sessionResult.allSigned ? 'Digitally Signed' : 'Temporary One-Time Session'}
                </span>
              )}
            </div>
          )}

          {!sessionResult ? (
            <button
              type="submit"
              className="btn-glass btn-primary"
              disabled={preparing || (requireTechCode && !sessionCodeInput.trim())}
              style={{ padding: '0.9rem 1.5rem', fontSize: '0.95rem', fontWeight: 700, justifyContent: 'center' }}
            >
              <Download size={18} />
              <span>
                {preparing ? 'Preparing Support Download...' : `Download Quick Support (${platform === 'windows' ? 'Windows .exe' : platform === 'macos' ? 'macOS .sh' : 'Linux .sh'})`}
              </span>
            </button>
          ) : (
            <div
              style={{
                padding: '1.25rem',
                borderRadius: '12px',
                background: 'rgba(16, 185, 129, 0.12)',
                border: '1px solid rgba(16, 185, 129, 0.35)',
                display: 'flex',
                flexDirection: 'column',
                gap: '1rem'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
                <div>
                  <div style={{ fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.06em', color: isLight ? '#047857' : '#34d399', fontWeight: 700 }}>
                    Active Support Session Code
                  </div>
                  <div style={{ fontSize: '2rem', fontWeight: 800, fontFamily: 'var(--font-mono)', letterSpacing: '0.08em' }}>
                    {sessionResult.sessionCode}
                  </div>
                  <div style={{ fontSize: '0.78rem', opacity: 0.8 }}>
                    Provide this code to your technician. If administrative tasks are needed later, your technician can remotely elevate this session.
                  </div>
                </div>

                {safeDownloadUrl && (
                  <a
                    href={safeDownloadUrl}
                    download
                    className="btn-glass btn-primary"
                    style={{ textDecoration: 'none', padding: '0.85rem 1.4rem', fontWeight: 700 }}
                  >
                    <Download size={16} /> Download Quick Support ({platform === 'windows' ? '.exe' : '.sh'})
                  </a>
                )}
              </div>

              {platform !== 'windows' && (
                <div
                  style={{
                    marginTop: '0.35rem',
                    paddingTop: '0.85rem',
                    borderTop: '1px solid rgba(16, 185, 129, 0.25)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.55rem'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', fontWeight: 700, color: isLight ? '#047857' : '#34d399' }}>
                    <Terminal size={14} />
                    <span>
                      {platform === 'macos'
                        ? 'Recommended: Copy & Paste in Terminal (Fastest — avoids macOS Gatekeeper popups)'
                        : 'Recommended: One-Line Terminal Launch'}
                    </span>
                  </div>
                  {unixOneLiner && (
                    <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center' }}>
                      <input
                        type="text"
                        className="glass-input"
                        readOnly
                        value={unixOneLiner}
                        style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', flex: 1 }}
                      />
                      <button
                        type="button"
                        className="btn-glass"
                        onClick={async () => {
                          await copyToClipboard(unixOneLiner);
                          setCopiedCmd(true);
                          if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
                          copyTimerRef.current = setTimeout(() => {
                            if (mountedRef.current) setCopiedCmd(false);
                          }, 2000);
                        }}
                        style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', whiteSpace: 'nowrap', fontSize: '0.76rem', fontWeight: 600 }}
                        title="Copy terminal command"
                      >
                        {copiedCmd ? (
                          <>
                            <Check size={14} color={isLight ? '#047857' : '#34d399'} />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy size={14} />
                            <span>Copy Command</span>
                          </>
                        )}
                      </button>
                    </div>
                  )}
                </div>
              )}

              {/* OS-Specific Step-by-Step How-To Guide */}
              {(() => {
                const kbdStyle: React.CSSProperties = {
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.74rem',
                  padding: '0.1rem 0.4rem',
                  borderRadius: '5px',
                  background: isLight ? 'rgba(15, 23, 42, 0.08)' : 'rgba(255, 255, 255, 0.1)',
                  border: isLight ? '1px solid rgba(15, 23, 42, 0.16)' : '1px solid rgba(255, 255, 255, 0.18)',
                  fontWeight: 600
                };
                const titleColor = isLight ? '#0f172a' : '#f1f5f9';
                const cardBg = isLight ? 'rgba(255, 255, 255, 0.72)' : 'rgba(15, 23, 42, 0.55)';
                const cardBorder = isLight ? '1px solid rgba(15, 23, 42, 0.12)' : '1px solid rgba(148, 163, 184, 0.22)';
                const warnBg = isLight ? 'rgba(245, 158, 11, 0.12)' : 'rgba(245, 158, 11, 0.14)';
                const warnBorder = '1px solid rgba(245, 158, 11, 0.35)';
                const warnColor = isLight ? '#92400e' : '#fcd34d';

                type GuideStep = { key: string; warning?: boolean; content: React.ReactNode };
                let guideTitle: string;
                let steps: GuideStep[];

                if (platform === 'windows') {
                  guideTitle = 'How to Connect (Windows)';
                  steps = [
                    {
                      key: 'win-dl',
                      content: (
                        <>
                          Click <strong>Download Quick Support (.exe)</strong> above, then open the downloaded file from your browser&apos;s Downloads bar or your <strong>Downloads</strong> folder.
                        </>
                      )
                    },
                    ...(!sessionResult.allSigned
                      ? [
                          {
                            key: 'win-smartscreen',
                            warning: true,
                            content: (
                              <>
                                <strong>If your browser or Windows shows a warning:</strong> In Edge or Chrome, click <strong>Keep</strong> (or <strong>... -&gt; Keep -&gt; Keep anyway</strong>). If Windows SmartScreen appears, click <strong>More info</strong> -&gt; <strong>Run anyway</strong>.
                              </>
                            )
                          }
                        ]
                      : []),
                    {
                      key: 'win-bar',
                      content: (
                        <>
                          A small <strong>{brandName}</strong> support toolbar will appear at the top of your screen — no administrator password is needed.
                        </>
                      )
                    },
                    {
                      key: 'win-consent',
                      content: (
                        <>
                          When your technician requests control, click <strong>Allow</strong> on the prompt. Click <strong>End session</strong> on the toolbar anytime to disconnect and remove all temporary files.
                        </>
                      )
                    }
                  ];
                } else if (platform === 'macos') {
                  guideTitle = 'How to Connect (macOS)';
                  steps = [
                    {
                      key: 'mac-term',
                      content: (
                        <>
                          <strong>Open Terminal:</strong> Press <kbd style={kbdStyle}>⌘ Command</kbd> + <kbd style={kbdStyle}>Space</kbd>, type <code style={kbdStyle}>Terminal</code>, and press <kbd style={kbdStyle}>Return</kbd>.
                        </>
                      )
                    },
                    {
                      key: 'mac-run',
                      content: (
                        <>
                          <strong>Start the session:</strong> Click <strong>Copy Command</strong> above, paste it into Terminal (<kbd style={kbdStyle}>⌘</kbd> + <kbd style={kbdStyle}>V</kbd>), and press <kbd style={kbdStyle}>Return</kbd>.{' '}
                          <span style={{ opacity: 0.8 }}>
                            (Or if you downloaded the <code style={kbdStyle}>.sh</code> file instead, run <code style={kbdStyle}>bash ~/Downloads/vitrine-quicksupport*.sh</code> in Terminal.)
                          </span>
                        </>
                      )
                    },
                    {
                      key: 'mac-tcc',
                      content: (
                        <>
                          <strong>Allow Screen Sharing &amp; Control (macOS Privacy Settings):</strong> If macOS prompts for permissions — or if your technician cannot see or control your screen — open <strong>System Settings -&gt; Privacy &amp; Security</strong> and enable <strong>Screen Recording</strong> and <strong>Accessibility</strong> for <strong>Terminal</strong> (and <strong>VitrineHelper</strong> if listed).
                        </>
                      )
                    },
                    {
                      key: 'mac-gatekeeper',
                      warning: true,
                      content: (
                        <>
                          <strong>If macOS shows a security warning (Gatekeeper):</strong> Open <strong>System Settings -&gt; Privacy &amp; Security</strong>, scroll down, click <strong>Open Anyway</strong>, and confirm.
                        </>
                      )
                    },
                    {
                      key: 'mac-finish',
                      content: (
                        <>
                          <strong>Approve &amp; finish:</strong> Click <strong>Allow</strong> when your technician requests control. Close the support window (or press <kbd style={kbdStyle}>Ctrl</kbd> + <kbd style={kbdStyle}>C</kbd> in Terminal) when finished — nothing is installed permanently.
                        </>
                      )
                    }
                  ];
                } else {
                  guideTitle = 'How to Connect (Linux)';
                  steps = [
                    {
                      key: 'lin-term',
                      content: (
                        <>
                          <strong>Open a Terminal:</strong> Press <kbd style={kbdStyle}>Ctrl</kbd> + <kbd style={kbdStyle}>Alt</kbd> + <kbd style={kbdStyle}>T</kbd> (or open <strong>Terminal</strong> from your application menu).
                        </>
                      )
                    },
                    {
                      key: 'lin-run',
                      content: (
                        <>
                          <strong>Start the session:</strong> Click <strong>Copy Command</strong> above, paste it into Terminal, and press <kbd style={kbdStyle}>Enter</kbd>.{' '}
                          <span style={{ opacity: 0.8 }}>
                            (Or if you downloaded the <code style={kbdStyle}>.sh</code> file, run <code style={kbdStyle}>bash ~/Downloads/vitrine-quicksupport*.sh</code>.)
                          </span>
                        </>
                      )
                    },
                    {
                      key: 'lin-finish',
                      content: (
                        <>
                          <strong>Approve &amp; finish:</strong> Click <strong>Allow</strong> on the on-screen confirmation prompt when your technician connects. Close the support window (or press <kbd style={kbdStyle}>Ctrl</kbd> + <kbd style={kbdStyle}>C</kbd> in Terminal) when finished — nothing is installed permanently.
                        </>
                      )
                    }
                  ];
                }

                return (
                  <div
                    style={{
                      padding: '0.95rem 1rem',
                      borderRadius: '10px',
                      background: cardBg,
                      border: cardBorder,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.6rem'
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.45rem',
                        fontSize: '0.82rem',
                        fontWeight: 700,
                        color: titleColor
                      }}
                    >
                      <Info size={15} color={accent} />
                      <span>{guideTitle}</span>
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                      {steps.map((step, idx) => (
                        <div
                          key={step.key}
                          style={{
                            display: 'flex',
                            alignItems: 'flex-start',
                            gap: '0.6rem',
                            fontSize: '0.78rem',
                            lineHeight: 1.5,
                            padding: step.warning ? '0.55rem 0.7rem' : '0.15rem 0.1rem',
                            borderRadius: step.warning ? '8px' : undefined,
                            background: step.warning ? warnBg : 'transparent',
                            border: step.warning ? warnBorder : 'none',
                            color: step.warning ? warnColor : titleColor
                          }}
                        >
                          <span
                            style={{
                              flexShrink: 0,
                              width: '1.25rem',
                              height: '1.25rem',
                              borderRadius: '999px',
                              display: 'inline-flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              fontSize: '0.7rem',
                              fontWeight: 700,
                              marginTop: '0.1rem',
                              background: step.warning
                                ? 'rgba(245, 158, 11, 0.25)'
                                : isLight
                                  ? 'rgba(2, 132, 199, 0.14)'
                                  : 'rgba(0, 242, 254, 0.16)',
                              color: step.warning ? warnColor : accent
                            }}
                          >
                            {step.warning ? <ShieldAlert size={12} /> : idx + 1}
                          </span>
                          <div style={{ flex: 1 }}>{step.content}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })()}
            </div>
          )}
        </form>
        </>
        )}

        {/* Security Footnote */}
        <div
          style={{
            marginTop: '1.5rem',
            paddingTop: '1rem',
            borderTop: '1px solid rgba(148, 163, 184, 0.2)',
            display: 'grid',
            gridTemplateColumns: 'repeat(3, 1fr)',
            gap: '0.75rem',
            fontSize: '0.74rem',
            opacity: 0.8
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <Lock size={14} color={isLight ? '#047857' : '#34d399'} />
            <span>No Admin Password Needed</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <KeyRound size={14} color={accent} />
            <span>Encrypted Remote Connection</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <Terminal size={14} color="#f59e0b" />
            <span>Single-Use Support Session</span>
          </div>
        </div>
      </div>
    </div>
  );
};

