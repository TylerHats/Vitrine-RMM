import React, { useState, useRef, useEffect } from 'react';
import { Download, X, Shield, Copy, Check, Ticket, ExternalLink, Sparkles } from 'lucide-react';
import { Tenant, Settings, SigningStageReport, AuthUser } from '../types/index.js';
import { generateInstaller } from '../services/api.js';
import { copyToClipboard } from '../utils/clipboard.js';
import { sanitizeSafeUrl } from '../utils/urlSafety.js';

interface AgentInstallerModalProps {
  isOpen?: boolean;
  onClose: () => void;
  tenants: Tenant[];
  initialTenantId?: string;
  selectedTenantId?: string;
  settings?: Settings | null;
  currentUser?: AuthUser | null;
  onOpenQuickSupportPortal?: () => void;
}

export const AgentInstallerModal: React.FC<AgentInstallerModalProps> = ({
  isOpen = true,
  onClose,
  tenants,
  initialTenantId,
  selectedTenantId,
  settings,
  currentUser,
  onOpenQuickSupportPortal
}) => {
  const initialSelected = selectedTenantId || initialTenantId || 'all';
  const [tenantId, setTenantId] = useState(
    initialSelected && initialSelected !== 'all' ? initialSelected : tenants[0]?.id || ''
  );
  const [siteId, setSiteId] = useState('');
  const [mode, setMode] = useState<'permanent' | 'quicksupport'>('permanent');
  const [platform, setPlatform] = useState<'windows' | 'linux' | 'macos'>('windows');
  const [linuxFormat, setLinuxFormat] = useState<'deb' | 'rpm' | 'sh'>('deb');
  const [macFormat, setMacFormat] = useState<'pkg' | 'sh'>('pkg');
  const [linuxVariant, setLinuxVariant] = useState<'desktop' | 'headless'>('desktop');
  const [linuxArch, setLinuxArch] = useState<'amd64' | 'arm64'>('amd64');
  const [deviceRole, setDeviceRole] = useState('auto');
  const [ticketNumber, setTicketNumber] = useState('');
  const [generating, setGenerating] = useState(false);

  const [result, setResult] = useState<{
    tokenId?: string;
    downloadCommand?: string;
    installerUrl?: string;
    codeSigned?: boolean;
    ticketBound?: string | null;
    quickSupportPublicUrl?: string;
    packageFormat?: 'deb' | 'rpm' | 'pkg' | 'sh' | 'exe';
    packageVariant?: 'desktop' | 'headless';
    packageArch?: 'amd64' | 'arm64';
    signingPipeline?: {
      allSigned: boolean;
      strictVerified: boolean;
      stages: SigningStageReport[];
    };
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const requireTicket = Boolean(settings?.installer_require_ticket) && mode === 'permanent';

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tenantId && mode === 'permanent') {
      setError('Please create or select a Client Tenant first before generating a permanent agent installer.');
      return;
    }
    if (requireTicket && !ticketNumber.trim()) {
      setError('A valid Support Ticket # is strictly required by policy before downloading permanent installers.');
      return;
    }

    setGenerating(true);
    setError(null);
    setResult(null);

    try {
      const res = await generateInstaller({
        tenant_id: tenantId || undefined,
        site_id: siteId || undefined,
        platform,
        device_role: deviceRole,
        mode,
        quicksupport_url_path: settings?.quicksupport_url_path || undefined,
        ticket_number: ticketNumber.trim() || undefined,
        technician: currentUser?.username || undefined,
        ...(platform === 'linux' && mode === 'permanent'
          ? { format: linuxFormat, variant: linuxVariant, arch: linuxArch }
          : platform === 'linux'
            ? { format: 'sh', variant: 'desktop', arch: linuxArch }
            : platform === 'macos' && mode === 'permanent'
              ? { format: macFormat }
              : {})
      });

      if (!res.success) {
        setError(res.error || 'Failed to generate installer.');
        return;
      }

      setResult(res);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Communication error with installer provisioning & signing engine.');
    } finally {
      setGenerating(false);
    }
  };

  const handleCopy = async () => {
    if (result?.downloadCommand) {
      await copyToClipboard(result.downloadCommand);
      setCopied(true);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopied(false), 2000);
    }
  };

  const safeInstallerUrl = sanitizeSafeUrl(result?.installerUrl);

  const selectedTenantObj = tenants.find((t) => t.id === tenantId);
  const availableSites = selectedTenantObj?.sites || [];

  return (
    <div className="modal-backdrop" id="installer-modal" style={{ zIndex: 1050 }} onClick={onClose}>
      <div
        className="glass-modal glass-modal-md"
        role="dialog"
        aria-modal="true"
        aria-label="Download Agent Installer"
        style={{ maxWidth: '720px' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title">
            <Download size={20} style={{ color: 'var(--primary)' }} />
            <span>Download Agent Installer</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            {onOpenQuickSupportPortal && (
              <button
                type="button"
                className="btn-glass"
                onClick={() => {
                  onClose();
                  onOpenQuickSupportPortal();
                }}
                style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.35rem', color: 'var(--primary)' }}
              >
                <ExternalLink size={13} />
                <span>Open Client QuickSupport Portal</span>
              </button>
            )}
            <button type="button" className="btn-glass btn-icon" onClick={onClose} aria-label="Close installer modal">
              <X size={18} />
            </button>
          </div>
        </div>

        <form onSubmit={handleGenerate}>
          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
            {error && (
              <div style={{ background: 'rgba(239, 68, 68, 0.15)', border: '1px solid rgba(239, 68, 68, 0.3)', padding: '0.75rem 1rem', borderRadius: '8px', color: 'var(--accent-danger)', fontSize: '0.8rem' }}>
                {error}
              </div>
            )}

            {/* Deployment Mode Switcher: Permanent vs QuickSupport Non-Admin */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
              <button
                type="button"
                onClick={() => {
                  if (generating || result) return;
                  setMode('permanent');
                  if (!tenantId && tenants[0]?.id) setTenantId(tenants[0].id);
                }}
                style={{
                  padding: '0.75rem',
                  borderRadius: '8px',
                  border: `1px solid ${mode === 'permanent' ? 'var(--primary)' : 'var(--glass-border)'}`,
                  background: mode === 'permanent' ? 'rgba(0, 242, 254, 0.12)' : 'rgba(255, 255, 255, 0.03)',
                  color: 'var(--text-main)',
                  cursor: 'pointer',
                  textAlign: 'left'
                }}
              >
                <div style={{ fontWeight: 700, fontSize: '0.84rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <Shield size={14} color="var(--primary)" />
                  <span>Managed Device Agent (Permanent)</span>
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', marginTop: '0.2rem' }}>
                  Installs background service, system tray, &amp; local admin credential management.
                </div>
              </button>

              <button
                type="button"
                onClick={() => {
                  if (generating || result) return;
                  setMode('quicksupport');
                  setTenantId('');
                  setSiteId('');
                }}
                style={{
                  padding: '0.75rem',
                  borderRadius: '8px',
                  border: `1px solid ${mode === 'quicksupport' ? '#10b981' : 'var(--glass-border)'}`,
                  background: mode === 'quicksupport' ? 'rgba(16, 185, 129, 0.12)' : 'rgba(255, 255, 255, 0.03)',
                  color: 'var(--text-main)',
                  cursor: 'pointer',
                  textAlign: 'left'
                }}
              >
                <div style={{ fontWeight: 700, fontSize: '0.84rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <Sparkles size={14} color="#10b981" />
                  <span>On-Demand QuickSupport (No Admin)</span>
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', marginTop: '0.2rem' }}>
                  Runs without local admin rights; supports remote privilege elevation when needed.
                </div>
              </button>
            </div>

            {/* Target Client / Site Location / Role (embeds policy-resolved icon & branding into EXE) */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.85rem' }}>
              <div className="form-group">
                <label className="form-label">
                  {mode === 'quicksupport' ? 'Branding Profile / Client' : 'Client Tenant'}
                </label>
                <select
                  className="glass-select"
                  value={tenantId}
                  onChange={(e) => {
                    setTenantId(e.target.value);
                    setSiteId('');
                  }}
                  disabled={generating || Boolean(result)}
                >
                  {mode === 'quicksupport' && (
                    <option value="">Dedicated QuickSupport Profile (Default)</option>
                  )}
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-group">
                <label className="form-label">Site Location</label>
                <select
                  className="glass-select"
                  value={siteId}
                  onChange={(e) => setSiteId(e.target.value)}
                  disabled={generating || Boolean(result) || mode === 'quicksupport' || availableSites.length === 0}
                >
                  <option value="">
                    {availableSites.length === 0 ? 'Client Default (No Sites)' : 'Client Default (All Sites)'}
                  </option>
                  {availableSites.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-group">
                <label className="form-label">Default Device Role</label>
                <select
                  className="glass-select"
                  value={deviceRole}
                  onChange={(e) => setDeviceRole(e.target.value)}
                  disabled={generating || Boolean(result) || mode === 'quicksupport'}
                >
                  <option value="auto">Auto-Detect Hardware &amp; OS (Recommended)</option>
                  <option value="Desktop">Desktop</option>
                  <option value="Laptop">Laptop</option>
                  <option value="Server">Server</option>
                  <option value="Domain Controller">Domain Controller</option>
                  <option value="Hypervisor">Hypervisor</option>
                  <option value="Virtual Machine">Virtual Machine</option>
                  <option value="Virtual Server">Virtual Server</option>
                  <option value="Workstation">Workstation</option>
                </select>
              </div>
            </div>

            {/* Platform Selection */}
            <div className="form-group">
              <label className="form-label">Operating System</label>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '0.75rem' }}>
                {(
                  [
                    { id: 'windows', label: 'Windows', sub: 'Windows Service + System Tray' },
                    { id: 'linux', label: 'Linux', sub: '.deb / .rpm Native or Headless .sh' },
                    { id: 'macos', label: 'macOS', sub: 'Universal ARM64 / Intel' }
                  ] as const
                ).map((p) => (
                  <div
                    key={p.id}
                    onClick={() => !result && !generating && setPlatform(p.id)}
                    style={{
                      padding: '0.75rem',
                      borderRadius: '8px',
                      border: `1px solid ${platform === p.id ? 'var(--primary)' : 'var(--glass-border)'}`,
                      background: platform === p.id ? 'rgba(0, 242, 254, 0.12)' : 'rgba(255, 255, 255, 0.03)',
                      cursor: result ? 'default' : 'pointer',
                      textAlign: 'center',
                      transition: 'all 0.15s'
                    }}
                  >
                    <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>{p.label}</div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)', marginTop: '0.2rem' }}>{p.sub}</div>
                  </div>
                ))}
              </div>
            </div>

            {platform === 'macos' && mode === 'permanent' && (
              <div
                style={{
                  background: 'rgba(148, 163, 184, 0.1)',
                  border: '1px solid var(--glass-border)',
                  borderRadius: '8px',
                  padding: '0.85rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.55rem'
                }}
              >
                <label className="form-label" style={{ fontSize: '0.74rem' }}>macOS Package Format (Universal ARM64 + Intel)</label>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '0.5rem' }}>
                  {(
                    [
                      { id: 'pkg', label: 'Universal Installer (.pkg)', sub: 'Background Service, Menu Bar App & FileVault Recovery' },
                      { id: 'sh', label: 'Shell Installer (.sh)', sub: 'MDM / Terminal One-Line Deployment' }
                    ] as const
                  ).map((fmt) => (
                    <button
                      key={fmt.id}
                      type="button"
                      disabled={generating || Boolean(result)}
                      onClick={() => setMacFormat(fmt.id)}
                      className="btn-glass"
                      style={{
                        flexDirection: 'column',
                        padding: '0.5rem',
                        gap: '0.15rem',
                        border: `1px solid ${macFormat === fmt.id ? 'var(--primary)' : 'var(--glass-border)'}`,
                        background: macFormat === fmt.id ? 'rgba(0, 242, 254, 0.14)' : 'rgba(148, 163, 184, 0.08)'
                      }}
                    >
                      <span style={{ fontWeight: 700, fontSize: '0.78rem' }}>{fmt.label}</span>
                      <span style={{ fontSize: '0.66rem', color: 'var(--text-dim)' }}>{fmt.sub}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {platform === 'linux' && mode === 'permanent' && (
              <div
                style={{
                  background: 'rgba(148, 163, 184, 0.1)',
                  border: '1px solid var(--glass-border)',
                  borderRadius: '8px',
                  padding: '0.85rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.7rem'
                }}
              >
                <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 1fr', gap: '0.75rem' }}>
                  <div>
                    <label className="form-label" style={{ fontSize: '0.74rem' }}>Linux Package Format</label>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '0.45rem' }}>
                      {(
                        [
                          { id: 'deb', label: '.deb GUI', sub: 'Ubuntu / Debian' },
                          { id: 'rpm', label: '.rpm GUI', sub: 'RHEL / Fedora' },
                          { id: 'sh', label: '.sh Script', sub: 'Terminal / CLI' }
                        ] as const
                      ).map((fmt) => (
                        <button
                          key={fmt.id}
                          type="button"
                          disabled={generating || Boolean(result)}
                          onClick={() => setLinuxFormat(fmt.id)}
                          className="btn-glass"
                          style={{
                            flexDirection: 'column',
                            padding: '0.45rem 0.5rem',
                            gap: '0.1rem',
                            border: `1px solid ${linuxFormat === fmt.id ? 'var(--primary)' : 'var(--glass-border)'}`,
                            background: linuxFormat === fmt.id ? 'rgba(0, 242, 254, 0.14)' : 'rgba(148, 163, 184, 0.08)'
                          }}
                        >
                          <span style={{ fontWeight: 700, fontSize: '0.78rem' }}>{fmt.label}</span>
                          <span style={{ fontSize: '0.64rem', color: 'var(--text-dim)' }}>{fmt.sub}</span>
                        </button>
                      ))}
                    </div>
                  </div>

                  <div>
                    <label className="form-label" style={{ fontSize: '0.74rem' }}>CPU Architecture</label>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '0.45rem' }}>
                      {(
                        [
                          { id: 'amd64', label: 'x86_64', sub: 'amd64' },
                          { id: 'arm64', label: 'ARM64', sub: 'aarch64' }
                        ] as const
                      ).map((ar) => (
                        <button
                          key={ar.id}
                          type="button"
                          disabled={generating || Boolean(result)}
                          onClick={() => setLinuxArch(ar.id)}
                          className="btn-glass"
                          style={{
                            flexDirection: 'column',
                            padding: '0.45rem 0.5rem',
                            gap: '0.1rem',
                            border: `1px solid ${linuxArch === ar.id ? 'var(--primary)' : 'var(--glass-border)'}`,
                            background: linuxArch === ar.id ? 'rgba(0, 242, 254, 0.14)' : 'rgba(148, 163, 184, 0.08)'
                          }}
                        >
                          <span style={{ fontWeight: 700, fontSize: '0.78rem' }}>{ar.label}</span>
                          <span style={{ fontSize: '0.64rem', color: 'var(--text-dim)' }}>{ar.sub}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <div>
                  <label className="form-label" style={{ fontSize: '0.74rem' }}>Deployment Profile</label>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '0.5rem' }}>
                    {(
                      [
                        {
                          id: 'desktop',
                          label: 'Desktop (Interactive Installer & Tray)',
                          sub: 'Double-click package shows branded install confirmation window'
                        },
                        {
                          id: 'headless',
                          label: 'Server (Headless / CLI Only)',
                          sub: 'Minimal CLI footprint without desktop or system tray components'
                        }
                      ] as const
                    ).map((vr) => (
                      <button
                        key={vr.id}
                        type="button"
                        disabled={generating || Boolean(result)}
                        onClick={() => setLinuxVariant(vr.id)}
                        className="btn-glass"
                        style={{
                          flexDirection: 'column',
                          alignItems: 'flex-start',
                          textAlign: 'left',
                          padding: '0.5rem 0.65rem',
                          gap: '0.15rem',
                          border: `1px solid ${linuxVariant === vr.id ? 'var(--primary)' : 'var(--glass-border)'}`,
                          background: linuxVariant === vr.id ? 'rgba(0, 242, 254, 0.14)' : 'rgba(148, 163, 184, 0.08)'
                        }}
                      >
                        <span style={{ fontWeight: 600, fontSize: '0.75rem' }}>{vr.label}</span>
                        <span style={{ fontSize: '0.65rem', color: 'var(--text-dim)' }}>{vr.sub}</span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* PSA Ticket Locking */}
            {mode === 'permanent' && (
              <div className="form-group">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem' }}>
                  <label className="form-label" style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                    <Ticket size={14} style={{ color: 'var(--accent-warning)' }} />
                    <span>Support Ticket #</span>
                  </label>
                  {requireTicket ? (
                    <span style={{ fontSize: '0.7rem', color: 'var(--accent-danger)', fontWeight: 600 }}>Strictly Required</span>
                  ) : (
                    <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>Optional Audit Tracking</span>
                  )}
                </div>
                <input
                  type="text"
                  className="glass-input"
                  placeholder="e.g. TKT-49821"
                  value={ticketNumber}
                  onChange={(e) => setTicketNumber(e.target.value)}
                  disabled={generating || Boolean(result)}
                />
              </div>
            )}

            {/* Honest Server Code-Signing Pipeline Status */}
            {(generating || result?.signingPipeline) && (
              <div
                style={{
                  background: generating
                    ? 'rgba(56, 189, 248, 0.08)'
                    : result?.signingPipeline?.allSigned
                      ? 'rgba(16, 185, 129, 0.08)'
                      : 'rgba(245, 158, 11, 0.09)',
                  border: `1px solid ${
                    generating
                      ? 'rgba(56, 189, 248, 0.28)'
                      : result?.signingPipeline?.allSigned
                        ? 'rgba(16, 185, 129, 0.28)'
                        : 'rgba(245, 158, 11, 0.32)'
                  }`,
                  padding: '0.9rem 1rem',
                  borderRadius: '8px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.55rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      fontSize: '0.8rem',
                      fontWeight: 700,
                      color: generating
                        ? 'var(--primary)'
                        : result?.signingPipeline?.allSigned
                          ? 'var(--accent-success)'
                          : 'var(--accent-warning)'
                    }}
                  >
                    <Shield size={16} />
                    <span>
                      {generating
                        ? 'Generating installer package...'
                        : result?.signingPipeline?.allSigned
                          ? 'Package Verified & Digitally Signed'
                          : 'Installer Ready (Not Digitally Signed)'}
                    </span>
                  </div>
                </div>

                {result?.signingPipeline?.stages && result.signingPipeline.stages.length > 0 && (
                  <details style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>
                    <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
                      Code Signing Details
                    </summary>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', marginTop: '0.45rem' }}>
                      {result.signingPipeline.stages.map((st, idx) => {
                        const isOk = st.status === 'signed' || st.status === 'verified';
                        const isWarn = st.status === 'bypassed';
                        const marker = isOk ? '✓' : isWarn ? '○' : '✕';
                        const markerColor = isOk ? 'var(--accent-success)' : isWarn ? 'var(--accent-warning)' : 'var(--accent-danger)';
                        return (
                          <div key={st.stepNumber || idx} style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem' }}>
                            <span>
                              <span style={{ color: markerColor, fontWeight: 700, marginRight: '0.35rem' }}>{marker}</span>
                              <strong>{st.component}:</strong> {st.description}
                            </span>
                            <span style={{ color: markerColor, fontSize: '0.7rem', fontWeight: 600, whiteSpace: 'nowrap' }}>
                              {isOk ? 'Signed' : isWarn ? 'Not Configured' : 'Unsigned'}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </details>
                )}
              </div>
            )}

            {/* Generated Result Display */}
            {result && (
              <div
                style={{
                  background: 'rgba(148, 163, 184, 0.1)',
                  border: '1px solid var(--primary)',
                  borderRadius: '8px',
                  padding: '1rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.85rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--primary)' }}>
                    Deployment ID: {result.tokenId}
                  </span>
                  {result.ticketBound && (
                    <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                      Bound to #{result.ticketBound}
                    </span>
                  )}
                </div>

                <div>
                  <label className="form-label" style={{ fontSize: '0.72rem' }}>
                    One-Line Terminal / RMM Deployment Command
                  </label>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <input
                      type="text"
                      className="glass-input"
                      readOnly
                      value={result.downloadCommand || ''}
                      style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}
                    />
                    <button type="button" className="btn-glass" onClick={handleCopy}>
                      {copied ? <Check size={15} color="#10b981" /> : <Copy size={15} />}
                    </button>
                  </div>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                  {safeInstallerUrl && (
                    <a
                      href={safeInstallerUrl}
                      download
                      className="btn-glass btn-primary"
                      style={{ textDecoration: 'none', flex: 1, justifyContent: 'center', display: 'flex', alignItems: 'center', gap: '0.5rem' }}
                    >
                      <Download size={16} />
                      <span>
                        Download {result.codeSigned ? 'Signed ' : ''}
                        {platform.toUpperCase()}{' '}
                        {platform === 'windows'
                          ? mode === 'quicksupport'
                            ? 'QuickSupport App (.exe)'
                            : 'Windows Installer (.exe)'
                          : mode === 'quicksupport'
                            ? 'QuickSupport Script (.sh)'
                            : platform === 'linux'
                              ? (result.packageFormat || linuxFormat) === 'deb'
                                ? `${(result.packageVariant || linuxVariant) === 'headless' ? 'Headless ' : ''}Package (.deb)`
                                : (result.packageFormat || linuxFormat) === 'rpm'
                                  ? `${(result.packageVariant || linuxVariant) === 'headless' ? 'Headless ' : ''}Package (.rpm)`
                                  : (result.packageVariant || linuxVariant) === 'headless'
                                    ? 'Headless Server Script (.sh)'
                                    : 'Deploy Script (.sh)'
                              : (result.packageFormat || macFormat) === 'pkg'
                                ? 'Universal Installer (.pkg)'
                                : 'Deploy Script (.sh)'}
                      </span>
                    </a>
                  )}
                  <button
                    type="button"
                    className="btn-glass"
                    onClick={() => {
                      setResult(null);
                    }}
                  >
                    Generate Another
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="modal-footer">
            <button type="button" className="btn-glass" onClick={onClose}>
              Close
            </button>
            {!result && (
              <button type="submit" className="btn-glass btn-primary" disabled={generating}>
                <Download size={16} />
                <span>{generating ? 'Signing & Packaging...' : 'Sign & Generate Installer'}</span>
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  );
};
