import React, { useState } from 'react';
import {
  Globe,
  KeyRound,
  Shield,
  Video
} from 'lucide-react';
import type { Settings } from '../../types/index.js';
import {
  runLiveTestSign,
  testCodeSigningPipeline,
  updateSettings
} from '../../services/api.js';
import { ReverseProxySelfTestPanel } from '../../components/ReverseProxySelfTestPanel.js';
import { SigningApiGuideBox } from '../../components/SigningApiGuideBox.js';
import { TlsCertPinningSection } from '../../components/TlsCertPinningSection.js';
import {
  getErrorMessage,
  isMfaRequiredResponse,
  normalizeInstallerDownloadRole
} from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { AgentsSigningProxyTabProps } from './types.js';

export const AgentsSigningProxyTab: React.FC<AgentsSigningProxyTabProps> = ({
  formData,
  dirtyFields,
  updateFormField,
  updateFormFields,
  applyPersistedPatch,
  requestMfaRetry
}) => {
  const [testingSigning, setTestingSigning] = useState(false);
  const [liveTestingSign, setLiveTestingSign] = useState(false);
  const [signingTestMsg, setSigningTestMsg] = useState<string | null>(null);
  const [signingTestError, setSigningTestError] = useState(false);

  const handleTestSigningSettings = async () => {
    setTestingSigning(true);
    setSigningTestMsg(null);
    setSigningTestError(false);
    try {
      const res = await testCodeSigningPipeline(formData.code_signing_url);
      if (res.success) {
        setSigningTestError(false);
        setSigningTestMsg(`✓ Verified Signing Endpoint (${res.hsmStatus || 'Ready'}) • ${res.ms2AutoUpdateProtection || 'Connected'}`);
      } else {
        setSigningTestError(true);
        setSigningTestMsg(`Signing check failed: ${res.error || res.hsmStatus || 'Unreachable'}`);
      }
    } catch (err: unknown) {
      setSigningTestError(true);
      setSigningTestMsg(`Signing check failed: ${getErrorMessage(err, 'Unreachable')}`);
    } finally {
      setTestingSigning(false);
    }
  };

  const handleLiveTestSign = async () => {
    setLiveTestingSign(true);
    setSigningTestMsg(null);
    setSigningTestError(false);
    try {
      const codeSigningPatch: Partial<Settings> = {
        code_signing_enabled: formData.code_signing_enabled ?? 1,
        code_signing_url: formData.code_signing_url,
        code_signing_api_key: formData.code_signing_api_key,
        code_signing_auth_mode: formData.code_signing_auth_mode,
        code_signing_custom_header: formData.code_signing_custom_header,
        code_signing_timeout_ms: formData.code_signing_timeout_ms,
        code_signing_allow_self_signed: formData.code_signing_allow_self_signed
      };
      const saveRes = await updateSettings(codeSigningPatch);
      if (saveRes.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Save Code Signing Settings & Run Test Sign',
          secretType: 'system_settings',
          onVerified: () => handleLiveTestSign()
        });
        return;
      }
      if (!saveRes.success) {
        setSigningTestError(true);
        setSigningTestMsg(`Failed to save code signing config: ${saveRes.error || 'Unknown error'}`);
        return;
      }
      applyPersistedPatch(codeSigningPatch, saveRes.settings);

      const res = await runLiveTestSign();
      if (isMfaRequiredResponse(res)) {
        requestMfaRetry({
          title: 'Step-Up MFA: Run Live Code Signing Probe',
          secretType: 'code_signing_test',
          onVerified: () => handleLiveTestSign()
        });
        return;
      }
      if (res.success) {
        setSigningTestError(false);
        setSigningTestMsg(`✓ ${res.detail}`);
      } else {
        setSigningTestError(true);
        setSigningTestMsg(res.error || res.detail || 'Live test sign failed.');
      }
    } catch (err: unknown) {
      setSigningTestError(true);
      setSigningTestMsg(`Live test sign failed: ${getErrorMessage(err)}`);
    } finally {
      setLiveTestingSign(false);
    }
  };

  return (
    <>
      <SectionHeader
        title="4. Code Signing, Session Recording & Reverse Proxy"
        subtitle="Configure automated code signing, session recording retention, installer policies, and reverse proxy TLS settings."
        accentColor="var(--primary)"
      />

      {/* Code Signing API Card */}
      <div className="glass-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <KeyRound size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>Code Signing API &amp; Package Integrity</h3>
              <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.15rem 0 0 0' }}>
                Automates EV/OV Authenticode signing of agent binaries, installers, tray apps, and PowerShell scripts.
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.78rem' }}
              onClick={handleTestSigningSettings}
              disabled={testingSigning || liveTestingSign}
            >
              <Shield size={14} /> {testingSigning ? 'Testing Endpoint...' : 'Test Signing API'}
            </button>
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.78rem' }}
              onClick={handleLiveTestSign}
              disabled={liveTestingSign || testingSigning}
            >
              <KeyRound size={14} /> {liveTestingSign ? 'Signing Probe...' : 'Run Live Test Sign'}
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div className="form-group">
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.88rem', fontWeight: 600, color: 'var(--text-main)' }}>
              <input
                type="checkbox"
                checked={(formData.code_signing_enabled ?? 0) !== 0}
                onChange={(e) => updateFormField('code_signing_enabled', e.target.checked ? 1 : 0)}
              />
              <span>Enable Automated Code Signing Pipeline</span>
            </label>
          </div>

          {signingTestMsg && (
            <div
              style={{
                padding: '0.65rem 0.9rem',
                borderRadius: '8px',
                fontSize: '0.78rem',
                background: signingTestError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${signingTestError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                color: signingTestError ? 'var(--accent-danger)' : 'var(--accent-success)'
              }}
            >
              {signingTestMsg}
            </div>
          )}

          <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 0.85fr 1fr', gap: '1rem' }}>
            <div className="form-group">
              <label className="form-label">Code Signing Webhook / API URL</label>
              <input
                type="text"
                className="glass-input"
                placeholder="http://10.10.10.20:5000 or https://signer.internal/sign"
                value={formData.code_signing_url ?? ''}
                onChange={(e) => updateFormField('code_signing_url', e.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="form-label">Authentication Mode</label>
              <select
                className="glass-select"
                value={formData.code_signing_auth_mode || 'none'}
                onChange={(e) =>
                  updateFormField('code_signing_auth_mode', e.target.value as Settings['code_signing_auth_mode'])
                }
              >
                <option value="none">None (Trusted LAN)</option>
                <option value="bearer">Bearer Token</option>
                <option value="x_api_key">X-API-Key Header</option>
                <option value="custom_header">Custom Header</option>
              </select>
            </div>
            <div className="form-group">
              <label className="form-label">Code Signing API Key (Vaulted)</label>
              <input
                type="password"
                className="glass-input"
                placeholder={formData.code_signing_auth_mode === 'none' ? 'Unauthenticated LAN mode' : '••••••••••••••••'}
                disabled={formData.code_signing_auth_mode === 'none'}
                value={formData.code_signing_api_key ?? ''}
                onChange={(e) => updateFormField('code_signing_api_key', e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem', alignItems: 'end' }}>
            {formData.code_signing_auth_mode === 'custom_header' && (
              <div className="form-group">
                <label className="form-label">Custom Auth Header Name</label>
                <input
                  type="text"
                  className="glass-input"
                  value={formData.code_signing_custom_header || 'X-API-Key'}
                  onChange={(e) => updateFormField('code_signing_custom_header', e.target.value)}
                />
              </div>
            )}
            <div className="form-group">
              <label className="form-label">Request Timeout (ms)</label>
              <input
                type="number"
                className="glass-input"
                min={3000}
                max={180000}
                value={formData.code_signing_timeout_ms ?? 30000}
                onChange={(e) => updateFormField('code_signing_timeout_ms', Number(e.target.value) || 30000)}
              />
            </div>
            <div className="form-group">
              <label className="form-label">Strict Authenticode Signature Gate</label>
              <select
                className="glass-select"
                value={(formData.code_signing_strict_verify ?? 1) !== 0 ? 'strict' : 'permissive'}
                onChange={(e) => updateFormField('code_signing_strict_verify', e.target.value === 'strict' ? 1 : 0)}
              >
                <option value="strict">Enforce Valid Authenticode Before Deploy</option>
                <option value="permissive">Allow Unsigned Fallback When Unconfigured</option>
              </select>
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', fontSize: '0.82rem', paddingBottom: '0.45rem' }}>
              <input
                type="checkbox"
                checked={Boolean(formData.code_signing_allow_self_signed)}
                onChange={(e) => updateFormField('code_signing_allow_self_signed', e.target.checked ? 1 : 0)}
              />
              <span>Allow Self-Signed TLS on Signer</span>
            </label>
          </div>

          <div style={{ background: 'rgba(148, 163, 184, 0.06)', border: '1px solid var(--glass-border)', padding: '0.85rem 1rem', borderRadius: '8px', display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)' }}>SIGNING TARGET SCOPE &amp; AUTO RE-SIGN</span>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.75rem' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_sign_agents ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_sign_agents', e.target.checked ? 1 : 0)}
                />
                <span>Native Agent Binaries &amp; EXEs</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_sign_scripts ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_sign_scripts', e.target.checked ? 1 : 0)}
                />
                <span>PowerShell (.ps1) Runbooks</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_auto_resign_on_update ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_auto_resign_on_update', e.target.checked ? 1 : 0)}
                />
                <span>Auto Re-Sign Agent Files on Server Update</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_sign_ms2_binary ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_sign_ms2_binary', e.target.checked ? 1 : 0)}
                />
                <span>Companion Tray &amp; Auxiliary Agent Payloads</span>
              </label>
            </div>
          </div>

          <SigningApiGuideBox />
        </div>
      </div>

      {/* Reverse Proxy Self-Test & Diagnostics Card */}
      <div className="glass-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1rem' }}>
          <Globe size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>Reverse Proxy &amp; WebSocket Self-Test Diagnostics</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.15rem 0 0 0' }}>
              Verify reverse proxy WebSocket upgrades, binary upload size limits, unbuffered streaming downloads, and long-lived stream timeouts.
            </p>
          </div>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', marginBottom: '0.85rem' }}>
          <div className="form-group">
            <label className="form-label">TLS Mode</label>
            <select
              className="glass-select"
              value={formData.tls_mode || 'reverse_proxy'}
              onChange={(e) => updateFormField('tls_mode', e.target.value as Settings['tls_mode'])}
            >
              <option value="reverse_proxy">External Reverse Proxy Handles TLS</option>
              <option value="letsencrypt">External Let&apos;s Encrypt / ACME</option>
              <option value="self_signed">Direct LAN / Self-Signed TLS</option>
            </select>
          </div>
          <div className="form-group">
            <label className="form-label">Reverse Proxy Type</label>
            <select
              className="glass-select"
              value={formData.reverse_proxy_type || 'nginx'}
              onChange={(e) => updateFormField('reverse_proxy_type', e.target.value as Settings['reverse_proxy_type'])}
            >
              <option value="nginx">Nginx / Nginx Proxy Manager</option>
              <option value="caddy">Caddy v2</option>
              <option value="traefik">Traefik v3</option>
              <option value="cloudflare">Cloudflare Tunnel</option>
            </select>
          </div>
        </div>
        <div style={{ marginBottom: '0.85rem' }}>
          <TlsCertPinningSection
            enabled={Boolean(formData.tls_cert_pin_enabled)}
            primaryPin={String(formData.tls_cert_pin_sha256 || '')}
            backupPin={String(formData.tls_cert_pin_backup_sha256 || '')}
            tlsMode={formData.tls_mode}
            targetHint={formData.custom_domain || window.location.host}
            onChange={(patch) => updateFormFields(patch)}
          />
        </div>
        <ReverseProxySelfTestPanel
          tlsMode={formData.tls_mode}
          proxyType={formData.reverse_proxy_type}
          customDomain={formData.custom_domain}
          quickSupportDomain={formData.quicksupport_custom_domain}
        />
      </div>

      {/* Session Recording & Agent Installer Enforcement */}
      <div className="glass-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1.25rem' }}>
          <Video size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Compliance Recording, Installer Locks &amp; Maintenance Safety</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Configure remote session recording, PSA ticket enforcement for installers, and automatic maintenance window expiry.
            </p>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1rem', marginBottom: '1rem' }}>
          <div className="form-group">
            <label className="form-label">Automatic Session Recording</label>
            <select
              className="glass-select"
              value={formData.session_recording_enabled ? 'enabled' : 'disabled'}
              onChange={(e) => updateFormField('session_recording_enabled', e.target.value === 'enabled' ? 1 : 0)}
            >
              <option value="enabled">Enabled (Record all remote sessions)</option>
              <option value="disabled">Disabled (Manual trigger only)</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Retention Policy (Days)</label>
            <select
              className="glass-select"
              value={formData.session_recording_retention_days ?? 90}
              onChange={(e) => updateFormField('session_recording_retention_days', parseInt(e.target.value, 10))}
            >
              <option value={30}>30 Days (Standard)</option>
              <option value={90}>90 Days (HIPAA / SOC2 Recommended)</option>
              <option value={180}>180 Days (Extended)</option>
              <option value={365}>365 Days (1 Year Compliance Archive)</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Encoding Quality</label>
            <select
              className="glass-select"
              value={formData.session_recording_quality ?? '720p_balanced'}
              onChange={(e) => updateFormField('session_recording_quality', e.target.value)}
            >
              <option value="1080p_high">1080p 60fps (High Quality)</option>
              <option value="720p_balanced">720p 30fps Standard (Recommended)</option>
              <option value="480p_compact">480p Compact</option>
            </select>
          </div>
        </div>

        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '0.55rem',
            padding: '0.75rem 0.95rem',
            marginBottom: '1rem',
            borderRadius: '8px',
            background: 'var(--surface-panel-muted)',
            border: '1px solid var(--glass-border)'
          }}
        >
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1.15rem', alignItems: 'center' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', fontSize: '0.82rem', color: 'var(--text-main)' }}>
              <input
                type="checkbox"
                checked={(formData.session_recording_visual_indicator ?? 1) !== 0}
                onChange={(e) => updateFormField('session_recording_visual_indicator', e.target.checked ? 1 : 0)}
              />
              <span>Show visual REC indicator during recorded sessions</span>
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', fontSize: '0.82rem', color: 'var(--text-main)' }}>
              <input
                type="checkbox"
                checked={Boolean(formData.session_recording_stealth_for_techs)}
                onChange={(e) => updateFormField('session_recording_stealth_for_techs', e.target.checked ? 1 : 0)}
              />
              <span>Hide recording controls &amp; indicator from technicians (Admin Stealth Recording)</span>
            </label>
          </div>
          <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
            Even when Automatic Session Recording is off (Manual trigger only), technicians can start, pause, or stop ad-hoc session recordings in the remote view unless Stealth Mode hides technician controls.
          </span>
          <div
            style={{
              fontSize: '0.74rem',
              color: 'var(--text-muted)',
              padding: '0.5rem 0.7rem',
              borderRadius: '6px',
              background: 'rgba(245, 158, 11, 0.08)',
              border: '1px solid rgba(245, 158, 11, 0.25)'
            }}
          >
            <strong>Server Load &amp; Bandwidth Note:</strong> Remote screen sessions stream over relayed WSS (<code>/ws/media</code>) and server-side recording transcodes frames to <code>.webm</code> on the Vitrine host via <code>ffmpeg</code>. Enabling automatic recording increases server CPU (encoding), bandwidth, and disk usage proportionally to concurrent recorded sessions.
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem' }}>
          <div className="form-group">
            <label className="form-label">H.264 Low-Latency Streaming (WSS + WebCodecs)</label>
            <select
              className="glass-select"
              value={(formData.h264_streaming_enabled ?? 1) ? 'enabled' : 'disabled'}
              onChange={(e) => updateFormField('h264_streaming_enabled', e.target.value === 'enabled' ? 1 : 0)}
              id="h264-streaming-select"
            >
              <option value="enabled">Enabled (Auto-negotiate H.264, fallback to JPEG)</option>
              <option value="disabled">Disabled (Force JPEG frames for all viewers)</option>
            </select>
          </div>
          <div className="form-group">
            <label className="form-label">Minimum Role to Download Installers</label>
            <select
              className="glass-select"
              value={normalizeInstallerDownloadRole(formData.installer_download_role)}
              onChange={(e) =>
                updateFormField('installer_download_role', normalizeInstallerDownloadRole(e.target.value))
              }
            >
              <option value="technician">Technician+ (All Staff)</option>
              <option value="super_admin">MSP Super Admin Only</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Require PSA Ticket # for Installer</label>
            <select
              className="glass-select"
              value={formData.installer_require_ticket ? 'required' : 'optional'}
              onChange={(e) => updateFormField('installer_require_ticket', e.target.value === 'required' ? 1 : 0)}
            >
              <option value="optional">Optional (Direct Download Allowed)</option>
              <option value="required">Strictly Enforced (Valid PSA Ticket #)</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Auto-Clear Maintenance After</label>
            <select
              className="glass-select"
              value={formData.maintenance_auto_clear_hours ?? 24}
              onChange={(e) => updateFormField('maintenance_auto_clear_hours', parseInt(e.target.value, 10))}
            >
              <option value={12}>12 Hours Online</option>
              <option value={24}>24 Hours Online (Default)</option>
              <option value={48}>48 Hours Online</option>
              <option value={72}>72 Hours Online</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Console Session Idle Timeout (Min)</label>
            <input
              type="number"
              min={5}
              className="glass-input"
              placeholder="30"
              value={
                formData.session_idle_timeout_min !== undefined
                  ? formData.session_idle_timeout_min
                  : dirtyFields.has('session_idle_timeout_min')
                    ? ''
                    : 30
              }
              onChange={(e) => {
                const raw = e.target.value.trim();
                updateFormField(
                  'session_idle_timeout_min',
                  raw === '' ? undefined : Number.isFinite(Number(raw)) ? parseInt(raw, 10) : undefined
                );
              }}
            />
          </div>
        </div>
      </div>

    </>
  );
};
