import React, { useState } from 'react';
import { Cpu, KeyRound, Sliders } from 'lucide-react';
import type { Settings } from '../../types/index.js';
import { generateAmtMpsCert, updateFeatureModules, updateSettings } from '../../services/api.js';
import { FEATURE_MODULES, resolveEnabledModules, type EnabledModulesMap } from '../../utils/modules.js';
import { getErrorMessage, isErrorMessage } from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { FeatureModulesTabProps } from './types.js';

export const FeatureModulesTab: React.FC<FeatureModulesTabProps> = ({
  enabledModules,
  setEnabledModules,
  amtStatus,
  amtDraft,
  setAmtDraft,
  applyPersistedPatch,
  refreshResources,
  requestMfaRetry
}) => {
  const [savingModules, setSavingModules] = useState(false);
  const [moduleNotice, setModuleNotice] = useState<string | null>(null);
  const [moduleReviewWarning, setModuleReviewWarning] = useState<string | null>(null);
  const [amtSaving, setAmtSaving] = useState(false);
  const [amtGenCertBusy, setAmtGenCertBusy] = useState(false);
  const [amtConfigNotice, setAmtConfigNotice] = useState<string | null>(null);

  const handleToggleModule = async (modKey: keyof EnabledModulesMap, checked: boolean) => {
    const previous = { ...enabledModules };
    const next: EnabledModulesMap = { ...enabledModules, [modKey]: checked };
    setEnabledModules(next);
    setModuleNotice(null);
    const meta = FEATURE_MODULES.find((m) => m.key === modKey);
    if (checked && meta?.requiresSetupReview && meta.setupWarning) {
      setModuleReviewWarning(meta.setupWarning);
    } else if (!checked) {
      setModuleReviewWarning(null);
    }
    setSavingModules(true);
    try {
      const res = await updateFeatureModules(next) as { success: boolean; mfaRequired?: boolean; enabled?: Record<string, boolean>; error?: string };
      if (res.mfaRequired) {
        setEnabledModules(previous);
        requestMfaRetry({
          title: 'Step-Up MFA: Update Feature Modules',
          secretType: 'system_settings',
          onVerified: () => handleToggleModule(modKey, checked)
        });
        return;
      }
      if (res.success && res.enabled) {
        const updatedModules = resolveEnabledModules(res.enabled);
        setEnabledModules(updatedModules);
        applyPersistedPatch({ enabled_modules: updatedModules });
        setModuleNotice(`✓ Saved Feature Modules (${meta?.label || modKey} ${checked ? 'enabled' : 'disabled'}).`);
        if (modKey === 'intel_amt') {
          await refreshResources(['amtStatus']);
        }
      } else {
        setEnabledModules(previous);
        setModuleNotice(`Failed: ${res.error || 'Could not update feature module.'}`);
      }
    } catch (err: unknown) {
      setEnabledModules(previous);
      setModuleNotice(`Failed to update modules: ${getErrorMessage(err)}`);
    } finally {
      setSavingModules(false);
    }
  };

  const handleSaveAmtPrerequisites = async () => {
    setAmtSaving(true);
    setAmtConfigNotice(null);
    try {
      const payload: Partial<Settings> = {
        amt_mps_fqdn: amtDraft.fqdn.trim(),
        amt_mps_port: Number(amtDraft.port) || 4433,
        amt_mps_tls_cert_pem: amtDraft.certPem.trim() || undefined,
        amt_randomize_mebx_passwords: amtDraft.randomizeMebx ? 1 : 0
      };
      if (amtDraft.keyPem.trim()) {
        payload.amt_mps_tls_key = amtDraft.keyPem.trim();
      }
      const res = await updateSettings(payload);
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Save Intel AMT CIRA MPS Prerequisites',
          secretType: 'system_settings',
          onVerified: () => handleSaveAmtPrerequisites()
        });
        return;
      }
      if (res.success && res.settings) {
        setAmtDraft((prev) => ({
          ...prev,
          keyPem: '',
          hasKey: Boolean(res.settings.has_amt_mps_tls_key),
          dirty: false
        }));
        applyPersistedPatch(
          {
            amt_mps_fqdn: res.settings.amt_mps_fqdn,
            amt_mps_port: res.settings.amt_mps_port,
            amt_mps_tls_cert_pem: res.settings.amt_mps_tls_cert_pem,
            has_amt_mps_tls_key: res.settings.has_amt_mps_tls_key,
            amt_randomize_mebx_passwords: res.settings.amt_randomize_mebx_passwords
          },
          res.settings
        );
        await refreshResources(['amtStatus']);
        setAmtConfigNotice('✓ Saved Intel AMT CIRA MPS prerequisites.');
      } else {
        setAmtConfigNotice(`Failed: ${res.error || 'Unable to save AMT prerequisites'}`);
      }
    } catch (err: unknown) {
      setAmtConfigNotice(`Failed: ${getErrorMessage(err, 'Unable to save AMT prerequisites')}`);
    } finally {
      setAmtSaving(false);
    }
  };

  const handleGenerateAmtCert = async () => {
    setAmtGenCertBusy(true);
    setAmtConfigNotice(null);
    try {
      const res = await generateAmtMpsCert(amtDraft.fqdn.trim() || undefined);
      if (res.success) {
        setAmtDraft((prev) => ({
          ...prev,
          certPem: res.certPem || prev.certPem,
          fqdn: !prev.fqdn.trim() && res.commonName ? res.commonName : prev.fqdn,
          hasKey: true
        }));
        await refreshResources(['amtStatus']);
        setAmtConfigNotice(`✓ Generated RSA-2048 X.509 MPS TLS Certificate & Encrypted Private Key (CN=${res.commonName}).`);
      } else {
        setAmtConfigNotice(`Failed: ${res.error || 'OpenSSL certificate generation failed'}`);
      }
    } catch (err: unknown) {
      setAmtConfigNotice(`Failed: ${getErrorMessage(err, 'OpenSSL certificate generation failed')}`);
    } finally {
      setAmtGenCertBusy(false);
    }
  };

  return (
    <>
      <SectionHeader
        title="2. Feature Modules"
        subtitle="Enable or disable optional capabilities across Vitrine."
        accentColor="var(--accent-success)"
      />

      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }} id="feature-modules-panel">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.65rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Sliders size={20} color="var(--accent-success)" />
            <div>
              <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Optional RMM Modules</h3>
              <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                Changes apply immediately for all users ({Object.values(enabledModules).filter(Boolean).length}/{FEATURE_MODULES.length} active)
              </span>
            </div>
          </div>
          {savingModules && <span style={{ fontSize: '0.76rem', color: 'var(--primary)' }}>Saving...</span>}
        </div>

        {moduleReviewWarning && (
          <div style={{ padding: '0.75rem 0.95rem', borderRadius: '8px', background: 'rgba(245, 158, 11, 0.12)', border: '1px solid rgba(245, 158, 11, 0.38)', color: 'var(--accent-warning)', fontSize: '0.78rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem' }}>
            <span><strong>Setup Review Notice:</strong> {moduleReviewWarning}</span>
            <button type="button" className="btn-glass" style={{ fontSize: '0.72rem', padding: '0.2rem 0.55rem' }} onClick={() => setModuleReviewWarning(null)}>Acknowledge</button>
          </div>
        )}

        {moduleNotice && (
          <div style={{ padding: '0.55rem 0.85rem', borderRadius: '8px', background: isErrorMessage(moduleNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)', border: `1px solid ${isErrorMessage(moduleNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`, color: isErrorMessage(moduleNotice) ? 'var(--accent-danger)' : 'var(--accent-success)', fontSize: '0.78rem' }}>
            {moduleNotice}
          </div>
        )}

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))', gap: '0.85rem' }}>
          {FEATURE_MODULES.map((m) => {
            const isOn = Boolean(enabledModules[m.key]);
            return (
              <label
                key={m.key}
                style={{
                  display: 'flex',
                  alignItems: 'flex-start',
                  justifyContent: 'space-between',
                  gap: '0.85rem',
                  padding: '0.9rem 1rem',
                  borderRadius: '10px',
                  background: isOn ? 'rgba(16, 185, 129, 0.08)' : 'rgba(148, 163, 184, 0.05)',
                  border: `1px solid ${isOn ? 'rgba(16, 185, 129, 0.32)' : 'var(--glass-border)'}`,
                  cursor: 'pointer'
                }}
                id={`module-toggle-${m.key}`}
              >
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: '0.88rem', color: 'var(--text-main)' }}>{m.label}</strong>
                    <span className={`status-pill ${isOn ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.64rem' }}>
                      {isOn ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>
                  <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)', lineHeight: 1.4 }}>{m.description}</span>
                </div>
                <input
                  type="checkbox"
                  checked={isOn}
                  disabled={savingModules}
                  onChange={(e) => handleToggleModule(m.key, e.target.checked)}
                  style={{ width: '18px', height: '18px', marginTop: '0.15rem', flexShrink: 0, cursor: 'pointer' }}
                />
              </label>
            );
          })}
        </div>

        {/* Intel AMT / vPro CIRA MPS & Randomized MEBx Prerequisites Panel */}
        <div
          style={{
            marginTop: '0.5rem',
            padding: '1.1rem',
            borderRadius: '10px',
            background: 'var(--surface-panel-muted)',
            border: '1px solid var(--glass-border)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.85rem'
          }}
          id="intel-amt-prereq-panel"
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.6rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
              <Cpu size={18} color="var(--primary)" />
              <div>
                <strong style={{ fontSize: '0.92rem' }}>Intel vPro / AMT Out-of-Band Settings</strong>
                <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                  All 4 settings below must be configured and saved before enabling the Intel vPro / AMT module.
                </div>
              </div>
            </div>
            <span
              className={`status-pill ${amtStatus?.mps?.running ? 'status-online' : 'status-offline'}`}
              style={{ fontSize: '0.7rem' }}
            >
              {amtStatus?.mps?.running
                ? `Out-of-Band Service Active (Port ${amtStatus.mps.port} • ${amtStatus.mps.connectedClients ?? amtStatus.mps.connectedCount ?? 0} connected)`
                : 'Service Idle'}
            </span>
          </div>

          <div className="grid-3" style={{ gap: '0.75rem', alignItems: 'end' }}>
            <div>
              <label className="form-label">Out-of-Band Server Hostname / IP</label>
              <input
                type="text"
                className="glass-input"
                placeholder="amt.rmm.example.com"
                value={amtDraft.fqdn}
                onChange={(e) => setAmtDraft((prev) => ({ ...prev, fqdn: e.target.value, dirty: true }))}
              />
            </div>
            <div>
              <label className="form-label">TLS Port</label>
              <input
                type="number"
                min={1}
                max={65535}
                className="glass-input"
                value={amtDraft.port}
                onChange={(e) =>
                  setAmtDraft((prev) => ({ ...prev, port: Number(e.target.value) || 4433, dirty: true }))
                }
              />
            </div>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn-glass"
                disabled={amtGenCertBusy}
                onClick={handleGenerateAmtCert}
              >
                <KeyRound size={14} /> {amtGenCertBusy ? 'Generating Certificate...' : 'Generate Self-Signed TLS Cert'}
              </button>
            </div>
          </div>

          <div className="grid-2" style={{ gap: '0.75rem' }}>
            <div>
              <label className="form-label">
                TLS Certificate (PEM) {amtDraft.certPem.includes('BEGIN CERTIFICATE') ? '✓ Ready' : '(Required)'}
              </label>
              <textarea
                className="glass-input"
                rows={2}
                style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem' }}
                placeholder="-----BEGIN CERTIFICATE-----"
                value={amtDraft.certPem}
                onChange={(e) => setAmtDraft((prev) => ({ ...prev, certPem: e.target.value, dirty: true }))}
              />
            </div>
            <div>
              <label className="form-label">
                TLS Private Key (PEM) {amtDraft.hasKey ? '✓ Stored Encrypted' : '(Required — Leave blank to keep generated)'}
              </label>
              <textarea
                className="glass-input"
                rows={2}
                style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem' }}
                placeholder={amtDraft.hasKey ? '•••••••• (Encrypted in Vault) — paste new key to replace' : '-----BEGIN PRIVATE KEY-----'}
                value={amtDraft.keyPem}
                onChange={(e) => setAmtDraft((prev) => ({ ...prev, keyPem: e.target.value, dirty: true }))}
              />
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={amtDraft.randomizeMebx}
                onChange={(e) => setAmtDraft((prev) => ({ ...prev, randomizeMebx: e.target.checked, dirty: true }))}
              />
              <span>
                Enforce unique, randomized per-device MEBx passwords in Vault (blocks shared default AMT passwords)
              </span>
            </label>

            <button
              type="button"
              className="btn-glass btn-primary"
              disabled={amtSaving}
              onClick={handleSaveAmtPrerequisites}
              id="save-amt-prereqs-btn"
            >
              {amtSaving ? 'Saving...' : 'Save AMT Prerequisites'}
            </button>
          </div>

          {amtConfigNotice && (
            <div style={{ fontSize: '0.78rem', color: isErrorMessage(amtConfigNotice) ? 'var(--accent-danger)' : 'var(--accent-success)' }}>
              {amtConfigNotice}
            </div>
          )}
        </div>
      </div>
    </>
  );
};
