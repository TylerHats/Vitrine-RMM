import React, { useRef, useState } from 'react';
import { ExternalLink, Palette, Upload } from 'lucide-react';
import { updatePolicy, uploadBrandLogo, uploadPolicyTrayIcon } from '../../services/api.js';
import { sanitizeSafeUrl } from '../../utils/urlSafety.js';
import { IconCropModal } from '../../components/IconCropModal.js';
import { getErrorMessage } from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { BrandingPortalTabProps } from './types.js';

export const BrandingPortalTab: React.FC<BrandingPortalTabProps> = ({
  formData,
  updateFormField,
  applyPersistedPatch,
  qsProfile,
  setQsProfile,
  onBannerNotice,
  requestMfaRetry,
  refreshResources
}) => {
  const logoInputRef = useRef<HTMLInputElement | null>(null);
  const qsIconInputRef = useRef<HTMLInputElement | null>(null);
  const [cropIconRequest, setCropIconRequest] = useState<{ mode: 'global' | 'quicksupport'; file: File } | null>(null);
  const [uploadingLogo, setUploadingLogo] = useState(false);
  const [uploadingQsIcon, setUploadingQsIcon] = useState(false);
  const [savingQsProfile, setSavingQsProfile] = useState(false);
  const [qsProfileMsg, setQsProfileMsg] = useState<string | null>(null);
  const [qsProfileError, setQsProfileError] = useState(false);

  const handleLogoFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (logoInputRef.current) logoInputRef.current.value = '';
    if (!file) return;
    setCropIconRequest({ mode: 'global', file });
  };

  const handleQsIconFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (qsIconInputRef.current) qsIconInputRef.current.value = '';
    if (!file) return;
    setCropIconRequest({ mode: 'quicksupport', file });
  };

  const handleCropModalConfirm = async (cropped: { filename: string; base64Data: string }) => {
    const targetMode = cropIconRequest?.mode;
    setCropIconRequest(null);
    if (!targetMode) return;

    if (targetMode === 'quicksupport') {
      setUploadingQsIcon(true);
      setQsProfileMsg(null);
      setQsProfileError(false);
      try {
        const res = await uploadPolicyTrayIcon('pol-quicksupport', cropped.filename, cropped.base64Data);
        if (res.success && res.tray_icon_url) {
          setQsProfile((prev) => ({ ...prev, iconUrl: res.tray_icon_url || '' }));
          setQsProfileMsg('Square QuickSupport icon uploaded & ready for QuickSupport EXEs and Portal.');
        } else {
          setQsProfileError(true);
          setQsProfileMsg(res.error || 'Failed to upload QuickSupport icon.');
        }
      } catch (err: unknown) {
        setQsProfileError(true);
        setQsProfileMsg(getErrorMessage(err, 'Failed to upload QuickSupport icon.'));
      } finally {
        setUploadingQsIcon(false);
      }
      return;
    }

    setUploadingLogo(true);
    try {
      const res = await uploadBrandLogo(cropped.filename, cropped.base64Data);
      if (res.success && res.brand_logo_url) {
        applyPersistedPatch({ brand_logo_url: res.brand_logo_url });
        onBannerNotice(
          `Square brand icon "${cropped.filename}" saved for Web UI, installers & tray defaults.`,
          false
        );
      } else {
        onBannerNotice(`Logo upload rejected: ${res.error || 'Unsupported image format'}`, true);
      }
    } catch (err: unknown) {
      onBannerNotice(`Logo upload rejected: ${getErrorMessage(err, 'Unsupported image format')}`, true);
    } finally {
      setUploadingLogo(false);
    }
  };

  const handleSaveQsProfile = async () => {
    setSavingQsProfile(true);
    setQsProfileMsg(null);
    setQsProfileError(false);
    try {
      const res = await updatePolicy('pol-quicksupport', {
        name: 'QuickSupport On-Demand Profile',
        tray_brand_name: qsProfile.brandName,
        tray_icon_url: qsProfile.iconUrl,
        tray_theme_mode: qsProfile.themeMode,
        tray_tooltip: qsProfile.tooltip,
        tray_enabled: qsProfile.enabled ? 1 : 0
      });
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Save QuickSupport Branding Profile',
          secretType: 'policy_governance',
          onVerified: () => handleSaveQsProfile()
        });
        return;
      }
      if (res.success) {
        setQsProfileMsg('QuickSupport branding & icon profile saved.');
        await refreshResources(['quicksupportPolicy']);
      } else {
        setQsProfileError(true);
        setQsProfileMsg(res.error || 'Failed to save QuickSupport profile.');
      }
    } catch (err: unknown) {
      setQsProfileError(true);
      setQsProfileMsg(getErrorMessage(err, 'Failed to save QuickSupport profile.'));
    } finally {
      setSavingQsProfile(false);
    }
  };

  const safeBrandLogoUrl = sanitizeSafeUrl(formData.brand_logo_url);
  const rawQsPath = (formData.quicksupport_url_path || '/remote').trim();
  const safeQsHref = sanitizeSafeUrl(rawQsPath) || '/remote';
  const safeQsPreviewIcon = sanitizeSafeUrl(qsProfile.iconUrl || formData.brand_logo_url);

  return (
    <>
      <SectionHeader
        title="3. Branding & Support Portal"
        subtitle="Customize the application name, logo, colors, theme defaults, agent service name, and QuickSupport portal path."
        accentColor="var(--secondary)"
      />

      <div className="glass-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Palette size={20} color="var(--primary)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>Global White-Labeling &amp; Branding</h3>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            {safeBrandLogoUrl && (
              <img
                src={safeBrandLogoUrl}
                alt="Brand Logo"
                style={{ height: '28px', width: 'auto', borderRadius: '4px', objectFit: 'contain' }}
              />
            )}
            <input
              ref={logoInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/x-icon,.ico"
              style={{ display: 'none' }}
              onChange={handleLogoFileSelect}
            />
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.78rem' }}
              disabled={uploadingLogo}
              onClick={() => logoInputRef.current?.click()}
            >
              <Upload size={14} /> {uploadingLogo ? 'Uploading Logo...' : 'Upload Brand Logo'}
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.25rem' }}>
          <div className="form-group">
            <label className="form-label">Brand Name</label>
            <input
              type="text"
              className="glass-input"
              value={formData.brand_name ?? ''}
              onChange={(e) => updateFormField('brand_name', e.target.value)}
            />
          </div>

          <div className="form-group">
            <label className="form-label">Custom Domain Routing</label>
            <input
              type="text"
              className="glass-input"
              value={formData.custom_domain ?? ''}
              onChange={(e) => updateFormField('custom_domain', e.target.value)}
            />
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.25rem' }}>
          <div className="form-group">
            <label className="form-label">Primary Theme Accent (Hex)</label>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              <input
                type="color"
                value={formData.primary_color || '#00f2fe'}
                onChange={(e) => updateFormField('primary_color', e.target.value)}
                style={{ width: '40px', height: '36px', borderRadius: '6px', border: 'none', background: 'transparent', cursor: 'pointer' }}
              />
              <input
                type="text"
                className="glass-input"
                value={formData.primary_color ?? '#00f2fe'}
                onChange={(e) => updateFormField('primary_color', e.target.value)}
              />
            </div>
          </div>

          <div className="form-group">
            <label className="form-label">Surface Transparency</label>
            <select
              className="glass-select"
              value={formData.glass_blur_level ?? 'high'}
              onChange={(e) => updateFormField('glass_blur_level', e.target.value)}
            >
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Subtle</option>
            </select>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.25rem', marginTop: '1rem' }}>
          <div className="form-group">
            <label className="form-label">Color Theme (Web Console, Tray, Installer &amp; QuickSupport)</label>
            <select
              className="glass-select"
              value={formData.theme_mode ?? 'system'}
              onChange={(e) => updateFormField('theme_mode', e.target.value as 'system' | 'dark' | 'light')}
            >
              <option value="system">Match System Appearance</option>
              <option value="dark">Dark</option>
              <option value="light">Light</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Endpoint System Tray Theme</label>
            <select
              className="glass-select"
              value={formData.tray_theme_mode ?? 'system'}
              onChange={(e) => updateFormField('tray_theme_mode', e.target.value as 'system' | 'dark' | 'light')}
            >
              <option value="system">Match System Appearance</option>
              <option value="dark">Always Dark</option>
              <option value="light">Always Light</option>
            </select>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1.25rem', marginTop: '1rem' }}>
          <div className="form-group">
            <label className="form-label">Custom Endpoint Service Name</label>
            <input
              type="text"
              className="glass-input"
              placeholder="VitrineAgent"
              value={formData.installer_service_name ?? 'VitrineAgent'}
              onChange={(e) => updateFormField('installer_service_name', e.target.value)}
            />
          </div>

          <div className="form-group">
            <label className="form-label">Installer &amp; Tray Welcome Banner Text</label>
            <input
              type="text"
              className="glass-input"
              placeholder="Managed by Enterprise IT Support"
              value={formData.installer_welcome_text ?? ''}
              onChange={(e) => updateFormField('installer_welcome_text', e.target.value)}
            />
          </div>

          <div className="form-group">
            <label className="form-label">Public Client QuickSupport Domain / Endpoint</label>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <input
                type="text"
                className="glass-input"
                placeholder="support.yourdomain.com"
                value={formData.quicksupport_custom_domain ?? ''}
                onChange={(e) => updateFormField('quicksupport_custom_domain', e.target.value)}
              />
              <a
                href={safeQsHref}
                target="_blank"
                rel="noreferrer"
                className="btn-glass"
                style={{ whiteSpace: 'nowrap', display: 'flex', alignItems: 'center', gap: '0.35rem', textDecoration: 'none' }}
              >
                <ExternalLink size={14} /> {safeQsHref}
              </a>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', marginTop: '0.65rem', flexWrap: 'wrap' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer', fontSize: '0.78rem', color: 'var(--text-main)' }}>
                <input
                  type="checkbox"
                  checked={(formData.quicksupport_enabled ?? 1) !== 0}
                  onChange={(e) => updateFormField('quicksupport_enabled', e.target.checked ? 1 : 0)}
                />
                <span>Enable Public QuickSupport Portal</span>
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer', fontSize: '0.78rem', color: 'var(--text-main)' }}>
                <input
                  type="checkbox"
                  checked={Boolean(formData.quicksupport_require_tech_code)}
                  onChange={(e) => updateFormField('quicksupport_require_tech_code', e.target.checked ? 1 : 0)}
                />
                <span>Require technician session code for self-service QuickSupport downloads</span>
              </label>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flex: 1, minWidth: '170px' }}>
                <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>URL Path:</span>
                <input
                  type="text"
                  className="glass-input"
                  style={{ fontSize: '0.78rem', padding: '0.35rem 0.6rem' }}
                  placeholder="/remote"
                  value={formData.quicksupport_url_path ?? '/remote'}
                  onChange={(e) => updateFormField('quicksupport_url_path', e.target.value)}
                />
              </div>
            </div>
          </div>
        </div>

        {/* Dedicated QuickSupport Branding Profile */}
        <div
          style={{
            marginTop: '1.35rem',
            paddingTop: '1.25rem',
            borderTop: '1px solid var(--glass-border)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.95rem'
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
            <div>
              <h4 style={{ margin: 0, fontSize: '0.96rem', fontWeight: 600, color: 'var(--primary)' }}>
                QuickSupport Portal &amp; On-Demand Agent Profile
              </h4>
              <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                Customize the dedicated icon, label, and tray theme embedded into QuickSupport launchers and the public <code>/remote</code> portal (inherits Global unless overridden).
              </p>
            </div>
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.78rem' }}
              disabled={savingQsProfile}
              onClick={handleSaveQsProfile}
            >
              {savingQsProfile ? 'Saving QuickSupport Profile...' : 'Save QuickSupport Profile'}
            </button>
          </div>

          {qsProfileMsg && (
            <div
              style={{
                padding: '0.55rem 0.8rem',
                borderRadius: '6px',
                fontSize: '0.78rem',
                background: qsProfileError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${qsProfileError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                color: qsProfileError ? 'var(--accent-danger)' : 'var(--accent-success)'
              }}
            >
              {qsProfileMsg}
            </div>
          )}

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.85rem',
              padding: '0.7rem 0.9rem',
              borderRadius: '8px',
              background: 'var(--surface-panel-muted)',
              border: '1px solid var(--glass-border)',
              flexWrap: 'wrap'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem' }}>
              {safeQsPreviewIcon && (
                <img
                  src={safeQsPreviewIcon}
                  alt="QuickSupport Icon"
                  style={{ width: '34px', height: '34px', borderRadius: '6px', objectFit: 'contain', background: 'var(--surface-panel)', padding: '2px' }}
                />
              )}
              <div>
                <div style={{ fontSize: '0.8rem', fontWeight: 600 }}>QuickSupport EXE, Portal &amp; Tray Icon</div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                  {qsProfile.iconUrl ? `Override: ${qsProfile.iconUrl}` : 'Currently inheriting Global Brand Logo'}
                </div>
              </div>
            </div>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              <input
                ref={qsIconInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp,image/x-icon,.ico"
                style={{ display: 'none' }}
                onChange={handleQsIconFileSelect}
              />
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.76rem' }}
                disabled={uploadingQsIcon}
                onClick={() => qsIconInputRef.current?.click()}
              >
                <Upload size={13} /> {uploadingQsIcon ? 'Uploading...' : 'Crop & Upload QuickSupport Icon'}
              </button>
              {qsProfile.iconUrl && (
                <button
                  type="button"
                  className="btn-glass btn-danger"
                  style={{ fontSize: '0.74rem' }}
                  onClick={() => {
                    setQsProfile((prev) => ({ ...prev, iconUrl: '' }));
                    setQsProfileMsg('Icon override cleared — click Save QuickSupport Profile to inherit Global logo.');
                    setQsProfileError(false);
                  }}
                >
                  Clear Override
                </button>
              )}
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1rem' }}>
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">QuickSupport Brand / Portal Label</label>
              <input
                type="text"
                className="glass-input"
                placeholder={`Inherit (${formData.brand_name || 'Vitrine RMM'})`}
                value={qsProfile.brandName}
                onChange={(e) => setQsProfile((prev) => ({ ...prev, brandName: e.target.value }))}
              />
            </div>

            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">QuickSupport Portal &amp; Tray Theme</label>
              <select
                className="glass-select"
                value={qsProfile.themeMode}
                onChange={(e) =>
                  setQsProfile((prev) => ({
                    ...prev,
                    themeMode: e.target.value as 'inherit' | 'system' | 'dark' | 'light'
                  }))
                }
              >
                <option value="inherit">Inherit Global Theme</option>
                <option value="system">OS Auto-Detect</option>
                <option value="dark">Obsidian Dark</option>
                <option value="light">Crisp Daylight</option>
              </select>
            </div>

            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">QuickSupport Tray Tooltip</label>
              <input
                type="text"
                className="glass-input"
                placeholder="On-Demand IT Support Active"
                value={qsProfile.tooltip}
                onChange={(e) => setQsProfile((prev) => ({ ...prev, tooltip: e.target.value }))}
              />
            </div>
          </div>

          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', fontSize: '0.8rem', color: 'var(--text-main)' }}>
            <input
              type="checkbox"
              checked={qsProfile.enabled}
              onChange={(e) => setQsProfile((prev) => ({ ...prev, enabled: e.target.checked }))}
            />
            <span>Show System Tray Icon During Active QuickSupport Sessions</span>
          </label>
        </div>
      </div>

      <IconCropModal
        isOpen={Boolean(cropIconRequest)}
        file={cropIconRequest?.file || null}
        title={cropIconRequest?.mode === 'quicksupport' ? 'Crop QuickSupport EXE & Portal Icon' : 'Crop Global Brand & EXE Icon'}
        onCancel={() => setCropIconRequest(null)}
        onConfirm={handleCropModalConfirm}
      />
    </>
  );
};
