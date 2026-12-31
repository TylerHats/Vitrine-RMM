import React, { useState } from 'react';
import { Check, Monitor, Palette, Sliders, X } from 'lucide-react';
import type { UserPreferences } from '../types/index.js';
import { saveUserPreferences } from '../services/api.js';

interface UserPreferencesModalProps {
  isOpen: boolean;
  onClose: () => void;
  username?: string;
  initialPreferences?: UserPreferences | null;
  onSaved: (prefs: UserPreferences) => void;
}

const DEFAULT_PREFS: UserPreferences = {
  themeMode: 'system',
  remoteQualityMaxWidth: 3840,
  remoteQualityLevel: 80,
  remoteFps: 30,
  remoteLockFps: false,
  remoteCodec: 'auto',
  remoteCursorStyle: 'crosshair',
  remoteShowRemoteCursor: true,
  remoteAutoLockDefault: 'policy'
};

export const UserPreferencesModal: React.FC<UserPreferencesModalProps> = ({
  isOpen,
  onClose,
  username,
  initialPreferences,
  onSaved
}) => {
  const [draft, setDraft] = useState<UserPreferences>({
    ...DEFAULT_PREFS,
    ...(initialPreferences || {})
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  if (!isOpen) return null;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setSavedNotice(false);
    try {
      const res = await saveUserPreferences(draft);
      if (!res.success) {
        setError(res.error || 'Failed to save preferences.');
        return;
      }
      try {
        localStorage.setItem('vitrine_user_preferences', JSON.stringify(res.preferences));
        localStorage.setItem('vitrine_remote_cursor_style', res.preferences.remoteCursorStyle);
        if (res.preferences.themeMode === 'system') {
          localStorage.removeItem('vitrine_theme_override');
        } else {
          localStorage.setItem('vitrine_theme_override', res.preferences.themeMode);
        }
      } catch {
        // Ignore storage errors
      }
      setSavedNotice(true);
      onSaved(res.preferences);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to save preferences.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(2, 6, 23, 0.72)',
        backdropFilter: 'blur(6px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 1100,
        padding: '1rem'
      }}
    >
      <form
        onSubmit={handleSave}
        className="glass-card"
        role="dialog"
        aria-modal="true"
        aria-label="User Preferences"
        style={{
          width: 'min(540px, 100%)',
          maxHeight: '88vh',
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: '1rem',
          background: 'var(--surface-elevated)',
          border: '1px solid var(--border-glass)'
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
            <Sliders size={19} color="var(--primary)" />
            <div>
              <h3 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700 }}>
                Profile Preferences{username ? ` — ${username}` : ''}
              </h3>
              <span style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>
                Personal defaults synced to your account across browsers.
              </span>
            </div>
          </div>
          <button type="button" className="btn-glass btn-icon" onClick={onClose} aria-label="Close preferences">
            <X size={16} />
          </button>
        </div>

        {/* Appearance */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-main)' }}>
            <Palette size={15} color="var(--secondary)" />
            <span>Appearance</span>
          </div>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ fontSize: '0.72rem' }}>Console Theme</label>
            <select
              className="glass-select"
              value={draft.themeMode}
              onChange={(e) => setDraft({ ...draft, themeMode: e.target.value as UserPreferences['themeMode'] })}
            >
              <option value="system">System / Organization Default</option>
              <option value="dark">Dark Mode</option>
              <option value="light">Light Mode</option>
            </select>
          </div>
        </div>

        {/* Remote Desktop Defaults */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', borderTop: '1px solid var(--glass-border)', paddingTop: '0.85rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-main)' }}>
            <Monitor size={15} color="var(--primary)" />
            <span>Remote Desktop Defaults</span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Max Resolution</label>
              <select
                className="glass-select"
                value={draft.remoteQualityMaxWidth}
                onChange={(e) =>
                  setDraft({ ...draft, remoteQualityMaxWidth: Number(e.target.value) as 3840 | 1920 | 1280 })
                }
              >
                <option value={3840}>Native (up to 4K)</option>
                <option value={1920}>1080p Full HD</option>
                <option value={1280}>720p Compact</option>
              </select>
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Image Quality</label>
              <select
                className="glass-select"
                value={draft.remoteQualityLevel}
                onChange={(e) =>
                  setDraft({ ...draft, remoteQualityLevel: Number(e.target.value) as 90 | 80 | 75 | 55 })
                }
              >
                <option value={90}>High Sharpness (90)</option>
                <option value={80}>Crisp Native (80)</option>
                <option value={75}>Balanced (75)</option>
                <option value={55}>Low Bandwidth (55)</option>
              </select>
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Target Frame Rate</label>
              <select
                className="glass-select"
                value={draft.remoteFps}
                onChange={(e) =>
                  setDraft({ ...draft, remoteFps: Number(e.target.value) as 60 | 30 | 15 | 8 | 4 })
                }
              >
                <option value={60}>60 FPS</option>
                <option value={30}>30 FPS</option>
                <option value={15}>15 FPS</option>
                <option value={8}>8 FPS</option>
                <option value={4}>4 FPS</option>
              </select>
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Preferred Codec</label>
              <select
                className="glass-select"
                value={draft.remoteCodec}
                onChange={(e) =>
                  setDraft({ ...draft, remoteCodec: e.target.value as UserPreferences['remoteCodec'] })
                }
              >
                <option value="auto">Auto (Best Available)</option>
                <option value="h264">H.264</option>
                <option value="vp9">VP9</option>
                <option value="av1">AV1</option>
                <option value="jpeg">JPEG</option>
              </select>
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Local Cursor Style</label>
              <select
                className="glass-select"
                value={draft.remoteCursorStyle}
                onChange={(e) =>
                  setDraft({ ...draft, remoteCursorStyle: e.target.value as UserPreferences['remoteCursorStyle'] })
                }
              >
                <option value="crosshair">Crosshair</option>
                <option value="arrow">Standard Arrow</option>
                <option value="dot">Precision Dot</option>
                <option value="none">Hidden</option>
              </select>
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Auto-Lock Default</label>
              <select
                className="glass-select"
                value={draft.remoteAutoLockDefault}
                onChange={(e) =>
                  setDraft({ ...draft, remoteAutoLockDefault: e.target.value as UserPreferences['remoteAutoLockDefault'] })
                }
              >
                <option value="policy">Follow Device Policy</option>
                <option value="on">On by Default</option>
                <option value="off">Off by Default</option>
              </select>
            </div>
          </div>

          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={draft.remoteLockFps}
              onChange={(e) => setDraft({ ...draft, remoteLockFps: e.target.checked })}
            />
            <span>Lock remote desktop to max FPS (Constant Frame Rate)</span>
          </label>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={draft.remoteShowRemoteCursor}
              onChange={(e) => setDraft({ ...draft, remoteShowRemoteCursor: e.target.checked })}
            />
            <span>Show remote endpoint cursor by default</span>
          </label>
        </div>

        {error && (
          <div style={{ fontSize: '0.76rem', color: 'var(--accent-danger)' }}>{error}</div>
        )}
        {savedNotice && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.76rem', color: 'var(--accent-success)' }}>
            <Check size={14} /> Preferences saved to your profile.
          </div>
        )}

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', borderTop: '1px solid var(--glass-border)', paddingTop: '0.75rem' }}>
          <button type="button" className="btn-glass" onClick={onClose}>
            Close
          </button>
          <button type="submit" className="btn-glass btn-primary" disabled={saving}>
            {saving ? 'Saving...' : 'Save Preferences'}
          </button>
        </div>
      </form>
    </div>
  );
};
