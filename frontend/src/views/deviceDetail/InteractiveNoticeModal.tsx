import React, { useState } from 'react';
import { Bell, Send } from 'lucide-react';
import { sanitizeHttpUrl } from '../../utils/urlSafety.js';
import type { BannerAckItem } from './types.js';

interface InteractiveNoticeModalProps {
  isOpen: boolean;
  hostname: string;
  bannerAcks: BannerAckItem[];
  sending: boolean;
  onClose: () => void;
  onSend: (payload: {
    bannerType: 'notice' | 'reboot_prompt';
    title: string;
    message: string;
    countdownSec: number;
    openUrlTarget: string;
  }) => Promise<void>;
}

const InteractiveNoticeModalInner: React.FC<Omit<InteractiveNoticeModalProps, 'isOpen'>> = ({
  hostname,
  bannerAcks,
  sending,
  onClose,
  onSend
}) => {
  const [noticeBannerType, setNoticeBannerType] = useState<'notice' | 'reboot_prompt'>('notice');
  const [noticeTitle, setNoticeTitle] = useState('IT Maintenance & Update Notice');
  const [noticeMessage, setNoticeMessage] = useState(
    'IT Support is performing scheduled maintenance on your workstation.'
  );
  const [noticeCountdownSec, setNoticeCountdownSec] = useState(300);
  const [noticeOpenUrl, setNoticeOpenUrl] = useState('');
  const [urlError, setUrlError] = useState<string | null>(null);

  const handleDispatch = async () => {
    const trimmedUrl = noticeOpenUrl.trim();
    let safeOpenUrl = '';
    if (trimmedUrl) {
      const validated = sanitizeHttpUrl(trimmedUrl);
      if (!validated) {
        setUrlError('Optional Action URL must be a valid http:// or https:// URL.');
        return;
      }
      safeOpenUrl = validated;
    }
    setUrlError(null);
    await onSend({
      bannerType: noticeBannerType,
      title: noticeTitle.trim(),
      message: noticeMessage.trim(),
      countdownSec: noticeCountdownSec,
      openUrlTarget: safeOpenUrl
    });
  };

  return (
    <div className="modal-backdrop" onClick={() => !sending && onClose()}>
      <div
        className="glass-modal"
        style={{ maxWidth: '540px', padding: '1.5rem' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: '1rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Bell size={18} color="var(--secondary)" />
            <h3 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700 }}>
              Send Interactive Desktop Notice — {hostname}
            </h3>
          </div>
          <button
            type="button"
            className="btn-glass btn-icon"
            onClick={onClose}
            disabled={sending}
          >
            ×
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem' }}>
            <div>
              <label className="form-label">Banner Mode</label>
              <select
                className="glass-select"
                value={noticeBannerType}
                onChange={(e) =>
                  setNoticeBannerType(e.target.value as 'notice' | 'reboot_prompt')
                }
              >
                <option value="notice">Standard Interactive Notice</option>
                <option value="reboot_prompt">Reboot Prompt (Snooze / Countdown)</option>
              </select>
            </div>
            <div>
              <label className="form-label">Countdown Timer (Seconds)</label>
              <input
                type="number"
                min={0}
                max={3600}
                className="glass-input"
                value={noticeCountdownSec}
                onChange={(e) => setNoticeCountdownSec(Number(e.target.value) || 0)}
              />
            </div>
          </div>

          <div>
            <label className="form-label">Headline</label>
            <input
              type="text"
              className="glass-input"
              value={noticeTitle}
              onChange={(e) => setNoticeTitle(e.target.value)}
            />
          </div>

          <div>
            <label className="form-label">Message Body</label>
            <textarea
              className="glass-input"
              rows={3}
              value={noticeMessage}
              onChange={(e) => setNoticeMessage(e.target.value)}
            />
          </div>

          <div>
            <label className="form-label">Optional Action URL</label>
            <input
              type="text"
              className="glass-input"
              placeholder="https://status.example.com"
              value={noticeOpenUrl}
              onChange={(e) => {
                setNoticeOpenUrl(e.target.value);
                if (urlError) setUrlError(null);
              }}
            />
            {urlError && (
              <div style={{ fontSize: '0.74rem', color: 'var(--accent-danger)', marginTop: '0.3rem' }}>
                {urlError}
              </div>
            )}
          </div>

          {bannerAcks.length > 0 && (
            <div
              style={{
                maxHeight: '115px',
                overflowY: 'auto',
                padding: '0.5rem',
                borderRadius: '6px',
                background: 'var(--surface-panel-muted)',
                fontSize: '0.72rem'
              }}
            >
              <strong>Recent User Responses:</strong>
              {bannerAcks.slice(0, 5).map((a) => (
                <div key={a.id} style={{ color: 'var(--text-muted)', marginTop: '0.2rem' }}>
                  [{a.banner_type}] <strong>{a.action}</strong>
                  {a.snooze_minutes > 0 ? ` (${a.snooze_minutes}m)` : ''} by{' '}
                  {a.acknowledged_by || 'user'}
                </div>
              ))}
            </div>
          )}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.4rem' }}>
            <button
              type="button"
              className="btn-glass"
              onClick={onClose}
              disabled={sending}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn-glass btn-primary"
              disabled={sending || !noticeTitle.trim()}
              onClick={handleDispatch}
            >
              <Send size={14} /> {sending ? 'Sending...' : 'Dispatch to Endpoint'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export const InteractiveNoticeModal: React.FC<InteractiveNoticeModalProps> = ({
  isOpen,
  ...rest
}) => {
  if (!isOpen) return null;
  return <InteractiveNoticeModalInner {...rest} />;
};
