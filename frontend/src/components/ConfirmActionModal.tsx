import React, { useEffect, useState } from 'react';
import { AlertTriangle, ShieldAlert, X, Check } from 'lucide-react';

export interface ConfirmActionModalProps {
  isOpen: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'warning';
  requireTypedText?: string;
  typedPrompt?: string;
  loading?: boolean;
}

const ConfirmActionModalDialog: React.FC<Omit<ConfirmActionModalProps, 'isOpen'>> = ({
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  variant = 'danger',
  requireTypedText,
  typedPrompt,
  loading = false
}) => {
  const [typedValue, setTypedValue] = useState('');

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !loading) {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [loading, onClose]);

  const isDanger = variant === 'danger';
  const accentColor = isDanger ? 'var(--accent-danger)' : 'var(--accent-warning)';
  const accentBg = isDanger ? 'rgba(239, 68, 68, 0.12)' : 'rgba(245, 158, 11, 0.12)';
  const accentBorder = isDanger ? 'rgba(239, 68, 68, 0.35)' : 'rgba(245, 158, 11, 0.35)';
  const phraseMatch = !requireTypedText || typedValue.trim() === requireTypedText;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!phraseMatch || loading) return;
    await onConfirm();
  };

  return (
    <div className="modal-backdrop" style={{ zIndex: 9995 }} onClick={() => !loading && onClose()}>
      <div
        className="glass-modal glass-modal-sm"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        style={{ border: `1px solid ${accentBorder}` }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title">
            {isDanger ? (
              <ShieldAlert size={20} style={{ color: accentColor }} />
            ) : (
              <AlertTriangle size={20} style={{ color: accentColor }} />
            )}
            <span>{title}</span>
          </div>
          <button type="button" className="btn-glass btn-icon" onClick={onClose} disabled={loading} aria-label="Close confirmation dialog">
            <X size={18} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div
              style={{
                background: accentBg,
                border: `1px solid ${accentBorder}`,
                padding: '0.85rem 1rem',
                borderRadius: '8px',
                fontSize: '0.85rem',
                color: 'var(--text-main)',
                lineHeight: 1.5
              }}
            >
              {description}
            </div>

            {requireTypedText && (
              <div className="form-group">
                <label className="form-label">
                  {typedPrompt || `Type "${requireTypedText}" to confirm`}
                </label>
                <input
                  type="text"
                  className="glass-input"
                  autoFocus
                  placeholder={requireTypedText}
                  value={typedValue}
                  onChange={(e) => setTypedValue(e.target.value)}
                  disabled={loading}
                />
              </div>
            )}
          </div>

          <div className="modal-footer" style={{ marginTop: '0.5rem' }}>
            <button type="button" className="btn-glass" onClick={onClose} disabled={loading}>
              {cancelLabel}
            </button>
            <button
              type="submit"
              className="btn-glass"
              disabled={loading || !phraseMatch}
              style={{
                background: accentBg,
                borderColor: accentBorder,
                color: accentColor,
                fontWeight: 600
              }}
            >
              <Check size={16} />
              <span>{loading ? 'Processing...' : confirmLabel}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

/**
 * Reusable in-app confirmation modal replacing native window.confirm() / prompt()
 * dialogs for destructive RMM actions, with optional typed phrase safety gates.
 */
export const ConfirmActionModal: React.FC<ConfirmActionModalProps> = ({ isOpen, ...rest }) => {
  if (!isOpen) return null;
  return <ConfirmActionModalDialog {...rest} />;
};
