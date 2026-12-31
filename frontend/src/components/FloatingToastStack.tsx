import React from 'react';
import { X, CheckCircle2, Info, AlertTriangle, AlertCircle, type LucideIcon } from 'lucide-react';

export interface FloatingToastItem {
  id: string;
  message: string;
  tone?: 'success' | 'info' | 'warning' | 'error';
  actionLabel?: string;
  actionDisabled?: boolean;
  onAction?: () => void;
  onDismiss: () => void;
}

interface FloatingToastStackProps {
  items: FloatingToastItem[];
}

const TONE_STYLES: Record<
  NonNullable<FloatingToastItem['tone']>,
  { bg: string; border: string; color: string; Icon: LucideIcon }
> = {
  success: {
    bg: 'rgba(6, 78, 59, 0.92)',
    border: 'rgba(52, 211, 153, 0.5)',
    color: '#d1fae5',
    Icon: CheckCircle2
  },
  info: {
    bg: 'rgba(12, 74, 110, 0.92)',
    border: 'rgba(56, 189, 248, 0.5)',
    color: '#e0f2fe',
    Icon: Info
  },
  warning: {
    bg: 'rgba(120, 53, 15, 0.92)',
    border: 'rgba(251, 191, 36, 0.5)',
    color: '#fef3c7',
    Icon: AlertTriangle
  },
  error: {
    bg: 'rgba(127, 29, 29, 0.92)',
    border: 'rgba(248, 113, 113, 0.55)',
    color: '#fecaca',
    Icon: AlertCircle
  }
};

export const FloatingToastStack: React.FC<FloatingToastStackProps> = ({ items }) => {
  if (!items || items.length === 0) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      className="vitrine-floating-toast-stack"
      style={{
        position: 'fixed',
        top: '72px',
        right: '20px',
        zIndex: 1200,
        display: 'flex',
        flexDirection: 'column',
        gap: '0.55rem',
        maxWidth: 'min(440px, calc(100vw - 32px))',
        pointerEvents: 'none'
      }}
    >
      {items.map((item) => {
        const tone = item.tone || 'info';
        const styleCfg = TONE_STYLES[tone];
        const Icon = styleCfg.Icon;
        return (
          <div
            key={item.id}
            style={{
              pointerEvents: 'auto',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '0.6rem',
              padding: '0.7rem 0.9rem',
              borderRadius: '10px',
              background: styleCfg.bg,
              border: `1px solid ${styleCfg.border}`,
              color: styleCfg.color,
              backdropFilter: 'blur(12px)',
              boxShadow: '0 12px 32px rgba(0, 0, 0, 0.45)',
              fontSize: '0.82rem',
              lineHeight: 1.4,
              animation: 'vitrineToastSlideIn 0.22s cubic-bezier(0.16, 1, 0.3, 1)'
            }}
          >
            <span style={{ flexShrink: 0, marginTop: '0.1rem', display: 'inline-flex' }}>
              <Icon size={15} />
            </span>
            <div style={{ flex: 1, minWidth: 0, wordBreak: 'break-word' }}>
              <div>{item.message}</div>
              {item.actionLabel && item.onAction && (
                <div style={{ marginTop: '0.45rem' }}>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{
                      padding: '0.2rem 0.55rem',
                      fontSize: '0.72rem',
                      borderColor: 'rgba(255,255,255,0.28)',
                      color: '#fff'
                    }}
                    disabled={item.actionDisabled}
                    onClick={item.onAction}
                  >
                    {item.actionLabel}
                  </button>
                </div>
              )}
            </div>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={item.onDismiss}
              style={{
                background: 'transparent',
                border: 'none',
                color: 'inherit',
                opacity: 0.75,
                cursor: 'pointer',
                padding: '0.1rem',
                display: 'inline-flex',
                flexShrink: 0
              }}
            >
              <X size={14} />
            </button>
          </div>
        );
      })}
    </div>
  );
};
