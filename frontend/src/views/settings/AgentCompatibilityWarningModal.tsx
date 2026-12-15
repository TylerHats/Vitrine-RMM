import React from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, X } from 'lucide-react';
import type { AgentUpdatePreflight } from '../../types/index.js';

interface AgentCompatibilityWarningModalProps {
  open: boolean;
  title: string;
  actionSummary: string;
  confirmLabel: string;
  preflight: AgentUpdatePreflight | null;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export const AgentCompatibilityWarningModal: React.FC<AgentCompatibilityWarningModalProps> = ({
  open,
  title,
  actionSummary,
  confirmLabel,
  preflight,
  busy = false,
  onCancel,
  onConfirm
}) => {
  if (!open || !preflight || typeof document === 'undefined') return null;

  return createPortal(
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      style={{ zIndex: 1200 }}
      onClick={() => !busy && onCancel()}
    >
      <div
        className="glass-modal glass-modal-md"
        style={{ width: '95vw' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title" style={{ color: 'var(--accent-warning)' }}>
            <AlertTriangle size={20} />
            <span>{title}</span>
          </div>
          <button
            type="button"
            className="btn-glass btn-icon"
            disabled={busy}
            onClick={onCancel}
            aria-label="Close compatibility warning"
          >
            <X size={18} />
          </button>
        </div>

        <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div
            style={{
              padding: '0.9rem 1.05rem',
              borderRadius: '8px',
              background: preflight.criticalCount > 0 ? 'rgba(239, 68, 68, 0.14)' : 'rgba(245, 158, 11, 0.14)',
              border: `1px solid ${preflight.criticalCount > 0 ? 'rgba(239, 68, 68, 0.42)' : 'rgba(245, 158, 11, 0.45)'}`,
              fontSize: '0.83rem',
              color: 'var(--text-main)',
              lineHeight: 1.55
            }}
          >
            <strong>
              ⚠️ Older / Unsupported Endpoint Warning ({preflight.atRiskCount} endpoint
              {preflight.atRiskCount === 1 ? '' : 's'}):
            </strong>{' '}
            {actionSummary} Minimum supported agent version is{' '}
            <code>v{preflight.minSupportedAgentVersion}</code> (target <code>v{preflight.targetVersion}</code>).
            <div style={{ marginTop: '0.35rem', color: 'var(--text-muted)' }}>
              Endpoints listed below are below the minimum supported threshold, have an unknown version, or run a
              legacy protocol. They will no longer be supported, may fail automated OTA self-updates, and{' '}
              <strong>risk losing connection</strong> unless updated or reinstalled manually first.
            </div>
          </div>

          <div
            className="glass-table-container"
            style={{ maxHeight: '260px', overflowY: 'auto' }}
          >
            <table className="glass-table glass-table-compact">
              <thead>
                <tr>
                  <th>Endpoint</th>
                  <th>Client</th>
                  <th>Version</th>
                  <th>Status</th>
                  <th>Compatibility Risk</th>
                </tr>
              </thead>
              <tbody>
                {preflight.atRiskDevices.map((dev) => (
                  <tr key={dev.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{dev.hostname}</div>
                      <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)', textTransform: 'capitalize' }}>
                        {dev.osType} • Proto v{dev.protocolVersion}
                      </div>
                    </td>
                    <td style={{ fontSize: '0.78rem' }}>{dev.tenantName}</td>
                    <td>
                      <span
                        className="status-pill"
                        style={{
                          fontSize: '0.7rem',
                          background:
                            dev.riskLevel === 'critical'
                              ? 'rgba(239, 68, 68, 0.16)'
                              : 'rgba(245, 158, 11, 0.16)',
                          color: dev.riskLevel === 'critical' ? 'var(--accent-danger)' : 'var(--accent-warning)',
                          border: `1px solid ${
                            dev.riskLevel === 'critical' ? 'rgba(239, 68, 68, 0.35)' : 'rgba(245, 158, 11, 0.38)'
                          }`
                        }}
                      >
                        {dev.companionVersion ? `v${dev.companionVersion}` : 'Unknown'}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.76rem', textTransform: 'capitalize' }}>{dev.status}</td>
                    <td style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>{dev.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.6rem', flexWrap: 'wrap' }}>
            <button type="button" className="btn-glass" disabled={busy} onClick={onCancel}>
              Cancel Update
            </button>
            <button
              type="button"
              className="btn-glass btn-primary"
              style={
                preflight.criticalCount > 0
                  ? { background: 'linear-gradient(135deg, #d97706 0%, #dc2626 100%)', border: 'none' }
                  : undefined
              }
              disabled={busy}
              onClick={onConfirm}
            >
              {busy ? 'Proceeding...' : confirmLabel}
            </button>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};
