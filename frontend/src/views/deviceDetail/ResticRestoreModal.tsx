import React, { useEffect, useState } from 'react';
import { AlertTriangle, HardDrive, X } from 'lucide-react';
import type { ResticRestoreRequest } from './types.js';

interface ResticRestoreModalProps {
  request: ResticRestoreRequest | null;
  hostname: string;
  loading: boolean;
  onClose: () => void;
  onConfirm: (restorePath: string) => Promise<void>;
}

const ResticRestoreModalInner: React.FC<{
  request: ResticRestoreRequest;
  hostname: string;
  loading: boolean;
  onClose: () => void;
  onConfirm: (restorePath: string) => Promise<void>;
}> = ({ request, hostname, loading, onClose, onConfirm }) => {
  const [restorePath, setRestorePath] = useState(request.defaultPath);
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !loading) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [loading, onClose]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = restorePath.trim();
    if (!trimmed) {
      setValidationError('Destination directory is required.');
      return;
    }
    setValidationError(null);
    await onConfirm(trimmed);
  };

  const fileCount = request.includePaths?.length || 0;

  return (
    <div className="modal-backdrop" style={{ zIndex: 9994 }} onClick={() => !loading && onClose()}>
      <div
        className="glass-modal glass-modal-sm"
        role="dialog"
        aria-modal="true"
        aria-labelledby="restic-restore-modal-title"
        style={{ border: '1px solid rgba(245, 158, 11, 0.35)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title" id="restic-restore-modal-title">
            <HardDrive size={18} color="var(--accent-warning)" />
            <span>Restore Backup Snapshot</span>
          </div>
          <button type="button" className="btn-glass btn-icon" onClick={onClose} disabled={loading} aria-label="Close modal">
            <X size={18} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
            <div
              style={{
                background: 'rgba(245, 158, 11, 0.12)',
                border: '1px solid rgba(245, 158, 11, 0.35)',
                padding: '0.75rem 0.9rem',
                borderRadius: '8px',
                fontSize: '0.82rem',
                color: 'var(--text-main)',
                display: 'flex',
                alignItems: 'flex-start',
                gap: '0.5rem',
                lineHeight: 1.45
              }}
            >
              <AlertTriangle size={16} color="var(--accent-warning)" style={{ flexShrink: 0, marginTop: '0.1rem' }} />
              <div>
                {fileCount > 0
                  ? `Restore ${fileCount} selected file(s) from snapshot ${request.snapshotId} onto ${hostname}. Existing files at the destination path may be overwritten.`
                  : `Restore full snapshot ${request.snapshotId} onto ${hostname}. Existing files at the destination path may be overwritten.`}
              </div>
            </div>

            <div className="form-group">
              <label className="form-label">Destination Directory on {hostname}</label>
              <input
                type="text"
                className="glass-input"
                autoFocus
                value={restorePath}
                onChange={(e) => {
                  setRestorePath(e.target.value);
                  if (validationError) setValidationError(null);
                }}
                disabled={loading}
                placeholder={request.defaultPath}
              />
              {validationError && (
                <div style={{ fontSize: '0.74rem', color: 'var(--accent-danger)', marginTop: '0.25rem' }}>
                  {validationError}
                </div>
              )}
            </div>
          </div>

          <div className="modal-footer" style={{ marginTop: '0.5rem' }}>
            <button type="button" className="btn-glass" onClick={onClose} disabled={loading}>
              Cancel
            </button>
            <button
              type="submit"
              className="btn-glass"
              disabled={loading || !restorePath.trim()}
              style={{
                background: 'rgba(245, 158, 11, 0.16)',
                borderColor: 'rgba(245, 158, 11, 0.45)',
                color: 'var(--accent-warning)',
                fontWeight: 600
              }}
            >
              {loading ? 'Restoring...' : 'Confirm & Restore'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export const ResticRestoreModal: React.FC<ResticRestoreModalProps> = ({
  request,
  hostname,
  loading,
  onClose,
  onConfirm
}) => {
  if (!request) return null;
  const modalKey = `${request.snapshotId}:${request.includePaths?.join('|') || 'full'}`;
  return (
    <ResticRestoreModalInner
      key={modalKey}
      request={request}
      hostname={hostname}
      loading={loading}
      onClose={onClose}
      onConfirm={onConfirm}
    />
  );
};
