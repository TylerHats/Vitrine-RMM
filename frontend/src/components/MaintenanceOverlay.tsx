import React, { useEffect, useState } from 'react';
import { RefreshCw, ShieldCheck } from 'lucide-react';
import { fetchSystemUpdateProgress, type SystemUpdateProgress } from '../services/api.js';

interface MaintenanceOverlayProps {
  initialProgress: SystemUpdateProgress | null;
  onDismiss: () => void;
}

export const MaintenanceOverlay: React.FC<MaintenanceOverlayProps> = ({
  initialProgress,
  onDismiss
}) => {
  const [progress, setProgress] = useState<SystemUpdateProgress | null>(initialProgress);
  const [restartingState, setRestartingState] = useState<boolean>(Boolean(initialProgress?.restarting));
  const [reloading, setReloading] = useState(false);

  useEffect(() => {
    if (!initialProgress?.active) return;
    let cancelled = false;
    let sawRestart = Boolean(initialProgress.restarting);
    let sawOffline = false;

    const pollProgressOrHealth = async () => {
      if (cancelled) return;
      if (sawRestart || sawOffline) {
        try {
          const res = await fetch('/api/health', { cache: 'no-store' });
          if (res.ok) {
            const data = (await res.json()) as { maintenanceActive?: boolean };
            if (!data.maintenanceActive) {
              if (cancelled) return;
              setReloading(true);
              window.setTimeout(() => window.location.reload(), 900);
              return;
            }
          }
        } catch {
          sawOffline = true;
          if (!cancelled) setRestartingState(true);
        }
        return;
      }

      try {
        const next = await fetchSystemUpdateProgress();
        if (cancelled) return;
        setProgress(next);
        if (next.restarting) {
          sawRestart = true;
          setRestartingState(true);
          return;
        }
        if (!next.active) {
          if (next.phase === 'completed' || next.phase === 'idle') {
            onDismiss();
          }
        }
      } catch {
        // Server likely dropped connection to restart into the new build
        sawOffline = true;
        if (!cancelled) setRestartingState(true);
      }
    };

    const id = window.setInterval(() => {
      void pollProgressOrHealth();
    }, 1500);

    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [initialProgress, onDismiss]);

  if (!initialProgress?.active) return null;

  const pct = reloading ? 100 : restartingState ? 98 : Math.max(4, Math.min(100, progress?.percent ?? initialProgress.percent ?? 10));
  const isRollback = (progress?.operation || initialProgress.operation) === 'rollback';
  const title = reloading
    ? 'Update Complete — Reloading Console'
    : restartingState
      ? 'Restarting Vitrine Control Plane'
      : isRollback
        ? 'Rolling Back Vitrine RMM Server'
        : 'Updating Vitrine RMM Server';
  const label = reloading
    ? 'Service is back online and healthy. Reloading...'
    : restartingState
      ? 'Waiting for Vitrine RMM service and database migrations to finish restarting...'
      : progress?.label || initialProgress.label || 'Applying server update...';
  const logs = progress?.logs || initialProgress.logs || [];
  const targetVer = progress?.targetVersion || initialProgress.targetVersion;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 5000,
        background: 'rgba(2, 6, 23, 0.84)',
        backdropFilter: 'blur(10px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '1.25rem'
      }}
    >
      <div
        className="glass-card"
        style={{
          width: '100%',
          maxWidth: '580px',
          padding: '1.5rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '1rem',
          border: '1px solid var(--glass-border-highlight)',
          boxShadow: '0 24px 64px rgba(0, 0, 0, 0.6)'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: reloading ? 'rgba(16, 185, 129, 0.16)' : 'rgba(56, 189, 248, 0.14)',
              border: `1px solid ${reloading ? 'rgba(16, 185, 129, 0.4)' : 'rgba(56, 189, 248, 0.35)'}`,
              color: reloading ? '#34d399' : 'var(--primary)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0
            }}
          >
            {reloading ? <ShieldCheck size={20} /> : <RefreshCw size={20} className="spin" />}
          </div>
          <div style={{ minWidth: 0, flex: 1 }}>
            <h3 style={{ margin: 0, fontSize: '1.08rem', fontWeight: 700, color: 'var(--text-main)' }}>
              {title}
            </h3>
            <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
              {targetVer ? `Target: ${targetVer} • ` : ''}Actions are temporarily paused to prevent data loss.
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.8rem' }}>
            <span style={{ color: 'var(--text-main)', fontWeight: 500 }}>{label}</span>
            <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--primary)' }}>
              {pct}%
            </span>
          </div>
          <div style={{ width: '100%', height: '8px', borderRadius: '999px', background: 'rgba(148, 163, 184, 0.18)', overflow: 'hidden' }}>
            <div
              style={{
                width: `${pct}%`,
                height: '100%',
                borderRadius: '999px',
                background: reloading ? '#10b981' : 'linear-gradient(90deg, var(--primary), #6366f1)',
                transition: 'width 0.35s ease'
              }}
            />
          </div>
        </div>

        {logs.length > 0 && (
          <pre
            style={{
              margin: 0,
              padding: '0.7rem 0.85rem',
              borderRadius: '8px',
              background: 'rgba(2, 6, 23, 0.72)',
              border: '1px solid var(--glass-border)',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.72rem',
              lineHeight: 1.45,
              maxHeight: '180px',
              overflowY: 'auto',
              color: 'var(--text-muted)',
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word'
            }}
          >
            {logs.join('\n')}
          </pre>
        )}

        {progress?.error && !progress.active && !restartingState && !reloading && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', padding: '0.65rem 0.8rem', borderRadius: '8px', background: 'rgba(239, 68, 68, 0.12)', border: '1px solid rgba(239, 68, 68, 0.35)', fontSize: '0.78rem', color: '#f87171' }}>
            <span>{progress.error}</span>
            <button type="button" className="btn-glass" style={{ fontSize: '0.72rem', padding: '0.25rem 0.65rem' }} onClick={onDismiss}>
              Dismiss
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
