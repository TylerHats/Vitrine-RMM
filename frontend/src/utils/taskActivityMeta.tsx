import React from 'react';
import {
  Bell,
  CalendarClock,
  CheckCircle2,
  Clock,
  Download,
  HardDrive,
  HeartPulse,
  KeyRound,
  Loader2,
  Package,
  PackageCheck,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Wrench,
  XCircle,
  Zap,
  type LucideIcon
} from 'lucide-react';
import type {
  TaskActivityItem,
  TaskActivityKind,
  TaskActivitySeverity
} from '../services/api.js';

export interface SeverityPalette {
  color: string;
  bg: string;
  border: string;
  label: string;
}

const SEVERITY_PALETTE: Record<TaskActivitySeverity, SeverityPalette> = {
  critical: {
    color: '#f87171',
    bg: 'rgba(239, 68, 68, 0.16)',
    border: 'rgba(239, 68, 68, 0.42)',
    label: 'Critical'
  },
  high: {
    color: '#fb923c',
    bg: 'rgba(249, 115, 22, 0.16)',
    border: 'rgba(249, 115, 22, 0.4)',
    label: 'High'
  },
  warning: {
    color: '#fbbf24',
    bg: 'rgba(245, 158, 11, 0.16)',
    border: 'rgba(245, 158, 11, 0.4)',
    label: 'Warning'
  },
  info: {
    color: '#38bdf8',
    bg: 'rgba(56, 189, 248, 0.14)',
    border: 'rgba(56, 189, 248, 0.36)',
    label: 'Info'
  },
  success: {
    color: '#34d399',
    bg: 'rgba(16, 185, 129, 0.14)',
    border: 'rgba(16, 185, 129, 0.36)',
    label: 'OK'
  }
};

export function getTaskSeverityPalette(
  severity?: TaskActivitySeverity,
  status?: TaskActivityItem['status']
): SeverityPalette {
  if (severity && SEVERITY_PALETTE[severity]) {
    return SEVERITY_PALETTE[severity];
  }
  if (status === 'failed') return SEVERITY_PALETTE.critical;
  if (status === 'completed') return SEVERITY_PALETTE.success;
  if (status === 'pending') return SEVERITY_PALETTE.warning;
  if (status === 'scheduled') return SEVERITY_PALETTE.info;
  return SEVERITY_PALETTE.info;
}

export function inferTaskKind(item: TaskActivityItem): TaskActivityKind {
  if (item.kind) return item.kind;
  switch (item.category) {
    case 'updates':
      return item.source === 'system_update' ? 'server_update' : 'agent_update';
    case 'patches':
      return item.source === 'software_deployment' ? 'software_deploy' : 'os_patch';
    case 'scripts':
      return item.source === 'remediation'
        ? 'remediation'
        : item.source === 'scheduled_automation'
          ? 'scheduled_script'
          : 'script';
    case 'backups':
      return 'backup';
    case 'compliance':
      return 'compliance';
    default:
      return 'remote_task';
  }
}

export function getTaskKindMeta(item: TaskActivityItem): {
  Icon: LucideIcon;
  label: string;
  palette: SeverityPalette;
} {
  const kind = inferTaskKind(item);
  const palette = getTaskSeverityPalette(item.severity, item.status);
  const isElevatedPatch =
    item.status === 'failed' ||
    item.severity === 'critical' ||
    item.severity === 'high' ||
    item.severity === 'warning';

  switch (kind) {
    case 'pending_reboot':
      return { Icon: RotateCcw, label: 'Pending Reboot', palette };
    case 'agent_update':
      return { Icon: Download, label: 'Agent Update', palette };
    case 'server_update':
      return { Icon: Download, label: 'Server Update', palette };
    case 'os_patch':
      return {
        Icon: isElevatedPatch ? ShieldAlert : PackageCheck,
        label: 'OS Patch',
        palette
      };
    case 'software_deploy':
      return { Icon: Package, label: 'Software', palette };
    case 'script':
      return { Icon: Terminal, label: 'Script', palette };
    case 'scheduled_script':
      return { Icon: CalendarClock, label: 'Scheduled Script', palette };
    case 'remediation':
      return { Icon: HeartPulse, label: 'Self-Healing', palette };
    case 'backup':
      return { Icon: HardDrive, label: 'Backup', palette };
    case 'compliance':
      return { Icon: ShieldCheck, label: 'Compliance', palette };
    case 'elevation':
      return { Icon: KeyRound, label: 'Elevation', palette };
    case 'wol':
      return { Icon: Zap, label: 'Wake-on-LAN', palette };
    case 'notice':
      return { Icon: Bell, label: 'Notice', palette };
    case 'offboard':
      return { Icon: Trash2, label: 'Offboarding', palette };
    default:
      return { Icon: Wrench, label: 'Remote Task', palette };
  }
}

export function renderTaskStatusPill(status: TaskActivityItem['status']): React.ReactElement {
  if (status === 'scheduled') {
    return (
      <span
        className="status-pill"
        style={{
          fontSize: '0.7rem',
          gap: '0.3rem',
          whiteSpace: 'nowrap',
          background: 'rgba(139, 92, 246, 0.16)',
          color: '#a78bfa',
          border: '1px solid rgba(139, 92, 246, 0.42)'
        }}
      >
        <CalendarClock size={12} /> Scheduled
      </span>
    );
  }
  if (status === 'pending') {
    return (
      <span className="status-pill status-reboot" style={{ fontSize: '0.7rem', gap: '0.3rem', whiteSpace: 'nowrap' }}>
        <Clock size={12} /> Pending
      </span>
    );
  }
  if (status === 'running') {
    return (
      <span
        className="status-pill"
        style={{
          fontSize: '0.7rem',
          gap: '0.3rem',
          whiteSpace: 'nowrap',
          background: 'rgba(56, 189, 248, 0.16)',
          color: 'var(--primary)',
          border: '1px solid rgba(56, 189, 248, 0.4)'
        }}
      >
        <Loader2 size={12} className="spin" /> Running
      </span>
    );
  }
  if (status === 'failed') {
    return (
      <span
        className="status-pill"
        style={{
          fontSize: '0.7rem',
          gap: '0.3rem',
          whiteSpace: 'nowrap',
          background: 'rgba(239, 68, 68, 0.16)',
          color: 'var(--accent-danger)',
          border: '1px solid rgba(239, 68, 68, 0.4)'
        }}
      >
        <XCircle size={12} /> Failed
      </span>
    );
  }
  return (
    <span className="status-pill status-online" style={{ fontSize: '0.7rem', gap: '0.3rem', whiteSpace: 'nowrap' }}>
      <CheckCircle2 size={12} /> Completed
    </span>
  );
}

export function renderTaskSeverityPill(
  severity?: TaskActivitySeverity,
  status?: TaskActivityItem['status']
): React.ReactElement | null {
  if (!severity || severity === 'info' || severity === 'success') return null;
  if (status === 'completed' && severity === 'warning') return null;
  const p = SEVERITY_PALETTE[severity];
  if (!p) return null;
  return (
    <span
      className="status-pill"
      style={{
        fontSize: '0.67rem',
        padding: '0.16rem 0.5rem',
        background: p.bg,
        color: p.color,
        border: `1px solid ${p.border}`,
        whiteSpace: 'nowrap'
      }}
    >
      {p.label}
    </span>
  );
}

export function formatTaskTimestamp(raw?: string | null): string {
  const s = String(raw || '').trim();
  if (!s) return '—';
  // SQLite CURRENT_TIMESTAMP produces "YYYY-MM-DD HH:MM:SS" in UTC without Z suffix
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(s) ? `${s.replace(' ', 'T')}Z` : s;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return s;
  return d.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}
