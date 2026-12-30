import type { Tenant } from '../../types/index.js';
import type {
  ConcreteSettingsSectionId,
  SettingsResourceKey,
  SettingsSectionId,
  SettingsTabDescriptor
} from './types.js';

export const SETTINGS_TABS: readonly SettingsTabDescriptor[] = [
  { id: 'users', label: 'Users, Clients & Roles' },
  { id: 'modules', label: 'Feature Modules' },
  { id: 'branding', label: 'Branding & Portal' },
  { id: 'agents', label: 'Code Signing, Proxy & Remote Engine' },
  { id: 'security', label: 'MFA & API Keys' },
  { id: 'policies', label: 'Fields, Windows & Backup Policies' },
  { id: 'notifications', label: 'SSO, PSA & SMTP' },
  { id: 'updates', label: 'Updates & System Backups' },
  { id: 'all', label: 'All Sections' }
];

export const SETTINGS_SECTION_IDS: readonly SettingsSectionId[] = SETTINGS_TABS.map((t) => t.id);

export function formatServerUptime(seconds?: number | null): string {
  if (seconds === null || seconds === undefined) return 'Online';
  const raw = Number(seconds);
  if (!Number.isFinite(raw) || raw < 0) return 'Online';
  const total = Math.floor(raw);
  if (total < 60) return `${total}s`;
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const parts: string[] = [];
  if (days > 0) {
    parts.push(`${days}d`);
    if (hours > 0 || mins > 0) parts.push(`${hours}h`);
    if (mins > 0) parts.push(`${mins}m`);
  } else if (hours > 0) {
    parts.push(`${hours}h`);
    if (mins > 0) parts.push(`${mins}m`);
  } else {
    parts.push(`${mins}m`);
  }
  return parts.join(' ');
}

export const SAVEABLE_SECTIONS: ReadonlySet<SettingsSectionId> = new Set([
  'branding',
  'agents',
  'notifications',
  'updates',
  'all'
]);

export const TAB_REQUIRED_RESOURCES: Record<ConcreteSettingsSectionId, SettingsResourceKey[]> = {
  users: ['users', 'activeSessions', 'customRoles', 'tenants', 'relays'],
  modules: ['amtStatus'],
  branding: ['quicksupportPolicy'],
  agents: [],
  security: ['mfaEnrollment', 'apiKeys', 'tenants'],
  policies: ['customFields', 'maintenanceWindows', 'backupPolicies', 'tenants'],
  notifications: [],
  updates: ['systemBackups', 'updaterStatus', 'systemHealth', 'tenants']
};

export const ALL_SETTINGS_RESOURCES: SettingsResourceKey[] = [
  'users',
  'activeSessions',
  'customRoles',
  'tenants',
  'relays',
  'amtStatus',
  'quicksupportPolicy',
  'mfaEnrollment',
  'apiKeys',
  'customFields',
  'maintenanceWindows',
  'backupPolicies',
  'systemBackups',
  'updaterStatus',
  'systemHealth'
];

export function isErrorMessage(msg?: string | null): boolean {
  if (!msg) return false;
  return /^(error(?!-)\b|failed\b|unable\b|cannot\b|invalid\b|forbidden\b|unauthorized\b|denied\b|rejected\b|offsite (replication|browse) failed|upload rejected|restore (blocked|error)|rollback (failed|error)|agent rebuild\/re-sign (failed|error)|sync (encountered|failed)|oidc (discovery|check) failed|verification failed|update (did not|error)|must\b|enter\b|select\b|new password|missing|⚠️)/i.test(
    msg.trim()
  );
}

export function resolveOidcCallbackUrl(customDomain?: string | null): string {
  const configured = String(customDomain || '').trim();
  if (configured) {
    try {
      if (/^https?:\/\//i.test(configured)) {
        const parsed = new URL(configured);
        return `${parsed.protocol}//${parsed.host}/api/auth/oidc/callback`;
      }
      const cleanHost = configured.split('/')[0].trim();
      if (/^[a-zA-Z0-9.:[\]-]+$/.test(cleanHost)) {
        return `https://${cleanHost}/api/auth/oidc/callback`;
      }
    } catch {
      // Fall through to current browser origin
    }
  }
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'https://rmm.yourdomain.com';
  return `${origin}/api/auth/oidc/callback`;
}

export function getErrorMessage(err: unknown, fallback = 'Unknown error'): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err.trim()) return err;
  if (err && typeof err === 'object' && 'error' in err) {
    const raw = (err as { error?: unknown }).error;
    if (typeof raw === 'string' && raw.trim()) return raw;
  }
  return fallback;
}

export function extractApiError(res: unknown, fallback = 'Request rejected'): string {
  if (res && typeof res === 'object' && 'error' in res) {
    const raw = (res as { error?: unknown }).error;
    if (typeof raw === 'string' && raw.trim()) return raw;
  }
  return fallback;
}

export function isMfaRequiredResponse(res: unknown): boolean {
  return Boolean(
    res &&
      typeof res === 'object' &&
      'mfaRequired' in res &&
      (res as { mfaRequired?: unknown }).mfaRequired
  );
}

export function formatFieldOptionsForEditor(raw?: string | null): string {
  if (!raw) return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed.map((v) => String(v).trim()).filter(Boolean).join(', ');
      }
    } catch {
      // Fallback to raw text
    }
  }
  return trimmed;
}

export function serializeFieldOptionsFromEditor(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '[]';
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return JSON.stringify(parsed.map((v) => String(v).trim()).filter(Boolean));
      }
    } catch {
      // Treat as comma-separated list
    }
  }
  return JSON.stringify(
    trimmed
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
}

/**
 * Normalize legacy or display-only installer download roles to real backend RBAC tiers.
 */
export function normalizeInstallerDownloadRole(role?: string | null): 'technician' | 'super_admin' {
  const normalized = String(role || '').trim().toLowerCase();
  if (normalized === 'super_admin' || normalized === 'msp_super_admin' || normalized === 'admin') {
    return 'super_admin';
  }
  return 'technician';
}

export function formatDateTimeLocalInput(iso?: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function parseLocalDateToIso(val: string): string | null {
  const trimmed = val.trim();
  if (!trimmed) return null;
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
}

export function formatSafeLocaleDate(value?: string | null): string {
  if (!value) return '—';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return '—';
  return parsed.toLocaleString();
}

export function isAssignableTenant(tenant: Tenant): boolean {
  return !tenant.is_system_sandbox && tenant.lifecycle_state !== 'archived';
}
