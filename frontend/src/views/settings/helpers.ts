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
  agents: ['localMesh', 'meshServers'],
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
  'localMesh',
  'meshServers',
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
  return /^(error(?!-)\b|failed\b|unable\b|cannot\b|invalid\b|forbidden\b|unauthorized\b|denied\b|rejected\b|offsite (replication|browse) failed|upload rejected|restore (blocked|error)|rollback (failed|error)|agent rebuild\/re-sign (failed|error)|sync (encountered|failed)|oidc discovery failed|verification failed|update (did not|error)|must\b|enter\b|select\b|new password|missing|⚠️)/i.test(
    msg.trim()
  );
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

export function parseMeshTokenPair(raw?: string | null): {
  user: string;
  pass: string;
  isMasked: boolean;
  isCombinedOnly: boolean;
} {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { user: '', pass: '', isMasked: false, isCombinedOnly: false };
  if (/^[•*]{4,}$/.test(trimmed)) return { user: '', pass: '', isMasked: true, isCombinedOnly: false };
  if (trimmed.startsWith('~t:')) {
    const rest = trimmed.slice(3);
    const sepIdx = rest.search(/[:,\s]/);
    if (sepIdx > 0) {
      return {
        user: trimmed.slice(0, 3 + sepIdx),
        pass: rest.slice(sepIdx + 1).trim(),
        isMasked: false,
        isCombinedOnly: false
      };
    }
    return { user: trimmed, pass: '', isMasked: false, isCombinedOnly: false };
  }
  if (trimmed.includes(':') && !trimmed.startsWith('c=')) {
    const idx = trimmed.indexOf(':');
    return {
      user: trimmed.slice(0, idx),
      pass: trimmed.slice(idx + 1),
      isMasked: false,
      isCombinedOnly: false
    };
  }
  return { user: '', pass: '', isMasked: false, isCombinedOnly: true };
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
