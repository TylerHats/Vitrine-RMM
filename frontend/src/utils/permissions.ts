import { AuthUser } from '../types/index.js';

export const ALL_GRANULAR_PERMISSIONS = [
  'devices:read',
  'devices:manage',
  'remote:connect',
  'remote:unattended',
  'remote:elevate',
  'scripts:run',
  'scripts:write',
  'automations:manage',
  'patches:approve',
  'software:deploy',
  'laps:reveal',
  'laps:rotate',
  'policies:write',
  'alerts:read',
  'alerts:triage',
  'docs:read',
  'docs:write',
  'psa:manage',
  'users:manage',
  'backups:manage',
  'settings:write',
  'audit:export'
] as const;


const MUTATION_PERMISSIONS = new Set<string>([
  'devices:manage',
  'remote:connect',
  'remote:unattended',
  'remote:elevate',
  'scripts:run',
  'scripts:write',
  'automations:manage',
  'patches:approve',
  'software:deploy',
  'laps:reveal',
  'laps:rotate',
  'policies:write',
  'alerts:triage',
  'docs:write',
  'psa:manage',
  'users:manage',
  'backups:manage',
  'settings:write'
]);

export function isSuperAdmin(user?: AuthUser | { role?: string | null } | null): boolean {
  if (!user) return false;
  const role = String(user.role || '').toLowerCase();
  return role === 'msp_super_admin' || role === 'super_admin' || role === 'admin';
}

export function isTechnicianOrAbove(user?: AuthUser | { role?: string | null } | null): boolean {
  if (!user) return false;
  if (isSuperAdmin(user)) return true;
  const role = String(user.role || '').toLowerCase();
  return role === 'technician' || role === 'msp_tech' || role === 'senior_tech' || role === 'support_tech';
}

export function isReadOnlyUser(user?: AuthUser | { role?: string | null } | null): boolean {
  if (!user) return true;
  const role = String(user.role || '').toLowerCase();
  return role === 'client_admin' || role === 'auditor' || role === 'readonly';
}

const ADMIN_ONLY_FALLBACK_PERMISSIONS = new Set<string>([
  'users:manage',
  'settings:write',
  'backups:manage',
  'audit:export',
  'laps:reveal',
  'laps:rotate',
  'remote:elevate',
  'remote:unattended',
  'policies:write'
]);

export function hasPermission(user: AuthUser | null | undefined, permission: string): boolean {
  if (!user) return false;
  if (isSuperAdmin(user)) return true;
  const perms = user.permissions;
  if (Array.isArray(perms)) {
    if (perms.includes('*') || perms.includes(permission)) return true;
    if (permission === 'alerts:read' && perms.includes('alerts:triage')) return true;
    if (permission === 'docs:read' && perms.includes('docs:write')) return true;
    if (permission === 'devices:read' && perms.includes('devices:manage')) return true;
    if (permission === 'scripts:run' && perms.includes('scripts:write')) return true;
    return false;
  }
  if (isReadOnlyUser(user)) {
    const role = String(user.role || '').toLowerCase();
    return permission === 'devices:read' || (role === 'auditor' && permission === 'audit:export');
  }
  if (ADMIN_ONLY_FALLBACK_PERMISSIONS.has(permission)) {
    return false;
  }
  return isTechnicianOrAbove(user);
}

export function canMutateFleet(user?: AuthUser | null): boolean {
  if (!user) return false;
  if (isSuperAdmin(user)) return true;
  if (Array.isArray(user.permissions)) {
    return user.permissions.includes('*') || user.permissions.some((perm) => MUTATION_PERMISSIONS.has(perm));
  }
  if (isReadOnlyUser(user)) return false;
  return isTechnicianOrAbove(user);
}
