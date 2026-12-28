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

export const PERMISSION_DESCRIPTIONS: Record<string, string> = {
  'devices:read': 'View devices and inventory',
  'devices:manage': 'Modify or offboard devices',
  'remote:connect': 'Start interactive remote control sessions',
  'remote:unattended': 'Start unattended Ghost Sessions or bypass consent',
  'remote:elevate': 'Elevate remote session privileges',
  'scripts:run': 'Execute existing automation scripts',
  'scripts:write': 'Create and edit automation scripts',
  'automations:manage': 'Manage schedules and automation rules',
  'patches:approve': 'Approve, scan, and roll back updates',
  'software:deploy': 'Deploy and manage software packages',
  'laps:reveal': 'Reveal stored admin passwords and recovery keys',
  'laps:rotate': 'Rotate local admin passwords',
  'policies:write': 'Create and modify endpoint policies',
  'alerts:read': 'View alerts and monitoring status',
  'alerts:triage': 'Acknowledge and resolve alerts',
  'docs:read': 'View documentation and runbooks',
  'docs:write': 'Create and edit documentation',
  'psa:manage': 'Manage ticketing and PSA sync',
  'users:manage': 'Manage users, roles, and access',
  'backups:manage': 'Manage system and endpoint backups',
  'settings:write': 'Modify system configuration and modules',
  'audit:export': 'View and export audit logs'
};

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
