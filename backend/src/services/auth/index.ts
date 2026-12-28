import crypto from 'crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { db, getDbMetadataGeneration } from '../../db/index.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  deriveVaultSubkey,
  hashPasswordScrypt,
  hashPasswordScryptAsync,
  verifyPasswordScrypt,
  verifyPasswordScryptAsync,
  generateRandomBase32,
  verifyTotp,
  buildOtpAuthUri,
  hmacSignToken,
  hmacVerifyToken
} from '../vault/index.js';
import { generateQrCodeSvg } from './qrcode.js';

export const SESSION_COOKIE_NAME = 'vitrine_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const MFA_STEPUP_TTL_MS = 10 * 60 * 1000; // 10 minutes

export const ALLOWED_USER_ROLES = new Set([
  'msp_super_admin',
  'super_admin',
  'admin',
  'technician',
  'client_admin',
  'auditor'
]);

export interface AuthenticatedUser {
  id: string;
  username: string;
  email: string;
  role: 'msp_super_admin' | 'super_admin' | 'technician' | 'client_admin' | 'auditor' | string;
  tenant_id: string | null;
  totp_enabled: boolean;
  totp_confirmed?: boolean;
  custom_role_id?: string | null;
  custom_role_name?: string | null;
  permissions?: string[];
  allowed_tenant_ids?: string[];
  is_api_key?: boolean;
}

export interface AuthContext {
  user: AuthenticatedUser;
  tokenHash: string;
  rawToken: string;
  authSource: 'cookie' | 'bearer' | 'api_key' | 'ws_ticket';
  mfaVerified: boolean;
  mfaVerifiedUntil: string | null;
  mfaEnrollmentOnly?: boolean;
  isApiKey?: boolean;
  /** 'oidc' when created by SSO; 'passkey' when created by WebAuthn/FIDO2 passkey. */
  authMethod?: 'password' | 'oidc' | 'passkey';
}

declare module 'fastify' {
  interface FastifyRequest {
    auth?: AuthContext | null;
    guestGrantId?: string | null;
  }
}

// ============================================================================
// Sliding-Window Rate Limiter (Per-Bucket Window Tracking)
// ============================================================================
interface RateBucket {
  timestamps: number[];
  windowMs: number;
}

const MAX_RATE_BUCKETS = 10_000;
const MAX_AUTH_LOCKOUT_BUCKETS = 10_000;
const MAX_USED_NONCES = 20_000;
const MAX_API_KEY_FLUSH_CACHE = 5_000;
const rateBuckets = new Map<string, RateBucket>();
const authLockoutBuckets = new Map<string, RateBucket>();
const usedWsNonces = new Map<string, number>();
const usedLoginMfaNonces = new Map<string, number>();
const apiKeyLastUsedFlushMs = new Map<string, number>();

function isAuthLockoutBucket(bucketKey: string): boolean {
  return (
    bucketKey.startsWith('login:') ||
    bucketKey.startsWith('mfa:') ||
    bucketKey.startsWith('pwreset-') ||
    bucketKey.startsWith('setup-') ||
    bucketKey.startsWith('pk-login-') ||
    bucketKey.startsWith('qs-')
  );
}

function recordNonceWithCap(map: Map<string, number>, nonce: string, expiresAtMs: number, nowMs: number): void {
  for (const [n, exp] of map.entries()) {
    if (exp <= nowMs) map.delete(n);
  }
  while (map.size >= MAX_USED_NONCES) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
  map.set(nonce, expiresAtMs);
}

// Monotonic epoch incremented on session/user/role revocation so active WebSockets
// can re-validate immediately without hitting SQLite on every terminal frame.
let authRevocationEpoch = 1;

export function getAuthEpoch(): number {
  return authRevocationEpoch;
}

export function bumpAuthEpoch(): void {
  authRevocationEpoch++;
}

function getMetadataCacheEpochKey(): string {
  return `${authRevocationEpoch}:${getDbMetadataGeneration()}`;
}

let cachedSettingsEpochKey = '';
let cachedSettingsRow: Record<string, any> | null = null;

/**
 * Return an epoch-cached snapshot of the `settings` singleton row, automatically
 * invalidated on any DB write touching `settings`, `reopenDatabase()`, or `bumpAuthEpoch()`.
 */
export function getCachedSettingsRow<T = Record<string, any>>(): T {
  const epochKey = getMetadataCacheEpochKey();
  if (cachedSettingsEpochKey === epochKey && cachedSettingsRow) {
    return { ...cachedSettingsRow } as T;
  }
  try {
    const row = db.prepare('SELECT * FROM settings WHERE id = 1').get() as Record<string, any> | undefined;
    if (row) {
      cachedSettingsRow = row;
      cachedSettingsEpochKey = epochKey;
      return { ...row } as T;
    }
  } catch {
    // Ignore missing settings table/columns during initial bootstrap
  }
  return {} as T;
}

interface CachedCustomRoleEntry {
  id: string;
  name: string;
  base_tier: string;
  permissions: string[] | null;
  allowed_tenant_ids: string[];
  is_system: number;
}

let cachedCustomRolesEpochKey = '';
let cachedCustomRolesById: Map<string, CachedCustomRoleEntry> | null = null;
let cachedSystemRolesByTier: Map<string, CachedCustomRoleEntry> | null = null;

function getCachedCustomRoles(): {
  byId: Map<string, CachedCustomRoleEntry>;
  systemByTier: Map<string, CachedCustomRoleEntry>;
} {
  const epochKey = getMetadataCacheEpochKey();
  if (cachedCustomRolesEpochKey === epochKey && cachedCustomRolesById && cachedSystemRolesByTier) {
    return { byId: cachedCustomRolesById, systemByTier: cachedSystemRolesByTier };
  }
  const byId = new Map<string, CachedCustomRoleEntry>();
  const systemByTier = new Map<string, CachedCustomRoleEntry>();
  try {
    const rows = db
      .prepare(
        `SELECT id, name, base_tier, permissions_json, allowed_tenant_ids_json, is_system
         FROM custom_roles
         ORDER BY CASE id
           WHEN 'role-senior-tech' THEN 0
           WHEN 'role-security-auditor' THEN 0
           WHEN 'role-client-admin' THEN 0
           ELSE 1
         END, rowid ASC`
      )
      .all() as Array<{
        id: string;
        name: string;
        base_tier?: string;
        permissions_json?: string | null;
        allowed_tenant_ids_json?: string | null;
        is_system?: number;
      }>;
    for (const r of rows) {
      let perms: string[] | null = null;
      let tenants: string[] = [];
      try {
        if (r.permissions_json) {
          const parsed = JSON.parse(r.permissions_json);
          if (Array.isArray(parsed)) perms = parsed;
        }
      } catch {}
      try {
        if (r.allowed_tenant_ids_json) {
          const parsed = JSON.parse(r.allowed_tenant_ids_json);
          if (Array.isArray(parsed)) tenants = parsed;
        }
      } catch {}
      const entry: CachedCustomRoleEntry = {
        id: r.id,
        name: r.name,
        base_tier: String(r.base_tier || '').trim().toLowerCase(),
        permissions: perms,
        allowed_tenant_ids: tenants,
        is_system: Number(r.is_system || 0)
      };
      byId.set(r.id, entry);
      if (entry.is_system === 1 && entry.base_tier && !systemByTier.has(entry.base_tier)) {
        systemByTier.set(entry.base_tier, entry);
      }
    }
    if (rows.length > 0) {
      cachedCustomRolesById = byId;
      cachedCustomRolesEpochKey = epochKey;
      cachedSystemRolesByTier = systemByTier;
    }
  } catch {
    // Ignore missing custom_roles table during bootstrap
  }
  return { byId, systemByTier };
}

// Background sweep so expired nonces, idle rate buckets, and stale sessions are reclaimed
setInterval(() => {
  const now = Date.now();
  for (const [k, b] of rateBuckets.entries()) {
    const bCutoff = now - b.windowMs;
    const pruned = b.timestamps.filter((ts) => ts > bCutoff);
    if (pruned.length === 0) rateBuckets.delete(k);
    else rateBuckets.set(k, { timestamps: pruned, windowMs: b.windowMs });
  }
  for (const [k, b] of authLockoutBuckets.entries()) {
    const bCutoff = now - b.windowMs;
    const pruned = b.timestamps.filter((ts) => ts > bCutoff);
    if (pruned.length === 0) authLockoutBuckets.delete(k);
    else authLockoutBuckets.set(k, { timestamps: pruned, windowMs: b.windowMs });
  }
  for (const [n, exp] of usedWsNonces.entries()) {
    if (exp <= now) usedWsNonces.delete(n);
  }
  for (const [n, exp] of usedLoginMfaNonces.entries()) {
    if (exp <= now) usedLoginMfaNonces.delete(n);
  }
  for (const [kId, ts] of apiKeyLastUsedFlushMs.entries()) {
    if (now - ts >= 5 * 60_000) apiKeyLastUsedFlushMs.delete(kId);
  }
  try {
    db.prepare('DELETE FROM auth_sessions WHERE expires_at <= ?').run(new Date(now).toISOString());
  } catch {
    // DB may not be initialized yet
  }
}, 5 * 60_000).unref();

export function checkRateLimit(
  bucketKey: string,
  maxRequests: number,
  windowMs: number
): {
  allowed: boolean;
  retryAfterSec: number;
} {
  const now = Date.now();
  const cutoff = now - windowMs;
  const targetMap = isAuthLockoutBucket(bucketKey) ? authLockoutBuckets : rateBuckets;
  const maxEntries = targetMap === authLockoutBuckets ? MAX_AUTH_LOCKOUT_BUCKETS : MAX_RATE_BUCKETS;
  const bucket = targetMap.get(bucketKey);
  const existing = (bucket?.timestamps || []).filter((ts) => ts > cutoff);

  if (existing.length >= maxRequests) {
    const retryAfterSec = Math.max(1, Math.ceil((existing[0] + windowMs - now) / 1000));
    targetMap.set(bucketKey, { timestamps: existing, windowMs });
    return { allowed: false, retryAfterSec };
  }

  existing.push(now);
  targetMap.set(bucketKey, { timestamps: existing, windowMs });

  // Periodic cleanup honoring each bucket's own windowMs + hard cap eviction
  if (targetMap.size > 4000) {
    for (const [k, b] of targetMap.entries()) {
      const bCutoff = now - b.windowMs;
      const pruned = b.timestamps.filter((ts) => ts > bCutoff);
      if (pruned.length === 0) targetMap.delete(k);
      else targetMap.set(k, { timestamps: pruned, windowMs: b.windowMs });
    }
    while (targetMap.size > maxEntries) {
      const oldestKey = targetMap.keys().next().value;
      if (oldestKey === undefined) break;
      targetMap.delete(oldestKey);
    }
  }

  return { allowed: true, retryAfterSec: 0 };
}

// ============================================================================
// Role, Custom Permission Matrix & Tenant Authorization Helpers
// ============================================================================
export function isSuperAdminRole(role?: string | null): boolean {
  return role === 'msp_super_admin' || role === 'super_admin' || role === 'admin';
}

export function isTechnicianOrAbove(role?: string | null): boolean {
  return isSuperAdminRole(role) || role === 'technician' || role === 'msp_tech';
}

export function isReadOnlyRole(role?: string | null): boolean {
  return role === 'client_admin' || role === 'auditor';
}

export function normalizeAndValidateRole(role?: string | null): string {
  const clean = String(role || '').trim().toLowerCase();
  if (!ALLOWED_USER_ROLES.has(clean)) {
    throw new Error(
      `Invalid role '${role}'. Allowed roles: msp_super_admin, super_admin, technician, client_admin, auditor.`
    );
  }
  return clean;
}

const DEFAULT_ROLE_PERMISSIONS: Record<string, string[]> = {
  technician: [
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
    'alerts:triage',
    'docs:write',
    'psa:manage',
    'audit:export'
  ],
  client_admin: ['devices:read'],
  auditor: ['devices:read', 'audit:export']
};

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

const PERMISSION_SCOPE_ALIASES: Record<string, string> = {
  'read:devices': 'devices:read',
  'devices.read': 'devices:read',
  'devices.view': 'devices:read',
  'write:devices': 'devices:manage',
  'devices.write': 'devices:manage',
  'devices.manage': 'devices:manage',
  'remote.connect': 'remote:connect',
  'connect:remote': 'remote:connect',
  'remote.unattended': 'remote:unattended',
  'remote.elevate': 'remote:elevate',
  'run:scripts': 'scripts:run',
  'scripts.run': 'scripts:run',
  'write:scripts': 'scripts:write',
  'scripts.write': 'scripts:write',
  'scripts.manage': 'scripts:write',
  'automations.manage': 'automations:manage',
  'automations.write': 'automations:manage',
  'patches.approve': 'patches:approve',
  'patches.manage': 'patches:approve',
  'software.deploy': 'software:deploy',
  'software.manage': 'software:deploy',
  'laps.reveal': 'laps:reveal',
  'secrets.reveal': 'laps:reveal',
  'laps.rotate': 'laps:rotate',
  'policies.write': 'policies:write',
  'policies.manage': 'policies:write',
  'read:alerts': 'alerts:read',
  'alerts.read': 'alerts:read',
  'alerts.view': 'alerts:read',
  'write:alerts': 'alerts:triage',
  'alerts.manage': 'alerts:triage',
  'alerts.triage': 'alerts:triage',
  'docs.view': 'docs:read',
  'docs.read': 'docs:read',
  'read:docs': 'docs:read',
  'docs.write': 'docs:write',
  'docs.manage': 'docs:write',
  'write:docs': 'docs:write',
  'psa.manage': 'psa:manage',
  'psa.write': 'psa:manage',
  'users.manage': 'users:manage',
  'users.write': 'users:manage',
  'backups.manage': 'backups:manage',
  'backups.write': 'backups:manage',
  'settings.write': 'settings:write',
  'settings.manage': 'settings:write',
  'audit.export': 'audit:export',
  'audit.read': 'audit:export',
  'audit.view': 'audit:export'
};

export function normalizePermissionScope(scope: string): string {
  const clean = String(scope || '').trim().toLowerCase();
  return PERMISSION_SCOPE_ALIASES[clean] || clean;
}

export const normalizePermissionKey = normalizePermissionScope;

export function normalizePermissionScopes(scopes: string[] | null | undefined): string[] {
  if (!Array.isArray(scopes)) return [];
  const dedup = new Set<string>();
  for (const s of scopes) {
    const norm = normalizePermissionScope(s);
    if (norm) dedup.add(norm);
  }
  return Array.from(dedup);
}

export function resolveEffectivePermissions(
  role: string,
  customPermissions?: string[] | null
): string[] {
  if (isSuperAdminRole(role)) {
    return [...ALL_GRANULAR_PERMISSIONS];
  }
  if (Array.isArray(customPermissions)) {
    return normalizePermissionScopes(customPermissions);
  }
  return DEFAULT_ROLE_PERMISSIONS[role] || ['devices:read'];
}

export function hasUserPermission(
  user: AuthenticatedUser | null | undefined,
  permission: string
): boolean {
  if (!user) return false;
  if (isSuperAdminRole(user.role) && !user.is_api_key) return true;
  const normalizedTarget = normalizePermissionScope(permission);
  const perms = normalizePermissionScopes(
    user.permissions || resolveEffectivePermissions(user.role)
  );
  if (perms.includes(normalizedTarget) || perms.includes('*')) return true;
  if (normalizedTarget === 'alerts:read' && perms.includes('alerts:triage')) return true;
  if (normalizedTarget === 'docs:read' && perms.includes('docs:write')) return true;
  if (normalizedTarget === 'devices:read' && perms.includes('devices:manage')) return true;
  if (normalizedTarget === 'scripts:run' && perms.includes('scripts:write')) return true;
  return false;
}

export function canUserAccessTenant(
  user: AuthenticatedUser | null | undefined,
  tenantId?: string | null
): boolean {
  if (!user) return false;

  // Tenant-pinned accounts or API keys are strictly confined to their assigned tenant
  if (user.tenant_id && (!isSuperAdminRole(user.role) || user.is_api_key)) {
    return Boolean(tenantId && user.tenant_id === tenantId);
  }

  // Multi-tenant custom role or explicit tenant allowlist
  if (Array.isArray(user.allowed_tenant_ids) && user.allowed_tenant_ids.length > 0) {
    return Boolean(tenantId && user.allowed_tenant_ids.includes(tenantId));
  }

  if (isSuperAdminRole(user.role) && !user.is_api_key) return true;

  // Global (unpinned) technicians, super-admin API keys, and MSP-wide compliance auditors
  if (isTechnicianOrAbove(user.role) || user.role === 'auditor') {
    return true;
  }

  // Fail-closed for client_admin or unrecognized roles without an assigned tenant
  return false;
}

/**
 * Returns the explicit list of tenant IDs the user may access, or `null` when the user
 * has unrestricted global access across all tenants. Returns `[]` for fail-closed deny-all.
 */
export function getAllowedTenantIds(user: AuthenticatedUser | null | undefined): string[] | null {
  if (!user) return [];

  if (user.tenant_id && (!isSuperAdminRole(user.role) || user.is_api_key)) {
    return [user.tenant_id];
  }

  if (Array.isArray(user.allowed_tenant_ids) && user.allowed_tenant_ids.length > 0) {
    return user.allowed_tenant_ids;
  }

  if (isSuperAdminRole(user.role) && !user.is_api_key) {
    return null;
  }

  if (isTechnicianOrAbove(user.role) || user.role === 'auditor') {
    return null;
  }

  return [];
}

/**
 * Returns the forced single-tenant filter for SQL queries, or '__DENY_ALL__' if a tenant-only
 * role (e.g. client_admin) has no assigned tenant or multi-tenant restriction applies.
 */
export function getScopedTenantFilter(user: AuthenticatedUser | null | undefined): string | null {
  const allowed = getAllowedTenantIds(user);
  if (allowed === null) return null;
  if (allowed.length === 1) return allowed[0];
  return '__DENY_ALL__';
}

export function canUserRunScriptRole(userRole: string, requiredRole?: string | null): boolean {
  const req = (requiredRole || 'technician').toLowerCase();
  if (isSuperAdminRole(userRole)) return true;
  if (req === 'admin' || req === 'msp_super_admin' || req === 'super_admin') {
    return false;
  }
  if (req === 'technician') {
    return isTechnicianOrAbove(userRole);
  }
  return false;
}

export function getActorUsername(req?: FastifyRequest | null, fallback = 'system'): string {
  if (req?.auth?.user?.username) {
    return req.auth.user.username;
  }
  return fallback;
}

// ============================================================================
// Initial Admin Bootstrap & User Management
// ============================================================================
export function hasConfiguredAdminUser(): boolean {
  const row = db
    .prepare("SELECT COUNT(*) as c FROM users WHERE password_hash IS NOT NULL AND password_hash != ''")
    .get() as { c: number };
  return row.c > 0;
}

function hashRecoveryCodeHmac(code: string): string {
  const key = deriveVaultSubkey('recovery-code-hmac-v2');
  return `hmac:${crypto.createHmac('sha256', key).update(code, 'utf8').digest('hex')}`;
}

export function generateOneTimeRecoveryCodes(count = 8): {
  plaintextCodes: string[];
  hashedCodes: string[];
} {
  const plaintextCodes: string[] = [];
  const hashedCodes: string[] = [];
  for (let i = 0; i < count; i++) {
    const segs = [
      crypto.randomBytes(2).toString('hex').toUpperCase(),
      crypto.randomBytes(2).toString('hex').toUpperCase(),
      crypto.randomBytes(2).toString('hex').toUpperCase(),
      crypto.randomBytes(2).toString('hex').toUpperCase()
    ];
    const code = segs.join('-');
    plaintextCodes.push(code);
    hashedCodes.push(hashRecoveryCodeHmac(code));
  }
  return { plaintextCodes, hashedCodes };
}

export async function setupInitialSuperAdmin(params: {
  username: string;
  email: string;
  password: string;
}): Promise<{
  user: AuthenticatedUser;
  totpSecret: string;
  otpAuthUri: string;
  qrCodeSvg: string;
  recoveryCodes: string[];
}> {
  if (hasConfiguredAdminUser()) {
    throw new Error('Initial administrator has already been configured.');
  }
  const username = (params.username || '').trim();
  const email = (params.email || '').trim().toLowerCase();
  const password = params.password || '';

  if (!username || username.length < 2 || !/^[a-zA-Z0-9._-]+$/.test(username)) {
    throw new Error('Username must be at least 2 characters (letters, numbers, dots, underscores, or hyphens).');
  }
  if (!email || !email.includes('@')) {
    throw new Error('A valid administrator email address is required.');
  }
  if (password.length < 10) {
    throw new Error('Administrator password must be at least 10 characters.');
  }

  const settings = getCachedSettingsRow<{ brand_name?: string }>();
  const issuer = settings.brand_name || 'Vitrine RMM';
  const totpSecret = generateRandomBase32(20);
  const otpAuthUri = buildOtpAuthUri(username, issuer, totpSecret);
  const qrCodeSvg = generateQrCodeSvg(otpAuthUri);
  const { plaintextCodes, hashedCodes } = generateOneTimeRecoveryCodes(8);
  const passwordHash = await hashPasswordScryptAsync(password);

  db.prepare('UPDATE settings SET totp_secret = ? WHERE id = 1').run(encryptVaultSecret(totpSecret));

  const existing = db
    .prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1')
    .get(username, email) as { id: string } | undefined;

  const userId = existing?.id || 'usr-admin';

  if (existing) {
    db.prepare(`
      UPDATE users
      SET username = ?,
          email = ?,
          role = 'msp_super_admin',
          tenant_id = NULL,
          password_hash = ?,
          totp_secret = ?,
          totp_enabled = 1,
          totp_confirmed_at = NULL,
          recovery_codes_json = ?
      WHERE id = ?
    `).run(username, email, passwordHash, encryptVaultSecret(totpSecret), JSON.stringify(hashedCodes), userId);
  } else {
    db.prepare(`
      INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at, recovery_codes_json)
      VALUES (?, ?, ?, 'msp_super_admin', NULL, ?, ?, 1, NULL, ?)
    `).run(userId, username, email, passwordHash, encryptVaultSecret(totpSecret), JSON.stringify(hashedCodes));
  }

  db.prepare(`
    INSERT INTO audit_logs (id, username, action, details)
    VALUES (?, ?, 'Initial Super Admin Provisioned', ?)
  `).run(
    `aud-init-admin-${crypto.randomUUID()}`,
    username,
    `Provisioned primary MSP Super Admin '${username}' (${email}) with Scrypt password hash and TOTP Step-Up MFA.`
  );

  return {
    user: {
      id: userId,
      username,
      email,
      role: 'msp_super_admin',
      tenant_id: null,
      totp_enabled: true,
      totp_confirmed: false,
      permissions: resolveEffectivePermissions('msp_super_admin')
    },
    totpSecret,
    otpAuthUri,
    qrCodeSvg,
    recoveryCodes: plaintextCodes
  };
}

// ============================================================================
// Session Creation, Cookie Management, Revocation & Extraction
// ============================================================================
function sha256Hex(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

export function getConfiguredSessionTtlMs(): { ttlMs: number; isIdleTimeout: boolean } {
  try {
    const row = getCachedSettingsRow<Record<string, any>>();
    const rawIdle = row?.session_idle_timeout_min;
    const rawAbs = row?.session_timeout_min;
    const chosen =
      rawIdle !== undefined && rawIdle !== null && rawIdle !== ''
        ? { val: Number(rawIdle), isIdle: true }
        : rawAbs !== undefined && rawAbs !== null && rawAbs !== ''
          ? { val: Number(rawAbs), isIdle: false }
          : null;
    if (chosen && Number.isFinite(chosen.val) && chosen.val > 0) {
      const clampedMin = Math.max(1, Math.min(43_200, chosen.val));
      return { ttlMs: clampedMin * 60 * 1000, isIdleTimeout: chosen.isIdle };
    }
  } catch {
    // Ignore missing settings table/columns during initial bootstrap
  }
  return { ttlMs: SESSION_TTL_MS, isIdleTimeout: false };
}

export function createUserSession(
  userId: string,
  ipAddress?: string,
  userAgent?: string,
  options?: { mfaVerified?: boolean; mfaVerifiedTtlMs?: number; authMethod?: 'password' | 'oidc' | 'passkey'; oidcIdToken?: string | null }
): { rawToken: string; expiresAt: string } {
  try {
    db.prepare('DELETE FROM auth_sessions WHERE expires_at <= ?').run(new Date().toISOString());
  } catch {
    // Ignore
  }

  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = sha256Hex(rawToken);
  const { ttlMs } = getConfiguredSessionTtlMs();
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  const mfaVerifiedUntil = options?.mfaVerified
    ? new Date(Date.now() + (options.mfaVerifiedTtlMs ?? MFA_STEPUP_TTL_MS)).toISOString()
    : null;
  const authMethod = options?.authMethod === 'oidc' ? 'oidc' : options?.authMethod === 'passkey' ? 'passkey' : 'password';
  const idTokenStored = options?.oidcIdToken ? encryptVaultSecret(options.oidcIdToken) : null;

  db.prepare(`
    INSERT INTO auth_sessions (token_hash, user_id, expires_at, mfa_verified_until, ip_address, user_agent, auth_method, oidc_id_token)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(tokenHash, userId, expiresAt, mfaVerifiedUntil, ipAddress || null, (userAgent || '').slice(0, 255), authMethod, idTokenStored);

  db.prepare('UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?').run(userId);

  return { rawToken, expiresAt };
}

export function revokeUserSessions(userId: string, keepTokenHash?: string): number {
  bumpAuthEpoch();
  if (keepTokenHash) {
    return db
      .prepare('DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?')
      .run(userId, keepTokenHash).changes;
  }
  return db.prepare('DELETE FROM auth_sessions WHERE user_id = ?').run(userId).changes;
}

export function listActiveSessions(filterUserId?: string): Array<{
  sessionPrefix: string;
  userId: string;
  username: string;
  role: string;
  ipAddress: string | null;
  userAgent: string | null;
  mfaVerified: boolean;
  createdAt: string;
  expiresAt: string;
}> {
  const nowIso = new Date().toISOString();
  const rows = (filterUserId
    ? db
        .prepare(`
          SELECT s.token_hash, s.user_id, s.ip_address, s.user_agent, s.mfa_verified_until, s.created_at, s.expires_at,
                 u.username, u.role
          FROM auth_sessions s
          JOIN users u ON s.user_id = u.id
          WHERE s.expires_at > ? AND s.user_id = ?
          ORDER BY s.created_at DESC
        `)
        .all(nowIso, filterUserId)
    : db
        .prepare(`
          SELECT s.token_hash, s.user_id, s.ip_address, s.user_agent, s.mfa_verified_until, s.created_at, s.expires_at,
                 u.username, u.role
          FROM auth_sessions s
          JOIN users u ON s.user_id = u.id
          WHERE s.expires_at > ?
          ORDER BY s.created_at DESC
        `)
        .all(nowIso)) as any[];

  return rows.map((r) => ({
    sessionPrefix: String(r.token_hash).slice(0, 12),
    userId: r.user_id,
    username: r.username,
    role: r.role,
    ipAddress: r.ip_address || null,
    userAgent: r.user_agent || null,
    mfaVerified: Boolean(r.mfa_verified_until && new Date(r.mfa_verified_until).getTime() > Date.now()),
    createdAt: r.created_at,
    expiresAt: r.expires_at
  }));
}

export function revokeSessionByPrefix(
  sessionPrefix: string,
  requesterUserId: string,
  requesterIsSuperAdmin: boolean
): boolean {
  const clean = (sessionPrefix || '').replace(/[^0-9a-f]/gi, '').toLowerCase();
  if (clean.length < 8) return false;
  const res = requesterIsSuperAdmin
    ? db.prepare('DELETE FROM auth_sessions WHERE token_hash LIKE ?').run(`${clean}%`)
    : db
        .prepare('DELETE FROM auth_sessions WHERE user_id = ? AND token_hash LIKE ?')
        .run(requesterUserId, `${clean}%`);
  if (res.changes > 0) bumpAuthEpoch();
  return res.changes > 0;
}

function appendSetCookieHeader(reply: FastifyReply, cookieStr: string): void {
  const existing = reply.getHeader('Set-Cookie');
  if (!existing) {
    reply.header('Set-Cookie', cookieStr);
  } else if (Array.isArray(existing)) {
    reply.header('Set-Cookie', [...existing.map(String), cookieStr]);
  } else {
    reply.header('Set-Cookie', [String(existing), cookieStr]);
  }
}

export function isHttpsRequest(req?: Pick<FastifyRequest, 'protocol' | 'headers'> | null): boolean {
  if (!req) return false;
  if (req.protocol === 'https') return true;
  if (process.env.VITRINE_TRUST_PROXY === 'true') {
    const fwdProto = String(req.headers?.['x-forwarded-proto'] || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    if (fwdProto === 'https') return true;
  }
  return false;
}

export function shouldUseSecureCookie(req?: Pick<FastifyRequest, 'protocol' | 'headers'> | null): boolean {
  return process.env.FORCE_SECURE_COOKIE === 'true' || isHttpsRequest(req);
}

export function setSessionCookie(reply: FastifyReply, req: FastifyRequest, rawToken: string): void {
  const isSecure = shouldUseSecureCookie(req);
  const { ttlMs } = getConfiguredSessionTtlMs();
  const maxAgeSec = Math.floor(ttlMs / 1000);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`
  ];
  if (isSecure) parts.push('Secure');
  appendSetCookieHeader(reply, parts.join('; '));
}

export function clearSessionCookie(reply: FastifyReply, req?: Pick<FastifyRequest, 'protocol' | 'headers'> | null): void {
  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (shouldUseSecureCookie(req)) parts.push('Secure');
  appendSetCookieHeader(reply, parts.join('; '));
}

export function parseCookies(cookieHeader?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const pair of cookieHeader.split(';')) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

export function hydrateUserRow(row: any): AuthenticatedUser {
  let customPerms: string[] | null = null;
  let allowedTenants: string[] = [];
  let customRoleName: string | null = null;
  const normalizedRole = String(row.role || '').trim().toLowerCase();

  if (row.custom_role_id) {
    const cr = getCachedCustomRoles().byId.get(row.custom_role_id);
    if (cr) {
      customRoleName = cr.name;
      if (cr.permissions) customPerms = [...cr.permissions];
      if (cr.allowed_tenant_ids.length > 0) allowedTenants = [...cr.allowed_tenant_ids];
    }
  } else if (!isSuperAdminRole(row.role) && normalizedRole !== 'client_admin') {
    const builtInRole = getCachedCustomRoles().systemByTier.get(normalizedRole);
    if (builtInRole?.permissions) {
      customPerms = [...builtInRole.permissions];
    }
  }

  return {
    id: row.id,
    username: row.username,
    email: row.email,
    role: row.role,
    tenant_id: row.tenant_id || null,
    totp_enabled: Boolean(row.totp_enabled),
    totp_confirmed: Boolean(row.totp_confirmed_at),
    custom_role_id: row.custom_role_id || null,
    custom_role_name: customRoleName,
    permissions: resolveEffectivePermissions(row.role, customPerms),
    allowed_tenant_ids: allowedTenants
  };
}

export function issueEphemeralWsTicket(params: {
  userId?: string;
  sessionTokenHash?: string;
  grantId?: string;
}): string {
  const nonce = crypto.randomBytes(12).toString('hex');
  return hmacSignToken({
    scope: 'ws_ticket',
    userId: params.userId || null,
    sessionTokenHash: params.sessionTokenHash || null,
    grantId: params.grantId || null,
    nonce,
    exp: Date.now() + 45_000
  });
}

function verifyWsTicketPayload(ticket?: string | null): {
  userId?: string | null;
  sessionTokenHash?: string | null;
  grantId?: string | null;
  nonce: string;
  exp?: number;
} | null {
  const payload = hmacVerifyToken<{
    scope?: string;
    userId?: string | null;
    sessionTokenHash?: string | null;
    grantId?: string | null;
    nonce?: string;
    exp?: number;
  }>(ticket);
  if (!payload || payload.scope !== 'ws_ticket' || !payload.nonce) return null;
  return {
    userId: payload.userId,
    sessionTokenHash: payload.sessionTokenHash,
    grantId: payload.grantId,
    nonce: payload.nonce,
    exp: payload.exp
  };
}

export function consumeEphemeralWsTicket(ticket?: string | null): {
  userId?: string | null;
  sessionTokenHash?: string | null;
  grantId?: string | null;
} | null {
  const payload = verifyWsTicketPayload(ticket);
  if (!payload) return null;

  const now = Date.now();
  for (const [n, exp] of usedWsNonces.entries()) {
    if (exp <= now) usedWsNonces.delete(n);
  }
  if (usedWsNonces.has(payload.nonce)) return null;
  recordNonceWithCap(usedWsNonces, payload.nonce, payload.exp || now + 45_000, now);

  return { userId: payload.userId, sessionTokenHash: payload.sessionTokenHash, grantId: payload.grantId };
}

export function extractWsTicketAuth(ticket?: string | null): {
  user: AuthenticatedUser;
  sessionTokenHash: string;
  mfaEnrollmentOnly: boolean;
} | null {
  const payload = verifyWsTicketPayload(ticket);
  if (!payload || !payload.userId) return null;

  const now = Date.now();
  for (const [n, exp] of usedWsNonces.entries()) {
    if (exp <= now) usedWsNonces.delete(n);
  }
  if (usedWsNonces.has(payload.nonce)) return null;

  // Bind WS ticket to originating active session (or verify at least one active session if legacy ticket)
  let resolvedTokenHash = '';
  let resolvedAuthMethod: string | null = null;
  if (payload.sessionTokenHash) {
    const sess = db
      .prepare('SELECT token_hash, expires_at, auth_method FROM auth_sessions WHERE token_hash = ? AND user_id = ? LIMIT 1')
      .get(payload.sessionTokenHash, payload.userId) as
      | { token_hash: string; expires_at?: string; auth_method?: string | null }
      | undefined;
    if (!sess?.expires_at || new Date(sess.expires_at).getTime() <= now) {
      return null;
    }
    resolvedTokenHash = sess.token_hash;
    resolvedAuthMethod = sess.auth_method || null;
  } else {
    const anySess = db
      .prepare(
        'SELECT token_hash, expires_at, auth_method FROM auth_sessions WHERE user_id = ? AND expires_at > ? ORDER BY expires_at DESC LIMIT 1'
      )
      .get(payload.userId, new Date(now).toISOString()) as
      | { token_hash: string; expires_at?: string; auth_method?: string | null }
      | undefined;
    if (!anySess) {
      return null;
    }
    resolvedTokenHash = anySess.token_hash;
    resolvedAuthMethod = anySess.auth_method || null;
  }

  const uRow = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.userId) as any;
  if (!uRow || Number(uRow.active ?? 1) === 0) return null;

  recordNonceWithCap(usedWsNonces, payload.nonce, payload.exp || now + 45_000, now);
  const user = hydrateUserRow(uRow);
  const isStrongAuthMethod = resolvedAuthMethod === 'oidc' || resolvedAuthMethod === 'passkey';
  return {
    user,
    sessionTokenHash: resolvedTokenHash,
    mfaEnrollmentOnly: isStrongAuthMethod ? false : Boolean(uRow.totp_enabled && !uRow.totp_confirmed_at)
  };
}

/**
 * Resolves a user from a WS ticket ONLY when `userId` is present and active session exists.
 */
export function extractUserFromWsTicket(ticket?: string | null): AuthenticatedUser | null {
  return extractWsTicketAuth(ticket)?.user || null;
}

const READ_ONLY_API_SCOPES = new Set(['devices:read', 'alerts:read', 'docs:read', 'audit:export']);

export function issuePublicApiKey(params: {
  name: string;
  role?: string;
  scopes: string[];
  tenantId?: string | null;
  createdBy: string;
  expiresInDays?: number | null;
}): { id: string; rawKey: string; keyPrefix: string; expiresAt: string | null } {
  const id = `ak-${crypto.randomUUID().slice(0, 12)}`;
  const secretBody = crypto.randomBytes(28).toString('base64url');
  const rawKey = `vrmm_live_${secretBody}`;
  const keyPrefix = rawKey.slice(0, 16);
  const keyHash = sha256Hex(rawKey);
  const expiresAt =
    params.expiresInDays && params.expiresInDays > 0
      ? new Date(Date.now() + params.expiresInDays * 86_400_000).toISOString()
      : null;

  const normalizedScopes = normalizePermissionScopes(params.scopes);
  const effectiveScopes = normalizedScopes.length > 0 ? normalizedScopes : ['devices:read'];
  const allReadOnly = effectiveScopes.every((s) => READ_ONLY_API_SCOPES.has(s));
  const cleanRole = ALLOWED_USER_ROLES.has(String(params.role || '').trim().toLowerCase())
    ? String(params.role).trim().toLowerCase()
    : params.tenantId
    ? 'client_admin'
    : allReadOnly
    ? 'auditor'
    : 'technician';
  const boundedRole = params.tenantId && isSuperAdminRole(cleanRole) ? 'technician' : cleanRole;

  db.prepare(`
    INSERT INTO api_keys (id, name, role, key_prefix, key_hash, scopes_json, tenant_id, created_by, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.name.trim(),
    boundedRole,
    keyPrefix,
    keyHash,
    JSON.stringify(effectiveScopes),
    params.tenantId || null,
    params.createdBy,
    expiresAt
  );

  return { id, rawKey, keyPrefix, expiresAt };
}

export const createScopedApiKey = issuePublicApiKey;

export function listScopedApiKeys() {
  const rows = db
    .prepare(
      'SELECT id, name, role, key_prefix, scopes_json, tenant_id, created_by, expires_at, last_used_at, revoked_at, created_at FROM api_keys ORDER BY created_at DESC'
    )
    .all() as any[];
  return rows.map((r) => ({
    ...r,
    scopes: (() => {
      try {
        return JSON.parse(r.scopes_json || '[]');
      } catch {
        return [];
      }
    })(),
    revoked: Boolean(r.revoked_at)
  }));
}

function hydrateApiKeyUser(keyRow: any): AuthenticatedUser {
  let scopes: string[] = ['devices:read'];
  try {
    scopes = JSON.parse(keyRow.scopes_json || '[]');
  } catch {
    scopes = ['devices:read'];
  }
  const mappedPerms = normalizePermissionScopes(scopes);
  const effectivePerms = mappedPerms.length > 0 ? mappedPerms : ['devices:read'];
  const allReadOnly = effectivePerms.every((s) => READ_ONLY_API_SCOPES.has(s));
  const rawKeyRole = String(keyRow.role || '').trim().toLowerCase();
  const validRole = ALLOWED_USER_ROLES.has(rawKeyRole)
    ? rawKeyRole
    : keyRow.tenant_id
    ? 'client_admin'
    : allReadOnly
    ? 'auditor'
    : 'technician';
  const effectiveRole = keyRow.tenant_id && isSuperAdminRole(validRole) ? 'technician' : validRole;
  return {
    id: keyRow.id,
    username: `apikey:${keyRow.name}`,
    email: '',
    role: effectiveRole,
    tenant_id: keyRow.tenant_id || null,
    totp_enabled: false,
    permissions: effectivePerms,
    allowed_tenant_ids: keyRow.tenant_id ? [keyRow.tenant_id] : [],
    is_api_key: true
  };
}

export function revokeScopedApiKey(id: string): boolean {
  const res = db
    .prepare('UPDATE api_keys SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?')
    .run(id);
  if (res.changes > 0) bumpAuthEpoch();
  return res.changes > 0;
}

export function extractAuthContext(req: FastifyRequest): AuthContext | null {
  // 1. Check Scoped Public REST API Key (X-API-Key or Bearer vrmm_live_...)
  const apiKeyHeader = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'].trim() : '';
  const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
  const bearerVal = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const candidateApiKey =
    apiKeyHeader.startsWith('vrmm_live_')
      ? apiKeyHeader
      : bearerVal.startsWith('vrmm_live_')
      ? bearerVal
      : '';

  if (candidateApiKey) {
    const keyHash = sha256Hex(candidateApiKey);
    try {
      const keyRow = db
        .prepare('SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL')
        .get(keyHash) as any;
      if (!keyRow) return null;
      if (keyRow.expires_at && new Date(keyRow.expires_at).getTime() <= Date.now()) {
        return null;
      }
      const nowMs = Date.now();
      const lastFlush = apiKeyLastUsedFlushMs.get(keyRow.id) || 0;
      if (nowMs - lastFlush >= 60_000) {
        if (!apiKeyLastUsedFlushMs.has(keyRow.id) && apiKeyLastUsedFlushMs.size >= MAX_API_KEY_FLUSH_CACHE) {
          for (const [kId, ts] of apiKeyLastUsedFlushMs.entries()) {
            if (nowMs - ts >= 60_000) apiKeyLastUsedFlushMs.delete(kId);
          }
          while (apiKeyLastUsedFlushMs.size >= MAX_API_KEY_FLUSH_CACHE) {
            const oldest = apiKeyLastUsedFlushMs.keys().next().value;
            if (oldest === undefined) break;
            apiKeyLastUsedFlushMs.delete(oldest);
          }
        }
        apiKeyLastUsedFlushMs.set(keyRow.id, nowMs);
        db.prepare('UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?').run(keyRow.id);
      }
      return {
        user: hydrateApiKeyUser(keyRow),
        tokenHash: keyHash,
        rawToken: candidateApiKey,
        authSource: 'api_key',
        mfaVerified: false,
        mfaVerifiedUntil: null,
        isApiKey: true
      };
    } catch {
      return null;
    }
  }

  // If X-API-Key was explicitly provided with a non-vrmm_live_ value, do NOT silently fall back to cookies
  if (apiKeyHeader) {
    return null;
  }

  // 2. Check standard Bearer header, HttpOnly session cookie, or ephemeral WS ticket
  let rawToken = '';
  let authSource: AuthContext['authSource'] = 'cookie';

  if (authHeader) {
    if (!bearerVal || bearerVal.startsWith('vrmm_live_')) {
      return null;
    }
    rawToken = bearerVal;
    authSource = 'bearer';
  } else if (req.headers.cookie) {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[SESSION_COOKIE_NAME]) {
      rawToken = cookies[SESSION_COOKIE_NAME];
      authSource = 'cookie';
    }
  }
  if (!rawToken && req.url?.startsWith('/ws/')) {
    const q = (req.query || {}) as Record<string, string>;
    if (q.ticket) {
      const wsAuth = extractWsTicketAuth(q.ticket);
      if (wsAuth) {
        return {
          user: wsAuth.user,
          tokenHash: wsAuth.sessionTokenHash,
          rawToken: '',
          authSource: 'ws_ticket',
          mfaVerified: false,
          mfaVerifiedUntil: null,
          mfaEnrollmentOnly: wsAuth.mfaEnrollmentOnly,
          isApiKey: false
        };
      }
    }
  }

  if (!rawToken || rawToken.length < 20) return null;

  const tokenHash = sha256Hex(rawToken);
  const row = db
    .prepare(`
      SELECT s.token_hash, s.expires_at, s.mfa_verified_until, s.auth_method AS session_auth_method,
             u.id, u.username, u.email, u.role, u.tenant_id, u.totp_enabled, u.totp_confirmed_at, u.custom_role_id, u.active
      FROM auth_sessions s
      JOIN users u ON s.user_id = u.id
      WHERE s.token_hash = ?
    `)
    .get(tokenHash) as any;

  if (!row || Number(row.active ?? 1) === 0) return null;
  const expiresMs = row.expires_at ? new Date(row.expires_at).getTime() : 0;
  if (!expiresMs || expiresMs <= Date.now()) {
    db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }

  // Throttle idle-timeout SQLite writes to at most once every 60s (or half the TTL on short sessions)
  const { ttlMs, isIdleTimeout } = getConfiguredSessionTtlMs();
  const throttleGapMs = Math.min(60_000, Math.max(1000, Math.floor(ttlMs / 2)));
  if (isIdleTimeout && expiresMs - Date.now() < ttlMs - throttleGapMs) {
    try {
      const nextExpiresAt = new Date(Date.now() + ttlMs).toISOString();
      db.prepare('UPDATE auth_sessions SET expires_at = ? WHERE token_hash = ?').run(nextExpiresAt, tokenHash);
    } catch {}
  }

  const mfaVerified = Boolean(
    row.mfa_verified_until && new Date(row.mfa_verified_until).getTime() > Date.now()
  );
  const authMethod: 'password' | 'oidc' | 'passkey' =
    row.session_auth_method === 'oidc' ? 'oidc' : row.session_auth_method === 'passkey' ? 'passkey' : 'password';
  // SSO and UV-verified passkey sessions rely on strong MFA, so they do not get stuck in local TOTP enrollment.
  const mfaEnrollmentOnly = authMethod === 'oidc' || authMethod === 'passkey' ? false : Boolean(row.totp_enabled && !row.totp_confirmed_at);

  return {
    user: hydrateUserRow(row),
    tokenHash,
    rawToken,
    authSource,
    mfaVerified,
    mfaVerifiedUntil: row.mfa_verified_until || null,
    mfaEnrollmentOnly,
    isApiKey: false,
    authMethod
  };
}

export function isSessionTokenActive(tokenHash?: string | null): AuthenticatedUser | null {
  if (!tokenHash) return null;
  if (tokenHash.startsWith('ws-ticket-')) {
    const uid = tokenHash.slice('ws-ticket-'.length);
    const activeSession = db
      .prepare('SELECT expires_at, auth_method FROM auth_sessions WHERE user_id = ? ORDER BY expires_at DESC LIMIT 1')
      .get(uid) as { expires_at?: string; auth_method?: string | null } | undefined;
    if (!activeSession?.expires_at || new Date(activeSession.expires_at).getTime() <= Date.now()) {
      return null;
    }
    const uRow = db.prepare('SELECT * FROM users WHERE id = ?').get(uid) as any;
    const isStrongAuthMethod = activeSession.auth_method === 'oidc' || activeSession.auth_method === 'passkey';
    if (!uRow || Number(uRow.active ?? 1) === 0 || (!isStrongAuthMethod && uRow.totp_enabled && !uRow.totp_confirmed_at)) {
      return null;
    }
    return hydrateUserRow(uRow);
  }
  const row = db
    .prepare(`
      SELECT s.expires_at, s.auth_method, u.id, u.username, u.email, u.role, u.tenant_id, u.totp_enabled, u.totp_confirmed_at, u.custom_role_id, u.active
      FROM auth_sessions s
      JOIN users u ON s.user_id = u.id
      WHERE s.token_hash = ?
    `)
    .get(tokenHash) as any;

  if (!row) {
    // Also support live revocation/expiry checks for scoped API keys over WebSockets
    const keyRow = db
      .prepare('SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL')
      .get(tokenHash) as any;
    if (!keyRow) return null;
    if (keyRow.expires_at && new Date(keyRow.expires_at).getTime() <= Date.now()) return null;
    return hydrateApiKeyUser(keyRow);
  }
  if (!row.expires_at || new Date(row.expires_at).getTime() <= Date.now() || Number(row.active ?? 1) === 0) {
    if (Number(row.active ?? 1) !== 0) {
      db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenHash);
    }
    return null;
  }
  const isStrongAuthMethod = row.auth_method === 'oidc' || row.auth_method === 'passkey';
  if (!isStrongAuthMethod && row.totp_enabled && !row.totp_confirmed_at) {
    return null;
  }
  return hydrateUserRow(row);
}

export async function authenticateUserPassword(
  identifier: string,
  password: string
): Promise<AuthenticatedUser | null> {
  const cleanId = (identifier || '').trim();
  if (!cleanId || !password) return null;

  const row = db
    .prepare(
      'SELECT id, username, email, role, tenant_id, password_hash, totp_enabled, totp_confirmed_at, custom_role_id, active FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1'
    )
    .get(cleanId, cleanId) as any;

  if (!row || !row.password_hash || Number(row.active ?? 1) === 0) {
    await hashPasswordScryptAsync('dummy-timing-equalizer');
    return null;
  }

  if (!(await verifyPasswordScryptAsync(password, row.password_hash))) {
    return null;
  }

  return hydrateUserRow(row);
}

// ============================================================================
// Login & Step-Up MFA Verification & Enrollment Helpers
// ============================================================================
function verifyUserMfaCodeAtomic(
  userId: string,
  codeInput: string,
  options?: { totpOnly?: boolean }
): { success: boolean; verifiedUntil?: string; usedRecoveryCode?: boolean; error?: string } {
  const cleaned = (codeInput || '').trim().toUpperCase();
  if (!cleaned) {
    return { success: false, error: 'Verification code is required.' };
  }

  // Per-user rate limit (in addition to IP rate limit) so rotating IPs cannot brute-force 6-digit TOTP
  const userRate = checkRateLimit(`mfa-user:${userId}`, 8, 5 * 60_000);
  if (!userRate.allowed) {
    return {
      success: false,
      error: `Too many MFA verification attempts for this account. Try again in ${userRate.retryAfterSec}s.`
    };
  }

  const txVerify = db.transaction((): {
    success: boolean;
    verifiedUntil?: string;
    usedRecoveryCode?: boolean;
    error?: string;
  } => {
    const userRow = db
      .prepare(
        'SELECT id, username, totp_secret, last_totp_step, totp_confirmed_at, recovery_codes_json FROM users WHERE id = ?'
      )
      .get(userId) as any;

    if (!userRow) {
      return { success: false, error: 'User account not found.' };
    }

    const userSecret = decryptVaultSecret(userRow.totp_secret);

    // 1. Check 6-digit RFC 6238 TOTP with atomic replay guard
    const numericOnly = cleaned.replace(/\s|-/g, '');
    if (options?.totpOnly && !/^\d{6}$/.test(numericOnly)) {
      return {
        success: false,
        error: 'Enter the current 6-digit code from your authenticator app to confirm enrollment.'
      };
    }

    if (/^\d{6}$/.test(numericOnly) && userSecret) {
      const check = verifyTotp(userSecret, numericOnly, userRow.last_totp_step, 1);
      if (check.replayDetected) {
        return {
          success: false,
          error: 'This 6-digit TOTP code was already used. Wait for the next 30-second code.'
        };
      }
      if (check.valid && check.matchedStep != null) {
        const verifiedUntil = new Date(Date.now() + MFA_STEPUP_TTL_MS).toISOString();
        db.prepare(
          'UPDATE users SET last_totp_step = ?, totp_enabled = 1, totp_confirmed_at = COALESCE(totp_confirmed_at, CURRENT_TIMESTAMP) WHERE id = ?'
        ).run(check.matchedStep, userId);
        return { success: true, verifiedUntil };
      }
    }

    if (options?.totpOnly) {
      return {
        success: false,
        error: 'Invalid 6-digit authenticator code. Ensure your device clock is synced and enter the current code.'
      };
    }

    // 2. Check one-time recovery codes (64-bit HMAC-SHA256 + legacy SHA-256 fallback)
    if (userRow.recovery_codes_json) {
      try {
        const storedHashes: string[] = JSON.parse(userRow.recovery_codes_json);
        const rawNoHyphen = cleaned.replace(/-/g, '');
        const normalizedRecovery = cleaned.includes('-')
          ? cleaned
          : rawNoHyphen.length === 16
          ? `${rawNoHyphen.slice(0, 4)}-${rawNoHyphen.slice(4, 8)}-${rawNoHyphen.slice(8, 12)}-${rawNoHyphen.slice(12, 16)}`
          : rawNoHyphen.length === 8
          ? `${rawNoHyphen.slice(0, 4)}-${rawNoHyphen.slice(4)}`
          : cleaned;
        const candidateHmac = hashRecoveryCodeHmac(normalizedRecovery);
        const candidateLegacySha = sha256Hex(normalizedRecovery);
        const matchIdx = storedHashes.findIndex((h) => {
          const target = h.startsWith('hmac:') ? candidateHmac : candidateLegacySha;
          const a = Buffer.from(h, 'utf8');
          const b = Buffer.from(target, 'utf8');
          return a.length === b.length && crypto.timingSafeEqual(a, b);
        });

        if (matchIdx !== -1) {
          storedHashes.splice(matchIdx, 1);
          const verifiedUntil = new Date(Date.now() + MFA_STEPUP_TTL_MS).toISOString();
          db.prepare(
            'UPDATE users SET recovery_codes_json = ?, totp_confirmed_at = COALESCE(totp_confirmed_at, CURRENT_TIMESTAMP) WHERE id = ?'
          ).run(JSON.stringify(storedHashes), userId);
          return { success: true, verifiedUntil, usedRecoveryCode: true };
        }
      } catch {
        // Ignore corrupt recovery JSON
      }
    }

    return {
      success: false,
      error: 'Invalid TOTP verification code or one-time recovery code.'
    };
  });

  return txVerify.immediate();
}

export function doesUserRequireLoginMfa(userId: string): {
  requiresMfaChallenge: boolean;
  requiresInitialEnrollment: boolean;
} {
  const row = db
    .prepare('SELECT totp_enabled, totp_confirmed_at, totp_secret FROM users WHERE id = ?')
    .get(userId) as { totp_enabled?: number; totp_confirmed_at?: string | null; totp_secret?: string | null } | undefined;
  if (!row) {
    return { requiresMfaChallenge: false, requiresInitialEnrollment: false };
  }
  const hasSecret = Boolean(row.totp_secret && decryptVaultSecret(row.totp_secret));
  if (row.totp_enabled && row.totp_confirmed_at && hasSecret) {
    return { requiresMfaChallenge: true, requiresInitialEnrollment: false };
  }
  if (row.totp_enabled && !row.totp_confirmed_at) {
    return { requiresMfaChallenge: false, requiresInitialEnrollment: true };
  }
  return { requiresMfaChallenge: false, requiresInitialEnrollment: false };
}

export function issuePendingMfaLoginToken(userId: string): string {
  const nonce = crypto.randomBytes(16).toString('hex');
  return hmacSignToken({
    scope: 'mfa_login_challenge',
    userId,
    nonce,
    exp: Date.now() + 5 * 60_000
  });
}

export function verifyPendingMfaLoginChallenge(
  mfaChallengeToken: string,
  codeInput: string
): { success: boolean; user?: AuthenticatedUser; usedRecoveryCode?: boolean; error?: string } {
  const payload = hmacVerifyToken<{
    scope?: string;
    userId?: string;
    nonce?: string;
    exp?: number;
  }>(mfaChallengeToken);
  if (!payload || payload.scope !== 'mfa_login_challenge' || !payload.userId || !payload.nonce) {
    return {
      success: false,
      error: 'Login MFA challenge has expired or is invalid. Please sign in with your password again.'
    };
  }

  const now = Date.now();
  for (const [n, exp] of usedLoginMfaNonces.entries()) {
    if (exp <= now) usedLoginMfaNonces.delete(n);
  }
  if (usedLoginMfaNonces.has(payload.nonce)) {
    return {
      success: false,
      error: 'This MFA login challenge was already used. Please sign in again.'
    };
  }

  const verified = verifyUserMfaCodeAtomic(payload.userId, codeInput);
  if (!verified.success) {
    return { success: false, error: verified.error || 'Invalid MFA verification code.' };
  }

  recordNonceWithCap(usedLoginMfaNonces, payload.nonce, payload.exp || now + 5 * 60_000, now);
  const userRow = db
    .prepare(
      'SELECT id, username, email, role, tenant_id, totp_enabled, totp_confirmed_at, custom_role_id, active FROM users WHERE id = ?'
    )
    .get(payload.userId) as any;
  if (!userRow || Number(userRow.active ?? 1) === 0) {
    return { success: false, error: 'User account not found or disabled.' };
  }
  return {
    success: true,
    user: hydrateUserRow(userRow),
    usedRecoveryCode: Boolean(verified.usedRecoveryCode)
  };
}

export function grantSessionStepUpMfa(tokenHash: string, ttlMs?: number): string {
  const verifiedUntil = new Date(Date.now() + (ttlMs ?? MFA_STEPUP_TTL_MS)).toISOString();
  db.prepare('UPDATE auth_sessions SET mfa_verified_until = ? WHERE token_hash = ?').run(verifiedUntil, tokenHash);
  return verifiedUntil;
}

export function verifySessionStepUpMfa(
  auth: AuthContext,
  codeInput: string,
  options?: { totpOnly?: boolean }
): { success: boolean; verifiedUntil?: string; usedRecoveryCode?: boolean; error?: string } {
  const res = verifyUserMfaCodeAtomic(auth.user.id, codeInput, options);
  if (res.success && res.verifiedUntil) {
    db.prepare('UPDATE auth_sessions SET mfa_verified_until = ? WHERE token_hash = ?').run(
      res.verifiedUntil,
      auth.tokenHash
    );
  }
  return res;
}

/**
 * Returns TOTP secret & scannable SVG QR code ONLY during initial unconfirmed enrollment
 * OR when the caller has already completed Step-Up MFA verification (closing CRIT-01).
 */
export function getOrEnrollUserMfaDetails(
  userId: string,
  options?: { callerMfaVerified?: boolean; resetEnrollment?: boolean }
): {
  enrolled: boolean;
  confirmed: boolean;
  secretRedacted: boolean;
  totpSecret: string | null;
  otpAuthUri: string | null;
  qrCodeSvg: string | null;
  remainingRecoveryCodes: number;
  newRecoveryCodes?: string[];
} {
  const userRow = db
    .prepare('SELECT id, username, totp_secret, totp_confirmed_at, recovery_codes_json FROM users WHERE id = ?')
    .get(userId) as any;
  if (!userRow) throw new Error('User not found');

  const settings = getCachedSettingsRow<{ brand_name?: string }>();
  let secret = decryptVaultSecret(userRow.totp_secret);
  let newPlainRecoveryCodes: string[] | undefined;

  if (!secret || options?.resetEnrollment) {
    secret = generateRandomBase32(20);
    const { plaintextCodes, hashedCodes } = generateOneTimeRecoveryCodes(8);
    newPlainRecoveryCodes = plaintextCodes;
    db.prepare(
      'UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_confirmed_at = NULL, last_totp_step = NULL, recovery_codes_json = ? WHERE id = ?'
    ).run(encryptVaultSecret(secret), JSON.stringify(hashedCodes), userId);
    userRow.totp_confirmed_at = null;
    userRow.recovery_codes_json = JSON.stringify(hashedCodes);
  }

  let remaining = 0;
  if (userRow.recovery_codes_json) {
    try {
      const parsed = JSON.parse(userRow.recovery_codes_json);
      if (Array.isArray(parsed)) remaining = parsed.length;
    } catch {
      remaining = 0;
    }
  }

  const isConfirmed = Boolean(userRow.totp_confirmed_at);
  const canExposeSecret = !isConfirmed || Boolean(options?.callerMfaVerified) || Boolean(options?.resetEnrollment);

  if (!canExposeSecret) {
    return {
      enrolled: true,
      confirmed: true,
      secretRedacted: true,
      totpSecret: null,
      otpAuthUri: null,
      qrCodeSvg: null,
      remainingRecoveryCodes: remaining
    };
  }

  const otpAuthUri = buildOtpAuthUri(userRow.username, settings.brand_name || 'Vitrine RMM', secret);
  return {
    enrolled: true,
    confirmed: isConfirmed,
    secretRedacted: false,
    totpSecret: secret,
    otpAuthUri,
    qrCodeSvg: generateQrCodeSvg(otpAuthUri),
    remainingRecoveryCodes: remaining,
    ...(newPlainRecoveryCodes ? { newRecoveryCodes: newPlainRecoveryCodes } : {})
  };
}

// ============================================================================
// Scoped Guest Portal Session Tokens
// ============================================================================
export function issueGuestPortalToken(grantId: string, expiresAtIso: string): string {
  const grantExp = new Date(expiresAtIso).getTime();
  const exp = Math.min(grantExp, Date.now() + 4 * 60 * 60 * 1000);
  return hmacSignToken({
    scope: 'guest_portal',
    grantId,
    exp
  });
}

export function verifyGuestPortalRequest(req: FastifyRequest, expectedGrantId: string): boolean {
  const header =
    req.headers['x-vitrine-guest-token'] ||
    req.headers['x-guest-token'] ||
    req.headers.authorization;
  let raw = '';
  if (typeof header === 'string') {
    raw = header.toLowerCase().startsWith('bearer ') ? header.slice(7).trim() : header.trim();
  }
  if (!raw) return false;
  const payload = hmacVerifyToken<{ scope?: string; grantId?: string }>(raw);
  return Boolean(payload && payload.scope === 'guest_portal' && payload.grantId === expectedGrantId);
}

// ============================================================================
// Single-Use Intel AMT WebSocket Authorization Tokens (Consent-Gated)
// ============================================================================
export type AmtWsMode = 'amt_kvm' | 'amt_sol';

interface AmtWsTokenRecord {
  deviceId: string;
  userId: string;
  mode: AmtWsMode;
  expiresAt: number;
}

const AMT_WS_TOKEN_TTL_MS = 2 * 60 * 1000;
const MAX_AMT_WS_TOKENS = 5_000;
const amtTokensMap = new Map<string, AmtWsTokenRecord>();

function pruneAmtTokensMap(nowMs: number): void {
  for (const [k, rec] of amtTokensMap.entries()) {
    if (rec.expiresAt <= nowMs) amtTokensMap.delete(k);
  }
  while (amtTokensMap.size >= MAX_AMT_WS_TOKENS) {
    const oldest = amtTokensMap.keys().next().value;
    if (oldest === undefined) break;
    amtTokensMap.delete(oldest);
  }
}

/**
 * Mint a single-use, 2-minute TTL authorization token binding an AMT KVM/SOL WebSocket
 * upgrade to the exact device, AMT mode, and authenticated user that passed consent gating.
 */
export function issueAmtWsToken(params: {
  deviceId: string;
  userId: string;
  mode: AmtWsMode;
}): string {
  const now = Date.now();
  pruneAmtTokensMap(now);
  const jti = crypto.randomBytes(16).toString('hex');
  const expiresAt = now + AMT_WS_TOKEN_TTL_MS;
  amtTokensMap.set(jti, {
    deviceId: params.deviceId,
    userId: params.userId,
    mode: params.mode,
    expiresAt
  });
  return hmacSignToken({
    scope: 'amt_ws',
    jti,
    deviceId: params.deviceId,
    userId: params.userId,
    mode: params.mode,
    exp: expiresAt
  });
}

/**
 * Verify and consume a single-use AMT WebSocket authorization token.
 */
export function consumeAmtWsToken(
  token: string,
  deviceId: string,
  mode: AmtWsMode,
  userId: string
): boolean {
  if (!token || !deviceId || !userId) return false;
  const payload = hmacVerifyToken<{
    scope?: string;
    jti?: string;
    deviceId?: string;
    userId?: string;
    mode?: string;
  }>(token);
  if (
    !payload ||
    payload.scope !== 'amt_ws' ||
    !payload.jti ||
    payload.deviceId !== deviceId ||
    payload.mode !== mode ||
    payload.userId !== userId
  ) {
    return false;
  }
  const now = Date.now();
  pruneAmtTokensMap(now);
  const record = amtTokensMap.get(payload.jti);
  if (!record) return false;
  amtTokensMap.delete(payload.jti);
  return (
    record.expiresAt > now &&
    record.deviceId === deviceId &&
    record.mode === mode &&
    record.userId === userId
  );
}
