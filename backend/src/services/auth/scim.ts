import crypto from 'crypto';
import { db } from '../../db/index.js';
import { bumpAuthEpoch, revokeUserSessions } from './index.js';
import { applyOidcRoleMapping } from './oidc.js';

const SCIM_SCHEMA_USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
const SCIM_SCHEMA_GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const SCIM_SCHEMA_LIST = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
const SCIM_SCHEMA_ERROR = 'urn:ietf:params:scim:api:messages:2.0:Error';
const SCIM_SCHEMA_PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

const ELEVATED_ROLES = new Set(['msp_super_admin', 'super_admin', 'admin']);
const ALLOWED_SCIM_DEFAULT_ROLES = new Set(['technician', 'client_admin', 'auditor']);

export function scimErrorPayload(status: number, detail: string, scimType?: string) {
  return {
    schemas: [SCIM_SCHEMA_ERROR],
    status: String(status),
    ...(scimType ? { scimType } : {}),
    detail
  };
}

function sha256Hex(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

export function getScimSettings(): {
  enabled: boolean;
  tokenConfigured: boolean;
  tokenPrefix: string;
  tokenCreatedAt: string | null;
  defaultRole: string;
  defaultTenantId: string | null;
  userCount: number;
  disabledUserCount: number;
  groupCount: number;
} {
  const row = (db
    .prepare(
      'SELECT scim_enabled, scim_token_hash, scim_token_prefix, scim_token_created_at, scim_default_role, scim_default_tenant_id FROM settings WHERE id = 1'
    )
    .get() || {}) as any;

  const userCount = (db.prepare('SELECT COUNT(*) as c FROM users').get() as any)?.c || 0;
  const disabledUserCount = (db.prepare('SELECT COUNT(*) as c FROM users WHERE active = 0').get() as any)?.c || 0;
  const groupCount = (db.prepare('SELECT COUNT(*) as c FROM scim_groups').get() as any)?.c || 0;

  return {
    enabled: Boolean(row.scim_enabled),
    tokenConfigured: Boolean(row.scim_token_hash),
    tokenPrefix: String(row.scim_token_prefix || ''),
    tokenCreatedAt: row.scim_token_created_at || null,
    defaultRole: ALLOWED_SCIM_DEFAULT_ROLES.has(String(row.scim_default_role || ''))
      ? String(row.scim_default_role)
      : 'technician',
    defaultTenantId: row.scim_default_tenant_id || null,
    userCount: Number(userCount),
    disabledUserCount: Number(disabledUserCount),
    groupCount: Number(groupCount)
  };
}

export function updateScimSettings(
  input: { enabled?: boolean; defaultRole?: string; defaultTenantId?: string | null },
  actorUsername: string
): ReturnType<typeof getScimSettings> {
  const current = getScimSettings();
  const nextEnabled = input.enabled === undefined ? current.enabled : Boolean(input.enabled);
  const candidateRole = String(input.defaultRole ?? current.defaultRole).trim();
  if (!ALLOWED_SCIM_DEFAULT_ROLES.has(candidateRole)) {
    throw new Error('scimDefaultRole must be technician, client_admin, or auditor.');
  }
  const nextTenant =
    input.defaultTenantId === undefined
      ? current.defaultTenantId
      : input.defaultTenantId
        ? String(input.defaultTenantId).trim()
        : null;
  if (candidateRole === 'client_admin' && !nextTenant) {
    throw new Error('scimDefaultTenantId is required when scimDefaultRole is client_admin.');
  }

  db.prepare(`
    UPDATE settings
    SET scim_enabled = ?,
        scim_default_role = ?,
        scim_default_tenant_id = ?
    WHERE id = 1
  `).run(nextEnabled ? 1 : 0, candidateRole, nextTenant);

  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'SCIM Config Updated', ?)`).run(
    `aud-scim-cfg-${crypto.randomUUID()}`,
    actorUsername,
    `Updated SCIM 2.0 provisioning (enabled=${nextEnabled}, defaultRole=${candidateRole}).`
  );

  return getScimSettings();
}

export function rotateScimBearerToken(actorUsername: string): {
  rawToken: string;
  tokenPrefix: string;
  createdAt: string;
} {
  const rawToken = `vrmm_scim_${crypto.randomBytes(32).toString('base64url')}`;
  const tokenHash = sha256Hex(rawToken);
  const tokenPrefix = rawToken.slice(0, 16);
  const createdAt = new Date().toISOString();

  db.prepare(`
    UPDATE settings
    SET scim_token_hash = ?,
        scim_token_prefix = ?,
        scim_token_created_at = ?
    WHERE id = 1
  `).run(tokenHash, tokenPrefix, createdAt);

  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'SCIM Token Rotated', ?)`).run(
    `aud-scim-tok-${crypto.randomUUID()}`,
    actorUsername,
    `Rotated SCIM 2.0 bearer token (${tokenPrefix}...).`
  );

  return { rawToken, tokenPrefix, createdAt };
}

export function verifyScimAuthorizationHeader(authHeader?: string | null): boolean {
  const raw = String(authHeader || '').trim();
  if (!raw.toLowerCase().startsWith('bearer ')) return false;
  const token = raw.slice(7).trim();
  if (token.length < 20) return false;

  const settings = db
    .prepare('SELECT scim_enabled, scim_token_hash FROM settings WHERE id = 1')
    .get() as { scim_enabled?: number; scim_token_hash?: string } | undefined;
  if (!settings || !settings.scim_enabled || !settings.scim_token_hash) return false;

  const candidateHash = sha256Hex(token);
  const storedBuf = Buffer.from(String(settings.scim_token_hash), 'utf8');
  const candBuf = Buffer.from(candidateHash, 'utf8');
  if (storedBuf.length !== candBuf.length) return false;
  return crypto.timingSafeEqual(storedBuf, candBuf);
}

/** Parses simple SCIM equality filters safely without complex regexes. */
export function parseScimEqFilter(rawFilter?: string | null): { attr: string; value: string } | null {
  const f = String(rawFilter || '').trim();
  if (!f || f.length > 300) return null;
  const lower = f.toLowerCase();
  const eqIdx = lower.indexOf(' eq ');
  if (eqIdx <= 0) return null;
  const attr = f.slice(0, eqIdx).trim();
  let val = f.slice(eqIdx + 4).trim();
  if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
    val = val.slice(1, -1);
  }
  if (!attr || !val || !/^[a-zA-Z0-9_.]+$/.test(attr)) return null;
  return { attr: attr.toLowerCase(), value: val };
}

function getUserGroupRefs(userId: string): Array<{ value: string; display: string }> {
  const rows = db
    .prepare(`
      SELECT g.id, g.display_name
      FROM scim_groups g
      JOIN scim_group_members m ON m.group_id = g.id
      WHERE m.user_id = ?
      ORDER BY g.display_name ASC
    `)
    .all(userId) as Array<{ id: string; display_name: string }>;
  return rows.map((r) => ({ value: r.id, display: r.display_name }));
}

function getBatchUserGroupRefs(userIds: string[]): Map<string, Array<{ value: string; display: string }>> {
  const map = new Map<string, Array<{ value: string; display: string }>>();
  if (userIds.length === 0) return map;
  const placeholders = userIds.map(() => '?').join(',');
  const rows = db
    .prepare(`
      SELECT m.user_id, g.id, g.display_name
      FROM scim_groups g
      JOIN scim_group_members m ON m.group_id = g.id
      WHERE m.user_id IN (${placeholders})
      ORDER BY g.display_name ASC
    `)
    .all(...userIds) as Array<{ user_id: string; id: string; display_name: string }>;
  for (const r of rows) {
    let arr = map.get(r.user_id);
    if (!arr) {
      arr = [];
      map.set(r.user_id, arr);
    }
    arr.push({ value: r.id, display: r.display_name });
  }
  return map;
}

export function formatScimUser(
  row: any,
  baseUrl: string,
  preloadedGroups?: Array<{ value: string; display: string }>
) {
  const groups = preloadedGroups ?? getUserGroupRefs(row.id);
  const displayName = String(row.display_name || row.username || '').trim();
  return {
    schemas: [SCIM_SCHEMA_USER],
    id: row.id,
    externalId: row.scim_external_id || undefined,
    userName: row.username,
    displayName,
    name: { formatted: displayName },
    active: Number(row.active ?? 1) !== 0,
    emails: row.email
      ? [{ value: row.email, type: 'work', primary: true }]
      : [],
    groups,
    meta: {
      resourceType: 'User',
      created: row.created_at || undefined,
      location: `${baseUrl}/Users/${encodeURIComponent(row.id)}`
    }
  };
}

function getBatchGroupMembers(groupIds: string[]): Map<string, Array<{ id: string; username: string }>> {
  const map = new Map<string, Array<{ id: string; username: string }>>();
  if (groupIds.length === 0) return map;
  const placeholders = groupIds.map(() => '?').join(',');
  const rows = db
    .prepare(`
      SELECT m.group_id, u.id, u.username
      FROM scim_group_members m
      JOIN users u ON u.id = m.user_id
      WHERE m.group_id IN (${placeholders})
      ORDER BY u.username ASC
    `)
    .all(...groupIds) as Array<{ group_id: string; id: string; username: string }>;
  for (const r of rows) {
    let arr = map.get(r.group_id);
    if (!arr) {
      arr = [];
      map.set(r.group_id, arr);
    }
    arr.push({ id: r.id, username: r.username });
  }
  return map;
}

export function formatScimGroup(
  groupRow: any,
  baseUrl: string,
  preloadedMembers?: Array<{ id: string; username: string }>
) {
  const members =
    preloadedMembers ??
    (db
      .prepare(`
        SELECT u.id, u.username
        FROM scim_group_members m
        JOIN users u ON u.id = m.user_id
        WHERE m.group_id = ?
        ORDER BY u.username ASC
      `)
      .all(groupRow.id) as Array<{ id: string; username: string }>);

  return {
    schemas: [SCIM_SCHEMA_GROUP],
    id: groupRow.id,
    externalId: groupRow.external_id || undefined,
    displayName: groupRow.display_name,
    members: members.map((m) => ({
      value: m.id,
      display: m.username,
      $ref: `${baseUrl}/Users/${encodeURIComponent(m.id)}`
    })),
    meta: {
      resourceType: 'Group',
      created: groupRow.created_at || undefined,
      lastModified: groupRow.updated_at || undefined,
      location: `${baseUrl}/Groups/${encodeURIComponent(groupRow.id)}`
    }
  };
}

function revokeUserAccessImmediately(userId: string, oldUsername: string, newUsername?: string): void {
  revokeUserSessions(userId);
  if (newUsername && newUsername !== oldUsername) {
    db.prepare('UPDATE api_keys SET revoked_at = CURRENT_TIMESTAMP WHERE created_by IN (?, ?) AND revoked_at IS NULL').run(
      oldUsername,
      newUsername
    );
  } else {
    db.prepare('UPDATE api_keys SET revoked_at = CURRENT_TIMESTAMP WHERE created_by = ? AND revoked_at IS NULL').run(oldUsername);
  }
  bumpAuthEpoch();
}

function syncUserRoleFromScimGroups(userId: string): void {
  const userRow = db
    .prepare('SELECT id, username, role, tenant_id, custom_role_id FROM users WHERE id = ?')
    .get(userId) as any;
  if (!userRow || ELEVATED_ROLES.has(String(userRow.role || ''))) return;

  const groupNames = db
    .prepare(`
      SELECT g.display_name
      FROM scim_groups g
      JOIN scim_group_members m ON m.group_id = g.id
      WHERE m.user_id = ?
    `)
    .all(userId)
    .map((r: any) => String(r.display_name || ''))
    .filter(Boolean);

  const res = applyOidcRoleMapping(userRow, { groups: groupNames });
  if (res.denied) {
    const uFull = db.prepare('SELECT username FROM users WHERE id = ?').get(userId) as { username?: string } | undefined;
    db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(userId);
    revokeUserAccessImmediately(userId, uFull?.username || userRow.username, uFull?.username || userRow.username);
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, 'scim-provisioning', 'SCIM User Deactivated', ?)`).run(
      `aud-scim-deny-${crypto.randomUUID()}`,
      `Deactivated user '${userRow.username}' via SCIM 2.0 group sync (no matching role mapping rule under deny policy).`
    );
    return;
  }
  if (res.change) {
    revokeUserSessions(userId);
    bumpAuthEpoch();
    const changeSummary =
      typeof res.change === 'string'
        ? res.change
        : `role ${res.change.fromRole} -> ${res.change.toRole}, tenant ${res.change.fromTenant || 'none'} -> ${res.change.toTenant || 'none'}${res.change.rule ? ` (rule: ${res.change.rule})` : ''}`;
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, 'scim-provisioning', 'SCIM Role Synced', ?)`).run(
      `aud-scim-role-${crypto.randomUUID()}`,
      `Updated role/tenant for '${userRow.username}' via SCIM 2.0 group sync (${changeSummary}) and revoked active sessions.`
    );
  }
}

function extractEmailFromScimPayload(body: any): string {
  if (Array.isArray(body?.emails) && body.emails.length > 0) {
    const primary = body.emails.find((e: any) => e && e.primary) || body.emails[0];
    if (primary?.value) return String(primary.value).trim().toLowerCase();
  }
  if (typeof body?.email === 'string') return body.email.trim().toLowerCase();
  return '';
}

function extractDisplayNameFromScimPayload(body: any, fallbackUsername: string): string {
  if (typeof body?.displayName === 'string' && body.displayName.trim()) {
    return body.displayName.trim().slice(0, 128);
  }
  if (typeof body?.name?.formatted === 'string' && body.name.formatted.trim()) {
    return body.name.formatted.trim().slice(0, 128);
  }
  const given = String(body?.name?.givenName || '').trim();
  const family = String(body?.name?.familyName || '').trim();
  if (given || family) return `${given} ${family}`.trim().slice(0, 128);
  return fallbackUsername;
}

export function listScimUsers(params: {
  filter?: string;
  startIndex?: number;
  count?: number;
  baseUrl: string;
}) {
  const startIndex = Math.max(1, Number(params.startIndex || 1) || 1);
  const count = Math.min(200, Math.max(1, Number(params.count || 100) || 100));
  const parsedFilter = parseScimEqFilter(params.filter);

  let whereSql = '';
  let whereParams: any[] = [];
  if (parsedFilter) {
    if (parsedFilter.attr === 'username') {
      whereSql = 'WHERE LOWER(username) = LOWER(?)';
      whereParams = [parsedFilter.value];
    } else if (parsedFilter.attr === 'externalid') {
      whereSql = 'WHERE scim_external_id = ?';
      whereParams = [parsedFilter.value];
    } else if (parsedFilter.attr === 'emails.value' || parsedFilter.attr === 'email') {
      whereSql = 'WHERE LOWER(email) = LOWER(?)';
      whereParams = [parsedFilter.value];
    } else if (parsedFilter.attr === 'displayname') {
      whereSql = 'WHERE LOWER(display_name) = LOWER(?)';
      whereParams = [parsedFilter.value];
    } else {
      return {
        schemas: [SCIM_SCHEMA_LIST],
        totalResults: 0,
        startIndex,
        itemsPerPage: 0,
        Resources: []
      };
    }
  }

  const totalResults = Number(
    (db.prepare(`SELECT COUNT(*) as c FROM users ${whereSql}`).get(...whereParams) as { c?: number } | undefined)?.c || 0
  );
  const sliced = db
    .prepare(`SELECT * FROM users ${whereSql} ORDER BY created_at ASC LIMIT ? OFFSET ?`)
    .all(...whereParams, count, startIndex - 1) as any[];
  const groupsByUser = getBatchUserGroupRefs(sliced.map((r) => String(r.id)));
  return {
    schemas: [SCIM_SCHEMA_LIST],
    totalResults,
    startIndex,
    itemsPerPage: sliced.length,
    Resources: sliced.map((r) => formatScimUser(r, params.baseUrl, groupsByUser.get(String(r.id)) || []))
  };
}

export function getScimUserById(userId: string, baseUrl: string) {
  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as any;
  if (!row) return null;
  return formatScimUser(row, baseUrl);
}

export function createScimUser(body: any, baseUrl: string): { status: number; payload: any } {
  const rawUsername = String(body?.userName || '').trim();
  if (!rawUsername || rawUsername.length > 128) {
    return { status: 400, payload: scimErrorPayload(400, 'userName is required.', 'invalidValue') };
  }
  const extractedEmail = extractEmailFromScimPayload(body);
  const email = extractedEmail || (rawUsername.includes('@') ? rawUsername.toLowerCase() : '');
  if (!email) {
    return { status: 400, payload: scimErrorPayload(400, 'A primary email address is required.', 'invalidValue') };
  }
  const externalId = body?.externalId ? String(body.externalId).trim().slice(0, 128) : null;
  const existing = db
    .prepare(
      `SELECT id FROM users
       WHERE LOWER(username) = LOWER(?)
          OR LOWER(email) = LOWER(?)
          OR (scim_external_id IS NOT NULL AND scim_external_id = ?)
       LIMIT 1`
    )
    .get(rawUsername, email, externalId || '__none__') as { id: string } | undefined;
  if (existing) {
    return { status: 409, payload: scimErrorPayload(409, `User '${rawUsername}' or email '${email}' already exists.`, 'uniqueness') };
  }

  const cfg = getScimSettings();
  const id = `usr-scim-${crypto.randomUUID()}`;
  const displayName = extractDisplayNameFromScimPayload(body, rawUsername);
  const active = body?.active === false ? 0 : 1;
  // Empty password_hash blocks public local password resets so SCIM users stay SSO/Passkey-only.
  db.prepare(`
    INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_enabled, active, display_name, scim_external_id)
    VALUES (?, ?, ?, ?, ?, '', 0, ?, ?, ?)
  `).run(id, rawUsername, email, cfg.defaultRole, cfg.defaultTenantId, active, displayName, externalId);

  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, 'scim-provisioning', 'SCIM User Provisioned', ?)`).run(
    `aud-scim-uadd-${crypto.randomUUID()}`,
    `Provisioned user '${rawUsername}' (active=${Boolean(active)}, role=${cfg.defaultRole}).`
  );

  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  return { status: 201, payload: formatScimUser(row, baseUrl) };
}

export function updateScimUserPutOrPatch(
  userId: string,
  body: any,
  isPatch: boolean,
  baseUrl: string
): { status: number; payload: any } {
  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as any;
  if (!row) {
    return { status: 404, payload: scimErrorPayload(404, 'User not found.') };
  }

  // Never allow SCIM to mutate or hijack MSP Super Admin / elevated admin accounts (email, username, active, etc.)
  if (ELEVATED_ROLES.has(String(row.role || ''))) {
    return {
      status: 403,
      payload: scimErrorPayload(403, 'Protected MSP Super Admin accounts cannot be modified via SCIM.')
    };
  }

  const oldUsername = String(row.username || '');
  let nextActive = Number(row.active ?? 1) !== 0;
  let nextEmail = String(row.email || '');
  let nextDisplayName = String(row.display_name || row.username || '');
  let nextExternalId = row.scim_external_id || null;
  let nextUsername = oldUsername;

  if (isPatch) {
    const ops = Array.isArray(body?.Operations) ? body.Operations : [];
    for (const op of ops) {
      const opType = String(op?.op || 'replace').toLowerCase();
      if (opType !== 'replace' && opType !== 'add' && opType !== 'remove') continue;
      const p = String(op?.path || '').toLowerCase();
      const v = op?.value;

      if (!p && v && typeof v === 'object') {
        if (v.active !== undefined) nextActive = Boolean(v.active);
        if (v.displayName !== undefined) nextDisplayName = String(v.displayName || '').trim().slice(0, 128);
        if (v.externalId !== undefined) nextExternalId = v.externalId ? String(v.externalId).trim().slice(0, 128) : null;
        if (v.userName !== undefined && String(v.userName).trim()) nextUsername = String(v.userName).trim().slice(0, 128);
        if (v.emails !== undefined) nextEmail = extractEmailFromScimPayload(v);
      } else if (p === 'active') {
        nextActive = opType === 'remove' ? false : Boolean(v);
      } else if (p === 'displayname') {
        nextDisplayName = opType === 'remove' ? '' : String(v || '').trim().slice(0, 128);
      } else if (p === 'externalid') {
        nextExternalId = opType === 'remove' ? null : String(v || '').trim().slice(0, 128) || null;
      } else if (p === 'username' && typeof v === 'string' && v.trim()) {
        nextUsername = v.trim().slice(0, 128);
      } else if (p.startsWith('emails')) {
        nextEmail = opType === 'remove' ? '' : extractEmailFromScimPayload(Array.isArray(v) ? { emails: v } : { email: v });
      }
    }
  } else {
    if (body?.active !== undefined) nextActive = Boolean(body.active);
    if (body?.userName && String(body.userName).trim()) nextUsername = String(body.userName).trim().slice(0, 128);
    nextEmail = extractEmailFromScimPayload(body) || nextEmail;
    nextDisplayName = extractDisplayNameFromScimPayload(body, nextUsername);
    if (body?.externalId !== undefined) {
      nextExternalId = body.externalId ? String(body.externalId).trim().slice(0, 128) : null;
    }
  }

  if (!nextEmail) {
    return {
      status: 400,
      payload: scimErrorPayload(400, 'A primary email address is required.', 'invalidValue')
    };
  }

  const collision = db
    .prepare(
      `SELECT id FROM users
       WHERE id != ?
         AND (LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?))
       LIMIT 1`
    )
    .get(userId, nextUsername, nextEmail) as { id: string } | undefined;
  if (collision) {
    return {
      status: 409,
      payload: scimErrorPayload(409, `Username '${nextUsername}' or email '${nextEmail}' is already assigned to another user.`, 'uniqueness')
    };
  }

  const wasActive = Number(row.active ?? 1) !== 0;
  const oldEmail = String(row.email || '').trim().toLowerCase();
  const identityChanged =
    oldUsername.toLowerCase() !== nextUsername.toLowerCase() || oldEmail !== nextEmail.toLowerCase();
  db.prepare(`
    UPDATE users
    SET username = ?, email = ?, display_name = ?, scim_external_id = ?, active = ?
    WHERE id = ?
  `).run(nextUsername, nextEmail, nextDisplayName || nextUsername, nextExternalId, nextActive ? 1 : 0, userId);

  if (wasActive && !nextActive) {
    revokeUserAccessImmediately(userId, oldUsername, nextUsername);
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, 'scim-provisioning', 'SCIM User Deactivated', ?)`).run(
      `aud-scim-dis-${crypto.randomUUID()}`,
      `Deactivated user '${nextUsername}' via SCIM 2.0 and revoked all active sessions and API keys.`
    );
  } else if (!wasActive && nextActive) {
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, 'scim-provisioning', 'SCIM User Reactivated', ?)`).run(
      `aud-scim-ena-${crypto.randomUUID()}`,
      `Reactivated user '${nextUsername}' via SCIM 2.0.`
    );
  } else if (identityChanged) {
    revokeUserSessions(userId);
    bumpAuthEpoch();
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, 'scim-provisioning', 'SCIM User Identity Updated', ?)`).run(
      `aud-scim-upd-${crypto.randomUUID()}`,
      `Updated identity for user '${oldUsername}' -> '${nextUsername}' (${oldEmail} -> ${nextEmail}) via SCIM 2.0 and revoked active sessions.`
    );
  }

  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  return { status: 200, payload: formatScimUser(updated, baseUrl) };
}

export function deleteScimUser(userId: string): { status: number; payload?: any } {
  const row = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(userId) as any;
  if (!row) {
    return { status: 404, payload: scimErrorPayload(404, 'User not found.') };
  }
  if (ELEVATED_ROLES.has(String(row.role || ''))) {
    return { status: 403, payload: scimErrorPayload(403, 'Protected MSP Super Admin accounts cannot be deleted via SCIM.') };
  }

  // Soft-deprovision (active = 0) + revoke sessions/API keys + strip group links so audit logs stay linked cleanly
  db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(userId);
  db.prepare('DELETE FROM scim_group_members WHERE user_id = ?').run(userId);
  revokeUserAccessImmediately(userId, row.username);

  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, 'scim-provisioning', 'SCIM User Deprovisioned', ?)`).run(
    `aud-scim-udel-${crypto.randomUUID()}`,
    `Deprovisioned user '${row.username}' via SCIM DELETE; sessions and API keys revoked.`
  );
  return { status: 204 };
}

export function listScimGroups(params: {
  filter?: string;
  startIndex?: number;
  count?: number;
  baseUrl: string;
}) {
  const startIndex = Math.max(1, Number(params.startIndex || 1) || 1);
  const count = Math.min(200, Math.max(1, Number(params.count || 100) || 100));
  const parsedFilter = parseScimEqFilter(params.filter);

  let whereSql = '';
  let whereParams: any[] = [];
  if (parsedFilter) {
    if (parsedFilter.attr === 'displayname') {
      whereSql = 'WHERE LOWER(display_name) = LOWER(?)';
      whereParams = [parsedFilter.value];
    } else if (parsedFilter.attr === 'externalid') {
      whereSql = 'WHERE external_id = ?';
      whereParams = [parsedFilter.value];
    } else {
      return {
        schemas: [SCIM_SCHEMA_LIST],
        totalResults: 0,
        startIndex,
        itemsPerPage: 0,
        Resources: []
      };
    }
  }

  const totalResults = Number(
    (db.prepare(`SELECT COUNT(*) as c FROM scim_groups ${whereSql}`).get(...whereParams) as { c?: number } | undefined)?.c || 0
  );
  const sliced = db
    .prepare(`SELECT * FROM scim_groups ${whereSql} ORDER BY display_name ASC LIMIT ? OFFSET ?`)
    .all(...whereParams, count, startIndex - 1) as any[];
  const membersByGroup = getBatchGroupMembers(sliced.map((r) => String(r.id)));
  return {
    schemas: [SCIM_SCHEMA_LIST],
    totalResults,
    startIndex,
    itemsPerPage: sliced.length,
    Resources: sliced.map((r) => formatScimGroup(r, params.baseUrl, membersByGroup.get(String(r.id)) || []))
  };
}

export function getScimGroupById(groupId: string, baseUrl: string) {
  const row = db.prepare('SELECT * FROM scim_groups WHERE id = ?').get(groupId) as any;
  if (!row) return null;
  return formatScimGroup(row, baseUrl);
}

function replaceGroupMembers(groupId: string, memberIds: string[]): void {
  const prevMembers = db
    .prepare('SELECT user_id FROM scim_group_members WHERE group_id = ?')
    .all(groupId)
    .map((r: any) => String(r.user_id));

  db.prepare('DELETE FROM scim_group_members WHERE group_id = ?').run(groupId);
  const insert = db.prepare('INSERT OR IGNORE INTO scim_group_members (group_id, user_id) VALUES (?, ?)');
  const nextIds: string[] = [];
  for (const uid of memberIds) {
    const clean = String(uid || '').trim();
    if (!clean) continue;
    const exists = db.prepare('SELECT id FROM users WHERE id = ?').get(clean);
    if (exists) {
      insert.run(groupId, clean);
      nextIds.push(clean);
    }
  }

  const affected = new Set([...prevMembers, ...nextIds]);
  for (const uid of affected) {
    syncUserRoleFromScimGroups(uid);
  }
}

export function createScimGroup(body: any, baseUrl: string): { status: number; payload: any } {
  const displayName = String(body?.displayName || '').trim().slice(0, 128);
  if (!displayName) {
    return { status: 400, payload: scimErrorPayload(400, 'displayName is required.', 'invalidValue') };
  }
  const dup = db.prepare('SELECT id FROM scim_groups WHERE LOWER(display_name) = LOWER(?)').get(displayName);
  if (dup) {
    return { status: 409, payload: scimErrorPayload(409, `Group '${displayName}' already exists.`, 'uniqueness') };
  }

  const id = `grp-scim-${crypto.randomUUID()}`;
  const externalId = body?.externalId ? String(body.externalId).trim().slice(0, 128) : null;
  db.prepare('INSERT INTO scim_groups (id, external_id, display_name) VALUES (?, ?, ?)').run(id, externalId, displayName);

  const memberIds = Array.isArray(body?.members)
    ? body.members.map((m: any) => String(m?.value || '')).filter(Boolean)
    : [];
  if (memberIds.length > 0) {
    replaceGroupMembers(id, memberIds);
  }

  const row = db.prepare('SELECT * FROM scim_groups WHERE id = ?').get(id);
  return { status: 201, payload: formatScimGroup(row, baseUrl) };
}

export function updateScimGroupPutOrPatch(
  groupId: string,
  body: any,
  isPatch: boolean,
  baseUrl: string
): { status: number; payload: any } {
  const row = db.prepare('SELECT * FROM scim_groups WHERE id = ?').get(groupId) as any;
  if (!row) {
    return { status: 404, payload: scimErrorPayload(404, 'Group not found.') };
  }

  let nextDisplayName = String(row.display_name || '');
  let nextExternalId = row.external_id || null;
  const affectedUsers = new Set<string>();

  if (!isPatch) {
    if (body?.displayName && String(body.displayName).trim()) {
      nextDisplayName = String(body.displayName).trim().slice(0, 128);
    }
    if (body?.externalId !== undefined) {
      nextExternalId = body.externalId ? String(body.externalId).trim().slice(0, 128) : null;
    }
    db.prepare('UPDATE scim_groups SET display_name = ?, external_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(
      nextDisplayName,
      nextExternalId,
      groupId
    );
    if (Array.isArray(body?.members)) {
      replaceGroupMembers(
        groupId,
        body.members.map((m: any) => String(m?.value || '')).filter(Boolean)
      );
    }
  } else {
    const ops = Array.isArray(body?.Operations) ? body.Operations : [];
    for (const op of ops) {
      const opType = String(op?.op || 'replace').toLowerCase();
      const rawPath = String(op?.path || '');
      const p = rawPath.toLowerCase();
      const v = op?.value;

      if (!p && v && typeof v === 'object') {
        if (v.displayName) nextDisplayName = String(v.displayName).trim().slice(0, 128);
        if (v.externalId !== undefined) nextExternalId = v.externalId ? String(v.externalId).trim().slice(0, 128) : null;
        if (Array.isArray(v.members)) {
          replaceGroupMembers(
            groupId,
            v.members.map((m: any) => String(m?.value || '')).filter(Boolean)
          );
        }
      } else if (p === 'displayname' && typeof v === 'string' && v.trim()) {
        nextDisplayName = v.trim().slice(0, 128);
      } else if (p === 'externalid') {
        nextExternalId = v ? String(v).trim().slice(0, 128) : null;
      } else if (p.startsWith('members')) {
        // Handle Entra/Okta members[value eq "..."] filter syntax cleanly without complex regex
        let targetedMemberId = '';
        const eqIdx = p.indexOf('value eq ');
        if (eqIdx > 0) {
          targetedMemberId = rawPath
            .slice(eqIdx + 9)
            .replace(/[\]"']/g, '')
            .trim();
        }
        if (opType === 'remove') {
          if (targetedMemberId) {
            db.prepare('DELETE FROM scim_group_members WHERE group_id = ? AND user_id = ?').run(groupId, targetedMemberId);
            affectedUsers.add(targetedMemberId);
          } else if (Array.isArray(v)) {
            for (const item of v) {
              const uid = String(item?.value || '').trim();
              if (uid) {
                db.prepare('DELETE FROM scim_group_members WHERE group_id = ? AND user_id = ?').run(groupId, uid);
                affectedUsers.add(uid);
              }
            }
          } else {
            const existing = db
              .prepare('SELECT user_id FROM scim_group_members WHERE group_id = ?')
              .all(groupId)
              .map((r: any) => String(r.user_id));
            db.prepare('DELETE FROM scim_group_members WHERE group_id = ?').run(groupId);
            for (const uid of existing) affectedUsers.add(uid);
          }
        } else if (opType === 'add') {
          const list = Array.isArray(v) ? v : v?.value ? [v] : [];
          for (const item of list) {
            const uid = String(item?.value || '').trim();
            if (uid && db.prepare('SELECT id FROM users WHERE id = ?').get(uid)) {
              db.prepare('INSERT OR IGNORE INTO scim_group_members (group_id, user_id) VALUES (?, ?)').run(groupId, uid);
              affectedUsers.add(uid);
            }
          }
        } else if (opType === 'replace') {
          const list = Array.isArray(v) ? v.map((m: any) => String(m?.value || '')).filter(Boolean) : [];
          replaceGroupMembers(groupId, list);
        }
      }
    }
    db.prepare('UPDATE scim_groups SET display_name = ?, external_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(
      nextDisplayName,
      nextExternalId,
      groupId
    );
    if (nextDisplayName !== String(row.display_name || '')) {
      const currentMembers = db
        .prepare('SELECT user_id FROM scim_group_members WHERE group_id = ?')
        .all(groupId) as Array<{ user_id: string }>;
      for (const m of currentMembers) affectedUsers.add(String(m.user_id));
    }
    for (const uid of affectedUsers) {
      syncUserRoleFromScimGroups(uid);
    }
  }

  if (!isPatch && nextDisplayName !== String(row.display_name || '')) {
    const currentMembers = db
      .prepare('SELECT user_id FROM scim_group_members WHERE group_id = ?')
      .all(groupId) as Array<{ user_id: string }>;
    for (const m of currentMembers) {
      syncUserRoleFromScimGroups(String(m.user_id));
    }
  }

  const updated = db.prepare('SELECT * FROM scim_groups WHERE id = ?').get(groupId);
  return { status: 200, payload: formatScimGroup(updated, baseUrl) };
}

export function deleteScimGroup(groupId: string): { status: number; payload?: any } {
  const row = db.prepare('SELECT id FROM scim_groups WHERE id = ?').get(groupId);
  if (!row) {
    return { status: 404, payload: scimErrorPayload(404, 'Group not found.') };
  }
  const members = db
    .prepare('SELECT user_id FROM scim_group_members WHERE group_id = ?')
    .all(groupId)
    .map((r: any) => String(r.user_id));

  db.prepare('DELETE FROM scim_groups WHERE id = ?').run(groupId);
  for (const uid of members) {
    syncUserRoleFromScimGroups(uid);
  }
  return { status: 204 };
}

export { SCIM_SCHEMA_PATCH };
