import crypto from 'crypto';
import type { FastifyRequest } from 'fastify';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} from '@simplewebauthn/server';
import type {
  RegistrationResponseJSON,
  AuthenticationResponseJSON
} from '@simplewebauthn/server';

type PasskeyTransport = NonNullable<
  NonNullable<Parameters<typeof generateRegistrationOptions>[0]['excludeCredentials']>[number]['transports']
>[number];
import { db } from '../../db/index.js';
import { AuthenticatedUser, hydrateUserRow } from './index.js';

const CHALLENGE_TTL_MS = 5 * 60_000;

export interface WebAuthnRpContext {
  rpID: string;
  origin: string;
  rpName: string;
}

export interface PasskeySummary {
  id: string;
  name: string;
  deviceType: string;
  backedUp: boolean;
  transports: string[];
  lastUsedAt: string | null;
  createdAt: string;
}

function normalizeHostHeader(raw: string): string {
  const clean = String(raw || '').trim();
  if (!clean) return '';
  // Reject whitespace or control characters in Host header
  if (/[\s\r\n\0/\\]/.test(clean)) return '';
  return clean;
}

function extractHostnameWithoutPort(hostWithPort: string): string {
  if (!hostWithPort) return '';
  if (hostWithPort.startsWith('[')) {
    const end = hostWithPort.indexOf(']');
    return end > 1 ? hostWithPort.slice(1, end).toLowerCase() : '';
  }
  const idx = hostWithPort.indexOf(':');
  return (idx >= 0 ? hostWithPort.slice(0, idx) : hostWithPort).toLowerCase();
}

export function arePasskeysEnabled(): boolean {
  try {
    const row = db.prepare('SELECT passkeys_enabled FROM settings WHERE id = 1').get() as
      | { passkeys_enabled?: number | null }
      | undefined;
    if (!row || row.passkeys_enabled === undefined || row.passkeys_enabled === null) return true;
    return Number(row.passkeys_enabled) !== 0;
  } catch {
    return true;
  }
}

export function resolveWebAuthnRpAndOrigin(req: FastifyRequest): WebAuthnRpContext {
  let brandName = 'Vitrine RMM';
  let customDomain = '';
  try {
    const s = db
      .prepare('SELECT brand_name, custom_domain FROM settings WHERE id = 1')
      .get() as { brand_name?: string; custom_domain?: string } | undefined;
    if (s?.brand_name) brandName = String(s.brand_name).trim() || 'Vitrine RMM';
    if (s?.custom_domain) customDomain = String(s.custom_domain).trim();
  } catch {
    // Ignore DB errors during bootstrap
  }

  const trustProxy = process.env.VITRINE_TRUST_PROXY === 'true';
  const fwdProto = trustProxy
    ? String(req.headers['x-forwarded-proto'] || '')
        .split(',')[0]
        .trim()
        .toLowerCase()
    : '';
  const proto = fwdProto === 'https' || req.protocol === 'https' ? 'https' : 'http';

  const fwdHost = trustProxy
    ? normalizeHostHeader(String(req.headers['x-forwarded-host'] || '').split(',')[0] || '')
    : '';
  const rawHost = fwdHost || normalizeHostHeader(String(req.headers.host || ''));

  let customOrigin = '';
  let customHost = '';
  if (customDomain) {
    try {
      const parsed = new URL(customDomain.includes('://') ? customDomain : `${proto}://${customDomain}`);
      customOrigin = parsed.origin;
      customHost = parsed.hostname.toLowerCase();
    } catch {
      customOrigin = '';
      customHost = '';
    }
  }

  const reqOriginRaw = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  let reqOrigin = '';
  let reqOriginHost = '';
  if (reqOriginRaw) {
    try {
      const parsedOrigin = new URL(reqOriginRaw);
      if (parsedOrigin.protocol === 'https:' || parsedOrigin.protocol === 'http:') {
        reqOrigin = parsedOrigin.origin;
        reqOriginHost = parsedOrigin.hostname.toLowerCase();
      }
    } catch {
      reqOrigin = '';
    }
  }

  const hostHostname = extractHostnameWithoutPort(rawHost);
  let effectiveOrigin = customOrigin || (rawHost ? `${proto}://${rawHost}` : 'http://localhost:8080');
  let rpID = customHost || hostHostname || 'localhost';

  // If request carries an explicit Origin, only allow overriding rpID/origin when it matches
  // the configured customHost (or localhost/127.0.0.1 in non-production when customHost is unset).
  if (reqOrigin && reqOriginHost) {
    const isDevLocalhost =
      !customHost &&
      process.env.NODE_ENV !== 'production' &&
      (reqOriginHost === 'localhost' || reqOriginHost === '127.0.0.1');
    if ((customHost && reqOriginHost === customHost) || (!customHost && reqOriginHost === hostHostname) || isDevLocalhost) {
      effectiveOrigin = reqOrigin;
      rpID = reqOriginHost;
    }
  }

  return {
    rpID,
    origin: effectiveOrigin,
    rpName: brandName
  };
}

function cleanupExpiredChallenges(): void {
  try {
    db.prepare('DELETE FROM webauthn_challenges WHERE expires_at <= ?').run(new Date().toISOString());
  } catch {
    // Ignore cleanup errors
  }
}

function storeChallenge(params: {
  challenge: string;
  purpose: 'register' | 'login' | 'stepup';
  userId?: string | null;
  rpID: string;
  origin: string;
}): string {
  cleanupExpiredChallenges();
  const id = `wac-${crypto.randomUUID()}`;
  const expiresAt = new Date(Date.now() + CHALLENGE_TTL_MS).toISOString();
  db.prepare(`
    INSERT INTO webauthn_challenges (id, challenge, purpose, user_id, rp_id, origin, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(id, params.challenge, params.purpose, params.userId || null, params.rpID, params.origin, expiresAt);
  return id;
}

function consumeChallenge(
  challengeId: string,
  expectedPurpose: 'register' | 'login' | 'stepup',
  expectedUserId?: string | null
): { challenge: string; rp_id: string; origin: string; user_id: string | null } | null {
  cleanupExpiredChallenges();
  const cleanId = String(challengeId || '').trim();
  if (!cleanId) return null;

  const txn = db.transaction(() => {
    const row = db
      .prepare('SELECT id, challenge, purpose, user_id, rp_id, origin, expires_at FROM webauthn_challenges WHERE id = ?')
      .get(cleanId) as any;
    if (!row) return null;
    db.prepare('DELETE FROM webauthn_challenges WHERE id = ?').run(cleanId);
    if (row.purpose !== expectedPurpose) return null;
    if (expectedUserId && row.user_id && row.user_id !== expectedUserId) return null;
    if (!row.expires_at || new Date(row.expires_at).getTime() <= Date.now()) return null;
    return row;
  });

  return txn();
}

export function listUserPasskeys(userId: string): PasskeySummary[] {
  const rows = db
    .prepare(
      'SELECT id, name, device_type, backed_up, transports_json, last_used_at, created_at FROM user_passkeys WHERE user_id = ? ORDER BY created_at DESC'
    )
    .all(userId) as any[];
  return rows.map((r) => {
    let transports: string[] = [];
    try {
      const parsed = JSON.parse(String(r.transports_json || '[]'));
      if (Array.isArray(parsed)) transports = parsed.map(String);
    } catch {
      transports = [];
    }
    return {
      id: r.id,
      name: r.name || 'Passkey',
      deviceType: r.device_type || 'singleDevice',
      backedUp: Boolean(r.backed_up),
      transports,
      lastUsedAt: r.last_used_at || null,
      createdAt: r.created_at
    };
  });
}

export function countUserPasskeys(userId: string): number {
  const row = db.prepare('SELECT COUNT(*) as c FROM user_passkeys WHERE user_id = ?').get(userId) as
    | { c: number }
    | undefined;
  return Number(row?.c || 0);
}

export function renameUserPasskey(userId: string, credentialId: string, rawName: string): boolean {
  const cleanName = String(rawName || '').trim().slice(0, 64);
  if (!cleanName) return false;
  const res = db
    .prepare('UPDATE user_passkeys SET name = ? WHERE id = ? AND user_id = ?')
    .run(cleanName, credentialId, userId);
  return res.changes > 0;
}

export function deleteUserPasskey(userId: string, credentialId: string): boolean {
  const res = db.prepare('DELETE FROM user_passkeys WHERE id = ? AND user_id = ?').run(credentialId, userId);
  return res.changes > 0;
}

export async function beginPasskeyRegistration(req: FastifyRequest, user: AuthenticatedUser) {
  if (!arePasskeysEnabled()) {
    throw new Error('Passkeys are disabled by your organization administrator.');
  }
  const rp = resolveWebAuthnRpAndOrigin(req);
  const existing = db
    .prepare('SELECT id, transports_json FROM user_passkeys WHERE user_id = ?')
    .all(user.id) as Array<{ id: string; transports_json?: string | null }>;

  const excludeCredentials = existing.map((cred) => {
    let transports: PasskeyTransport[] | undefined;
    try {
      const parsed = JSON.parse(String(cred.transports_json || '[]'));
      if (Array.isArray(parsed) && parsed.length > 0) {
        transports = parsed as PasskeyTransport[];
      }
    } catch {
      transports = undefined;
    }
    return { id: cred.id, transports };
  });

  const options = await generateRegistrationOptions({
    rpName: rp.rpName,
    rpID: rp.rpID,
    userName: user.username,
    userDisplayName: user.email || user.username,
    userID: new TextEncoder().encode(user.id),
    attestationType: 'none',
    excludeCredentials,
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required'
    }
  });

  const challengeId = storeChallenge({
    challenge: options.challenge,
    purpose: 'register',
    userId: user.id,
    rpID: rp.rpID,
    origin: rp.origin
  });

  return { challengeId, options };
}

export async function finishPasskeyRegistration(params: {
  req: FastifyRequest;
  user: AuthenticatedUser;
  challengeId: string;
  response: RegistrationResponseJSON;
  name?: string;
}): Promise<PasskeySummary> {
  if (!arePasskeysEnabled()) {
    throw new Error('Passkeys are disabled by your organization administrator.');
  }
  const ch = consumeChallenge(params.challengeId, 'register', params.user.id);
  if (!ch) {
    throw new Error('Passkey registration challenge is missing or expired. Please try again.');
  }

  const verification = await verifyRegistrationResponse({
    response: params.response,
    expectedChallenge: ch.challenge,
    expectedOrigin: ch.origin,
    expectedRPID: ch.rp_id,
    requireUserVerification: true
  });

  if (!verification.verified || !verification.registrationInfo) {
    throw new Error('Passkey registration verification failed.');
  }

  const info = verification.registrationInfo;
  const cred = info.credential;
  const pubKeyB64 = Buffer.from(cred.publicKey).toString('base64url');
  const transportsJson = JSON.stringify(cred.transports || []);
  const friendlyName =
    String(params.name || '')
      .trim()
      .slice(0, 64) ||
    (info.credentialDeviceType === 'multiDevice' ? 'Synced Passkey' : 'Security Key / Device Passkey');

  const ins = db
    .prepare(`
      INSERT INTO user_passkeys (id, user_id, name, public_key_b64, counter, device_type, backed_up, transports_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO NOTHING
    `)
    .run(
      cred.id,
      params.user.id,
      friendlyName,
      pubKeyB64,
      cred.counter || 0,
      info.credentialDeviceType,
      info.credentialBackedUp ? 1 : 0,
      transportsJson
    );
  if (ins.changes !== 1) {
    throw new Error('This passkey credential is already registered.');
  }

  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Passkey Registered', ?)`).run(
    `aud-pk-reg-${crypto.randomUUID()}`,
    params.user.username,
    `Registered WebAuthn passkey '${friendlyName}' (${info.credentialDeviceType}, backedUp=${info.credentialBackedUp}).`
  );

  return {
    id: cred.id,
    name: friendlyName,
    deviceType: info.credentialDeviceType,
    backedUp: info.credentialBackedUp,
    transports: cred.transports || [],
    lastUsedAt: null,
    createdAt: new Date().toISOString()
  };
}

export async function beginPasskeyAuthentication(params: {
  req: FastifyRequest;
  purpose: 'login' | 'stepup';
  identifier?: string;
  userId?: string;
}) {
  if (!arePasskeysEnabled()) {
    throw new Error('Passkeys are disabled by your organization administrator.');
  }
  const rp = resolveWebAuthnRpAndOrigin(params.req);

  let targetUserId: string | null = params.purpose === 'stepup' ? params.userId || null : null;
  if (params.purpose === 'stepup' && !targetUserId && params.identifier && params.identifier.trim()) {
    const clean = params.identifier.trim();
    const u = db
      .prepare('SELECT id, active FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1')
      .get(clean, clean) as { id: string; active?: number | null } | undefined;
    if (u && Number(u.active ?? 1) !== 0) {
      targetUserId = u.id;
    }
  }

  let allowCredentials:
    | Array<{ id: string; transports?: PasskeyTransport[] }>
    | undefined;
  if (params.purpose === 'stepup' && targetUserId) {
    const creds = db
      .prepare('SELECT id, transports_json FROM user_passkeys WHERE user_id = ?')
      .all(targetUserId) as Array<{ id: string; transports_json?: string | null }>;
    allowCredentials = creds.map((c) => {
      let transports: PasskeyTransport[] | undefined;
      try {
        const parsed = JSON.parse(String(c.transports_json || '[]'));
        if (Array.isArray(parsed) && parsed.length > 0) {
          transports = parsed as PasskeyTransport[];
        }
      } catch {
        transports = undefined;
      }
      return { id: c.id, transports };
    });
    if (allowCredentials.length === 0) {
      throw new Error('You do not have any passkeys registered yet. Register a passkey in Settings -> MFA & API Keys.');
    }
  }

  const options = await generateAuthenticationOptions({
    rpID: rp.rpID,
    userVerification: 'required',
    ...(allowCredentials && allowCredentials.length > 0 ? { allowCredentials } : {})
  });

  const challengeId = storeChallenge({
    challenge: options.challenge,
    purpose: params.purpose,
    userId: targetUserId,
    rpID: rp.rpID,
    origin: rp.origin
  });

  return { challengeId, options };
}

export async function finishPasskeyAuthentication(params: {
  challengeId: string;
  response: AuthenticationResponseJSON;
  purpose: 'login' | 'stepup';
  expectedUserId?: string;
}): Promise<{ user: AuthenticatedUser; credentialId: string; credentialName: string; userVerified: boolean }> {
  if (!arePasskeysEnabled()) {
    throw new Error('Passkeys are disabled by your organization administrator.');
  }
  const ch = consumeChallenge(params.challengeId, params.purpose, params.expectedUserId);
  if (!ch) {
    throw new Error('Passkey authentication challenge is missing or expired. Please try again.');
  }

  const credId = String(params.response?.id || '').trim();
  if (!credId) {
    throw new Error('Invalid passkey response.');
  }

  const row = db
    .prepare(`
      SELECT pk.*, u.id AS u_id, u.username, u.email, u.role, u.tenant_id, u.totp_enabled, u.totp_confirmed_at, u.custom_role_id, u.active
      FROM user_passkeys pk
      JOIN users u ON pk.user_id = u.id
      WHERE pk.id = ?
      LIMIT 1
    `)
    .get(credId) as any;

  if (!row) {
    throw new Error('Passkey not recognized.');
  }
  if (Number(row.active ?? 1) === 0) {
    throw new Error('This account has been disabled.');
  }
  if (params.expectedUserId && row.user_id !== params.expectedUserId) {
    throw new Error('This passkey belongs to a different account.');
  }

  let transports: PasskeyTransport[] | undefined;
  try {
    const parsed = JSON.parse(String(row.transports_json || '[]'));
    if (Array.isArray(parsed)) transports = parsed as PasskeyTransport[];
  } catch {
    transports = undefined;
  }

  const verification = await verifyAuthenticationResponse({
    response: params.response,
    expectedChallenge: ch.challenge,
    expectedOrigin: ch.origin,
    expectedRPID: ch.rp_id,
    requireUserVerification: true,
    credential: {
      id: row.id,
      publicKey: new Uint8Array(Buffer.from(String(row.public_key_b64 || ''), 'base64url')),
      counter: Number(row.counter || 0),
      transports
    }
  });

  if (!verification.verified) {
    throw new Error('Passkey signature verification failed.');
  }

  const info = verification.authenticationInfo;
  db.prepare(
    'UPDATE user_passkeys SET counter = ?, backed_up = ?, device_type = ?, last_used_at = CURRENT_TIMESTAMP WHERE id = ?'
  ).run(
    info.newCounter ?? Number(row.counter || 0),
    info.credentialBackedUp ? 1 : 0,
    info.credentialDeviceType || row.device_type || 'singleDevice',
    row.id
  );

  const user = hydrateUserRow({
    id: row.u_id,
    username: row.username,
    email: row.email,
    role: row.role,
    tenant_id: row.tenant_id,
    totp_enabled: row.totp_enabled,
    totp_confirmed_at: row.totp_confirmed_at,
    custom_role_id: row.custom_role_id
  });

  return {
    user,
    credentialId: row.id,
    credentialName: row.name || 'Passkey',
    userVerified: Boolean(info.userVerified)
  };
}
