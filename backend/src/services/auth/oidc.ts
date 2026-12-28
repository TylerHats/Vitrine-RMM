import crypto from 'crypto';
import type { FastifyRequest } from 'fastify';
import { db } from '../../db/index.js';
import { decryptVaultSecret, safeOutboundFetch, validateOutboundHostSafety } from '../vault/index.js';
import { AuthenticatedUser, hydrateUserRow } from './index.js';
import { trimEndChars } from '../../utils/safeTrim.js';

interface OidcDiscoveryMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  jwks_uri: string;
  end_session_endpoint?: string;
}

interface PendingPkceState {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  ip: string;
  createdAtMs: number;
  /** 'stepup' = live re-authentication for a sensitive action in an existing SSO session. */
  mode: 'login' | 'stepup';
  sessionTokenHash?: string;
  userId?: string;
  returnTo?: string;
}

/** How long a successful SSO step-up unlocks sensitive actions, and how old auth_time may be. */
export const OIDC_STEPUP_DEFAULT_MIN = 5;
export const OIDC_STEPUP_MIN_MIN = 1;
export const OIDC_STEPUP_MAX_MIN = 30;
/** Configured unlock window (Settings > SSO), clamped to 1-30 minutes. */
export function getOidcStepUpWindowMs(): number {
  let min = OIDC_STEPUP_DEFAULT_MIN;
  try {
    const row = db.prepare('SELECT oidc_stepup_window_min FROM settings WHERE id = 1').get() as any;
    const v = Number(row?.oidc_stepup_window_min);
    if (Number.isFinite(v)) min = Math.min(OIDC_STEPUP_MAX_MIN, Math.max(OIDC_STEPUP_MIN_MIN, Math.round(v)));
  } catch {}
  return min * 60 * 1000;
}
export const OIDC_STEPUP_MAX_AUTH_AGE_SEC = 120;

const PKCE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const JWKS_CACHE_TTL_MS = 15 * 60 * 1000;
const MAX_PENDING_OIDC_STATES = 1000;
const MAX_PENDING_OIDC_PER_IP = 25;
const MAX_JWKS_CACHE_ENTRIES = 50;
const pendingStates = new Map<string, PendingPkceState>();
const jwksCache = new Map<string, { keys: any[]; fetchedAtMs: number }>();

function prunePendingStates(): void {
  const cutoff = Date.now() - PKCE_TTL_MS;
  for (const [k, v] of pendingStates.entries()) {
    if (v.createdAtMs < cutoff) {
      pendingStates.delete(k);
    }
  }
}

export function getStoredOidcSettings(): {
  enabled: boolean;
  issuerUrl: string;
  clientId: string;
  clientSecret: string;
} {
  const row = (db
    .prepare('SELECT oidc_enabled, oidc_issuer_url, oidc_client_id, oidc_client_secret FROM settings WHERE id = 1')
    .get() || {}) as any;

  const issuerUrl = String(row.oidc_issuer_url || '').trim().replace(/\/+$/, '');
  const clientId = String(row.oidc_client_id || '').trim();
  const clientSecret = decryptVaultSecret(row.oidc_client_secret) || '';

  return {
    enabled: Boolean(row.oidc_enabled && issuerUrl && clientId),
    issuerUrl,
    clientId,
    clientSecret
  };
}

export function resolveRequestOrigin(req: FastifyRequest): string {
  const settings = (db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() || {}) as {
    custom_domain?: string;
  };
  const configuredDomain = String(settings.custom_domain || '').trim();
  if (configuredDomain) {
    if (/^https?:\/\//i.test(configuredDomain)) {
      const parsed = new URL(configuredDomain);
      return `${parsed.protocol}//${parsed.host}`;
    }
    const cleanHost = configuredDomain.split('/')[0].trim();
    if (/^[a-zA-Z0-9.:[\]-]+$/.test(cleanHost)) {
      return `https://${cleanHost}`;
    }
  }

  const publicEnv = (process.env.VITRINE_PUBLIC_URL || '').trim();
  if (publicEnv && /^https?:\/\//i.test(publicEnv)) {
    const parsed = new URL(publicEnv);
    return `${parsed.protocol}//${parsed.host}`;
  }

  const trustProxy = process.env.VITRINE_TRUST_PROXY === 'true';
  const protoHeader = trustProxy ? String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() : '';
  const proto = protoHeader === 'https' || req.protocol === 'https' ? 'https' : 'http';
  const rawHost = String(
    (trustProxy ? req.headers['x-forwarded-host'] : '') || req.headers.host || 'localhost:8080'
  )
    .split(',')[0]
    .trim();
  const safeHost = /^[a-zA-Z0-9.:[\]-]+$/.test(rawHost) ? rawHost : 'localhost:8080';
  return `${proto}://${safeHost}`;
}

const allowLocalOidc = () => ({
  allowLoopback: process.env.ALLOW_LOCAL_OIDC === 'true' || process.env.NODE_ENV !== 'production',
  allowPrivateLan:
    process.env.VITRINE_ALLOW_PRIVATE_OIDC === 'true' ||
    process.env.ALLOW_LOCAL_OIDC === 'true' ||
    process.env.NODE_ENV !== 'production'
});

function ensureOidcTransportSecurity(targetUrl: string, allowLoopback: boolean): void {
  const parsed = new URL(targetUrl);
  if (process.env.NODE_ENV === 'production' && parsed.protocol !== 'https:') {
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const isLocal = allowLoopback && (host === 'localhost' || host === '127.0.0.1' || host === '::1');
    if (!isLocal) {
      throw new Error(`OIDC endpoint '${parsed.origin}' must use HTTPS in production.`);
    }
  }
}

export async function fetchOidcDiscovery(issuerUrlRaw: string): Promise<OidcDiscoveryMetadata> {
  const cleanIssuer = trimEndChars((issuerUrlRaw || '').trim(), '/');
  if (!cleanIssuer) {
    throw new Error('OIDC Issuer URL is not configured.');
  }

  const discoveryUrl = cleanIssuer.endsWith('/.well-known/openid-configuration')
    ? cleanIssuer
    : `${cleanIssuer}/.well-known/openid-configuration`;

  const safetyOpts = allowLocalOidc();
  ensureOidcTransportSecurity(discoveryUrl, safetyOpts.allowLoopback);
  const res = await safeOutboundFetch(discoveryUrl, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    timeoutMs: 8000,
    ...safetyOpts
  });

  if (!res.ok) {
    throw new Error(`OIDC discovery failed with HTTP ${res.status}`);
  }

  const doc = res.json<Partial<OidcDiscoveryMetadata>>();
  if (!doc.issuer || !doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
    throw new Error(
      'OIDC discovery metadata is missing required fields (issuer, authorization_endpoint, token_endpoint, or jwks_uri).'
    );
  }

  for (const ep of [
    doc.authorization_endpoint,
    doc.token_endpoint,
    doc.jwks_uri,
    doc.userinfo_endpoint,
    doc.end_session_endpoint
  ].filter(Boolean) as string[]) {
    ensureOidcTransportSecurity(ep, safetyOpts.allowLoopback);
    const epSafety = await validateOutboundHostSafety(ep, safetyOpts);
    if (!epSafety.safe) {
      throw new Error(`OIDC endpoint '${ep}' blocked: ${epSafety.reason}`);
    }
  }

  return doc as OidcDiscoveryMetadata;
}

async function fetchJwksKeys(jwksUri: string, forceRefresh = false): Promise<any[]> {
  const cached = jwksCache.get(jwksUri);
  if (!forceRefresh && cached && Date.now() - cached.fetchedAtMs < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }

  const res = await safeOutboundFetch(jwksUri, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    timeoutMs: 8000,
    ...allowLocalOidc()
  });

  if (!res.ok) {
    throw new Error(`Failed to fetch OIDC JWKS keys (HTTP ${res.status})`);
  }

  const parsed = res.json<{ keys?: any[] }>();
  if (!Array.isArray(parsed?.keys) || parsed.keys.length === 0) {
    throw new Error('OIDC JWKS endpoint returned no signing keys.');
  }

  if (jwksCache.size >= MAX_JWKS_CACHE_ENTRIES && !jwksCache.has(jwksUri)) {
    const oldest = jwksCache.keys().next().value;
    if (oldest !== undefined) jwksCache.delete(oldest);
  }
  jwksCache.set(jwksUri, { keys: parsed.keys, fetchedAtMs: Date.now() });
  return parsed.keys;
}

function verifyJwsSignatureWithJwk(
  alg: string,
  signingInput: Buffer,
  signature: Buffer,
  jwk: Record<string, any>
): boolean {
  const pubKey = crypto.createPublicKey({ key: jwk as any, format: 'jwk' });

  switch (alg) {
    case 'RS256':
      return crypto.verify('RSA-SHA256', signingInput, pubKey, signature);
    case 'RS384':
      return crypto.verify('RSA-SHA384', signingInput, pubKey, signature);
    case 'RS512':
      return crypto.verify('RSA-SHA512', signingInput, pubKey, signature);
    case 'PS256':
      return crypto.verify(
        'sha256',
        signingInput,
        { key: pubKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 },
        signature
      );
    case 'PS384':
      return crypto.verify(
        'sha384',
        signingInput,
        { key: pubKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 },
        signature
      );
    case 'PS512':
      return crypto.verify(
        'sha512',
        signingInput,
        { key: pubKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 },
        signature
      );
    case 'ES256':
      return crypto.verify('sha256', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, signature);
    case 'ES384':
      return crypto.verify('sha384', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, signature);
    case 'ES512':
      return crypto.verify('sha512', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, signature);
    case 'EdDSA':
      return crypto.verify(null, signingInput, pubKey, signature);
    default:
      throw new Error(`Unsupported OIDC JWT signing algorithm '${alg}'.`);
  }
}

export async function verifyOidcIdToken(params: {
  idToken: string;
  jwksUri: string;
  expectedIssuer: string;
  expectedAudience: string;
  expectedNonce: string;
}): Promise<Record<string, any>> {
  const parts = (params.idToken || '').split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed OIDC id_token structure.');
  }

  let header: Record<string, any>;
  let payload: Record<string, any>;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    throw new Error('Malformed OIDC id_token JSON encoding.');
  }

  const alg = String(header.alg || '');
  if (!alg || alg.toLowerCase() === 'none' || alg.startsWith('HS')) {
    throw new Error(`Rejected insecure or non-asymmetric OIDC JWT algorithm '${alg || 'none'}'.`);
  }

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
  const signature = Buffer.from(parts[2], 'base64url');

  const tryMatchKeys = (keys: any[]): boolean => {
    const candidates = keys.filter((k) => {
      if (k.use && k.use !== 'sig') return false;
      if (header.kid && k.kid && k.kid !== header.kid) return false;
      if (k.alg && k.alg !== alg) return false;
      return true;
    });
    for (const jwk of candidates) {
      try {
        if (verifyJwsSignatureWithJwk(alg, signingInput, signature, jwk)) {
          return true;
        }
      } catch {
        // Try next candidate JWK
      }
    }
    return false;
  };

  let keys = await fetchJwksKeys(params.jwksUri, false);
  let verified = tryMatchKeys(keys);
  if (!verified) {
    // Refresh JWKS cache once in case IdP rotated signing keys
    keys = await fetchJwksKeys(params.jwksUri, true);
    verified = tryMatchKeys(keys);
  }

  if (!verified) {
    throw new Error('OIDC id_token cryptographic signature verification failed against IdP JWKS.');
  }

  // Validate Issuer
  const cleanExpectedIss = params.expectedIssuer.replace(/\/+$/, '');
  const cleanActualIss = String(payload.iss || '').replace(/\/+$/, '');
  if (!cleanActualIss || cleanActualIss !== cleanExpectedIss) {
    throw new Error(`OIDC issuer mismatch: expected '${cleanExpectedIss}', received '${cleanActualIss}'.`);
  }

  // Validate Audience & Authorized Party
  const aud = payload.aud;
  const audMatches = Array.isArray(aud)
    ? aud.includes(params.expectedAudience)
    : aud === params.expectedAudience;
  if (!audMatches) {
    throw new Error('OIDC audience (aud) claim does not match configured Client ID.');
  }
  if (Array.isArray(aud) && aud.length > 1 && (!payload.azp || payload.azp !== params.expectedAudience)) {
    throw new Error('OIDC authorized party (azp) claim missing or mismatched for multi-audience token.');
  }

  // Validate Time Claims (exp, nbf, iat) with 30s clock skew tolerance
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp < nowSec - 30) {
    throw new Error('OIDC id_token is expired or missing exp claim.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('OIDC id_token has invalid or future iat claim.');
  }
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 30) {
    throw new Error('OIDC id_token is not yet valid (nbf claim).');
  }

  // Mandatory Nonce Verification (prevents replay/CSRF token substitution)
  if (!payload.nonce || payload.nonce !== params.expectedNonce) {
    throw new Error('OIDC nonce missing or mismatched.');
  }

  if (!payload.sub || typeof payload.sub !== 'string') {
    throw new Error('OIDC id_token is missing mandatory subject (sub) claim.');
  }

  return payload;
}

export async function testOidcDiscoveryConfig(override?: {
  issuerUrl?: string;
  clientId?: string;
}): Promise<{
  success: boolean;
  reachable: boolean;
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userinfoEndpoint?: string;
  jwksUri?: string;
  error?: string;
}> {
  try {
    const stored = getStoredOidcSettings();
    const issuerUrl = (override?.issuerUrl ?? stored.issuerUrl).trim();
    if (!issuerUrl) {
      return { success: false, reachable: false, error: 'OIDC Issuer URL is empty.' };
    }
    const meta = await fetchOidcDiscovery(issuerUrl);
    return {
      success: true,
      reachable: true,
      issuer: meta.issuer,
      authorizationEndpoint: meta.authorization_endpoint,
      tokenEndpoint: meta.token_endpoint,
      userinfoEndpoint: meta.userinfo_endpoint,
      jwksUri: meta.jwks_uri
    };
  } catch (err: any) {
    return {
      success: false,
      reachable: false,
      error: err?.message || 'Failed to reach OIDC discovery endpoint.'
    };
  }
}

export async function createOidcAuthorizationRedirect(
  req: FastifyRequest,
  stepUp?: { sessionTokenHash: string; userId: string; returnTo?: string }
): Promise<string> {
  prunePendingStates();
  const clientIp = String(req.ip || 'unknown');
  let ipActive = 0;
  for (const st of pendingStates.values()) {
    if (st.ip === clientIp) ipActive++;
  }
  if (ipActive >= MAX_PENDING_OIDC_PER_IP) {
    throw new Error('Too many pending SSO login requests. Please wait a moment and try again.');
  }
  while (pendingStates.size >= MAX_PENDING_OIDC_STATES) {
    const oldestKey = pendingStates.keys().next().value;
    if (oldestKey === undefined) break;
    pendingStates.delete(oldestKey);
  }

  const cfg = getStoredOidcSettings();
  if (!cfg.enabled) {
    throw new Error('Enterprise SSO (OIDC) is not configured.');
  }

  const meta = await fetchOidcDiscovery(cfg.issuerUrl);
  const state = crypto.randomBytes(24).toString('base64url');
  const nonce = crypto.randomBytes(24).toString('base64url');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  const redirectUri = `${resolveRequestOrigin(req)}/api/auth/oidc/callback`;

  pendingStates.set(state, {
    state,
    nonce,
    codeVerifier,
    redirectUri,
    ip: clientIp,
    createdAtMs: Date.now(),
    mode: stepUp ? 'stepup' : 'login',
    sessionTokenHash: stepUp?.sessionTokenHash,
    userId: stepUp?.userId,
    returnTo: stepUp?.returnTo
  });

  const authUrl = new URL(meta.authorization_endpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', cfg.clientId);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('scope', 'openid profile email');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('nonce', nonce);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  if (stepUp) {
    // Force a live sign-in at the provider (no silent reuse of its session cookie).
    authUrl.searchParams.set('prompt', 'login');
    authUrl.searchParams.set('max_age', '0');
  }

  return authUrl.toString();
}

export interface OidcCallbackResult {
  mode: 'login' | 'stepup';
  user: AuthenticatedUser;
  idToken: string;
  sessionTokenHash?: string;
  returnTo?: string;
  /** True when the provider reports a sign-in within the step-up window (fresh credentials + MFA). */
  freshAuth: boolean;
  roleChange?: { fromRole: string; toRole: string; fromTenant: string | null; toTenant: string | null; rule: string } | null;
  firstLink?: boolean;
  createdAccount?: boolean;
}

export async function completeOidcCallback(params: { code: string; state: string }): Promise<AuthenticatedUser> {
  return (await completeOidcCallbackDetailed(params)).user;
}

export async function completeOidcCallbackDetailed(params: {
  code: string;
  state: string;
}): Promise<OidcCallbackResult> {
  prunePendingStates();
  const pending = pendingStates.get(params.state);
  if (!pending) {
    throw new Error('OIDC login state expired or invalid. Please initiate SSO sign-in again.');
  }
  pendingStates.delete(params.state);

  const cfg = getStoredOidcSettings();
  if (!cfg.enabled) {
    throw new Error('OIDC SSO is not enabled.');
  }

  const meta = await fetchOidcDiscovery(cfg.issuerUrl);
  const expectedCfgIssuer = cfg.issuerUrl
    .replace(/\/\.well-known\/openid-configuration\/?$/i, '')
    .replace(/\/+$/, '');
  const discoveredMetaIssuer = String(meta.issuer || '').trim().replace(/\/+$/, '');
  if (!discoveredMetaIssuer || discoveredMetaIssuer !== expectedCfgIssuer) {
    throw new Error(
      `OIDC discovery issuer mismatch: expected '${expectedCfgIssuer}', received '${discoveredMetaIssuer}'.`
    );
  }
  const safetyOpts = allowLocalOidc();

  const form = new URLSearchParams();
  form.set('grant_type', 'authorization_code');
  form.set('code', params.code);
  form.set('redirect_uri', pending.redirectUri);
  form.set('client_id', cfg.clientId);
  form.set('code_verifier', pending.codeVerifier);
  if (cfg.clientSecret) {
    form.set('client_secret', cfg.clientSecret);
  }

  const tokenRes = await safeOutboundFetch(meta.token_endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json'
    },
    body: form.toString(),
    timeoutMs: 10000,
    ...safetyOpts
  });

  if (!tokenRes.ok) {
    throw new Error(`OIDC token exchange failed (HTTP ${tokenRes.status}). Verify OIDC Client ID, Secret, and Redirect URI.`);
  }

  const tokenData = tokenRes.json<{
    access_token?: string;
    id_token?: string;
  }>();

  if (!tokenData.id_token) {
    throw new Error('Identity provider did not return a signed OIDC id_token.');
  }

  // Cryptographically verify id_token signature & mandatory OIDC claims
  const idClaims = await verifyOidcIdToken({
    idToken: tokenData.id_token,
    jwksUri: meta.jwks_uri,
    expectedIssuer: meta.issuer,
    expectedAudience: cfg.clientId,
    expectedNonce: pending.nonce
  });

  let userinfoClaims: Record<string, any> | null = null;
  if (tokenData.access_token && meta.userinfo_endpoint) {
    try {
      const uiRes = await safeOutboundFetch(meta.userinfo_endpoint, {
        headers: { Authorization: `Bearer ${tokenData.access_token}`, Accept: 'application/json' },
        timeoutMs: 8000,
        ...safetyOpts
      });
      if (uiRes.ok) {
        const uiJson = uiRes.json<Record<string, any>>();
        if (uiJson.sub && uiJson.sub !== idClaims.sub) {
          throw new Error('OIDC userinfo subject mismatch.');
        }
        userinfoClaims = uiJson;
      }
    } catch (uiErr: any) {
      if (uiErr?.message?.includes('mismatch')) throw uiErr;
    }
  }

  const issuer = String(meta.issuer).replace(/\/+$/, '');
  const subject = String(idClaims.sub);
  const nowSec = Math.floor(Date.now() / 1000);
  const authTime = typeof idClaims.auth_time === 'number' ? idClaims.auth_time : Number(idClaims.auth_time);
  const freshAuth = Number.isFinite(authTime) && nowSec - authTime <= OIDC_STEPUP_MAX_AUTH_AGE_SEC && authTime <= nowSec + 30;

  if (pending.mode === 'stepup') {
    const bound = db
      .prepare('SELECT id, username, email, role, tenant_id, totp_enabled, totp_confirmed_at, custom_role_id, oidc_issuer, oidc_sub, active FROM users WHERE id = ?')
      .get(pending.userId || '') as any;
    if (!bound || Number(bound.active ?? 1) === 0 || bound.oidc_issuer !== issuer || bound.oidc_sub !== subject) {
      throw new Error('The account you confirmed with is not the account signed in to Vitrine. Sign in again with your own account.');
    }
    if (!Number.isFinite(authTime)) {
      throw new Error('Your identity provider did not report when you signed in (auth_time), so the sensitive action stays locked.');
    }
    if (!freshAuth) {
      throw new Error('Your identity provider reused an earlier sign-in instead of asking you to sign in again. Please try again.');
    }
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'SSO Step-Up Verified', ?)`).run(
      `aud-oidc-stepup-${crypto.randomUUID()}`,
      bound.username,
      `Re-authenticated with ${issuer} (auth_time ${new Date(authTime * 1000).toISOString()}) to unlock sensitive actions for ${Math.round(getOidcStepUpWindowMs() / 60000)} minutes.`
    );
    return {
      mode: 'stepup',
      user: hydrateUserRow(bound),
      idToken: tokenData.id_token,
      sessionTokenHash: pending.sessionTokenHash,
      returnTo: pending.returnTo,
      freshAuth
    };
  }

  // Evaluate (email, email_verified) atomically from the same source rather than merging across sources.
  const idEmail = String(idClaims.email || '').trim().toLowerCase();
  const idEmailVerified = idClaims.email_verified === true || idClaims.email_verified === 'true';
  const uiEmail = String(userinfoClaims?.email || '').trim().toLowerCase();
  const uiEmailVerified = userinfoClaims?.email_verified === true || userinfoClaims?.email_verified === 'true';

  const email = idEmail || uiEmail;
  const emailVerified = idEmail ? idEmailVerified : uiEmail ? uiEmailVerified : false;

  let firstLink = false;
  let createdAccount = false;
  // 1. Primary lookup: immutable (oidc_issuer, oidc_sub) binding
  let existing = db
    .prepare(
      'SELECT id, username, email, role, tenant_id, totp_enabled, totp_confirmed_at, custom_role_id, oidc_issuer, oidc_sub, active FROM users WHERE oidc_issuer = ? AND oidc_sub = ? LIMIT 1'
    )
    .get(issuer, subject) as any;

  // 2. First-time linking: strictly verified full email match ONLY (never username or local-part!)
  if (!existing && email) {
    if (!emailVerified) {
      throw new Error('Your identity provider did not mark this email address as verified (email_verified=true is required). In Authentik, add a scope mapping for the email scope that returns email_verified: True.');
    }
    const byEmail = db
      .prepare(
        "SELECT id, username, email, role, tenant_id, totp_enabled, totp_confirmed_at, custom_role_id, oidc_issuer, oidc_sub, active FROM users WHERE email != '' AND LOWER(email) = LOWER(?) LIMIT 1"
      )
      .get(email) as any;

    if (byEmail) {
      if (byEmail.oidc_sub && (byEmail.oidc_sub !== subject || byEmail.oidc_issuer !== issuer)) {
        throw new Error('This Vitrine RMM user is already bound to a different OIDC subject identity.');
      }
      db.prepare('UPDATE users SET oidc_issuer = ?, oidc_sub = ? WHERE id = ?').run(issuer, subject, byEmail.id);
      existing = byEmail;
      firstLink = true;
    }
  }

  if (!existing && email && emailVerified) {
    const jit = createJitAccountIfAllowed(email, { ...(userinfoClaims || {}), ...idClaims }, issuer, subject);
    if (jit.denied) throw new Error(jit.denied);
    if (jit.user) {
      existing = jit.user;
      createdAccount = true;
    }
  }

  if (!existing) {
    throw new Error(
      `No Vitrine RMM user account matches verified SSO email '${email || subject}'. Ask an MSP Super Admin to pre-register this exact email under Settings -> Team & RBAC.`
    );
  }
  if (Number(existing.active ?? 1) === 0) {
    throw new Error('This Vitrine RMM user account has been disabled by your administrator or identity provider.');
  }

  const mapping = applyOidcRoleMapping(existing, { ...(userinfoClaims || {}), ...idClaims });
  if (mapping.denied) {
    throw new Error(mapping.denied);
  }
  if (mapping.change) {
    existing = db
      .prepare('SELECT id, username, email, role, tenant_id, totp_enabled, totp_confirmed_at, custom_role_id, oidc_issuer, oidc_sub FROM users WHERE id = ?')
      .get(existing.id) as any;
  }

  db.prepare(`
    INSERT INTO audit_logs (id, username, action, details)
    VALUES (?, ?, 'OIDC SSO Login', ?)
  `).run(
    `aud-oidc-${crypto.randomUUID()}`,
    existing.username,
    `Authenticated via verified OpenID Connect SSO (${issuer}, sub=${subject}) as ${email || existing.email}.`
  );

  return {
    mode: 'login',
    user: hydrateUserRow(existing),
    idToken: tokenData.id_token,
    freshAuth,
    roleChange: mapping.change || null,
    firstLink,
    createdAccount
  };
}


// ---------------------------------------------------------------------------
// IdP group / claim -> Vitrine role mapping
// ---------------------------------------------------------------------------

export interface OidcRoleMappingRule {
  /** Claim name, e.g. "groups", "roles" or a dotted path like "realm_access.roles". */
  claim: string;
  /** Value to match (case-insensitive). For list claims, any entry may match. */
  value: string;
  role: string;
  tenantId?: string | null;
  customRoleId?: string | null;
}

export interface OidcRoleMappingConfig {
  enabled: boolean;
  rules: OidcRoleMappingRule[];
  /** keep = leave the Vitrine account as it is; deny = refuse SSO sign-in when no rule matches. */
  noMatch: 'keep' | 'deny';
}

/** Roles an IdP rule may assign. Super admin stays a manual, dual-control change inside Vitrine. */
export const OIDC_MAPPABLE_ROLES = new Set(['technician', 'client_admin', 'auditor']);
const ELEVATED_ROLES = new Set(['msp_super_admin', 'super_admin', 'admin']);
const TENANT_SCOPED_ROLES = new Set(['client_admin']);

export function getOidcRoleMappingConfig(): OidcRoleMappingConfig {
  const row = (db
    .prepare('SELECT oidc_role_mapping_enabled, oidc_role_mapping_json, oidc_role_mapping_no_match FROM settings WHERE id = 1')
    .get() || {}) as any;
  let rules: OidcRoleMappingRule[] = [];
  try {
    const parsed = JSON.parse(row.oidc_role_mapping_json || '[]');
    if (Array.isArray(parsed)) rules = parsed.filter((r) => r && typeof r === 'object');
  } catch {}
  return {
    enabled: Boolean(row.oidc_role_mapping_enabled),
    rules,
    noMatch: row.oidc_role_mapping_no_match === 'deny' ? 'deny' : 'keep'
  };
}

export function validateOidcRoleMappingRules(raw: unknown): { rules: OidcRoleMappingRule[]; error?: string } {
  if (!Array.isArray(raw)) return { rules: [], error: 'Rules must be a list.' };
  if (raw.length > 100) return { rules: [], error: 'At most 100 rules are allowed.' };
  const out: OidcRoleMappingRule[] = [];
  for (const [i, r] of raw.entries()) {
    const claim = String((r as any)?.claim || '').trim();
    const value = String((r as any)?.value ?? '').trim();
    const role = String((r as any)?.role || '').trim();
    const tenantId = String((r as any)?.tenantId || '').trim() || null;
    const customRoleId = String((r as any)?.customRoleId || '').trim() || null;
    if (!/^[A-Za-z0-9_.:-]{1,100}$/.test(claim)) return { rules: [], error: `Rule ${i + 1}: claim name is missing or has odd characters.` };
    if (!value || value.length > 200) return { rules: [], error: `Rule ${i + 1}: value is required (max 200 characters).` };
    if (!OIDC_MAPPABLE_ROLES.has(role)) {
      return { rules: [], error: `Rule ${i + 1}: role must be one of ${Array.from(OIDC_MAPPABLE_ROLES).join(', ')}. Super admins are managed in Vitrine.` };
    }
    if (TENANT_SCOPED_ROLES.has(role) && tenantId) {
      const t = db.prepare('SELECT id FROM tenants WHERE id = ?').get(tenantId);
      if (!t) return { rules: [], error: `Rule ${i + 1}: client ${tenantId} does not exist.` };
    }
    if (customRoleId) {
      const cr = db.prepare('SELECT id FROM custom_roles WHERE id = ?').get(customRoleId);
      if (!cr) return { rules: [], error: `Rule ${i + 1}: custom role ${customRoleId} does not exist.` };
    }
    out.push({ claim, value, role, tenantId: TENANT_SCOPED_ROLES.has(role) ? tenantId : null, customRoleId });
  }
  return { rules: out };
}

function readClaimPath(claims: Record<string, any>, path: string): unknown {
  if (path in claims) return claims[path];
  let cur: any = claims;
  for (const part of path.split('.')) {
    if (cur && typeof cur === 'object' && part in cur) cur = cur[part];
    else return undefined;
  }
  return cur;
}

export function claimMatches(claims: Record<string, any>, rule: Pick<OidcRoleMappingRule, 'claim' | 'value'>): boolean {
  const v = readClaimPath(claims, rule.claim);
  const want = String(rule.value).toLowerCase();
  const list = Array.isArray(v) ? v : v === undefined || v === null ? [] : [v];
  return list.some((x) => (typeof x === 'object' ? false : String(x).toLowerCase() === want));
}

/**
 * Applies the first matching rule (rules are checked top to bottom). Super admin accounts are
 * never changed by the IdP, and an IdP can never grant super admin. No match: keep the
 * Vitrine account as it is, or refuse sign-in when noMatch is "deny".
 */
export function applyOidcRoleMapping(
  user: { id: string; username: string; role: string; tenant_id: string | null; custom_role_id?: string | null },
  claims: Record<string, any>,
  cfg: OidcRoleMappingConfig = getOidcRoleMappingConfig()
): { change?: OidcCallbackResult['roleChange']; denied?: string; matched?: OidcRoleMappingRule | null } {
  if (!cfg.enabled || cfg.rules.length === 0) return {};
  if (ELEVATED_ROLES.has(String(user.role))) return { matched: null };
  // A role a super admin set by hand always wins over SSO groups, higher or lower.
  const manual = db.prepare('SELECT role_manual FROM users WHERE id = ?').get(user.id) as any;
  if (manual?.role_manual) return { matched: null };
  const rule = cfg.rules.find((r) => claimMatches(claims, r)) || null;
  if (!rule) {
    if (cfg.noMatch === 'deny') {
      return { denied: 'Your identity provider account is not in any group that is allowed to use Vitrine. Ask your administrator to add you to the right group.' };
    }
    return { matched: null };
  }
  const nextTenant = TENANT_SCOPED_ROLES.has(rule.role) ? rule.tenantId || user.tenant_id || null : null;
  if (TENANT_SCOPED_ROLES.has(rule.role) && !nextTenant) {
    return { denied: `The SSO rule for "${rule.value}" gives a client role but no client is set, and your account has no client either. Ask your administrator to fix the rule.` };
  }
  const nextCustom = rule.customRoleId || null;
  if (rule.role === user.role && (nextTenant || null) === (user.tenant_id || null) && nextCustom === (user.custom_role_id || null)) {
    return { matched: rule };
  }
  db.prepare('UPDATE users SET role = ?, tenant_id = ?, custom_role_id = ? WHERE id = ?').run(rule.role, nextTenant, nextCustom, user.id);
  const change = {
    fromRole: String(user.role),
    toRole: rule.role,
    fromTenant: user.tenant_id || null,
    toTenant: nextTenant,
    rule: `${rule.claim} = ${rule.value}`
  };
  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'SSO Role Mapping Applied', ?)`).run(
    `aud-oidc-map-${crypto.randomUUID()}`,
    user.username,
    `Role ${change.fromRole}${change.fromTenant ? ` (${change.fromTenant})` : ''} -> ${change.toRole}${change.toTenant ? ` (${change.toTenant})` : ''} from IdP rule ${change.rule}.`
  );
  return { change, matched: rule };
}

// ---------------------------------------------------------------------------
// RP-initiated logout
// ---------------------------------------------------------------------------

export async function buildOidcEndSessionUrl(idToken: string, postLogoutRedirectUri: string): Promise<string | null> {
  try {
    const cfg = getStoredOidcSettings();
    if (!cfg.enabled) return null;
    const row = db.prepare('SELECT oidc_rp_logout_enabled FROM settings WHERE id = 1').get() as any;
    if (row && row.oidc_rp_logout_enabled === 0) return null;
    const meta = await fetchOidcDiscovery(cfg.issuerUrl);
    if (!meta.end_session_endpoint) return null;
    const safetyOpts = allowLocalOidc();
    ensureOidcTransportSecurity(meta.end_session_endpoint, safetyOpts.allowLoopback);
    const epSafety = await validateOutboundHostSafety(meta.end_session_endpoint, safetyOpts);
    if (!epSafety.safe) return null;
    const url = new URL(meta.end_session_endpoint);
    if (!/^https?:$/.test(url.protocol)) return null;
    url.searchParams.set('id_token_hint', idToken);
    url.searchParams.set('post_logout_redirect_uri', postLogoutRedirectUri);
    url.searchParams.set('client_id', cfg.clientId);
    return url.toString();
  } catch {
    return null;
  }
}


/**
 * Optional just-in-time account creation: when switched on, a person with a verified email who
 * matches a mapping rule gets a Vitrine account on first SSO sign-in. The account has no
 * password (SSO only) and can never be a super admin.
 */
export function createJitAccountIfAllowed(
  email: string,
  claims: Record<string, any>,
  issuer: string,
  subject: string
): { user?: any; denied?: string } {
  const row = db.prepare('SELECT oidc_jit_enabled FROM settings WHERE id = 1').get() as any;
  if (!row?.oidc_jit_enabled) return {};
  const cfg = getOidcRoleMappingConfig();
  if (!cfg.enabled) return {};
  const rule = cfg.rules.find((r) => claimMatches(claims, r));
  if (!rule || !OIDC_MAPPABLE_ROLES.has(rule.role)) return {};
  if (TENANT_SCOPED_ROLES.has(rule.role) && !rule.tenantId) {
    return { denied: `The SSO rule for "${rule.value}" creates client accounts but has no client set. Ask your administrator to fix the rule.` };
  }
  let base = String(claims.preferred_username || '').trim() || email.split('@')[0];
  base = base.replace(/[^A-Za-z0-9._@-]/g, '').slice(0, 60) || 'sso-user';
  let username = base;
  for (let i = 2; db.prepare('SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)').get(username); i++) {
    username = `${base}${i}`.slice(0, 64);
    if (i > 500) return { denied: 'Could not choose a username for your new account. Ask your administrator.' };
  }
  const id = `u-${crypto.randomUUID().slice(0, 8)}`;
  db.prepare(
    `INSERT INTO users (id, username, email, role, tenant_id, custom_role_id, password_hash, totp_enabled, oidc_issuer, oidc_sub, role_manual)
     VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, 0)`
  ).run(id, username, email, rule.role, TENANT_SCOPED_ROLES.has(rule.role) ? rule.tenantId : null, rule.customRoleId || null, issuer, subject);
  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'SSO Account Created', ?)`).run(
    `aud-oidc-jit-${crypto.randomUUID()}`,
    username,
    `Account created on first SSO sign-in (${issuer}) as ${rule.role}${rule.tenantId && TENANT_SCOPED_ROLES.has(rule.role) ? ` for ${rule.tenantId}` : ''} from rule ${rule.claim} = ${rule.value}. Email ${email} was verified by the provider.`
  );
  const created = db
    .prepare('SELECT id, username, email, role, tenant_id, totp_enabled, totp_confirmed_at, custom_role_id, oidc_issuer, oidc_sub FROM users WHERE id = ?')
    .get(id);
  return { user: created };
}
