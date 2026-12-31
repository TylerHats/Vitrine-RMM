import type { FastifyInstance } from 'fastify';
import { verifySetupCode, clearSetupCode } from '../../services/auth/setupCode.js';
import crypto from 'crypto';
import { db } from '../../db/index.js';
import { parseEnabledModules } from '../../services/modules/index.js';
import { resolveCacheBustedBrandingUrl } from '../../services/policy/index.js';
import {
  createOidcAuthorizationRedirect,
  completeOidcCallback,
  testOidcDiscoveryConfig,
  completeOidcCallbackDetailed,
  buildOidcEndSessionUrl,
  resolveRequestOrigin,
  resolveOriginFromCustomDomain,
  mapOidcErrorToCode,
  normalizeIdpOAuthError,
  getOidcStepUpWindowMs,
  peekPendingOidcStatePopup
} from '../../services/auth/oidc.js';
import { encryptVaultSecret, decryptVaultSecret } from '../../services/vault/index.js';
import {
  notifyAccountEvent,
  createEmailToken,
  peekEmailToken,
  consumeEmailToken,
  sendPasswordResetEmail
} from '../../services/email/accountEmails.js';
import { hashPasswordScryptAsync } from '../../services/vault/index.js';
import {
  buildConsentActorKey,
  revokeConsentReconnectGraceForActor
} from '../../services/consent/index.js';

/**
 * Links in emails must use the server's configured address (Settings custom domain or
 * VITRINE_PUBLIC_URL), never the Host header of an anonymous request, so nobody can make
 * Vitrine email a reset link that points at their own site.
 */
function getConfiguredPublicOrigin(): string | null {
  const row = (db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() || {}) as { custom_domain?: string };
  const dom = String(row.custom_domain || '').trim();
  if (dom) {
    try {
      if (/^https?:\/\//i.test(dom)) {
        const u = new URL(dom);
        return `${u.protocol}//${u.host}`;
      }
      const host = dom.split('/')[0].trim();
      if (/^[a-zA-Z0-9.:[\]-]+$/.test(host)) return `https://${host}`;
    } catch {}
  }
  const env = String(process.env.VITRINE_PUBLIC_URL || '').trim();
  if (/^https?:\/\//i.test(env)) {
    try {
      const u = new URL(env);
      return `${u.protocol}//${u.host}`;
    } catch {}
  }
  return null;
}

import { generateQrCodeSvg } from '../../services/auth/qrcode.js';
import {
  checkRateLimit,
  isSuperAdminRole,
  parseCookies,
  hasConfiguredAdminUser,
  setupInitialSuperAdmin,
  generateOneTimeRecoveryCodes,
  createUserSession,
  shouldUseSecureCookie,
  setSessionCookie,
  clearSessionCookie,
  extractAuthContext,
  authenticateUserPassword,
  doesUserRequireLoginMfa,
  issuePendingMfaLoginToken,
  verifyPendingMfaLoginChallenge,
  verifySessionStepUpMfa,
  getOrEnrollUserMfaDetails,
  listActiveSessions,
  revokeSessionByPrefix,
  issueEphemeralWsTicket,
  bumpAuthEpoch,
  revokeUserSessions
} from '../../services/auth/index.js';
import { constantTimeEquals } from './middleware.js';

/** Only same-site relative paths are allowed as a return target. */
export function sanitizeReturnPath(raw?: string | null): string {
  const v = String(raw || '/').trim();
  if (
    !v ||
    v.length > 500 ||
    !v.startsWith('/') ||
    v.startsWith('//') ||
    v.startsWith('/\\') ||
    /[\x00-\x1f\x7f\\]/.test(v) ||
    /%(?:0[0-9a-f]|1[0-9a-f]|7f|5c)/i.test(v) ||
    /^\/%2f/i.test(v)
  ) {
    return '/';
  }
  try {
    const parsed = new URL(v, 'https://vitrine.invalid');
    if (parsed.origin !== 'https://vitrine.invalid') return '/';
    if (!parsed.pathname.startsWith('/') || parsed.pathname.startsWith('//')) return '/';
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return '/';
  }
}

export function isSsoOnlyLocalPasswordBlocked(
  user: { password_hash?: string | null; totp_enabled?: number | boolean | null; oidc_sub?: string | null } | null | undefined
): boolean {
  if (!user) return false;
  const hasOidc = Boolean(String(user.oidc_sub || '').trim());
  const hasLocalPassword = Boolean(String(user.password_hash || '').trim());
  const hasTotp = Number(user.totp_enabled) === 1;
  // SSO-only JIT accounts have no local password and/or totp_enabled=0; allowing public password
  // resets on them would create a local single-factor credential bypassing both the IdP and MFA.
  return !hasLocalPassword || (hasOidc && !hasTotp);
}

function parseUserPreferences(rawJson: unknown): {
  themeMode: 'system' | 'dark' | 'light';
  remoteQualityMaxWidth: 3840 | 1920 | 1280;
  remoteQualityLevel: 90 | 80 | 75 | 55;
  remoteFps: 60 | 30 | 15 | 8 | 4;
  remoteLockFps: boolean;
  remoteCodec: 'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg';
  remoteCursorStyle: 'crosshair' | 'arrow' | 'dot' | 'none';
  remoteShowRemoteCursor: boolean;
  remoteAutoLockDefault: 'policy' | 'on' | 'off';
} {
  let obj: Record<string, unknown> = {};
  if (rawJson && typeof rawJson === 'string') {
    try {
      const p = JSON.parse(rawJson);
      if (p && typeof p === 'object') obj = p as Record<string, unknown>;
    } catch {}
  } else if (rawJson && typeof rawJson === 'object') {
    obj = rawJson as Record<string, unknown>;
  }
  const themeMode = obj.themeMode === 'dark' || obj.themeMode === 'light' ? obj.themeMode : 'system';
  const maxW = Number(obj.remoteQualityMaxWidth);
  const remoteQualityMaxWidth: 3840 | 1920 | 1280 = maxW === 1280 ? 1280 : maxW === 1920 ? 1920 : 3840;
  const qLvl = Number(obj.remoteQualityLevel);
  const remoteQualityLevel: 90 | 80 | 75 | 55 = qLvl === 90 ? 90 : qLvl === 75 ? 75 : qLvl === 55 ? 55 : 80;
  const fpsVal = Number(obj.remoteFps);
  const remoteFps: 60 | 30 | 15 | 8 | 4 = fpsVal === 60 ? 60 : fpsVal === 15 ? 15 : fpsVal === 8 ? 8 : fpsVal === 4 ? 4 : 30;
  const rawCodec = String(obj.remoteCodec || 'auto').toLowerCase();
  const remoteCodec: 'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg' =
    rawCodec === 'h264' || rawCodec === 'vp9' || rawCodec === 'av1' || rawCodec === 'jpeg' ? rawCodec : 'auto';
  const rawCur = String(obj.remoteCursorStyle || 'crosshair').toLowerCase();
  const remoteCursorStyle: 'crosshair' | 'arrow' | 'dot' | 'none' =
    rawCur === 'arrow' || rawCur === 'dot' || rawCur === 'none' ? rawCur : 'crosshair';
  const rawLock = String(obj.remoteAutoLockDefault || 'policy').toLowerCase();
  const remoteAutoLockDefault: 'policy' | 'on' | 'off' =
    rawLock === 'on' || rawLock === 'off' ? rawLock : 'policy';
  return {
    themeMode,
    remoteQualityMaxWidth,
    remoteQualityLevel,
    remoteFps,
    remoteLockFps: Boolean(obj.remoteLockFps),
    remoteCodec,
    remoteCursorStyle,
    remoteShowRemoteCursor: obj.remoteShowRemoteCursor !== undefined ? Boolean(obj.remoteShowRemoteCursor) : true,
    remoteAutoLockDefault
  };
}

export function registerAuthRoutes(server: FastifyInstance): void {
  // ============================================================================
  // Authentication, Initial Admin Bootstrap & Step-Up MFA
  // ============================================================================
  server.get('/api/auth/status', async (request) => {
    const settings = (db
      .prepare(
        'SELECT is_onboarded, oobe_completed, oidc_enabled, oidc_issuer_url, oidc_client_id, passkeys_enabled, h264_streaming_enabled, media_hw_accel_mode, media_preferred_codec, brand_name, brand_logo_url, primary_color, theme_mode, enabled_modules_json FROM settings WHERE id = 1'
      )
      .get() || {}) as any;
    const hasOidcConfig = Boolean(
      String(settings.oidc_issuer_url || '').trim() && String(settings.oidc_client_id || '').trim()
    );
    const userPasskeyCount = request.auth?.user?.id
      ? ((db.prepare('SELECT COUNT(*) as c FROM user_passkeys WHERE user_id = ?').get(request.auth.user.id) as any)?.c || 0)
      : 0;
    let userWithPrefs = request.auth?.user || null;
    if (userWithPrefs?.id) {
      const prefRow = db.prepare('SELECT preferences_json FROM users WHERE id = ?').get(userWithPrefs.id) as
        | { preferences_json?: string }
        | undefined;
      userWithPrefs = {
        ...userWithPrefs,
        preferences: parseUserPreferences(prefRow?.preferences_json)
      } as any;
    }
    return {
      initialized: hasConfiguredAdminUser(),
      authenticated: Boolean(request.auth),
      user: userWithPrefs,
      mfaVerified: Boolean(request.auth?.mfaVerified),
      mfaVerifiedUntil: request.auth?.mfaVerifiedUntil || null,
      authMethod: request.auth ? request.auth.authMethod || 'password' : null,
      mfaEnrollmentOnly: Boolean(request.auth?.mfaEnrollmentOnly),
      isOnboarded: Boolean(settings.is_onboarded || settings.oobe_completed),
      oidcEnabled: Boolean(hasOidcConfig && (settings.oidc_enabled ?? 1)),
      passkeysEnabled: settings.passkeys_enabled === undefined || settings.passkeys_enabled === null ? true : Boolean(settings.passkeys_enabled),
      userPasskeyCount: Number(userPasskeyCount),
      h264StreamingEnabled: settings.h264_streaming_enabled === undefined || settings.h264_streaming_enabled === null ? true : Boolean(settings.h264_streaming_enabled),
      mediaHwAccelMode: String(settings.media_hw_accel_mode || 'auto'),
      mediaPreferredCodec: String(settings.media_preferred_codec || 'auto'),
      enabled_modules: parseEnabledModules(settings.enabled_modules_json),
      branding: {
        brand_name: settings.brand_name || 'Vitrine RMM',
        brand_logo_url: resolveCacheBustedBrandingUrl(settings.brand_logo_url || '/branding/logo.png'),
        primary_color: settings.primary_color || '#00f2fe',
        theme_mode: settings.theme_mode || 'system'
      }
    };
  });

  server.get('/api/auth/preferences', async (request, reply) => {
    if (!request.auth?.user?.id) {
      return reply.status(401).send({ error: 'Authentication required' });
    }
    const row = db.prepare('SELECT preferences_json FROM users WHERE id = ?').get(request.auth.user.id) as
      | { preferences_json?: string }
      | undefined;
    return { success: true, preferences: parseUserPreferences(row?.preferences_json) };
  });

  server.put('/api/auth/preferences', async (request, reply) => {
    if (!request.auth?.user?.id) {
      return reply.status(401).send({ error: 'Authentication required' });
    }
    const existingRow = db.prepare('SELECT preferences_json FROM users WHERE id = ?').get(request.auth.user.id) as
      | { preferences_json?: string }
      | undefined;
    const existing = parseUserPreferences(existingRow?.preferences_json);
    const body = (request.body && typeof request.body === 'object' ? request.body : {}) as Record<string, unknown>;
    const merged = parseUserPreferences({ ...existing, ...body });
    db.prepare('UPDATE users SET preferences_json = ? WHERE id = ?').run(
      JSON.stringify(merged),
      request.auth.user.id
    );
    return { success: true, preferences: merged };
  });

  server.get('/api/auth/oidc/login', async (request, reply) => {
    const rate = checkRateLimit(`oidc-login:${request.ip}`, 15, 5 * 60_000);
    if (!rate.allowed) {
      return reply.redirect('/?sso_error=rate_limited');
    }
    try {
      const redirectUrl = await createOidcAuthorizationRedirect(request);
      const stateParam = new URL(redirectUrl).searchParams.get('state') || '';
      const isSecure = shouldUseSecureCookie(request);
      const cookieParts = [
        `vitrine_oidc_state=${encodeURIComponent(stateParam)}`,
        'Path=/api/auth/oidc',
        'HttpOnly',
        'SameSite=Lax',
        'Max-Age=600'
      ];
      if (isSecure) cookieParts.push('Secure');
      reply.header('Set-Cookie', cookieParts.join('; '));
      return reply.redirect(redirectUrl);
    } catch (err: any) {
      const code = mapOidcErrorToCode(err);
      request.log.warn({ err, code }, 'OIDC login initiation failed');
      return reply.redirect(`/?sso_error=${code}`);
    }
  });

  server.get('/api/auth/oidc/callback', async (request, reply) => {
    const clearParts = ['vitrine_oidc_state=', 'Path=/api/auth/oidc', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
    if (shouldUseSecureCookie(request)) clearParts.push('Secure');
    reply.header('Set-Cookie', clearParts.join('; '));

    const query = (request.query || {}) as {
      code?: string;
      state?: string;
      error?: string;
      error_description?: string;
    };
    const isPopup = peekPendingOidcStatePopup(query.state);
    const errorRedirect = (code: string) =>
      isPopup ? `/?sso_stepup_popup=1&sso_error=${code}` : `/?sso_error=${code}`;
    if (query.error) {
      const code = normalizeIdpOAuthError(query.error);
      request.log.warn({ idpError: query.error, idpDescription: query.error_description, code }, 'OIDC IdP returned error');
      return reply.redirect(errorRedirect(code));
    }
    if (!query.code || !query.state) {
      return reply.redirect(errorRedirect('missing_code'));
    }
    const cookies = parseCookies(request.headers.cookie);
    const cookieState = cookies.vitrine_oidc_state || '';
    if (!cookieState || !constantTimeEquals(cookieState, query.state)) {
      return reply.redirect(errorRedirect('invalid_state'));
    }
    try {
      const result = await completeOidcCallbackDetailed({ code: query.code, state: query.state });
      if (result.mode === 'stepup') {
        // The step-up must land in the same browser session that asked for it.
        const current = extractAuthContext(request);
        if (!current || !result.sessionTokenHash || current.tokenHash !== result.sessionTokenHash) {
          return reply.redirect(errorRedirect('stepup_session_changed'));
        }
        const until = new Date(Date.now() + getOidcStepUpWindowMs()).toISOString();
        db.prepare('UPDATE auth_sessions SET mfa_verified_until = ?, oidc_id_token = ? WHERE token_hash = ?').run(
          until,
          encryptVaultSecret(result.idToken),
          current.tokenHash
        );
        const target = new URL(sanitizeReturnPath(result.returnTo), 'https://vitrine.invalid');
        if (result.popup || isPopup) {
          target.searchParams.set('sso_stepup_popup', '1');
        }
        target.searchParams.set('sso_stepup', 'done');
        const safeLocation =
          target.origin === 'https://vitrine.invalid' &&
          target.pathname.startsWith('/') &&
          !target.pathname.startsWith('//')
            ? `${target.pathname}${target.search}`
            : result.popup || isPopup
              ? '/?sso_stepup_popup=1&sso_stepup=done'
              : '/?sso_stepup=done';
        return reply.redirect(safeLocation);
      }
      const user = result.user;
      // A sign-in that the provider reports as fresh (auth_time within 2 minutes) unlocks
      // sensitive actions briefly, like a password + TOTP sign-in does. A reused provider
      // session does not, and the user is sent back to the provider when they need it.
      const session = createUserSession(user.id, request.ip, request.headers['user-agent'], {
        authMethod: 'oidc',
        oidcIdToken: result.idToken,
        mfaVerified: result.freshAuth,
        mfaVerifiedTtlMs: getOidcStepUpWindowMs()
      });
      setSessionCookie(reply, request, session.rawToken);
      void notifyAccountEvent(user.id, result.createdAccount ? 'sso_created' : result.firstLink ? 'sso_linked' : 'none', { ip: request.ip });
      if (result.roleChange) {
        void notifyAccountEvent(user.id, 'role_changed', {
          ip: request.ip,
          fromRole: result.roleChange.fromRole,
          toRole: result.roleChange.toRole,
          via: `your sign-in provider group (${result.roleChange.rule})`
        });
      }
      return reply.redirect('/');
    } catch (err: any) {
      const code = mapOidcErrorToCode(err);
      request.log.warn({ err, code }, 'OIDC callback failed');
      return reply.redirect(errorRedirect(code));
    }
  });

  // ---- Password reset (public) ----
  const GENERIC_RESET_REPLY = {
    success: true,
    message: 'If an account with that email exists, we sent a link to reset the password. Check your inbox (and spam folder).'
  };
  server.post('/api/auth/password-reset/request', async (request, reply) => {
    const body = (request.body || {}) as { email?: string };
    const email = String(body.email || '').trim().toLowerCase();
    const ipRate = checkRateLimit(`pwreset-ip:${request.ip}`, 5, 15 * 60_000);
    if (!ipRate.allowed) {
      return reply.status(429).send({ success: false, error: `Too many reset requests. Try again in ${ipRate.retryAfterSec}s.` });
    }
    if (!email || !email.includes('@') || email.length > 254) {
      return reply.status(400).send({ success: false, error: 'Enter the email address on your account.' });
    }
    const emailRate = checkRateLimit(`pwreset-email:${email}`, 3, 60 * 60_000);
    if (!emailRate.allowed) return GENERIC_RESET_REPLY;
    const user = db
      .prepare(
        "SELECT id, username, email, oidc_sub, password_hash, totp_enabled FROM users WHERE email != '' AND LOWER(email) = ? AND COALESCE(active, 1) = 1 LIMIT 1"
      )
      .get(email) as any;
    const origin = getConfiguredPublicOrigin();
    if (user && isSsoOnlyLocalPasswordBlocked(user)) {
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Password Reset Blocked', ?)`).run(
        `aud-pwblk-${crypto.randomUUID()}`,
        user.username,
        `Blocked public password reset request for SSO-only account (totp_enabled=${Number(user.totp_enabled || 0)}) from IP ${request.ip}.`
      );
    } else if (user && origin) {
      const { token } = createEmailToken(user.id, 'reset');
      const res = await sendPasswordResetEmail(user, origin, token);
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Password Reset Requested', ?)`).run(
        `aud-pwreq-${crypto.randomUUID()}`,
        user.username,
        `Reset link ${res.dispatched ? 'emailed' : `not sent (${res.error || 'SMTP not configured'})`} after a request from IP ${request.ip}.`
      );
    } else if (user && !origin) {
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Password Reset Requested', ?)`).run(
        `aud-pwreq-${crypto.randomUUID()}`,
        user.username,
        'Reset link not sent: set the server address (Settings custom domain or VITRINE_PUBLIC_URL) so email links point to the right place.'
      );
    }
    // Same answer whether or not the account exists, so the form cannot be used to find accounts.
    return GENERIC_RESET_REPLY;
  });

  const checkResetToken = (rawToken: string) => {
    const t = peekEmailToken(String(rawToken || ''));
    if (!t) return { valid: false };
    const u = db
      .prepare('SELECT password_hash, totp_enabled, oidc_sub, active FROM users WHERE id = ?')
      .get(t.userId) as any;
    if (!u || Number(u.active ?? 1) === 0 || isSsoOnlyLocalPasswordBlocked(u)) {
      return { valid: false };
    }
    return { valid: true, purpose: t.purpose, username: t.username };
  };

  server.get('/api/auth/password-reset/check', async (request) => {
    const q = (request.query || {}) as { token?: string };
    return checkResetToken(String(q.token || ''));
  });

  server.post('/api/auth/password-reset/check', async (request) => {
    const body = (request.body || {}) as { token?: string };
    return checkResetToken(String(body.token || ''));
  });

  server.post('/api/auth/password-reset/complete', async (request, reply) => {
    const rate = checkRateLimit(`pwreset-complete:${request.ip}`, 10, 15 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ success: false, error: `Too many attempts. Try again in ${rate.retryAfterSec}s.` });
    }
    const body = (request.body || {}) as { token?: string; password?: string };
    const rawToken = String(body.token || '');
    const password = String(body.password || '');
    if (password.length < 10) {
      return reply.status(400).send({ success: false, error: 'The password must be at least 10 characters.' });
    }
    if (password.length > 256) {
      return reply.status(400).send({ success: false, error: 'The password is too long.' });
    }
    const peek = peekEmailToken(rawToken);
    if (!peek) {
      return reply.status(400).send({ success: false, error: 'This link is invalid, was already used, or has expired. Ask for a new one.' });
    }
    const targetUser = db
      .prepare('SELECT id, username, password_hash, totp_enabled, oidc_sub, active FROM users WHERE id = ?')
      .get(peek.userId) as any;
    if (!targetUser || Number(targetUser.active ?? 1) === 0) {
      return reply.status(400).send({ success: false, error: 'This link is invalid, was already used, or has expired. Ask for a new one.' });
    }
    if (isSsoOnlyLocalPasswordBlocked(targetUser)) {
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Password Reset Blocked', ?)`).run(
        `aud-pwblk-${crypto.randomUUID()}`,
        targetUser?.username || peek.username || peek.userId,
        `Blocked local password set for SSO-only account (totp_enabled=${Number(targetUser?.totp_enabled || 0)}) from IP ${request.ip}.`
      );
      return reply.status(403).send({
        success: false,
        error: 'This account signs in with single sign-on (SSO) only and cannot set a local password.'
      });
    }

    const hash = await hashPasswordScryptAsync(password);
    const txRes = db.transaction((): { ok: boolean; status?: number; error?: string; used?: { userId: string; purpose: string } } => {
      const freshUser = db
        .prepare('SELECT id, username, password_hash, totp_enabled, oidc_sub, active FROM users WHERE id = ?')
        .get(peek.userId) as any;
      if (!freshUser || Number(freshUser.active ?? 1) === 0) {
        return {
          ok: false,
          status: 400,
          error: 'This link is invalid, was already used, or has expired. Ask for a new one.'
        };
      }
      if (isSsoOnlyLocalPasswordBlocked(freshUser)) {
        return {
          ok: false,
          status: 403,
          error: 'This account signs in with single sign-on (SSO) only and cannot set a local password.'
        };
      }
      const used = consumeEmailToken(rawToken);
      if (!used) {
        return {
          ok: false,
          status: 400,
          error: 'This link is invalid, was already used, or has expired. Ask for a new one.'
        };
      }
      db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?').run(
        hash,
        new Date().toISOString(),
        used.userId
      );
      return { ok: true, used };
    })();

    if (!txRes.ok || !txRes.used) {
      return reply.status(txRes.status || 400).send({ success: false, error: txRes.error });
    }

    const used = txRes.used;
    revokeUserSessions(used.userId);
    bumpAuthEpoch();
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, ?, ?)`).run(
      `aud-pwset-${crypto.randomUUID()}`,
      targetUser.username || used.userId,
      used.purpose === 'invite' ? 'Invite Accepted' : 'Password Reset Completed',
      `Password set with a one-time email link from IP ${request.ip}. Other sessions were signed out.`
    );
    if (used.purpose === 'reset') void notifyAccountEvent(used.userId, 'password_reset_done', { ip: request.ip });
    return { success: true, message: 'Your password is set. You can sign in now.' };
  });

  // Live re-authentication with the identity provider before a sensitive action (SSO sessions).
  server.get('/api/auth/oidc/step-up', async (request, reply) => {
    const q = (request.query || {}) as { returnTo?: string; popup?: string };
    const isPopup = q.popup === '1' || String(q.returnTo || '').includes('sso_stepup_popup=1');
    const errorRedirect = (code: string) =>
      isPopup ? `/?sso_stepup_popup=1&sso_error=${code}` : `/?sso_error=${code}`;
    const auth = request.auth;
    if (!auth || auth.authMethod !== 'oidc') {
      return reply.redirect(errorRedirect('stepup_sso_only'));
    }
    const rate = checkRateLimit(`oidc-stepup:${auth.user.id}`, 10, 5 * 60_000);
    if (!rate.allowed) {
      return reply.redirect(errorRedirect('rate_limited'));
    }
    try {
      const redirectUrl = await createOidcAuthorizationRedirect(request, {
        sessionTokenHash: auth.tokenHash,
        userId: auth.user.id,
        returnTo: sanitizeReturnPath(q.returnTo),
        popup: isPopup,
        loginHint: auth.user.email || auth.user.username
      });
      const stateParam = new URL(redirectUrl).searchParams.get('state') || '';
      const isSecure = shouldUseSecureCookie(request);
      const cookieParts = [`vitrine_oidc_state=${encodeURIComponent(stateParam)}`, 'Path=/api/auth/oidc', 'HttpOnly', 'SameSite=Lax', 'Max-Age=600'];
      if (isSecure) cookieParts.push('Secure');
      reply.header('Set-Cookie', cookieParts.join('; '));
      return reply.redirect(redirectUrl);
    } catch (err: any) {
      const code = mapOidcErrorToCode(err);
      request.log.warn({ err, code }, 'OIDC step-up initiation failed');
      return reply.redirect(errorRedirect(code));
    }
  });

  server.post('/api/auth/oidc/test', async (request) => {
    const body = (request.body || {}) as { issuerUrl?: string; clientId?: string; customDomain?: string };
    const origin = resolveOriginFromCustomDomain(body.customDomain) || resolveRequestOrigin(request);
    return await testOidcDiscoveryConfig({
      issuerUrl: body.issuerUrl,
      clientId: body.clientId,
      redirectUri: `${origin}/api/auth/oidc/callback`
    });
  });

  server.post('/api/auth/setup-initial-admin', async (request, reply) => {
    const rate = checkRateLimit(`setup-admin:${request.ip}`, 5, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many setup attempts. Please wait.', retryAfterSec: rate.retryAfterSec });
    }
    if (hasConfiguredAdminUser()) {
      return reply.status(409).send({ error: 'Initial administrator is already configured. Please sign in.' });
    }

    const body = (request.body || {}) as { username?: string; email?: string; password?: string; setupCode?: string };
    if (!verifySetupCode(body.setupCode)) {
      return reply.status(403).send({
        success: false,
        code: 'SETUP_CODE_REQUIRED',
        error:
          'Enter the setup code shown in the server console or container log. You can make a new one with the vitrine-setup-code command.'
      });
    }
    try {
      const created = await setupInitialSuperAdmin({
        username: body.username || '',
        email: body.email || '',
        password: body.password || ''
      });
      clearSetupCode();
      const session = createUserSession(created.user.id, request.ip, request.headers['user-agent']);
      setSessionCookie(reply, request, session.rawToken);

      return {
        success: true,
        user: created.user,
        token: session.rawToken,
        expiresAt: session.expiresAt,
        totpSecret: created.totpSecret,
        otpAuthUri: created.otpAuthUri,
        qrSvg: generateQrCodeSvg(created.otpAuthUri),
        recoveryCodes: created.recoveryCodes
      };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Failed to provision initial admin' });
    }
  });

  server.post('/api/auth/login', async (request, reply) => {
    const body = (request.body || {}) as { username?: string; password?: string };
    const identifier = String(body.username || '').trim();
    const rateIp = checkRateLimit(`login-ip:${request.ip}`, 25, 5 * 60_000);
    const ratePair = checkRateLimit(`login-pair:${request.ip}:${identifier.toLowerCase()}`, 10, 5 * 60_000);
    if (!rateIp.allowed || !ratePair.allowed) {
      const retryAfterSec = Math.max(rateIp.retryAfterSec, ratePair.retryAfterSec);
      return reply.status(429).send({
        success: false,
        error: `Too many failed sign-in attempts. Retry in ${retryAfterSec}s.`,
        retryAfterSec
      });
    }

    const user = await authenticateUserPassword(identifier, body.password || '');
    if (!user) {
      db.prepare(`
        INSERT INTO audit_logs (id, username, action, details)
        VALUES (?, ?, 'Authentication Failed', ?)
      `).run(
        `aud-login-fail-${crypto.randomUUID()}`,
        identifier || 'unknown',
        `Failed login attempt from IP ${request.ip}`
      );
      return reply.status(401).send({ success: false, error: 'Invalid username/email or password.' });
    }

    const mfaState = doesUserRequireLoginMfa(user.id);
    if (mfaState.requiresMfaChallenge) {
      const mfaChallengeToken = issuePendingMfaLoginToken(user.id);
      return {
        success: true,
        mfaRequired: true,
        mfaChallengeToken,
        username: user.username,
        message: 'Enter your 6-digit authenticator code or a single-use recovery code.'
      };
    }

    const session = createUserSession(user.id, request.ip, request.headers['user-agent']);
    setSessionCookie(reply, request, session.rawToken);

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'User Signed In', ?)
    `).run(
      `aud-login-${crypto.randomUUID()}`,
      user.username,
      `Authenticated session started (${user.role}) from IP ${request.ip}`
    );

    return {
      success: true,
      user,
      token: session.rawToken,
      expiresAt: session.expiresAt,
      requiresInitialEnrollment: mfaState.requiresInitialEnrollment
    };
  });

  server.post('/api/auth/login/verify-mfa', async (request, reply) => {
    const rate = checkRateLimit(`login-mfa:${request.ip}`, 15, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        success: false,
        error: `Too many MFA attempts. Retry in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }

    const body = (request.body || {}) as { mfaChallengeToken?: string; code?: string };
    const challengeToken = String(body.mfaChallengeToken || '').trim();
    const code = String(body.code || '').trim();
    if (!challengeToken || !code) {
      return reply.status(400).send({
        success: false,
        error: 'MFA challenge token and verification code are required.'
      });
    }

    const verified = verifyPendingMfaLoginChallenge(challengeToken, code);
    if (!verified.success || !verified.user) {
      db.prepare(`
        INSERT INTO audit_logs (id, username, action, details)
        VALUES (?, 'unknown', 'Login MFA Verification Failed', ?)
      `).run(
        `aud-login-mfa-fail-${crypto.randomUUID()}`,
        `Rejected login MFA verification from IP ${request.ip}: ${verified.error || 'Invalid code'}`
      );
      return reply.status(401).send({
        success: false,
        error: verified.error || 'Invalid authenticator or recovery code.'
      });
    }

    const session = createUserSession(
      verified.user.id,
      request.ip,
      request.headers['user-agent'],
      { mfaVerified: true }
    );
    setSessionCookie(reply, request, session.rawToken);

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'User Signed In (MFA Verified)', ?)
    `).run(
      `aud-login-mfa-${crypto.randomUUID()}`,
      verified.user.username,
      `MFA-verified session started (${verified.user.role}${verified.usedRecoveryCode ? ', via recovery code' : ''}) from IP ${request.ip}`
    );

    return {
      success: true,
      user: verified.user,
      token: session.rawToken,
      expiresAt: session.expiresAt,
      usedRecoveryCode: Boolean(verified.usedRecoveryCode)
    };
  });

  server.post('/api/auth/logout', async (request, reply) => {
    const auth = extractAuthContext(request);
    if (auth && auth.authSource === 'cookie') {
      const csrfHeader = String(request.headers['x-vitrine-csrf'] || '').trim();
      if (csrfHeader !== '1') {
        return reply.status(403).send({
          error: 'Session security check failed. Please refresh the page and try again.',
          code: 'CSRF_REQUIRED'
        });
      }
    }
    let endSessionUrl: string | null = null;
    if (auth && auth.authMethod === 'oidc') {
      try {
        const row = db.prepare('SELECT oidc_id_token FROM auth_sessions WHERE token_hash = ?').get(auth.tokenHash) as any;
        const idToken = decryptVaultSecret(row?.oidc_id_token);
        if (idToken) {
          endSessionUrl = await buildOidcEndSessionUrl(idToken, `${resolveRequestOrigin(request)}/?signed_out=1`);
        }
      } catch {}
    }
    if (auth) {
      db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(auth.tokenHash);
      revokeConsentReconnectGraceForActor(
        buildConsentActorKey({ userId: auth.user.id, username: auth.user.username })
      );
      bumpAuthEpoch();
      db.prepare(`
        INSERT INTO audit_logs (id, username, action, details)
        VALUES (?, ?, 'User Signed Out', 'Session terminated')
      `).run(`aud-logout-${crypto.randomUUID()}`, auth.user.username);
    }
    clearSessionCookie(reply, request);
    // For SSO sessions the browser should continue to the provider's logout page, which ends
    // the provider session too and then returns to Vitrine's sign-in page.
    return { success: true, endSessionUrl };
  });

  const handleMfaSetupGet = async (request: any, reply: any) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required' });
    const details = getOrEnrollUserMfaDetails(request.auth.user.id, {
      callerMfaVerified: Boolean(request.auth.mfaVerified)
    });
    return {
      success: true,
      totpEnabled: true,
      secretBase32: details.totpSecret,
      qrSvg: details.qrCodeSvg || (details.otpAuthUri ? generateQrCodeSvg(details.otpAuthUri) : null),
      ...details
    };
  };
  server.get('/api/auth/mfa-setup', handleMfaSetupGet);
  server.get('/api/auth/mfa/enroll', handleMfaSetupGet);

  server.get('/api/auth/ws-ticket', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required' });
    const ticket = issueEphemeralWsTicket({
      userId: request.auth.user.id,
      sessionTokenHash: request.auth.tokenHash || undefined,
      grantId: request.guestGrantId || undefined
    });
    return { success: true, ticket, expiresInSeconds: 45 };
  });

  server.get('/api/auth/sessions', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required' });
    if (request.auth.isApiKey || request.auth.user?.is_api_key) {
      return reply.status(403).send({ error: 'API keys cannot list interactive user sessions.' });
    }
    const isSuper = isSuperAdminRole(request.auth.user.role);
    return {
      success: true,
      sessions: listActiveSessions(isSuper ? undefined : request.auth.user.id),
      currentSessionPrefix: request.auth.tokenHash ? request.auth.tokenHash.slice(0, 12) : null
    };
  });

  server.delete('/api/auth/sessions/:prefix', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required' });
    if (request.auth.isApiKey || request.auth.user?.is_api_key) {
      return reply.status(403).send({ error: 'API keys cannot revoke interactive user sessions.' });
    }
    const { prefix } = request.params as { prefix: string };
    const revoked = revokeSessionByPrefix(
      prefix,
      request.auth.user.id,
      isSuperAdminRole(request.auth.user.role)
    );
    if (revoked) bumpAuthEpoch();
    return { success: revoked };
  });

  const handleRegenerateRecovery = async (request: any, reply: any) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required' });
    const body = (request.body || {}) as { code?: string };
    if (body.code) {
      const check = verifySessionStepUpMfa(request.auth, body.code);
      if (!check.success) {
        return reply.status(401).send({
          success: false,
          error: check.error || 'Invalid MFA verification code.'
        });
      }
    } else if (!request.auth.mfaVerified) {
      return reply.status(403).send({
        success: false,
        error: 'Verify your current MFA code before regenerating recovery codes.',
        code: 'MFA_REQUIRED',
        mfaRequired: true
      });
    }
    const { plaintextCodes, hashedCodes } = generateOneTimeRecoveryCodes(8);
    db.prepare('UPDATE users SET recovery_codes_json = ? WHERE id = ?').run(
      JSON.stringify(hashedCodes),
      request.auth.user.id
    );
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'MFA Recovery Codes Regenerated', 'Generated 8 new single-use recovery codes (previous codes invalidated)')
    `).run(`aud-mfa-rec-${crypto.randomUUID()}`, request.auth.user.username);
    void notifyAccountEvent(request.auth.user.id, 'recovery_codes_regenerated', { ip: request.ip });
    return { success: true, recoveryCodes: plaintextCodes };
  };
  server.post('/api/auth/mfa-setup/regenerate-recovery', handleRegenerateRecovery);
  server.post('/api/auth/mfa/regenerate-recovery-codes', handleRegenerateRecovery);

  server.post('/api/auth/verify-mfa', async (request, reply) => {
    if (!request.auth) {
      return reply.status(401).send({ success: false, error: 'Authentication required' });
    }
    const rate = checkRateLimit(`mfa:${request.auth.user.id}:${request.ip}`, 8, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        success: false,
        error: `Too many MFA verification attempts. Retry in ${rate.retryAfterSec}s.`
      });
    }

    const body = (request.body || {}) as {
      code?: string;
      secretType?: string;
      deviceId?: string;
      totpOnly?: boolean;
    };
    if (request.auth.authMethod === 'oidc') {
      return reply.status(409).send({
        success: false,
        code: 'SSO_STEPUP_REQUIRED',
        ssoStepUp: true,
        error: 'You signed in with SSO, so confirm with your sign-in provider instead of a Vitrine code.'
      });
    }
    const totpOnly =
      Boolean(request.auth.mfaEnrollmentOnly) ||
      Boolean(body.totpOnly) ||
      body.secretType === 'initial_admin_mfa_enrollment' ||
      body.secretType === 'mfa_enrollment_confirm';
    const wasEnrollment = Boolean(request.auth.mfaEnrollmentOnly);
    const verification = verifySessionStepUpMfa(request.auth, body.code || '', { totpOnly });

    if (verification.success) {
      if (wasEnrollment) void notifyAccountEvent(request.auth.user.id, 'mfa_enrolled', { ip: request.ip });
      const auditDetail =
        body.secretType === 'initial_admin_mfa_enrollment'
          ? 'Initial Super Admin TOTP authenticator enrollment verified via RFC 6238 TOTP'
          : `Step-Up MFA verified${verification.usedRecoveryCode ? ' via single-use recovery code' : ' via RFC 6238 TOTP'} for ${body.secretType || 'vault access'}`;
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'MFA Step-Up Verified', ?)
      `).run(
        `aud-mfa-${crypto.randomUUID()}`,
        request.auth.user.username,
        body.deviceId || null,
        auditDetail
      );
      return {
        success: true,
        verifiedAt: new Date().toISOString(),
        verifiedUntil: verification.verifiedUntil,
        usedRecoveryCode: Boolean(verification.usedRecoveryCode),
        totpConfirmed: true
      };
    }

    return reply.status(401).send({
      success: false,
      error: verification.error || 'Invalid TOTP verification code.'
    });
  });
}
