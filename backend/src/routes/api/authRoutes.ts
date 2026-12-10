import type { FastifyInstance } from 'fastify';
import { verifySetupCode, clearSetupCode } from '../../services/auth/setupCode.js';
import crypto from 'crypto';
import { db } from '../../db/index.js';
import { parseEnabledModules } from '../../services/modules/index.js';
import { resolveCacheBustedBrandingUrl } from '../../services/policy/index.js';
import {
  createOidcAuthorizationRedirect,
  completeOidcCallback,
  testOidcDiscoveryConfig
} from '../../services/auth/oidc.js';
import { generateQrCodeSvg } from '../../services/auth/qrcode.js';
import {
  checkRateLimit,
  isSuperAdminRole,
  parseCookies,
  hasConfiguredAdminUser,
  setupInitialSuperAdmin,
  generateOneTimeRecoveryCodes,
  createUserSession,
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
  bumpAuthEpoch
} from '../../services/auth/index.js';
import { constantTimeEquals } from './middleware.js';

export function registerAuthRoutes(server: FastifyInstance): void {
  // ============================================================================
  // Authentication, Initial Admin Bootstrap & Step-Up MFA
  // ============================================================================
  server.get('/api/auth/status', async (request) => {
    const settings = (db
      .prepare(
        'SELECT is_onboarded, oobe_completed, oidc_enabled, oidc_issuer_url, oidc_client_id, brand_name, brand_logo_url, primary_color, theme_mode, enabled_modules_json FROM settings WHERE id = 1'
      )
      .get() || {}) as any;
    const hasOidcConfig = Boolean(
      String(settings.oidc_issuer_url || '').trim() && String(settings.oidc_client_id || '').trim()
    );
    return {
      initialized: hasConfiguredAdminUser(),
      authenticated: Boolean(request.auth),
      user: request.auth?.user || null,
      mfaVerified: Boolean(request.auth?.mfaVerified),
      mfaVerifiedUntil: request.auth?.mfaVerifiedUntil || null,
      isOnboarded: Boolean(settings.is_onboarded || settings.oobe_completed),
      oidcEnabled: Boolean(hasOidcConfig && (settings.oidc_enabled ?? 1)),
      enabled_modules: parseEnabledModules(settings.enabled_modules_json),
      branding: {
        brand_name: settings.brand_name || 'Vitrine RMM',
        brand_logo_url: resolveCacheBustedBrandingUrl(settings.brand_logo_url || '/branding/logo.png'),
        primary_color: settings.primary_color || '#00f2fe',
        theme_mode: settings.theme_mode || 'system'
      }
    };
  });

  server.get('/api/auth/oidc/login', async (request, reply) => {
    const rate = checkRateLimit(`oidc-login:${request.ip}`, 15, 5 * 60_000);
    if (!rate.allowed) {
      return reply.redirect(`/?sso_error=${encodeURIComponent('Too many SSO attempts. Please wait and try again.')}`);
    }
    try {
      const redirectUrl = await createOidcAuthorizationRedirect(request);
      const stateParam = new URL(redirectUrl).searchParams.get('state') || '';
      const isSecure =
        request.protocol === 'https' ||
        (process.env.VITRINE_TRUST_PROXY === 'true' && request.headers['x-forwarded-proto'] === 'https') ||
        process.env.FORCE_SECURE_COOKIE === 'true';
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
      return reply.redirect(
        `/?sso_error=${encodeURIComponent(err?.message || 'Unable to initiate Enterprise SSO login.')}`
      );
    }
  });

  server.get('/api/auth/oidc/callback', async (request, reply) => {
    const clearOidcStateCookie = 'vitrine_oidc_state=; Path=/api/auth/oidc; HttpOnly; SameSite=Lax; Max-Age=0';
    reply.header('Set-Cookie', clearOidcStateCookie);

    const query = (request.query || {}) as {
      code?: string;
      state?: string;
      error?: string;
      error_description?: string;
    };
    if (query.error) {
      return reply.redirect(
        `/?sso_error=${encodeURIComponent(query.error_description || query.error || 'SSO authentication cancelled.')}`
      );
    }
    if (!query.code || !query.state) {
      return reply.redirect(`/?sso_error=${encodeURIComponent('Missing authorization code or state parameter.')}`);
    }
    const cookies = parseCookies(request.headers.cookie);
    const cookieState = cookies.vitrine_oidc_state || '';
    if (!cookieState || !constantTimeEquals(cookieState, query.state)) {
      return reply.redirect(
        `/?sso_error=${encodeURIComponent('OIDC state validation failed (missing or mismatched state cookie). Please try again.')}`
      );
    }
    try {
      const user = await completeOidcCallback({ code: query.code, state: query.state });
      const session = createUserSession(user.id, request.ip, request.headers['user-agent']);
      setSessionCookie(reply, request, session.rawToken);
      return reply.redirect('/');
    } catch (err: any) {
      return reply.redirect(
        `/?sso_error=${encodeURIComponent(err?.message || 'Enterprise SSO authentication failed.')}`
      );
    }
  });

  server.post('/api/auth/oidc/test', async (request) => {
    const body = (request.body || {}) as { issuerUrl?: string; clientId?: string };
    return await testOidcDiscoveryConfig(body);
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
    if (auth) {
      db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(auth.tokenHash);
      bumpAuthEpoch();
      db.prepare(`
        INSERT INTO audit_logs (id, username, action, details)
        VALUES (?, ?, 'User Signed Out', 'Session terminated')
      `).run(`aud-logout-${crypto.randomUUID()}`, auth.user.username);
    }
    clearSessionCookie(reply);
    return { success: true };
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
    const totpOnly =
      Boolean(request.auth.mfaEnrollmentOnly) ||
      Boolean(body.totpOnly) ||
      body.secretType === 'initial_admin_mfa_enrollment' ||
      body.secretType === 'mfa_enrollment_confirm';
    const verification = verifySessionStepUpMfa(request.auth, body.code || '', { totpOnly });

    if (verification.success) {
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
