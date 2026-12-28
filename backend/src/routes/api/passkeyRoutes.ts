import crypto from 'crypto';
import type { FastifyInstance } from 'fastify';
import type { RegistrationResponseJSON, AuthenticationResponseJSON } from '@simplewebauthn/server';
import { db } from '../../db/index.js';
import {
  checkRateLimit,
  createUserSession,
  setSessionCookie,
  grantSessionStepUpMfa
} from '../../services/auth/index.js';
import { requireStepUpMfaIfEnforced } from './middleware.js';
import {
  arePasskeysEnabled,
  beginPasskeyRegistration,
  finishPasskeyRegistration,
  beginPasskeyAuthentication,
  finishPasskeyAuthentication,
  listUserPasskeys,
  renameUserPasskey,
  deleteUserPasskey
} from '../../services/auth/passkeys.js';

export function registerPasskeyRoutes(server: FastifyInstance): void {
  // Public: start passkey sign-in
  server.post('/api/auth/passkey/login/options', async (request, reply) => {
    const rate = checkRateLimit(`pk-login-opts:${request.ip}`, 20, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many passkey sign-in attempts. Please wait a moment.' });
    }
    if (!arePasskeysEnabled()) {
      return reply.status(403).send({ error: 'Passkeys are disabled by your administrator.' });
    }
    const body = (request.body || {}) as { identifier?: string };
    try {
      const result = await beginPasskeyAuthentication({
        req: request,
        purpose: 'login',
        identifier: body.identifier
      });
      return { success: true, ...result };
    } catch (err: any) {
      return reply.status(400).send({ error: err?.message || 'Unable to start passkey sign-in.' });
    }
  });

  // Public: verify passkey sign-in and issue session
  server.post('/api/auth/passkey/login/verify', async (request, reply) => {
    const rate = checkRateLimit(`pk-login-ver:${request.ip}`, 20, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many passkey sign-in attempts. Please wait a moment.' });
    }
    if (!arePasskeysEnabled()) {
      return reply.status(403).send({ error: 'Passkeys are disabled by your administrator.' });
    }
    const body = (request.body || {}) as { challengeId?: string; response?: AuthenticationResponseJSON };
    if (!body.challengeId || !body.response) {
      return reply.status(400).send({ error: 'challengeId and response are required.' });
    }

    try {
      const verified = await finishPasskeyAuthentication({
        challengeId: body.challengeId,
        response: body.response,
        purpose: 'login'
      });

      const session = createUserSession(
        verified.user.id,
        request.ip,
        String(request.headers['user-agent'] || ''),
        { mfaVerified: verified.userVerified, authMethod: 'passkey' }
      );
      setSessionCookie(reply, request, session.rawToken);

      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Passkey Login', ?)`).run(
        `aud-pk-login-${crypto.randomUUID()}`,
        verified.user.username,
        `Signed in via WebAuthn passkey '${verified.credentialName}' from ${request.ip}.`
      );

      return {
        success: true,
        user: verified.user,
        mfaVerified: verified.userVerified,
        authMethod: 'passkey'
      };
    } catch (err: any) {
      return reply.status(401).send({ error: err?.message || 'Passkey verification failed.' });
    }
  });

  // Authenticated: list current user's passkeys
  server.get('/api/auth/passkey/credentials', async (request, reply) => {
    if (!request.auth) return reply.status(401).send({ error: 'Authentication required.' });
    return {
      success: true,
      enabled: arePasskeysEnabled(),
      credentials: listUserPasskeys(request.auth.user.id)
    };
  });

  // Authenticated: begin registering a new passkey (Step-Up MFA required)
  server.post('/api/auth/passkey/register/options', async (request, reply) => {
    if (!request.auth || request.auth.isApiKey) {
      return reply.status(403).send({ error: 'Interactive user session required.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    try {
      const result = await beginPasskeyRegistration(request, request.auth.user);
      return { success: true, ...result };
    } catch (err: any) {
      return reply.status(400).send({ error: err?.message || 'Failed to prepare passkey registration.' });
    }
  });

  // Authenticated: finish registering a passkey (Step-Up MFA required)
  server.post('/api/auth/passkey/register/verify', async (request, reply) => {
    if (!request.auth || request.auth.isApiKey) {
      return reply.status(403).send({ error: 'Interactive user session required.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      challengeId?: string;
      response?: RegistrationResponseJSON;
      name?: string;
    };
    if (!body.challengeId || !body.response) {
      return reply.status(400).send({ error: 'challengeId and response are required.' });
    }
    try {
      const credential = await finishPasskeyRegistration({
        req: request,
        user: request.auth.user,
        challengeId: body.challengeId,
        response: body.response,
        name: body.name
      });
      return { success: true, credential };
    } catch (err: any) {
      return reply.status(400).send({ error: err?.message || 'Passkey registration failed.' });
    }
  });

  // Authenticated: rename a passkey
  server.patch('/api/auth/passkey/credentials/:id', async (request, reply) => {
    if (!request.auth || request.auth.isApiKey) {
      return reply.status(403).send({ error: 'Interactive user session required.' });
    }
    const params = request.params as { id: string };
    const body = (request.body || {}) as { name?: string };
    if (!body.name || !body.name.trim()) {
      return reply.status(400).send({ error: 'Passkey name is required.' });
    }
    const ok = renameUserPasskey(request.auth.user.id, params.id, body.name);
    if (!ok) return reply.status(404).send({ error: 'Passkey not found.' });
    return { success: true };
  });

  // Authenticated: delete a passkey (Step-Up MFA required)
  server.delete('/api/auth/passkey/credentials/:id', async (request, reply) => {
    if (!request.auth || request.auth.isApiKey) {
      return reply.status(403).send({ error: 'Interactive user session required.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const params = request.params as { id: string };
    const ok = deleteUserPasskey(request.auth.user.id, params.id);
    if (!ok) return reply.status(404).send({ error: 'Passkey not found.' });
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Passkey Removed', ?)`).run(
      `aud-pk-del-${crypto.randomUUID()}`,
      request.auth.user.username,
      `Removed passkey '${params.id}' from account.`
    );
    return { success: true };
  });

  // Authenticated: Step-Up MFA with Passkey
  server.post('/api/auth/passkey/step-up/options', async (request, reply) => {
    if (!request.auth || request.auth.isApiKey) {
      return reply.status(403).send({ error: 'Interactive user session required.' });
    }
    try {
      const result = await beginPasskeyAuthentication({
        req: request,
        purpose: 'stepup',
        userId: request.auth.user.id
      });
      return { success: true, ...result };
    } catch (err: any) {
      return reply.status(400).send({ error: err?.message || 'Unable to start passkey verification.' });
    }
  });

  server.post('/api/auth/passkey/step-up/verify', async (request, reply) => {
    if (!request.auth || request.auth.isApiKey) {
      return reply.status(403).send({ error: 'Interactive user session required.' });
    }
    const body = (request.body || {}) as { challengeId?: string; response?: AuthenticationResponseJSON };
    if (!body.challengeId || !body.response) {
      return reply.status(400).send({ error: 'challengeId and response are required.' });
    }
    try {
      const verified = await finishPasskeyAuthentication({
        challengeId: body.challengeId,
        response: body.response,
        purpose: 'stepup',
        expectedUserId: request.auth.user.id
      });
      const verifiedUntil = grantSessionStepUpMfa(request.auth.tokenHash);
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'MFA Step-Up Verified', ?)`).run(
        `aud-pk-step-${crypto.randomUUID()}`,
        request.auth.user.username,
        `Step-Up MFA verified using passkey '${verified.credentialName}'.`
      );
      return { success: true, mfaVerified: true, mfaVerifiedUntil: verifiedUntil };
    } catch (err: any) {
      return reply.status(401).send({ error: err?.message || 'Passkey step-up verification failed.' });
    }
  });
}
