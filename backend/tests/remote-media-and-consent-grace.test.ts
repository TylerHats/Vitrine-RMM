import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-remote-grace-'));
process.env.DATA_DIR = path.join(tmpRoot, 'data');
process.env.BRANDING_DIR = path.join(tmpRoot, 'branding');
fs.mkdirSync(process.env.DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.BRANDING_DIR, { recursive: true });
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-remote-grace-32b';
process.env.NODE_ENV = 'test';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let consentMod: typeof import('../src/services/consent/index.js');
let mediaMod: typeof import('../src/services/media/mediaHub.js');
let socketMod: typeof import('../src/services/agent/socketHub.js');

const tenantId = 't-grace-test';
const devId = 'dev-grace-01';
let techAHeaders: Record<string, string> = {};
let techBHeaders: Record<string, string> = {};
let techAId = '';
let techBId = '';

const sentAgentMessages: Array<{ deviceId: string; payload: Record<string, any> }> = [];
const mockAgentCaps = new Map<string, Set<string>>();
let origIsConnected: (deviceId: string) => boolean;

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  consentMod = await import('../src/services/consent/index.js');
  mediaMod = await import('../src/services/media/mediaHub.js');
  socketMod = await import('../src/services/agent/socketHub.js');
  const auditMod = await import('../src/services/audit/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      `INSERT INTO tenants (id, name, slug, contact_email, lifecycle_state)
       VALUES (?, 'Grace Test Corp', 'grace-test', 'ops@grace.test', 'active')`
    )
    .run(tenantId);

  dbMod.db
    .prepare(
      `INSERT INTO devices (
         id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
         device_role, logged_in_user, screen_locked, at_login_screen
       ) VALUES (?, 'node//grace-01', ?, 'WIN-GRACE-01', 'windows', 'online', 'active', 'Workstation', 'jane.doe', 0, 0)`
    )
    .run(devId, tenantId);

  dbMod.db
    .prepare(
      `INSERT INTO policies (
         id, name, tier, target_id, require_remote_consent, consent_timeout_sec,
         consent_timeout_action, consent_skip_when_locked, consent_skip_roles_json,
         auto_lock_on_disconnect, telemetry_interval_sec
       ) VALUES ('pol-grace-client', 'Grace Consent Policy', 'client', ?, 1, 60, 'deny', 1, '[]', 0, 30)`
    )
    .run(tenantId);

  const pwHash = await vault.hashPasswordScryptAsync('Str0ng!GracePass99');
  techAId = 'u-tech-a';
  techBId = 'u-tech-b';
  dbMod.db
    .prepare(
      `INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_enabled, role_manual)
       VALUES
         (?, 'techa', 'techa@grace.test', 'technician', ?, ?, 0, 1),
         (?, 'techb', 'techb@grace.test', 'technician', ?, ?, 0, 1)`
    )
    .run(techAId, tenantId, pwHash, techBId, tenantId, pwHash);

  const sessA = authMod.createUserSession(techAId, '127.0.0.1', 'test-agent', { mfaVerified: true });
  const sessB = authMod.createUserSession(techBId, '127.0.0.1', 'test-agent', { mfaVerified: true });
  techAHeaders = {
    cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(sessA.rawToken)}`,
    'x-vitrine-csrf': '1'
  };
  techBHeaders = {
    cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(sessB.rawToken)}`,
    'x-vitrine-csrf': '1'
  };

  origIsConnected = socketMod.agentSocketHub.isConnected.bind(socketMod.agentSocketHub);
  socketMod.agentSocketHub.isConnected = (id: string) => id === devId || origIsConnected(id);

  mediaMod.mediaHub.registerCommandSender((deviceId, payload) => {
    sentAgentMessages.push({ deviceId, payload });
    return true;
  });
  mediaMod.mediaHub.registerCapabilityChecker((deviceId, cap) => {
    return mockAgentCaps.get(deviceId)?.has(cap) ?? false;
  });

  app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();
});

test.after(async () => {
  await mediaMod?.mediaHub.shutdown();
  consentMod?.clearAllConsentReconnectGrace();
  if (origIsConnected) {
    socketMod.agentSocketHub.isConnected = origIsConnected;
  }
  await app?.close();
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. mediaHub passes key_tap through when supported and falls back to key_down+key_up for legacy agents', async () => {
  const capDev = 'dev-cap-modern';
  const legacyDev = 'dev-cap-legacy';
  mockAgentCaps.set(capDev, new Set(['key_tap']));
  mockAgentCaps.set(legacyDev, new Set(['autotype']));

  mediaMod.mediaHub.createMediaSession({
    sessionId: 'rs-modern',
    deviceId: capDev,
    mode: 'interactive',
    technician: 'techa',
    recordingEnabled: false
  });
  sentAgentMessages.length = 0;

  const modernOk = mediaMod.mediaHub.forwardViewerMessage('rs-modern', {
    type: 'media_input',
    event: 'key_tap',
    key: 'a',
    code: 'KeyA',
    keyCode: 65,
    ctrl: false,
    alt: false,
    shift: false,
    meta: false
  });
  assert.equal(modernOk, true);
  assert.equal(sentAgentMessages.length, 1);
  assert.equal(sentAgentMessages[0].payload.event, 'key_tap');
  assert.equal(sentAgentMessages[0].payload.key, 'a');

  mediaMod.mediaHub.createMediaSession({
    sessionId: 'rs-legacy',
    deviceId: legacyDev,
    mode: 'interactive',
    technician: 'techa',
    recordingEnabled: false
  });
  sentAgentMessages.length = 0;

  const legacyOk = mediaMod.mediaHub.forwardViewerMessage('rs-legacy', {
    type: 'media_input',
    event: 'key_tap',
    key: 'b',
    code: 'KeyB',
    keyCode: 66,
    ctrl: false,
    alt: false,
    shift: true,
    meta: false
  });
  assert.equal(legacyOk, true);
  assert.equal(sentAgentMessages.length, 2);
  assert.equal(sentAgentMessages[0].payload.event, 'key_down');
  assert.equal(sentAgentMessages[0].payload.key, 'b');
  assert.equal(sentAgentMessages[0].payload.code, 'KeyB');
  assert.equal(sentAgentMessages[0].payload.shift, true);
  assert.equal(sentAgentMessages[1].payload.event, 'key_up');
  assert.equal(sentAgentMessages[1].payload.key, 'b');
  assert.equal(sentAgentMessages[1].payload.code, 'KeyB');
  assert.equal(sentAgentMessages[1].payload.shift, true);

  await mediaMod.mediaHub.closeMediaSession('rs-modern', 'test cleanup');
  await mediaMod.mediaHub.closeMediaSession('rs-legacy', 'test cleanup');
});

test('2. Same-user consent grace persists across reconnect and 60s post-close, blocks other users, expires, revokes, and preserves single-use token replay check', async () => {
  consentMod.clearAllConsentReconnectGrace();

  // Without consent, Tech A is blocked
  const blockedInitial = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techAHeaders,
    payload: { mode: 'interactive' }
  });
  assert.equal(blockedInitial.statusCode, 403);
  assert.equal(blockedInitial.json().consentRequired, true);

  // Tech A requests consent and endpoint approves
  const reqResA = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-consent/request`,
    headers: techAHeaders,
    payload: { mode: 'interactive', reason: 'Initial support' }
  });
  assert.equal(reqResA.statusCode, 200);
  const reqIdA = reqResA.json().requestId as string;
  assert.ok(reqIdA);
  const approveRes = consentMod.recordAgentConsentResponse(devId, reqIdA, 'approved', 'jane.doe');
  assert.equal(approveRes.approved, true);

  // Tech A launches interactive session using the approved consent token
  const startA1 = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techAHeaders,
    payload: { mode: 'interactive', consentRequestId: reqIdA }
  });
  assert.equal(startA1.statusCode, 200);
  const sessIdA1 = startA1.json().sessionId as string;
  assert.ok(sessIdA1);

  // Direct replay of the consumed consentRequestId must STILL be rejected (single-use DB protection)
  const replayA = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techAHeaders,
    payload: { mode: 'interactive', consentRequestId: reqIdA }
  });
  assert.equal(replayA.statusCode, 403);

  // Active-session Reconnect: Tech A reconnects WITHOUT consentRequestId
  const reconnectA = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techAHeaders,
    payload: { mode: 'interactive' }
  });
  assert.equal(reconnectA.statusCode, 200);
  const sessIdA2 = reconnectA.json().sessionId as string;
  assert.ok(sessIdA2 && sessIdA2 !== sessIdA1);

  const graceAudit = dbMod.db
    .prepare("SELECT COUNT(*) as cnt FROM audit_logs WHERE device_id = ? AND action = 'Remote Consent Grace Reused' AND username = 'techa'")
    .get(devId) as { cnt: number };
  assert.ok(graceAudit.cnt >= 1);

  // Different user (Tech B) must NOT inherit Tech A's active-session consent
  const statusBActive = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/consent-status`,
    headers: techBHeaders
  });
  assert.equal(statusBActive.statusCode, 200);
  assert.equal(statusBActive.json().requireConsent, true);
  assert.equal(statusBActive.json().reconnectGraceActive, false);

  const blockedBActive = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techBHeaders,
    payload: { mode: 'interactive' }
  });
  assert.equal(blockedBActive.statusCode, 403);

  // Tech A closes session -> 60s post-close grace window starts strictly for Tech A
  const stopA2 = await app.inject({
    method: 'POST',
    url: `/api/remote-sessions/${sessIdA2}/stop`,
    headers: techAHeaders,
    payload: {}
  });
  assert.equal(stopA2.statusCode, 200);

  const statusAGrace = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/consent-status`,
    headers: techAHeaders
  });
  assert.equal(statusAGrace.statusCode, 200);
  assert.equal(statusAGrace.json().requireConsent, false);
  assert.equal(statusAGrace.json().skippedReason, 'reconnect_grace');
  assert.equal(statusAGrace.json().reconnectGraceActive, true);
  assert.ok(statusAGrace.json().reconnectGraceRemainingSec > 0 && statusAGrace.json().reconnectGraceRemainingSec <= 60);

  // Tech A requesting consent within 60s returns auto_skipped without prompting endpoint
  const reqAGrace = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-consent/request`,
    headers: techAHeaders,
    payload: { mode: 'interactive', reason: 'Post-refresh reconnect' }
  });
  assert.equal(reqAGrace.statusCode, 200);
  assert.equal(reqAGrace.json().required, false);
  assert.equal(reqAGrace.json().status, 'auto_skipped');
  assert.equal(reqAGrace.json().skippedReason, 'reconnect_grace');

  // Tech B is still blocked during Tech A's post-close grace window
  const statusBGrace = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/consent-status`,
    headers: techBHeaders
  });
  assert.equal(statusBGrace.statusCode, 200);
  assert.equal(statusBGrace.json().requireConsent, true);

  const blockedBGrace = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techBHeaders,
    payload: { mode: 'interactive' }
  });
  assert.equal(blockedBGrace.statusCode, 403);

  // Tech A opens session cleanly within 60s post-close grace
  const startA3 = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techAHeaders,
    payload: { mode: 'interactive' }
  });
  assert.equal(startA3.statusCode, 200);
  const sessIdA3 = startA3.json().sessionId as string;
  await mediaMod.mediaHub.closeMediaSession(sessIdA3, 'test close');

  // Verify grace expires strictly after 60s
  const techAKey = consentMod.buildConsentActorKey({ userId: techAId, username: 'techa' });
  const stillValid = consentMod.hasActiveConsentReconnectGrace({
    deviceId: devId,
    mode: 'screen',
    actorKey: techAKey,
    nowMs: Date.now() + 30_000
  });
  assert.equal(stillValid.valid, true);
  const expired = consentMod.hasActiveConsentReconnectGrace({
    deviceId: devId,
    mode: 'screen',
    actorKey: techAKey,
    nowMs: Date.now() + 61_000
  });
  assert.equal(expired.valid, false);

  // Tech A is blocked again after grace expires
  const blockedAfterExpiry = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: techAHeaders,
    payload: { mode: 'interactive' }
  });
  assert.equal(blockedAfterExpiry.statusCode, 403);

  // Explicit denial revokes active device grace
  consentMod.grantConsentReconnectGrace({
    deviceId: devId,
    mode: 'screen',
    actorKey: techAKey,
    actorUsername: 'techa',
    active: false,
    durationMs: 60_000
  });
  const denyReq = consentMod.createRemoteConsentRequest({
    deviceId: devId,
    requestedBy: 'techb',
    mode: 'screen',
    reason: 'Deny revocation check'
  });
  consentMod.recordAgentConsentResponse(devId, denyReq.requestId || '', 'denied', 'jane.doe');
  assert.equal(
    consentMod.hasActiveConsentReconnectGrace({ deviceId: devId, mode: 'screen', actorKey: techAKey }).valid,
    false
  );

  // Logout revokes Tech A's grace
  consentMod.grantConsentReconnectGrace({
    deviceId: devId,
    mode: 'screen',
    actorKey: techAKey,
    actorUsername: 'techa',
    active: false,
    durationMs: 60_000
  });
  const logoutRes = await app.inject({
    method: 'POST',
    url: '/api/auth/logout',
    headers: techAHeaders
  });
  assert.equal(logoutRes.statusCode, 200);
  assert.equal(
    consentMod.hasActiveConsentReconnectGrace({ deviceId: devId, mode: 'screen', actorKey: techAKey }).valid,
    false
  );
});
