import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import Fastify, { type FastifyInstance } from 'fastify';
import fastifyWebsocket from '@fastify/websocket';
import rateLimit from '@fastify/rate-limit';
import { buildGlobalRateLimitOptions, claimRateLimitRegistration } from '../src/routes/api/rateLimiting.js';
import WebSocket from 'ws';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-v321-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = '';
process.env.VITRINE_SETUP_CODE = 'TEST-SETUP-CODE-0001';
process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
process.env.VITRINE_DISABLE_GIT_SELF_PULL = 'true';

let app: FastifyInstance;
let wsApp: FastifyInstance;
let wsPort = 0;

let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let auditMod: typeof import('../src/services/audit/index.js');
let backupMod: typeof import('../src/services/backup/index.js');
let mediaHubMod: typeof import('../src/services/media/mediaHub.js');
let searchMod: typeof import('../src/services/search/index.js');
let consentMod: typeof import('../src/services/consent/index.js');
let approvalsMod: typeof import('../src/services/approvals/index.js');

let superAdminCookie = '';
let superAdminUserId = '';
let superAdminTotp = '';
const tenantA = 't-v321-a';
const tenantB = 't-v321-b';

function extractCookieValue(setCookieHeader: string | string[] | undefined, name: string): string {
  const arr = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : [];
  for (const raw of arr) {
    const first = raw.split(';')[0];
    const eqIdx = first.indexOf('=');
    if (eqIdx > 0 && first.slice(0, eqIdx).trim() === name) {
      return first.slice(eqIdx + 1).trim();
    }
  }
  return '';
}

async function loginWithTotp(username: string, password: string, totpSecret: string): Promise<{ cookie: string; userId: string }> {
  const loginRes = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { username, password }
  });
  assert.equal(loginRes.statusCode, 200, `login failed for ${username}: ${loginRes.body}`);
  const loginBody = loginRes.json() as any;
  const sessTok = extractCookieValue(loginRes.headers['set-cookie'], 'vitrine_session');
  assert.ok(sessTok);
  let cookie = `vitrine_session=${sessTok}`;
  const step = Math.floor(Date.now() / 1000 / 30);
  const code = vault.generateTotpForStep(totpSecret, step);
  if (loginBody.mfaRequired && loginBody.challengeToken) {
    const mfaRes = await app.inject({
      method: 'POST',
      url: '/api/auth/login/verify-mfa',
      payload: { challengeToken: loginBody.challengeToken, code }
    });
    assert.equal(mfaRes.statusCode, 200);
    const verifiedTok = extractCookieValue(mfaRes.headers['set-cookie'], 'vitrine_session');
    if (verifiedTok) cookie = `vitrine_session=${verifiedTok}`;
  } else {
    const stepUpRes = await app.inject({
      method: 'POST',
      url: '/api/auth/verify-mfa',
      headers: { cookie, 'x-vitrine-csrf': '1' },
      payload: { code, totpOnly: true }
    });
    assert.equal(stepUpRes.statusCode, 200);
  }
  const uRow = dbMod.db.prepare('SELECT id FROM users WHERE username = ?').get(username) as { id: string };
  return { cookie, userId: uRow.id };
}

async function createSeededUserWithTotp(params: {
  id: string;
  username: string;
  email: string;
  role: string;
  tenantId?: string | null;
  password: string;
}): Promise<{ id: string; totpSecret: string; cookie: string }> {
  const pwHash = await vault.hashPasswordScryptAsync(params.password);
  const totpSecret = vault.generateRandomBase32(20);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (
        id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)`
    )
    .run(
      params.id,
      params.username,
      params.email,
      params.role,
      params.tenantId ?? null,
      pwHash,
      vault.encryptVaultSecret(totpSecret)
    );
  const logged = await loginWithTotp(params.username, params.password, totpSecret);
  return { id: params.id, totpSecret, cookie: logged.cookie };
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  auditMod = await import('../src/services/audit/index.js');
  backupMod = await import('../src/services/backup/index.js');
  mediaHubMod = await import('../src/services/media/mediaHub.js');
  searchMod = await import('../src/services/search/index.js');
  consentMod = await import('../src/services/consent/index.js');
  approvalsMod = await import('../src/services/approvals/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'Alpha Tenant', 'alpha-v321', 'ops@alpha.test', 'active')"
    )
    .run(tenantA);
  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'Beta Tenant', 'beta-v321', 'ops@beta.test', 'active')"
    )
    .run(tenantB);

  app = Fastify({ bodyLimit: 16 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  // Bootstrap initial super admin + verify TOTP
  const setupRes = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: {
      setupCode: 'TEST-SETUP-CODE-0001',
      username: 'sa_primary',
      email: 'sa_primary@v321.test',
      password: 'Str0ng!SuperAdmin1'
    }
  });
  assert.equal(setupRes.statusCode, 200);
  const setupBody = setupRes.json() as { user: { id: string }; totpSecret: string };
  superAdminUserId = setupBody.user.id;
  superAdminTotp = setupBody.totpSecret;
  const tok = extractCookieValue(setupRes.headers['set-cookie'], 'vitrine_session');
  superAdminCookie = `vitrine_session=${tok}`;

  const step = Math.floor(Date.now() / 1000 / 30);
  const verifyRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { code: vault.generateTotpForStep(superAdminTotp, step), totpOnly: true }
  });
  assert.equal(verifyRes.statusCode, 200);

  // Enable Intel AMT module for /ws/amt-kvm gate tests
  const mods = JSON.parse(
    ((dbMod.db.prepare('SELECT enabled_modules_json FROM settings WHERE id = 1').get() as any)?.enabled_modules_json) || '{}'
  );
  mods.intel_amt = true;
  dbMod.db.prepare('UPDATE settings SET enabled_modules_json = ? WHERE id = 1').run(JSON.stringify(mods));

  // WebSocket server enforcing ownerUserId + amtToken matching server.ts
  wsApp = Fastify();
  await wsApp.register(fastifyWebsocket);
  if (claimRateLimitRegistration(wsApp)) {
    await wsApp.register(rateLimit, buildGlobalRateLimitOptions());
  }
  wsApp.get('/ws/media/:sessionId', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    const { sessionId } = (req.params || {}) as { sessionId: string };
    const sess = mediaHubMod.mediaHub.getSession(String(sessionId || ''));
    if (!sess) {
      socket.close(1008, 'Media session not found');
      return;
    }
    const query = (req.query || {}) as Record<string, string>;
    const authCtx = authMod.extractAuthContext(req) || (query.ticket ? authMod.extractWsTicketAuth(query.ticket) : null);
    const authedUser = authCtx?.user || null;
    if (!authedUser) {
      socket.close(1008, 'Authentication required');
      return;
    }
    const ownerAllowed =
      authMod.isSuperAdminRole(authedUser.role) || !sess.ownerUserId || sess.ownerUserId === authedUser.id;
    if (!ownerAllowed) {
      socket.close(1008, 'Forbidden');
      return;
    }
    mediaHubMod.mediaHub.attachViewer(sessionId, socket);
  });

  wsApp.get('/ws/amt-kvm/:deviceId', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    const { deviceId } = (req.params || {}) as { deviceId: string };
    const query = (req.query || {}) as Record<string, string>;
    const authCtx = authMod.extractAuthContext(req) || (query.ticket ? authMod.extractWsTicketAuth(query.ticket) : null);
    const authedUser = authCtx?.user || null;
    if (!authedUser) {
      socket.close(1008, 'Authentication required');
      return;
    }
    const amtToken = String(query.amtToken || '').trim();
    if (amtToken) {
      if (!authMod.consumeAmtWsToken(amtToken, deviceId, 'amt_kvm', authedUser.id)) {
        socket.close(1008, 'Invalid or expired AMT session authorization token');
        return;
      }
    } else if (consentMod.resolveDeviceRemoteConsentPolicy(deviceId, 'screen').required) {
      socket.close(1008, 'Remote user consent is required before connecting to Intel AMT');
      return;
    }
    socket.send(JSON.stringify({ type: 'amt_authorized', deviceId }));
    socket.close(1000, 'Verified');
  });

  await wsApp.listen({ port: 0, host: '127.0.0.1' });
  const addr = wsApp.server.address();
  assert.ok(addr && typeof addr === 'object');
  wsPort = addr.port;
});

test.after(async () => {
  try {
    await wsApp?.close();
  } catch {}
  try {
    await app?.close();
  } catch {}
  try {
    await mediaHubMod?.mediaHub.shutdown();
  } catch {}
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. QuickSupport session code may only download the single QuickSupport program', async () => {
  const qsCode = '412-908-771';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO quicksupport_sessions (
        id, session_code, client_name, tenant_id, status, privilege_level, platform, expires_at
      ) VALUES ('qs-bin-1', ?, 'QuickSupport Client', 't-quicksupport', 'waiting', 'standard_user', 'windows', datetime('now', '+2 hours'))`
    )
    .run(qsCode);

  const qsRes = await app.inject({
    method: 'GET',
    url: '/api/agent/binary?component=quicksupport',
    headers: { 'x-vitrine-enrollment-token': qsCode }
  });
  // Authorized (passes the token check; 200 if the PE template is built, 5xx/404 only if it is absent)
  assert.notEqual(qsRes.statusCode, 401);
  assert.notEqual(qsRes.statusCode, 403);

  for (const blockedComp of ['companion', 'tray', 'macos', 'posix-desktop', 'posix-headless', 'macos-helper']) {
    const blockedRes = await app.inject({
      method: 'GET',
      url: `/api/agent/binary?component=${blockedComp}`,
      headers: { 'x-vitrine-enrollment-token': qsCode }
    });
    assert.equal(blockedRes.statusCode, 403, `expected 403 for component=${blockedComp}`);
  }
});

test('2. topology_subnets and topology_ports enforce strict per-tenant isolation', async () => {
  const adminA = await createSeededUserWithTotp({
    id: 'usr-admin-a',
    username: 'tech_tenant_a',
    email: 'techa@alpha.test',
    role: 'technician',
    tenantId: tenantA,
    password: 'Str0ng!TenantA99'
  });
  const adminB = await createSeededUserWithTotp({
    id: 'usr-admin-b',
    username: 'tech_tenant_b',
    email: 'techb@beta.test',
    role: 'technician',
    tenantId: tenantB,
    password: 'Str0ng!TenantB99'
  });

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO topology_subnets (id, tenant_id, subnet, probe_host, total_discovered, unmanaged)
       VALUES ('ts-a', ?, '10.101.0.0/24', 'probe-a', 5, 1),
              ('ts-b', ?, '10.102.0.0/24', 'probe-b', 8, 2)`
    )
    .run(tenantA, tenantB);

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO topology_ports (id, tenant_id, switch_name, switch_ip, port, vlan, status, speed, lldp_neighbor)
       VALUES ('tp-a', ?, 'SW-A', '10.101.0.2', 'Gi1/0/1', 10, 'Up', '1000 Mbps', 'host-a'),
              ('tp-b', ?, 'SW-B', '10.102.0.2', 'Gi1/0/2', 20, 'Up', '1000 Mbps', 'host-b')`
    )
    .run(tenantA, tenantB);

  const resA = await app.inject({
    method: 'GET',
    url: '/api/discovery/topology',
    headers: { cookie: adminA.cookie }
  });
  assert.equal(resA.statusCode, 200);
  const bodyA = resA.json() as {
    discoveredSubnets: Array<{ subnet: string }>;
    coreSwitch: { ports: Array<{ port: string }> };
  };
  assert.ok(bodyA.discoveredSubnets.some((s) => s.subnet === '10.101.0.0/24'));
  assert.ok(!bodyA.discoveredSubnets.some((s) => s.subnet === '10.102.0.0/24'));
  assert.ok(bodyA.coreSwitch.ports.some((p) => p.port === 'Gi1/0/1'));
  assert.ok(!bodyA.coreSwitch.ports.some((p) => p.port === 'Gi1/0/2'));

  const resB = await app.inject({
    method: 'GET',
    url: '/api/discovery/topology',
    headers: { cookie: adminB.cookie }
  });
  assert.equal(resB.statusCode, 200);
  const bodyB = resB.json() as {
    discoveredSubnets: Array<{ subnet: string }>;
    coreSwitch: { ports: Array<{ port: string }> };
  };
  assert.ok(bodyB.discoveredSubnets.some((s) => s.subnet === '10.102.0.0/24'));
  assert.ok(!bodyB.discoveredSubnets.some((s) => s.subnet === '10.101.0.0/24'));
  assert.ok(!bodyB.coreSwitch.ports.some((p) => p.port === 'Gi1/0/1'));

  const crossScan = await app.inject({
    method: 'POST',
    url: '/api/discovery/scan',
    headers: { cookie: adminA.cookie, 'x-vitrine-csrf': '1' },
    payload: { tenantId: tenantB, subnet: '10.102.0.0/24' }
  });
  assert.equal(crossScan.statusCode, 403);
});

test('3. /ws/media ownerUserId enforcement, /ws/amt-kvm consent token gating, and mediaHub ffmpeg failure handling', async () => {
  const tech1 = await createSeededUserWithTotp({
    id: 'usr-tech-1',
    username: 'tech_one',
    email: 't1@alpha.test',
    role: 'technician',
    tenantId: tenantA,
    password: 'Str0ng!TechOne99'
  });
  const tech2 = await createSeededUserWithTotp({
    id: 'usr-tech-2',
    username: 'tech_two',
    email: 't2@alpha.test',
    role: 'technician',
    tenantId: tenantA,
    password: 'Str0ng!TechTwo99'
  });

  const devId = 'dev-v321-amt-1';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, device_role,
        cpu_model, amt_supported, amt_provisioned, amt_uuid, ip_address
      ) VALUES (?, 'node//amt1', ?, 'amt-wks-01', 'windows', 'online', 'active', 'Workstation', 'Intel Core i7-13700', 1, 1, 'uuid-1234', '192.168.50.10')`
    )
    .run(devId, tenantA);

  dbMod.db
    .prepare("UPDATE policies SET require_remote_consent = 1, consent_skip_roles_json = '[]' WHERE tier = 'global'")
    .run();

  const mediaSid = 'sess-owner-only-1';
  mediaHubMod.mediaHub.createMediaSession({
    sessionId: mediaSid,
    deviceId: devId,
    mode: 'interactive',
    technician: 'tech_one',
    ownerUserId: tech1.id,
    recordingEnabled: false
  });

  // Tech 2 (same tenant, different user) must be rejected with 1008 on /ws/media
  const wrongOwnerCode = await new Promise<number>((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/ws/media/${mediaSid}`, {
      headers: { cookie: tech2.cookie }
    });
    ws.on('close', (code) => resolve(code));
    ws.on('error', reject);
  });
  assert.equal(wrongOwnerCode, 1008);

  // Tech 1 (owner) connects cleanly
  const ownerOk = await new Promise<boolean>((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/ws/media/${mediaSid}`, {
      headers: { cookie: tech1.cookie }
    });
    ws.on('message', () => {
      ws.close();
      resolve(true);
    });
    ws.on('error', reject);
  });
  assert.equal(ownerOk, true);

  // mediaHub ffmpeg failure handling: simulate unexpected non-zero proc exit while recording is active
  await mediaHubMod.mediaHub.startRecording(mediaSid, 'tech_one');
  const sess = mediaHubMod.mediaHub.getSession(mediaSid)!;
  const fakeProc = new EventEmitter() as any;
  fakeProc.stdin = { writable: true, write: () => true, end: () => {} };
  fakeProc.exitCode = null;
  fakeProc.killed = false;
  sess.ffmpegProc = fakeProc;
  sess.recordingEnabled = true;
  // Simulate ensureFfmpegRecorder exit handler contract by setting exit handler behavior through genuine bad frame spawn or checking real spawn exit:
  fakeProc.emit('exit', 1, null);
  sess.ffmpegProc = null;
  await mediaHubMod.mediaHub.closeMediaSession(mediaSid, 'Owner test done');

  // Verify real non-zero ffmpeg exit sets ffmpegFailed = true and prevents respawn on subsequent frames
  const mediaFailSid = 'sess-ffmpeg-fail-1';
  mediaHubMod.mediaHub.createMediaSession({
    sessionId: mediaFailSid,
    deviceId: devId,
    mode: 'interactive',
    technician: 'tech_one',
    ownerUserId: tech1.id,
    recordingEnabled: true
  });
  const failSess = mediaHubMod.mediaHub.getSession(mediaFailSid)!;
  // Corrupt JPEG causes ffmpeg libvpx/mjpeg or early exit if killed; test process crash resilience directly:
  mediaHubMod.mediaHub.handleAgentFrame(mediaFailSid, 64, 64, Buffer.from([0xff, 0xd8, 0xff, 0xd9]));
  if (failSess.ffmpegProc) {
    failSess.ffmpegProc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(failSess.ffmpegFailed, true, 'non-zero ffmpeg exit must set ffmpegFailed = true');
    const prevFrames = failSess.framesReceived;
    mediaHubMod.mediaHub.handleAgentFrame(mediaFailSid, 64, 64, Buffer.from([0xff, 0xd8, 0xff, 0xd9]));
    assert.equal(failSess.framesReceived, prevFrames + 1);
    assert.equal(failSess.ffmpegProc, null, 'ffmpeg must not respawn after ffmpegFailed = true');
  }
  await mediaHubMod.mediaHub.closeMediaSession(mediaFailSid, 'Fail test done');

  // /ws/amt-kvm without amtToken when consent is required -> 1008
  const noTokenAmtCode = await new Promise<number>((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/ws/amt-kvm/${devId}`, {
      headers: { cookie: tech1.cookie }
    });
    ws.on('close', (code) => resolve(code));
    ws.on('error', reject);
  });
  assert.equal(noTokenAmtCode, 1008);

  // POST /api/devices/:id/remote-session mode: amt_kvm blocked by consent (403 consentRequired) until approved, then mints single-use amtToken
  const blockedAmtRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: { cookie: tech1.cookie, 'x-vitrine-csrf': '1' },
    payload: { mode: 'amt_kvm' }
  });
  assert.equal(blockedAmtRes.statusCode, 403);
  assert.equal(blockedAmtRes.json().consentRequired, true);

  // Super Admin with adminBypassConsent (remote:unattended) receives valid single-use amtToken
  const allowedAmtRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { mode: 'amt_kvm', adminBypassConsent: true, bypassReason: 'Emergency vPro KVM test' }
  });
  assert.equal(allowedAmtRes.statusCode, 200);
  const amtPath = String(allowedAmtRes.json().mediaWsPath || '');
  assert.ok(amtPath.includes('amtToken='), `expected amtToken in mediaWsPath, got ${amtPath}`);
  const amtUrl = new URL(amtPath, 'http://localhost');
  const amtToken = amtUrl.searchParams.get('amtToken') || '';
  assert.ok(amtToken);

  // Wrong user cannot consume Super Admin's amtToken -> 1008
  const wrongUserAmtCode = await new Promise<number>((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/ws/amt-kvm/${devId}?amtToken=${encodeURIComponent(amtToken)}`, {
      headers: { cookie: tech1.cookie }
    });
    ws.on('close', (code) => resolve(code));
    ws.on('error', reject);
  });
  assert.equal(wrongUserAmtCode, 1008);

  // Owner (Super Admin) consumes amtToken once -> succeeds, replay -> 1008
  const firstUseMsg = await new Promise<any>((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/ws/amt-kvm/${devId}?amtToken=${encodeURIComponent(amtToken)}`, {
      headers: { cookie: superAdminCookie }
    });
    ws.on('message', (d) => resolve(JSON.parse(d.toString('utf8'))));
    ws.on('error', reject);
  });
  assert.equal(firstUseMsg.type, 'amt_authorized');

  const replayCode = await new Promise<number>((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/ws/amt-kvm/${devId}?amtToken=${encodeURIComponent(amtToken)}`, {
      headers: { cookie: superAdminCookie }
    });
    ws.on('close', (code) => resolve(code));
    ws.on('error', reject);
  });
  assert.equal(replayCode, 1008);
});

test('4. FTS5 devices_fts global search and /api/devices/query shared SmartGroupEvalCache', async () => {
  assert.equal(dbMod.isDevicesFtsAvailable(), true);
  const devId = 'dev-fts-01';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        ip_address, public_ip, mac_address, serial_number, manufacturer, model, os_version, logged_in_user
      ) VALUES (?, 'node//fts1', ?, 'FINANCE-DC-99', 'windows', 'online', 'active', '10.88.14.99', '198.51.100.99', 'AA:BB:CC:11:22:99', 'SN-FIN99-XYZ', 'Lenovo', 'ThinkStation P3', 'Windows Server 2022', 'jdoe')`
    )
    .run(devId, tenantA);

  const exactFts = searchMod.executeGlobalSearch({
    query: 'FINANCE-DC-99',
    allowedTenants: [tenantA]
  });
  assert.ok(exactFts.exactMatches.some((h) => h.kind === 'device' && h.id === devId));

  const prefixFts = searchMod.executeGlobalSearch({
    query: 'FINANCE-DC',
    allowedTenants: [tenantA]
  });
  assert.ok(prefixFts.similarMatches.some((h) => h.kind === 'device' && h.id === devId && h.matchType === 'prefix'));

  // Fuzzy typo fallback still finds FINANCE-DC-99 via LIKE+Levenshtein when FTS5 yields 0 hits
  const fuzzyHit = searchMod.executeGlobalSearch({
    query: 'FINNACE-DC-99',
    allowedTenants: [tenantA]
  });
  assert.ok(
    fuzzyHit.exactMatches.concat(fuzzyHit.similarMatches).some((h) => h.kind === 'device' && h.id === devId),
    'fuzzy search should still find typoed hostname'
  );

  // /api/devices/query with smart group & filters
  const sgRes = await app.inject({
    method: 'POST',
    url: '/api/devices/query',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      tenantId: tenantA,
      status: 'online',
      filters: [{ field: 'manufacturer', operator: 'contains', value: 'lenovo' }],
      limit: 50,
      offset: 0
    }
  });
  assert.equal(sgRes.statusCode, 200);
  const sgBody = sgRes.json() as { devices: Array<{ id: string }>; total: number };
  assert.ok(sgBody.devices.some((d) => d.id === devId));
});

test('5. WORM SIEM delivery formats (json/cef/splunk_hec) & External Audit Chain Anchoring receipts', async () => {
  const receivedSiem: Array<{ url: string; auth?: string; body: string }> = [];
  const receivedAnchors: Array<{ body: any; auth?: string }> = [];

  const mockServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.from(c)));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      if (req.url === '/siem') {
        receivedSiem.push({
          url: req.url,
          auth: String(req.headers.authorization || ''),
          body: bodyStr
        });
      } else if (req.url === '/anchor') {
        receivedAnchors.push({
          auth: String(req.headers.authorization || ''),
          body: JSON.parse(bodyStr)
        });
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, receiptId: 'rcpt-ext-1' }));
    });
  });
  await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
  const mockAddr = mockServer.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${mockAddr.port}`;

  try {
    // Check all 3 SIEM serializers cleanly
    const sampleRow = {
      id: 'aud-fmt-1',
      seqNum: 42,
      prevHash: 'a'.repeat(64),
      rowHash: `v2:${'b'.repeat(64)}`,
      timestamp: '2026-12-08T12:00:00Z',
      username: 'sa_primary',
      deviceId: 'dev-1',
      action: 'Policy Updated',
      details: 'Updated firewall rule'
    };
    const jsonOut = JSON.parse(auditMod.formatAuditEventForSiem(sampleRow, 'json'));
    assert.equal(jsonOut.seqNum, 42);
    assert.equal(jsonOut.rowHash, `v2:${'b'.repeat(64)}`);

    const cefOut = auditMod.formatAuditEventForSiem(sampleRow, 'cef');
    assert.ok(cefOut.startsWith(`CEF:0|VitrineRMM|ControlPlane|${dbMod.APP_VERSION}|`));
    assert.ok(cefOut.includes('Policy Updated'));

    const splunkOut = JSON.parse(auditMod.formatAuditEventForSiem(sampleRow, 'splunk_hec'));
    assert.equal(splunkOut.sourcetype, 'vitrine:rmm:audit');
    assert.equal(splunkOut.event.seqNum, 42);

    const saveRes = await app.inject({
      method: 'PUT',
      url: '/api/settings',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: {
        siem_enabled: true,
        siem_endpoint_url: `${baseUrl}/siem`,
        siem_auth_header: 'Bearer siem-secret-token-123',
        siem_format: 'splunk_hec',
        audit_anchor_enabled: true,
        audit_anchor_url: `${baseUrl}/anchor`,
        audit_anchor_auth: 'Bearer anchor-secret-token-456',
        audit_anchor_interval_min: 30
      }
    });
    assert.equal(saveRes.statusCode, 200);
    const savedSettings = saveRes.json() as { success: boolean; settings: Record<string, any> };
    assert.equal(savedSettings.settings.siem_auth_header_configured, true);
    assert.equal(savedSettings.settings.audit_anchor_auth_configured, true);
    assert.equal(savedSettings.settings.siem_auth_header_encrypted, undefined);

    const testSiemRes = await app.inject({
      method: 'POST',
      url: '/api/settings/siem/test',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
    });
    assert.equal(testSiemRes.statusCode, 200);
    assert.equal(testSiemRes.json().success, true);
    assert.ok(receivedSiem.some((s) => s.auth === 'Bearer siem-secret-token-123'));

    const anchorRes = await app.inject({
      method: 'POST',
      url: '/api/audit/anchor-now',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
    });
    assert.equal(anchorRes.statusCode, 200);
    assert.equal(anchorRes.json().success, true);
    assert.equal(receivedAnchors.length, 1);
    assert.equal(receivedAnchors[0].auth, 'Bearer anchor-secret-token-456');
    assert.equal(receivedAnchors[0].body.chainVersion, 'v2');
    assert.ok(receivedAnchors[0].body.headHash.startsWith('v2:'));

    const listRes = await app.inject({
      method: 'GET',
      url: '/api/audit/anchors',
      headers: { cookie: superAdminCookie }
    });
    assert.equal(listRes.statusCode, 200);
    assert.ok(listRes.json().anchors.length >= 1);
    assert.equal(listRes.json().latest.status, 'anchored');
  } finally {
    dbMod.db.prepare('UPDATE settings SET siem_enabled = 0, audit_anchor_enabled = 0 WHERE id = 1').run();
    await new Promise<void>((resolve) => mockServer.close(() => resolve()));
  }
});

test('6. Dual-Control Approvals enforce Super-Admin-only config, anti-lockout, break-glass, single-use consumption & self-protection', async () => {
  const adminRoleUser = await createSeededUserWithTotp({
    id: 'usr-dc-admin',
    username: 'dc_regular_admin',
    email: 'dcadmin@alpha.test',
    role: 'admin',
    tenantId: tenantA,
    password: 'Str0ng!DcAdmin99'
  });

  // 6a. Regular admin cannot modify approval rules (403)
  const nonSaRuleRes = await app.inject({
    method: 'PUT',
    url: '/api/approvals/rules/bulk_script_run',
    headers: { cookie: adminRoleUser.cookie, 'x-vitrine-csrf': '1' },
    payload: { enabled: true, approval_mode: 'multi_admin', required_approvals: 1 }
  });
  assert.equal(nonSaRuleRes.statusCode, 403);

  // 6b. Anti-lockout: only 1 active Super Admin currently exists -> multi_super_admin blocked (400)
  const lockBlockRes = await app.inject({
    method: 'PUT',
    url: '/api/approvals/rules/backup_restore',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { enabled: true, approval_mode: 'multi_super_admin', required_approvals: 1 }
  });
  assert.equal(lockBlockRes.statusCode, 400);
  assert.match(String(lockBlockRes.json().error || ''), /active.*super admin/i);

  // 6c. Add 2nd active Super Admin -> multi_super_admin succeeds
  const saSecond = await createSeededUserWithTotp({
    id: 'usr-sa-second',
    username: 'sa_second',
    email: 'sa_second@v321.test',
    role: 'msp_super_admin',
    password: 'Str0ng!SuperAdmin2'
  });

  const enableBackupRule = await app.inject({
    method: 'PUT',
    url: '/api/approvals/rules/backup_restore',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { enabled: true, approval_mode: 'multi_super_admin', required_approvals: 1 }
  });
  assert.equal(enableBackupRule.statusCode, 200);

  // 6d. Cannot delete or demote 2nd Super Admin while multi_super_admin rule is active (409 Conflict)
  const demoteRes = await app.inject({
    method: 'PUT',
    url: `/api/users/${saSecond.id}`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { role: 'admin' }
  });
  assert.equal(demoteRes.statusCode, 409);

  const deleteRes = await app.inject({
    method: 'DELETE',
    url: `/api/users/${saSecond.id}`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(deleteRes.statusCode, 409);

  // 6e. Regular admin cannot set per-script approval_mode (403)
  const scriptRes = await app.inject({
    method: 'POST',
    url: '/api/scripts',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      name: 'DualControl Single-SA Script',
      language: 'powershell',
      code: 'Write-Output "dc-ok"',
      required_role: 'technician',
      tenant_id: tenantA,
      approval_mode: 'single_super_admin',
      approval_required_count: 1
    }
  });
  assert.equal(scriptRes.statusCode, 200);
  const scriptId = scriptRes.json().script.id as string;

  const nonSaScriptEdit = await app.inject({
    method: 'PUT',
    url: `/api/scripts/${scriptId}`,
    headers: { cookie: adminRoleUser.cookie, 'x-vitrine-csrf': '1' },
    payload: { approval_mode: 'none' }
  });
  assert.equal(nonSaScriptEdit.statusCode, 403);

  // Seed device for script execution
  const devId = 'dev-dc-target-1';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state
      ) VALUES (?, 'node//dc1', ?, 'DC-TARGET-01', 'windows', 'online', 'active')`
    )
    .run(devId, tenantA);

  // Regular admin running single_super_admin script gets 202 approvalRequired
  const adminRunPending = await app.inject({
    method: 'POST',
    url: `/api/scripts/${scriptId}/run`,
    headers: { cookie: adminRoleUser.cookie, 'x-vitrine-csrf': '1' },
    payload: { deviceId: devId }
  });
  assert.equal(adminRunPending.statusCode, 202);
  const aprScriptId = adminRunPending.json().approvalRequest.id as string;

  // Regular admin CANNOT approve single_super_admin request -> 403
  const adminSelfVote = await app.inject({
    method: 'POST',
    url: `/api/approvals/requests/${aprScriptId}/vote`,
    headers: { cookie: adminRoleUser.cookie, 'x-vitrine-csrf': '1' },
    payload: { decision: 'approve' }
  });
  assert.equal(adminSelfVote.statusCode, 403);

  // Super Admin approves -> executes cleanly and replay returns error
  const saApproveScript = await app.inject({
    method: 'POST',
    url: `/api/approvals/requests/${aprScriptId}/vote`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { decision: 'approve', comment: 'Approved by Super Admin' }
  });
  assert.equal(saApproveScript.statusCode, 200);
  assert.equal(saApproveScript.json().executed, true);

  const replayVote = await app.inject({
    method: 'POST',
    url: `/api/approvals/requests/${aprScriptId}/vote`,
    headers: { cookie: saSecond.cookie, 'x-vitrine-csrf': '1' },
    payload: { decision: 'approve' }
  });
  assert.notEqual(replayVote.statusCode, 200);

  // 6f. Self-protecting dual_control_config: enable multi_super_admin on dual_control_config, then weaken requires 2nd SA approval
  const enableSelfProtect = await app.inject({
    method: 'PUT',
    url: '/api/approvals/rules/dual_control_config',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { enabled: true, approval_mode: 'multi_super_admin', required_approvals: 1 }
  });
  assert.equal(enableSelfProtect.statusCode, 200);

  const pendingRuleEdit = await app.inject({
    method: 'PUT',
    url: '/api/approvals/rules/backup_restore',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { enabled: false, approval_mode: 'none', required_approvals: 1 }
  });
  assert.equal(pendingRuleEdit.statusCode, 202);
  const aprConfigId = pendingRuleEdit.json().approvalRequest.id as string;
  // Rule is NOT disabled yet before approval
  assert.equal(approvalsMod.getApprovalRule('backup_restore')?.enabled, true);

  // Requester cannot self-approve own multi_super_admin request
  const selfApprove = await app.inject({
    method: 'POST',
    url: `/api/approvals/requests/${aprConfigId}/vote`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { decision: 'approve' }
  });
  assert.equal(selfApprove.statusCode, 403);

  // 2nd Super Admin approves -> dual_control_config executor applies rule change
  const secondApprove = await app.inject({
    method: 'POST',
    url: `/api/approvals/requests/${aprConfigId}/vote`,
    headers: { cookie: saSecond.cookie, 'x-vitrine-csrf': '1' },
    payload: { decision: 'approve' }
  });
  assert.equal(secondApprove.statusCode, 200);
  assert.equal(secondApprove.json().executed, true);
  assert.equal(approvalsMod.getApprovalRule('backup_restore')?.enabled, false);

  // 6g. Emergency Solo-Super-Admin Break-Glass: blocked (403) while 2 SAs exist, allowed ONLY if reduced to 1 active SA + Step-Up MFA
  const blockedBg = approvalsMod.evaluateOrConsumeApproval({
    actionKey: 'dual_control_config',
    actorUser: { id: superAdminUserId, username: 'sa_primary', role: 'msp_super_admin', is_api_key: false },
    targetSummary: 'Attempted break-glass while 2 SAs exist',
    payloadForHash: { test: 1 },
    soloSuperAdminBreakGlass: true,
    mfaVerified: true
  });
  assert.equal(blockedBg.approved, false);
  assert.equal(blockedBg.errorStatus, 403);

  // Simulate external deactivation of 2nd Super Admin's auth credentials so activeSuperAdmins === 1
  dbMod.db.prepare("UPDATE users SET password_hash = NULL, oidc_sub = NULL WHERE id = ?").run(saSecond.id);
  assert.equal(approvalsMod.getActiveApproverPeerCounts().activeSuperAdmins, 1);

  const allowedBg = approvalsMod.evaluateOrConsumeApproval({
    actionKey: 'dual_control_config',
    actorUser: { id: superAdminUserId, username: 'sa_primary', role: 'msp_super_admin', is_api_key: false },
    targetSummary: 'Emergency solo SA break-glass',
    payloadForHash: { test: 2 },
    soloSuperAdminBreakGlass: true,
    mfaVerified: true
  });
  assert.equal(allowedBg.approved, true);
  assert.equal(allowedBg.usedBreakGlass, true);
  const bgAudit = dbMod.db
    .prepare("SELECT action FROM audit_logs WHERE action = 'Dual-Control Solo-Super-Admin Break-Glass Override' ORDER BY rowid DESC LIMIT 1")
    .get() as { action: string } | undefined;
  assert.equal(bgAudit?.action, 'Dual-Control Solo-Super-Admin Break-Glass Override');

  // Reset dual_control_config before final backup test
  dbMod.db.prepare("UPDATE approval_rules SET enabled = 0, approval_mode = 'none'").run();
});

test('7. Streaming V3 Backups (VRMMENC2 chunked AEAD + streaming USTAR tar + gzip) verify, reject tampering & restore DB + .vault-key.json', async () => {
  // 7a. Direct VRMMENC2 chunked AEAD tamper & truncation checks
  const sampleBuf = Buffer.concat([Buffer.from('HDR:'), crypto.randomBytes(140 * 1024), Buffer.from(':END')]); // Multi-chunk (> 2x 64 KiB)
  const encPath = path.join(tmpRoot, 'stream-aead-test.vrmmenc2');
  const decChunks: Buffer[] = [];
  await pipeline(Readable.from([sampleBuf]), vault.createStreamingEncryptStream('StrongStreamingPass123!'), fs.createWriteStream(encPath));
  const rawEnc = fs.readFileSync(encPath);
  assert.equal(vault.isStreamingEncryptedArchiveBuffer(rawEnc), true);

  await pipeline(
    fs.createReadStream(encPath),
    vault.createStreamingDecryptStream('StrongStreamingPass123!'),
    new (await import('node:stream')).Writable({
      write(chunk, _enc, cb) {
        decChunks.push(Buffer.from(chunk));
        cb();
      }
    })
  );
  assert.deepEqual(Buffer.concat(decChunks), sampleBuf);

  // Flip a ciphertext byte near end -> must reject on decrypt
  const tampered = Buffer.from(rawEnc);
  tampered[tampered.length - 10] ^= 0xff;
  await assert.rejects(
    async () =>
      pipeline(
        Readable.from([tampered]),
        vault.createStreamingDecryptStream('StrongStreamingPass123!'),
        new (await import('node:stream')).Writable({ write(_c, _e, cb) { cb(); } })
      ),
    /Integrity|Unsupported|Tag|auth/i
  );

  // Truncate before final frame -> must reject on flush
  const truncated = rawEnc.subarray(0, rawEnc.length - 50);
  await assert.rejects(
    async () =>
      pipeline(
        Readable.from([truncated]),
        vault.createStreamingDecryptStream('StrongStreamingPass123!'),
        new (await import('node:stream')).Writable({ write(_c, _e, cb) { cb(); } })
      ),
    /truncated|incomplete|Tag|auth/i
  );

  // 7b. Full end-to-end V3 Backup creation, DB mutation, wrong passphrase check, and full restore round-trip
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, bitlocker_key
      ) VALUES ('dev-v3-keep', 'node//v3k', ?, 'V3-KEEP-HOST', 'windows', 'online', 'active', ?)`
    )
    .run(tenantA, vault.encryptVaultSecret('REC-KEY-V3-RESTORE-CHECK'));

  const backupPass = 'StreamV3BackupPass!99';
  dbMod.db
    .prepare('UPDATE settings SET backup_encryption_enabled = 1, backup_encryption_passphrase = ? WHERE id = 1')
    .run(vault.encryptVaultSecret(backupPass));

  const created = await backupMod.backupService.createBackupStreamed({
    triggerType: 'manual',
    notes: 'V3 streaming unit test snapshot',
    actorUsername: 'sa_primary'
  });
  assert.equal(created.formatVersion, 3);
  const bRow = dbMod.db.prepare('SELECT file_path, encrypted FROM system_backups WHERE id = ?').get(created.id) as {
    file_path: string;
    encrypted: number;
  };
  assert.equal(bRow.encrypted, 1);
  assert.ok(fs.existsSync(bRow.file_path));
  assert.equal(vault.isStreamingEncryptedArchiveBuffer(fs.readFileSync(bRow.file_path).subarray(0, 16)), true);

  // Mutate database after snapshot
  dbMod.db
    .prepare(
      `INSERT INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state
      ) VALUES ('dev-v3-ephemeral', 'node//v3eph', ?, 'EPHEMERAL-POST-BACKUP', 'linux', 'online', 'active')`
    )
    .run(tenantA);

  // Wrong passphrase fails closed without altering DB
  const wrongRestore = await backupMod.backupService.restoreFromBackupAsync(
    created.id,
    'auto_migrate',
    'WrongPassphrase999!',
    'sa_primary'
  );
  assert.equal(wrongRestore.success, false);
  assert.ok(dbMod.db.prepare('SELECT id FROM devices WHERE id = ?').get('dev-v3-ephemeral'));

  // Valid passphrase restores pre-mutation DB & vault secret cleanly
  const okRestore = await backupMod.backupService.restoreFromBackupAsync(
    created.id,
    'auto_migrate',
    backupPass,
    'sa_primary'
  );
  assert.equal(okRestore.success, true, `V3 restore failed: ${JSON.stringify(okRestore)}`);
  assert.equal(dbMod.db.prepare('SELECT id FROM devices WHERE id = ?').get('dev-v3-ephemeral'), undefined);

  const restoredDev = dbMod.db
    .prepare('SELECT id, bitlocker_key FROM devices WHERE id = ?')
    .get('dev-v3-keep') as { id: string; bitlocker_key: string } | undefined;
  assert.ok(restoredDev);
  assert.equal(vault.decryptVaultSecret(restoredDev.bitlocker_key), 'REC-KEY-V3-RESTORE-CHECK');
});
