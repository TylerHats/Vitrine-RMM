import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-sso-codecs-'));
process.env.DATA_DIR = path.join(tmpRoot, 'data');
process.env.BRANDING_DIR = path.join(tmpRoot, 'branding');
fs.mkdirSync(process.env.DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.BRANDING_DIR, { recursive: true });
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-sso-codecs-32b';
process.env.NODE_ENV = 'test';
process.env.ALLOW_LOCAL_OIDC = 'true';

let app: FastifyInstance;
let idpServer: http.Server;
let idpOrigin = '';
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let oidcMod: typeof import('../src/services/auth/oidc.js');
let mediaMod: typeof import('../src/services/media/mediaHub.js');

let superAdminHeaders: Record<string, string> = {};
const sentAgentCommands: Array<{ deviceId: string; payload: Record<string, any> }> = [];

test.before(async () => {
  idpServer = http.createServer((req, res) => {
    if (req.url === '/.well-known/openid-configuration') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          issuer: idpOrigin,
          authorization_endpoint: `${idpOrigin}/authorize`,
          token_endpoint: `${idpOrigin}/token`,
          jwks_uri: `${idpOrigin}/jwks`
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => idpServer.listen(0, '127.0.0.1', resolve));
  const addr = idpServer.address() as AddressInfo;
  idpOrigin = `http://127.0.0.1:${addr.port}`;

  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  oidcMod = await import('../src/services/auth/oidc.js');
  mediaMod = await import('../src/services/media/mediaHub.js');
  const auditMod = await import('../src/services/audit/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      `UPDATE settings
       SET oidc_enabled = 1,
           oidc_issuer_url = ?,
           oidc_client_id = 'vitrine-test-client',
           oidc_client_secret = ?,
           oidc_stepup_acr_values = 'vitrine-mfa-stepup',
           h264_streaming_enabled = 1,
           media_preferred_codec = 'auto'
       WHERE id = 1`
    )
    .run(idpOrigin, vault.encryptVaultSecret('test-secret'));

  const pwHash = await vault.hashPasswordScryptAsync('Str0ng!SuperPass99');
  dbMod.db
    .prepare(
      `INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_enabled, role_manual)
       VALUES ('u-super-codec', 'supercodec', 'admin@example.com', 'super_admin', NULL, ?, 0, 1)`
    )
    .run(pwHash);

  const sess = authMod.createUserSession('u-super-codec', '127.0.0.1', 'test-agent', {
    authMethod: 'password',
    mfaVerified: true
  });
  superAdminHeaders = {
    cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(sess.rawToken)}`,
    'x-vitrine-csrf': '1'
  };

  mediaMod.mediaHub.registerCommandSender((deviceId, payload) => {
    sentAgentCommands.push({ deviceId, payload });
    return true;
  });
  mediaMod.mediaHub.registerAgentMediaInfoProvider(() => ({
    videoEncoders: [
      { codec: 'h264', hw: true, backend: 'nvenc' },
      { codec: 'vp9', hw: true, backend: 'vaapi' },
      { codec: 'av1', hw: true, backend: 'nvenc' }
    ],
    cpuCores: 8
  }));

  app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();
});

test.after(async () => {
  await mediaMod?.mediaHub.shutdown();
  await app?.close();
  await new Promise<void>((resolve) => idpServer?.close(() => resolve()));
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. OIDC step-up redirect uses max_age=5, login_hint, acr_values, and popup error redirects', async () => {
  const fakeReq = {
    ip: '127.0.0.1',
    protocol: 'http',
    headers: { host: 'vitrine.test:8080' }
  } as any;

  const stepUpUrlStr = await oidcMod.createOidcAuthorizationRedirect(fakeReq, {
    sessionTokenHash: 'sess-hash-1',
    userId: 'u-super-codec',
    returnTo: '/?sso_stepup_popup=1',
    popup: true,
    loginHint: 'admin@example.com'
  });
  const stepUpUrl = new URL(stepUpUrlStr);
  assert.equal(stepUpUrl.searchParams.get('prompt'), 'login');
  assert.equal(stepUpUrl.searchParams.get('max_age'), '5');
  assert.notEqual(stepUpUrl.searchParams.get('max_age'), '0');
  assert.equal(stepUpUrl.searchParams.get('login_hint'), 'admin@example.com');
  assert.equal(stepUpUrl.searchParams.get('acr_values'), 'vitrine-mfa-stepup');
  const popupState = stepUpUrl.searchParams.get('state') || '';
  assert.ok(popupState);
  assert.equal(oidcMod.peekPendingOidcStatePopup(popupState), true);

  const loginUrlStr = await oidcMod.createOidcAuthorizationRedirect(fakeReq);
  const loginState = new URL(loginUrlStr).searchParams.get('state') || '';
  assert.ok(loginState);
  assert.equal(oidcMod.peekPendingOidcStatePopup(loginState), false);

  const cbRes = await app.inject({
    method: 'GET',
    url: `/api/auth/oidc/callback?error=access_denied&state=${encodeURIComponent(popupState)}`
  });
  assert.equal(cbRes.statusCode, 302);
  assert.equal(cbRes.headers.location, '/?sso_stepup_popup=1&sso_error=access_denied');

  const nonOidcStepUpRes = await app.inject({
    method: 'GET',
    url: '/api/auth/oidc/step-up?popup=1',
    headers: superAdminHeaders
  });
  assert.equal(nonOidcStepUpRes.statusCode, 302);
  assert.equal(nonOidcStepUpRes.headers.location, '/?sso_stepup_popup=1&sso_error=stepup_sso_only');
});

test('2. mediaHub negotiates H.264/VP9/AV1 adaptively, emits VVID & VH26 HW flags, and downgrades for legacy viewers', async () => {
  const createMockViewer = () => {
    const jsonMsgs: Array<Record<string, any>> = [];
    const binMsgs: Buffer[] = [];
    return {
      readyState: 1,
      bufferedAmount: 0,
      jsonMsgs,
      binMsgs,
      send(data: unknown, opts?: { binary?: boolean }) {
        if (opts?.binary || Buffer.isBuffer(data)) {
          binMsgs.push(Buffer.isBuffer(data) ? data : Buffer.from(data as Uint8Array));
        } else if (typeof data === 'string') {
          try {
            jsonMsgs.push(JSON.parse(data));
          } catch {}
        }
      },
      close() {
        this.readyState = 3;
      }
    };
  };

  sentAgentCommands.length = 0;
  const sessId = 'rs-adaptive-01';
  const devId = 'dev-adaptive-01';
  const sess = mediaMod.mediaHub.createMediaSession({
    sessionId: sessId,
    deviceId: devId,
    mode: 'interactive',
    technician: 'supercodec',
    recordingEnabled: false
  });

  const modernViewer = createMockViewer();
  assert.equal(mediaMod.mediaHub.attachViewer(sessId, modernViewer), true);

  // Good network prefers H.264 HW
  mediaMod.mediaHub.forwardViewerMessage(
    sessId,
    {
      type: 'viewer_capabilities',
      codecs: ['h264', 'vp9', 'av1', 'jpeg'],
      codecDetails: [
        { codec: 'h264', hw: true },
        { codec: 'vp9', hw: true },
        { codec: 'av1', hw: true }
      ],
      supportsVvid: true,
      downlinkMbps: 50,
      rttMs: 15
    },
    { viewerSocket: modernViewer }
  );
  assert.equal(sess.codec, 'h264');
  assert.equal(sess.codecHw, true);

  // Constrained network switches to AV1 HW
  mediaMod.mediaHub.forwardViewerMessage(
    sessId,
    {
      type: 'network_metrics',
      downlinkMbps: 1.5,
      rttMs: 180
    },
    { viewerSocket: modernViewer }
  );
  assert.equal(sess.codec, 'av1');
  assert.equal(sess.codecHw, true);

  // VP9 keyframe with HW flag produces "VVID" header codecId=2, flags=0x03
  modernViewer.binMsgs.length = 0;
  const vp9Payload = Buffer.from([0x82, 0x49, 0x83, 0x42, 0x00, 0x11, 0x22]);
  mediaMod.mediaHub.handleAgentVideoFrame(sessId, 'vp9', 1280, 720, true, true, 1234, vp9Payload);
  assert.equal(modernViewer.binMsgs.length, 1);
  const vp9Pkt = modernViewer.binMsgs[0];
  assert.equal(vp9Pkt.subarray(0, 4).toString('ascii'), 'VVID');
  assert.equal(vp9Pkt[4], 2);
  assert.equal(vp9Pkt[5], 0x03);
  assert.equal(vp9Pkt.readUInt16BE(6), 1280);
  assert.equal(vp9Pkt.readUInt16BE(8), 720);
  assert.equal(vp9Pkt.readUInt32BE(10), 1234);

  // H.264 HW keyframe produces "VH26" header with flags=0x03 (keyframe + hw)
  modernViewer.binMsgs.length = 0;
  const h264Payload = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84]);
  mediaMod.mediaHub.handleAgentVideoFrame(sessId, 'h264', 1280, 720, true, true, 1235, h264Payload);
  assert.equal(modernViewer.binMsgs.length, 1);
  const h264Pkt = modernViewer.binMsgs[0];
  assert.equal(h264Pkt.subarray(0, 4).toString('ascii'), 'VH26');
  assert.equal(h264Pkt[4], 0x03);
  assert.equal(h264Pkt.readUInt16BE(5), 1280);
  assert.equal(h264Pkt.readUInt16BE(7), 720);
  assert.equal(h264Pkt.readUInt32BE(9), 1235);

  // Legacy viewer without supportsVvid forces downgrade back to H.264 (never VP9/AV1)
  const legacyViewer = createMockViewer();
  assert.equal(mediaMod.mediaHub.attachViewer(sessId, legacyViewer), true);
  mediaMod.mediaHub.forwardViewerMessage(
    sessId,
    {
      type: 'viewer_capabilities',
      codecs: ['h264', 'jpeg'],
      supportsVvid: false
    },
    { viewerSocket: legacyViewer }
  );
  assert.equal(sess.codec, 'h264');

  await mediaMod.mediaHub.closeMediaSession(sessId, 'test cleanup');
});

test('3. HW accel probe and status APIs return clean codec list (no HEVC/VP8) and setup guides', async () => {
  const testRes = await app.inject({
    method: 'POST',
    url: '/api/media/hw-accel/test',
    headers: superAdminHeaders,
    payload: {}
  });
  assert.equal(testRes.statusCode, 200);
  const body = testRes.json();
  assert.equal(body.success, true);
  assert.ok(body.report);
  assert.ok(Array.isArray(body.report.gpus));
  assert.ok(Array.isArray(body.report.encoders));
  for (const enc of body.report.encoders) {
    assert.doesNotMatch(String(enc.encoder || ''), /hevc|h265|vp8|^libvpx$/i);
    assert.doesNotMatch(String(enc.codec || ''), /hevc|h265|vp8/i);
  }
  assert.ok(Array.isArray(body.report.decoders));
  for (const dec of body.report.decoders) {
    assert.doesNotMatch(String(dec.codec || ''), /hevc|h265|vp8/i);
  }
  assert.ok(Array.isArray(body.report.relaySupport));
  assert.deepEqual(
    body.report.relaySupport.map((r: any) => r.codec),
    ['h264', 'vp9', 'av1']
  );
  for (const rs of body.report.relaySupport) {
    assert.equal(rs.liveRelay, 'passthrough');
    assert.equal(typeof rs.hwDecode, 'boolean');
    assert.equal(typeof rs.hwEncode, 'boolean');
    assert.ok(typeof rs.recordingPath === 'string' && rs.recordingPath.length > 0);
  }
  assert.notEqual(body.report.recommendedRecording?.encoder, 'libvpx');
  assert.ok(body.report.setupGuides?.bareMetalLinux);
  assert.ok(body.report.setupGuides?.dockerCompose);
  assert.ok(body.report.setupGuides?.proxmoxLxc);

  const statusRes = await app.inject({
    method: 'GET',
    url: '/api/media/hw-accel/status',
    headers: superAdminHeaders
  });
  assert.equal(statusRes.statusCode, 200);
  const stBody = statusRes.json();
  assert.equal(stBody.success, true);
  assert.ok(stBody.report);
  assert.ok(Array.isArray(stBody.codecPacks));
});

test('4. OIDC/passkey sessions skip TOTP enrollment gate and migration clears stale unconfirmed TOTP only on passwordless SSO users', async () => {
  const pwHash = await vault.hashPasswordScryptAsync('Str0ng!HybridPass99');
  dbMod.db
    .prepare(
      `INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_enabled, totp_confirmed_at, totp_secret, oidc_issuer, oidc_sub, role_manual)
       VALUES
         ('u-sso-stale', 'ssostale', 'stale@sso.test', 'super_admin', NULL, NULL, 1, NULL, 'enc-stale', 'https://idp.test', 'sub-stale', 1),
         ('u-sso-hybrid', 'ssohybrid', 'hybrid@sso.test', 'super_admin', NULL, ?, 1, NULL, 'enc-hybrid', 'https://idp.test', 'sub-hybrid', 1),
         ('u-local-invited', 'localinv', 'inv@local.test', 'technician', NULL, NULL, 1, NULL, 'enc-inv', NULL, NULL, 1)`
    )
    .run(pwHash);

  const oidcSess = authMod.createUserSession('u-sso-hybrid', '127.0.0.1', 'test-agent', {
    authMethod: 'oidc',
    mfaVerified: false
  });
  const passkeySess = authMod.createUserSession('u-sso-hybrid', '127.0.0.1', 'test-agent', {
    authMethod: 'passkey',
    mfaVerified: true
  });
  const pwSess = authMod.createUserSession('u-sso-hybrid', '127.0.0.1', 'test-agent', {
    authMethod: 'password',
    mfaVerified: false
  });

  const oidcStatus = (
    await app.inject({
      method: 'GET',
      url: '/api/auth/status',
      headers: { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(oidcSess.rawToken)}` }
    })
  ).json();
  assert.equal(oidcStatus.authenticated, true);
  assert.equal(oidcStatus.authMethod, 'oidc');
  assert.equal(oidcStatus.mfaEnrollmentOnly, false);

  const passkeyStatus = (
    await app.inject({
      method: 'GET',
      url: '/api/auth/status',
      headers: { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(passkeySess.rawToken)}` }
    })
  ).json();
  assert.equal(passkeyStatus.authenticated, true);
  assert.equal(passkeyStatus.authMethod, 'passkey');
  assert.equal(passkeyStatus.mfaEnrollmentOnly, false);

  const pwStatus = (
    await app.inject({
      method: 'GET',
      url: '/api/auth/status',
      headers: { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(pwSess.rawToken)}` }
    })
  ).json();
  assert.equal(pwStatus.authenticated, true);
  assert.equal(pwStatus.authMethod, 'password');
  assert.equal(pwStatus.mfaEnrollmentOnly, true);

  // Idempotent migration clears ONLY passwordless SSO-linked users with unconfirmed TOTP
  dbMod.runDatabaseMigrations();

  const staleRow = dbMod.db
    .prepare('SELECT totp_enabled, totp_secret FROM users WHERE id = ?')
    .get('u-sso-stale') as { totp_enabled: number; totp_secret: string | null };
  assert.equal(staleRow.totp_enabled, 0);
  assert.equal(staleRow.totp_secret, null);

  const hybridRow = dbMod.db
    .prepare('SELECT totp_enabled, totp_secret FROM users WHERE id = ?')
    .get('u-sso-hybrid') as { totp_enabled: number; totp_secret: string | null };
  assert.equal(hybridRow.totp_enabled, 1);
  assert.equal(hybridRow.totp_secret, 'enc-hybrid');

  const invitedRow = dbMod.db
    .prepare('SELECT totp_enabled, totp_secret FROM users WHERE id = ?')
    .get('u-local-invited') as { totp_enabled: number; totp_secret: string | null };
  assert.equal(invitedRow.totp_enabled, 1);
  assert.equal(invitedRow.totp_secret, 'enc-inv');
});

test('5. GET /api/devices/:id/hardware exposes enriched GPU stats and persisted mediaCapabilities.videoEncoders & videoDecoders', async () => {
  dbMod.db
    .prepare(
      `INSERT INTO tenants (id, name, slug, contact_email, lifecycle_state)
       VALUES ('t-gpu-hw', 'GPU Test Tenant', 'gpu-test', 'gpu@test.local', 'active')`
    )
    .run();
  const hwJson = JSON.stringify({
    gpus: [
      {
        name: 'AMD Radeon RX 7800 XT',
        vendor: 'amd',
        vramMb: 16384,
        vramUsedMb: 4096,
        usagePct: 42.5,
        temperatureC: 58,
        driverVersion: '24.10.1'
      }
    ],
    mediaCapabilities: {
      cpuCores: 12,
      videoEncoders: [
        { codec: 'h264', hw: true, backend: 'amf' },
        { codec: 'av1', hw: true, backend: 'amf' }
      ],
      videoDecoders: [
        { codec: 'h264', hw: true, backend: 'amf' },
        { codec: 'vp9', hw: true, backend: 'mf_hw' },
        { codec: 'av1', hw: true, backend: 'mf_hw' }
      ],
      probedAt: '2026-12-30T15:00:00.000Z'
    }
  });
  dbMod.db
    .prepare(
      `INSERT INTO devices (
         id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, cpu_cores, hardware_details_json
       ) VALUES ('dev-gpu-hw-01', 'node//gpu-01', 't-gpu-hw', 'GPU-WS-01', 'windows', 'online', 'active', 12, ?)`
    )
    .run(hwJson);

  const res = await app.inject({
    method: 'GET',
    url: '/api/devices/dev-gpu-hw-01/hardware',
    headers: superAdminHeaders
  });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.equal(body.gpus.length, 1);
  assert.equal(body.gpus[0].vendor, 'amd');
  assert.equal(body.gpus[0].usagePct, 42.5);
  assert.equal(body.gpus[0].vramMb, 16384);
  assert.equal(body.gpus[0].vramUsedMb, 4096);
  assert.equal(body.gpus[0].temperatureC, 58);
  assert.equal(body.mediaCapabilities.cpuCores, 12);
  assert.equal(body.mediaCapabilities.videoEncoders.length, 2);
  assert.equal(body.mediaCapabilities.videoEncoders[0].backend, 'amf');
  assert.equal(body.mediaCapabilities.videoEncoders[1].codec, 'av1');
  assert.equal(body.mediaCapabilities.videoDecoders.length, 3);
  assert.equal(body.mediaCapabilities.videoDecoders[1].codec, 'vp9');
  assert.equal(body.mediaCapabilities.videoDecoders[1].hw, true);
  assert.equal(body.mediaCapabilities.videoDecoders[2].codec, 'av1');
  assert.ok(
    body.mediaCapabilities.videoDecoders.every((d: { codec: string }) => d.codec === 'h264' || d.codec === 'vp9' || d.codec === 'av1'),
    'Decoders must exclude HEVC and VP8'
  );
});
