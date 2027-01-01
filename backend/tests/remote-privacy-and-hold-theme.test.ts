import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-privacy-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-priv-32b!';

let dbMod: typeof import('../src/db/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let vaultMod: typeof import('../src/services/vault/index.js');
let policyMod: typeof import('../src/services/policy/index.js');

function createMockViewerSocket() {
  const jsonMessages: any[] = [];
  const binaryPackets: Buffer[] = [];
  return {
    readyState: 1,
    bufferedAmount: 0,
    jsonMessages,
    binaryPackets,
    send(payload: any, opts?: { binary?: boolean }) {
      if (opts?.binary || Buffer.isBuffer(payload)) {
        binaryPackets.push(Buffer.from(payload));
      } else if (typeof payload === 'string') {
        try {
          jsonMessages.push(JSON.parse(payload));
        } catch {
          jsonMessages.push(payload);
        }
      }
    },
    close() {
      this.readyState = 3;
    }
  };
}

function makeFakeMp4Buffer(size = 1024): Buffer {
  const buf = Buffer.alloc(size, 0xaa);
  buf.writeUInt32BE(24, 0);
  buf.write('ftypisom', 4, 'ascii');
  buf.writeUInt32BE(0x200, 12);
  buf.write('isomiso2', 16, 'ascii');
  return buf;
}

function makeFakeWebmBuffer(size = 512): Buffer {
  const buf = Buffer.alloc(size, 0xbb);
  buf[0] = 0x1a;
  buf[1] = 0x45;
  buf[2] = 0xdf;
  buf[3] = 0xa3;
  return buf;
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  authMod = await import('../src/services/auth/index.js');
  vaultMod = await import('../src/services/vault/index.js');
  policyMod = await import('../src/services/policy/index.js');
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore cleanup errors
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('Policy Hold Theme inheritance, child un-override, video magic-byte & size validation, HTTP Range & agent auth', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');

  const app = Fastify({ bodyLimit: 32 * 1024 * 1024 });
  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: 32 * 1024 * 1024 }, (_req, payload, done) => {
    done(null, payload);
  });
  await registerApiRoutes(app);
  await app.ready();

  try {
    const passHash = await vaultMod.hashPasswordScryptAsync('HoldTheme!2026');
    const totpEnc = vaultMod.encryptVaultSecret(vaultMod.generateRandomBase32(20));
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (id, username, email, role, tenant_id, active, password_hash, totp_secret, totp_enabled, totp_confirmed_at)
         VALUES ('u-ht-admin', 'ht.admin', 'ht.admin@vitrine.test', 'super_admin', NULL, 1, ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(passHash, totpEnc);

    const saSess = authMod.createUserSession('u-ht-admin', '127.0.0.1', 'test', { mfaVerified: true });
    const headers = { cookie: `vitrine_session=${saSess.rawToken}`, 'x-vitrine-csrf': '1' };

    dbMod.db
      .prepare(`INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-ht-1', 'Hold Theme Co', 'hold-theme-co', 'ops@ht.test', 'active')`)
      .run();
    dbMod.db
      .prepare(`INSERT OR IGNORE INTO sites (id, tenant_id, name, subnet) VALUES ('site-ht-1', 't-ht-1', 'HQ', '10.0.0.0/24')`)
      .run();

    const rawAgentToken = 'vt-agent-token-hold-theme-test-0001';
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, lifecycle_state, device_scope, agent_auth_token, agent_token_hash)
         VALUES ('dev-ht-win', 'node//dev-ht-win', 't-ht-1', 'site-ht-1', 'WIN-HT-01', 'windows', 'online', 'active', 'standard', ?, ?)`
      )
      .run(vaultMod.encryptVaultSecret(rawAgentToken), vaultMod.computeAgentTokenHash(rawAgentToken));

    // Create global fallback or update existing global policy
    const globalPol = dbMod.db.prepare("SELECT id FROM policies WHERE tier = 'global' LIMIT 1").get() as { id: string } | undefined;
    assert.ok(globalPol?.id, 'Expected seeded global policy');

    const globalTheme = {
      mode: 'branded_message',
      title: 'Global Hold Card',
      message: 'MSP team working',
      backgroundColor: '#111827',
      accentColor: '#3b82f6',
      textColor: '#f8fafc',
      playAudio: false,
      loopVideo: true,
      showMessageOverlay: true
    };
    const putGlobRes = await app.inject({
      method: 'PUT',
      url: `/api/policies/${globalPol.id}`,
      headers,
      payload: { blank_screen_theme: globalTheme }
    });
    assert.equal(putGlobRes.statusCode, 200);

    // Create Client policy overriding Hold Theme
    const createClientPol = await app.inject({
      method: 'POST',
      url: '/api/policies',
      headers,
      payload: {
        name: 'Hold Theme Co Policy',
        tier: 'client',
        target_id: 't-ht-1',
        is_active: 1,
        overrides: ['blank_screen_theme_json'],
        blank_screen_theme: {
          ...globalTheme,
          title: 'Client Branded Card',
          accentColor: '#10b981'
        }
      }
    });
    assert.equal(createClientPol.statusCode, 200);
    const clientPolId = createClientPol.json().policy.id as string;
    assert.ok(clientPolId);

    // Site policy without override inherits client Hold Theme
    const createSitePol = await app.inject({
      method: 'POST',
      url: '/api/policies',
      headers,
      payload: { name: 'HQ Site Policy', tier: 'site', target_id: 'site-ht-1', is_active: 1, overrides: [] }
    });
    assert.equal(createSitePol.statusCode, 200);
    const sitePolId = createSitePol.json().policy.id as string;

    let eff = policyMod.resolveEffectiveDevicePolicy('dev-ht-win');
    assert.equal(eff.blankScreenTheme?.title, 'Client Branded Card');
    assert.equal(eff.blankScreenTheme?.accentColor, '#10b981');

    // Child override then explicit null un-override
    await app.inject({
      method: 'PUT',
      url: `/api/policies/${sitePolId}`,
      headers,
      payload: {
        overrides: ['blank_screen_theme_json'],
        blank_screen_theme: { ...globalTheme, title: 'Site Custom Card' }
      }
    });
    eff = policyMod.resolveEffectiveDevicePolicy('dev-ht-win');
    assert.equal(eff.blankScreenTheme?.title, 'Site Custom Card');

    await app.inject({
      method: 'PUT',
      url: `/api/policies/${sitePolId}`,
      headers,
      payload: { overrides: [], blank_screen_theme: null }
    });
    eff = policyMod.resolveEffectiveDevicePolicy('dev-ht-win');
    assert.equal(eff.blankScreenTheme?.title, 'Client Branded Card');

    // Reject non-MP4/WebM garbage payload
    const badRes = await app.inject({
      method: 'POST',
      url: `/api/policies/${clientPolId}/hold-theme-video`,
      headers: { ...headers, 'content-type': 'application/octet-stream', 'x-filename': 'fake.mp4' },
      payload: Buffer.from('NOT_A_VALID_VIDEO_FILE_AT_ALL')
    });
    assert.equal(badRes.statusCode, 400);

    // Reject >25 MB file
    const hugeBuf = makeFakeMp4Buffer(25 * 1024 * 1024 + 64);
    const hugeRes = await app.inject({
      method: 'POST',
      url: `/api/policies/${clientPolId}/hold-theme-video`,
      headers: { ...headers, 'content-type': 'application/octet-stream', 'x-filename': 'too-big.mp4' },
      payload: hugeBuf
    });
    assert.ok(hugeRes.statusCode === 400 || hugeRes.statusCode === 413);

    // Accept valid WebM header too
    const webmBuf = makeFakeWebmBuffer(512);
    const webmRes = await app.inject({
      method: 'POST',
      url: `/api/policies/${clientPolId}/hold-theme-video`,
      headers: { ...headers, 'content-type': 'application/octet-stream', 'x-filename': 'clip.webm' },
      payload: webmBuf
    });
    assert.equal(webmRes.statusCode, 200);
    assert.ok(webmRes.json().videoUrl?.endsWith('.webm'));

    // Replace with valid MP4 & test HTTP Range + Agent Auth + Unauth 401
    const mp4Buf = makeFakeMp4Buffer(2048);
    const mp4Res = await app.inject({
      method: 'POST',
      url: `/api/policies/${clientPolId}/hold-theme-video`,
      headers: { ...headers, 'content-type': 'application/octet-stream', 'x-filename': 'hold-clip.mp4' },
      payload: mp4Buf
    });
    assert.equal(mp4Res.statusCode, 200);
    const mp4Json = mp4Res.json();
    assert.equal(mp4Json.success, true);
    assert.ok(mp4Json.videoUrl);
    assert.equal(mp4Json.videoSha256?.length, 64);

    // Unauthenticated fetch must be blocked
    const unauthMedia = await app.inject({ method: 'GET', url: mp4Json.videoUrl });
    assert.equal(unauthMedia.statusCode, 401);

    // Agent token + Range header returns 206 Partial Content with exact bytes
    const rangeMedia = await app.inject({
      method: 'GET',
      url: mp4Json.videoUrl,
      headers: {
        'x-vitrine-agent-token': rawAgentToken,
        range: 'bytes=0-31'
      }
    });
    assert.equal(rangeMedia.statusCode, 206);
    assert.equal(rangeMedia.headers['content-range'], `bytes 0-31/${mp4Buf.length}`);
    assert.deepEqual(rangeMedia.rawPayload, mp4Buf.subarray(0, 32));

    // Delete clip cleans up URL & sets mode away from video
    const delRes = await app.inject({
      method: 'DELETE',
      url: `/api/policies/${clientPolId}/hold-theme-video`,
      headers
    });
    assert.equal(delRes.statusCode, 200);
    assert.equal(delRes.json().blank_screen_theme?.videoUrl, '');

    const afterDelMedia = await app.inject({
      method: 'GET',
      url: mp4Json.videoUrl,
      headers: { 'x-vitrine-agent-token': rawAgentToken }
    });
    assert.equal(afterDelMedia.statusCode, 404);
  } finally {
    await app.close();
  }
});

test('mediaHub handles 30 FPS cap, set_cursor_options, set_privacy_mode permissions, and disconnect auto-reset', async () => {
  const { mediaHub } = await import('../src/services/media/mediaHub.js');
  const sentToAgent: Array<{ deviceId: string; payload: any }> = [];
  mediaHub.registerCommandSender((deviceId, payload) => {
    sentToAgent.push({ deviceId, payload });
    return true;
  });

  dbMod.db
    .prepare(
      `INSERT OR IGNORE INTO devices (id, mesh_node_id, hostname, os_type, status, lifecycle_state, device_scope)
       VALUES ('dev-priv-win', 'node//dev-priv-win', 'PRIV-WIN', 'windows', 'online', 'active', 'standard')`
    )
    .run();

  const sid = 'sess-priv-1';
  const vTech = createMockViewerSocket();
  const vGuest = createMockViewerSocket();

  mediaHub.createMediaSession({
    sessionId: sid,
    deviceId: 'dev-priv-win',
    mode: 'interactive',
    technician: 'tech_priv',
    ownerUserId: 'usr-tech-priv',
    recordingEnabled: false
  });
  mediaHub.attachViewer(sid, vTech);
  mediaHub.attachViewer(sid, vGuest);
  sentToAgent.length = 0;

  try {
    // 1. FPS cap supports up to 60
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'set_quality', fps: 60, maxWidth: 1920, quality: 80 }),
        { viewOnly: false, isGuest: false, isGhostPermitted: false, viewerSocket: vTech }
      ),
      true
    );
    const qCmd = sentToAgent.find((m) => m.payload?.type === 'set_quality');
    assert.equal(qCmd?.payload?.fps, 60);

    // 2. View-only and guest viewers cannot change cursor or privacy mode
    sentToAgent.length = 0;
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'set_cursor_options', showRemoteCursor: false }),
        { viewOnly: true, isGuest: false, isGhostPermitted: false, viewerSocket: vTech }
      ),
      false
    );
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'set_privacy_mode', blockInput: true, blankScreen: true }),
        { viewOnly: false, isGuest: true, isGhostPermitted: false, viewerSocket: vGuest }
      ),
      false
    );
    assert.equal(sentToAgent.length, 0);

    // 3. Tech toggles cursor off & enables privacy mode
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'set_cursor_options', showRemoteCursor: false }),
        { viewOnly: false, isGuest: false, isGhostPermitted: false, viewerSocket: vTech }
      ),
      true
    );
    assert.ok(sentToAgent.some((m) => m.payload?.type === 'set_cursor_options' && m.payload?.showRemoteCursor === false));
    assert.ok(vTech.jsonMessages.some((m) => m.type === 'cursor_options' && m.showRemoteCursor === false));

    sentToAgent.length = 0;
    vTech.jsonMessages.length = 0;
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'set_privacy_mode', blockInput: true, blankScreen: true }),
        { viewOnly: false, isGuest: false, isGhostPermitted: false, viewerSocket: vTech }
      ),
      true
    );
    const privCmd = sentToAgent.find((m) => m.payload?.type === 'set_privacy_mode');
    assert.equal(privCmd?.payload?.blockInput, true);
    assert.equal(privCmd?.payload?.blankScreen, true);
    assert.ok(privCmd?.payload?.holdTheme);
    assert.ok(
      vTech.jsonMessages.some((m) => m.type === 'privacy_status' && m.blockInput === true && m.blankScreen === true)
    );
  } finally {
    sentToAgent.length = 0;
    await mediaHub.closeMediaSession(sid, 'viewer disconnected');
  }

  // Auto-release privacy reset must have been sent when closing session
  assert.ok(
    sentToAgent.some(
      (m) => m.payload?.type === 'set_privacy_mode' && m.payload?.blockInput === false && m.payload?.blankScreen === false
    ),
    'Expected closeMediaSession to dispatch privacy auto-release to agent'
  );

  // 4. Ghost session refuses set_privacy_mode
  const ghostSid = 'sess-priv-ghost';
  mediaHub.createMediaSession({
    sessionId: ghostSid,
    deviceId: 'dev-priv-win',
    mode: 'ghost',
    technician: 'tech_priv',
    ownerUserId: 'usr-tech-priv',
    recordingEnabled: false
  });
  sentToAgent.length = 0;
  try {
    assert.equal(
      mediaHub.forwardViewerMessage(
        ghostSid,
        JSON.stringify({ type: 'set_privacy_mode', blockInput: true, blankScreen: true }),
        { viewOnly: false, isGuest: false, isGhostPermitted: true, viewerSocket: vTech }
      ),
      false
    );
    assert.equal(sentToAgent.length, 0);
  } finally {
    await mediaHub.closeMediaSession(ghostSid, 'test cleanup');
  }
});
