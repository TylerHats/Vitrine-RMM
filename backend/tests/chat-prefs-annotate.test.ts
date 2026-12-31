import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import Fastify from 'fastify';

test('Chat window state, clear/archive 4-tier policy, user preferences, and media_annotate/lockFps', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-chat-prefs-'));
  process.env.DATA_DIR = tmpDir;
  process.env.VITRINE_MASTER_KEY = 'test-master-key-for-vitrine-32-chars-minimum-ok!!';

  const { db, initDatabase, closeDatabase } = await import('../src/db/index.js');
  initDatabase();
  const authMod = await import('../src/services/auth/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const { agentSocketHub } = await import('../src/services/agent/socketHub.js');
  const { mediaHub } = await import('../src/services/media/mediaHub.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  const tenantId = 't-cpa-1';
  const siteId = 's-cpa-1';
  const devId = 'dev-cpa-1';
  db.prepare("INSERT INTO tenants (id, name, slug, contact_email) VALUES (?, 'Test Tenant', 'test-tenant-cpa', 'contact@cpa.test')").run(tenantId);
  db.prepare("INSERT INTO sites (id, tenant_id, name, subnet) VALUES (?, ?, 'HQ', '10.0.0.0/24')").run(siteId, tenantId);
  db.prepare(
    "INSERT INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, ip_address) VALUES (?, 'node//dev-cpa-1', ?, ?, 'PC-CPA', 'windows', 'online', '10.0.0.10')"
  ).run(devId, tenantId, siteId);

  const superUserId = 'u-cpa-super';
  const techUserId = 'u-cpa-tech';
  db.prepare(
    "INSERT INTO users (id, username, email, role, password_hash, totp_enabled, active) VALUES (?, 'supercpa', 'super@cpa.test', 'msp_super_admin', 'scrypt:test-placeholder', 0, 1)"
  ).run(superUserId);
  db.prepare(
    "INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_enabled, active) VALUES (?, 'techcpa', 'tech@cpa.test', 'technician', ?, 'scrypt:test-placeholder', 0, 1)"
  ).run(techUserId, tenantId);

  const superSess = authMod.createUserSession(superUserId);
  const techSess = authMod.createUserSession(techUserId);
  const superHeaders = { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(superSess.rawToken)}`, 'x-vitrine-csrf': '1' };
  const techHeaders = { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(techSess.rawToken)}`, 'x-vitrine-csrf': '1' };

  try {
    // 1. Chat window open/closed state
    agentSocketHub.setChatWindowOpen(devId, true);
    assert.equal(agentSocketHub.isChatWindowOpen(devId), true);
    const stRes = await app.inject({ method: 'GET', url: `/api/devices/${devId}/chat/status`, headers: techHeaders });
    assert.equal(stRes.statusCode, 200);
    assert.equal(stRes.json().chatWindowOpen, true);
    agentSocketHub.setChatWindowOpen(devId, false);
    assert.equal(agentSocketHub.isChatWindowOpen(devId), false);

    // 2. Clear & archive chat + 4-tier chat_archive_min_role enforcement
    db.prepare(
      "INSERT INTO chat_messages (id, device_id, sender, sender_role, message) VALUES ('cm-1', ?, 'techcpa', 'technician', 'Hello world')"
    ).run(devId);
    const clrRes = await app.inject({ method: 'POST', url: `/api/devices/${devId}/chat/clear`, headers: techHeaders });
    assert.equal(clrRes.statusCode, 200);
    assert.equal(clrRes.json().archived, true);
    const archiveId = clrRes.json().archive.id as string;

    // Default policy ('technician') allows tech to view archive
    const arcListTech1 = await app.inject({ method: 'GET', url: `/api/devices/${devId}/chat/archives`, headers: techHeaders });
    assert.equal(arcListTech1.json().allowed, true);
    assert.equal(arcListTech1.json().archives.length, 1);

    // Restrict via global policy to super_admin -> tech blocked, super allowed
    db.prepare("UPDATE policies SET chat_archive_min_role = 'super_admin' WHERE tier = 'global'").run();
    const arcListTech2 = await app.inject({ method: 'GET', url: `/api/devices/${devId}/chat/archives`, headers: techHeaders });
    assert.equal(arcListTech2.json().allowed, false);
    assert.equal(arcListTech2.json().archives.length, 0);
    const arcDetailTech = await app.inject({
      method: 'GET',
      url: `/api/devices/${devId}/chat/archives/${archiveId}`,
      headers: techHeaders
    });
    assert.equal(arcDetailTech.statusCode, 403);
    const arcDetailSuper = await app.inject({
      method: 'GET',
      url: `/api/devices/${devId}/chat/archives/${archiveId}`,
      headers: superHeaders
    });
    assert.equal(arcDetailSuper.statusCode, 200);
    assert.equal(arcDetailSuper.json().messages[0].message, 'Hello world');

    // 3. User profile preferences GET/PUT & /api/auth/status projection
    const putPrefs = await app.inject({
      method: 'PUT',
      url: '/api/auth/preferences',
      headers: techHeaders,
      payload: { themeMode: 'light', remoteFps: 60, remoteLockFps: true, remoteCodec: 'h264' }
    });
    assert.equal(putPrefs.statusCode, 200);
    assert.equal(putPrefs.json().preferences.themeMode, 'light');
    assert.equal(putPrefs.json().preferences.remoteFps, 60);
    assert.equal(putPrefs.json().preferences.remoteLockFps, true);

    const statusRes = await app.inject({ method: 'GET', url: '/api/auth/status', headers: techHeaders });
    assert.equal(statusRes.statusCode, 200);
    assert.equal(statusRes.json().user.preferences.remoteFps, 60);
    assert.equal(statusRes.json().user.preferences.remoteLockFps, true);

    // 4. mediaHub media_annotate relay/sync/auto-clear & set_quality lockFps forwarding
    const sentToAgent: any[] = [];
    const viewerMsgs: any[] = [];
    mediaHub.registerCommandSender((_d, p) => { sentToAgent.push(p); return true; });
    const sid = 'sess-cpa-1';
    mediaHub.createMediaSession({ sessionId: sid, deviceId: devId, mode: 'interactive', technician: 'techcpa', recordingEnabled: false });
    const vSock = { readyState: 1, send: (m: any) => viewerMsgs.push(JSON.parse(String(m))) };
    mediaHub.attachViewer(sid, vSock);

    assert.equal(
      mediaHub.forwardViewerMessage(sid, { type: 'set_quality', fps: 60, maxWidth: 1920, quality: 80, lockFps: true }, { viewOnly: false, viewerSocket: vSock }),
      true
    );
    const qCmd = sentToAgent.find((p) => p.type === 'set_quality');
    assert.equal(qCmd?.fps, 60);
    assert.equal(qCmd?.lockFps, true);

    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        { type: 'media_annotate', action: 'stroke', id: 'ann-1', tool: 'pen', color: '#ef4444', width: 5, points: [[0.1, 0.2], [0.5, 0.6]], final: true },
        { viewOnly: false, viewerSocket: vSock }
      ),
      true
    );
    assert.ok(sentToAgent.some((p) => p.type === 'media_annotate' && p.id === 'ann-1'));
    assert.ok(viewerMsgs.some((p) => p.type === 'media_annotate' && p.id === 'ann-1'));

    await mediaHub.closeMediaSession(sid, 'test done');
    assert.ok(sentToAgent.some((p) => p.type === 'media_annotate' && p.action === 'clear'));
  } finally {
    await app.close();
    try { closeDatabase(); } catch {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
