import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-r1-r5-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-r1-r5-batch-32b!';
process.env.VITRINE_SETUP_CODE = 'TEST-R1R5-CODE-0001';
process.env.VITRINE_DISABLE_GIT_SELF_PULL = 'true';
process.env.VITRINE_OSV_MIN_INTERVAL_MS = '0';

const REPO_ROOT = path.resolve(import.meta.dirname, '../..');
const readRepoFile = (rel: string) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let checkinMod: typeof import('../src/services/agent/checkinProcessor.js');
let socketHubMod: typeof import('../src/services/agent/socketHub.js');
let deviceExecMod: typeof import('../src/services/agent/deviceExecutor.js');
let mediaMod: typeof import('../src/services/media/mediaHub.js');
let agentSlotsMod: typeof import('../src/services/updater/agentSlots.js');
let meshMod: typeof import('../src/services/meshcentral/index.js');
let warrantyMod: typeof import('../src/services/warranty/index.js');
let osvMod: typeof import('../src/services/vulnerability/osv.js');

let adminCookie = '';
let techCookie = '';
let otherTenantCookie = '';
const tenantA = 't-r1r5-alpha';
const tenantB = 't-r1r5-beta';

function extractCookie(setCookieHeader: string | string[] | undefined, name: string): string {
  const arr = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : [];
  for (const raw of arr) {
    const first = raw.split(';')[0];
    const eqIdx = first.indexOf('=');
    if (eqIdx > 0 && first.slice(0, eqIdx).trim() === name) {
      return `${name}=${first.slice(eqIdx + 1).trim()}`;
    }
  }
  return '';
}

async function createVerifiedUserCookie(opts: {
  id: string;
  username: string;
  email: string;
  role: string;
  tenantId?: string | null;
}): Promise<string> {
  const pw = 'Str0ng!R1R5Pass99';
  const pwHash = await vault.hashPasswordScryptAsync(pw);
  const totpSecret = vault.generateRandomBase32(20);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (
        id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)`
    )
    .run(opts.id, opts.username, opts.email, opts.role, opts.tenantId ?? null, pwHash, vault.encryptVaultSecret(totpSecret));

  const loginRes = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { username: opts.username, password: pw }
  });
  assert.equal(loginRes.statusCode, 200);
  const loginBody = loginRes.json() as any;
  const code = vault.generateTotpForStep(totpSecret, Math.floor(Date.now() / 1000 / 30));
  if (loginBody.mfaRequired && loginBody.mfaChallengeToken) {
    const verifyRes = await app.inject({
      method: 'POST',
      url: '/api/auth/login/verify-mfa',
      payload: { mfaChallengeToken: loginBody.mfaChallengeToken, code }
    });
    assert.equal(verifyRes.statusCode, 200);
    return extractCookie(verifyRes.headers['set-cookie'], authMod.SESSION_COOKIE_NAME);
  }
  const cookie = extractCookie(loginRes.headers['set-cookie'], authMod.SESSION_COOKIE_NAME);
  const stepUpRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie, 'x-vitrine-csrf': '1' },
    payload: { code }
  });
  assert.equal(stepUpRes.statusCode, 200);
  return cookie;
}

function insertDeviceWithToken(opts: {
  id: string;
  tenantId?: string;
  osType?: string;
  osVersion?: string;
  hostname?: string;
  status?: string;
  companionInstalled?: number;
  companionDeployPending?: number;
  companionVersion?: string | null;
  manufacturer?: string;
  model?: string;
  serial?: string;
}): string {
  const token = `tok-${opts.id}-${crypto.randomBytes(12).toString('hex')}`;
  const tokHash = vault.computeAgentTokenHash(token);
  const tokEnc = vault.encryptVaultSecret(token);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, os_version, status, lifecycle_state,
        companion_installed, companion_deploy_pending, companion_version, agent_auth_token, agent_token_hash,
        manufacturer, model, serial_number
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      opts.id,
      `node//${opts.id}`,
      opts.tenantId || tenantA,
      opts.hostname || opts.id.toUpperCase(),
      opts.osType || 'windows',
      opts.osVersion || 'Windows 11 Pro',
      opts.status || 'online',
      opts.companionInstalled ?? 1,
      opts.companionDeployPending ?? 0,
      opts.companionVersion === undefined ? '3.6.1' : opts.companionVersion,
      tokEnc,
      tokHash,
      opts.manufacturer || '',
      opts.model || '',
      opts.serial || ''
    );
  return token;
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  checkinMod = await import('../src/services/agent/checkinProcessor.js');
  socketHubMod = await import('../src/services/agent/socketHub.js');
  deviceExecMod = await import('../src/services/agent/deviceExecutor.js');
  mediaMod = await import('../src/services/media/mediaHub.js');
  agentSlotsMod = await import('../src/services/updater/agentSlots.js');
  meshMod = await import('../src/services/meshcentral/index.js');
  warrantyMod = await import('../src/services/warranty/index.js');
  osvMod = await import('../src/services/vulnerability/osv.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      `INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state)
       VALUES (?, 'Alpha Org', 'alpha-org', 'ops@alpha.test', 'active'),
              (?, 'Beta Org', 'beta-org', 'ops@beta.test', 'active')`
    )
    .run(tenantA, tenantB);

  app = Fastify({ bodyLimit: 40 * 1024 * 1024 });
  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer' }, (_req, payload, done) => {
    done(null, payload as Buffer);
  });
  await registerApiRoutes(app);
  await app.ready();

  adminCookie = await createVerifiedUserCookie({
    id: 'u-r1r5-admin',
    username: 'r1r5_admin',
    email: 'admin@alpha.test',
    role: 'super_admin'
  });
  techCookie = await createVerifiedUserCookie({
    id: 'u-r1r5-tech',
    username: 'r1r5_tech',
    email: 'tech@alpha.test',
    role: 'technician',
    tenantId: tenantA
  });
  otherTenantCookie = await createVerifiedUserCookie({
    id: 'u-r1r5-beta',
    username: 'r1r5_beta',
    email: 'tech@beta.test',
    role: 'technician',
    tenantId: tenantB
  });
});

test.after(async () => {
  try {
    warrantyMod?.setWarrantyFetcherForTests(null);
    osvMod?.setNvdFetcherForTests(null);
    osvMod?.setKevFetcherForTests(null);
    osvMod?.setOsvFetcherForTests(null);
    meshMod?.meshBridge?.stopMigrationQueueMonitor?.();
    await mediaMod?.mediaHub.shutdown();
    await app?.close();
    dbMod?.closeDatabase();
  } catch {
    // ignore cleanup failures
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

// ============================================================================
// R1: Agent Codecs, Protocol v3, Input Rubberbanding & Ghost Mode Parity
// ============================================================================
test('R1: Windows/Linux codecs filter HEVC/VP8, Linux/macOS report protocolVersion 3, and mediaHub accepts Win+X11 Ghost IDs', async () => {
  insertDeviceWithToken({ id: 'dev-r1-lin', osType: 'linux', osVersion: 'Ubuntu 24.04.2 LTS' });
  insertDeviceWithToken({ id: 'dev-r1-mac', osType: 'macos', osVersion: 'macOS 15.2' });

  const linDev = dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get('dev-r1-lin') as any;
  checkinMod.processAgentCheckin(
    linDev,
    {
      protocolVersion: 3,
      companionVersion: '3.6.1',
      hardwareDetails: {
        mediaCapabilities: {
          videoEncoders: [
            { codec: 'h264', hw: false, backend: 'libx264' },
            { codec: 'vp9', hw: false, backend: 'libvpx-vp9' },
            { codec: 'av1', hw: false, backend: 'libsvtav1' },
            { codec: 'hevc', hw: true, backend: 'hevc_nvenc' },
            { codec: 'vp8', hw: false, backend: 'libvpx' }
          ],
          videoDecoders: [
            { codec: 'h264', hw: true, backend: 'vaapi' },
            { codec: 'vp9', hw: false, backend: 'ffmpeg' },
            { codec: 'av1', hw: false, backend: 'dav1d' },
            { codec: 'h265', hw: true, backend: 'hevc' }
          ]
        }
      }
    },
    '10.20.0.10',
    'http'
  );

  const macDev = dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get('dev-r1-mac') as any;
  checkinMod.processAgentCheckin(
    macDev,
    {
      protocolVersion: 3,
      companionVersion: '3.6.1',
      hardwareDetails: {
        mediaCapabilities: {
          videoEncoders: [{ codec: 'h264', hw: true, backend: 'videotoolbox' }],
          videoDecoders: [{ codec: 'h264', hw: true, backend: 'videotoolbox' }]
        }
      }
    },
    '10.20.0.11',
    'http'
  );

  const linRow = dbMod.db.prepare('SELECT agent_protocol_version FROM devices WHERE id = ?').get('dev-r1-lin') as any;
  const macRow = dbMod.db.prepare('SELECT agent_protocol_version FROM devices WHERE id = ?').get('dev-r1-mac') as any;
  assert.equal(linRow.agent_protocol_version, 3);
  assert.equal(macRow.agent_protocol_version, 3);

  const hwRes = await app.inject({
    method: 'GET',
    url: '/api/devices/dev-r1-lin/hardware',
    headers: { cookie: adminCookie }
  });
  assert.equal(hwRes.statusCode, 200);
  const hw = hwRes.json();
  const encCodecs = hw.mediaCapabilities.videoEncoders.map((e: any) => e.codec);
  const decCodecs = hw.mediaCapabilities.videoDecoders.map((d: any) => d.codec);
  assert.deepEqual(encCodecs, ['h264', 'vp9', 'av1']);
  assert.deepEqual(decCodecs, ['h264', 'vp9', 'av1']);

  // Ghost Mode window ID validation in mediaHub: accepts Win32 hex (0x...) and Linux decimal X11 window IDs
  const forwarded: any[] = [];
  mediaMod.mediaHub.registerCommandSender((_id, payload) => {
    forwarded.push(payload);
    return true;
  });
  const sessId = 'sess-r1-ghost';
  (mediaMod.mediaHub as any).sessions.set(sessId, {
    sessionId: sessId,
    deviceId: 'dev-r1-lin',
    mode: 'ghost',
    viewers: new Map(),
    pendingViewers: new Set(['viewer-1']),
    ownerUserId: 'u-r1r5-admin',
    activeCodec: 'jpeg',
    createdAt: Date.now()
  });

  assert.equal(
    mediaMod.mediaHub.forwardViewerMessage(sessId, { type: 'ghost_focus_window', windowId: '0x001A2B3C' }, { actor: 'r1r5_admin', isGuest: false, viewOnly: false }),
    true
  );
  assert.equal(
    mediaMod.mediaHub.forwardViewerMessage(sessId, { type: 'ghost_close_window', windowId: '41943045' }, { actor: 'r1r5_admin', isGuest: false, viewOnly: false }),
    true
  );
  assert.equal(
    mediaMod.mediaHub.forwardViewerMessage(sessId, { type: 'ghost_focus_window', windowId: '0' }, { actor: 'r1r5_admin', isGuest: false, viewOnly: false }),
    false
  );
  assert.equal(
    mediaMod.mediaHub.forwardViewerMessage(sessId, { type: 'ghost_close_window', windowId: '123;rm -rf /' }, { actor: 'r1r5_admin', isGuest: false, viewOnly: false }),
    false
  );
  assert.equal(forwarded.length, 2);
  (mediaMod.mediaHub as any).sessions.delete(sessId);

  // Source-level invariants for C++, installers, and frontend UI parity
  const posixTel = readRepoFile('backend/posix-agent/posix_telemetry.hpp');
  assert.match(posixTel, /\\?"protocolVersion\\?":3/);
  const posixMedia = readRepoFile('backend/posix-agent/posix_media.hpp');
  assert.match(posixMedia, /dlopen\("libX11\.so\.6"/);
  assert.match(posixMedia, /_NET_CLIENT_LIST/);
  assert.match(posixMedia, /probeVideoDecoders/);
  const winMedia = readRepoFile('backend/windows-agent/win_media.hpp');
  assert.match(winMedia, /inputWorkerLoop|inputQueue/);
  const winH264 = readRepoFile('backend/windows-agent/win_h264.hpp');
  assert.match(winH264, /libx264/);
  assert.match(winH264, /enumWindowsVideoDecoders/);
  for (const tpl of [
    'backend/src/services/agent/linuxPackageBuilder.ts',
    'backend/src/services/agent/installerGenerator.ts'
  ]) {
    assert.match(readRepoFile(tpl), /ffmpeg/);
  }
  const remoteModal = readRepoFile('frontend/src/components/RemoteScreenModal.tsx');
  assert.match(remoteModal, /mouseMoveTimerRef/);
  assert.match(remoteModal, /pendingMouseMoveRef/);
  assert.match(remoteModal, /popoutHandoffRef/);
  const hwTab = readRepoFile('frontend/src/views/deviceDetail/HardwareTab.tsx');
  assert.match(hwTab, /gpu-collapsed-codecs/);
  assert.match(hwTab, /device\.os_type\s*!==\s*'macos'/);
});

// ============================================================================
// R2: Self-Updates, Preflight Count, Fleet Push, WoL Queue, Mesh Queue, Deep Scan
// ============================================================================
test('R2: Preflight excludes MeshCentral-only devices, WoL queues persistently, and Mesh queue hides unattempted devices', async () => {
  insertDeviceWithToken({ id: 'dev-r2-win', osType: 'windows', companionInstalled: 1, companionVersion: '3.6.0' });
  insertDeviceWithToken({
    id: 'dev-r2-mesh-unattempted',
    osType: 'windows',
    status: 'offline',
    companionInstalled: 0,
    companionDeployPending: 0,
    companionVersion: null
  });
  insertDeviceWithToken({
    id: 'dev-r2-mesh-queued',
    osType: 'windows',
    status: 'offline',
    companionInstalled: 0,
    companionDeployPending: 0,
    companionVersion: null
  });

  // 1) Compatible endpoints preflight excludes companion_installed = 0
  const preflight = agentSlotsMod.getAgentSlotUpdatePreflight('windows');
  const devIds = new Set(preflight.atRiskDevices.map((d) => d.id));
  assert.equal(devIds.has('dev-r2-mesh-unattempted'), false);
  assert.equal(devIds.has('dev-r2-mesh-queued'), false);
  assert.ok((preflight.unmigratedDevicesCount ?? 0) >= 2);

  // 2) MeshCentral offline migration queue + GET /api/devices exclusion
  meshMod.meshBridge.queueOfflineMigration({
    deviceId: 'dev-r2-mesh-queued',
    meshNodeId: 'node//dev-r2-mesh-queued',
    tenantId: tenantA,
    createdBy: 'r1r5_admin',
    lastError: 'Device offline; queued for auto-push.'
  });

  const listDefault = await app.inject({ method: 'GET', url: '/api/devices', headers: { cookie: adminCookie } });
  assert.equal(listDefault.statusCode, 200);
  const defaultIds = new Set((listDefault.json() as any[]).map((d) => d.id));
  assert.equal(defaultIds.has('dev-r2-win'), true);
  assert.equal(defaultIds.has('dev-r2-mesh-queued'), true);
  assert.equal(defaultIds.has('dev-r2-mesh-unattempted'), false);

  const listAll = await app.inject({
    method: 'GET',
    url: '/api/devices?includeUnattemptedMigrations=true',
    headers: { cookie: adminCookie }
  });
  assert.equal(listAll.statusCode, 200);
  const allIds = new Set((listAll.json() as any[]).map((d) => d.id));
  assert.equal(allIds.has('dev-r2-mesh-unattempted'), true);

  const queueRes = await app.inject({
    method: 'GET',
    url: '/api/migrations/meshcentral/queue',
    headers: { cookie: adminCookie }
  });
  assert.equal(queueRes.statusCode, 200);
  assert.ok((queueRes.json() as any[]).some((q) => q.device_id === 'dev-r2-mesh-queued' && q.status === 'pending_online'));

  const cancelQueueRes = await app.inject({
    method: 'DELETE',
    url: '/api/migrations/meshcentral/queue/dev-r2-mesh-queued',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(cancelQueueRes.statusCode, 200);

  // 3) Wake-on-LAN persistent queue, completion, and cancellation
  const wolQueueRes = await app.inject({
    method: 'POST',
    url: '/api/devices/dev-r2-win/enable-wol',
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(wolQueueRes.statusCode, 200);
  const wolBody = wolQueueRes.json();
  assert.equal(wolBody.queued, true);
  assert.equal(wolBody.wol_status, 'pending');
  assert.ok(wolBody.taskId);

  const taskRow = dbMod.db.prepare('SELECT * FROM agent_tasks WHERE id = ?').get(wolBody.taskId) as any;
  assert.equal(taskRow.task_type, 'enable_wol');
  assert.equal(taskRow.status, 'queued');

  checkinMod.processAgentTaskResult(taskRow, {
    status: 'completed',
    exitCode: 0,
    stdout: 'WakeOnMagicPacket enabled on Ethernet0',
    stderr: ''
  });
  const devAfterWol = dbMod.db
    .prepare('SELECT wol_status, wol_supported, wol_configured_at FROM devices WHERE id = ?')
    .get('dev-r2-win') as any;
  assert.equal(devAfterWol.wol_status, 'configured');
  assert.equal(devAfterWol.wol_supported, 1);
  assert.ok(devAfterWol.wol_configured_at);

  // Queue another WoL task and cancel it via DELETE
  const wolQueue2 = await app.inject({
    method: 'POST',
    url: '/api/devices/dev-r2-win/enable-wol',
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' }
  });
  const task2Id = wolQueue2.json().taskId;
  const wolCancel = await app.inject({
    method: 'DELETE',
    url: `/api/devices/dev-r2-win/enable-wol/${task2Id}`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(wolCancel.statusCode, 200);
  const cancelledTask = dbMod.db.prepare('SELECT status FROM agent_tasks WHERE id = ?').get(task2Id) as any;
  assert.equal(cancelledTask.status, 'cancelled');

  // 4) Structural checks: Fleet Push force:true, install-meta.json atomic update, OverviewTab wording, deep-scan UTF-8 + >512KiB capture
  const slotsUi = readRepoFile('frontend/src/views/settings/AgentSlotsSection.tsx');
  assert.match(slotsUi, /pushAgentUpdates\(\{\s*scopeTier:\s*'all',\s*osFamily:\s*family,\s*force:\s*true\s*\}\)/);
  const updaterSrc = readRepoFile('backend/src/services/updater/index.ts');
  assert.match(updaterSrc, /writeInstallMetaJson/);
  const dbSrc = readRepoFile('backend/src/db/index.ts');
  assert.ok(dbSrc.indexOf('rev-parse') < dbSrc.indexOf('install-meta.json'));
  const overviewUi = readRepoFile('frontend/src/views/deviceDetail/OverviewTab.tsx');
  assert.doesNotMatch(overviewUi, /Wake-on-LAN possible/);
  assert.match(overviewUi, /Wake-on-LAN Configured/);
  const deepScanSrc = readRepoFile('backend/src/services/tools/telemetryDeepScan.ts');
  assert.match(deepScanSrc, /\[Console\]::OutputEncoding = \[System\.Text\.Encoding\]::UTF8/);
  assert.match(deepScanSrc, /\$ProgressPreference = 'SilentlyContinue'/);
  const winCommon = readRepoFile('backend/windows-agent/vitrine-common.hpp');
  assert.match(winCommon, /waitAndCaptureProcess/);
  assert.match(winCommon, /4194304|4 \* 1024 \* 1024|maxCaptureBytes/);
});

// ============================================================================
// R3: Live Chat Attachments/Typing, 10 GiB Chunked Upload, Tasks, Registry, Popout
// ============================================================================
test('R3: Live chat attachments, safe attachment serving, typing relay, and 10 GiB chunked upload limits', async () => {
  const devId = 'dev-r3-chat';
  const devToken = insertDeviceWithToken({ id: devId, osType: 'windows' });
  const otherToken = insertDeviceWithToken({ id: 'dev-r3-other', tenantId: tenantB, osType: 'windows' });

  // 1) Tech uploads PNG image attachment
  const pngBytes = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex');
  const upRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/chat/upload`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: {
      filename: 'screen-shot.png',
      mimeType: 'image/png',
      kind: 'screenshot',
      message: 'Please check this',
      base64Data: pngBytes.toString('base64')
    }
  });
  assert.equal(upRes.statusCode, 200);
  const upMsg = upRes.json().message;
  assert.equal(upMsg.attachment_kind, 'screenshot');
  assert.ok(upMsg.attachment_url.includes(`/api/devices/${devId}/chat/attachments/${upMsg.id}`));

  // 2) Active HTML attachment from agent is sandboxed + forced attachment octet-stream
  const htmlBytes = Buffer.from('<script>alert(1)</script>');
  const agentPost = await app.inject({
    method: 'POST',
    url: '/api/agent/chat',
    headers: { 'x-vitrine-agent-token': devToken },
    payload: {
      deviceId: devId,
      sender: 'EndUser',
      message: 'Attached report',
      attachment: {
        name: '../../evil.html',
        mime: 'text/html',
        kind: 'file',
        dataB64: htmlBytes.toString('base64')
      }
    }
  });
  assert.equal(agentPost.statusCode, 200);
  const htmlMsg = agentPost.json().message;

  // Attachment auth: unauthenticated 401, cross-tenant 403, mismatched agent token 403, authorized tech & device 200
  const unauthAtt = await app.inject({ method: 'GET', url: upMsg.attachment_url });
  assert.equal(unauthAtt.statusCode, 401);

  const crossTenantAtt = await app.inject({
    method: 'GET',
    url: upMsg.attachment_url,
    headers: { cookie: otherTenantCookie }
  });
  assert.equal(crossTenantAtt.statusCode, 403);

  const wrongAgentAtt = await app.inject({
    method: 'GET',
    url: upMsg.attachment_url,
    headers: { 'x-vitrine-agent-token': otherToken }
  });
  assert.equal(wrongAgentAtt.statusCode, 403);

  const agentAtt = await app.inject({
    method: 'GET',
    url: upMsg.attachment_url,
    headers: { 'x-vitrine-agent-token': devToken }
  });
  assert.equal(agentAtt.statusCode, 200);
  assert.equal(agentAtt.headers['x-content-type-options'], 'nosniff');
  assert.match(String(agentAtt.headers['content-security-policy'] || ''), /sandbox/);

  const htmlAtt = await app.inject({
    method: 'GET',
    url: htmlMsg.attachment_url,
    headers: { cookie: techCookie }
  });
  assert.equal(htmlAtt.statusCode, 200);
  assert.equal(htmlAtt.headers['content-type'], 'application/octet-stream');
  assert.match(String(htmlAtt.headers['content-disposition'] || ''), /^attachment;/);
  assert.match(String(htmlAtt.headers['content-security-policy'] || ''), /sandbox/);

  // 3) Typing indicator & live user typing preview
  const techTypeRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/chat/typing`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: { isTyping: true }
  });
  assert.equal(techTypeRes.statusCode, 200);

  const userTypeRes = await app.inject({
    method: 'POST',
    url: '/api/agent/chat/typing-preview',
    headers: { 'x-vitrine-agent-token': devToken },
    payload: { deviceId: devId, sender: 'Alice', text: 'My printer is offline', active: true }
  });
  assert.equal(userTypeRes.statusCode, 200);

  // 4) Chunked upload limits: 5 GiB accepted, >10 GiB rejected, >65536 chunks rejected, updatedAt refreshed on chunk
  const fiveGiB = 5 * 1024 * 1024 * 1024;
  const initOk = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/files/chunked-upload/init`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: { directory: 'C:\\Temp', fileName: 'large-image.iso', totalSize: fiveGiB, totalChunks: 2560 }
  });
  assert.equal(initOk.statusCode, 200);
  assert.equal(initOk.json().maxTotalBytes, 10 * 1024 * 1024 * 1024);
  const uploadId = initOk.json().uploadId as string;

  const metaPath = path.join(tmpDataDir, 'file-staging', uploadId, 'meta.json');
  const staleMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
  staleMeta.createdAt = Date.now() - 5 * 3600_000;
  staleMeta.updatedAt = Date.now() - 10_000;
  fs.writeFileSync(metaPath, JSON.stringify(staleMeta));

  const chunkRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/files/chunked-upload/chunk?uploadId=${encodeURIComponent(uploadId)}&index=0`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1', 'content-type': 'application/octet-stream' },
    payload: Buffer.from('hello-chunk-0')
  });
  assert.equal(chunkRes.statusCode, 200);
  const touchedMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
  assert.ok(touchedMeta.updatedAt >= staleMeta.updatedAt);

  const over10GiB = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/files/chunked-upload/init`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: { directory: 'C:\\Temp', fileName: 'too-big.iso', totalSize: 10 * 1024 * 1024 * 1024 + 1, totalChunks: 6000 }
  });
  assert.equal(over10GiB.statusCode, 400);

  const overChunks = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/files/chunked-upload/init`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: { directory: 'C:\\Temp', fileName: 'many-chunks.bin', totalSize: 1024 * 1024, totalChunks: 65_537 }
  });
  assert.equal(overChunks.statusCode, 400);

  // 5) Task Scheduler hierarchical folders without \Microsoft\Windows\* exclusion + Frontend structural checks
  const execAny = deviceExecMod.deviceExecutor as any;
  const origExec = execAny.executeCommandOnNode.bind(execAny);
  let capturedTaskCmd = '';
  execAny.executeCommandOnNode = async (_id: string, cmd: string) => {
    capturedTaskCmd = cmd;
    return {
      live: true,
      exitCode: 0,
      output: JSON.stringify([
        { TaskName: 'Defender Cache', TaskPath: '\\Microsoft\\Windows\\Windows Defender\\', StateStr: 'Ready' },
        { TaskName: 'VitrineHealth', TaskPath: '\\Vitrine\\', StateStr: 'Running' }
      ])
    };
  };
  try {
    const tasks = await deviceExecMod.deviceExecutor.getScheduledTasks(devId);
    assert.ok(tasks.some((t) => t.path.includes('\\Microsoft\\Windows\\')));
    assert.doesNotMatch(capturedTaskCmd, /TaskPath\s*-notlike\s*['"]\\Microsoft\\Windows\\\*['"]/);
  } finally {
    execAny.executeCommandOnNode = origExec;
  }

  const bgTools = readRepoFile('frontend/src/components/BackgroundToolsModal.tsx');
  assert.match(bgTools, /'Upload File'/);
  assert.doesNotMatch(bgTools, /Upload\s*\(\s*2\s*MiB\s*Chunked/i);
  assert.match(bgTools, /CornerLeftUp/);
  assert.match(bgTools, /Task Scheduler Library/);
  const detailHeader = readRepoFile('frontend/src/views/deviceDetail/DeviceDetailHeader.tsx');
  assert.doesNotMatch(detailHeader, /Pop Out Dedicated Terminal/);
  const termPanel = readRepoFile('frontend/src/components/MultiTabTerminalPanel.tsx');
  assert.match(termPanel, /overlayToast|showOverlayToast/);
  const chatTab = readRepoFile('frontend/src/views/deviceDetail/ChatTab.tsx');
  assert.match(chatTab, /typing/);
});

// ============================================================================
// R4: Software Patching, 11-Brand Warranty, Network History, JIT Users, CIS Clear
// ============================================================================
test('R4: Conditional software metadata, 11-brand warranties, network classification, JIT non-admin list, and CIS clear', async () => {
  const devId = 'dev-r4-win';
  insertDeviceWithToken({
    id: devId,
    osType: 'windows',
    manufacturer: 'Dell Inc.',
    model: 'Latitude 5540',
    serial: 'DL12345'
  });

  // 1) Software inventory conditional silent_uninstall_supported / auto_patchable / available_version / update_provider
  const devRow = dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get(devId) as any;
  checkinMod.processAgentCheckin(
    devRow,
    {
      protocolVersion: 3,
      companionVersion: '3.6.1',
      interfaceName: 'Wi-Fi',
      ipAddress: '192.168.50.42',
      gatewayIp: '192.168.50.1',
      gatewayMac: 'aa:bb:cc:dd:ee:01',
      subnet: '192.168.50.0/24',
      ssid: 'Corp-WiFi',
      connectionType: 'wifi',
      installedSoftware: [
        {
          name: '7-Zip 24.06 (x64)',
          version: '24.06',
          packageManager: 'winget',
          wingetId: '7zip.7zip',
          availableVersion: '24.09',
          updateProvider: 'winget',
          uninstallCommand: 'C:\\Program Files\\7-Zip\\Uninstall.exe /S',
          silentUninstallSupported: true
        },
        {
          name: 'Custom GUI Installer',
          version: '1.0.0',
          packageManager: 'win32',
          uninstallCommand: 'C:\\Program Files\\Custom\\unins.exe',
          silentUninstallSupported: false
        }
      ]
    },
    '198.51.100.10',
    'http'
  );

  const swRows = dbMod.db
    .prepare('SELECT name, available_version, update_provider, silent_uninstall_supported, auto_patchable FROM software_inventory WHERE device_id = ?')
    .all(devId) as any[];
  const bySw = Object.fromEntries(swRows.map((r) => [r.name, r]));
  assert.equal(bySw['7-Zip 24.06 (x64)'].available_version, '24.09');
  assert.equal(bySw['7-Zip 24.06 (x64)'].update_provider, 'winget');
  assert.equal(bySw['7-Zip 24.06 (x64)'].silent_uninstall_supported, 1);
  assert.equal(bySw['7-Zip 24.06 (x64)'].auto_patchable, 1);

  assert.equal(bySw['Custom GUI Installer'].available_version, null);
  assert.equal(bySw['Custom GUI Installer'].silent_uninstall_supported, 0);
  assert.equal(bySw['Custom GUI Installer'].auto_patchable, 0);

  // Follow-up check-in after upgrading 7-Zip to 24.09 clears available_version & invalidates CVE state
  dbMod.db
    .prepare("UPDATE software_inventory SET cve_check_status = 'checked', cve_count = 1 WHERE device_id = ? AND name = '7-Zip 24.06 (x64)'")
    .run(devId);
  checkinMod.processAgentCheckin(
    devRow,
    {
      protocolVersion: 3,
      companionVersion: '3.6.1',
      interfaceName: 'Wi-Fi',
      ipAddress: '192.168.50.42',
      gatewayIp: '192.168.50.1',
      gatewayMac: 'aa:bb:cc:dd:ee:01',
      subnet: '192.168.50.0/24',
      ssid: 'Corp-WiFi',
      connectionType: 'wifi',
      installedSoftware: [
        {
          name: '7-Zip 24.06 (x64)',
          version: '24.09',
          packageManager: 'winget',
          wingetId: '7zip.7zip',
          updateProvider: 'winget',
          silentUninstallSupported: true
        }
      ]
    },
    '198.51.100.10',
    'http'
  );
  const upgradedSw = dbMod.db
    .prepare("SELECT version, available_version, cve_check_status, cve_count FROM software_inventory WHERE device_id = ? AND name = '7-Zip 24.06 (x64)'")
    .get(devId) as any;
  assert.equal(upgradedSw.version, '24.09');
  assert.equal(upgradedSw.available_version, null);
  assert.equal(upgradedSw.cve_check_status, 'not_checked');
  assert.equal(upgradedSw.cve_count, 0);

  // 2) Network History: real fields populated + unrated default + approved/rejected/unrated transitions
  const nhRes = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/network-history`,
    headers: { cookie: techCookie }
  });
  assert.equal(nhRes.statusCode, 200);
  const nhRows = nhRes.json() as any[];
  assert.equal(nhRows.length, 1);
  assert.equal(nhRows[0].connection_type, 'wifi');
  assert.equal(nhRows[0].ssid, 'Corp-WiFi');
  assert.equal(nhRows[0].gateway_mac, 'AA:BB:CC:DD:EE:01');
  assert.equal(nhRows[0].subnet, '192.168.50.0/24');
  assert.equal(nhRows[0].approval_status, 'unrated');

  const approveRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/network-history/${nhRows[0].id}/classification`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: { status: 'approved', rememberRule: true }
  });
  assert.equal(approveRes.statusCode, 200);
  const afterApprove = (
    await app.inject({ method: 'GET', url: `/api/devices/${devId}/network-history`, headers: { cookie: techCookie } })
  ).json() as any[];
  assert.equal(afterApprove[0].approval_status, 'approved');

  const rejectRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/network-history/${nhRows[0].id}/classification`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: { status: 'rejected' }
  });
  assert.equal(rejectRes.statusCode, 200);

  const resetRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/network-history/${nhRows[0].id}/classification`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' },
    payload: { status: 'unrated' }
  });
  assert.equal(resetRes.statusCode, 200);

  // 3) 11-brand OEM detection + Dell/Lenovo/HP/Microsoft mocked lookups + 7 manual_portal brands + Settings keys
  const brandSamples: Array<[string, string, string, string]> = [
    ['Dell Inc.', '2.1.0', 'Latitude 5540', 'dell'],
    ['LENOVO', 'N3FET38W', 'ThinkPad T14', 'lenovo'],
    ['HP', 'U71 Ver. 01.02', 'EliteBook 840', 'hp'],
    ['Acer', 'V1.04', 'TravelMate P4', 'acer'],
    ['ASUSTeK COMPUTER INC.', '308', 'ZenBook 14', 'asus'],
    ['Apple Inc.', '10151.1', 'MacBookPro18,1', 'apple'],
    ['Microsoft Corporation', '12.10', 'Surface Laptop 5', 'microsoft'],
    ['SAMSUNG ELECTRONICS CO., LTD.', 'P01', 'Galaxy Book3', 'samsung'],
    ['Micro-Star International Co., Ltd.', 'E16S', 'MSI Prestige 14', 'msi'],
    ['Razer', '1.05', 'Razer Blade 15', 'razer'],
    ['Framework', '03.05', 'Laptop 13', 'framework']
  ];
  for (const [mfg, bios, model, expected] of brandSamples) {
    assert.equal(warrantyMod.detectOemVendor(mfg, bios, model), expected);
  }

  // Global Admin Settings stores & redacts NVD + Microsoft Surface keys
  const putSet = await app.inject({
    method: 'PUT',
    url: '/api/settings',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      cve_nvd_api_key: 'nvd-secret-key-123',
      warranty_dell_client_id: 'dell-id',
      warranty_dell_client_secret: 'dell-secret',
      warranty_ms_tenant_id: 'ms-tenant-1',
      warranty_ms_client_id: 'ms-client-1',
      warranty_ms_client_secret: 'ms-secret-1'
    }
  });
  assert.equal(putSet.statusCode, 200);
  const getSet = await app.inject({ method: 'GET', url: '/api/settings', headers: { cookie: adminCookie } });
  assert.equal(getSet.statusCode, 200);
  const setJson = getSet.json();
  assert.equal(setJson.warranty_ms_tenant_id, 'ms-tenant-1');
  assert.equal(setJson.warranty_ms_client_id, 'ms-client-1');
  assert.equal(setJson.cve_nvd_api_key_configured, true);
  assert.equal(setJson.warranty_ms_configured, true);
  assert.equal(setJson.cve_nvd_api_key_encrypted, undefined);
  assert.equal(setJson.warranty_ms_client_secret_encrypted, undefined);

  // Mocked Dell + Lenovo public + Microsoft Surface warranty lookups
  const mkRes = (status: number, data: any): import('../src/services/warranty/index.js').WarrantyHttpResponse => ({
    ok: status >= 200 && status < 300,
    status,
    json: <T = any>() => data as T
  });
  warrantyMod.setWarrantyFetcherForTests(async (url) => {
    const parsed = new URL(url);
    if (parsed.hostname === 'apigtwb2c.us.dell.com' && parsed.pathname.startsWith('/auth')) {
      return mkRes(200, { access_token: 'dell-tok', expires_in: 3600 });
    }
    if (parsed.hostname === 'apigtwb2c.us.dell.com' && parsed.pathname.startsWith('/PROD/sbil')) {
      return mkRes(200, [
        {
          shipDate: '2024-01-15',
          entitlements: [{ startDate: '2024-01-15', endDate: '2028-01-15', serviceLevelDescription: 'ProSupport Plus' }]
        }
      ]);
    }
    if (parsed.hostname === 'pcsupport.lenovo.com') {
      return mkRes(200, {
        data: {
          baseWarranties: [{ startDate: '2024-03-01', endDate: '2027-03-01', name: 'Depot Support' }]
        }
      });
    }
    if (parsed.hostname === 'login.microsoftonline.com') {
      return mkRes(200, { access_token: 'ms-tok', expires_in: 3600 });
    }
    if (parsed.hostname === 'graph.microsoft.com') {
      return mkRes(200, {
        value: [
          {
            warrantyStartDateTime: '2024-06-01T00:00:00Z',
            warrantyExpirationDateTime: '2027-06-01T00:00:00Z',
            warrantyType: 'Microsoft Complete for Business'
          }
        ]
      });
    }
    return mkRes(404, {});
  });

  const dellRes = await warrantyMod.lookupDeviceWarranty(devId, 'r1r5_admin');
  assert.equal(dellRes.success, true);
  assert.equal(dellRes.source, 'dell_api');
  assert.equal(dellRes.warranty.warranty_expiration, '2028-01-15');

  insertDeviceWithToken({ id: 'dev-r4-len', osType: 'windows', manufacturer: 'LENOVO', model: 'ThinkPad T14', serial: 'PF123456' });
  const lenRes = await warrantyMod.lookupDeviceWarranty('dev-r4-len', 'r1r5_admin');
  assert.equal(lenRes.success, true);
  assert.equal(lenRes.source, 'lenovo_public_api');
  assert.equal(lenRes.warranty.warranty_expiration, '2027-03-01');

  insertDeviceWithToken({ id: 'dev-r4-ms', osType: 'windows', manufacturer: 'Microsoft Corporation', model: 'Surface Pro 9', serial: 'MS998877' });
  const msRes = await warrantyMod.lookupDeviceWarranty('dev-r4-ms', 'r1r5_admin');
  assert.equal(msRes.success, true);
  assert.equal(msRes.source, 'microsoft_api');
  assert.equal(msRes.warranty.warranty_expiration, '2027-06-01');

  // Honest manual_portal fallback for Apple / Framework (no fabricated expiry date)
  insertDeviceWithToken({ id: 'dev-r4-fw', osType: 'linux', manufacturer: 'Framework', model: 'Laptop 13', serial: 'FRAMW1234' });
  const fwRes = await warrantyMod.lookupDeviceWarranty('dev-r4-fw', 'r1r5_admin');
  assert.equal(fwRes.success, true);
  assert.equal(fwRes.source, 'manual_portal');
  assert.equal(fwRes.status, 'Unknown');
  assert.equal(fwRes.warranty.warranty_expiration, null);
  assert.equal(fwRes.warranty.portal_url, 'https://frame.work/support');

  // Hardware-metadata & serial-pattern auto-detection + URL serial injection
  assert.equal(
    warrantyMod.detectOemVendor('Default string', '', 'To be filled by O.E.M.', {
      hardwareDetailsJson: JSON.stringify({
        system: { motherboardVendor: 'ASUSTeK COMPUTER INC.', motherboardName: 'ROG STRIX B650E' }
      })
    }),
    'asus'
  );
  assert.equal(
    warrantyMod.detectOemVendor('To be filled by O.E.M.', '', '', {
      motherboardVendor: 'Micro-Star International Co., Ltd.'
    }),
    'msi'
  );
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'FRANBMCP01234567' }), 'framework');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: '5CD1234ABC' }), 'hp');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'PF2AB345' }), 'lenovo');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'NXA1BAA001123456789012' }), 'acer');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'M9N0CV123456789' }), 'asus');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'C02C1234MD6R' }), 'apple');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'BY2315M12345678' }), 'razer');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'Default string' }), 'other');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: '123456789' }), 'other');
  assert.equal(warrantyMod.detectOemVendor('', '', '', { serialNumber: 'ABC1234' }), 'other');

  const dellPortal = warrantyMod.buildVendorWarrantyPortalInfo('dell', 'ABC1234');
  assert.equal(dellPortal.portalUrl, 'https://www.dell.com/support/home/en-us/product-support/servicetag/ABC1234/overview');
  assert.equal(dellPortal.serialInjected, true);
  const lenovoPortal = warrantyMod.buildVendorWarrantyPortalInfo('lenovo', 'PF123456');
  assert.equal(lenovoPortal.portalUrl, 'https://pcsupport.lenovo.com/us/en/search?query=PF123456');
  assert.equal(lenovoPortal.serialInjected, true);
  const dellNoSerial = warrantyMod.buildVendorWarrantyPortalInfo('dell', '');
  assert.equal(dellNoSerial.portalUrl, 'https://www.dell.com/support/home/en-us/warrantylookup');
  assert.equal(dellNoSerial.serialInjected, false);
  const asusPortal = warrantyMod.buildVendorWarrantyPortalInfo('asus', 'M9N0CV123456789');
  assert.equal(asusPortal.portalUrl, 'https://www.asus.com/support/warranty-status-inquiry/');
  assert.equal(asusPortal.serialInjected, false);
  const fwPortal = warrantyMod.buildVendorWarrantyPortalInfo('framework', 'FRANBMCP01234567');
  assert.equal(fwPortal.portalUrl, 'https://frame.work/support');
  assert.equal(fwPortal.serialInjected, false);

  assert.equal(dellRes.warranty.portal_serial_injected, true);
  assert.ok(String(dellRes.warranty.portal_url || '').includes('/servicetag/'));
  insertDeviceWithToken({
    id: 'dev-r4-asus-sn',
    osType: 'windows',
    manufacturer: 'Default string',
    model: 'To be filled by O.E.M.',
    serial: 'M9N0CV123456789'
  });
  const asusSnRes = await warrantyMod.lookupDeviceWarranty('dev-r4-asus-sn', 'r1r5_admin');
  assert.equal(asusSnRes.warranty.vendor, 'asus');
  assert.equal(asusSnRes.warranty.vendor_display_name, 'ASUS');
  assert.equal(asusSnRes.warranty.portal_url, 'https://www.asus.com/support/warranty-status-inquiry/');
  assert.equal(asusSnRes.warranty.portal_serial_injected, false);

  // 4) JIT eligible-users endpoint & CIS L1 Clear endpoint
  const execAny = deviceExecMod.deviceExecutor as any;
  const origExec = execAny.executeCommandOnNode.bind(execAny);
  execAny.executeCommandOnNode = async () => ({
    live: true,
    exitCode: 0,
    output: '__VITRINE_JSON__\n[{"username":"jdoe","fullName":"Jane Doe"}]\n__VITRINE_END__'
  });
  try {
    const jitRes = await app.inject({
      method: 'GET',
      url: `/api/devices/${devId}/jit/eligible-users`,
      headers: { cookie: techCookie }
    });
    assert.equal(jitRes.statusCode, 200);
    assert.deepEqual(jitRes.json().users, [{ username: 'jdoe', fullName: 'Jane Doe' }]);
  } finally {
    execAny.executeCommandOnNode = origExec;
  }

  dbMod.db
    .prepare(
      `UPDATE devices SET cis_score_pct = 85.5, cis_benchmark_id = 'win11-l1', cis_last_scan_at = CURRENT_TIMESTAMP WHERE id = ?`
    )
    .run(devId);
  dbMod.db
    .prepare(
      `INSERT INTO cis_scan_runs (id, device_id, tenant_id, benchmark_id, benchmark_version, os_family, status, total_checks, passed_checks, failed_checks, score_pct)
       VALUES ('cis-run-1', ?, ?, 'win11-l1', '1.0', 'windows', 'completed', 20, 17, 3, 85.5)`
    )
    .run(devId, tenantA);
  const cisClr = await app.inject({
    method: 'DELETE',
    url: `/api/devices/${devId}/cis`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(cisClr.statusCode, 200);
  const devAfterCis = dbMod.db
    .prepare('SELECT cis_score_pct, cis_benchmark_id, cis_last_scan_at FROM devices WHERE id = ?')
    .get(devId) as any;
  assert.equal(devAfterCis.cis_score_pct, null);
  assert.equal(devAfterCis.cis_benchmark_id, null);
  assert.equal(devAfterCis.cis_last_scan_at, null);
  assert.equal(
    (dbMod.db.prepare('SELECT COUNT(*) AS c FROM cis_scan_runs WHERE device_id = ?').get(devId) as any).c,
    0
  );

  // Frontend R4 checks
  const historyUi = readRepoFile('frontend/src/views/deviceDetail/HistoryTab.tsx');
  assert.doesNotMatch(historyUi, /Wired Corporate Ethernet/);
  assert.match(historyUi, /Approve/);
  assert.match(historyUi, /Not Approved/);
  assert.match(historyUi, /OEM Vendor Catalog/);
  const swUi = readRepoFile('frontend/src/views/deviceDetail/SoftwareTab.tsx');
  assert.match(swUi, /new-version-subtle/);
  assert.match(swUi, /silent_uninstall_supported/);
  const jitUi = readRepoFile('frontend/src/views/deviceDetail/DeviceComplianceJitTab.tsx');
  assert.match(jitUi, /Clear Results/);
  assert.match(jitUi, /eligibleUsers\.map/);
});

// ============================================================================
// R5: Global No-Cache Headers, Tab Headers Without Counts, Placeholder & Corners
// ============================================================================
test('R5: Strict no-cache headers, self-unregistering sw.js, clean tab headers, placeholder, and table corner rounding', async () => {
  for (const url of ['/api/health', '/api/devices', '/api/settings']) {
    const res = await app.inject({ method: 'GET', url, headers: { cookie: adminCookie } });
    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['cache-control'], 'no-store, no-cache, must-revalidate, max-age=0', `${url} Cache-Control`);
    assert.equal(res.headers.pragma, 'no-cache');
    assert.equal(res.headers.expires, '0');
    assert.equal(res.headers.etag, undefined);
  }

  const swJs = readRepoFile('frontend/public/sw.js');
  assert.match(swJs, /caches\s*\.keys/);
  assert.match(swJs, /registration\.unregister/);
  const mainTsx = readRepoFile('frontend/src/main.tsx');
  assert.match(mainTsx, /getRegistrations/);
  assert.match(mainTsx, /unregister/);

  const detailView = readRepoFile('frontend/src/views/DeviceDetailView.tsx');
  assert.doesNotMatch(detailView, />Software\s*\(/);
  assert.doesNotMatch(detailView, />Performance &amp; Graphs\s*\(/);
  assert.doesNotMatch(detailView, />Live End-User Chat\s*\(/);

  const usersUi = readRepoFile('frontend/src/views/settings/UsersClientsTab.tsx');
  assert.doesNotMatch(usersUi, /Password \(10\+ chars\), or leave empty to email an invite/);

  const css = readRepoFile('frontend/src/styles/components.css');
  assert.match(css, /\.table-wrapper[\s\S]*overflow:\s*hidden|thead tr:first-child th:first-child/);
});

// ============================================================================
// Gate 2 Regression Fixes: Checkin, SocketHub, Multipart, WoL, Mesh, Warranty
// ============================================================================
test('Gate 2 regressions: top-level codecs, quoted x86 uninstall, chat_typing preservation, multipart MIME, WoL hydration/dedup, Mesh offline/recovery, MacBookAir10,1', async () => {
  // 1) Top-level videoEncoders/videoDecoders merged on POSIX HTTP fallback checkin (no hardwareDetails)
  const linToken = insertDeviceWithToken({ id: 'dev-g2-lin', osType: 'linux', osVersion: 'Debian 12' });
  const linDev = dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get('dev-g2-lin') as any;
  checkinMod.processAgentCheckin(
    linDev,
    {
      protocolVersion: 3,
      companionVersion: '3.6.1',
      videoEncoders: [{ codec: 'h264', hw: false, backend: 'libx264' }],
      videoDecoders: [{ codec: 'vp9', hw: false, backend: 'libvpx-vp9' }]
    },
    '10.30.0.5',
    'http'
  );
  const linHw = (
    await app.inject({ method: 'GET', url: '/api/devices/dev-g2-lin/hardware', headers: { cookie: adminCookie } })
  ).json();
  assert.deepEqual(
    linHw.mediaCapabilities.videoEncoders.map((e: any) => e.codec),
    ['h264']
  );
  assert.deepEqual(
    linHw.mediaCapabilities.videoDecoders.map((d: any) => d.codec),
    ['vp9']
  );

  // 2) Quoted "C:\Program Files (x86)\..." QuietUninstallString, auto_patchable preservation, & mesh migration completion
  const winId = 'dev-g2-win';
  const winToken = insertDeviceWithToken({
    id: winId,
    osType: 'windows',
    companionInstalled: 0,
    companionDeployPending: 1
  });
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO mesh_migration_queue (device_id, mesh_node_id, tenant_id, status)
       VALUES (?, ?, ?, 'pending_online')`
    )
    .run(winId, `node//${winId}`, tenantA);

  const winDev = dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get(winId) as any;
  checkinMod.processAgentCheckin(
    winDev,
    {
      protocolVersion: 3,
      companionVersion: '3.6.1',
      installedSoftware: [
        {
          name: 'Notepad++ (64-bit x64)',
          version: '8.7.5',
          packageManager: 'winget',
          wingetId: 'Notepad++.Notepad++',
          updateProvider: 'winget',
          availableVersion: '8.8.2',
          quietUninstallString: '"C:\\Program Files (x86)\\Notepad++\\uninstall.exe" /S'
        }
      ]
    },
    '10.30.0.6',
    'http'
  );
  const swAfter1 = dbMod.db
    .prepare(
      "SELECT uninstall_command, silent_uninstall_supported, auto_patchable, update_provider FROM software_inventory WHERE device_id = ? AND name = 'Notepad++ (64-bit x64)'"
    )
    .get(winId) as any;
  assert.equal(swAfter1.silent_uninstall_supported, 1);
  assert.equal(swAfter1.auto_patchable, 1);
  assert.equal(swAfter1.update_provider, 'winget');
  assert.match(swAfter1.uninstall_command, /Program Files \(x86\)/);

  // Native checkin cleared companion_deploy_pending and completed mesh_migration_queue
  const devAfterNative = dbMod.db
    .prepare('SELECT companion_installed, companion_deploy_pending FROM devices WHERE id = ?')
    .get(winId) as any;
  assert.equal(devAfterNative.companion_installed, 1);
  assert.equal(devAfterNative.companion_deploy_pending, 0);
  const mqDone = dbMod.db.prepare('SELECT status FROM mesh_migration_queue WHERE device_id = ?').get(winId) as any;
  assert.equal(mqDone.status, 'completed');

  // Periodic checkin omitting updateProvider preserves auto_patchable & update_provider & silent_uninstall_supported
  checkinMod.processAgentCheckin(
    dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get(winId) as any,
    {
      protocolVersion: 3,
      companionVersion: '3.6.1',
      installedSoftware: [
        {
          name: 'Notepad++ (64-bit x64)',
          version: '8.7.5',
          packageManager: 'win32',
          uninstallCommand: '"C:\\Program Files (x86)\\Notepad++\\uninstall.exe"'
        }
      ]
    },
    '10.30.0.6',
    'http'
  );
  const swAfter2 = dbMod.db
    .prepare(
      "SELECT silent_uninstall_supported, auto_patchable, update_provider FROM software_inventory WHERE device_id = ? AND name = 'Notepad++ (64-bit x64)'"
    )
    .get(winId) as any;
  assert.equal(swAfter2.silent_uninstall_supported, 1);
  assert.equal(swAfter2.auto_patchable, 1);
  assert.equal(swAfter2.update_provider, 'winget');

  // 3) socketHub chat_typing (isTyping: true, no text) does NOT overwrite active chat_typing_preview text
  class MockWs extends EventEmitter {
    public readyState = 1;
    public bufferedAmount = 0;
    public send(_d: string | Buffer): void {}
    public ping(): void {}
    public close(): void {
      this.readyState = 3;
    }
  }
  const mockSock = new MockWs();
  socketHubMod.agentSocketHub.handleConnection(mockSock as any, {
    headers: { 'x-vitrine-device-id': 'dev-g2-lin', 'x-vitrine-agent-token': linToken },
    query: {},
    ip: '127.0.0.1'
  } as any);
  mockSock.emit(
    'message',
    Buffer.from(JSON.stringify({ type: 'chat_typing_preview', sender: 'Bob', text: 'Help with VPN', active: true }))
  );
  mockSock.emit('message', Buffer.from(JSON.stringify({ type: 'chat_typing', sender: 'Bob', isTyping: true })));
  const preview = socketHubMod.agentSocketHub.getLatestChatTypingPreview('dev-g2-lin');
  assert.equal(preview?.active, true);
  assert.equal(preview?.text, 'Help with VPN');
  socketHubMod.agentSocketHub.disconnectDevice('dev-g2-lin', 1000, 'gate2 test done');

  // 4) Mixed-case multipart/form-data boundary + text/html; charset=utf-8 MIME param stripping
  const boundary = '----VitrineChatBoundary1234abcd';
  const mpBody = Buffer.from(
    [
      `--${boundary}`,
      'Content-Disposition: form-data; name="deviceId"',
      '',
      winId,
      `--${boundary}`,
      'Content-Disposition: form-data; name="sender"',
      '',
      'EndUser',
      `--${boundary}`,
      'Content-Disposition: form-data; name="message"',
      '',
      'Mixed boundary attachment',
      `--${boundary}`,
      'Content-Disposition: form-data; name="file"; filename="report.html"',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<html><body><script>alert(1)</script></body></html>',
      `--${boundary}--`,
      ''
    ].join('\r\n'),
    'utf8'
  );
  const mpRes = await app.inject({
    method: 'POST',
    url: '/api/agent/chat',
    headers: {
      'x-vitrine-agent-token': winToken,
      'content-type': `multipart/form-data; boundary=${boundary}`
    },
    payload: mpBody
  });
  assert.equal(mpRes.statusCode, 200);
  const mpMsg = mpRes.json().message;
  assert.ok(mpMsg.attachment_url);
  const mpGet = await app.inject({ method: 'GET', url: mpMsg.attachment_url, headers: { cookie: techCookie } });
  assert.equal(mpGet.statusCode, 200);
  assert.equal(mpGet.headers['content-type'], 'application/octet-stream');
  assert.match(String(mpGet.headers['content-disposition'] || ''), /^attachment;/);

  // 5) Duplicate POST /enable-wol returns alreadyQueued: true + GET /api/devices/:id hydrates pending_wol_task_id & latest_wol_task
  const wol1 = await app.inject({
    method: 'POST',
    url: `/api/devices/${winId}/enable-wol`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(wol1.statusCode, 200);
  const wol1Id = wol1.json().taskId;
  assert.ok(wol1Id);

  const wol2 = await app.inject({
    method: 'POST',
    url: `/api/devices/${winId}/enable-wol`,
    headers: { cookie: techCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(wol2.statusCode, 200);
  assert.equal(wol2.json().alreadyQueued, true);
  assert.equal(wol2.json().taskId, wol1Id);
  const wolRowCount = (
    dbMod.db
      .prepare("SELECT COUNT(*) AS c FROM agent_tasks WHERE device_id = ? AND task_type = 'enable_wol' AND status IN ('queued', 'dispatched')")
      .get(winId) as any
  ).c;
  assert.equal(wolRowCount, 1);

  const devDetailRes = await app.inject({
    method: 'GET',
    url: `/api/devices/${winId}`,
    headers: { cookie: techCookie }
  });
  assert.equal(devDetailRes.statusCode, 200);
  const devDetail = devDetailRes.json();
  assert.equal(devDetail.pending_wol_task_id, wol1Id);
  assert.equal(devDetail.latest_wol_task?.id, wol1Id);
  assert.equal(devDetail.latest_wol_task?.status, 'queued');

  // 6) MeshCentral handleNodeOnlineStateChange(false) + recoverStaleMigrationQueue()
  insertDeviceWithToken({
    id: 'dev-g2-mesh-unmig',
    osType: 'windows',
    status: 'online',
    companionInstalled: 0,
    companionDeployPending: 1
  });
  insertDeviceWithToken({
    id: 'dev-g2-mesh-mig',
    osType: 'windows',
    status: 'online',
    companionInstalled: 1,
    companionDeployPending: 0
  });
  meshMod.meshBridge.handleNodeOnlineStateChange('node//dev-g2-mesh-unmig', false);
  meshMod.meshBridge.handleNodeOnlineStateChange('node//dev-g2-mesh-mig', false);
  assert.equal(
    (dbMod.db.prepare('SELECT status FROM devices WHERE id = ?').get('dev-g2-mesh-unmig') as any).status,
    'offline'
  );
  assert.equal(
    (dbMod.db.prepare('SELECT status FROM devices WHERE id = ?').get('dev-g2-mesh-mig') as any).status,
    'online'
  );

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO mesh_migration_queue (device_id, mesh_node_id, tenant_id, status)
       VALUES ('dev-g2-mesh-unmig', 'node//dev-g2-mesh-unmig', ?, 'deploying')`
    )
    .run(tenantA);
  meshMod.meshBridge.recoverStaleMigrationQueue();
  assert.equal(
    (dbMod.db.prepare("SELECT status FROM mesh_migration_queue WHERE device_id = 'dev-g2-mesh-unmig'").get() as any).status,
    'pending_online'
  );
  meshMod.meshBridge.stopMigrationQueueMonitor();

  // 7) Apple MacBookAir10,1 OEM detection
  assert.equal(warrantyMod.detectOemVendor('', '', 'MacBookAir10,1'), 'apple');
});
