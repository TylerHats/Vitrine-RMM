import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import Fastify, { type FastifyInstance } from 'fastify';
import fastifyWebsocket from '@fastify/websocket';
import rateLimit from '@fastify/rate-limit';
import { buildGlobalRateLimitOptions, claimRateLimitRegistration } from '../src/routes/api/rateLimiting.js';
import WebSocket from 'ws';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-remed-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-remediation-32b';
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
let socketHubMod: typeof import('../src/services/agent/socketHub.js');
let endpointBackupsMod: typeof import('../src/services/backup/endpointBackups.js');
let mediaHubMod: typeof import('../src/services/media/mediaHub.js');
let updaterMod: typeof import('../src/services/updater/index.js');
let agentRolloutMod: typeof import('../src/services/updater/agentRollout.js');

let adminCookie = '';
let adminSessionToken = '';
let adminUserId = '';
const baseTenantId = 't-remed-org';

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

class MockAgentSocket extends EventEmitter {
  public readyState = 1;
  public bufferedAmount = 0;
  public sentJson: Array<Record<string, any>> = [];
  public sentBinary: Buffer[] = [];
  public closeArgs: { code?: number; reason?: string } | null = null;
  public onJsonSent?: (msg: Record<string, any>) => void;

  public send(data: string | Buffer, opts?: { binary?: boolean }): void {
    if (opts?.binary || Buffer.isBuffer(data)) {
      const buf = Buffer.isBuffer(data) ? Buffer.from(data) : Buffer.from(data, 'utf8');
      this.sentBinary.push(buf);
      return;
    }
    const parsed = JSON.parse(String(data)) as Record<string, any>;
    this.sentJson.push(parsed);
    this.onJsonSent?.(parsed);
  }

  public ping(): void {
    // No-op for mock agent socket
  }

  public close(code?: number, reason?: string): void {
    this.readyState = 3;
    this.closeArgs = { code, reason };
    this.emit('close');
  }

  public terminate(): void {
    this.readyState = 3;
    this.emit('close');
  }
}

function buildTestVft1Frame(transferId: string, flags: number, seq: number, offset: bigint, payload: Buffer): Buffer {
  const tidBuf = Buffer.from(transferId, 'utf8');
  const out = Buffer.allocUnsafe(18 + tidBuf.length + payload.length);
  out.write('VFT1', 0, 4, 'ascii');
  out[4] = flags & 0xff;
  out[5] = tidBuf.length;
  tidBuf.copy(out, 6);
  out.writeUInt32BE(seq >>> 0, 6 + tidBuf.length);
  out.writeBigUInt64BE(offset, 10 + tidBuf.length);
  if (payload.length > 0) {
    payload.copy(out, 18 + tidBuf.length);
  }
  return out;
}

function readStreamToBuffer(stream: NodeJS.ReadableStream): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    stream.on('data', (c: Buffer | string) => {
      chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    });
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

function seedConnectedVftAgent(deviceId: string, rawToken: string): MockAgentSocket {
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        agent_auth_token, agent_token_hash, companion_version, agent_protocol_version
      ) VALUES (?, ?, ?, ?, 'linux', 'online', 'active', ?, ?, '3.2.0', 3)`
    )
    .run(
      deviceId,
      `node//${deviceId}`,
      baseTenantId,
      `${deviceId}-host`,
      vault.encryptVaultSecret(rawToken),
      vault.computeAgentTokenHash(rawToken)
    );

  const sock = new MockAgentSocket();
  socketHubMod.agentSocketHub.handleConnection(sock, {
    headers: { 'x-vitrine-agent-token': rawToken, 'x-vitrine-device-id': deviceId },
    query: {},
    ip: '127.0.0.1'
  } as any);

  sock.emit(
    'message',
    JSON.stringify({
      type: 'hello',
      version: '3.2.0',
      protocolVersion: 3,
      capabilities: ['vft1']
    }),
    false
  );
  return sock;
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  auditMod = await import('../src/services/audit/index.js');
  socketHubMod = await import('../src/services/agent/socketHub.js');
  endpointBackupsMod = await import('../src/services/backup/endpointBackups.js');
  mediaHubMod = await import('../src/services/media/mediaHub.js');
  updaterMod = await import('../src/services/updater/index.js');
  agentRolloutMod = await import('../src/services/updater/agentRollout.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'Remediation Corp', 'remed-corp', 'ops@remed.test', 'active')"
    )
    .run(baseTenantId);

  app = Fastify({ bodyLimit: 16 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  // Bootstrap initial super admin + verify TOTP
  const setupRes = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: {
      setupCode: 'TEST-SETUP-CODE-0001',
      username: 'remedadmin',
      email: 'remedadmin@remed.test',
      password: 'Str0ng!RemedAdmin99'
    }
  });
  assert.equal(setupRes.statusCode, 200);
  const setupBody = setupRes.json() as { user: { id: string }; totpSecret: string };
  adminUserId = setupBody.user.id;
  adminSessionToken = extractCookieValue(setupRes.headers['set-cookie'], 'vitrine_session');
  adminCookie = `vitrine_session=${adminSessionToken}`;
  assert.ok(adminSessionToken);

  const step = Math.floor(Date.now() / 1000 / 30);
  const verifyRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { code: vault.generateTotpForStep(setupBody.totpSecret, step), totpOnly: true }
  });
  assert.equal(verifyRes.statusCode, 200);

  // Ephemeral WebSocket server matching server.ts /ws/agent & /ws/media/:sessionId auth gates
  wsApp = Fastify();
  await wsApp.register(fastifyWebsocket);
  if (claimRateLimitRegistration(wsApp)) {
    await wsApp.register(rateLimit, buildGlobalRateLimitOptions());
  }
  wsApp.get('/ws/agent', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    socketHubMod.agentSocketHub.handleConnection(socket, req);
  });
  wsApp.get('/ws/media/:sessionId', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    const params = (req.params || {}) as { sessionId?: string };
    const sessionId = String(params.sessionId || '').trim();
    const sess = mediaHubMod.mediaHub.getSession(sessionId);
    if (!sess) {
      socket.close(1008, 'Media session not found or expired');
      return;
    }
    const query = (req.query || {}) as Record<string, string>;
    const authCtx = authMod.extractAuthContext(req);
    const ticketAuth = !authCtx && query.ticket ? authMod.extractWsTicketAuth(query.ticket) : null;
    const authedUser = authCtx?.user || ticketAuth?.user || null;
    const sessionTokenHash = authCtx?.tokenHash || ticketAuth?.sessionTokenHash || null;
    if (!authedUser || !sessionTokenHash) {
      socket.close(1008, 'Authentication required');
      return;
    }
    mediaHubMod.mediaHub.attachViewer(sessionId, socket);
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
    socketHubMod?.agentSocketHub.shutdown();
  } catch {}
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. VFT1 binary framing performs exact header/payload round-trip for flags 0x00 and 0x01 EOF', async () => {
  const devId = 'dev-vft-roundtrip';
  const sock = seedConnectedVftAgent(devId, 'tok-vft-roundtrip-secret');
  assert.equal(socketHubMod.agentSocketHub.isNativeVftCapable(devId), true);

  // Outbound upload frame encoding check (VFT1 header + uint32 BE seq + uint64 BE offset + binary payload)
  const chunk0 = Buffer.alloc(128 * 1024);
  for (let i = 0; i < chunk0.length; i++) chunk0[i] = i & 0xff;
  const chunk1 = Buffer.from([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0xde, 0xad, 0xbe, 0xef]);
  const uploadFull = Buffer.concat([chunk0, chunk1]);
  const uploadSha = crypto.createHash('sha256').update(uploadFull).digest('hex');

  sock.onJsonSent = (msg) => {
    if (msg.type === 'ft_open_write') {
      sock.emit(
        'message',
        JSON.stringify({
          type: 'ft_ack',
          transferId: msg.transferId,
          ok: true,
          chunkSize: 128 * 1024,
          credits: 8
        }),
        false
      );
    } else if (msg.type === 'ft_finish') {
      sock.emit(
        'message',
        JSON.stringify({
          type: 'ft_complete',
          transferId: msg.transferId,
          ok: true,
          bytesWritten: uploadFull.length,
          sha256: uploadSha
        }),
        false
      );
    }
  };

  const upRes = await socketHubMod.agentSocketHub.streamUploadFileToAgent(
    devId,
    '/tmp/vft-upload.bin',
    Readable.from([chunk0, chunk1]),
    uploadFull.length,
    uploadSha
  );
  assert.equal(upRes.bytesWritten, uploadFull.length);
  assert.equal(upRes.sha256, uploadSha);
  assert.equal(sock.sentBinary.length, 2);

  const expectedOffsets = [0n, BigInt(chunk0.length)];
  const expectedChunks = [chunk0, chunk1];
  for (let seq = 0; seq < 2; seq++) {
    const frame = sock.sentBinary[seq];
    assert.equal(frame.subarray(0, 4).toString('ascii'), 'VFT1');
    assert.equal(frame[4], 0x00);
    const tidLen = frame[5];
    assert.ok(tidLen > 0 && tidLen <= 128);
    const tid = frame.subarray(6, 6 + tidLen).toString('utf8');
    assert.ok(tid.startsWith('ftu-'));
    assert.equal(frame.readUInt32BE(6 + tidLen), seq);
    assert.equal(frame.readBigUInt64BE(10 + tidLen), expectedOffsets[seq]);
    assert.deepEqual(frame.subarray(18 + tidLen), expectedChunks[seq]);
  }

  // Inbound download frame parsing check (flags 0x00 data chunk + 0x01 EOF chunk)
  const dlPart0 = Buffer.from([0x00, 0x10, 0x20, 0x88, 0xff, 0x41, 0x42]);
  const dlPart1 = Buffer.from([0x99, 0xaa, 0x00, 0x55, 0x0d, 0x0a]);
  const dlExpected = Buffer.concat([dlPart0, dlPart1]);
  const dlSha = crypto.createHash('sha256').update(dlExpected).digest('hex');

  let activeDlTid = '';
  sock.onJsonSent = (msg) => {
    if (msg.type === 'ft_open_read') {
      activeDlTid = String(msg.transferId);
      sock.emit(
        'message',
        JSON.stringify({
          type: 'ft_meta',
          transferId: activeDlTid,
          ok: true,
          size: dlExpected.length,
          totalSize: dlExpected.length,
          sha256: dlSha
        }),
        false
      );
      queueMicrotask(() => {
        sock.emit('message', buildTestVft1Frame(activeDlTid, 0x00, 0, 0n, dlPart0), true);
        sock.emit('message', buildTestVft1Frame(activeDlTid, 0x01, 1, BigInt(dlPart0.length), dlPart1), true);
      });
    }
  };

  const dl = await socketHubMod.agentSocketHub.streamDownloadFileFromAgent(devId, '/tmp/vft-download.bin');
  const dlReceived = await readStreamToBuffer(dl.stream);
  assert.deepEqual(dlReceived, dlExpected);

  // Verify uint64 BE offset above 32-bit boundary (> 4 GiB)
  const highOffset = 0x1_0000_0000n; // 4294967296n
  const highPayload = Buffer.from([0xca, 0xfe, 0xba, 0xbe]);
  const highSha = crypto.createHash('sha256').update(highPayload).digest('hex');
  sock.onJsonSent = (msg) => {
    if (msg.type === 'ft_open_read') {
      const tid = String(msg.transferId);
      sock.emit(
        'message',
        JSON.stringify({
          type: 'ft_meta',
          transferId: tid,
          ok: true,
          size: highPayload.length,
          totalSize: Number(highOffset) + highPayload.length,
          sha256: highSha
        }),
        false
      );
      queueMicrotask(() => {
        sock.emit('message', buildTestVft1Frame(tid, 0x01, 0, highOffset, highPayload), true);
      });
    }
  };
  const dlHigh = await socketHubMod.agentSocketHub.streamDownloadFileFromAgent(
    devId,
    '/tmp/vft-high-offset.bin',
    Number(highOffset),
    highPayload.length
  );
  assert.deepEqual(await readStreamToBuffer(dlHigh.stream), highPayload);
});

test('2. VFT1 binary framing cleanly rejects truncated headers, bad magic, invalid tidLen (0 / >128), and bounds mismatches', async () => {
  const devId = 'dev-vft-malformed';
  const sock = seedConnectedVftAgent(devId, 'tok-vft-malformed-secret');

  const validPayload = Buffer.from([0xde, 0xad, 0xbe, 0xef]);
  const validSha = crypto.createHash('sha256').update(validPayload).digest('hex');
  let dlTid = '';

  sock.onJsonSent = (msg) => {
    if (msg.type === 'ft_open_read') {
      dlTid = String(msg.transferId);
      sock.emit(
        'message',
        JSON.stringify({
          type: 'ft_meta',
          transferId: dlTid,
          ok: true,
          size: validPayload.length,
          totalSize: validPayload.length,
          sha256: validSha
        }),
        false
      );
    }
  };

  const dl = await socketHubMod.agentSocketHub.streamDownloadFileFromAgent(devId, '/tmp/vft-malformed.bin');
  const streamPromise = readStreamToBuffer(dl.stream);

  // 1) Truncated header (< 18 bytes)
  sock.emit('message', Buffer.from('VFT1\x00\x04abcd', 'latin1'), true);

  // 2) Bad magic ("VFT2" >= 18 bytes)
  const badMagic = buildTestVft1Frame(dlTid, 0x01, 0, 0n, validPayload);
  badMagic.write('VFT2', 0, 4, 'ascii');
  sock.emit('message', badMagic, true);

  // 3) tidLen === 0
  const zeroTid = Buffer.alloc(24, 0);
  zeroTid.write('VFT1', 0, 4, 'ascii');
  zeroTid[4] = 0x00;
  zeroTid[5] = 0;
  sock.emit('message', zeroTid, true);

  // 4) tidLen > 128
  const overTid = Buffer.alloc(160, 0x41);
  overTid.write('VFT1', 0, 4, 'ascii');
  overTid[4] = 0x00;
  overTid[5] = 129;
  sock.emit('message', overTid, true);

  // 5) Bounds mismatch (18 + tidLen > buf.length)
  const boundsMismatch = Buffer.alloc(30, 0x42);
  boundsMismatch.write('VFT1', 0, 4, 'ascii');
  boundsMismatch[4] = 0x00;
  boundsMismatch[5] = 40;
  sock.emit('message', boundsMismatch, true);

  // None of the invalid frames should have poisoned seq/offset; valid EOF frame still succeeds cleanly
  sock.emit('message', buildTestVft1Frame(dlTid, 0x01, 0, 0n, validPayload), true);
  const received = await streamPromise;
  assert.deepEqual(received, validPayload);

  // Also verify out-of-order seq/offset rejects the download stream cleanly with VftTransferError
  const dl2 = await socketHubMod.agentSocketHub.streamDownloadFileFromAgent(devId, '/tmp/vft-ooo.bin');
  const oooPromise = readStreamToBuffer(dl2.stream);
  sock.emit('message', buildTestVft1Frame(dlTid, 0x00, 5, 0n, validPayload), true);
  await assert.rejects(oooPromise, (err: any) => {
    assert.equal(err instanceof socketHubMod.VftTransferError, true);
    assert.match(err.message, /Out-of-order VFT1 frame/i);
    return true;
  });
});

test('3. assertSafeRestoreTargetPath rejects protected OS paths, UNC/device paths & traversal while allowing safe restore directories', async () => {
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO backup_storage_targets (
        id, tenant_id, name, target_type, endpoint_or_path, bucket_or_share, username, secret_encrypted, restic_password_encrypted
      ) VALUES ('bkp-tgt-remed', ?, 'Local Test Target', 'local', '/var/backups/restic', '', '', '', ?)`
    )
    .run(baseTenantId, vault.encryptVaultSecret('restic-test-pass'));

  const posixDev = {
    id: 'dev-bkp-posix',
    tenant_id: baseTenantId,
    hostname: 'lnx-bkp-01',
    os_type: 'linux',
    status: 'offline'
  };
  const winDev = {
    id: 'dev-bkp-win',
    tenant_id: baseTenantId,
    hostname: 'win-bkp-01',
    os_type: 'windows',
    status: 'offline'
  };

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state)
       VALUES (?, 'node//bkp-posix', ?, ?, 'linux', 'offline', 'active'),
              (?, 'node//bkp-win', ?, ?, 'windows', 'offline', 'active')`
    )
    .run(posixDev.id, baseTenantId, posixDev.hostname, winDev.id, baseTenantId, winDev.hostname);

  const rejectedPosix = ['//etc', '/etc/passwd', '/usr/bin', '/bin', '/home/test/../etc', '../restore'];
  for (const unsafePath of rejectedPosix) {
    await assert.rejects(
      endpointBackupsMod.restoreEndpointResticSnapshot({
        device: posixDev,
        targetId: 'bkp-tgt-remed',
        snapshotId: 'snap123',
        restorePath: unsafePath,
        actorUsername: 'remedadmin'
      }),
      /Refusing to restore|traversal|valid target restore/i,
      `Expected POSIX restore path '${unsafePath}' to be rejected`
    );
  }

  const rejectedWindows = [
    '\\\\?\\C:\\Windows\\System32',
    'C:\\Windows\\System32',
    'C:\\Users\\LocalUser\\..\\..\\Windows\\System32',
    '\\\\fileserver\\share\\restore'
  ];
  for (const unsafePath of rejectedWindows) {
    await assert.rejects(
      endpointBackupsMod.restoreEndpointResticSnapshot({
        device: winDev,
        targetId: 'bkp-tgt-remed',
        snapshotId: 'snap123',
        restorePath: unsafePath,
        actorUsername: 'remedadmin'
      }),
      /Refusing|UNC|traversal|valid target restore/i,
      `Expected Windows restore path '${unsafePath}' to be rejected`
    );
  }

  // Safe restore targets pass path validation cleanly (offline device returns { success: false })
  const safePosixRes = await endpointBackupsMod.restoreEndpointResticSnapshot({
    device: posixDev,
    targetId: 'bkp-tgt-remed',
    snapshotId: 'snap123',
    restorePath: '/home/test/restore',
    actorUsername: 'remedadmin'
  });
  assert.equal(safePosixRes.success, false);

  const safeWinRes = await endpointBackupsMod.restoreEndpointResticSnapshot({
    device: winDev,
    targetId: 'bkp-tgt-remed',
    snapshotId: 'snap123',
    restorePath: 'C:\\Users\\LocalUser\\Restores',
    actorUsername: 'remedadmin'
  });
  assert.equal(safeWinRes.success, false);
});

test('4. mediaHub Ghost launcher allows vetted admin tools/applets and rejects shell injection metacharacters', async () => {
  const sentToAgent: Array<{ deviceId: string; payload: Record<string, any> }> = [];
  mediaHubMod.mediaHub.registerCommandSender((deviceId, payload) => {
    sentToAgent.push({ deviceId, payload });
    return true;
  });

  const devId = 'dev-media-ghost';
  const sessionId = 'sess-ghost-remed';
  mediaHubMod.mediaHub.createMediaSession({
    sessionId,
    deviceId: devId,
    mode: 'ghost',
    technician: 'remedadmin',
    recordingEnabled: false
  });
  sentToAgent.length = 0;

  // Vetted Ghost apps and explicit .msi / Unix paths allowed
  const allowedCommands = [
    'control.exe',
    'appwiz.cpl',
    'services.msc',
    'msiexec',
    'msiexec.exe',
    'C:\\Temp\\patch.msi',
    'regedit.exe',
    'explorer.exe',
    '/usr/bin/xterm'
  ];
  for (const cmd of allowedCommands) {
    const ok = mediaHubMod.mediaHub.forwardViewerMessage(
      sessionId,
      { type: 'ghost_launch', command: cmd },
      { isGuest: false, viewOnly: false, isGhostPermitted: true, actor: 'remedadmin' }
    );
    assert.equal(ok, true, `Expected Ghost launcher to allow '${cmd}'`);
  }
  assert.equal(sentToAgent.length, allowedCommands.length);
  for (let i = 0; i < allowedCommands.length; i++) {
    assert.equal(sentToAgent[i].payload.type, 'ghost_launch');
    assert.equal(sentToAgent[i].payload.command, allowedCommands[i]);
  }

  // Shell injection metacharacters, traversal & unallowlisted multi-arg commands rejected
  sentToAgent.length = 0;
  const rejectedCommands = [
    'control.exe; calc.exe',
    'explorer.exe | whoami',
    'regedit.exe $(id)',
    'notepad.exe `id`',
    'services.msc && net user',
    'C:\\Temp\\..\\evil.exe',
    'cmd.exe\nwhoami',
    'msiexec /i C:\\Temp\\patch.msi'
  ];
  for (const badCmd of rejectedCommands) {
    const ok = mediaHubMod.mediaHub.forwardViewerMessage(
      sessionId,
      { type: 'ghost_launch', command: badCmd },
      { isGuest: false, viewOnly: false, isGhostPermitted: true, actor: 'remedadmin' }
    );
    assert.equal(ok, false, `Expected Ghost launcher to reject '${badCmd}'`);
  }
  assert.equal(sentToAgent.length, 0);

  // Guest and view-only contexts cannot trigger ghost_launch
  assert.equal(
    mediaHubMod.mediaHub.forwardViewerMessage(
      sessionId,
      { type: 'ghost_launch', command: 'control.exe' },
      { isGuest: true, isGhostPermitted: true, actor: 'guest' }
    ),
    false
  );
  assert.equal(
    mediaHubMod.mediaHub.forwardViewerMessage(
      sessionId,
      { type: 'ghost_launch', command: 'control.exe' },
      { isGuest: false, viewOnly: true, isGhostPermitted: true, actor: 'remedadmin' }
    ),
    false
  );

  await mediaHubMod.mediaHub.closeMediaSession(sessionId, 'Test complete');
});

test('5. mediaHub ALLOWED_COMBOS validation & controlSessionRecording work ad-hoc when settings.session_recording_enabled = 0', async () => {
  const devId = 'dev-media-rec';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state)
       VALUES (?, 'node//media-rec', ?, 'media-rec-host', 'windows', 'online', 'active')`
    )
    .run(devId, baseTenantId);
  dbMod.db
    .prepare('UPDATE settings SET session_recording_enabled = 0, session_recording_stealth_for_techs = 0 WHERE id = 1')
    .run();

  const forwarded: Array<Record<string, any>> = [];
  mediaHubMod.mediaHub.registerCommandSender((_deviceId, payload) => {
    forwarded.push(payload);
    return true;
  });

  const sessionId = 'sess-adhoc-rec-1';
  const sess = mediaHubMod.mediaHub.createMediaSession({
    sessionId,
    deviceId: devId,
    mode: 'interactive',
    technician: 'remedadmin',
    recordingEnabled: false
  });
  assert.equal(sess.recordingEnabled, false);
  forwarded.length = 0;

  // Combo allowlist checks
  const validCombos = ['ctrl_alt_del', 'alt_tab', 'alt_f4', 'win', 'ctrl_shift_esc', 'ctrl_alt_backspace', 'print_screen'];
  for (const combo of validCombos) {
    assert.equal(
      mediaHubMod.mediaHub.forwardViewerMessage(sessionId, { type: 'send_combo', combo: combo.toUpperCase() }),
      true,
      `Expected combo '${combo}' to be allowed`
    );
  }
  assert.equal(forwarded.length, validCombos.length);
  assert.equal(forwarded[0].combo, 'ctrl_alt_del');

  const invalidCombos = ['ctrl_alt_evil', 'alt_tab;id', '', 'win && calc'];
  for (const bad of invalidCombos) {
    assert.equal(mediaHubMod.mediaHub.forwardViewerMessage(sessionId, { type: 'send_combo', combo: bad }), false);
  }
  assert.equal(
    mediaHubMod.mediaHub.forwardViewerMessage(sessionId, { type: 'send_combo', combo: 'alt_tab' }, { isGuest: true }),
    false
  );

  // Simulate at least one received frame before ad-hoc recording so stopRecording persists a metadata record without requiring ffmpeg
  mediaHubMod.mediaHub.handleAgentFrame(sessionId, 1280, 720, Buffer.from([0xff, 0xd8, 0xff, 0xd9]));

  // Start -> Pause -> Resume -> Stop ad-hoc recording via controlSessionRecording even with session_recording_enabled = 0
  const started = await mediaHubMod.mediaHub.controlSessionRecording(sessionId, 'start', 'remedadmin');
  assert.equal(started.success, true);
  assert.equal(started.recordingEnabled, true);
  assert.equal(started.recordingPaused, false);
  assert.ok(started.recordingId);

  const paused = await mediaHubMod.mediaHub.controlSessionRecording(sessionId, 'pause');
  assert.equal(paused.success, true);
  assert.equal(paused.recordingEnabled, true);
  assert.equal(paused.recordingPaused, true);

  const resumed = await mediaHubMod.mediaHub.controlSessionRecording(sessionId, 'resume');
  assert.equal(resumed.success, true);
  assert.equal(resumed.recordingEnabled, true);
  assert.equal(resumed.recordingPaused, false);

  const stopped = await mediaHubMod.mediaHub.controlSessionRecording(sessionId, 'stop');
  assert.equal(stopped.success, true);
  assert.equal(stopped.recordingEnabled, false);
  assert.equal(stopped.recordingPaused, false);
  assert.equal(stopped.saved, true);
  assert.equal(stopped.recordingId, started.recordingId);

  const recRow = dbMod.db
    .prepare('SELECT id, device_id, technician FROM session_recordings WHERE id = ?')
    .get(started.recordingId) as { id: string; device_id: string; technician: string } | undefined;
  assert.equal(recRow?.id, started.recordingId);
  assert.equal(recRow?.device_id, devId);
  assert.equal(recRow?.technician, 'remedadmin');

  // Verify REST remote-session creation with session_recording_enabled = 0 + ad-hoc start/pause/resume/stop
  seedConnectedVftAgent(devId, 'tok-media-rec-secret');
  const startSessRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/remote-session`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { mode: 'interactive', adminBypassConsent: true, bypassReason: 'Ad-hoc recording test' }
  });
  assert.equal(startSessRes.statusCode, 200);
  const restSessionId = String(startSessRes.json().sessionId);
  assert.equal(startSessRes.json().recordingEnabled, false);
  mediaHubMod.mediaHub.handleAgentFrame(restSessionId, 1280, 720, Buffer.from([0xff, 0xd8, 0xff, 0xd9]));

  const restStart = await app.inject({
    method: 'POST',
    url: `/api/remote-sessions/${restSessionId}/recording`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { action: 'start' }
  });
  assert.equal(restStart.statusCode, 200);
  assert.equal(restStart.json().recordingEnabled, true);

  const restPause = await app.inject({
    method: 'POST',
    url: `/api/remote-sessions/${restSessionId}/recording`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { action: 'pause' }
  });
  assert.equal(restPause.statusCode, 200);
  assert.equal(restPause.json().recordingPaused, true);

  const restResume = await app.inject({
    method: 'POST',
    url: `/api/remote-sessions/${restSessionId}/recording`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { action: 'resume' }
  });
  assert.equal(restResume.statusCode, 200);
  assert.equal(restResume.json().recordingPaused, false);

  const restStop = await app.inject({
    method: 'POST',
    url: `/api/remote-sessions/${restSessionId}/recording`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { action: 'stop' }
  });
  assert.equal(restStop.statusCode, 200);
  assert.equal(restStop.json().recordingEnabled, false);
  assert.equal(restStop.json().saved, true);

  await mediaHubMod.mediaHub.closeMediaSession(restSessionId, 'Test complete');
});

test('6. LAPS reveal blocks URL-encoded ?reveal=%74rue and ?reveal=true for callers lacking laps:reveal', async () => {
  const devId = 'dev-laps-remed';
  const secretPw = 'VaultedLapsSecret#2026!';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state)
       VALUES (?, 'node//laps-remed', ?, 'win-laps-01', 'windows', 'online', 'active')`
    )
    .run(devId, baseTenantId);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO laps_vault (device_id, account_name, encrypted_password, iv, expires_at)
       VALUES (?, 'LocalAdmin', ?, 'vault-v2', ?)`
    )
    .run(devId, vault.encryptVaultSecret(secretPw), new Date(Date.now() + 86_400_000).toISOString());

  // Custom-role technician with devices:read & devices:manage but WITHOUT laps:reveal
  const noLapsRoleId = 'role-tech-nolaps';
  const noLapsUserId = 'usr-tech-nolaps';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO custom_roles (id, name, description, base_tier, permissions_json, allowed_tenant_ids_json, is_system)
       VALUES (?, 'No-LAPS Technician', 'Technician without LAPS reveal', 'technician', ?, '[]', 0)`
    )
    .run(noLapsRoleId, JSON.stringify(['devices:read', 'devices:manage', 'remote:connect']));
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (id, username, email, role, tenant_id, custom_role_id, totp_enabled)
       VALUES (?, 'technolaps', 'technolaps@remed.test', 'technician', NULL, ?, 0)`
    )
    .run(noLapsUserId, noLapsRoleId);

  const techSess = authMod.createUserSession(noLapsUserId, '127.0.0.1', 'test-agent', { mfaVerified: true });
  const techCookie = `vitrine_session=${techSess.rawToken}`;

  for (const queryUrl of [`/api/devices/${devId}/laps?reveal=%74rue`, `/api/devices/${devId}/laps?reveal=true`]) {
    const res = await app.inject({
      method: 'GET',
      url: queryUrl,
      headers: { cookie: techCookie }
    });
    assert.equal(res.statusCode, 403, `Expected 403 for ${queryUrl}`);
    assert.equal(res.json().requiredPermission, 'laps:reveal');
    assert.equal(res.body.includes(secretPw), false);
  }

  // Scoped API key without laps:reveal is also blocked on ?reveal=%74rue
  const readKey = authMod.issuePublicApiKey({
    name: 'No LAPS Reveal Key',
    scopes: ['devices:read'],
    tenantId: null,
    createdBy: adminUserId
  });
  const keyRes = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/laps?reveal=%74rue`,
    headers: { 'x-api-key': readKey.rawKey }
  });
  assert.equal(keyRes.statusCode, 403);
  assert.equal(keyRes.body.includes(secretPw), false);

  // Unrevealed LAPS metadata read returns masked placeholder, never plaintext
  const maskedRes = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/laps`,
    headers: { cookie: techCookie }
  });
  assert.equal(maskedRes.statusCode, 200);
  assert.equal(maskedRes.json().password, '••••••••••••••••');
  assert.equal(maskedRes.body.includes(secretPw), false);

  // Authorized super admin with verified MFA can reveal plaintext
  const adminRevealRes = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/laps?reveal=true`,
    headers: { cookie: adminCookie }
  });
  assert.equal(adminRevealRes.statusCode, 200);
  assert.equal(adminRevealRes.json().password, secretPw);
});

test('7. Redacted installer_audit_log.token_id containing •••• is rejected at enrollment and installer validation endpoints', async () => {
  const genRes = await app.inject({
    method: 'POST',
    url: '/api/installers/generate',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      tenant_id: baseTenantId,
      platform: 'linux',
      mode: 'permanent',
      max_uses: 5
    }
  });
  assert.equal(genRes.statusCode, 200);
  const realToken = String(genRes.json().token || '');
  assert.ok(realToken.startsWith('tok-'));

  const auditRow = dbMod.db
    .prepare('SELECT id, token_id, token_hash FROM installer_audit_log WHERE token_hash = ?')
    .get(crypto.createHash('sha256').update(realToken).digest('hex')) as
    | { id: string; token_id: string; token_hash: string }
    | undefined;
  assert.ok(auditRow);
  assert.equal(auditRow.token_id.includes('••••'), true);

  // Also seed a legacy-style row with token_hash = NULL and redacted token_id
  const legacyRedacted = 'tok-legacy12••••9999';
  dbMod.db
    .prepare(
      `INSERT INTO installer_audit_log (id, token_id, token_prefix, token_hash, tenant_id, platform, technician, max_uses, use_count, expires_at)
       VALUES ('ia-legacy-redacted', ?, 'tok-legacy', NULL, ?, 'linux', 'remedadmin', 5, 0, ?)`
    )
    .run(legacyRedacted, baseTenantId, new Date(Date.now() + 86_400_000).toISOString());

  for (const redactedTok of [auditRow.token_id, legacyRedacted]) {
    const enrollBodyRes = await app.inject({
      method: 'POST',
      url: '/api/agent/enroll',
      payload: { token: redactedTok, hostname: 'spoof-redacted-host', osType: 'linux' }
    });
    assert.equal(enrollBodyRes.statusCode, 401);

    const enrollHeaderRes = await app.inject({
      method: 'POST',
      url: '/api/agent/enroll',
      headers: { 'x-vitrine-enrollment-token': redactedTok },
      payload: { hostname: 'spoof-redacted-host', osType: 'linux' }
    });
    assert.equal(enrollHeaderRes.statusCode, 401);

    const deployRes = await app.inject({
      method: 'GET',
      url: `/api/agent/deploy?token=${encodeURIComponent(redactedTok)}&os=linux`
    });
    assert.equal(deployRes.statusCode, 401);

    const downloadRes = await app.inject({
      method: 'GET',
      url: `/api/agent/download?token=${encodeURIComponent(redactedTok)}&os=linux`
    });
    assert.equal(downloadRes.statusCode, 401);

    const binaryRes = await app.inject({
      method: 'GET',
      url: `/api/agent/binary?token=${encodeURIComponent(redactedTok)}&component=companion`
    });
    assert.equal(binaryRes.statusCode, 401);
  }

  const spoofedCount = (
    dbMod.db.prepare("SELECT COUNT(*) as c FROM devices WHERE hostname = 'spoof-redacted-host'").get() as { c: number }
  ).c;
  assert.equal(spoofedCount, 0);

  // Confirm raw unredacted token still validates cleanly
  const validDeployRes = await app.inject({
    method: 'GET',
    url: `/api/agent/deploy?token=${encodeURIComponent(realToken)}&os=linux`
  });
  assert.equal(validDeployRes.statusCode, 200);
});

test('8. WebSocket ?token= query-param authentication is rejected on /ws/agent and /ws/media/:sessionId', async () => {
  const agentDevId = 'dev-ws-token-reject';
  const rawAgentToken = 'agent-ws-secret-token-value-123456';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        agent_auth_token, agent_token_hash
      ) VALUES (?, 'node//ws-reject', ?, 'ws-reject-host', 'linux', 'offline', 'active', ?, ?)`
    )
    .run(
      agentDevId,
      baseTenantId,
      vault.encryptVaultSecret(rawAgentToken),
      vault.computeAgentTokenHash(rawAgentToken)
    );

  // Direct handler check: /ws/agent rejects ?token= without x-vitrine-agent-token header
  const mockSock = new MockAgentSocket();
  socketHubMod.agentSocketHub.handleConnection(mockSock, {
    headers: {},
    query: { deviceId: agentDevId, token: rawAgentToken },
    ip: '127.0.0.1'
  } as any);
  assert.equal(mockSock.closeArgs?.code, 1008);
  assert.equal(mockSock.sentJson[0]?.code, 'UNAUTHORIZED');
  assert.equal(socketHubMod.agentSocketHub.isConnected(agentDevId), false);

  // Direct extractAuthContext checks: ?token= on /ws/media and /ws/telemetry never authenticates
  assert.equal(
    authMod.extractAuthContext({
      headers: {},
      url: `/ws/media/sess-1?token=${encodeURIComponent(adminSessionToken)}`,
      query: { token: adminSessionToken }
    } as any),
    null
  );
  assert.equal(
    authMod.extractAuthContext({
      headers: {},
      url: `/ws/telemetry?token=${encodeURIComponent(adminSessionToken)}`,
      query: { token: adminSessionToken }
    } as any),
    null
  );

  // Real WebSocket handshake tests against live @fastify/websocket endpoints
  const agentWsResult = await new Promise<{ code: number; messages: any[] }>((resolve, reject) => {
    const messages: any[] = [];
    const ws = new WebSocket(
      `ws://127.0.0.1:${wsPort}/ws/agent?deviceId=${encodeURIComponent(agentDevId)}&token=${encodeURIComponent(rawAgentToken)}`
    );
    ws.on('message', (d) => {
      try {
        messages.push(JSON.parse(d.toString('utf8')));
      } catch {}
    });
    ws.on('close', (code) => resolve({ code, messages }));
    ws.on('error', reject);
  });
  assert.equal(agentWsResult.code, 1008);
  assert.equal(agentWsResult.messages[0]?.code, 'UNAUTHORIZED');

  const mediaSessionId = 'sess-ws-reject-1';
  mediaHubMod.mediaHub.createMediaSession({
    sessionId: mediaSessionId,
    deviceId: agentDevId,
    mode: 'interactive',
    technician: 'remedadmin',
    recordingEnabled: false
  });

  const mediaWsCode = await new Promise<number>((resolve, reject) => {
    const ws = new WebSocket(
      `ws://127.0.0.1:${wsPort}/ws/media/${mediaSessionId}?token=${encodeURIComponent(adminSessionToken)}`
    );
    ws.on('close', (code) => resolve(code));
    ws.on('error', reject);
  });
  assert.equal(mediaWsCode, 1008);
  assert.equal(mediaHubMod.mediaHub.getSession(mediaSessionId)?.viewers.size, 0);

  await mediaHubMod.mediaHub.closeMediaSession(mediaSessionId, 'Test complete');
});

test('9. Updater Alpha/Stable commit parity normalization and checkPendingBootWatchdogBeforeDb() handle clean, active, and rollback states', async () => {
  const svc = new updaterMod.SystemUpdaterService();
  const fullSha = 'abc1234567890abcdef1234567890abcdef12345';
  const shortSha = 'abc1234';

  (svc as any).cachedCommits = [
    { sha: '111aaaa', date: '2026-12-01T00:00:00Z', author: 'Dev', message: 'Base commit', schemaVersion: 21 },
    { sha: shortSha, date: '2026-12-08T00:00:00Z', author: 'Dev', message: 'Release v3.2.0', schemaVersion: 21 }
  ];
  (svc as any).cachedReleases = [
    {
      version: '3.2.0',
      tag: 'v3.2.0',
      commitSha: fullSha,
      dockerTag: 'tylerhats/vitrine-rmm:3.2.0',
      publishedAt: '2026-12-08T01:00:00Z',
      schemaVersion: 21,
      title: 'v3.2.0',
      releaseNotes: 'Release'
    }
  ];

  // Full 40-char SHA, short 7-char SHA, release tag, and -dirty suffix all match parity & permit Alpha -> Stable switch
  for (const installedCommit of [fullSha, shortSha, 'v3.2.0', `${shortSha}-dirty`]) {
    dbMod.db
      .prepare("UPDATE settings SET update_channel = 'alpha', installed_version = '3.2.0', installed_commit = ? WHERE id = 1")
      .run(installedCommit);

    const status = svc.getStatus();
    assert.equal(status.stableMatchesAlpha, true, `stableMatchesAlpha failed for '${installedCommit}'`);
    assert.equal(status.updateAvailable, false, `updateAvailable should be false for '${installedCommit}'`);
    assert.equal(status.canSwitchAlphaToStable, true, `canSwitchAlphaToStable should be true for '${installedCommit}'`);

    const switched = svc.setChannel('stable');
    assert.equal(switched.success, true, `setChannel('stable') should succeed for '${installedCommit}'`);
    assert.equal(switched.channel, 'stable');
  }

  // When Alpha advances ahead of Stable, Alpha -> Stable switch is blocked cleanly
  (svc as any).cachedCommits.push({
    sha: 'def5678',
    date: '2026-12-09T00:00:00Z',
    author: 'Dev',
    message: 'Ahead alpha commit',
    schemaVersion: 21
  });
  dbMod.db
    .prepare("UPDATE settings SET update_channel = 'alpha', installed_version = '3.2.0', installed_commit = 'def5678' WHERE id = 1")
    .run();
  const blocked = svc.setChannel('stable');
  assert.equal(blocked.success, false);
  assert.equal(blocked.blockedByCommitGuard, true);

  // Boot watchdog checks using isolated DATA_DIR watchdog state file
  const watchdogPath = path.join(tmpDataDir, 'pending-update-watchdog.json');
  const legacyWatchdogPath = path.join(tmpDataDir, '.boot-watchdog.json');
  const clearWatchdogFiles = () => {
    for (const p of [watchdogPath, legacyWatchdogPath]) {
      try {
        if (fs.lstatSync(p)) fs.unlinkSync(p);
      } catch {}
    }
  };
  clearWatchdogFiles();

  // Clean state (no watchdog file)
  assert.deepEqual(await updaterMod.checkPendingBootWatchdogBeforeDb(), {
    active: false,
    shouldRollback: false,
    rolledBack: false
  });

  // Corrupt / malformed JSON state file
  fs.writeFileSync(watchdogPath, '{not-valid-json', 'utf8');
  assert.deepEqual(await updaterMod.checkPendingBootWatchdogBeforeDb(), {
    active: false,
    shouldRollback: false,
    rolledBack: false
  });
  clearWatchdogFiles();

  // Symlink watchdog file is ignored safely
  const targetDummy = path.join(tmpRoot, 'symlink-target.json');
  fs.writeFileSync(targetDummy, JSON.stringify({ bootAttempts: 5, autoRollback: true }), 'utf8');
  fs.symlinkSync(targetDummy, watchdogPath);
  assert.deepEqual(await updaterMod.checkPendingBootWatchdogBeforeDb(), {
    active: false,
    shouldRollback: false,
    rolledBack: false
  });
  clearWatchdogFiles();

  // First boot attempt (0 -> 1): active=true, shouldRollback=false, same-PID recordBootAttemptFromWatchdog does not double-count
  fs.writeFileSync(
    watchdogPath,
    JSON.stringify({
      updateId: 'upd-wd-1',
      fromCommit: '111aaaa',
      toCommit: 'abc1234',
      fromVersion: '3.1.0',
      toVersion: '3.2.0',
      autoRollback: true,
      bootAttempts: 0
    }),
    'utf8'
  );
  const boot1 = await updaterMod.checkPendingBootWatchdogBeforeDb();
  assert.equal(boot1.active, true);
  assert.equal(boot1.shouldRollback, false);
  assert.equal(boot1.rolledBack, false);
  assert.equal(boot1.data?.bootAttempts, 1);

  const postDbSamePid = updaterMod.systemUpdaterService.recordBootAttemptFromWatchdog();
  assert.equal(postDbSamePid.active, true);
  assert.equal(postDbSamePid.shouldRollback, false);
  assert.equal(postDbSamePid.data?.bootAttempts, 1);

  // Disabled autoRollback never triggers rollback even when bootAttempts >= 2
  fs.writeFileSync(
    watchdogPath,
    JSON.stringify({
      updateId: 'upd-wd-2',
      fromCommit: '111aaaa',
      toCommit: 'abc1234',
      autoRollback: false,
      bootAttempts: 1
    }),
    'utf8'
  );
  const disabledRb = await updaterMod.checkPendingBootWatchdogBeforeDb();
  assert.equal(disabledRb.active, true);
  assert.equal(disabledRb.shouldRollback, false);
  assert.equal(disabledRb.data?.bootAttempts, 2);

  // Rollback needed (bootAttempts 1 -> 2 with autoRollback=true; VITRINE_DISABLE_GIT_SELF_PULL=true prevents git mutation)
  fs.writeFileSync(
    watchdogPath,
    JSON.stringify({
      updateId: 'upd-wd-3',
      fromCommit: '111aaaa',
      toCommit: 'abc1234',
      fromVersion: '3.1.0',
      toVersion: '3.2.0',
      autoRollback: true,
      bootAttempts: 1
    }),
    'utf8'
  );
  const boot2Rollback = await updaterMod.checkPendingBootWatchdogBeforeDb();
  assert.equal(boot2Rollback.active, true);
  assert.equal(boot2Rollback.shouldRollback, true);
  assert.equal(boot2Rollback.rolledBack, false);
  assert.equal(boot2Rollback.data?.bootAttempts, 2);

  // Healthy startup cleanup removes watchdog files & records audit entry
  dbMod.db.prepare('UPDATE settings SET update_auto_push_agents = 0 WHERE id = 1').run();
  updaterMod.systemUpdaterService.markPostRestartHealthy();
  assert.equal(fs.existsSync(watchdogPath), false);
  assert.deepEqual(await updaterMod.checkPendingBootWatchdogBeforeDb(), {
    active: false,
    shouldRollback: false,
    rolledBack: false
  });
  const wdAudit = dbMod.db
    .prepare("SELECT action FROM audit_logs WHERE action = 'Post-Update Health Check Verified' ORDER BY rowid DESC LIMIT 1")
    .get() as { action: string } | undefined;
  assert.equal(wdAudit?.action, 'Post-Update Health Check Verified');
});

test('10. ensureDefaultClientTenant provisions Default Organization on fresh install and backs /api/installers/generate + /api/agent/enroll', async () => {
  const savedTenantRows = dbMod.db
    .prepare("SELECT id, is_system_sandbox FROM tenants WHERE COALESCE(is_system_sandbox, 0) = 0")
    .all() as Array<{ id: string; is_system_sandbox: number }>;
  const savedSettings = dbMod.db
    .prepare('SELECT installer_require_ticket, installer_download_role FROM settings WHERE id = 1')
    .get() as { installer_require_ticket?: number; installer_download_role?: string } | undefined;
  let createdTokenId = '';

  try {
    dbMod.db.prepare('UPDATE settings SET installer_require_ticket = 0 WHERE id = 1').run();
    for (const row of savedTenantRows) {
      dbMod.db.prepare('UPDATE tenants SET is_system_sandbox = 1 WHERE id = ?').run(row.id);
    }
    dbMod.db.prepare("DELETE FROM deleted_tenants_tombstones WHERE tenant_id = 'default'").run();
    dbMod.db.prepare("DELETE FROM tenants WHERE id = 'default'").run();

    const createdId = dbMod.ensureDefaultClientTenant();
    assert.equal(createdId, 'default');
    const defaultRow = dbMod.db
      .prepare('SELECT id, name, slug, lifecycle_state, is_system_sandbox FROM tenants WHERE id = ?')
      .get('default') as
      | { id: string; name: string; slug: string; lifecycle_state: string; is_system_sandbox: number }
      | undefined;
    assert.equal(defaultRow?.id, 'default');
    assert.equal(defaultRow?.name, 'Default Organization');
    assert.equal(defaultRow?.lifecycle_state, 'active');
    assert.equal(defaultRow?.is_system_sandbox, 0);

    // Delete 'default' again to confirm /api/installers/generate without tenant_id provisions it cleanly
    dbMod.db.prepare("DELETE FROM tenants WHERE id = 'default'").run();

    const genRes = await app.inject({
      method: 'POST',
      url: '/api/installers/generate',
      headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
      payload: { platform: 'windows', mode: 'permanent' }
    });
    assert.equal(genRes.statusCode, 200);
    const genBody = genRes.json() as { success?: boolean; token?: string };
    assert.equal(genBody.success, true);
    assert.ok(genBody.token && typeof genBody.token === 'string');
    createdTokenId = genBody.token;

    const provisionedRow = dbMod.db
      .prepare("SELECT id, name, lifecycle_state FROM tenants WHERE id = 'default'")
      .get() as { id: string; name: string; lifecycle_state: string } | undefined;
    assert.equal(provisionedRow?.id, 'default');
    assert.equal(provisionedRow?.name, 'Default Organization');

    const enrollRes = await app.inject({
      method: 'POST',
      url: '/api/agent/enroll',
      payload: { token: createdTokenId, hostname: 'fresh-default-enroll-host', osType: 'windows' }
    });
    assert.equal(enrollRes.statusCode, 200);
    const enrolledDev = dbMod.db
      .prepare("SELECT id, tenant_id, hostname FROM devices WHERE hostname = 'fresh-default-enroll-host' ORDER BY created_at DESC LIMIT 1")
      .get() as { id: string; tenant_id: string; hostname: string } | undefined;
    assert.ok(enrolledDev?.id);
    assert.equal(enrolledDev?.tenant_id, 'default');
  } finally {
    try {
      dbMod.db.prepare("DELETE FROM devices WHERE hostname = 'fresh-default-enroll-host'").run();
    } catch {}
    if (createdTokenId) {
      const tokHash = crypto.createHash('sha256').update(createdTokenId).digest('hex');
      try {
        dbMod.db.prepare('DELETE FROM installer_audit_log WHERE token_hash = ? OR token_id = ?').run(tokHash, createdTokenId);
      } catch {}
    }
    try {
      dbMod.db.prepare("DELETE FROM tenants WHERE id = 'default'").run();
    } catch {}
    for (const row of savedTenantRows) {
      try {
        dbMod.db.prepare('UPDATE tenants SET is_system_sandbox = ? WHERE id = ?').run(row.is_system_sandbox ?? 0, row.id);
      } catch {}
    }
    if (savedSettings) {
      dbMod.db
        .prepare('UPDATE settings SET installer_require_ticket = ? WHERE id = 1')
        .run(savedSettings.installer_require_ticket ?? 0);
    }
  }
});

test('11. resolveOtaPlatformMeta matches /api/agent/ota-binary/:platform SHA-256 and byte size for default and branded Windows PE artifacts', async () => {
  const devId = 'dev-ota-parity-win';
  const rawToken = 'tok-ota-parity-win-secret-9988';
  const savedSettings = dbMod.db
    .prepare('SELECT brand_name, brand_logo_url, code_signing_enabled FROM settings WHERE id = 1')
    .get() as { brand_name?: string; brand_logo_url?: string; code_signing_enabled?: number } | undefined;
  const savedGlobalPolicies = dbMod.db
    .prepare("SELECT id, tray_brand_name, tray_icon_url FROM policies WHERE tier = 'global'")
    .all() as Array<{ id: string; tray_brand_name: string | null; tray_icon_url: string | null }>;

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        agent_auth_token, agent_token_hash, companion_version, agent_protocol_version
      ) VALUES (?, ?, ?, ?, 'windows', 'online', 'active', ?, ?, '3.2.0', 3)`
    )
    .run(
      devId,
      `node//${devId}`,
      baseTenantId,
      `${devId}-host`,
      vault.encryptVaultSecret(rawToken),
      vault.computeAgentTokenHash(rawToken)
    );

  try {
    dbMod.db
      .prepare("UPDATE settings SET brand_name = 'Vitrine RMM', brand_logo_url = '/branding/logo.png', code_signing_enabled = 0 WHERE id = 1")
      .run();
    dbMod.db.prepare("UPDATE policies SET tray_brand_name = '', tray_icon_url = '' WHERE tier = 'global'").run();
    agentRolloutMod.clearOtaPlatformCache();

    const defaultMeta = agentRolloutMod.resolveOtaPlatformMeta('windows', { deviceId: devId });
    assert.ok(defaultMeta, 'default windows OTA metadata should resolve');
    assert.ok(defaultMeta.size > 0);
    assert.match(defaultMeta.sha256, /^[0-9a-f]{64}$/);

    const adminDefaultRes = await app.inject({
      method: 'GET',
      url: `/api/agent/ota-binary/windows?deviceId=${encodeURIComponent(devId)}`,
      headers: { cookie: adminCookie }
    });
    assert.equal(adminDefaultRes.statusCode, 200);
    assert.equal(adminDefaultRes.rawPayload.length, defaultMeta.size);
    assert.equal(crypto.createHash('sha256').update(adminDefaultRes.rawPayload).digest('hex'), defaultMeta.sha256);

    const agentDefaultRes = await app.inject({
      method: 'GET',
      url: '/api/agent/ota-binary/windows',
      headers: { 'x-vitrine-agent-token': rawToken, 'x-vitrine-device-id': devId }
    });
    assert.equal(agentDefaultRes.statusCode, 200);
    assert.equal(agentDefaultRes.rawPayload.length, defaultMeta.size);
    assert.equal(crypto.createHash('sha256').update(agentDefaultRes.rawPayload).digest('hex'), defaultMeta.sha256);

    dbMod.db.prepare("UPDATE settings SET brand_name = 'Acme Branded Parity RMM' WHERE id = 1").run();
    agentRolloutMod.clearOtaPlatformCache();

    const brandedMeta = agentRolloutMod.resolveOtaPlatformMeta('windows', { deviceId: devId });
    assert.ok(brandedMeta, 'branded windows OTA metadata should resolve');
    assert.ok(brandedMeta.size > 0);
    assert.notEqual(brandedMeta.sha256, defaultMeta.sha256);

    const adminBrandedRes = await app.inject({
      method: 'GET',
      url: `/api/agent/ota-binary/windows?deviceId=${encodeURIComponent(devId)}`,
      headers: { cookie: adminCookie }
    });
    assert.equal(adminBrandedRes.statusCode, 200);
    assert.equal(adminBrandedRes.rawPayload.length, brandedMeta.size);
    assert.equal(crypto.createHash('sha256').update(adminBrandedRes.rawPayload).digest('hex'), brandedMeta.sha256);

    const agentBrandedRes = await app.inject({
      method: 'GET',
      url: '/api/agent/ota-binary/windows',
      headers: { 'x-vitrine-agent-token': rawToken, 'x-vitrine-device-id': devId }
    });
    assert.equal(agentBrandedRes.statusCode, 200);
    assert.equal(agentBrandedRes.rawPayload.length, brandedMeta.size);
    assert.equal(crypto.createHash('sha256').update(agentBrandedRes.rawPayload).digest('hex'), brandedMeta.sha256);

    const trayMeta = agentRolloutMod.resolveOtaPlatformMeta('windows-tray', { deviceId: devId });
    assert.ok(trayMeta && trayMeta.size > 0);
    const agentTrayRes = await app.inject({
      method: 'GET',
      url: '/api/agent/ota-binary/windows-tray',
      headers: { 'x-vitrine-agent-token': rawToken, 'x-vitrine-device-id': devId }
    });
    assert.equal(agentTrayRes.statusCode, 200);
    assert.equal(agentTrayRes.rawPayload.length, trayMeta.size);
    assert.equal(crypto.createHash('sha256').update(agentTrayRes.rawPayload).digest('hex'), trayMeta.sha256);
  } finally {
    try {
      dbMod.db.prepare('DELETE FROM devices WHERE id = ?').run(devId);
    } catch {}
    if (savedSettings) {
      dbMod.db
        .prepare('UPDATE settings SET brand_name = ?, brand_logo_url = ?, code_signing_enabled = ? WHERE id = 1')
        .run(
          savedSettings.brand_name ?? 'Vitrine RMM',
          savedSettings.brand_logo_url ?? '/branding/logo.png',
          savedSettings.code_signing_enabled ?? 0
        );
    }
    for (const pol of savedGlobalPolicies) {
      try {
        dbMod.db
          .prepare('UPDATE policies SET tray_brand_name = ?, tray_icon_url = ? WHERE id = ?')
          .run(pol.tray_brand_name ?? '', pol.tray_icon_url ?? '', pol.id);
      } catch {}
    }
    agentRolloutMod.clearOtaPlatformCache();
  }
});

test('12. mediaHub.stopRecording prevents async FFmpeg respawn race on in-flight frames and keeps DB/disk SHA-256 identical', async () => {
  const devId = 'dev-rec-race';
  const sessionId = 'sess-rec-race-1';
  let jpegBuf: Buffer;
  let ffmpegPresent = true;
  try {
    jpegBuf = execFileSync('ffmpeg', [
      '-hide_banner',
      '-loglevel',
      'error',
      '-f',
      'lavfi',
      '-i',
      'color=c=blue:s=64x64:d=0.1',
      '-vframes',
      '1',
      '-f',
      'image2pipe',
      '-vcodec',
      'mjpeg',
      'pipe:1'
    ]);
  } catch {
    ffmpegPresent = false;
    jpegBuf = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  }

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state
      ) VALUES (?, ?, ?, ?, 'linux', 'online', 'active')`
    )
    .run(devId, `node//${devId}`, baseTenantId, `${devId}-host`);

  let recordedId: string | null = null;
  try {
    const sess = mediaHubMod.mediaHub.createMediaSession({
      sessionId,
      deviceId: devId,
      mode: 'interactive',
      technician: 'remedadmin',
      recordingEnabled: false
    });

    const startRes = await mediaHubMod.mediaHub.startRecording(sessionId, 'remedadmin');
    assert.equal(startRes.success, true);
    assert.equal(startRes.recordingEnabled, true);

    for (let i = 0; i < 5; i++) {
      mediaHubMod.mediaHub.handleAgentFrame(sessionId, 64, 64, jpegBuf);
    }
    await new Promise((r) => setTimeout(r, 80));
    for (let i = 0; i < 5; i++) {
      mediaHubMod.mediaHub.handleAgentFrame(sessionId, 64, 64, jpegBuf);
    }
    await new Promise((r) => setTimeout(r, 80));
    for (let i = 0; i < 5; i++) {
      mediaHubMod.mediaHub.handleAgentFrame(sessionId, 64, 64, jpegBuf);
    }
    assert.ok(sess.recordedFrames >= 10, `expected >= 10 recorded frames, got ${sess.recordedFrames}`);

    const stopPromise = mediaHubMod.mediaHub.stopRecording(sessionId);

    // Synchronously verify stopRecording clears flags & ffmpegProc before awaiting exit and rejects respawn from in-flight frames
    assert.equal(sess.recordingEnabled, false);
    assert.equal(sess.recordingPaused, false);
    assert.equal(sess.ffmpegProc, null);
    for (let i = 0; i < 10; i++) {
      mediaHubMod.mediaHub.handleAgentFrame(sessionId, 64, 64, jpegBuf);
    }
    assert.equal(sess.ffmpegProc, null);

    const stopRes = await stopPromise;
    assert.equal(stopRes.success, true);
    assert.equal(stopRes.saved, true);
    assert.ok(stopRes.recordingId);
    recordedId = stopRes.recordingId;
    assert.equal(sess.ffmpegProc, null);
    assert.equal(sess.recordingSaved, true);

    const recRow = dbMod.db
      .prepare('SELECT id, file_path, video_path, mime_type, file_size_bytes, sha256_hash FROM session_recordings WHERE id = ?')
      .get(recordedId) as
      | {
          id: string;
          file_path: string;
          video_path: string | null;
          mime_type: string;
          file_size_bytes: number;
          sha256_hash: string;
        }
      | undefined;
    assert.ok(recRow, 'session_recordings row should exist');
    assert.ok(fs.existsSync(recRow.file_path), 'recording file should exist on disk');
    const diskBuf = fs.readFileSync(recRow.file_path);
    assert.equal(diskBuf.length, recRow.file_size_bytes);
    assert.ok(recRow.file_size_bytes > 0);
    assert.equal(crypto.createHash('sha256').update(diskBuf).digest('hex'), recRow.sha256_hash);
    if (ffmpegPresent && recRow.mime_type === 'video/webm') {
      assert.equal(recRow.video_path, recRow.file_path);
      assert.ok(recRow.video_path && fs.statSync(recRow.video_path).size > 0);
    }
  } finally {
    try {
      await mediaHubMod.mediaHub.closeMediaSession(sessionId, 'Test complete');
    } catch {}
    if (recordedId) {
      try {
        const row = dbMod.db
          .prepare('SELECT file_path, video_path FROM session_recordings WHERE id = ?')
          .get(recordedId) as { file_path?: string; video_path?: string | null } | undefined;
        if (row?.file_path && fs.existsSync(row.file_path)) fs.unlinkSync(row.file_path);
        if (row?.video_path && fs.existsSync(row.video_path)) fs.unlinkSync(row.video_path);
        dbMod.db.prepare('DELETE FROM session_recordings WHERE id = ?').run(recordedId);
      } catch {}
    }
    try {
      dbMod.db.prepare('DELETE FROM devices WHERE id = ?').run(devId);
    } catch {}
  }
});
