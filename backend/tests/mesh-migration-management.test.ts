import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-mesh-mig-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.NODE_ENV = 'test';
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-mesh-mig-32b!';
process.env.VITRINE_SETUP_CODE = 'TEST-MESH-MIG-0001';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let meshMod: typeof import('../src/services/meshcentral/index.js');
let adminCookie = '';
const tenantId = 't-mesh-mig';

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

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  meshMod = await import('../src/services/meshcentral/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  app = Fastify({ logger: false });
  await registerApiRoutes(app);
  await app.ready();

  dbMod.db
    .prepare(
      "INSERT OR REPLACE INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state) VALUES (?, 'MeshMig Corp', 'meshmig-corp', 'ops@meshmig.local', 0, 'active')"
    )
    .run(tenantId);

  dbMod.db
    .prepare("UPDATE settings SET meshcentral_url = 'https://mesh.example.test', meshcentral_api_token = ? WHERE id = 1")
    .run(vault.encryptVaultSecret('~t:tokuser:tokpass'));

  const pw = 'Str0ng!MeshMig99';
  const pwHash = await vault.hashPasswordScryptAsync(pw);
  const totpSecret = vault.generateRandomBase32(20);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (
        id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
      ) VALUES ('u-mm-admin', 'mmadmin', 'mmadmin@meshmig.local', 'super_admin', NULL, ?, ?, 1, CURRENT_TIMESTAMP)`
    )
    .run(pwHash, vault.encryptVaultSecret(totpSecret));

  const loginRes = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { username: 'mmadmin', password: pw }
  });
  const loginBody = loginRes.json() as any;
  const code = vault.generateTotpForStep(totpSecret, Math.floor(Date.now() / 1000 / 30));
  if (loginBody.mfaRequired && loginBody.mfaChallengeToken) {
    const verifyRes = await app.inject({
      method: 'POST',
      url: '/api/auth/login/verify-mfa',
      payload: { mfaChallengeToken: loginBody.mfaChallengeToken, code }
    });
    adminCookie = extractCookie(verifyRes.headers['set-cookie'], authMod.SESSION_COOKIE_NAME);
  } else {
    adminCookie = extractCookie(loginRes.headers['set-cookie'], authMod.SESSION_COOKIE_NAME);
  }
  assert.ok(adminCookie, 'Expected verified admin session cookie');
});

test.after(async () => {
  await app?.close();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('DELETE /api/migrations/meshcentral/imported/:deviceId removes unenrolled device + queue and blocks enrolled', async () => {
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, companion_installed)
       VALUES ('dev-dup-1', 'node//dup1', ?, 'DUP-HOST', 'windows', 'offline', 'active', 0)`
    )
    .run(tenantId);
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, companion_installed)
       VALUES ('dev-enrolled-1', 'node//enrolled1', ?, 'ENROLLED-HOST', 'windows', 'online', 'active', 1)`
    )
    .run(tenantId);
  dbMod.db
    .prepare(
      `INSERT INTO mesh_migration_queue (device_id, mesh_node_id, tenant_id, status, attempts)
       VALUES ('dev-dup-1', 'node//dup1', ?, 'pending_online', 1)`
    )
    .run(tenantId);

  // Deleting enrolled device must return 409
  const blockedRes = await app.inject({
    method: 'DELETE',
    url: '/api/migrations/meshcentral/imported/dev-enrolled-1',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(blockedRes.statusCode, 409);

  // Deleting unenrolled pending device succeeds and clears queue + updates tenant device_count
  const okRes = await app.inject({
    method: 'DELETE',
    url: '/api/migrations/meshcentral/imported/dev-dup-1',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(okRes.statusCode, 200);
  assert.equal((okRes.json() as any).removed, true);
  assert.equal(dbMod.db.prepare('SELECT id FROM devices WHERE id = ?').get('dev-dup-1'), undefined);
  assert.equal(
    dbMod.db.prepare('SELECT device_id FROM mesh_migration_queue WHERE device_id = ?').get('dev-dup-1'),
    undefined
  );
  const tRow = dbMod.db.prepare('SELECT device_count FROM tenants WHERE id = ?').get(tenantId) as { device_count: number };
  assert.equal(tRow.device_count, 1);
});

test('refresh-status updates online/offline state, scan exposes migrationStatus, and resync fails closed then prunes stale entries', async () => {
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, companion_installed)
       VALUES ('dev-live-mesh', 'node//live1', ?, 'LIVE-MESH', 'windows', 'offline', 'active', 0)`
    )
    .run(tenantId);
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, companion_installed)
       VALUES ('dev-stale-mesh', 'node//stale1', ?, 'STALE-MESH', 'linux', 'online', 'active', 0)`
    )
    .run(tenantId);
  dbMod.db
    .prepare(
      `INSERT INTO mesh_migration_queue (device_id, mesh_node_id, tenant_id, status, attempts)
       VALUES ('dev-stale-mesh', 'node//stale1', ?, 'pending_online', 0)`
    )
    .run(tenantId);

  const origDiscover = meshMod.meshBridge.discoverServerResources.bind(meshMod.meshBridge);
  try {
    // 1) Fail-closed when MeshCentral unreachable
    (meshMod.meshBridge as any).discoverServerResources = async () => ({
      reachable: false,
      authenticated: false,
      latencyMs: 5,
      error: 'Simulated unreachable',
      groups: [],
      agents: []
    });
    const failRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral/resync',
      headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
      payload: {}
    });
    assert.equal(failRes.statusCode, 400);
    assert.ok(dbMod.db.prepare('SELECT id FROM devices WHERE id = ?').get('dev-stale-mesh'));

    // 2) Refresh status updates online state and reports staleCount = 2 (dev-stale-mesh + dev-enrolled-1? No, dev-enrolled-1 has companion_installed=1 so staleCount=1)
    (meshMod.meshBridge as any).discoverServerResources = async () => ({
      reachable: true,
      authenticated: true,
      latencyMs: 12,
      groups: [],
      agents: [{ nodeId: 'node//live1', hostname: 'LIVE-MESH', online: true, osType: 'windows' }]
    });
    const refRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral/refresh-status',
      headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
      payload: {}
    });
    assert.equal(refRes.statusCode, 200);
    const refBody = refRes.json() as any;
    assert.equal(refBody.onlineCount, 1);
    assert.equal(refBody.staleCount, 1);

    const liveDev = dbMod.db.prepare('SELECT status FROM devices WHERE id = ?').get('dev-live-mesh') as { status: string };
    assert.equal(liveDev.status, 'online');

    // Scan reports meshOnline and migrationStatus
    const scanRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral2/scan',
      headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
      payload: { tenantId }
    });
    assert.equal(scanRes.statusCode, 200);
    const scanItems = scanRes.json() as any[];
    const liveItem = scanItems.find((i) => i.deviceId === 'dev-live-mesh');
    const staleItem = scanItems.find((i) => i.deviceId === 'dev-stale-mesh');
    assert.equal(liveItem.meshOnline, true);
    assert.equal(liveItem.migrationStatus, 'mesh_online');
    assert.equal(staleItem.migrationStatus, 'pending_deploy');

    // 3) Resync removes dev-stale-mesh (and its queue row) but preserves dev-live-mesh and dev-enrolled-1
    const resyncRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral/resync',
      headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
      payload: {}
    });
    assert.equal(resyncRes.statusCode, 200);
    const resyncBody = resyncRes.json() as any;
    assert.equal(resyncBody.removedCount, 1);
    assert.deepEqual(resyncBody.removedDeviceIds, ['dev-stale-mesh']);
    assert.equal(dbMod.db.prepare('SELECT id FROM devices WHERE id = ?').get('dev-stale-mesh'), undefined);
    assert.equal(
      dbMod.db.prepare('SELECT device_id FROM mesh_migration_queue WHERE device_id = ?').get('dev-stale-mesh'),
      undefined
    );
    assert.ok(dbMod.db.prepare('SELECT id FROM devices WHERE id = ?').get('dev-live-mesh'));
    assert.ok(dbMod.db.prepare('SELECT id FROM devices WHERE id = ?').get('dev-enrolled-1'));
  } finally {
    (meshMod.meshBridge as any).discoverServerResources = origDiscover;
  }
});
