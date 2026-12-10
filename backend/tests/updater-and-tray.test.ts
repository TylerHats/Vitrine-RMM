import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-updater-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-updater-rollout-32b';
process.env.VITRINE_SETUP_CODE = 'TEST-SETUP-CODE-0001';
process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let auditMod: typeof import('../src/services/audit/index.js');
let policyMod: typeof import('../src/services/policy/index.js');
let updaterMod: typeof import('../src/services/updater/index.js');
let rolloutMod: typeof import('../src/services/updater/agentRollout.js');

let adminCookie = '';
const tenantId = 't-rollout-acme';
const siteHqId = 'site-rollout-hq';
const siteBranchId = 'site-rollout-branch';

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
  auditMod = await import('../src/services/audit/index.js');
  policyMod = await import('../src/services/policy/index.js');
  updaterMod = await import('../src/services/updater/index.js');
  rolloutMod = await import('../src/services/updater/agentRollout.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'Acme Rollout Corp', 'acme-rollout', 'ops@acme.test', 'active')"
    )
    .run(tenantId);
  dbMod.db
    .prepare('INSERT OR IGNORE INTO sites (id, tenant_id, name, subnet) VALUES (?, ?, ?, ?)')
    .run(siteHqId, tenantId, 'HQ Lab', '10.10.1.0/24');
  dbMod.db
    .prepare('INSERT OR IGNORE INTO sites (id, tenant_id, name, subnet) VALUES (?, ?, ?, ?)')
    .run(siteBranchId, tenantId, 'Branch Office', '10.10.2.0/24');

  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, companion_installed, companion_version, tray_version, agent_protocol_version)
       VALUES (?, ?, ?, ?, ?, 'windows', 'online', 1, ?, ?, ?)`
    )
    .run('dev-pinned', 'mesh-dev-pinned', tenantId, siteHqId, 'WIN-PINNED-01', '3.1.0', '3.1.0', 1);
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, companion_installed, companion_version, tray_version, agent_protocol_version)
       VALUES (?, ?, ?, ?, ?, 'linux', 'online', 1, ?, ?, ?)`
    )
    .run('dev-newer', 'mesh-dev-newer', tenantId, siteHqId, 'LNX-BETA-01', '3.9.0-beta.1', '3.9.0', 2);
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, companion_installed, companion_version, tray_version, agent_protocol_version)
       VALUES (?, ?, ?, ?, ?, 'macos', 'online', 1, ?, ?, ?)`
    )
    .run('dev-legacy', 'mesh-dev-legacy', tenantId, siteBranchId, 'MAC-LEG-01', '2.6.1', '2.6.1', 1);

  app = Fastify({ bodyLimit: 16 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  // Bootstrap admin + verify TOTP
  const setupRes = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: {
      setupCode: 'TEST-SETUP-CODE-0001',
      username: 'rolloutadmin',
      email: 'rolloutadmin@acme.test',
      password: 'Str0ng!UpdaterPassword99'
    }
  });
  assert.equal(setupRes.statusCode, 200);
  const setupBody = setupRes.json() as { totpSecret: string };
  adminCookie = extractCookie(setupRes.headers['set-cookie'], 'vitrine_session');
  const code = vault.generateTotpForStep(setupBody.totpSecret, Math.floor(Date.now() / 1000 / 30));
  const mfaRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { code, totpOnly: true }
  });
  assert.equal(mfaRes.statusCode, 200);
});

test.after(async () => {
  try {
    await app?.close();
  } catch {}
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. Stable vs Alpha commit parity shows Up-to-Date when main matches release commit', () => {
  const svc = new updaterMod.SystemUpdaterService();
  (svc as any).cachedCommits = [
    { sha: '111aaaa', date: '2026-12-01T00:00:00Z', author: 'Dev', message: 'Base commit', schemaVersion: 21 },
    { sha: 'abc1234', date: '2026-12-08T00:00:00Z', author: 'Dev', message: 'Release v3.2.0', schemaVersion: 21 }
  ];
  (svc as any).cachedReleases = [
    {
      version: '3.2.0',
      tag: 'v3.2.0',
      commitSha: 'abc1234',
      dockerTag: 'tylerhats/vitrine-rmm:3.2.0',
      publishedAt: '2026-12-08T01:00:00Z',
      schemaVersion: 21,
      title: 'v3.2.0',
      releaseNotes: 'Release'
    }
  ];

  // Even if installed_commit still says tag 'v3.2.0' and channel is switched to 'alpha', it matches main commit abc1234
  dbMod.db
    .prepare("UPDATE settings SET update_channel = 'alpha', installed_version = '3.2.0', installed_commit = 'v3.2.0' WHERE id = 1")
    .run();

  const equalStatus = svc.getStatus();
  assert.equal(equalStatus.stableMatchesAlpha, true);
  assert.equal(equalStatus.updateAvailable, false);
  assert.equal(equalStatus.canSwitchAlphaToStable, true);
  assert.equal(equalStatus.dockerImageRef, 'tylerhats/vitrine-rmm:alpha');

  // Now simulate a new commit pushed to main ahead of the v3.2.0 release commit
  (svc as any).cachedCommits.push({
    sha: 'def5678',
    date: '2026-12-09T00:00:00Z',
    author: 'Dev',
    message: 'New alpha fix',
    schemaVersion: 21
  });

  const aheadAvailable = svc.getStatus();
  assert.equal(aheadAvailable.stableMatchesAlpha, false);
  assert.equal(aheadAvailable.updateAvailable, true);
  assert.equal(aheadAvailable.pendingAlphaCommits.length, 1);
  assert.equal(aheadAvailable.pendingAlphaCommits[0].sha, 'def5678');

  // Simulate running on the newer alpha commit def5678 -> switching back to Stable must be locked
  dbMod.db.prepare("UPDATE settings SET installed_commit = 'def5678' WHERE id = 1").run();
  const runningAlpha = svc.getStatus();
  assert.equal(runningAlpha.updateAvailable, false);
  assert.equal(runningAlpha.canSwitchAlphaToStable, false);
  assert.ok(runningAlpha.alphaToStableBlockReason);

  // Restore clean setting state
  dbMod.db
    .prepare("UPDATE settings SET update_channel = 'stable', installed_commit = ? WHERE id = 1")
    .run(dbMod.APP_INSTALLED_COMMIT);
});

test('2. Agent rollout hierarchy, maintenance windows & forward/backward compatibility rules work', async () => {
  assert.equal(rolloutMod.classifyAgentCompatibility('3.2.0', '3.2.0').status, 'up_to_date');
  assert.equal(rolloutMod.classifyAgentCompatibility('3.9.0-beta.1', '3.2.0').status, 'forward_compat');
  assert.equal(rolloutMod.classifyAgentCompatibility('3.9.0-beta.1', '3.2.0').compatible, true);
  assert.equal(rolloutMod.classifyAgentCompatibility('2.6.1', '3.2.0').status, 'legacy_compat');
  assert.equal(rolloutMod.classifyAgentCompatibility('2.2.0', '3.2.0').status, 'unsupported');
  assert.equal(rolloutMod.classifyAgentCompatibility('2.2.0', '3.2.0').compatible, false);

  // Create hierarchical policies: client -> site -> device
  rolloutMod.upsertAgentUpdatePolicy({
    scope_tier: 'client',
    target_id: tenantId,
    mode: 'manual_only',
    update_tray: true,
    auto_rollback: true,
    allow_newer_agents: true
  });
  rolloutMod.upsertAgentUpdatePolicy({
    scope_tier: 'site',
    target_id: siteHqId,
    mode: 'scheduled_window',
    window_days: ['tue', 'wed'],
    window_start_utc: '23:00',
    window_end_utc: '02:00',
    update_tray: true,
    auto_rollback: true,
    allow_newer_agents: true
  });
  rolloutMod.upsertAgentUpdatePolicy({
    scope_tier: 'device',
    target_id: 'dev-pinned',
    mode: 'pinned',
    pinned_version: '3.1.0',
    update_tray: true,
    auto_rollback: true,
    allow_newer_agents: true
  });

  assert.equal(rolloutMod.resolveEffectiveAgentUpdatePolicy('dev-pinned').mode, 'pinned');
  assert.equal(rolloutMod.resolveEffectiveAgentUpdatePolicy('dev-newer').mode, 'scheduled_window');
  assert.equal(rolloutMod.resolveEffectiveAgentUpdatePolicy('dev-legacy').mode, 'manual_only');
  assert.equal(rolloutMod.resolveEffectiveAgentUpdatePolicy({ id: 'dev-other' }).scope_tier, 'global');

  // Maintenance window UTC wrap check (2026-12-08 is Tuesday; 2026-12-09 is Wednesday)
  const hqPolicy = rolloutMod.resolveEffectiveAgentUpdatePolicy('dev-newer');
  assert.equal(rolloutMod.isWithinMaintenanceWindow(hqPolicy, new Date('2026-12-08T23:30:00Z')), true);
  assert.equal(rolloutMod.isWithinMaintenanceWindow(hqPolicy, new Date('2026-12-09T01:15:00Z')), true);
  assert.equal(rolloutMod.isWithinMaintenanceWindow(hqPolicy, new Date('2026-12-09T12:00:00Z')), false);

  // Forward-compat newer agent ('dev-newer' @ 3.9.0-beta.1) is skipped cleanly unless force=true
  const skipNewer = await rolloutMod.queueAgentOtaUpdateForDevice('dev-newer', { force: false });
  assert.equal(skipNewer.success, false);
  assert.equal(skipNewer.skipped, true);

  // Pinned version matches installed ('dev-pinned' @ 3.1.0) -> skipped unless force=true
  const skipPinned = await rolloutMod.queueAgentOtaUpdateForDevice('dev-pinned', { force: false });
  assert.equal(skipPinned.success, false);
  assert.equal(skipPinned.skipped, true);
});

test('3. Cache-busted branding URLs rotate immediately when tray or portal logo bytes change', () => {
  const iconPath = path.join(tmpBrandingDir, 'live-tray-test.png');
  fs.writeFileSync(iconPath, Buffer.from('PNG-BYTES-V1'));

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO policies (id, name, tier, target_id, tray_brand_name, tray_icon_url, tray_enabled, overrides_json)
       VALUES ('pol-tray-test', 'Site Tray Test', 'site', ?, 'Acme Tray', '/branding/live-tray-test.png', 1, '["tray_brand_name","tray_icon_url","tray_enabled"]')`
    )
    .run(siteHqId);

  const firstCfg = policyMod.buildEffectiveTrayConfigForDevice('dev-pinned');
  assert.match(firstCfg.iconUrl, /^\/branding\/live-tray-test\.png\?v=[0-9a-f]{12}$/);

  // Update file contents + mtime and verify cache-buster updates deterministically
  fs.writeFileSync(iconPath, Buffer.from('PNG-BYTES-V2-CHANGED'));
  const future = new Date(Date.now() + 2000);
  fs.utimesSync(iconPath, future, future);

  const secondCfg = policyMod.buildEffectiveTrayConfigForDevice('dev-pinned');
  assert.match(secondCfg.iconUrl, /^\/branding\/live-tray-test\.png\?v=[0-9a-f]{12}$/);
  assert.notEqual(secondCfg.iconUrl, firstCfg.iconUrl);
});

test('4. Updater agent-policy, fleet-status & ota-manifest routes enforce auth & return compatibility metadata', async () => {
  const unauthRes = await app.inject({ method: 'GET', url: '/api/updater/agent-policies' });
  assert.equal(unauthRes.statusCode, 401);

  const unauthManifest = await app.inject({ method: 'GET', url: '/api/agent/ota-manifest' });
  assert.equal(unauthManifest.statusCode, 401);

  // Authenticated CRUD on agent update policies
  const putRes = await app.inject({
    method: 'PUT',
    url: '/api/updater/agent-policies',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      scope_tier: 'site',
      target_id: siteBranchId,
      mode: 'auto_immediate',
      update_tray: true,
      auto_rollback: true,
      allow_newer_agents: true
    }
  });
  assert.equal(putRes.statusCode, 200);
  const createdPolicyId = putRes.json().policy.id as string;
  assert.ok(createdPolicyId);

  const listPolRes = await app.inject({
    method: 'GET',
    url: '/api/updater/agent-policies',
    headers: { cookie: adminCookie }
  });
  assert.equal(listPolRes.statusCode, 200);
  assert.ok(listPolRes.json().policies.some((p: any) => p.id === createdPolicyId));

  // Global fallback rule cannot be deleted
  const delGlobalRes = await app.inject({
    method: 'DELETE',
    url: '/api/updater/agent-policies/aup-global',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(delGlobalRes.statusCode, 400);

  // Delete created site policy
  const delSiteRes = await app.inject({
    method: 'DELETE',
    url: `/api/updater/agent-policies/${createdPolicyId}`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(delSiteRes.statusCode, 200);

  // Fleet status + OTA manifest
  const fleetRes = await app.inject({
    method: 'GET',
    url: '/api/updater/agent-fleet',
    headers: { cookie: adminCookie }
  });
  assert.equal(fleetRes.statusCode, 200);
  const fleet = fleetRes.json().fleet as any[];
  assert.ok(fleet.some((d) => d.id === 'dev-pinned' && d.tray_version === '3.1.0'));
  assert.ok(fleet.some((d) => d.id === 'dev-newer' && d.compatibility === 'forward_compat'));

  const manifestRes = await app.inject({
    method: 'GET',
    url: '/api/agent/ota-manifest',
    headers: { cookie: adminCookie }
  });
  assert.equal(manifestRes.statusCode, 200);
  const manifest = manifestRes.json();
  assert.equal(manifest.protocolVersion, 2);
  assert.deepEqual(manifest.supportedProtocolVersions, [1, 2]);
  assert.equal(manifest.minSupportedAgentVersion, '2.4.0');
  assert.ok(manifest.platforms['linux-tray']);

  // Push update to MAC-LEG-01 (dev-legacy @ 2.6.1) -> verifies queued task when linux/macos artifact exists
  const pushRes = await app.inject({
    method: 'POST',
    url: '/api/updater/push-agents',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { scopeTier: 'device', targetId: 'dev-pinned', force: true }
  });
  assert.equal(pushRes.statusCode, 200);
  const pushBody = pushRes.json();
  assert.equal(pushBody.success, true);
  assert.equal(pushBody.queuedCount, 1);

  const taskRow = dbMod.db
    .prepare("SELECT task_type, payload_json, status FROM agent_tasks WHERE device_id = 'dev-pinned' ORDER BY created_at DESC LIMIT 1")
    .get() as any;
  assert.equal(taskRow.task_type, 'self_update');
  const taskPayload = JSON.parse(taskRow.payload_json);
  assert.equal(taskPayload.autoRollback, true);
  assert.equal(taskPayload.platform, 'windows');
});
