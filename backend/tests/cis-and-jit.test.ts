import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-cis-jit-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-cis-jit-32b!';

let dbMod: typeof import('../src/db/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let vaultMod: typeof import('../src/services/vault/index.js');
let cisMod: typeof import('../src/services/compliance/cisBenchmarks.js');
let jitMod: typeof import('../src/services/compliance/jitElevation.js');
let qbrMod: typeof import('../src/services/reports/qbrPdf.js');

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  authMod = await import('../src/services/auth/index.js');
  vaultMod = await import('../src/services/vault/index.js');
  cisMod = await import('../src/services/compliance/cisBenchmarks.js');
  jitMod = await import('../src/services/compliance/jitElevation.js');
  qbrMod = await import('../src/services/reports/qbrPdf.js');
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore cleanup errors
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('CIS Level 1 benchmarks generate scripts, score results, respect tenant/auditor isolation, and populate QBR JSON & PDF', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    for (const osType of ['windows', 'linux', 'macos'] as const) {
      const spec = cisMod.getCisBenchmarkForOs(osType);
      assert.ok(spec.id.includes('-l1'));
      assert.match(spec.code, /---VITRINE_CIS_JSON_START---/);
      assert.match(spec.code, /---VITRINE_CIS_JSON_END---/);
    }

    // Seed two tenants, two managed devices, and two scoped auditors
    dbMod.db
      .prepare(
        `INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES
         ('t-cis-a', 'Acme CIS A', 'acme-cis-a', 'a@acme.test', 'active'),
         ('t-cis-b', 'Beta CIS B', 'beta-cis-b', 'b@beta.test', 'active')`
      )
      .run();
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, device_scope) VALUES
         ('dev-cis-win', 'node//dev-cis-win', 't-cis-a', 'WS-ACME-01', 'windows', 'online', 'active', 'standard'),
         ('dev-cis-lin', 'node//dev-cis-lin', 't-cis-b', 'SRV-BETA-01', 'linux', 'online', 'active', 'standard')`
      )
      .run();

    const passHash = await vaultMod.hashPasswordScryptAsync('CisAudit!2026');
    const totpEnc = vaultMod.encryptVaultSecret(vaultMod.generateRandomBase32(20));
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (id, username, email, role, tenant_id, active, password_hash, totp_secret, totp_enabled, totp_confirmed_at) VALUES
         ('u-cis-tech', 'cis.tech', 'tech@acme.test', 'technician', NULL, 1, ?, ?, 1, CURRENT_TIMESTAMP),
         ('u-cis-aud-a', 'cis.aud.a', 'aud.a@acme.test', 'auditor', 't-cis-a', 1, ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(passHash, totpEnc, passHash, totpEnc);

    const techSess = authMod.createUserSession('u-cis-tech', '127.0.0.1', 'test', { mfaVerified: true });
    const audASess = authMod.createUserSession('u-cis-aud-a', '127.0.0.1', 'test', { mfaVerified: true });

    // Trigger CIS L1 scan for Acme Windows device
    const scanRes = await app.inject({
      method: 'POST',
      url: '/api/devices/dev-cis-win/cis/scan',
      headers: { cookie: `vitrine_session=${techSess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: {}
    });
    assert.equal(scanRes.statusCode, 200);
    const { runId, taskId } = scanRes.json();
    assert.ok(runId && taskId);

    // Simulate agent task check-in result containing structured CIS JSON block
    const payload = JSON.stringify({
      benchmarkId: 'CIS_WIN_L1',
      checks: [
        { controlId: 'WIN-L1-1.1', section: 'Encryption', title: 'BitLocker', status: 'pass', observed: 'On', expected: 'On' },
        { controlId: 'WIN-L1-9.1', section: 'Firewall', title: 'Defender Firewall', status: 'pass', observed: 'True', expected: 'True' },
        { controlId: 'WIN-L1-18.4', section: 'Network', title: 'Disable SMBv1', status: 'fail', observed: 'Enabled', expected: 'Disabled', remediation: 'Disable SMBv1' },
        { controlId: 'WIN-L1-2.3.17', section: 'UAC', title: 'EnableLUA', status: 'pass', observed: '1', expected: '1' }
      ]
    });
    const stdout = `Running audit...\n---VITRINE_CIS_JSON_START---\n${payload}\n---VITRINE_CIS_JSON_END---\n`;
    const ingested = cisMod.ingestCisAuditTaskResult(
      { id: taskId, device_id: 'dev-cis-win', payload_json: JSON.stringify({ cisRunId: runId }) },
      stdout,
      '',
      'completed'
    );
    assert.equal(ingested, true);

    // Verify scored summary updated on device row (3 pass / 4 = 75.0%, failed_count = 1)
    const devCis = await app.inject({
      method: 'GET',
      url: '/api/devices/dev-cis-win/cis',
      headers: { cookie: `vitrine_session=${audASess.rawToken}` }
    });
    assert.equal(devCis.statusCode, 200);
    const devCisJson = devCis.json();
    assert.equal(devCisJson.summary.cis_score_pct, 75);
    assert.equal(devCisJson.summary.cis_failed_count, 1);
    assert.equal(devCisJson.checks.length, 4);

    // Scoped auditor cannot trigger scans or read another tenant's device CIS
    const audPostBlocked = await app.inject({
      method: 'POST',
      url: '/api/devices/dev-cis-win/cis/scan',
      headers: { cookie: `vitrine_session=${audASess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: {}
    });
    assert.equal(audPostBlocked.statusCode, 403);

    const audCrossTenant = await app.inject({
      method: 'GET',
      url: '/api/devices/dev-cis-lin/cis',
      headers: { cookie: `vitrine_session=${audASess.rawToken}` }
    });
    assert.equal(audCrossTenant.statusCode, 403);

    // Fleet CIS summary for auditor shows only t-cis-a
    const fleetCis = await app.inject({
      method: 'GET',
      url: '/api/compliance/cis/summary',
      headers: { cookie: `vitrine_session=${audASess.rawToken}` }
    });
    assert.equal(fleetCis.statusCode, 200);
    assert.equal(fleetCis.json().totalDevices, 1);
    assert.equal(fleetCis.json().averageScorePct, 75);

    // QBR JSON & PDF include cisCompliancePct
    const qbrJsonRes = await app.inject({
      method: 'GET',
      url: '/api/reports/qbr?tenant_id=t-cis-a',
      headers: { cookie: `vitrine_session=${techSess.rawToken}` }
    });
    assert.equal(qbrJsonRes.statusCode, 200);
    assert.equal(qbrJsonRes.json().cisCompliancePct, 75);

    const pdfRes = await qbrMod.generateQbrPdfBuffer({ tenantId: 't-cis-a' });
    assert.equal(pdfRes.data.cisCompliancePct, 75);
    assert.equal(pdfRes.data.cisScannedDevices, 1);
    assert.ok(pdfRes.buffer.subarray(0, 5).toString('utf8') === '%PDF-');
  } finally {
    await app.close();
  }
});

test('JIT Admin Elevation validates usernames, rejects QuickSupport, enforces Dual-Control 202 approval, revokes on expiry sweep', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    // Seed users (two super admins so peer approval works cleanly)
    const passHash = await vaultMod.hashPasswordScryptAsync('JitAdmin!2026');
    const totpEnc = vaultMod.encryptVaultSecret(vaultMod.generateRandomBase32(20));
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (id, username, email, role, active, password_hash, totp_secret, totp_enabled, totp_confirmed_at) VALUES
         ('u-jit-sa1', 'jit.sa1', 'sa1@example.test', 'super_admin', 1, ?, ?, 1, CURRENT_TIMESTAMP),
         ('u-jit-sa2', 'jit.sa2', 'sa2@example.test', 'super_admin', 1, ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(passHash, totpEnc, passHash, totpEnc);

    dbMod.db
      .prepare(
        `INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES
         ('t-quicksupport', 'QuickSupport Sandbox', 'quicksupport', 'qs@example.test', 'active')`
      )
      .run();
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, device_scope) VALUES
         ('dev-jit-win', 'node//dev-jit-win', 't-cis-a', 'WIN-JIT-01', 'windows', 'online', 'active', 'standard'),
         ('dev-jit-qs', 'node//dev-jit-qs', 't-quicksupport', 'QS-JIT-01', 'windows', 'online', 'active', 'quicksupport')`
      )
      .run();

    const sa1Sess = authMod.createUserSession('u-jit-sa1', '127.0.0.1', 'test', { mfaVerified: true });
    const sa2Sess = authMod.createUserSession('u-jit-sa2', '127.0.0.1', 'test', { mfaVerified: true });

    // Username validator blocks built-in privileged accounts & traversal chars
    assert.throws(() => jitMod.validateJitTargetUsername('Administrator', 'windows'));
    assert.throws(() => jitMod.validateJitTargetUsername('root', 'linux'));
    assert.throws(() => jitMod.validateJitTargetUsername('../bad', 'windows'));
    assert.equal(jitMod.validateJitTargetUsername('jdoe', 'linux'), 'jdoe');

    // QuickSupport sandbox device is rejected (409)
    const qsRes = await app.inject({
      method: 'POST',
      url: '/api/devices/dev-jit-qs/jit-elevation',
      headers: { cookie: `vitrine_session=${sa1Sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { targetUsername: 'jdoe', durationMinutes: 30, reason: 'Ticket #1' }
    });
    assert.equal(qsRes.statusCode, 409);

    // Enable Dual-Control for jit_admin_elevation -> returns 202 pending approval
    dbMod.db.prepare("UPDATE approval_rules SET enabled = 1, approval_mode = 'multi_admin', required_approvals = 1 WHERE action_key = 'jit_admin_elevation'").run();

    const reqPending = await app.inject({
      method: 'POST',
      url: '/api/devices/dev-jit-win/jit-elevation',
      headers: { cookie: `vitrine_session=${sa1Sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { targetUsername: 'jdoe', durationMinutes: 30, reason: 'Install signed driver' }
    });
    assert.equal(reqPending.statusCode, 202);
    const approvalId = reqPending.json().approvalRequest?.id;
    assert.ok(approvalId);

    // Peer admin approves -> registerJitApprovalExecutor auto-creates grant + dispatches jit_elevate task
    const voteRes = await app.inject({
      method: 'POST',
      url: `/api/approvals/requests/${encodeURIComponent(approvalId)}/vote`,
      headers: { cookie: `vitrine_session=${sa2Sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { decision: 'approve', comment: 'Approved' }
    });
    assert.equal(voteRes.statusCode, 200);

    const grants = jitMod.listDeviceJitGrants('dev-jit-win');
    assert.equal(grants.length, 1);
    const grant = grants[0];
    assert.equal(grant.status, 'pending_dispatch');
    assert.ok(grant.grant_task_id);

    // Simulate agent task check-in completion for jit_elevate -> transitions to 'active'
    const handled = jitMod.handleJitTaskCompletion(
      {
        id: grant.grant_task_id,
        task_type: 'jit_elevate',
        device_id: 'dev-jit-win',
        payload_json: JSON.stringify({ jitGrantId: grant.id, username: 'jdoe' })
      },
      'completed',
      JSON.stringify({ grantId: grant.id, username: 'jdoe', wasAlreadyAdmin: false }),
      ''
    );
    assert.equal(handled, true);

    const activeRow = dbMod.db.prepare('SELECT status FROM jit_elevation_grants WHERE id = ?').get(grant.id) as { status: string };
    assert.equal(activeRow.status, 'active');

    // Backdate expires_at to the past and run server sweep -> automatically queues jit_revoke
    dbMod.db.prepare("UPDATE jit_elevation_grants SET expires_at = datetime('now', '-2 minutes') WHERE id = ?").run(grant.id);
    jitMod.sweepExpiredJitElevationGrants();

    const revokingRow = dbMod.db
      .prepare('SELECT status, revoke_task_id FROM jit_elevation_grants WHERE id = ?')
      .get(grant.id) as { status: string; revoke_task_id: string | null };
    assert.equal(revokingRow.status, 'revoking');
    assert.ok(revokingRow.revoke_task_id);

    // Complete jit_revoke task -> transitions grant to 'expired'
    jitMod.handleJitTaskCompletion(
      {
        id: revokingRow.revoke_task_id!,
        task_type: 'jit_revoke',
        device_id: 'dev-jit-win',
        payload_json: JSON.stringify({ jitGrantId: grant.id, username: 'jdoe' })
      },
      'completed',
      'Revoked jdoe',
      ''
    );
    const finalRow = dbMod.db.prepare('SELECT status, revoked_at FROM jit_elevation_grants WHERE id = ?').get(grant.id) as { status: string; revoked_at: string | null };
    assert.equal(finalRow.status, 'expired');
    assert.ok(finalRow.revoked_at);
  } finally {
    await app.close();
  }
});
