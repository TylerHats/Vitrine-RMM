import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-review-remed-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-review-remed-32b!';

let dbMod: typeof import('../src/db/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let vaultMod: typeof import('../src/services/vault/index.js');
let passkeysMod: typeof import('../src/services/auth/passkeys.js');
let scimMod: typeof import('../src/services/auth/scim.js');
let approvalsMod: typeof import('../src/services/approvals/index.js');
let endpointBackupsMod: typeof import('../src/services/backup/endpointBackups.js');
let backupMod: typeof import('../src/services/backup/index.js');
let jitMod: typeof import('../src/services/compliance/jitElevation.js');
let mediaMod: typeof import('../src/services/media/mediaHub.js');
let checkinMod: typeof import('../src/services/agent/checkinProcessor.js');

async function buildApp(): Promise<FastifyInstance> {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();
  return app;
}

function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function loadAuthenticatedUser(userId: string) {
  const sess = authMod.createUserSession(userId, '127.0.0.1', 'test-helper', { mfaVerified: true });
  const user = authMod.isSessionTokenActive(hashSessionToken(sess.rawToken));
  assert.ok(user, `Expected active user for ${userId}`);
  return user;
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  authMod = await import('../src/services/auth/index.js');
  vaultMod = await import('../src/services/vault/index.js');
  passkeysMod = await import('../src/services/auth/passkeys.js');
  scimMod = await import('../src/services/auth/scim.js');
  approvalsMod = await import('../src/services/approvals/index.js');
  endpointBackupsMod = await import('../src/services/backup/endpointBackups.js');
  backupMod = await import('../src/services/backup/index.js');
  jitMod = await import('../src/services/compliance/jitElevation.js');
  mediaMod = await import('../src/services/media/mediaHub.js');
  checkinMod = await import('../src/services/agent/checkinProcessor.js');

  const passHash = await vaultMod.hashPasswordScryptAsync('ReviewRemTest!2026');
  const totpEnc = vaultMod.encryptVaultSecret(vaultMod.generateRandomBase32(20));

  dbMod.db
    .prepare(
      `INSERT OR IGNORE INTO tenants (id, name, slug, contact_email)
       VALUES ('t-rr-a', 'Tenant A', 'rr-tenant-a', 'a@example.test'), ('t-rr-b', 'Tenant B', 'rr-tenant-b', 'b@example.test')`
    )
    .run();

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (id, username, email, role, tenant_id, active, password_hash, totp_secret, totp_enabled, totp_confirmed_at)
       VALUES
         ('u-rr-sa1', 'rr.sa1', 'rr.sa1@example.test', 'super_admin', NULL, 1, ?, ?, 1, CURRENT_TIMESTAMP),
         ('u-rr-sa2', 'rr.sa2', 'rr.sa2@example.test', 'super_admin', NULL, 1, ?, ?, 1, CURRENT_TIMESTAMP),
         ('u-rr-ta', 'rr.ta', 'rr.ta@example.test', 'client_admin', 't-rr-a', 1, ?, ?, 1, CURRENT_TIMESTAMP),
         ('u-rr-tb', 'rr.tb', 'rr.tb@example.test', 'client_admin', 't-rr-b', 1, ?, ?, 1, CURRENT_TIMESTAMP)`
    )
    .run(passHash, totpEnc, passHash, totpEnc, passHash, totpEnc, passHash, totpEnc);

  const tokAEnc = vaultMod.encryptVaultSecret('rr-agent-token-a');
  const tokBEnc = vaultMod.encryptVaultSecret('rr-agent-token-b');
  const tokAHash = vaultMod.computeAgentTokenHash('rr-agent-token-a');
  const tokBHash = vaultMod.computeAgentTokenHash('rr-agent-token-b');
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, hostname, tenant_id, os_type, status, lifecycle_state, agent_auth_token, agent_token_hash, last_seen)
       VALUES
         ('dev-rr-a', 'mesh-rr-a', 'HOST-RR-A', 't-rr-a', 'windows', 'online', 'active', ?, ?, CURRENT_TIMESTAMP),
         ('dev-rr-b', 'mesh-rr-b', 'HOST-RR-B', 't-rr-b', 'linux', 'online', 'active', ?, ?, CURRENT_TIMESTAMP)`
    )
    .run(tokAEnc, tokAHash, tokBEnc, tokBHash);
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore close errors during teardown
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. Passkeys enforce Step-Up MFA on register/delete and harden RP/Origin resolution', async () => {
  const app = await buildApp();
  const prevNodeEnv = process.env.NODE_ENV;
  const prevDomain = (
    dbMod.db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() as { custom_domain?: string | null } | undefined
  )?.custom_domain;

  try {
    const noMfaSess = authMod.createUserSession('u-rr-sa1', '127.0.0.1', 'test', { mfaVerified: false });
    const mfaSess = authMod.createUserSession('u-rr-sa1', '127.0.0.1', 'test', { mfaVerified: true });

    for (const req of [
      { method: 'POST' as const, url: '/api/auth/passkey/register/options', payload: {} },
      { method: 'POST' as const, url: '/api/auth/passkey/register/verify', payload: { challengeId: 'x', response: {} } },
      { method: 'DELETE' as const, url: '/api/auth/passkey/credentials/cred-nonexistent' }
    ]) {
      const res = await app.inject({
        ...req,
        headers: { cookie: `vitrine_session=${noMfaSess.rawToken}`, 'x-vitrine-csrf': '1' }
      });
      assert.equal(res.statusCode, 403, `${req.method} ${req.url} must require Step-Up MFA`);
      assert.equal(res.json().mfaRequired, true);
    }

    const okOpts = await app.inject({
      method: 'POST',
      url: '/api/auth/passkey/register/options',
      headers: { cookie: `vitrine_session=${mfaSess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: {}
    });
    assert.equal(okOpts.statusCode, 200);
    assert.equal(okOpts.json().success, true);

    dbMod.db.prepare("UPDATE settings SET custom_domain = 'https://rmm.example.test' WHERE id = 1").run();
    const ctxCustom = passkeysMod.resolveWebAuthnRpAndOrigin({
      protocol: 'https',
      headers: { host: 'rmm.example.test', origin: 'https://evil.example' }
    } as any);
    assert.equal(ctxCustom.rpID, 'rmm.example.test');
    assert.equal(ctxCustom.origin, 'https://rmm.example.test');

    const ctxLocalWhenCustom = passkeysMod.resolveWebAuthnRpAndOrigin({
      protocol: 'https',
      headers: { host: 'rmm.example.test', origin: 'http://localhost:5173' }
    } as any);
    assert.equal(ctxLocalWhenCustom.rpID, 'rmm.example.test');
    assert.equal(ctxLocalWhenCustom.origin, 'https://rmm.example.test');

    dbMod.db.prepare("UPDATE settings SET custom_domain = '' WHERE id = 1").run();
    process.env.NODE_ENV = 'production';
    const ctxProd = passkeysMod.resolveWebAuthnRpAndOrigin({
      protocol: 'https',
      headers: { host: 'prod.rmm.test', origin: 'http://localhost:5173' }
    } as any);
    assert.equal(ctxProd.rpID, 'prod.rmm.test');
    assert.equal(ctxProd.origin, 'https://prod.rmm.test');
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    dbMod.db.prepare('UPDATE settings SET custom_domain = ? WHERE id = 1').run(prevDomain ?? '');
    await app.close();
  }
});

test('2. Restic REST target rejects command-injection characters and accepts clean HTTPS URL', () => {
  for (const badEndpoint of [
    'https://backup.test/repo;whoami',
    'https://backup.test/$(id)',
    'https://backup.test/`uname`',
    'https://backup.test/repo"bad',
    'https://backup.test/repo with space'
  ]) {
    assert.throws(
      () =>
        endpointBackupsMod.createBackupStorageTarget({
          tenantId: 't-rr-a',
          name: 'Bad REST Target',
          targetType: 'rest',
          endpointOrPath: badEndpoint,
          resticPassword: 'StrongResticPassword!1'
        }),
      /unsafe characters|invalid|must/i,
      `Expected rejection for REST endpoint: ${badEndpoint}`
    );
  }

  const ok = endpointBackupsMod.createBackupStorageTarget({
    tenantId: 't-rr-a',
    name: 'Clean REST Target',
    targetType: 'rest',
    endpointOrPath: 'https://backup.test:8000/repo',
    resticPassword: 'StrongResticPassword!1'
  });
  assert.ok(ok.id);
  assert.equal(ok.target_type, 'rest');
});

test('3. JIT elevation enforces cross-device/cross-tenant isolation, server expiry cap, and pending expiry sweep', async () => {
  const app = await buildApp();
  try {
    const saSess = authMod.createUserSession('u-rr-sa1', '127.0.0.1', 'test', { mfaVerified: true });
    const tbSess = authMod.createUserSession('u-rr-tb', '127.0.0.1', 'test', { mfaVerified: true });

    const reqRes = jitMod.requestJitElevation({
      deviceId: 'dev-rr-a',
      targetUsername: 'alice.tech',
      durationMinutes: 9999, // Must clamp to <= 480 minutes
      reason: 'Emergency driver troubleshooting',
      actorUser: loadAuthenticatedUser('u-rr-sa1'),
      mfaVerified: true
    });
    assert.equal(reqRes.status, 201);
    const reqGrant = reqRes.grant as { id?: string; duration_minutes?: number; expires_at?: string } | undefined;
    assert.ok(reqGrant?.id);
    const grantId = reqGrant.id;

    // Clamped duration ceiling <= 480m
    assert.equal(reqGrant.duration_minutes, 480);
    const serverExpMs = new Date(String(reqGrant.expires_at)).getTime();
    assert.ok(serverExpMs <= Date.now() + 481 * 60_000);

    // Cross-device IDOR: grant on dev-rr-a cannot be revoked via dev-rr-b route
    const wrongDev = await app.inject({
      method: 'POST',
      url: `/api/devices/dev-rr-b/jit-elevation/${grantId}/revoke`,
      headers: { cookie: `vitrine_session=${saSess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { reason: 'IDOR attempt' }
    });
    assert.equal(wrongDev.statusCode, 404);

    // Cross-tenant IDOR: tenant B user cannot revoke tenant A device grant
    const wrongTenant = await app.inject({
      method: 'POST',
      url: `/api/devices/dev-rr-a/jit-elevation/${grantId}/revoke`,
      headers: { cookie: `vitrine_session=${tbSess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { reason: 'Cross-tenant attempt' }
    });
    assert.equal(wrongTenant.statusCode, 403);

    // Agent completion cannot extend expires_at past server cap
    const farFuture = new Date(Date.now() + 7 * 86_400_000).toISOString();
    jitMod.handleJitTaskCompletion(
      {
        id: reqRes.taskId!,
        task_type: 'jit_elevate',
        device_id: 'dev-rr-a',
        payload_json: JSON.stringify({ jitGrantId: grantId })
      },
      'completed',
      JSON.stringify({ wasAlreadyAdmin: false, expiresAtIso: farFuture }),
      ''
    );
    const updatedGrant = dbMod.db
      .prepare('SELECT status, expires_at FROM jit_elevation_grants WHERE id = ?')
      .get(grantId) as { status: string; expires_at: string };
    assert.equal(updatedGrant.status, 'active');
    assert.equal(new Date(updatedGrant.expires_at).getTime(), serverExpMs);

    // Overdue pending_dispatch grants are reaped by sweepExpiredJitElevationGrants
    const pendingGrantId = 'jit-pending-expired-1';
    const pendingTaskId = 'task-jit-pending-exp-1';
    dbMod.db
      .prepare(
        `INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
         VALUES (?, 'dev-rr-a', 't-rr-a', 'jit_elevate', '{}', 'queued', 'rr.sa1')`
      )
      .run(pendingTaskId);
    dbMod.db
      .prepare(
        `INSERT INTO jit_elevation_grants
           (id, device_id, tenant_id, target_username, os_family, duration_minutes, reason, requested_by, status, grant_task_id, expires_at)
         VALUES (?, 'dev-rr-a', 't-rr-a', 'bob.temp', 'windows', 15, 'Offline window test', 'rr.sa1', 'pending_dispatch', ?, datetime('now', '-5 minutes'))`
      )
      .run(pendingGrantId, pendingTaskId);

    jitMod.sweepExpiredJitElevationGrants();
    const reapedGrant = dbMod.db
      .prepare('SELECT status, revoke_reason FROM jit_elevation_grants WHERE id = ?')
      .get(pendingGrantId) as { status: string; revoke_reason: string };
    assert.equal(reapedGrant.status, 'expired');
    const reapedTask = dbMod.db
      .prepare('SELECT status FROM agent_tasks WHERE id = ?')
      .get(pendingTaskId) as { status: string };
    assert.equal(reapedTask.status, 'failed');
  } finally {
    await app.close();
  }
});

test('4. SCIM 2.0 protects privileged accounts, blocks local password reset, revokes API keys on rename+deactivate, rejects dupes, and resyncs roles on group rename', async () => {
  const app = await buildApp();
  const baseUrl = 'https://rmm.example.test/scim/v2';
  const prevDomain = (
    dbMod.db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() as { custom_domain?: string | null } | undefined
  )?.custom_domain;
  dbMod.db.prepare("UPDATE settings SET custom_domain = 'https://rmm.example.test' WHERE id = 1").run();
  try {
    // Blocks PUT/PATCH/DELETE on super_admin
    assert.equal(
      scimMod.updateScimUserPutOrPatch('u-rr-sa1', { userName: 'rr.sa1', active: false }, false, baseUrl).status,
      403
    );
    assert.equal(
      scimMod.updateScimUserPutOrPatch('u-rr-sa1', { Operations: [{ op: 'replace', path: 'active', value: false }] }, true, baseUrl).status,
      403
    );
    assert.equal(scimMod.deleteScimUser('u-rr-sa1').status, 403);

    // Create SCIM user with empty password_hash
    const created = scimMod.createScimUser(
      {
        userName: 'scim.remed',
        emails: [{ value: 'scim.remed@example.test', primary: true }],
        name: { formatted: 'SCIM Remed User' },
        active: true
      },
      baseUrl
    );
    assert.equal(created.status, 201);
    const scimUserId = created.payload.id as string;
    const uRow = dbMod.db.prepare('SELECT password_hash, username FROM users WHERE id = ?').get(scimUserId) as {
      password_hash: string;
      username: string;
    };
    assert.equal(uRow.password_hash, '');

    // Duplicate userName/email returns SCIM 409 uniqueness
    const dup = scimMod.createScimUser(
      { userName: 'scim.remed', emails: [{ value: 'scim.remed@example.test', primary: true }] },
      baseUrl
    );
    assert.equal(dup.status, 409);
    assert.equal(dup.payload.scimType, 'uniqueness');

    // Public password reset refuses to create a token for empty password_hash SCIM user
    const beforeResetCount = (
      dbMod.db.prepare('SELECT COUNT(*) as c FROM user_email_tokens WHERE user_id = ?').get(scimUserId) as { c: number }
    ).c;
    const resetRes = await app.inject({
      method: 'POST',
      url: '/api/auth/password-reset/request',
      payload: { email: 'scim.remed@example.test' }
    });
    assert.equal(resetRes.statusCode, 200);
    const afterResetCount = (
      dbMod.db.prepare('SELECT COUNT(*) as c FROM user_email_tokens WHERE user_id = ?').get(scimUserId) as { c: number }
    ).c;
    assert.equal(afterResetCount, beforeResetCount);

    // Rename + deactivate revokes sessions AND API keys owned under old username
    const scimSess = authMod.createUserSession(scimUserId, '127.0.0.1', 'test', { mfaVerified: true });
    dbMod.db
      .prepare(
        `INSERT INTO api_keys (id, name, key_prefix, key_hash, scopes_json, created_by)
         VALUES ('ak-scim-rev', 'SCIM User Key', 'vrmm_scim', ?, '["devices:read"]', ?)`
      )
      .run(crypto.createHash('sha256').update('fake-key-scim').digest('hex'), uRow.username);

    const deact = scimMod.updateScimUserPutOrPatch(
      scimUserId,
      { userName: 'scim.remed.renamed', emails: [{ value: 'scim.remed@example.test', primary: true }], active: false },
      false,
      baseUrl
    );
    assert.equal(deact.status, 200);
    assert.equal(authMod.isSessionTokenActive(hashSessionToken(scimSess.rawToken)), null);
    const apiKeyRow = dbMod.db.prepare("SELECT revoked_at FROM api_keys WHERE id = 'ak-scim-rev'").get() as {
      revoked_at: string | null;
    };
    assert.ok(apiKeyRow.revoked_at, 'API key created under old username must be revoked on rename+deactivate');

    // Group rename re-syncs member roles when mapped to a Vitrine role
    const memberUser = scimMod.createScimUser(
      { userName: 'scim.grp.member', emails: [{ value: 'scim.grp.member@example.test', primary: true }], active: true },
      baseUrl
    );
    assert.equal(memberUser.status, 201);
    const memberId = memberUser.payload.id as string;

    const grp = scimMod.createScimGroup(
      { displayName: 'Unmapped Team', members: [{ value: memberId }] },
      baseUrl
    );
    assert.equal(grp.status, 201);
    const grpId = grp.payload.id as string;

    dbMod.db
      .prepare('UPDATE settings SET oidc_role_mapping_enabled = 1, oidc_role_mapping_json = ? WHERE id = 1')
      .run(JSON.stringify([{ claim: 'groups', value: 'Vitrine Client Admins', role: 'client_admin', tenantId: 't-rr-a' }]));
    const renamedGrp = scimMod.updateScimGroupPutOrPatch(
      grpId,
      { displayName: 'Vitrine Client Admins', members: [{ value: memberId }] },
      false,
      baseUrl
    );
    assert.equal(renamedGrp.status, 200);
    const syncedMember = dbMod.db.prepare('SELECT role FROM users WHERE id = ?').get(memberId) as { role: string };
    assert.equal(syncedMember.role, 'client_admin');
  } finally {
    dbMod.db.prepare('UPDATE settings SET custom_domain = ? WHERE id = 1').run(prevDomain ?? '');
    await app.close();
  }
});

test('5. Dual-Control gates break-glass export, LAPS rotate+reveal, and force-archive, and executes approved request exactly once', async () => {
  const app = await buildApp();
  try {
    dbMod.db
      .prepare(
        `UPDATE approval_rules
         SET enabled = 1, approval_mode = 'multi_super_admin', required_approvals = 1
         WHERE action_key IN ('laps_reveal_export', 'device_offboard')`
      )
      .run();

    const sa1Sess = authMod.createUserSession('u-rr-sa1', '127.0.0.1', 'test', { mfaVerified: true });
    const sa2User = loadAuthenticatedUser('u-rr-sa2');

    const bgRes = await app.inject({
      method: 'POST',
      url: '/api/laps/break-glass-export',
      headers: { cookie: `vitrine_session=${sa1Sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { format: 'json', tenantId: 't-rr-a' }
    });
    assert.equal(bgRes.statusCode, 202);
    assert.equal(bgRes.json().approvalRequired, true);

    const rotRes = await app.inject({
      method: 'POST',
      url: '/api/devices/dev-rr-a/laps/rotate',
      headers: { cookie: `vitrine_session=${sa1Sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { reveal: true }
    });
    assert.equal(rotRes.statusCode, 202);
    assert.equal(rotRes.json().approvalRequired, true);

    const archRes = await app.inject({
      method: 'POST',
      url: '/api/devices/dev-rr-a/force-archive',
      headers: { cookie: `vitrine_session=${sa1Sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { reason: 'Retired asset' }
    });
    assert.equal(archRes.statusCode, 202);
    assert.equal(archRes.json().approvalRequired, true);

    // Atomic approved -> executing ensures registered executor runs exactly once
    let execCount = 0;
    const reqId = archRes.json().approvalRequest?.id as string;
    assert.ok(reqId);
    approvalsMod.registerApprovalExecutor('device_offboard', async () => {
      execCount++;
      await new Promise((r) => setTimeout(r, 15));
      return { executed: true };
    });

    const [v1, v2] = await Promise.all([
      approvalsMod.voteOnApprovalRequest({ requestId: reqId, voter: sa2User, decision: 'approve', comment: 'First' }),
      approvalsMod.voteOnApprovalRequest({ requestId: reqId, voter: sa2User, decision: 'approve', comment: 'Race' })
    ]);
    assert.equal(execCount, 1, 'Dual-control executor must execute exactly once');
    assert.ok(v1.ok || v2.ok);
    assert.ok(!(v1.ok && v2.ok), 'Second concurrent vote must not re-run executor');
  } finally {
    dbMod.db.prepare("UPDATE approval_rules SET enabled = 0, approval_mode = 'none'").run();
    await app.close();
  }
});

test('6. Rate limiting routes /api/guest-portal/* to strict bucket and prevents spoofed token/auth header bypass', async () => {
  const { setEnabledModules } = await import('../src/services/modules/index.js');
  setEnabledModules({ guest_access: true });
  const app = await buildApp();
  try {
    const guest1 = await app.inject({
      method: 'GET',
      url: '/api/guest-portal/nonexistent-id/meta',
      remoteAddress: '198.51.100.10'
    });
    assert.equal(Number(guest1.headers['x-ratelimit-limit']), 30, '/api/guest-portal/* must use strict bucket');

    const agent1 = await app.inject({
      method: 'POST',
      url: '/api/agent/checkin',
      remoteAddress: '198.51.100.11',
      headers: { 'x-vitrine-agent-token': 'bogus-token-1' },
      payload: {}
    });
    const agent2 = await app.inject({
      method: 'POST',
      url: '/api/agent/checkin',
      remoteAddress: '198.51.100.11',
      headers: { 'x-vitrine-agent-token': 'bogus-token-2' },
      payload: {}
    });
    assert.ok(
      Number(agent2.headers['x-ratelimit-remaining']) < Number(agent1.headers['x-ratelimit-remaining']),
      'Spoofed agent tokens must share IP rate-limit bucket'
    );

    const api1 = await app.inject({
      method: 'GET',
      url: '/api/devices',
      remoteAddress: '198.51.100.12',
      headers: { authorization: 'Bearer fake-token-1' }
    });
    const api2 = await app.inject({
      method: 'GET',
      url: '/api/devices',
      remoteAddress: '198.51.100.12',
      headers: { authorization: 'Bearer fake-token-2' }
    });
    assert.ok(
      Number(api2.headers['x-ratelimit-remaining']) < Number(api1.headers['x-ratelimit-remaining']),
      'Spoofed bearer tokens must share IP rate-limit bucket'
    );
  } finally {
    setEnabledModules({ guest_access: false });
    await app.close();
  }
});

test('7. mediaHub keeps H.264 codec locked while an active ffmpeg recording is ingesting H.264', async () => {
  const sentCommands: Array<Record<string, any>> = [];
  mediaMod.mediaHub.registerCommandSender((_devId, payload) => {
    sentCommands.push(payload);
    return true;
  });
  mediaMod.mediaHub.registerCapabilityChecker((_devId, cap) => cap === 'h264');

  const sess = mediaMod.mediaHub.createMediaSession({
    sessionId: 'sess-codec-lock-1',
    deviceId: 'dev-rr-a',
    mode: 'interactive',
    technician: 'rr.sa1',
    recordingEnabled: false
  });
  try {
    // Simulate active H.264 ffmpeg recorder pipe
    sess.codec = 'h264';
    sess.ffmpegInputCodec = 'h264';
    sess.ffmpegProc = {} as any;
    sentCommands.length = 0;

    // Attach a JPEG-only viewer (not added to viewerH264Sockets)
    const jpegViewer = { readyState: 1, send: () => {} };
    mediaMod.mediaHub.attachViewer(sess.sessionId, jpegViewer);

    assert.equal(sess.codec, 'h264');
    assert.equal(
      sentCommands.some((c) => c.type === 'set_codec' && c.codec === 'jpeg'),
      false,
      'Must not downgrade codec to jpeg while ffmpeg is ingesting h264'
    );
  } finally {
    sess.ffmpegProc = null;
    await mediaMod.mediaHub.closeMediaSession(sess.sessionId, 'test cleanup');
  }
});

test('8. extractWsTicketAuth treats oidc and passkey sessions as MFA-satisfied', () => {
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (id, username, email, role, active, password_hash, totp_enabled, totp_confirmed_at)
       VALUES ('u-rr-unconf', 'rr.unconf', 'rr.unconf@example.test', 'technician', 1, '', 1, NULL)`
    )
    .run();

  for (const method of ['oidc', 'passkey', 'password'] as const) {
    const sess = authMod.createUserSession('u-rr-unconf', '127.0.0.1', 'test', {
      mfaVerified: method !== 'password',
      authMethod: method
    });
    const ticket = authMod.issueEphemeralWsTicket({ userId: 'u-rr-unconf', sessionTokenHash: hashSessionToken(sess.rawToken) });
    const resolved = authMod.extractWsTicketAuth(ticket);
    assert.ok(resolved, `Ticket should resolve for authMethod=${method}`);
    assert.equal(resolved.mfaEnrollmentOnly, method === 'password');
  }
});

test('9. processAgentTaskResult redacts string-encoded encryptedEnv and adminPasswordEncrypted (raw and URI-encoded)', () => {
  const secretRaw = 'MyP@ss!#9';
  const adminRaw = 'Adm#Pass!99';
  const short4 = 'a!b2';
  const payloadObj = {
    encryptedEnv: vaultMod.encryptVaultSecret(JSON.stringify({ RESTIC_PASSWORD: secretRaw, SHORT_PW: short4 })),
    adminPasswordEncrypted: vaultMod.encryptVaultSecret(adminRaw)
  };
  const taskId = 'task-redact-remed-1';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
       VALUES (?, 'dev-rr-a', 't-rr-a', 'backup_job', ?, 'running', 'rr.sa1')`
    )
    .run(taskId, JSON.stringify(payloadObj));

  const taskRow = dbMod.db.prepare('SELECT * FROM agent_tasks WHERE id = ?').get(taskId) as any;
  checkinMod.processAgentTaskResult(taskRow, {
    exitCode: 0,
    stdout: `raw=${secretRaw} uri=${encodeURIComponent(secretRaw)} short=${short4} adm=${adminRaw}`,
    stderr: `err=${adminRaw} uriAdm=${encodeURIComponent(adminRaw)}`
  });

  const saved = dbMod.db.prepare('SELECT stdout, stderr FROM agent_tasks WHERE id = ?').get(taskId) as {
    stdout: string;
    stderr: string;
  };
  for (const leak of [secretRaw, encodeURIComponent(secretRaw), short4, adminRaw, encodeURIComponent(adminRaw)]) {
    assert.equal(saved.stdout.includes(leak), false, `stdout leaked ${leak}`);
    assert.equal(saved.stderr.includes(leak), false, `stderr leaked ${leak}`);
  }
  assert.match(saved.stdout, /\[REDACTED\]/);
  assert.match(saved.stderr, /\[REDACTED\]/);
});

test('10. Hold-theme media enforces tenant isolation and V3 backup/restore preserves hold-themes/*.mp4', async () => {
  const app = await buildApp();
  const holdThemesDir = path.join(tmpBrandingDir, 'hold-themes');
  fs.mkdirSync(holdThemesDir, { recursive: true, mode: 0o755 });
  const clipName = 'ht-tenant-a.mp4';
  const clipPath = path.join(holdThemesDir, clipName);
  const mp4Bytes = Buffer.concat([
    Buffer.from([0x00, 0x00, 0x00, 0x18]),
    Buffer.from('ftypisom', 'ascii'),
    Buffer.alloc(16, 0x01)
  ]);
  fs.writeFileSync(clipPath, mp4Bytes);

  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO policies (id, name, tier, target_id, blank_screen_theme_json)
       VALUES ('pol-ht-rr-a', 'Tenant A Hold Theme', 'client', 't-rr-a', ?)`
    )
    .run(JSON.stringify({ mode: 'video', videoUrl: `/api/hold-themes/media/${clipName}` }));

  try {
    const taSess = authMod.createUserSession('u-rr-ta', '127.0.0.1', 'test', { mfaVerified: true });
    const tbSess = authMod.createUserSession('u-rr-tb', '127.0.0.1', 'test', { mfaVerified: true });

    const allowA = await app.inject({
      method: 'GET',
      url: `/api/hold-themes/media/${clipName}`,
      headers: { cookie: `vitrine_session=${taSess.rawToken}` }
    });
    assert.equal(allowA.statusCode, 200);
    assert.deepEqual(allowA.rawPayload, mp4Bytes);

    const denyBUser = await app.inject({
      method: 'GET',
      url: `/api/hold-themes/media/${clipName}`,
      headers: { cookie: `vitrine_session=${tbSess.rawToken}` }
    });
    assert.equal(denyBUser.statusCode, 403);

    const denyBAgent = await app.inject({
      method: 'GET',
      url: `/api/hold-themes/media/${clipName}`,
      headers: { 'x-vitrine-agent-token': 'rr-agent-token-b' }
    });
    assert.equal(denyBAgent.statusCode, 403);

    // V3 backup & restore preserves hold-themes/*.mp4 byte-for-byte
    const passphrase = 'HoldThemeBackupPass!2026';
    dbMod.db
      .prepare('UPDATE settings SET backup_encryption_enabled = 1, backup_encryption_passphrase = ? WHERE id = 1')
      .run(vaultMod.encryptVaultSecret(passphrase));

    const created = await backupMod.backupService.createBackupStreamed({
      triggerType: 'manual',
      notes: 'Hold theme V3 preservation test',
      actorUsername: 'rr.sa1'
    });
    assert.equal(created.formatVersion, 3);

    fs.unlinkSync(clipPath);
    assert.equal(fs.existsSync(clipPath), false);

    const restored = await backupMod.backupService.restoreFromBackupAsync(created.id, undefined, passphrase, 'rr.sa1');
    assert.equal(restored.success, true);
    assert.equal(fs.existsSync(clipPath), true);
    assert.deepEqual(fs.readFileSync(clipPath), mp4Bytes);
  } finally {
    await app.close();
  }
});

test('11. Round 2 security regressions: passkey discoverable login, orphaned hold-theme 404, sanitized backup target, fleet-wide multi_admin vote', async () => {
  const epBackupsMod = await import('../src/services/backup/endpointBackups.js');
  const approvalsMod = await import('../src/services/approvals/index.js');

  // 1) Sanitized backup storage target creation returns no secret ciphertexts
  const target = epBackupsMod.createBackupStorageTarget({
    tenantId: 't-rr-a',
    name: 'RR2 S3 Target',
    targetType: 's3',
    endpointOrPath: 'https://s3.example.test',
    bucketOrShare: 'rr2-bucket',
    secret: 'super-secret-key-value',
    resticPassword: 'super-secret-restic-pass'
  }) as unknown as Record<string, unknown>;
  assert.equal(target.has_secret, true);
  assert.equal(target.has_restic_password, true);
  assert.equal('secret_enc' in target, false);
  assert.equal('restic_password_enc' in target, false);

  // 2) Fleet-wide (tenant_id IS NULL) multi_admin approval request rejects tenant-scoped voter
  const directId = 'apr-rr2-fleet-guard';
  const now = new Date().toISOString();
  const exp = new Date(Date.now() + 3600_000).toISOString();
  dbMod.db
    .prepare(
      `INSERT INTO approval_requests (
        id, action_key, script_id, target_summary, payload_json, payload_sha256,
        approval_mode, required_approvals, requester_user_id, requester_username, requester_role,
        tenant_id, status, approvals_json, expires_at, created_at
      ) VALUES (?, 'updater_apply', NULL, 'Fleet update test', ?, ?, 'multi_admin', 2, 'u-rr-sa1', 'rr.sa1', 'msp_super_admin', NULL, 'pending', '[]', ?, ?)`
    )
    .run(directId, '{"kind":"updater_apply","__skipAutoRun":true}', '0'.repeat(64), exp, now);
  const tenantScopedVoter = loadAuthenticatedUser('u-rr-tb');
  const voteRes = await approvalsMod.voteOnApprovalRequest({
    requestId: directId,
    voter: tenantScopedVoter,
    decision: 'approve',
    comment: 'Attempted cross-tenant vote on fleet-wide request'
  });
  assert.equal(voteRes.status, 403);

  const app = await buildApp();
  try {
    // 3) Passkey login omits allowCredentials (no account/credential enumeration)
    dbMod.db.prepare('UPDATE settings SET passkeys_enabled = 1 WHERE id = 1').run();
    const pkRes = await app.inject({
      method: 'POST',
      url: '/api/auth/passkey/login/options',
      payload: { identifier: 'rr.sa1' }
    });
    assert.equal(pkRes.statusCode, 200);
    const pkJson = pkRes.json();
    assert.equal(pkJson.options?.allowCredentials, undefined);

    // 4) Orphaned hold-theme media file fails closed with 404
    const saSess = authMod.createUserSession('u-rr-sa1', '127.0.0.1', 'test-agent', { mfaVerified: true });
    const orphanName = `ht-${'f'.repeat(24)}.mp4`;
    const orphanDir = path.join(tmpBrandingDir, 'hold-themes');
    fs.mkdirSync(orphanDir, { recursive: true });
    fs.writeFileSync(path.join(orphanDir, orphanName), Buffer.from('orphan-video-bytes'));

    const orphanRes = await app.inject({
      method: 'GET',
      url: `/api/hold-themes/media/${orphanName}`,
      headers: { cookie: `vitrine_session=${saSess.rawToken}` }
    });
    assert.equal(orphanRes.statusCode, 404);
  } finally {
    await app.close();
  }
});

test('12. Round 3 regressions: daily retention SQL columns, CIRA Duplex backpressure, SCIM audit details', async () => {
  const { CiraChannel } = await import('../src/services/amt/mpsServer.js');
  const { EventEmitter } = await import('node:events');

  // 1) All retention DELETE statements reference valid schema columns (no no-such-column errors)
  const retentionSqls = [
    "DELETE FROM agent_tasks WHERE status IN ('completed', 'failed') AND datetime(created_at) <= datetime('now', '-30 days')",
    "DELETE FROM script_executions WHERE datetime(executed_at) <= datetime('now', '-90 days')",
    "DELETE FROM alert_incidents WHERE status = 'resolved' AND resolved_at IS NOT NULL AND datetime(resolved_at) <= datetime('now', '-90 days')",
    "DELETE FROM quicksupport_sessions WHERE status != 'waiting' AND datetime(created_at) <= datetime('now', '-30 days')",
    "DELETE FROM guest_access_grants WHERE datetime(expires_at) <= datetime('now', '-30 days')",
    "DELETE FROM remote_consent_requests WHERE status != 'pending' AND datetime(created_at) <= datetime('now', '-30 days')",
    "DELETE FROM installer_audit_log WHERE datetime(downloaded_at) <= datetime('now', '-180 days')",
    "DELETE FROM notifications WHERE datetime(created_at) <= datetime('now', '-90 days')",
    "DELETE FROM network_history WHERE disconnected_at IS NOT NULL AND datetime(disconnected_at) <= datetime('now', '-90 days')",
    "DELETE FROM hardware_history WHERE COALESCE(acknowledged, 0) = 1 AND datetime(timestamp) <= datetime('now', '-180 days')",
    "DELETE FROM remediation_logs WHERE datetime(executed_at) <= datetime('now', '-90 days')",
    "DELETE FROM user_email_tokens WHERE datetime(expires_at) <= datetime('now', '-7 days')",
    "DELETE FROM osv_query_cache WHERE datetime(checked_at) <= datetime('now', '-30 days')",
    "DELETE FROM osv_vuln_cache WHERE datetime(fetched_at) <= datetime('now', '-90 days')",
    "DELETE FROM approval_requests WHERE status != 'pending' AND datetime(created_at) <= datetime('now', '-180 days')",
    "DELETE FROM device_banner_acks WHERE datetime(created_at) <= datetime('now', '-90 days')"
  ];
  for (const sql of retentionSqls) {
    assert.doesNotThrow(() => dbMod.db.prepare(sql), `Retention SQL failed to prepare: ${sql}`);
  }

  // 2) CiraChannel.onceDrainOrClose waits for drain instead of erroring on backpressure
  const mockSock: any = new EventEmitter();
  mockSock.destroyed = false;
  mockSock.write = () => false; // simulate backpressure
  const ch = new CiraChannel(1, mockSock);
  let drainErr: Error | null | undefined = undefined;
  ch.onceDrainOrClose((err) => {
    drainErr = err ?? null;
  });
  assert.equal(drainErr, undefined);
  mockSock.emit('drain');
  assert.equal(drainErr, null);

  // 3) No "[object Object]" in SCIM role sync audit logs
  const badAudit = dbMod.db
    .prepare("SELECT COUNT(*) as c FROM audit_logs WHERE action = 'SCIM Role Synced' AND details LIKE '%[object Object]%'")
    .get() as { c: number };
  assert.equal(badAudit.c, 0);
});

test('13. MeshCentral decoupling: lazy migration-only bridge, sanitized config route, and native executor without mesh_node_id', async () => {
  const { meshBridge } = await import('../src/services/meshcentral/index.js');
  const { deviceExecutor } = await import('../src/services/agent/deviceExecutor.js');

  // 1) Bridge never opens a background socket on boot/import
  const status = meshBridge.getStatus();
  assert.equal(status.connected, false);
  assert.equal(status.configured, false);

  // 2) Native deviceExecutor.sampleLiveTelemetry works on a device with empty mesh_node_id (no MeshCentral bail-out)
  dbMod.db.prepare(
    `INSERT OR REPLACE INTO devices (id, tenant_id, hostname, os_type, status, mesh_node_id, lifecycle_state)
     VALUES ('dev-native-nomesh', 't-rr-a', 'NATIVE-NOMESH', 'linux', 'offline', '', 'active')`
  ).run();
  const sampleRes = await deviceExecutor.sampleLiveTelemetry('dev-native-nomesh');
  assert.equal(sampleRes.sampled, false);
  assert.notEqual(sampleRes.reason, 'no_mesh_node');

  // 3) /api/migrations/meshcentral/config enforces Super Admin and redacts API token
  const app = await buildApp();
  try {
    const tbSess = authMod.createUserSession('u-rr-tb', '127.0.0.1', 'test-agent', { mfaVerified: true });
    const deniedRes = await app.inject({
      method: 'GET',
      url: '/api/migrations/meshcentral/config',
      headers: { cookie: `vitrine_session=${tbSess.rawToken}` }
    });
    assert.equal(deniedRes.statusCode, 403);

    dbMod.db.prepare(
      "UPDATE settings SET meshcentral_url = 'https://mesh.example.test', meshcentral_api_token = 'secret-raw-token-value', meshcentral_allow_self_signed = 1 WHERE id = 1"
    ).run();
    const saSess = authMod.createUserSession('u-rr-sa1', '127.0.0.1', 'test-agent', { mfaVerified: true });
    const okRes = await app.inject({
      method: 'GET',
      url: '/api/migrations/meshcentral/config',
      headers: { cookie: `vitrine_session=${saSess.rawToken}` }
    });
    assert.equal(okRes.statusCode, 200);
    const body = okRes.json();
    assert.equal(body.url, 'https://mesh.example.test');
    assert.equal(body.hasToken, true);
    assert.equal(body.allowSelfSigned, true);
    assert.equal(body.connected, false);
    assert.equal('meshcentral_api_token' in body, false);
    assert.equal(JSON.stringify(body).includes('secret-raw-token-value'), false);
  } finally {
    await app.close();
  }
});
