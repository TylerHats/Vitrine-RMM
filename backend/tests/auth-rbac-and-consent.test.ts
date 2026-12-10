import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-rbac-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-rbac-integration-32b';
process.env.VITRINE_SETUP_CODE = 'TEST-SETUP-CODE-0001';
process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let consentMod: typeof import('../src/services/consent/index.js');
let auditMod: typeof import('../src/services/audit/index.js');

let adminCookie = '';
let adminTotpSecret = '';
let baseTenantId = '';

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
  consentMod = await import('../src/services/consent/index.js');
  auditMod = await import('../src/services/audit/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  // Disable demo seeding interference; create one explicit test tenant
  baseTenantId = 't-test-org';
  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'Acme Corp', 'acme-corp', 'ops@acme.test', 'active')"
    )
    .run(baseTenantId);

  app = Fastify({ bodyLimit: 16 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();
});

test.after(async () => {
  try {
    await app?.close();
  } catch {
    // Ignore close errors
  }
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore close errors
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. Initial super admin TOTP enrollment blocks console routes until TOTP is verified', async () => {
  const setupRes = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: {
      setupCode: 'TEST-SETUP-CODE-0001',
      username: 'rootadmin',
      email: 'rootadmin@acme.test',
      password: 'Str0ng!AdminPassword99'
    }
  });
  assert.equal(setupRes.statusCode, 200);
  const setupBody = setupRes.json() as { success: boolean; totpSecret: string };
  assert.equal(setupBody.success, true);
  assert.ok(setupBody.totpSecret);

  adminTotpSecret = setupBody.totpSecret;
  adminCookie = extractCookie(setupRes.headers['set-cookie'], 'vitrine_session');
  assert.ok(adminCookie.startsWith('vitrine_session='));

  // While mfaEnrollmentOnly is active (totp_confirmed=0), /api/devices MUST return 403
  const blockedRes = await app.inject({
    method: 'GET',
    url: '/api/devices',
    headers: { cookie: adminCookie }
  });
  assert.equal(blockedRes.statusCode, 403);
  assert.equal(blockedRes.json().code, 'MFA_ENROLLMENT_REQUIRED');

  // Verify TOTP enrollment with valid current code
  const currentStep = Math.floor(Date.now() / 1000 / 30);
  const totpCode = vault.generateTotpForStep(adminTotpSecret, currentStep);
  const verifyRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: {
      cookie: adminCookie,
      'x-vitrine-csrf': '1'
    },
    payload: { code: totpCode, totpOnly: true }
  });
  assert.equal(verifyRes.statusCode, 200);
  assert.equal(verifyRes.json().success, true);

  // Now /api/devices succeeds
  const unlockedRes = await app.inject({
    method: 'GET',
    url: '/api/devices',
    headers: { cookie: adminCookie }
  });
  assert.equal(unlockedRes.statusCode, 200);
  assert.ok(Array.isArray(unlockedRes.json()));
});

test('2. Scoped devices:read API key is allowed /api/devices but blocked on /files, /installers/audit, and /guest-portal', async () => {
  const adminUser = dbMod.db
    .prepare("SELECT id FROM users WHERE username = 'rootadmin'")
    .get() as { id: string };

  const devId = 'dev-rbac-scope';
  const rawToken = crypto.randomBytes(24).toString('hex');
  dbMod.db
    .prepare(
      `INSERT INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        agent_auth_token, agent_token_hash
      ) VALUES (?, ?, ?, 'rbac-win11', 'windows', 'online', 'active', ?, ?)`
    )
    .run(devId, 'node//dev-rbac-scope', baseTenantId, vault.encryptVaultSecret(rawToken), vault.computeAgentTokenHash(rawToken));

  const issued = authMod.issuePublicApiKey({
    name: 'Read-Only Monitoring Key',
    scopes: ['devices:read'],
    tenantId: null,
    createdBy: adminUser.id
  });
  assert.ok(issued.rawKey);

  const okDevices = await app.inject({
    method: 'GET',
    url: '/api/devices',
    headers: { 'x-api-key': issued.rawKey }
  });
  assert.equal(okDevices.statusCode, 200);

  const blockedFiles = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}/files`,
    headers: { 'x-api-key': issued.rawKey }
  });
  assert.equal(blockedFiles.statusCode, 403);

  const blockedAudit = await app.inject({
    method: 'GET',
    url: '/api/installers/audit',
    headers: { 'x-api-key': issued.rawKey }
  });
  assert.equal(blockedAudit.statusCode, 403);

  // Seed guest grant and ensure API key cannot hijack guest portal session routes
  dbMod.db
    .prepare(
      `INSERT INTO guest_access_grants (
        id, vendor_name, temp_username, temp_password, device_ids_json, expires_at, status
      ) VALUES ('gg-rbac-1', 'Vendor', 'guest_v', '••••••••••••', ?, ?, 'active')`
    )
    .run(JSON.stringify([devId]), new Date(Date.now() + 3600_000).toISOString());

  const guestRes = await app.inject({
    method: 'GET',
    url: '/api/guest-portal/gg-rbac-1',
    headers: { 'x-api-key': issued.rawKey }
  });
  assert.equal(guestRes.statusCode, 403);
});

test('3. Cross-device task result submission returns 403 when token belongs to another device', async () => {
  const tokA = crypto.randomBytes(24).toString('hex');
  const tokB = crypto.randomBytes(24).toString('hex');

  dbMod.db
    .prepare(
      `INSERT INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        agent_auth_token, agent_token_hash
      ) VALUES (?, ?, ?, ?, 'linux', 'online', 'active', ?, ?)`
    )
    .run('dev-task-a', 'node//task-a', baseTenantId, 'host-a', vault.encryptVaultSecret(tokA), vault.computeAgentTokenHash(tokA));

  dbMod.db
    .prepare(
      `INSERT INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        agent_auth_token, agent_token_hash
      ) VALUES (?, ?, ?, ?, 'linux', 'online', 'active', ?, ?)`
    )
    .run('dev-task-b', 'node//task-b', baseTenantId, 'host-b', vault.encryptVaultSecret(tokB), vault.computeAgentTokenHash(tokB));

  const taskId = 'task-cross-spoof-1';
  dbMod.db
    .prepare(
      `INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status)
       VALUES (?, 'dev-task-a', 'script', '{"command":"echo hi"}', 'dispatched')`
    )
    .run(taskId);

  const spoofedRes = await app.inject({
    method: 'POST',
    url: `/api/agent/tasks/${taskId}/result`,
    headers: { 'x-vitrine-agent-token': tokB },
    payload: { exitCode: 0, output: 'spoofed!' }
  });
  assert.equal(spoofedRes.statusCode, 403);

  const validRes = await app.inject({
    method: 'POST',
    url: `/api/agent/tasks/${taskId}/result`,
    headers: { 'x-vitrine-agent-token': tokA },
    payload: { exitCode: 0, output: 'legit-output' }
  });
  assert.equal(validRes.statusCode, 200);
});

test('4. QuickSupport isolates endpoints into sandbox tenant t-quicksupport and enforces quicksupport_require_tech_code', async () => {
  // Mode 1: Open QuickSupport (quicksupport_require_tech_code = 0)
  dbMod.db.prepare('UPDATE settings SET quicksupport_enabled = 1, quicksupport_require_tech_code = 0 WHERE id = 1').run();
  const openQsRes = await app.inject({
    method: 'POST',
    url: '/api/quicksupport/sessions',
    payload: { client_name: 'Self-Service Guest', platform: 'windows' }
  });
  assert.equal(openQsRes.statusCode, 200);
  const openQs = openQsRes.json() as { session?: { session_code?: string } };
  const qsCode = openQs.session?.session_code || '';
  assert.ok(qsCode);

  const enrollQsRes = await app.inject({
    method: 'POST',
    url: '/api/agent/enroll',
    payload: {
      token: qsCode,
      hostname: 'ad-hoc-laptop',
      osType: 'windows'
    }
  });
  assert.equal(enrollQsRes.statusCode, 200);
  const enrolledQs = enrollQsRes.json() as { mode: string; deviceId: string };
  assert.equal(enrolledQs.mode, 'quicksupport');

  const qsDevRow = dbMod.db
    .prepare('SELECT tenant_id, device_scope FROM devices WHERE id = ?')
    .get(enrolledQs.deviceId) as { tenant_id: string; device_scope: string };
  assert.equal(qsDevRow.tenant_id, 't-quicksupport');
  assert.equal(qsDevRow.device_scope, 'quicksupport');

  // Mode 2: Technician-issued code required (quicksupport_require_tech_code = 1)
  dbMod.db.prepare('UPDATE settings SET quicksupport_require_tech_code = 1 WHERE id = 1').run();
  const anonBlockedRes = await app.inject({
    method: 'POST',
    url: '/api/quicksupport/sessions',
    payload: { client_name: 'Blocked Guest', platform: 'linux' }
  });
  assert.equal(anonBlockedRes.statusCode, 401);
  assert.equal(anonBlockedRes.json().code, 'TECH_CODE_REQUIRED');

  const techAllowedRes = await app.inject({
    method: 'POST',
    url: '/api/quicksupport/sessions',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { client_name: 'Tech-Assisted Guest', platform: 'linux' }
  });
  assert.equal(techAllowedRes.statusCode, 200);
  const techCode = String((techAllowedRes.json() as any).session?.session_code || '');
  assert.match(techCode, /^\d{3}-\d{3}-\d{3}$/);

  // Visitor needs the technician's code; wrong or self-service codes are refused
  const wrongCodeRes = await app.inject({
    method: 'POST',
    url: '/api/quicksupport/sessions',
    payload: { client_name: 'Guest', platform: 'windows', session_code: '000-000-000' }
  });
  assert.equal(wrongCodeRes.statusCode, 403);
  const selfServiceCodeRes = await app.inject({
    method: 'POST',
    url: '/api/quicksupport/sessions',
    payload: { client_name: 'Guest', platform: 'windows', session_code: qsCode }
  });
  assert.equal(selfServiceCodeRes.statusCode, 403);
  const redeemRes = await app.inject({
    method: 'POST',
    url: '/api/quicksupport/sessions',
    payload: { client_name: 'Jane', platform: 'macos', session_code: techCode.replace(/-/g, ' ') }
  });
  assert.equal(redeemRes.statusCode, 200);
  const redeemed = redeemRes.json() as any;
  assert.equal(redeemed.session.session_code, techCode);
  assert.equal(redeemed.session.platform, 'darwin');
  assert.match(redeemed.downloadUrl, /os=darwin/);
});

test('5. Multi-use enrollment token rejects hijacking an existing active device (409)', async () => {
  const rawDeployToken = 'multi-deploy-tok-' + crypto.randomBytes(12).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawDeployToken).digest('hex');
  const futureExp = new Date(Date.now() + 86400_000).toISOString();

  dbMod.db
    .prepare(
      `INSERT INTO installer_audit_log (
        id, token_id, token_prefix, token_hash, tenant_id, device_role, platform,
        technician, max_uses, use_count, expires_at
      ) VALUES (?, ?, ?, ?, ?, 'Workstation', 'windows', 'rootadmin', 5, 0, ?)`
    )
    .run('iaud-multi-1', rawDeployToken, rawDeployToken.slice(0, 12), tokenHash, baseTenantId, futureExp);

  const firstEnroll = await app.inject({
    method: 'POST',
    url: '/api/agent/enroll',
    payload: { token: rawDeployToken, hostname: 'DC01-PROTECTED', osType: 'windows' }
  });
  assert.equal(firstEnroll.statusCode, 200);

  // Attacker attempts second enroll targeting same hostname without proof of existing x-vitrine-agent-token
  const hijackAttempt = await app.inject({
    method: 'POST',
    url: '/api/agent/enroll',
    payload: { token: rawDeployToken, hostname: 'DC01-PROTECTED', osType: 'windows' }
  });
  assert.equal(hijackAttempt.statusCode, 409);
});

test('6. Remote consent enforces fail-closed empty user, actor/mode binding, and atomic DB single-use consumption', () => {
  const devId = 'dev-consent-test';
  dbMod.db
    .prepare(
      `INSERT INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, logged_in_user
      ) VALUES (?, 'node//consent', ?, 'win-consent', 'windows', 'online', 'active', '')`
    )
    .run(devId, baseTenantId);

  dbMod.db
    .prepare(
      `INSERT INTO policies (
        id, name, tier, target_id, require_remote_consent, consent_timeout_sec,
        consent_timeout_action, consent_skip_when_locked, consent_skip_roles_json,
        auto_lock_on_disconnect, telemetry_interval_sec
      ) VALUES ('pol-consent-client', 'Consent Policy', 'client', ?, 1, 60, 'deny', 1, '[]', 1, 30)`
    )
    .run(baseTenantId);

  // Empty logged_in_user must FAIL CLOSED (must NOT auto-skip consent)
  const emptyUserEval = consentMod.resolveDeviceRemoteConsentPolicy(devId, 'screen');
  assert.equal(emptyUserEval.required, true);

  // Create request as alice for screen mode and mark approved via agent response
  const req = consentMod.createRemoteConsentRequest({
    deviceId: devId,
    requestedBy: 'alice',
    mode: 'screen',
    reason: 'Unit test interactive consent'
  });
  const consentId = req.requestId || '';
  assert.ok(consentId);
  const rec = consentMod.recordAgentConsentResponse(devId, consentId, 'approved', 'enduser');
  assert.equal(rec.updated, true);
  assert.equal(rec.approved, true);

  // Wrong technician session rejected
  const wrongActor = consentMod.verifyApprovedConsentForMediaStart(devId, 'screen', consentId, 'bob');
  assert.equal(wrongActor.allowed, false);

  // Wrong session_mode record rejected when starting interactive 'screen' session
  const nowIso = new Date().toISOString();
  const expIso = new Date(Date.now() + 60_000).toISOString();
  dbMod.db
    .prepare(
      `INSERT INTO remote_consent_requests (
        id, device_id, requested_by, session_mode, status, reason, timeout_sec, timeout_action, expires_at, responded_at, responded_by
      ) VALUES ('cns-wrong-mode', ?, 'alice', 'ghost', 'approved', 'wrong mode test', 60, 'deny', ?, ?, 'enduser')`
    )
    .run(devId, expIso, nowIso);
  const wrongMode = consentMod.verifyApprovedConsentForMediaStart(devId, 'screen', 'cns-wrong-mode', 'alice');
  assert.equal(wrongMode.allowed, false);
  assert.match(wrongMode.error || '', /session mode/i);

  // Matching actor + mode succeeds & consumes DB row atomically
  const okUse = consentMod.verifyApprovedConsentForMediaStart(devId, 'screen', consentId, 'alice');
  assert.equal(okUse.allowed, true);

  const rowAfter = dbMod.db
    .prepare('SELECT status, consumed_at, consumed_by FROM remote_consent_requests WHERE id = ?')
    .get(consentId) as { status: string; consumed_at: string | null; consumed_by: string | null };
  assert.equal(rowAfter.status, 'consumed');
  assert.ok(rowAfter.consumed_at);
  assert.equal(rowAfter.consumed_by, 'alice');

  // Replay attempt fails closed
  const replay = consentMod.verifyApprovedConsentForMediaStart(devId, 'screen', consentId, 'alice');
  assert.equal(replay.allowed, false);
});

test('7. PUT /api/scripts/:id updates on Schema v21 and rollback enforces Step-Up MFA', async () => {
  const createRes = await app.inject({
    method: 'POST',
    url: '/api/scripts',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      name: 'Test Audit Script',
      category: 'maintenance',
      language: 'bash',
      os_type: 'linux',
      required_role: 'admin',
      code: 'echo v1'
    }
  });
  assert.equal(createRes.statusCode, 200);
  const scriptId = createRes.json().id as string;
  assert.ok(scriptId);

  const updateRes = await app.inject({
    method: 'PUT',
    url: `/api/scripts/${scriptId}`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      code: 'echo v2',
      change_note: 'Update to v2'
    }
  });
  assert.equal(updateRes.statusCode, 200);
  assert.equal(updateRes.json().success, true);

  const versionsRes = await app.inject({
    method: 'GET',
    url: `/api/scripts/${scriptId}/versions`,
    headers: { cookie: adminCookie }
  });
  assert.equal(versionsRes.statusCode, 200);
  const versions = versionsRes.json().versions as Array<{ id: string }>;
  assert.ok(versions.length >= 2);
  const v1Id = versions[versions.length - 1].id;

  // Expire Step-Up MFA verification timestamp in auth_sessions
  dbMod.db.prepare('UPDATE auth_sessions SET mfa_verified_until = NULL').run();

  const rollbackBlocked = await app.inject({
    method: 'POST',
    url: `/api/scripts/${scriptId}/rollback/${v1Id}`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(rollbackBlocked.statusCode, 403);
  assert.equal(rollbackBlocked.json().code, 'MFA_REQUIRED');

  // Re-verify Step-Up MFA (using next TOTP step to respect single-use TOTP replay protection) and retry rollback
  const step = Math.floor(Date.now() / 1000 / 30);
  const mfaVerifyRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { code: vault.generateTotpForStep(adminTotpSecret, step + 1), secretType: 'script_rollback' }
  });
  assert.equal(mfaVerifyRes.statusCode, 200);
  assert.equal(mfaVerifyRes.json().success, true);

  const rollbackOk = await app.inject({
    method: 'POST',
    url: `/api/scripts/${scriptId}/rollback/${v1Id}`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(rollbackOk.statusCode, 200);
  assert.equal(rollbackOk.json().success, true);
});

test('8. PUT /api/itflow/config redacts apiKey and persists allowSelfSigned', async () => {
  const res = await app.inject({
    method: 'PUT',
    url: '/api/itflow/config',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      url: 'https://127.0.0.1:8443',
      apiKey: 'super-secret-itflow-token-9999',
      enabled: true,
      allowSelfSigned: true
    }
  });
  assert.equal(res.statusCode, 200);
  const body = res.json() as { success: boolean; config: Record<string, unknown> };
  assert.equal(body.success, true);
  assert.equal(body.config.allowSelfSigned, true);
  assert.equal(body.config.hasApiKey, true);
  assert.equal('apiKey' in body.config, false, 'apiKey must never be echoed back in response');
  assert.ok(!JSON.stringify(body).includes('super-secret-itflow-token-9999'));
});

test('9. Software package fallback script execution requires scripts:run permission', async () => {
  const pkgRes = await app.inject({
    method: 'POST',
    url: '/api/software-packages',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      name: 'Custom Deployer',
      os_type: 'linux',
      package_manager: 'custom_script',
      package_identifier: 'echo custom-install',
      install_args: 'echo running-custom-pkg'
    }
  });
  assert.equal(pkgRes.statusCode, 200);
  const pkgId = pkgRes.json().package.id as string;

  const targetDevId = 'dev-sw-deploy-target';
  dbMod.db
    .prepare(
      `INSERT INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state
      ) VALUES (?, 'node//sw-target', ?, 'sw-linux-host', 'linux', 'online', 'active')`
    )
    .run(targetDevId, baseTenantId);

  const adminUser = dbMod.db
    .prepare("SELECT id FROM users WHERE username = 'rootadmin'")
    .get() as { id: string };

  // User/API key with software:deploy but without scripts:run cannot deploy custom script packages (403)
  const limitedKey = authMod.issuePublicApiKey({
    name: 'No Script Key',
    scopes: ['devices:read', 'software:deploy'],
    tenantId: null,
    createdBy: adminUser.id
  });

  const deniedRes = await app.inject({
    method: 'POST',
    url: `/api/software-packages/${pkgId}/deploy`,
    headers: { 'x-api-key': limitedKey.rawKey },
    payload: { deviceIds: [targetDevId], action: 'install' }
  });
  assert.equal(deniedRes.statusCode, 403);

  // Granting scripts:run alongside software:deploy allows custom command deployment
  const scriptKey = authMod.issuePublicApiKey({
    name: 'With Script Key',
    scopes: ['devices:read', 'software:deploy', 'scripts:run'],
    tenantId: null,
    createdBy: adminUser.id
  });

  const allowedRes = await app.inject({
    method: 'POST',
    url: `/api/software-packages/${pkgId}/deploy`,
    headers: { 'x-api-key': scriptKey.rawKey },
    payload: { deviceIds: [targetDevId], action: 'install' }
  });
  assert.equal(allowedRes.statusCode, 200);
  assert.equal(allowedRes.json().success, true);
});
