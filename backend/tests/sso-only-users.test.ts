import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-sso-only-'));
process.env.DATA_DIR = path.join(tmpRoot, 'data');
process.env.BRANDING_DIR = path.join(tmpRoot, 'branding');
fs.mkdirSync(process.env.DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.BRANDING_DIR, { recursive: true });
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-sso-only-32bytes';
process.env.NODE_ENV = 'test';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let authRoutesMod: typeof import('../src/routes/api/authRoutes.js');

let superAdminId = '';
let superAdminHeaders: Record<string, string> = {};

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  authRoutesMod = await import('../src/routes/api/authRoutes.js');
  const auditMod = await import('../src/services/audit/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  // Disable dual-control rule on user_role_elevation so solo tests can exercise creation/deletion guards directly
  dbMod.db.prepare("UPDATE approval_rules SET enabled = 0, approval_mode = 'none' WHERE action_key = 'user_role_elevation'").run();

  const pwHash = await vault.hashPasswordScryptAsync('BreakGlass!Admin123');
  const totpSecret = vault.encryptVaultSecret(vault.generateRandomBase32(20));
  superAdminId = 'u-local-sa';
  dbMod.db
    .prepare(
      `INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at, role_manual)
       VALUES (?, 'localadmin', 'localadmin@example.com', 'msp_super_admin', NULL, ?, ?, 1, CURRENT_TIMESTAMP, 1)`
    )
    .run(superAdminId, pwHash, totpSecret);

  const session = authMod.createUserSession(superAdminId, '127.0.0.1', 'test-agent', { mfaVerified: true });
  superAdminHeaders = {
    cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(session.rawToken)}`,
    'x-vitrine-csrf': '1'
  };

  app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();
});

test.after(async () => {
  await app.close();
  try {
    dbMod.db.close();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('POST /api/users creates SSO-only technician and blocks local password, invite, and MFA reset', async () => {
  const res = await app.inject({
    method: 'POST',
    url: '/api/users',
    headers: superAdminHeaders,
    payload: {
      username: 'ssotech',
      email: 'ssotech@example.com',
      role: 'technician',
      ssoOnly: true,
      sendInvite: true
    }
  });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.equal(body.success, true);
  assert.equal(body.user.sso_only, true);
  assert.equal(body.user.has_local_password, false);
  assert.equal(body.user.totp_enabled, false);
  assert.equal(body.recoveryCodes, undefined);
  assert.equal(body.invite, undefined);

  const rawRow = dbMod.db.prepare('SELECT password_hash, totp_enabled, totp_secret FROM users WHERE id = ?').get(body.user.id) as any;
  assert.equal(rawRow.password_hash, null);
  assert.equal(rawRow.totp_enabled, 0);
  assert.equal(rawRow.totp_secret, null);
  assert.equal(authRoutesMod.isSsoOnlyLocalPasswordBlocked(rawRow), true);
  assert.equal(await authMod.authenticateUserPassword('ssotech', 'anything12345'), null);

  const inviteRes = await app.inject({
    method: 'POST',
    url: `/api/users/${body.user.id}/send-invite`,
    headers: superAdminHeaders
  });
  assert.equal(inviteRes.statusCode, 400);

  const resetMfaRes = await app.inject({
    method: 'POST',
    url: `/api/users/${body.user.id}/reset-mfa`,
    headers: superAdminHeaders
  });
  assert.equal(resetMfaRes.statusCode, 400);
});

test('POST /api/users rejects ssoOnly with a password', async () => {
  const res = await app.inject({
    method: 'POST',
    url: '/api/users',
    headers: superAdminHeaders,
    payload: {
      username: 'badssotech',
      email: 'badssotech@example.com',
      role: 'technician',
      ssoOnly: true,
      password: 'ShouldNotBeAllowed123'
    }
  });
  assert.equal(res.statusCode, 400);
});

test('POST /api/users creates SSO-only MSP Super Admin and protects the last break-glass local Super Admin', async () => {
  const createRes = await app.inject({
    method: 'POST',
    url: '/api/users',
    headers: superAdminHeaders,
    payload: {
      username: 'ssosa',
      email: 'ssosa@example.com',
      role: 'super_admin',
      ssoOnly: true
    }
  });
  assert.equal(createRes.statusCode, 200);
  const created = createRes.json();
  assert.equal(created.user.role, 'super_admin');
  assert.equal(created.user.sso_only, true);
  assert.equal(created.user.has_local_password, false);
  assert.equal(created.recoveryCodes, undefined);

  // Attempting to convert the last local Super Admin to SSO-only must fail (400)
  const convertLastSa = await app.inject({
    method: 'PUT',
    url: `/api/users/${superAdminId}`,
    headers: superAdminHeaders,
    payload: { ssoOnly: true }
  });
  assert.equal(convertLastSa.statusCode, 400);
  assert.equal(authMod.hasConfiguredAdminUser(), true);

  // Attempting to delete the last local Super Admin while only an SSO-only Super Admin exists must fail (400)
  const ssoSaSession = authMod.createUserSession(created.user.id, '127.0.0.1', 'test-agent', {
    authMethod: 'oidc',
    mfaVerified: true
  });
  const deleteLastLocalSa = await app.inject({
    method: 'DELETE',
    url: `/api/users/${superAdminId}`,
    headers: {
      cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(ssoSaSession.rawToken)}`,
      'x-vitrine-csrf': '1'
    }
  });
  assert.equal(deleteLastLocalSa.statusCode, 400);
  assert.equal(authMod.hasConfiguredAdminUser(), true);
});

test('PUT /api/users/:id transitions local <-> SSO-only safely and enforces TOTP provisioning', async () => {
  // 1. Create a normal local technician
  const createRes = await app.inject({
    method: 'POST',
    url: '/api/users',
    headers: superAdminHeaders,
    payload: {
      username: 'switchuser',
      email: 'switchuser@example.com',
      role: 'technician',
      password: 'InitialLocalPass!1'
    }
  });
  assert.equal(createRes.statusCode, 200);
  const userId = createRes.json().user.id as string;
  assert.equal(createRes.json().user.sso_only, false);
  assert.equal(createRes.json().user.has_local_password, true);
  assert.ok(await authMod.authenticateUserPassword('switchuser', 'InitialLocalPass!1'));

  // 2. Switch local -> SSO-only clears password_hash & TOTP
  const toSsoRes = await app.inject({
    method: 'PUT',
    url: `/api/users/${userId}`,
    headers: superAdminHeaders,
    payload: { ssoOnly: true }
  });
  assert.equal(toSsoRes.statusCode, 200);
  assert.equal(toSsoRes.json().user.sso_only, true);
  assert.equal(toSsoRes.json().user.has_local_password, false);
  assert.equal(toSsoRes.json().user.totp_enabled, false);
  const ssoRow = dbMod.db.prepare('SELECT password_hash, totp_secret, totp_enabled, recovery_codes_json FROM users WHERE id = ?').get(userId) as any;
  assert.equal(ssoRow.password_hash, null);
  assert.equal(ssoRow.totp_secret, null);
  assert.equal(ssoRow.totp_enabled, 0);
  assert.equal(ssoRow.recovery_codes_json, null);
  assert.equal(await authMod.authenticateUserPassword('switchuser', 'InitialLocalPass!1'), null);

  // 3. Setting a password without ssoOnly: false is rejected
  const passWithoutOptOut = await app.inject({
    method: 'PUT',
    url: `/api/users/${userId}`,
    headers: superAdminHeaders,
    payload: { password: 'NewLocalPass!123' }
  });
  assert.equal(passWithoutOptOut.statusCode, 400);

  // 4. Setting ssoOnly: false without a 10+ char password is rejected
  const optOutNoPass = await app.inject({
    method: 'PUT',
    url: `/api/users/${userId}`,
    headers: superAdminHeaders,
    payload: { ssoOnly: false }
  });
  assert.equal(optOutNoPass.statusCode, 400);

  // 5. Switching SSO-only -> local with valid password provisions TOTP MFA and enables login
  const toLocalRes = await app.inject({
    method: 'PUT',
    url: `/api/users/${userId}`,
    headers: superAdminHeaders,
    payload: { ssoOnly: false, password: 'NewLocalPass!123' }
  });
  assert.equal(toLocalRes.statusCode, 200);
  assert.equal(toLocalRes.json().user.sso_only, false);
  assert.equal(toLocalRes.json().user.has_local_password, true);
  assert.equal(toLocalRes.json().user.totp_enabled, true);

  const localRow = dbMod.db.prepare('SELECT password_hash, totp_secret, totp_enabled, recovery_codes_json FROM users WHERE id = ?').get(userId) as any;
  assert.ok(localRow.password_hash);
  assert.ok(localRow.totp_secret);
  assert.equal(localRow.totp_enabled, 1);
  assert.ok(localRow.recovery_codes_json);
  assert.ok(await authMod.authenticateUserPassword('switchuser', 'NewLocalPass!123'));
});
