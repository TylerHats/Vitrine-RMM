import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-pk-scim-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-pk-scim-32b!';

let dbMod: typeof import('../src/db/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let vaultMod: typeof import('../src/services/vault/index.js');
let scimMod: typeof import('../src/services/auth/scim.js');

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  authMod = await import('../src/services/auth/index.js');
  vaultMod = await import('../src/services/vault/index.js');
  scimMod = await import('../src/services/auth/scim.js');
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore DB close error on teardown
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('Passkey challenge generation respects passkeys_enabled toggle and active flag', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    const passHash = await vaultMod.hashPasswordScryptAsync('PasskeyUser!2026');
    const totpEnc = vaultMod.encryptVaultSecret(vaultMod.generateRandomBase32(20));
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (id, username, email, role, active, password_hash, totp_secret, totp_enabled, totp_confirmed_at)
         VALUES ('u-pk-admin', 'pk.admin', 'pk.admin@example.test', 'super_admin', 1, ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(passHash, totpEnc);

    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (id, username, email, role, active, password_hash, totp_secret, totp_enabled, totp_confirmed_at)
         VALUES ('u-pk-disabled', 'pk.disabled', 'pk.disabled@example.test', 'technician', 0, ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(passHash, totpEnc);

    const adminSess = authMod.createUserSession('u-pk-admin', '127.0.0.1', 'test-agent', { mfaVerified: true });

    // Authenticated passkey registration options issue WebAuthn challenge & RP config
    const regOpts = await app.inject({
      method: 'POST',
      url: '/api/auth/passkey/register/options',
      headers: {
        cookie: `vitrine_session=${adminSess.rawToken}`,
        'x-vitrine-csrf': '1'
      },
      payload: {}
    });
    assert.equal(regOpts.statusCode, 200);
    const regJson = regOpts.json();
    assert.equal(regJson.success, true);
    assert.ok(typeof regJson.challengeId === 'string' && regJson.challengeId.length > 0);
    assert.ok(typeof regJson.options?.challenge === 'string' && regJson.options.challenge.length > 10);

    // Public login options work when passkeys_enabled = 1
    dbMod.db.prepare('UPDATE settings SET passkeys_enabled = 1 WHERE id = 1').run();
    const loginOpts = await app.inject({
      method: 'POST',
      url: '/api/auth/passkey/login/options',
      payload: {}
    });
    assert.equal(loginOpts.statusCode, 200);
    assert.equal(loginOpts.json().success, true);
    assert.ok(loginOpts.json().challengeId);

    // When passkeys_enabled = 0, login options return 403
    dbMod.db.prepare('UPDATE settings SET passkeys_enabled = 0 WHERE id = 1').run();
    const disabledOpts = await app.inject({
      method: 'POST',
      url: '/api/auth/passkey/login/options',
      payload: {}
    });
    assert.equal(disabledOpts.statusCode, 403);
    dbMod.db.prepare('UPDATE settings SET passkeys_enabled = 1 WHERE id = 1').run();

    // Disabled user (active = 0) cannot sign in by password or pass authenticated session check
    const pwdLogin = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      payload: { username: 'pk.disabled', password: 'PasskeyUser!2026' }
    });
    assert.equal(pwdLogin.statusCode, 401);

    const disabledSess = authMod.createUserSession('u-pk-disabled', '127.0.0.1', 'test-agent', { mfaVerified: true });
    assert.equal(authMod.isSessionTokenActive(crypto.createHash('sha256').update(disabledSess.rawToken).digest('hex')), null);
    const disabledHttp = await app.inject({
      method: 'GET',
      url: '/api/devices',
      headers: { cookie: `vitrine_session=${disabledSess.rawToken}` }
    });
    assert.equal(disabledHttp.statusCode, 401);
  } finally {
    await app.close();
  }
});

test('SCIM 2.0 authenticates Bearer tokens, parses application/scim+json, revokes access on active=false, protects super_admin, and maps groups', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    // Seed super admin & enable SCIM + rotate token via service
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (id, username, email, role, active, totp_enabled)
         VALUES ('u-scim-super', 'scim.super', 'scim.super@example.test', 'super_admin', 1, 1)`
      )
      .run();
    scimMod.updateScimSettings({ enabled: true, defaultRole: 'technician' }, 'scim.super');
    const rotated = scimMod.rotateScimBearerToken('scim.super');
    assert.ok(rotated.rawToken.startsWith('vrmm_scim_'));

    // Unauthenticated or wrong Bearer token returns 401 SCIM error
    const unauth = await app.inject({ method: 'GET', url: '/scim/v2/Users' });
    assert.equal(unauth.statusCode, 401);
    assert.match(String(unauth.headers['content-type'] || ''), /application\/scim\+json/);

    const badTok = await app.inject({
      method: 'GET',
      url: '/scim/v2/Users',
      headers: { authorization: 'Bearer wrong-token-value-123456' }
    });
    assert.equal(badTok.statusCode, 401);

    // Discovery docs succeed
    const spc = await app.inject({
      method: 'GET',
      url: '/scim/v2/ServiceProviderConfig',
      headers: { authorization: `Bearer ${rotated.rawToken}` }
    });
    assert.equal(spc.statusCode, 200);
    assert.equal(spc.json().patch?.supported, true);

    const rt = await app.inject({
      method: 'GET',
      url: '/scim/v2/ResourceTypes',
      headers: { authorization: `Bearer ${rotated.rawToken}` }
    });
    assert.equal(rt.statusCode, 200);

    const schemas = await app.inject({
      method: 'GET',
      url: '/scim/v2/Schemas',
      headers: { authorization: `Bearer ${rotated.rawToken}` }
    });
    assert.equal(schemas.statusCode, 200);

    // Create user using application/scim+json content type
    const createRes = await app.inject({
      method: 'POST',
      url: '/scim/v2/Users',
      headers: {
        authorization: `Bearer ${rotated.rawToken}`,
        'content-type': 'application/scim+json'
      },
      payload: JSON.stringify({
        externalId: 'ext-alice-001',
        userName: 'alice.scim',
        displayName: 'Alice Scim',
        emails: [{ value: 'alice.scim@example.test', primary: true }],
        active: true
      })
    });
    assert.equal(createRes.statusCode, 201);
    const alice = createRes.json();
    assert.equal(alice.userName, 'alice.scim');
    assert.equal(alice.active, true);

    // Seed an active session & scoped API key owned by alice.scim
    const aliceSess = authMod.createUserSession(alice.id, '127.0.0.1', 'test', { mfaVerified: true });
    const rawKey = `vrmm_test_${crypto.randomBytes(16).toString('hex')}`;
    const keyHash = crypto.createHash('sha256').update(rawKey).digest('hex');
    dbMod.db
      .prepare(
        `INSERT INTO api_keys (id, name, key_prefix, key_hash, created_by)
         VALUES ('ak-alice-1', 'Alice CI Key', 'vrmm_test', ?, 'alice.scim')`
      )
      .run(keyHash);

    // Configure group-to-role rule: "Vitrine Auditors" -> auditor
    dbMod.db
      .prepare(`UPDATE settings SET oidc_role_mapping_enabled = 1, oidc_role_mapping_json = ? WHERE id = 1`)
      .run(JSON.stringify([{ claim: 'groups', value: 'Vitrine Auditors', role: 'auditor' }]));

    // Create SCIM group with Alice as member -> Alice's role syncs to 'auditor'
    const grpCreate = await app.inject({
      method: 'POST',
      url: '/scim/v2/Groups',
      headers: {
        authorization: `Bearer ${rotated.rawToken}`,
        'content-type': 'application/scim+json'
      },
      payload: JSON.stringify({
        externalId: 'grp-aud-1',
        displayName: 'Vitrine Auditors',
        members: [{ value: alice.id }]
      })
    });
    assert.equal(grpCreate.statusCode, 201);
    const grp = grpCreate.json();
    assert.equal(grp.members.length, 1);

    const aliceRowAfterGrp = dbMod.db
      .prepare('SELECT role FROM users WHERE id = ?')
      .get(alice.id) as { role: string };
    assert.equal(aliceRowAfterGrp.role, 'auditor');

    // Deactivate Alice via SCIM PATCH active=false -> immediately revokes sessions & API keys
    const patchInactive = await app.inject({
      method: 'PATCH',
      url: `/scim/v2/Users/${encodeURIComponent(alice.id)}`,
      headers: {
        authorization: `Bearer ${rotated.rawToken}`,
        'content-type': 'application/scim+json'
      },
      payload: JSON.stringify({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'active', value: false }]
      })
    });
    assert.equal(patchInactive.statusCode, 200);
    assert.equal(patchInactive.json().active, false);

    assert.equal(authMod.isSessionTokenActive(crypto.createHash('sha256').update(aliceSess.rawToken).digest('hex')), null, 'Deactivating SCIM user must revoke active sessions');
    const revokedApiRes = await app.inject({
      method: 'GET',
      url: '/api/devices',
      headers: { cookie: `vitrine_session=${aliceSess.rawToken}` }
    });
    assert.equal(revokedApiRes.statusCode, 401);
    const akRow = dbMod.db.prepare('SELECT revoked_at FROM api_keys WHERE id = ?').get('ak-alice-1') as { revoked_at: string | null };
    assert.ok(akRow.revoked_at, 'Deactivating SCIM user must revoke owned API keys');

    // Super Admin accounts are protected against SCIM deactivation or deletion
    const superPatch = await app.inject({
      method: 'PATCH',
      url: '/scim/v2/Users/u-scim-super',
      headers: {
        authorization: `Bearer ${rotated.rawToken}`,
        'content-type': 'application/scim+json'
      },
      payload: JSON.stringify({ Operations: [{ op: 'replace', path: 'active', value: false }] })
    });
    assert.equal(superPatch.statusCode, 403);

    const superDel = await app.inject({
      method: 'DELETE',
      url: '/scim/v2/Users/u-scim-super',
      headers: { authorization: `Bearer ${rotated.rawToken}` }
    });
    assert.equal(superDel.statusCode, 403);

    // Group PATCH + DELETE work cleanly
    const grpPatch = await app.inject({
      method: 'PATCH',
      url: `/scim/v2/Groups/${encodeURIComponent(grp.id)}`,
      headers: {
        authorization: `Bearer ${rotated.rawToken}`,
        'content-type': 'application/scim+json'
      },
      payload: JSON.stringify({ Operations: [{ op: 'remove', path: 'members' }] })
    });
    assert.equal(grpPatch.statusCode, 200);
    assert.equal(grpPatch.json().members.length, 0);

    const grpDel = await app.inject({
      method: 'DELETE',
      url: `/scim/v2/Groups/${encodeURIComponent(grp.id)}`,
      headers: { authorization: `Bearer ${rotated.rawToken}` }
    });
    assert.equal(grpDel.statusCode, 204);
  } finally {
    await app.close();
  }
});
