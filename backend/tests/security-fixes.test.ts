import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-secfix-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-security-fixes-32b';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let middleware: typeof import('../src/routes/api/middleware.js');
let techToken = '';

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  authMod = await import('../src/services/auth/index.js');
  middleware = await import('../src/routes/api/middleware.js');
  const auditMod = await import('../src/services/audit/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  dbMod.db
    .prepare(
      "INSERT INTO users (id, username, email, password_hash, role, totp_enabled) VALUES ('u-sec-tech', 'sec.tech', 'sec.tech@example.test', 'x', 'technician', 0)"
    )
    .run();
  techToken = authMod.createUserSession('u-sec-tech', '127.0.0.1', 'test', { mfaVerified: true }).rawToken;
  app = Fastify({ bodyLimit: 16 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();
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

test('canonicalizeRequestPath decodes segments like the router and rejects encoded separators', () => {
  const c = middleware.canonicalizeRequestPath;
  assert.equal(c('/api/%75sers?x=1'), '/api/users');
  assert.equal(c('/api//api%2Dkeys'), '/api/api-keys');
  assert.equal(c('/%61pi/settings'), '/api/settings');
  assert.equal(c('/api/devices/a%2Fb/laps'), null);
  assert.equal(c('/api/devices/a%5Cb'), null);
  assert.equal(c('/api/devices/a%00b'), null);
  assert.equal(c('/api/bad%ZZ'), null);
});

test('percent-encoded admin-only paths are still blocked for technicians', async () => {
  const headers = { authorization: `Bearer ${techToken}` };
  const plain = await app.inject({ method: 'GET', url: '/api/users', headers });
  assert.equal(plain.statusCode, 403);
  for (const url of ['/api/%75sers', '/api/u%73ers', '/api/api%2Dkeys', '/api/%62ackups', '/%61pi/users']) {
    const res = await app.inject({ method: 'GET', url, headers });
    assert.equal(res.statusCode, 403, `${url} should be forbidden, got ${res.statusCode}`);
  }
  const put = await app.inject({
    method: 'PUT',
    url: '/api/%73ettings',
    headers: { ...headers, 'content-type': 'application/json' },
    payload: JSON.stringify({ brand_name: 'nope' })
  });
  assert.equal(put.statusCode, 403);
  const encodedSlash = await app.inject({ method: 'GET', url: '/a%70i/%75sers/a%2Fb', headers });
  assert.equal(encodedSlash.statusCode, 400);
});

test('vault AES-GCM decryption rejects truncated authentication tags', async () => {
  const vault = await import('../src/services/vault/index.js');
  const sealed = vault.encryptVaultSecret('laps-password-123');
  assert.equal(vault.decryptVaultSecret(sealed), 'laps-password-123');
  const parts = sealed.split(':');
  parts[3] = parts[3].slice(0, 8); // 4-byte tag
  assert.equal(vault.decryptVaultSecret(parts.join(':')), '');
  const buf = vault.encryptBufferAesGcm(Buffer.from('backup-bytes'), 'pass-phrase-long-enough');
  assert.equal(vault.decryptBufferAesGcm(buf, 'pass-phrase-long-enough').toString(), 'backup-bytes');
});
