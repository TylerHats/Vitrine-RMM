import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-setupcode-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-setup-code-32bytes';
delete process.env.VITRINE_SETUP_CODE;

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let setupCode: typeof import('../src/services/auth/setupCode.js');

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  setupCode = await import('../src/services/auth/setupCode.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  app = Fastify();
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

const admin = { username: 'firstadmin', email: 'first@example.test', password: 'FirstAdmin!Pass-2026' };

test('first-run admin setup requires the one-time setup code, which rotates and is removed after use', async () => {
  const first = setupCode.ensureSetupCode();
  assert.match(first, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  assert.equal(setupCode.ensureSetupCode(), first, 'code is stable across restarts');
  const mode = fs.statSync(setupCode.getSetupCodeFilePath()).mode & 0o777;
  assert.equal(mode, 0o600);

  const missing = await app.inject({ method: 'POST', url: '/api/auth/setup-initial-admin', payload: admin });
  assert.equal(missing.statusCode, 403);
  assert.equal(missing.json().code, 'SETUP_CODE_REQUIRED');

  const rotated = setupCode.regenerateSetupCode().code;
  assert.notEqual(rotated, first);
  const stale = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: { ...admin, setupCode: first }
  });
  assert.equal(stale.statusCode, 403, 'old code stops working after regenerate');

  const ok = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: { ...admin, setupCode: rotated.toLowerCase().replace(/-/g, ' ') }
  });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.equal(fs.existsSync(setupCode.getSetupCodeFilePath()), false, 'code file removed after setup');

  const again = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: { ...admin, username: 'second', setupCode: rotated }
  });
  assert.equal(again.statusCode, 409);
});
