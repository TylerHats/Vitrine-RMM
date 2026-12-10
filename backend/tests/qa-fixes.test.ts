import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { classifyFileTransferError } from '../src/utils/fileTransferErrors.js';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-qafix-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-qa-fixes-32bytes!';

let dbMod: typeof import('../src/db/index.js');
let installerMod: typeof import('../src/services/agent/installerGenerator.js');

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  installerMod = await import('../src/services/agent/installerGenerator.js');
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // ignore
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('classifyFileTransferError maps agent file errors to friendly HTTP responses', () => {
  assert.equal(classifyFileTransferError('Path is a directory').status, 400);
  assert.equal(classifyFileTransferError(new Error('No such file or directory')).status, 404);
  assert.equal(classifyFileTransferError('NOT_FOUND').status, 404);
  assert.equal(classifyFileTransferError('Permission denied').status, 403);
  assert.equal(classifyFileTransferError('File exceeds 10MB download limit').status, 413);
  assert.equal(classifyFileTransferError('Remote file unreadable').status, 422);
  const offline = classifyFileTransferError("[Tunnel Unavailable] Neither a live session nor an agent is connected for 'x'");
  assert.equal(offline.status, 503);
  assert.match(offline.error, /offline or reconnecting/);
  assert.equal(classifyFileTransferError('something odd').status, 502);
});

test('QuickSupport Linux and macOS scripts authenticate with the session code', async () => {
  for (const osName of ['linux', 'macos'] as const) {
    const res = await installerMod.installerGenerator.generateInstaller({
      os: osName,
      macFormat: 'sh',
      mode: 'quicksupport',
      tenantId: 't-quicksupport',
      sessionCode: '123-456-789',
      vitrineServerUrl: 'https://rmm.example.test'
    } as any);
    const script = String(res.content);
    assert.match(script, /^ENROLLMENT_TOKEN='123-456-789'$/m, `${osName} QuickSupport script must carry the session code`);
  }
});
