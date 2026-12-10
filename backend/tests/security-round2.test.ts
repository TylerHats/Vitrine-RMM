import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-sec2-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-security-round2-32b';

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
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('QuickSupport scripts never create a local admin account, even when run as root', async () => {
  for (const osName of ['linux', 'macos'] as const) {
    const qs = await installerMod.installerGenerator.generateInstaller({
      os: osName,
      macFormat: 'sh',
      mode: 'quicksupport',
      tenantId: 't-quicksupport',
      sessionCode: '123-456-789',
      vitrineServerUrl: 'https://rmm.example.test'
    } as any);
    assert.doesNotMatch(String(qs.content), /^LAPS_(AUTO_CREATE|USER)=/m, `${osName} QuickSupport must not auto-create accounts`);
    assert.doesNotMatch(String(qs.content), /Provision Managed Local Admin Account|useradd -m -s|sysadminctl -addUser "\$LAPS_USER"/, `${osName} QuickSupport must not contain account-creation code`);
  }
});

test('LAPS rotation refuses QuickSupport devices', async () => {
  const laps = await import('../src/services/laps/index.js');
  dbMod.db
    .prepare("INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-qs-test', 'QS Test', 'qs-test', 'qs@example.test', 'active')")
    .run();
  dbMod.db
    .prepare(
      "INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, device_scope) VALUES ('dev-qs-laps', 'node//dev-qs-laps', 't-qs-test', 'qs-pc', 'windows', 'online', 'active', 'quicksupport')"
    )
    .run();
  await assert.rejects(() => laps.rotateLapsPasswordVerifiedAsync('dev-qs-laps', { actorUsername: 'test' }), /QuickSupport/);
});

test('Fake-IP range (198.18.0.0/15) stays blocked unless explicitly allowed', async () => {
  const vault = await import('../src/services/vault/index.js');
  assert.equal(vault.isBlockedOutboundIp('198.18.0.10'), true);
  assert.equal(vault.isBlockedOutboundIp('198.19.255.1', { allowFakeIpRange: false }), true);
  assert.equal(vault.isBlockedOutboundIp('198.18.0.10', { allowFakeIpRange: true }), false);
  // The allowance is narrow: other special ranges stay blocked.
  assert.equal(vault.isBlockedOutboundIp('169.254.169.254', { allowFakeIpRange: true }), true);
  assert.equal(vault.isBlockedOutboundIp('10.0.0.1', { allowFakeIpRange: true }), true);
  assert.equal(vault.isBlockedOutboundIp('127.0.0.1', { allowFakeIpRange: true }), true);
  delete process.env.VITRINE_OUTBOUND_ALLOW_FAKE_IP_RANGE;
  assert.equal(vault.isFakeIpRangeAllowedByOperator(), false);
  process.env.VITRINE_OUTBOUND_ALLOW_FAKE_IP_RANGE = 'true';
  assert.equal(vault.isFakeIpRangeAllowedByOperator(), true);
  delete process.env.VITRINE_OUTBOUND_ALLOW_FAKE_IP_RANGE;
});

test('Linear trim helpers match the regexes they replace and stay fast on long runs', async () => {
  const t = await import('../src/utils/safeTrim.js');
  const samples = ['', '/', '///', 'a/b//', '//a', '--x--', 'x', '"a"', '""', 'v1.2.3-beta-1', '12 345 ', 'abc'];
  for (const s of samples) {
    assert.equal(t.trimEndChars(s, '/'), s.replace(/\/+$/, ''));
    assert.equal(t.trimChars(s, '-'), s.replace(/^-+|-+$/g, ''));
    assert.equal(t.trimChars(s, '"'), s.replace(/^"+|"+$/g, ''));
    assert.equal(t.cutAtFirst(s, '-'), s.replace(/-.*$/, ''));
    assert.equal(t.trailingDigits(s), (s.trim().match(/(\d+)\s*$/) || [, ''])[1]);
  }
  const long = '/'.repeat(200_000) + 'x';
  const started = Date.now();
  t.trimEndChars(long, '/');
  t.trimChars('-'.repeat(200_000) + 'x', '-');
  t.trailingDigits('0'.repeat(200_000) + 'x');
  assert.ok(Date.now() - started < 200);
  const itflow = await import('../src/services/itflow/index.js');
  assert.equal(itflow.normalizeItflowApiBase('https://it.example/api/v1/clients/read.php'), 'https://it.example/api/v1');
  assert.equal(itflow.normalizeItflowApiBase('https://it.example/'), 'https://it.example/api/v1');
  assert.equal(itflow.normalizeItflowApiBase('https://it.example/api/v1'), 'https://it.example/api/v1');
});

test('Agent update signing key is generated once (0600) and signs OTA hashes verifiably', async () => {
  const crypto = await import('node:crypto');
  const us = await import('../src/services/agent/updateSigning.js');
  const pub = us.getUpdateSigningPublicKey();
  assert.equal(Buffer.from(pub, 'base64').length, 32);
  const keyFile = path.join(tmpDataDir, 'agent-update-signing.key');
  assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600);
  us.resetUpdateSigningKeyCacheForTests();
  assert.equal(us.getUpdateSigningPublicKey(), pub, 'key must persist across restarts');
  const sha = 'ab'.repeat(32);
  const sig = us.signOtaArtifact(sha, '3.3.1', false);
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pub, 'base64')]);
  const pk = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  assert.ok(crypto.verify(null, Buffer.from(us.buildOtaSignedMessage(sha, '3.3.1', false)), pk, Buffer.from(sig, 'base64')));
  assert.ok(!crypto.verify(null, Buffer.from(us.buildOtaSignedMessage(sha, '3.3.1', true)), pk, Buffer.from(sig, 'base64')));
});
