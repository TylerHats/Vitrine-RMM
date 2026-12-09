import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-vault-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

const INITIAL_MASTER_KEY = 'vitrine-test-master-key-dr-validation-32bytes';
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = INITIAL_MASTER_KEY;

type VaultMod = typeof import('../src/services/vault/index.js');
type DbMod = typeof import('../src/db/index.js');
type AuditMod = typeof import('../src/services/audit/index.js');

let vault: VaultMod;
let dbMod: DbMod;
let audit: AuditMod;

test.before(async () => {
  vault = await import('../src/services/vault/index.js');
  dbMod = await import('../src/db/index.js');
  audit = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(audit.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore close error during cleanup
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('VITRINE_MASTER_KEY DR derivation is deterministic and validates minimum length', () => {
  const firstKey = Buffer.from(vault.getVaultMasterKey());
  const firstSubkey = vault.deriveVaultSubkey('vitrine-dr-test', 32);

  // Simulate disaster recovery: remove persisted .vault-key.json and reload with same env key
  const keyFile = path.join(tmpDataDir, '.vault-key.json');
  if (fs.existsSync(keyFile)) fs.unlinkSync(keyFile);

  const recoveredKey = vault.reloadVaultMasterKey();
  const recoveredSubkey = vault.deriveVaultSubkey('vitrine-dr-test', 32);

  assert.equal(recoveredKey.equals(firstKey), true, 'Recovered master key must match deterministic derivation');
  assert.equal(recoveredSubkey.equals(firstSubkey), true, 'Derived HKDF subkey must match across reloads');

  // Verify < 16 char master key throws cleanly
  process.env.VITRINE_MASTER_KEY = 'too-short-key';
  try {
    assert.throws(() => vault.reloadVaultMasterKey(), /at least 16 characters/);
  } finally {
    process.env.VITRINE_MASTER_KEY = INITIAL_MASTER_KEY;
    vault.reloadVaultMasterKey();
  }
});

test('scrypt:v2 password hashing verifies valid passwords and rejects plaintext fallbacks', () => {
  const hash = vault.hashPasswordScrypt('Sup3rS3cret!Passphrase');
  assert.equal(hash.startsWith('scrypt:v2:'), true);
  assert.equal(vault.verifyPasswordScrypt('Sup3rS3cret!Passphrase', hash), true);
  assert.equal(vault.verifyPasswordScrypt('WrongPassphrase', hash), false);
  // Plaintext comparison fallback was removed in v3.2.0
  assert.equal(vault.verifyPasswordScrypt('plaintext-pass', 'plaintext-pass'), false);
  assert.equal(vault.verifyPasswordScrypt('', ''), false);
});

test('VRMMENC1 AES-GCM buffer decryption is fail-closed on tampering and wrong passphrase', () => {
  const secretPayload = Buffer.from(JSON.stringify({ db: 'sqlite-data', token: 'secret-val' }), 'utf8');
  const encrypted = vault.encryptBufferAesGcm(secretPayload, 'backup-passphrase-12345');

  assert.equal(encrypted.subarray(0, 8).toString('ascii'), 'VRMMENC1');
  assert.equal(vault.isEncryptedArchiveBuffer(encrypted), true);

  const decrypted = vault.decryptBufferAesGcm(encrypted, 'backup-passphrase-12345');
  assert.equal(decrypted.equals(secretPayload), true);

  assert.throws(
    () => vault.decryptBufferAesGcm(encrypted, 'wrong-passphrase'),
    /Decryption failed|bad decrypt|authenticate/i
  );

  const tampered = Buffer.from(encrypted);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(
    () => vault.decryptBufferAesGcm(tampered, 'backup-passphrase-12345'),
    /Decryption failed|bad decrypt|authenticate/i
  );

  // Unencrypted buffers must also fail closed when passed to decryptBufferAesGcm
  assert.throws(() => vault.decryptBufferAesGcm(Buffer.from('not-an-archive'), 'backup-passphrase-12345'));
});

test('hmacSignToken / hmacVerifyToken handle edge cases and tampering strictly', () => {
  const token = vault.hmacSignToken({ sub: 'user-1', role: 'technician', nonce: 'abc' });
  const verified = vault.hmacVerifyToken<{ sub: string; role: string }>(token);
  assert.equal(verified?.sub, 'user-1');
  assert.equal(verified?.role, 'technician');

  const [payloadB64, sigB64] = token.split('.');
  const flippedSig =
    (sigB64[0] === 'a' ? 'b' : 'a') + sigB64.slice(1);
  assert.equal(vault.hmacVerifyToken(`${payloadB64}.${flippedSig}`), null);
  assert.equal(vault.hmacVerifyToken(`${payloadB64}.short`), null);
  assert.equal(vault.hmacVerifyToken('malformed-no-dot'), null);
  assert.equal(vault.hmacVerifyToken(''), null);
  assert.equal(vault.hmacVerifyToken(null), null);
});

test('SSRF protection blocks IPv6 special ranges, trailing-dot hosts, loopback, and private LANs', async () => {
  const blockedIps = [
    '127.0.0.1',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:0:10.0.0.1',
    '10.0.0.1',
    '172.16.5.10',
    '192.168.1.50',
    '169.254.169.254',
    '2001:0000::1', // Teredo
    'fec0::1', // Deprecated site-local
    '2001:db8::1', // Documentation
    '100::1' // Discard-only
  ];
  for (const ip of blockedIps) {
    assert.equal(vault.isBlockedOutboundIp(ip), true, `Expected IP ${ip} to be blocked`);
  }

  assert.equal(vault.isBlockedOutboundIp('1.1.1.1'), false);
  assert.equal(vault.isBlockedOutboundIp('93.184.216.34'), false);

  const localhostTrailingDot = await vault.validateOutboundHostSafety('http://localhost./api/health');
  assert.equal(localhostTrailingDot.safe, false);

  const ipV6TranslatedUrl = await vault.validateOutboundHostSafety('https://[::ffff:0:10.0.0.1]/redfish');
  assert.equal(ipV6TranslatedUrl.safe, false);

  const publicIpCheck = await vault.validateOutboundHostSafety('https://93.184.216.34/webhook');
  assert.equal(publicIpCheck.safe, true);
});

test('Audit chain v2 canonical JSON prevents pipe collision and verifyAuditLogChain detects tampering', () => {
  const h1 = audit.computeAuditRowHash(
    {
      seqNum: 1,
      prevHash: '0'.repeat(64),
      id: 'aud-1',
      timestamp: '2026-01-01 00:00:00',
      username: 'alice',
      deviceId: 'dev-1',
      action: 'login|admin',
      details: 'ok'
    },
    'v2'
  );
  const h2 = audit.computeAuditRowHash(
    {
      seqNum: 1,
      prevHash: '0'.repeat(64),
      id: 'aud-1',
      timestamp: '2026-01-01 00:00:00',
      username: 'alice',
      deviceId: 'dev-1',
      action: 'login',
      details: 'admin|ok'
    },
    'v2'
  );

  assert.equal(h1.startsWith('v2:'), true);
  assert.equal(h2.startsWith('v2:'), true);
  assert.notEqual(h1, h2, 'Canonical JSON framing must prevent pipe delimiter collisions');

  dbMod.db.prepare('DELETE FROM audit_logs').run();
  dbMod.db
    .prepare('INSERT INTO audit_logs (id, username, device_id, action, details) VALUES (?, ?, ?, ?, ?)')
    .run(`aud-${crypto.randomUUID().slice(0, 8)}`, 'alice', 'dev-1', 'Script|Run', 'params=safe');
  dbMod.db
    .prepare('INSERT INTO audit_logs (id, username, device_id, action, details) VALUES (?, ?, ?, ?, ?)')
    .run(`aud-${crypto.randomUUID().slice(0, 8)}`, 'bob', null, 'Settings Updated', 'key|changed');

  const cleanCheck = audit.verifyAuditLogChain();
  assert.equal(cleanCheck.valid, true);
  assert.equal(cleanCheck.totalChecked, 2);

  // Tamper directly with DB details without re-sealing
  dbMod.db.prepare("UPDATE audit_logs SET details = 'tampered' WHERE username = 'alice'").run();
  const tamperedCheck = audit.verifyAuditLogChain();
  assert.equal(tamperedCheck.valid, false);
  assert.ok(tamperedCheck.brokenAtSeq !== null);
});
