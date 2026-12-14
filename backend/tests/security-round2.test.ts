import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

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
    if (osName === 'macos') {
      assert.match(String(qs.content), /os\.chmod\(script_path, 0o700\)/);
      assert.match(String(qs.content), /run_osascript_console\(\["-"\], timeout=900, script_stdin=osa_cmd\)/);
      assert.doesNotMatch(String(qs.content), /run_osascript_console\(\["-e", osa_cmd\]/);
    }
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

test('redactSecretStringsSinglePass avoids re-scanning and prefers longest match', async () => {
  const { redactSecretStringsSinglePass } = await import('../src/services/agent/checkinProcessor.js');
  const out = redactSecretStringsSinglePass('token=abcdef prefix=abc meta=p@ss+w(r)$1 tail=REDACTED', [
    'abc',
    'abcdef',
    'p@ss+w(r)$1',
    'REDACTED'
  ]);
  assert.equal(out, 'token=[REDACTED] prefix=[REDACTED] meta=[REDACTED] tail=[REDACTED]');
  assert.equal(
    redactSecretStringsSinglePass('secret=12345678', ['[REDACTED]', '12345678']),
    'secret=[REDACTED]'
  );
});

test('Encrypted backup and restore preserve agent-update-signing.key and invalidate cache', async () => {
  const us = await import('../src/services/agent/updateSigning.js');
  const vault = await import('../src/services/vault/index.js');
  const { backupService } = await import('../src/services/backup/index.js');

  const originalPub = us.getUpdateSigningPublicKey();
  const keyFile = path.join(tmpDataDir, 'agent-update-signing.key');
  const passphrase = 'UpdateKeyBackupPass!2026';

  dbMod.db
    .prepare('UPDATE settings SET backup_encryption_enabled = 1, backup_encryption_passphrase = ? WHERE id = 1')
    .run(vault.encryptVaultSecret(passphrase));

  const created = await backupService.createBackupStreamed({
    triggerType: 'manual',
    notes: 'Preserve agent-update-signing.key test',
    actorUsername: 'test-admin',
    forceEncrypt: true
  });

  // Simulate disaster recovery where a fresh server generated a different keypair and cached it in RAM.
  fs.unlinkSync(keyFile);
  us.invalidateUpdateSigningKeyCache();
  const replacementPub = us.getUpdateSigningPublicKey();
  assert.notEqual(replacementPub, originalPub);

  const restored = await backupService.restoreFromBackupAsync(created.id, undefined, passphrase, 'test-admin');
  assert.equal(restored.success, true);
  assert.equal(us.getUpdateSigningPublicKey(), originalPub);
  assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600);
});

test('sanitizeReturnPath blocks tab/control-char open redirects and preserves valid relative routes', async () => {
  const { sanitizeReturnPath } = await import('../src/routes/api/authRoutes.js');
  assert.equal(sanitizeReturnPath('/%09/evil.com'), '/');
  assert.equal(sanitizeReturnPath('/\t/evil.com'), '/');
  assert.equal(sanitizeReturnPath('/%09evil.com'), '/');
  assert.equal(sanitizeReturnPath('/%0a/evil.com'), '/');
  assert.equal(sanitizeReturnPath('/%0d/evil.com'), '/');
  assert.equal(sanitizeReturnPath('/%5c/evil.com'), '/');
  assert.equal(sanitizeReturnPath('/%2f/evil.com'), '/');
  assert.equal(sanitizeReturnPath('//evil.com'), '/');
  assert.equal(sanitizeReturnPath('/\\evil.com'), '/');
  assert.equal(sanitizeReturnPath('https://evil.com/path'), '/');
  assert.equal(sanitizeReturnPath('/settings?tab=updates'), '/settings?tab=updates');
});

test('Public password reset blocks SSO-only JIT accounts and auditor sees scoped approval requests', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const vault = await import('../src/services/vault/index.js');
  const authMod = await import('../src/services/auth/index.js');
  const mail = await import('../src/services/email/accountEmails.js');

  dbMod.db.prepare("UPDATE settings SET custom_domain = 'https://rmm.example.test' WHERE id = 1").run();

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    // 1. Seed an SSO-only JIT user (password_hash=NULL, totp_enabled=0, oidc_sub set)
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (
          id, username, email, role, password_hash, totp_enabled, oidc_issuer, oidc_sub
        ) VALUES ('u-sso-jit', 'sso.jit', 'sso.jit@example.test', 'technician', NULL, 0, 'https://idp.example.test', 'sub-jit-1')`
      )
      .run();

    // Seed a local MFA-enabled user (password_hash set, totp_enabled=1)
    const localHash = await vault.hashPasswordScryptAsync('OrigLocalPass!1234');
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (
          id, username, email, role, password_hash, totp_secret, totp_enabled, totp_confirmed_at
        ) VALUES ('u-local-mfa', 'local.mfa', 'local.mfa@example.test', 'technician', ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(localHash, vault.encryptVaultSecret(vault.generateRandomBase32(20)));

    // Public reset request for SSO-only JIT account must return generic success AND mint zero tokens
    const reqRes = await app.inject({
      method: 'POST',
      url: '/api/auth/password-reset/request',
      payload: { email: 'sso.jit@example.test' }
    });
    assert.equal(reqRes.statusCode, 200);
    const ssoTokens = dbMod.db
      .prepare("SELECT COUNT(*) AS c FROM user_email_tokens WHERE user_id = 'u-sso-jit'")
      .get() as { c: number };
    assert.equal(ssoTokens.c, 0, 'SSO-only JIT account must never receive a reset token');

    // Even if an email token existed for an SSO-only JIT user, check & complete must refuse to set password_hash
    const { token: forcedSsoTok } = mail.createEmailToken('u-sso-jit', 'reset');
    const checkSso = await app.inject({
      method: 'GET',
      url: `/api/auth/password-reset/check?token=${encodeURIComponent(forcedSsoTok)}`
    });
    assert.equal(checkSso.statusCode, 200);
    assert.equal(checkSso.json().valid, false);

    const completeSso = await app.inject({
      method: 'POST',
      url: '/api/auth/password-reset/complete',
      payload: { token: forcedSsoTok, password: 'NewAttemptedPassword!99' }
    });
    assert.equal(completeSso.statusCode, 403);
    const ssoRowAfter = dbMod.db
      .prepare("SELECT password_hash FROM users WHERE id = 'u-sso-jit'")
      .get() as { password_hash: string | null };
    assert.equal(ssoRowAfter.password_hash, null, 'SSO-only JIT user password_hash must stay NULL');

    // Regular local MFA user can still check and complete a reset token
    const { token: localTok } = mail.createEmailToken('u-local-mfa', 'reset');
    const checkLocal = await app.inject({
      method: 'GET',
      url: `/api/auth/password-reset/check?token=${encodeURIComponent(localTok)}`
    });
    assert.equal(checkLocal.json().valid, true);
    const completeLocal = await app.inject({
      method: 'POST',
      url: '/api/auth/password-reset/complete',
      payload: { token: localTok, password: 'UpdatedLocalPass!99' }
    });
    assert.equal(completeLocal.statusCode, 200);
    assert.equal(completeLocal.json().success, true);

    // 2. Auditor visibility in approvalsRoutes
    dbMod.db
      .prepare("INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-apr-a', 'Apr A', 'apr-a', 'a@apr.test', 'active')")
      .run();
    dbMod.db
      .prepare("INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-apr-b', 'Apr B', 'apr-b', 'b@apr.test', 'active')")
      .run();

    const audPass = await vault.hashPasswordScryptAsync('Aud1t0r!Pass2026');
    const audTotp = vault.encryptVaultSecret(vault.generateRandomBase32(20));
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (
          id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
        ) VALUES ('u-aud-global', 'aud.global', 'aud.g@example.test', 'auditor', NULL, ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(audPass, audTotp);
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (
          id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
        ) VALUES ('u-aud-scoped', 'aud.scoped', 'aud.s@example.test', 'auditor', 't-apr-a', ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(audPass, audTotp);

    const expFuture = new Date(Date.now() + 3600_000).toISOString();
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO approval_requests (
          id, action_key, approval_mode, required_approvals, requester_user_id, requester_username,
          requester_role, tenant_id, target_summary, payload_sha256, payload_json, approvals_json, status, expires_at
        ) VALUES
          ('apr-t-a', 'bulk_script_run', 'multi_admin', 1, 'u-local-mfa', 'local.mfa', 'technician', 't-apr-a', 'Run on Tenant A', 'hash-a', '{}', '[]', 'pending', ?),
          ('apr-t-b', 'bulk_script_run', 'multi_admin', 1, 'u-local-mfa', 'local.mfa', 'technician', 't-apr-b', 'Run on Tenant B', 'hash-b', '{}', '[]', 'pending', ?),
          ('apr-sys', 'backup_restore', 'multi_super_admin', 1, 'u-local-mfa', 'local.mfa', 'technician', NULL, 'Restore system', 'hash-s', '{}', '[]', 'pending', ?)`
      )
      .run(expFuture, expFuture, expFuture);

    const sessGlobal = authMod.createUserSession('u-aud-global', '127.0.0.1', 'test', { mfaVerified: true });
    const sessScoped = authMod.createUserSession('u-aud-scoped', '127.0.0.1', 'test', { mfaVerified: true });

    const globalReqRes = await app.inject({
      method: 'GET',
      url: '/api/approvals/requests',
      headers: { cookie: `vitrine_session=${sessGlobal.rawToken}` }
    });
    assert.equal(globalReqRes.statusCode, 200);
    const globalBody = globalReqRes.json();
    assert.equal(globalBody.canApprove, false);
    assert.ok(globalBody.requests.some((r: any) => r.id === 'apr-t-a'));
    assert.ok(globalBody.requests.some((r: any) => r.id === 'apr-t-b'));
    assert.ok(globalBody.requests.some((r: any) => r.id === 'apr-sys'));

    const scopedReqRes = await app.inject({
      method: 'GET',
      url: '/api/approvals/requests',
      headers: { cookie: `vitrine_session=${sessScoped.rawToken}` }
    });
    assert.equal(scopedReqRes.statusCode, 200);
    const scopedBody = scopedReqRes.json();
    assert.deepEqual(
      scopedBody.requests.map((r: any) => r.id),
      ['apr-t-a']
    );

    const rulesRes = await app.inject({
      method: 'GET',
      url: '/api/approvals/rules',
      headers: { cookie: `vitrine_session=${sessScoped.rawToken}` }
    });
    assert.equal(rulesRes.statusCode, 200);
    assert.equal(rulesRes.json().canConfigure, false);

    // Auditor remains strictly read-only (cannot vote)
    const audVote = await app.inject({
      method: 'POST',
      url: '/api/approvals/requests/apr-t-a/vote',
      headers: { cookie: `vitrine_session=${sessGlobal.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: { decision: 'approve' }
    });
    assert.equal(audVote.statusCode, 403);
  } finally {
    await app.close();
  }
});

test('mediaHub sets ffmpegFailed on unexpected exit 0 and does not respawn ffmpeg', async () => {
  const { mediaHub } = await import('../src/services/media/mediaHub.js');
  const shimDir = fs.mkdtempSync(path.join(tmpRoot, 'ffmpeg-shim-'));
  const countFile = path.join(shimDir, 'spawn-count.txt');
  const shimBin = path.join(shimDir, 'ffmpeg');
  fs.writeFileSync(
    shimBin,
    `#!/bin/sh\necho x >> "${countFile}"\nexit 0\n`,
    { mode: 0o755 }
  );
  const origPath = process.env.PATH || '';
  process.env.PATH = `${shimDir}:${origPath}`;

  const sid = 'sess-ffmpeg-exit0-test';
  try {
    mediaHub.createMediaSession({
      sessionId: sid,
      deviceId: 'dev-qs-laps',
      mode: 'interactive',
      technician: 'test-tech',
      recordingEnabled: true
    });
    const sess = mediaHub.getSession(sid)!;
    const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
    mediaHub.handleAgentFrame(sid, 64, 64, jpeg);
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(sess.ffmpegFailed, true, 'unexpected ffmpeg exit 0 during recording must latch ffmpegFailed=true');
    assert.equal(sess.ffmpegProc, null);

    mediaHub.handleAgentFrame(sid, 64, 64, jpeg);
    await new Promise((r) => setTimeout(r, 100));
    const lines = fs.existsSync(countFile) ? fs.readFileSync(countFile, 'utf8').trim().split('\n').filter(Boolean) : [];
    assert.equal(lines.length, 1, 'ffmpeg must not respawn after exit 0');
  } finally {
    process.env.PATH = origPath;
    await mediaHub.closeMediaSession(sid, 'Test complete');
    fs.rmSync(shimDir, { recursive: true, force: true });
  }
});

test('checkGlobalApiRateLimit enforces tiered IP, user, and agent-token buckets', async () => {
  const { checkGlobalApiRateLimit } = await import('../src/routes/api/middleware.js');
  const uniqueSuffix = Date.now().toString(36);
  const ipA = `198.51.100.${(Date.now() % 200) + 1}`;
  const ipB = `198.51.101.${(Date.now() % 200) + 1}`;

  // Public IP bucket isolation
  const p1 = checkGlobalApiRateLimit({ pathname: '/api/public/portal-config', ip: ipA, limits: { publicPerMin: 2 } });
  const p2 = checkGlobalApiRateLimit({ pathname: '/api/public/portal-config', ip: ipA, limits: { publicPerMin: 2 } });
  const p3 = checkGlobalApiRateLimit({ pathname: '/api/public/portal-config', ip: ipA, limits: { publicPerMin: 2 } });
  const pOther = checkGlobalApiRateLimit({ pathname: '/api/public/portal-config', ip: ipB, limits: { publicPerMin: 2 } });
  assert.equal(p1.allowed, true);
  assert.equal(p2.allowed, true);
  assert.equal(p3.allowed, false);
  assert.ok(p3.retryAfterSec >= 1);
  assert.equal(pOther.allowed, true);

  // Authenticated user buckets do not collide behind shared office NAT IP
  const userA = `u-rate-a-${uniqueSuffix}`;
  const userB = `u-rate-b-${uniqueSuffix}`;
  assert.equal(checkGlobalApiRateLimit({ pathname: '/api/devices', ip: ipA, authUserId: userA, limits: { userPerMin: 2 } }).allowed, true);
  assert.equal(checkGlobalApiRateLimit({ pathname: '/api/devices', ip: ipA, authUserId: userA, limits: { userPerMin: 2 } }).allowed, true);
  assert.equal(checkGlobalApiRateLimit({ pathname: '/api/devices', ip: ipA, authUserId: userA, limits: { userPerMin: 2 } }).allowed, false);
  assert.equal(checkGlobalApiRateLimit({ pathname: '/api/devices', ip: ipA, authUserId: userB, limits: { userPerMin: 2 } }).allowed, true);

  // Agent token buckets isolate devices behind the same gateway IP
  const tokA = `agent-tok-a-${uniqueSuffix}`;
  const tokB = `agent-tok-b-${uniqueSuffix}`;
  const rA1 = checkGlobalApiRateLimit({ pathname: '/api/agent/checkin', ip: ipA, agentToken: tokA, limits: { agentPerMin: 2 } });
  const rA2 = checkGlobalApiRateLimit({ pathname: '/api/agent/checkin', ip: ipA, agentToken: tokA, limits: { agentPerMin: 2 } });
  const rA3 = checkGlobalApiRateLimit({ pathname: '/api/agent/checkin', ip: ipA, agentToken: tokA, limits: { agentPerMin: 2 } });
  const rB1 = checkGlobalApiRateLimit({ pathname: '/api/agent/checkin', ip: ipA, agentToken: tokB, limits: { agentPerMin: 2 } });
  assert.equal(rA1.allowed, true);
  assert.equal(rA2.allowed, true);
  assert.equal(rA3.allowed, false);
  assert.equal(rB1.allowed, true);
  assert.ok(rA1.bucket.startsWith('global-agent:'));

  // Health probe bucket stays independent
  const h1 = checkGlobalApiRateLimit({ pathname: '/api/health', ip: ipB, limits: { healthPerMin: 2 } });
  const h2 = checkGlobalApiRateLimit({ pathname: '/api/health', ip: ipB, limits: { healthPerMin: 2 } });
  const h3 = checkGlobalApiRateLimit({ pathname: '/api/health', ip: ipB, limits: { healthPerMin: 2 } });
  assert.equal(h1.allowed, true);
  assert.equal(h2.allowed, true);
  assert.equal(h3.allowed, false);
});

test('QuickSupport permanent promotion completes elevate_session task and accepts late task result cleanly', async () => {
  const crypto = await import('node:crypto');
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const vault = await import('../src/services/vault/index.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    const qsSandboxTenantId = dbMod.ensureQuickSupportSandboxTenant();
    dbMod.db
      .prepare("INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-qs-prom', 'QS Promote Co', 'qs-promote-co', 'prom@example.test', 'active')")
      .run();

    const qsToken = `qs-raw-tok-${crypto.randomBytes(16).toString('hex')}`;
    const qsTokenEnc = vault.encryptVaultSecret(qsToken);
    const qsTokenHash = vault.computeAgentTokenHash(qsToken);
    const futureIso = new Date(Date.now() + 600_000).toISOString();

    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO devices (
          id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, device_scope,
          agent_auth_token, agent_token_hash
        ) VALUES ('dev-qs-prom-1', 'node//dev-qs-prom-1', ?, 'qs-linux-box', 'linux', 'online', 'active', 'quicksupport', ?, ?)`
      )
      .run(qsSandboxTenantId, qsTokenEnc, qsTokenHash);

    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO quicksupport_sessions (
          id, session_code, client_name, tenant_id, status, platform, device_id,
          promote_authorized_until, expires_at
        ) VALUES ('qs-sess-prom-1', '999-888-777', 'QS Promote Co', 't-qs-prom', 'connected', 'linux', 'dev-qs-prom-1', ?, ?)`
      )
      .run(futureIso, futureIso);

    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO agent_tasks (
          id, device_id, task_type, payload_json, status
        ) VALUES
          ('task-qs-prom-elev', 'dev-qs-prom-1', 'elevate_session', ?, 'dispatched'),
          ('task-qs-prom-other', 'dev-qs-prom-1', 'run_script', '{}', 'dispatched')`
      )
      .run(JSON.stringify({ elevationAction: 'promote_permanent_service', credSource: 'end_user_uac' }));

    const promRes = await app.inject({
      method: 'POST',
      url: '/api/agent/quicksupport/promote',
      headers: { 'x-vitrine-agent-token': qsToken },
      payload: { deviceId: 'dev-qs-prom-1' }
    });
    assert.equal(promRes.statusCode, 200);
    const enrollToken = String(promRes.json().enrollmentToken || '');
    assert.ok(enrollToken.length > 10);

    const enrollRes = await app.inject({
      method: 'POST',
      url: '/api/agent/enroll',
      payload: { token: enrollToken, hostname: 'qs-linux-box', osType: 'linux' }
    });
    assert.equal(enrollRes.statusCode, 200);
    const enrollBody = enrollRes.json();
    assert.equal(enrollBody.success, true);
    assert.ok(enrollBody.deviceId);
    const newStdDev = dbMod.db
      .prepare('SELECT tenant_id, device_scope FROM devices WHERE id = ?')
      .get(String(enrollBody.deviceId)) as { tenant_id: string; device_scope: string };
    assert.equal(newStdDev.tenant_id, 't-qs-prom');
    assert.equal(newStdDev.device_scope, 'standard');

    const retiredDev = dbMod.db
      .prepare("SELECT lifecycle_state FROM devices WHERE id = 'dev-qs-prom-1'")
      .get() as { lifecycle_state: string };
    assert.equal(retiredDev.lifecycle_state, 'archived');

    const elevTask = dbMod.db
      .prepare("SELECT status, exit_code, stdout, completed_at FROM agent_tasks WHERE id = 'task-qs-prom-elev'")
      .get() as { status: string; exit_code: number; stdout: string; completed_at: string | null };
    assert.equal(elevTask.status, 'completed');
    assert.equal(elevTask.exit_code, 0);
    assert.ok(elevTask.completed_at);
    assert.match(elevTask.stdout, /PROMOTED_PERMANENT_SERVICE/);

    // Late task-result POST from the retired QS agent for the promoted elevate_session task must succeed cleanly
    const lateRes = await app.inject({
      method: 'POST',
      url: '/api/agent/tasks/task-qs-prom-elev/result',
      headers: { 'x-vitrine-agent-token': qsToken },
      payload: { exitCode: 0, stdout: 'PROMOTED_PERMANENT_SERVICE' }
    });
    assert.equal(lateRes.statusCode, 200);
    assert.equal(lateRes.json().alreadyCompleted, true);

    // Other tasks on an archived device remain forbidden
    const lateOther = await app.inject({
      method: 'POST',
      url: '/api/agent/tasks/task-qs-prom-other/result',
      headers: { 'x-vitrine-agent-token': qsToken },
      payload: { exitCode: 0, stdout: 'late' }
    });
    assert.equal(lateOther.statusCode, 403);
  } finally {
    await app.close();
  }
});

test('Linux and macOS QuickSupport promote scripts enforce 0o700 permissions and safe credential checks', async () => {
  const linuxQs = await installerMod.installerGenerator.generateInstaller({
    os: 'linux',
    mode: 'quicksupport',
    tenantId: 't-quicksupport',
    sessionCode: '123-456-789',
    vitrineServerUrl: 'https://rmm.example.test'
  } as any);
  const linuxText = String(linuxQs.content);
  assert.match(linuxText, /def _qs_promote_permanent\(/);
  assert.match(linuxText, /os\.chmod\(script_path, 0o700\)/);
  assert.doesNotMatch(linuxText, /os\.chmod\(script_path, 0o755\)/);
  assert.match(linuxText, /re\.fullmatch\(r"\[A-Za-z0-9_\]\[A-Za-z0-9\._-\]\{0,63\}", admin_user\)/);

  const macQs = await installerMod.installerGenerator.generateInstaller({
    os: 'macos',
    macFormat: 'sh',
    mode: 'quicksupport',
    tenantId: 't-quicksupport',
    sessionCode: '123-456-789',
    vitrineServerUrl: 'https://rmm.example.test'
  } as any);
  const macText = String(macQs.content);
  assert.match(macText, /any\(ch in admin_user for ch in \(chr\(13\), chr\(10\), chr\(0\)\)\)/);
  assert.match(macText, /\.replace\(chr\(13\), bs\+"r"\)\.replace\(chr\(10\), bs\+"n"\)/);
});

test('Rendered Linux and macOS standard and QuickSupport installer scripts pass bash -n (and shellcheck when installed)', async () => {
  const scriptDir = fs.mkdtempSync(path.join(tmpRoot, 'rendered-inst-'));
  const hasShellcheck = spawnSync('which', ['shellcheck'], { stdio: 'ignore' }).status === 0;
  try {
    const cases: Array<{ name: string; opts: any }> = [
      {
        name: 'linux-standard.sh',
        opts: { os: 'linux', mode: 'standard', tenantId: 't-qs-test', vitrineServerUrl: 'https://rmm.example.test' }
      },
      {
        name: 'linux-quicksupport.sh',
        opts: {
          os: 'linux',
          mode: 'quicksupport',
          tenantId: 't-quicksupport',
          sessionCode: '321-654-987',
          vitrineServerUrl: 'https://rmm.example.test'
        }
      },
      {
        name: 'macos-standard.sh',
        opts: {
          os: 'macos',
          macFormat: 'sh',
          mode: 'standard',
          tenantId: 't-qs-test',
          vitrineServerUrl: 'https://rmm.example.test'
        }
      },
      {
        name: 'macos-quicksupport.sh',
        opts: {
          os: 'macos',
          macFormat: 'sh',
          mode: 'quicksupport',
          tenantId: 't-quicksupport',
          sessionCode: '321-654-987',
          vitrineServerUrl: 'https://rmm.example.test'
        }
      }
    ];
    for (const c of cases) {
      const rendered = await installerMod.installerGenerator.generateInstaller(c.opts);
      const outPath = path.join(scriptDir, c.name);
      fs.writeFileSync(outPath, String(rendered.content), 'utf8');
      execFileSync('bash', ['-n', outPath], { stdio: 'pipe' });
      if (hasShellcheck) {
        execFileSync('shellcheck', ['-S', 'warning', '-e', 'SC2034', outPath], { stdio: 'pipe' });
      }
    }
  } finally {
    fs.rmSync(scriptDir, { recursive: true, force: true });
  }
});
