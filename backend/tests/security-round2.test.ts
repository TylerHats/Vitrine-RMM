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
    actorUsername: 'test-admin'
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

test('shouldUseSecureCookie and clearSessionCookie honor comma-separated x-forwarded-proto under trusted proxy', async () => {
  const authMod = await import('../src/services/auth/index.js');
  const prevTrust = process.env.VITRINE_TRUST_PROXY;
  const prevForce = process.env.FORCE_SECURE_COOKIE;
  try {
    process.env.VITRINE_TRUST_PROXY = 'true';
    delete process.env.FORCE_SECURE_COOKIE;
    const proxiedHttpsReq = {
      protocol: 'http',
      headers: { 'x-forwarded-proto': 'https, http' }
    } as any;
    assert.equal(authMod.shouldUseSecureCookie(proxiedHttpsReq), true);

    const setCookies: string[] = [];
    const mockReply = {
      getHeader: () => setCookies,
      header: (_k: string, v: string | string[]) => {
        if (Array.isArray(v)) setCookies.splice(0, setCookies.length, ...v);
        else {
          setCookies.length = 0;
          setCookies.push(v);
        }
      }
    } as any;
    authMod.clearSessionCookie(mockReply, proxiedHttpsReq);
    assert.equal(setCookies.length, 1);
    assert.match(setCookies[0], /;\s*Secure\b/);

    process.env.VITRINE_TRUST_PROXY = 'false';
    assert.equal(authMod.shouldUseSecureCookie(proxiedHttpsReq), false);
  } finally {
    if (prevTrust === undefined) delete process.env.VITRINE_TRUST_PROXY;
    else process.env.VITRINE_TRUST_PROXY = prevTrust;
    if (prevForce === undefined) delete process.env.FORCE_SECURE_COOKIE;
    else process.env.FORCE_SECURE_COOKIE = prevForce;
  }
});

test('ITFlow maps On Hold statuses cleanly and /api/itflow/sync-tickets allows psa:manage technician', async () => {
  const itflowMod = await import('../src/services/itflow/index.js');
  assert.equal(itflowMod.mapStatusToItflowCode('On Hold'), 3);
  assert.equal(itflowMod.mapStatusToItflowCode('Hold'), 3);
  assert.equal(itflowMod.mapStatusToItflowCode('Pending'), 3);
  assert.equal(itflowMod.mapStatusToItflowCode('In Progress'), 2);
  assert.equal(itflowMod.mapStatusToItflowCode('Resolved'), 4);
  assert.equal(itflowMod.mapStatusToItflowCode('Closed'), 5);

  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const vault = await import('../src/services/vault/index.js');
  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  const prevLoop = process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
  const prevDisablePull = process.env.VITRINE_DISABLE_GIT_SELF_PULL;
  try {
    process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
    process.env.VITRINE_DISABLE_GIT_SELF_PULL = 'true';
    await registerApiRoutes(app);
    await app.ready();

    // Ensure a technician with psa:manage custom role exists and ITFlow module + config exist
    const pwHash = await vault.hashPasswordScryptAsync('Str0ng!TechSync9');
    const totp = vault.generateRandomBase32(20);
    dbMod.db.prepare(
      `INSERT OR REPLACE INTO custom_roles (id, name, description, base_tier, permissions_json, allowed_tenant_ids_json, is_system)
       VALUES ('cr-sec2-psa', 'PSA Sync Tech', 'PSA management test role', 'technician', ?, '["*"]', 0)`
    ).run(JSON.stringify(['psa:manage', 'devices:read']));
    dbMod.db.prepare(
      `INSERT OR REPLACE INTO users (id, username, email, role, custom_role_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at)
       VALUES ('u-sec2-tech', 'sec2_psa_tech', 'sec2tech@example.test', 'technician', 'cr-sec2-psa', ?, ?, 1, CURRENT_TIMESTAMP)`
    ).run(pwHash, vault.encryptVaultSecret(totp));

    const mods = JSON.parse(
      ((dbMod.db.prepare('SELECT enabled_modules_json FROM settings WHERE id = 1').get() as any)?.enabled_modules_json) || '{}'
    );
    mods.itflow = true;
    dbMod.db.prepare('UPDATE settings SET enabled_modules_json = ? WHERE id = 1').run(JSON.stringify(mods));

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      payload: { username: 'sec2_psa_tech', password: 'Str0ng!TechSync9' }
    });
    assert.equal(loginRes.statusCode, 200);
    const loginBody = loginRes.json() as any;
    let tok = '';
    for (const sc of [loginRes.headers['set-cookie']].flat().filter(Boolean) as string[]) {
      if (sc.startsWith('vitrine_session=')) tok = sc.slice('vitrine_session='.length).split(';')[0];
    }
    let cookie = tok ? `vitrine_session=${tok}` : '';
    if (loginBody.mfaRequired && loginBody.mfaChallengeToken) {
      const mfaRes = await app.inject({
        method: 'POST',
        url: '/api/auth/login/verify-mfa',
        headers: cookie ? { cookie } : {},
        payload: { mfaChallengeToken: loginBody.mfaChallengeToken, code: vault.generateTotpForStep(totp, Math.floor(Date.now() / 1000 / 30)) }
      });
      assert.equal(mfaRes.statusCode, 200);
      for (const sc of [mfaRes.headers['set-cookie']].flat().filter(Boolean) as string[]) {
        if (sc.startsWith('vitrine_session=')) tok = sc.slice('vitrine_session='.length).split(';')[0];
      }
      if (tok) cookie = `vitrine_session=${tok}`;
    }

    const syncRes = await app.inject({
      method: 'POST',
      url: '/api/itflow/sync-tickets',
      headers: { cookie, 'x-vitrine-csrf': '1' },
      payload: {}
    });
    // Authorized by RBAC/middleware (returns 500 ITFlow not configured / sync failed, NOT 403 super-admin rejected)
    assert.notEqual(syncRes.statusCode, 403);
    assert.notEqual(syncRes.statusCode, 401);
  } finally {
    if (prevLoop === undefined) delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    else process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = prevLoop;
    if (prevDisablePull === undefined) delete process.env.VITRINE_DISABLE_GIT_SELF_PULL;
    else process.env.VITRINE_DISABLE_GIT_SELF_PULL = prevDisablePull;
    await app.close();
  }
});

test('QuickSupport /api/agent/binary allows matching OS native runtime only and blocks cross-OS/Windows components', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  try {
    await registerApiRoutes(app);
    await app.ready();

    dbMod.db.prepare(
      `INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state, is_system_sandbox)
       VALUES ('t-quicksupport', 'QuickSupport Sandbox', 'quicksupport', 'qs@example.test', 'active', 1)`
    ).run();

    const insertQs = (id: string, code: string, platform: string) =>
      dbMod.db
        .prepare(
          `INSERT OR REPLACE INTO quicksupport_sessions (id, session_code, client_name, tenant_id, status, privilege_level, platform, expires_at)
           VALUES (?, ?, 'QS Client', 't-quicksupport', 'waiting', 'standard_user', ?, datetime('now', '+2 hours'))`
        )
        .run(id, code, platform);

    insertQs('qs-lin-1', '111-222-333', 'linux');
    insertQs('qs-mac-1', '444-555-666', 'macos');
    insertQs('qs-win-1', '777-888-999', 'windows');

    // Linux QS session: posix-desktop and quicksupport pass auth; companion/tray/macos/macos-helper/posix-headless -> 403
    const linOk = await app.inject({ method: 'GET', url: '/api/agent/binary?component=posix-desktop', headers: { 'x-vitrine-enrollment-token': '111-222-333' } });
    assert.notEqual(linOk.statusCode, 401);
    assert.notEqual(linOk.statusCode, 403);
    for (const blocked of ['companion', 'tray', 'macos', 'macos-helper', 'posix-headless']) {
      const res = await app.inject({ method: 'GET', url: `/api/agent/binary?component=${blocked}`, headers: { 'x-vitrine-enrollment-token': '111-222-333' } });
      assert.equal(res.statusCode, 403, `linux QS must block component=${blocked}`);
    }

    // macOS QS session: macos, macos-helper, and quicksupport pass auth; companion/tray/posix-desktop/posix-headless -> 403
    for (const allowed of ['macos', 'macos-helper', 'quicksupport']) {
      const res = await app.inject({ method: 'GET', url: `/api/agent/binary?component=${allowed}`, headers: { 'x-vitrine-enrollment-token': '444-555-666' } });
      assert.notEqual(res.statusCode, 401, `macos QS should not 401 for ${allowed}`);
      assert.notEqual(res.statusCode, 403, `macos QS should not 403 for ${allowed}`);
    }
    for (const blocked of ['companion', 'tray', 'posix-desktop', 'posix-headless']) {
      const res = await app.inject({ method: 'GET', url: `/api/agent/binary?component=${blocked}`, headers: { 'x-vitrine-enrollment-token': '444-555-666' } });
      assert.equal(res.statusCode, 403, `macos QS must block component=${blocked}`);
    }

    // Windows QS session: strictly quicksupport only
    for (const blocked of ['companion', 'tray', 'posix-desktop', 'posix-headless', 'macos', 'macos-helper']) {
      const res = await app.inject({ method: 'GET', url: `/api/agent/binary?component=${blocked}`, headers: { 'x-vitrine-enrollment-token': '777-888-999' } });
      assert.equal(res.statusCode, 403, `windows QS must block component=${blocked}`);
    }
  } finally {
    await app.close();
  }
});

test('CodeSigningService.testConnection honors unsaved overrides without persisting', async () => {
  const http = await import('node:http');
  const { CodeSigningService } = await import('../src/services/signing/index.js');
  let capturedAuth = '';
  const mockSrv = http.createServer((req, res) => {
    capturedAuth = String(req.headers.authorization || '');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', certificate: 'CN=TestSigner' }));
  });
  await new Promise<void>((resolve) => mockSrv.listen(0, '127.0.0.1', () => resolve()));
  const addr = mockSrv.address() as { port: number };
  const prevLoop = process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
  try {
    process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
    const svc = new CodeSigningService();
    const probe = await svc.testConnection({
      url: `http://127.0.0.1:${addr.port}/health`,
      apiKey: 'unsaved-secret-tok',
      authMode: 'bearer'
    });
    assert.equal(probe.reachable, true);
    assert.equal(probe.authenticated, true);
    assert.equal(capturedAuth, 'Bearer unsaved-secret-tok');
    assert.equal((svc as any).getSigningConfig().endpoint, '');
  } finally {
    if (prevLoop === undefined) delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    else process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = prevLoop;
    await new Promise<void>((resolve) => mockSrv.close(() => resolve()));
  }
});

test('mediaHub.forwardViewerMessage blocks media_stop, set_quality, and select_monitor for view-only and guest viewers', async () => {
  const { mediaHub } = await import('../src/services/media/mediaHub.js');
  const sentToAgent: any[] = [];
  mediaHub.registerCommandSender((_devId, payload) => {
    sentToAgent.push(payload);
    return true;
  });
  const sid = 'sess-sec2-viewer-gate';
  mediaHub.createMediaSession({
    sessionId: sid,
    deviceId: 'dev-sec2-gate',
    mode: 'interactive',
    technician: 'tech_a',
    ownerUserId: 'usr-tech-a',
    recordingEnabled: false
  });
  sentToAgent.length = 0; // ignore initial media_start dispatch
  try {
    assert.equal(mediaHub.forwardViewerMessage(sid, JSON.stringify({ type: 'set_quality', fps: 24 }), { viewOnly: true, isGuest: false, isGhostPermitted: false }), false);
    assert.equal(mediaHub.forwardViewerMessage(sid, JSON.stringify({ type: 'select_monitor', monitorIndex: 1 }), { viewOnly: true, isGuest: false, isGhostPermitted: false }), false);
    assert.equal(mediaHub.forwardViewerMessage(sid, JSON.stringify({ type: 'media_stop' }), { viewOnly: true, isGuest: false, isGhostPermitted: false }), false);
    assert.equal(mediaHub.forwardViewerMessage(sid, JSON.stringify({ type: 'set_quality', fps: 24 }), { viewOnly: false, isGuest: true, isGhostPermitted: false }), false);
    assert.equal(mediaHub.forwardViewerMessage(sid, JSON.stringify({ type: 'select_monitor', monitorIndex: 0 }), { viewOnly: false, isGuest: true, isGhostPermitted: false }), false);
    assert.equal(mediaHub.forwardViewerMessage(sid, JSON.stringify({ type: 'media_stop' }), { viewOnly: false, isGuest: true, isGhostPermitted: false }), false);
    assert.equal(sentToAgent.length, 0);

    // Owner technician CAN change quality
    assert.equal(mediaHub.forwardViewerMessage(sid, JSON.stringify({ type: 'set_quality', fps: 12 }), { viewOnly: false, isGuest: false, isGhostPermitted: true }), true);
    assert.equal(sentToAgent.length, 1);
  } finally {
    await mediaHub.closeMediaSession(sid, 'test cleanup');
  }
});

test('Rendered Linux & macOS standard installers escrow LAPS after /api/agent/enroll and handle 409 without clobbering', async () => {
  const linStd = await installerMod.installerGenerator.generateInstaller({
    os: 'linux',
    mode: 'standard',
    tenantId: 't-qs-test',
    lapsAutoCreate: 1,
    lapsAccountName: 'acmeadm',
    vitrineServerUrl: 'https://rmm.example.test'
  } as any);
  const linText = String(linStd.content);
  const linEnrollIdx = linText.indexOf('/api/agent/enroll');
  const linLapsIdx = linText.indexOf('/api/agent/laps-escrow');
  const linChpasswdIdx = linText.indexOf('chpasswd');
  assert.ok(linEnrollIdx > 0 && linLapsIdx > linEnrollIdx, 'Linux LAPS escrow must happen after /api/agent/enroll');
  assert.ok(linChpasswdIdx > linLapsIdx, 'Linux chpasswd must happen only after HTTP 2xx from /api/agent/laps-escrow');
  assert.match(linText, /409\)/);

  const macStd = await installerMod.installerGenerator.generateInstaller({
    os: 'macos',
    macFormat: 'sh',
    mode: 'standard',
    tenantId: 't-qs-test',
    lapsAutoCreate: 1,
    lapsAccountName: 'acmeadm',
    vitrineServerUrl: 'https://rmm.example.test'
  } as any);
  const macText = String(macStd.content);
  const macEnrollIdx = macText.indexOf('/api/agent/enroll');
  const macLapsIdx = macText.indexOf('/api/agent/laps-escrow');
  assert.ok(macEnrollIdx > 0 && macLapsIdx > macEnrollIdx, 'macOS LAPS escrow must happen after /api/agent/enroll');
  assert.doesNotMatch(macText, /sysadminctl[^\n]*-password/);
  assert.match(macText, /component=macos-helper/);
  assert.match(macText, /409\)/);
});

test('ITFlow maps Open=2/New=1, treats "No resource" as empty list, and closes ticket after posting reply', async () => {
  const http = await import('node:http');
  const itflowMod = await import('../src/services/itflow/index.js');
  assert.equal(itflowMod.mapStatusToItflowCode('New'), 1);
  assert.equal(itflowMod.mapStatusToItflowCode('Open'), 2);

  const calls: Array<{ url: string; body: any }> = [];
  const mockItflow = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      let parsed: any = null;
      try { parsed = raw ? JSON.parse(raw) : null; } catch {}
      calls.push({ url: req.url || '', body: parsed });

      res.writeHead(200, { 'Content-Type': 'application/json' });
      if ((req.url || '').includes('/clients/read.php')) {
        res.end(JSON.stringify({
          success: 'False',
          message: 'No resource (for this client and company) with the specified parameter(s).'
        }));
        return;
      }
      if ((req.url || '').includes('/ticket_replies/create.php')) {
        res.end(JSON.stringify({ success: 'True', insert_id: 77 }));
        return;
      }
      if ((req.url || '').includes('/tickets/close.php')) {
        res.end(JSON.stringify({ success: 'True', count: 1 }));
        return;
      }
      res.end(JSON.stringify({ success: 'True' }));
    });
  });

  await new Promise<void>((resolve) => mockItflow.listen(0, '127.0.0.1', () => resolve()));
  const port = (mockItflow.address() as { port: number }).port;
  const prevLoop = process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
  const prevSettings = dbMod.db
    .prepare('SELECT itflow_url, itflow_api_key, itflow_enabled, itflow_config_json FROM settings WHERE id = 1')
    .get() as any;

  try {
    process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
    const probe = await itflowMod.testItflowConnection({
      url: `http://127.0.0.1:${port}`,
      apiKey: 'mock-itflow-key-1234',
      allowSelfSigned: true
    });
    assert.equal(probe.ok, true);
    assert.equal(probe.clientCount, 0);

    dbMod.db.prepare(
      `UPDATE settings SET itflow_url = ?, itflow_api_key = ?, itflow_enabled = 1 WHERE id = 1`
    ).run(`http://127.0.0.1:${port}`, 'mock-itflow-key-1234');
    dbMod.db.prepare(
      `INSERT OR REPLACE INTO psa_tickets (id, ticket_number, title, client_name, status, priority, external_provider, external_ticket_id, external_client_id)
       VALUES ('tkt-close-order', 'TKT-9991', 'Close Order Test', 'Mock Co', 'Open', 'Medium', 'itflow', '42', 9)`
    ).run();

    calls.length = 0;
    const noteRes = await itflowMod.addItflowTicketNote({
      localTicketId: 'tkt-close-order',
      author: 'tester',
      body: 'Final close comment',
      status: 'Closed'
    });
    assert.equal(noteRes.syncedExternal, true);
    assert.equal(noteRes.externalReplyId, '77');
    assert.equal(calls.length, 2);
    assert.ok(calls[0].url.includes('/ticket_replies/create.php'));
    assert.equal(calls[0].body.ticket_status, undefined);
    assert.ok(calls[1].url.includes('/tickets/close.php'));
    assert.equal(calls[1].body.ticket_id, 42);

    // Numeric ITFlow status 2 maps back to 'Open' (roundtrips cleanly with Open->2)
    assert.equal(itflowMod.mapItflowStatusToVitrine(2), 'Open');
    assert.equal(itflowMod.mapItflowStatusToVitrine('In Progress'), 'In Progress');

    // deferClose keeps ticket open during tickets/update.php so subsequent note succeeds; non-deferred closes via close.php
    calls.length = 0;
    await itflowMod.updateItflowTicket('tkt-close-order', { status: 'Closed', deferClose: true });
    assert.equal(calls.length, 1);
    assert.ok(calls[0].url.includes('/tickets/update.php'));
    assert.notEqual(calls[0].body.ticket_status, 5);

    calls.length = 0;
    await itflowMod.updateItflowTicket('tkt-close-order', { status: 'Closed' });
    assert.equal(calls.length, 2);
    assert.ok(calls[0].url.includes('/tickets/update.php'));
    assert.ok(calls[1].url.includes('/tickets/close.php'));
  } finally {
    dbMod.db.prepare('DELETE FROM psa_ticket_notes WHERE ticket_id = ?').run('tkt-close-order');
    dbMod.db.prepare('DELETE FROM psa_tickets WHERE id = ?').run('tkt-close-order');
    dbMod.db.prepare(
      `UPDATE settings SET itflow_url = ?, itflow_api_key = ?, itflow_enabled = ?, itflow_config_json = ? WHERE id = 1`
    ).run(
      prevSettings?.itflow_url ?? '',
      prevSettings?.itflow_api_key ?? '',
      prevSettings?.itflow_enabled ?? 0,
      prevSettings?.itflow_config_json ?? '{}'
    );
    if (prevLoop === undefined) delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    else process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = prevLoop;
    await new Promise<void>((resolve) => mockItflow.close(() => resolve()));
  }
});

test('Windows download and QuickSupport binary endpoints include X-Vitrine-Code-Signed header', async () => {
  const Fastify = (await import('fastify')).default;
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  try {
    await registerApiRoutes(app);
    await app.ready();

    dbMod.db.prepare(
      `INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state, is_system_sandbox)
       VALUES ('t-quicksupport', 'QuickSupport Sandbox', 'quicksupport', 'qs@example.test', 'active', 1)`
    ).run();
    dbMod.db.prepare(
      `INSERT OR REPLACE INTO quicksupport_sessions (id, session_code, client_name, tenant_id, status, privilege_level, platform, expires_at)
       VALUES ('qs-hdr-win', '555-666-777', 'QS Header Client', 't-quicksupport', 'waiting', 'standard_user', 'windows', datetime('now', '+2 hours'))`
    ).run();

    const dlRes = await app.inject({
      method: 'GET',
      url: '/api/agent/download?token=555-666-777&os=windows'
    });
    assert.equal(dlRes.statusCode, 200);
    assert.ok(
      dlRes.headers['x-vitrine-code-signed'] === 'true' || dlRes.headers['x-vitrine-code-signed'] === 'false',
      'Windows /api/agent/download must return X-Vitrine-Code-Signed header'
    );

    const binRes = await app.inject({
      method: 'GET',
      url: '/api/agent/binary?component=quicksupport&os=windows',
      headers: { 'x-vitrine-enrollment-token': '555-666-777' }
    });
    assert.equal(binRes.statusCode, 200);
    assert.ok(
      binRes.headers['x-vitrine-code-signed'] === 'true' || binRes.headers['x-vitrine-code-signed'] === 'false',
      'Windows ?component=quicksupport must return X-Vitrine-Code-Signed header'
    );
  } finally {
    await app.close();
  }
});

test('CodeSigningService.wrapPowerShellExecutionIfSigningEnabled verifies Authenticode signature, uses -NonInteractive RemoteSigned, and exits with $__vExit', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const { CodeSigningService } = await import('../src/services/signing/index.js');
  const prevSettings = dbMod.db
    .prepare('SELECT code_signing_enabled, code_signing_sign_scripts, code_signing_url, code_signing_strict_verify FROM settings WHERE id = 1')
    .get() as any;

  const svc = new CodeSigningService();
  const signedTmp = path.join(os.tmpdir(), `vitrine-ps-mock-${Date.now()}.ps1`);
  fs.writeFileSync(signedTmp, "Write-Output 'SIGNED_MOCK'\n", 'utf8');
  (svc as any).signFile = async () => ({ success: true, signedFilePath: signedTmp, durationMs: 1 });

  try {
    dbMod.db.prepare(
      `UPDATE settings SET code_signing_enabled = 1, code_signing_sign_scripts = 1, code_signing_url = 'http://127.0.0.1:9999/sign', code_signing_strict_verify = 1 WHERE id = 1`
    ).run();
    const res = await svc.wrapPowerShellExecutionIfSigningEnabled("Write-Output 'hi'", true);
    assert.equal(res.signed, true);
    assert.match(res.command, /Get-AuthenticodeSignature\s+-FilePath\s+\$tmp/);
    assert.match(res.command, /\$__vSig\.Status\s+-ne\s+'Valid'/);
    assert.match(res.command, /powershell\.exe\s+-NoProfile\s+-NonInteractive\s+-ExecutionPolicy\s+RemoteSigned/);
    assert.match(res.command, /;\s*exit\s+\$__vExit$/);
    assert.doesNotMatch(res.command, /\$global:LASTEXITCODE\s*=\s*\$__vExit/);
  } finally {
    if (fs.existsSync(signedTmp)) fs.unlinkSync(signedTmp);
    dbMod.db.prepare(
      `UPDATE settings SET code_signing_enabled = ?, code_signing_sign_scripts = ?, code_signing_url = ?, code_signing_strict_verify = ? WHERE id = 1`
    ).run(
      prevSettings?.code_signing_enabled ?? 0,
      prevSettings?.code_signing_sign_scripts ?? 1,
      prevSettings?.code_signing_url ?? '',
      prevSettings?.code_signing_strict_verify ?? 1
    );
  }
});

test('Policy child un-override clears banner/tray/static-LAPS and ignores masked laps_static_password', async () => {
  const Fastify = (await import('fastify')).default;
  const crypto = await import('node:crypto');
  const vault = await import('../src/services/vault/index.js');
  const authMod = await import('../src/services/auth/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    dbMod.db
      .prepare("INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-pol-ov', 'Policy Unoverride Co', 'pol-ov', 'p@example.test', 'active')")
      .run();
    const adminPass = await vault.hashPasswordScryptAsync('Adm!nPol2026#Test');
    const adminTotp = vault.encryptVaultSecret(vault.generateRandomBase32(20));
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO users (
          id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
        ) VALUES ('u-pol-adm', 'pol.adm', 'pol.adm@example.test', 'msp_super_admin', NULL, ?, ?, 1, CURRENT_TIMESTAMP)`
      )
      .run(adminPass, adminTotp);
    const sess = authMod.createUserSession('u-pol-adm', '127.0.0.1', 'test', { mfaVerified: true });

    const polId = `pol-ov-${crypto.randomBytes(4).toString('hex')}`;
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO policies (
          id, name, tier, target_id, overrides_json, laps_static_password, banner_config_json, tray_menu_items_json
        ) VALUES (?, 'Child Unoverride Test', 'client', 't-pol-ov', ?, ?, ?, ?)`
      )
      .run(
        polId,
        JSON.stringify(['banner_config_json', 'tray_menu_items_json', 'laps_static_password']),
        vault.encryptVaultSecret('InitialStatic!99'),
        JSON.stringify({ title: 'Custom Banner' }),
        JSON.stringify([{ id: 'custom', type: 'status', label: 'Custom Status', enabled: true }])
      );

    // 1. Saving with masked '••••••••' must not clobber secret or add overrides unexpectedly when keeping overrides
    const keepRes = await app.inject({
      method: 'PUT',
      url: `/api/policies/${polId}`,
      headers: { cookie: `vitrine_session=${sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: {
        name: 'Child Unoverride Test',
        overrides: ['banner_config_json'],
        laps_static_password: '••••••••'
      }
    });
    assert.equal(keepRes.statusCode, 200);
    const keepBody = keepRes.json();
    assert.deepEqual(keepBody.policy.overrides, ['banner_config_json']);

    // Verify encrypted static password wasn't replaced with asterisks
    const rawPassRow = dbMod.db
      .prepare('SELECT laps_static_password FROM policies WHERE id = ?')
      .get(polId) as { laps_static_password: string };
    assert.equal(vault.decryptVaultSecret(rawPassRow.laps_static_password), 'InitialStatic!99');

    // 2. Passing empty overrides clears banner_config_json override back to inherited cleanly
    const clearRes = await app.inject({
      method: 'PUT',
      url: `/api/policies/${polId}`,
      headers: { cookie: `vitrine_session=${sess.rawToken}`, 'x-vitrine-csrf': '1' },
      payload: {
        name: 'Child Unoverride Test',
        overrides: []
      }
    });
    assert.equal(clearRes.statusCode, 200);
    assert.deepEqual(clearRes.json().policy.overrides, []);
  } finally {
    await app.close();
  }
});

test('mediaHub serializes stopRecording and startRecording transitions without losing videoPath', async () => {
  const { mediaHub } = await import('../src/services/media/mediaHub.js');
  const sid = `ms-race-${Date.now()}`;
  const fakeViewer: any = { readyState: 1, send: () => {}, close: () => {} };
  const fakeSess: any = {
    sessionId: sid,
    deviceId: 'dev-race',
    tenantId: null,
    mode: 'interactive',
    ownerUserId: 'u-1',
    createdBy: 'tester',
    stealthForTechs: false,
    recordingEnabled: true,
    recordingPaused: false,
    recordingSaved: false,
    recordingId: 'rec-1',
    recordingStartedAt: Date.now() - 1000,
    videoPath: '/tmp/nonexistent-race-1.webm',
    ffmpegProc: { pid: 999999, killed: false, stdin: { destroyed: true, end: () => {} }, kill: () => {}, once: (_ev: string, cb: () => void) => setTimeout(cb, 30) },
    framesWritten: 0,
    viewerRecordingIds: new Set(['u-1']),
    viewers: new Set([fakeViewer]),
    closing: false,
    lastActivityMs: Date.now(),
    lastFps: 10,
    recordingTransitionChain: Promise.resolve()
  };

  const sessionsMap = (mediaHub as any).sessions as Map<string, any>;
  sessionsMap.set(sid, fakeSess);
  const origFinalize = (mediaHub as any).finalizeAndSaveRecording;
  let finalizedCount = 0;
  (mediaHub as any).finalizeAndSaveRecording = async (_sess: any) => {
    await new Promise((r) => setTimeout(r, 35));
    finalizedCount += 1;
    return { saved: true, recordingId: _sess.recordingId || `rec-${finalizedCount}` };
  };

  try {
    const pStop1 = mediaHub.stopRecording(sid);
    const pStart2 = mediaHub.startRecording(sid, 'tester2');
    const pStop2 = mediaHub.stopRecording(sid);
    const [r1, rStart, r2] = await Promise.all([pStop1, pStart2, pStop2]);
    assert.equal(r1.success, true);
    assert.equal(rStart.success, true);
    assert.equal(r2.success, true);
    assert.equal(finalizedCount, 2, 'Queued stopRecording after queued startRecording must finalize recording #2');
    assert.equal(fakeSess.recordingEnabled, false);
    assert.equal(fakeSess.videoPath, null);
  } finally {
    (mediaHub as any).finalizeAndSaveRecording = origFinalize;
    sessionsMap.delete(sid);
  }
});

test('Rendered Linux & macOS installers keep LAPS escrow token and JSON payload out of process argv', async () => {
  for (const opts of [
    { os: 'linux', mode: 'standard', tenantId: 't-qs-test', lapsAutoCreate: 1, lapsAccountName: 'acmeadm', vitrineServerUrl: 'https://rmm.example.test' },
    { os: 'macos', macFormat: 'sh', mode: 'standard', tenantId: 't-qs-test', lapsAutoCreate: 1, lapsAccountName: 'acmeadm', vitrineServerUrl: 'https://rmm.example.test' }
  ]) {
    const rendered = await installerMod.installerGenerator.generateInstaller(opts as any);
    const txt = String(rendered.content);
    assert.doesNotMatch(txt, /curl\s+[^\n]*-d\s+"\$ESCROW_JSON"/);
    assert.doesNotMatch(txt, /curl\s+[^\n]*-H\s+"x-vitrine-agent-token:\s*\$LAPS_AG_TOK"/);
    assert.doesNotMatch(txt, /wget\s+[^\n]*--post-data="\$ESCROW_JSON"/);
    assert.doesNotMatch(txt, /python3\s+-\s+"[^"]*"\s+"\$LAPS_AG_TOK"\s+"\$ESCROW_JSON"/);
    assert.match(txt, /CURL_CFG=/);
    assert.match(txt, /--data-binary @-/);
  }
});
