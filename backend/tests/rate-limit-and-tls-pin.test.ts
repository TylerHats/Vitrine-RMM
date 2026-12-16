import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-rltls-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-rate-tls-32';
process.env.VITRINE_SETUP_CODE = 'TEST-SETUP-CODE-RLTLS';
process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
process.env.VITRINE_DISABLE_GIT_SELF_PULL = 'true';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let tlsPinMod: typeof import('../src/utils/tlsPin.js');
let installerMod: typeof import('../src/services/agent/installerGenerator.js');

let adminCookie = '';
let totpSecret = '';

function extractCookieValue(setCookieHeader: string | string[] | undefined, cookieName: string): string {
  const headers = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : [];
  for (const h of headers) {
    const firstPart = h.split(';')[0];
    const eq = firstPart.indexOf('=');
    if (eq > 0 && firstPart.slice(0, eq).trim() === cookieName) {
      return firstPart.slice(eq + 1).trim();
    }
  }
  return '';
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  tlsPinMod = await import('../src/utils/tlsPin.js');
  installerMod = await import('../src/services/agent/installerGenerator.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.initDatabase();

  app = Fastify();
  await registerApiRoutes(app);
  await app.ready();

  const setupRes = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: {
      setupCode: 'TEST-SETUP-CODE-RLTLS',
      username: 'rladmin',
      email: 'rladmin@example.test',
      password: 'Str0ng!RateLimitPass99'
    }
  });
  assert.equal(setupRes.statusCode, 200);
  const setupJson = setupRes.json() as { totpSecret: string };
  totpSecret = setupJson.totpSecret;
  adminCookie = `vitrine_session=${extractCookieValue(setupRes.headers['set-cookie'], 'vitrine_session')}`;

  const step = Math.floor(Date.now() / 1000 / 30);
  const mfaRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { code: vault.generateTotpForStep(totpSecret, step), totpOnly: true }
  });
  assert.equal(mfaRes.statusCode, 200);
});

test.after(async () => {
  await app?.close().catch(() => {});
  dbMod?.closeDatabase();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. Global rate limiter sets headers, enforces strict bucket 429, and isolates agent bucket', async () => {
  const prevStrict = process.env.VITRINE_RATE_LIMIT_MAX_STRICT;
  process.env.VITRINE_RATE_LIMIT_MAX_STRICT = '4';
  try {
    const healthRes = await app.inject({ method: 'GET', url: '/api/health' });
    assert.equal(healthRes.statusCode, 200);
    assert.ok(healthRes.headers['x-ratelimit-limit'], 'Expected x-ratelimit-limit header on API response');
    assert.ok(healthRes.headers['x-ratelimit-remaining'] !== undefined, 'Expected x-ratelimit-remaining header');

    let hit429 = false;
    for (let i = 0; i < 6; i++) {
      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/password-reset/request',
        headers: { 'x-vitrine-csrf': '1' },
        payload: { identifier: `nonexistent-${i}` }
      });
      if (res.statusCode === 429) {
        hit429 = true;
        const body = res.json() as { retryAfterSec?: number };
        assert.ok(typeof body.retryAfterSec === 'number' && body.retryAfterSec >= 1);
        break;
      }
    }
    assert.equal(hit429, true, 'Expected strict bucket to return 429 after burst');

    // Agent bucket uses agent token and higher limit, so health/agent check-in stays unaffected
    const agentRes = await app.inject({
      method: 'POST',
      url: '/api/agent/checkin',
      headers: { 'x-vitrine-agent-token': 'tok-isolated-bucket-001' },
      payload: { hostname: 'unknown-host', osType: 'linux' }
    });
    assert.notEqual(agentRes.statusCode, 429);
  } finally {
    if (prevStrict === undefined) delete process.env.VITRINE_RATE_LIMIT_MAX_STRICT;
    else process.env.VITRINE_RATE_LIMIT_MAX_STRICT = prevStrict;
  }
});

test('2. SPKI SHA-256 pin normalization and curl --pinnedpubkey formatting reject unsafe inputs', () => {
  const rawDigest = crypto.createHash('sha256').update('public-key-1').digest('base64');
  const backupDigest = crypto.createHash('sha256').update('public-key-2').digest('base64');

  assert.equal(tlsPinMod.normalizeSpkiSha256Pin(rawDigest), `sha256//${rawDigest}`);
  assert.equal(tlsPinMod.normalizeSpkiSha256Pin(`SHA256//${rawDigest}`), `sha256//${rawDigest}`);
  assert.equal(tlsPinMod.normalizeSpkiSha256Pin(`${rawDigest}'; rm -rf /`), null);
  assert.equal(tlsPinMod.normalizeSpkiSha256Pin('sha256//notvalidlen='), null);
  assert.equal(tlsPinMod.normalizeSpkiSha256Pin(''), null);

  assert.equal(
    tlsPinMod.buildCurlPinnedPubKeyValue(rawDigest, backupDigest),
    `sha256//${rawDigest};sha256//${backupDigest}`
  );
  assert.equal(tlsPinMod.buildCurlPinnedPubKeyValue(rawDigest, rawDigest), `sha256//${rawDigest}`);
  assert.equal(tlsPinMod.buildCurlPinnedPubKeyValue('invalid', backupDigest), '');
});

test('3. Settings validation & installer scripts enforce optional TLS certificate pinning cleanly', async () => {
  const pin1 = `sha256//${crypto.createHash('sha256').update('primary-cert-key').digest('base64')}`;
  const pin2 = `sha256//${crypto.createHash('sha256').update('backup-cert-key').digest('base64')}`;

  // Reject enabling pinning without a valid primary pin
  const badEnable = await app.inject({
    method: 'PUT',
    url: '/api/settings',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { tls_cert_pin_enabled: 1, tls_cert_pin_sha256: '' }
  });
  assert.equal(badEnable.statusCode, 400);

  // Reject invalid pin syntax
  const badSyntax = await app.inject({
    method: 'PUT',
    url: '/api/settings',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { tls_cert_pin_enabled: 1, tls_cert_pin_sha256: 'sha256//bad$(whoami)' }
  });
  assert.equal(badSyntax.statusCode, 400);

  // Enable valid primary + backup pin + self_signed mode
  const okSave = await app.inject({
    method: 'PUT',
    url: '/api/settings',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      tls_mode: 'self_signed',
      tls_cert_pin_enabled: 1,
      tls_cert_pin_sha256: pin1,
      tls_cert_pin_backup_sha256: pin2,
      custom_domain: 'https://rmm.lab.local'
    }
  });
  assert.equal(okSave.statusCode, 200);

  const settingsGet = await app.inject({
    method: 'GET',
    url: '/api/settings',
    headers: { cookie: adminCookie }
  });
  assert.equal(settingsGet.statusCode, 200);
  const settingsJson = settingsGet.json() as any;
  assert.equal(settingsJson.tls_cert_pin_enabled, true);
  assert.equal(settingsJson.tls_cert_pin_sha256, pin1);
  assert.equal(settingsJson.tls_cert_pin_backup_sha256, pin2);

  // Generate installer metadata & actual Linux + macOS scripts
  const genRes = await app.inject({
    method: 'POST',
    url: '/api/installers/generate',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      platform: 'linux',
      mode: 'permanent',
      tenant_id: 'default'
    }
  });
  assert.equal(genRes.statusCode, 200);
  const genBody = genRes.json() as any;
  assert.equal(genBody.tlsPinnedPubKey, `${pin1};${pin2}`);
  assert.equal(genBody.tlsAllowSelfSigned, true);
  assert.ok(genBody.token);

  const linuxPkg = await installerMod.installerGenerator.generateInstaller({
    os: 'linux',
    tenantId: 'default',
    tokenId: genBody.token,
    mode: 'permanent',
    vitrineServerUrl: 'https://rmm.lab.local'
  });
  const linuxScript = linuxPkg.content.toString('utf8');
  assert.ok(linuxScript.includes(`TLS_PINNED_PUBKEY='${pin1};${pin2}'`));
  assert.ok(linuxScript.includes('--pinnedpubkey "$TLS_PINNED_PUBKEY"'));
  assert.ok(linuxScript.includes('[ -z "$TLS_PINNED_PUBKEY" ]'));

  const macPkg = await installerMod.installerGenerator.generateInstaller({
    os: 'darwin',
    tenantId: 'default',
    tokenId: genBody.token,
    mode: 'quicksupport',
    sessionCode: '123-456-789',
    vitrineServerUrl: 'https://rmm.lab.local'
  });
  const macScript = macPkg.content.toString('utf8');
  assert.ok(macScript.includes(`TLS_PINNED_PUBKEY='${pin1};${pin2}'`));
  assert.ok(macScript.includes('vitrine_curl()'));
  assert.ok(macScript.includes('--pinnedpubkey "$TLS_PINNED_PUBKEY"'));

  // Syntax-check generated shell scripts with bash -n
  const linuxShPath = path.join(tmpRoot, 'test-linux.sh');
  const macShPath = path.join(tmpRoot, 'test-mac.sh');
  fs.writeFileSync(linuxShPath, linuxScript);
  fs.writeFileSync(macShPath, macScript);
  execFileSync('bash', ['-n', linuxShPath]);
  execFileSync('bash', ['-n', macShPath]);

  // Verify extractServerSpkiPin against an ephemeral local TLS listener using a generated self-signed cert
  const keyPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spkiB64 = crypto
    .createHash('sha256')
    .update(keyPair.publicKey.export({ type: 'spki', format: 'der' }))
    .digest('base64');
  // Quick openssl self-signed cert in tmpRoot to test real TLS handshake SPKI extraction
  const keyFile = path.join(tmpRoot, 'srv.key');
  const certFile = path.join(tmpRoot, 'srv.crt');
  fs.writeFileSync(keyFile, keyPair.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  execFileSync('openssl', [
    'req',
    '-new',
    '-x509',
    '-key',
    keyFile,
    '-out',
    certFile,
    '-days',
    '1',
    '-subj',
    '/CN=127.0.0.1'
  ]);
  const srv = tls.createServer({
    key: fs.readFileSync(keyFile),
    cert: fs.readFileSync(certFile)
  });
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  try {
    const addr = srv.address() as { port: number };
    const extracted = await tlsPinMod.extractServerSpkiPin(`https://127.0.0.1:${addr.port}`);
    assert.equal(extracted.pin, `sha256//${spkiB64}`);
    assert.equal(extracted.authorized, false);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});
