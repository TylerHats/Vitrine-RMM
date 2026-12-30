import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-oidc-disc-'));
process.env.DATA_DIR = path.join(tmpRoot, 'data');
process.env.BRANDING_DIR = path.join(tmpRoot, 'branding');
fs.mkdirSync(process.env.DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.BRANDING_DIR, { recursive: true });
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-oidc-disc-32bytes';
process.env.ALLOW_LOCAL_OIDC = 'true';
process.env.NODE_ENV = 'test';

let dbMod: typeof import('../src/db/index.js');
let oidc: typeof import('../src/services/auth/oidc.js');
let vault: typeof import('../src/services/vault/index.js');
let server: http.Server;
let baseUrl = '';
let authorizeHandler: (req: http.IncomingMessage, res: http.ServerResponse) => void = (_req, res) => {
  res.writeHead(302, { Location: '/if/flow/default-authentication-flow/' });
  res.end();
};

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  oidc = await import('../src/services/auth/oidc.js');
  vault = await import('../src/services/vault/index.js');

  server = http.createServer((req, res) => {
    const reqPath = (req.url || '/').split('?')[0];
    if (reqPath === '/application/o/vitrine/.well-known/openid-configuration') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          issuer: `${baseUrl}/application/o/vitrine/`,
          authorization_endpoint: `${baseUrl}/authorize`,
          token_endpoint: `${baseUrl}/token`,
          userinfo_endpoint: `${baseUrl}/userinfo`,
          jwks_uri: `${baseUrl}/jwks`
        })
      );
      return;
    }
    if (reqPath === '/authorize') {
      authorizeHandler(req, res);
      return;
    }
    if (reqPath === '/redirect-test') {
      res.writeHead(302, { Location: `${baseUrl}/redirect-target` });
      res.end();
      return;
    }
    if (reqPath === '/redirect-target') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as { port: number };
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

test.after(async () => {
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
  });
  try {
    dbMod.db.close();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('testOidcDiscoveryConfig reports verified when IdP redirects cleanly to login flow', async () => {
  authorizeHandler = (_req, res) => {
    res.writeHead(302, { Location: '/if/flow/default-authentication-flow/' });
    res.end();
  };
  const result = await oidc.testOidcDiscoveryConfig({
    issuerUrl: `${baseUrl}/application/o/vitrine/`,
    clientId: 'valid-client-id',
    redirectUri: 'https://vitrine.example.com/api/auth/oidc/callback'
  });
  assert.equal(result.success, true);
  assert.equal(result.reachable, true);
  assert.equal(result.clientIdValid, true);
  assert.equal(result.redirectUriValid, true);
  assert.equal(result.clientCheckStatus, 'verified');
  assert.equal(result.expectedRedirectUri, 'https://vitrine.example.com/api/auth/oidc/callback');
});

test('testOidcDiscoveryConfig detects Authentik 400 Client ID Error', async () => {
  authorizeHandler = (_req, res) => {
    res.writeHead(400, { 'Content-Type': 'text/html' });
    res.end('<h1>Client ID Error</h1><p>The client identifier (client_id) is missing or invalid.</p>');
  };
  const result = await oidc.testOidcDiscoveryConfig({
    issuerUrl: `${baseUrl}/application/o/vitrine/`,
    clientId: 'bad-client-id',
    redirectUri: 'https://vitrine.example.com/api/auth/oidc/callback'
  });
  assert.equal(result.success, false);
  assert.equal(result.reachable, true);
  assert.equal(result.clientIdValid, false);
  assert.equal(result.clientCheckStatus, 'invalid_client_id');
  assert.match(result.error || '', /bad-client-id/);
});

test('testOidcDiscoveryConfig detects Authentik 400 Redirect URI Error', async () => {
  authorizeHandler = (_req, res) => {
    res.writeHead(400, { 'Content-Type': 'text/html' });
    res.end('<h1>Redirect URI Error</h1><p>The request fails due to a missing, invalid, or mismatching redirection URI (redirect_uri).</p>');
  };
  const result = await oidc.testOidcDiscoveryConfig({
    issuerUrl: `${baseUrl}/application/o/vitrine/`,
    clientId: 'valid-client-id',
    redirectUri: 'https://wrong.example.com/api/auth/oidc/callback'
  });
  assert.equal(result.success, false);
  assert.equal(result.reachable, true);
  assert.equal(result.clientIdValid, true);
  assert.equal(result.redirectUriValid, false);
  assert.equal(result.clientCheckStatus, 'invalid_redirect_uri');
  assert.match(result.error || '', /https:\/\/wrong\.example\.com\/api\/auth\/oidc\/callback/);
});

test('testOidcDiscoveryConfig detects 302 redirect with error=unauthorized_client', async () => {
  authorizeHandler = (_req, res) => {
    res.writeHead(302, {
      Location: 'https://vitrine.example.com/api/auth/oidc/callback?error=unauthorized_client&error_description=Unknown+client'
    });
    res.end();
  };
  const result = await oidc.testOidcDiscoveryConfig({
    issuerUrl: `${baseUrl}/application/o/vitrine/`,
    clientId: 'unknown-client',
    redirectUri: 'https://vitrine.example.com/api/auth/oidc/callback'
  });
  assert.equal(result.success, false);
  assert.equal(result.clientIdValid, false);
  assert.equal(result.clientCheckStatus, 'invalid_client_id');
});

test('testOidcDiscoveryConfig skips Client ID check when clientId is explicitly empty', async () => {
  const result = await oidc.testOidcDiscoveryConfig({
    issuerUrl: `${baseUrl}/application/o/vitrine/`,
    clientId: '',
    customDomain: 'vitrine.example.com'
  });
  assert.equal(result.success, true);
  assert.equal(result.reachable, true);
  assert.equal(result.clientCheckStatus, 'skipped');
  assert.equal(result.expectedRedirectUri, 'https://vitrine.example.com/api/auth/oidc/callback');
  assert.ok(result.warning);
});

test('testOidcDiscoveryConfig treats 403 WAF response on authorize endpoint as inconclusive', async () => {
  authorizeHandler = (_req, res) => {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('Forbidden');
  };
  const result = await oidc.testOidcDiscoveryConfig({
    issuerUrl: `${baseUrl}/application/o/vitrine/`,
    clientId: 'valid-client-id',
    redirectUri: 'https://vitrine.example.com/api/auth/oidc/callback'
  });
  assert.equal(result.success, true);
  assert.equal(result.reachable, true);
  assert.equal(result.clientCheckStatus, 'inconclusive');
});

test('safeOutboundFetch still rejects redirects by default and returns 302 only with returnRedirect=true', async () => {
  await assert.rejects(
    () =>
      vault.safeOutboundFetch(`${baseUrl}/redirect-test`, {
        method: 'GET',
        allowLoopback: true,
        allowPrivateLan: true
      }),
    /redirects \(302\) are not permitted/i
  );

  const res = await vault.safeOutboundFetch(`${baseUrl}/redirect-test`, {
    method: 'GET',
    maxRedirects: 0,
    returnRedirect: true,
    allowLoopback: true,
    allowPrivateLan: true
  });
  assert.equal(res.ok, false);
  assert.equal(res.status, 302);
  assert.equal(res.headers.location, `${baseUrl}/redirect-target`);
  assert.equal(res.text(), '');
  assert.throws(() => res.json(), /no JSON body/i);
});

test('mapOidcErrorToCode and normalizeIdpOAuthError map to canonical codes without reflecting arbitrary text', () => {
  assert.equal(oidc.mapOidcErrorToCode(new oidc.OidcFlowError('email_unverified', 'secret detail')), 'email_unverified');
  assert.equal(oidc.mapOidcErrorToCode(new Error('arbitrary database stack trace')), 'sso_failed');
  assert.equal(oidc.normalizeIdpOAuthError('unauthorized_client'), 'unauthorized_client');
  assert.equal(oidc.normalizeIdpOAuthError('login_required'), 'access_denied');
  assert.equal(oidc.normalizeIdpOAuthError('<script>alert(1)</script>'), 'access_denied');
  assert.equal(oidc.normalizeIdpOAuthError(''), 'access_denied');
});

test('resolveOriginFromCustomDomain parses valid domains/URLs and rejects invalid input', () => {
  assert.equal(oidc.resolveOriginFromCustomDomain('vitrine.example.com'), 'https://vitrine.example.com');
  assert.equal(oidc.resolveOriginFromCustomDomain('https://vitrine.example.com/sub/path'), 'https://vitrine.example.com');
  assert.equal(oidc.resolveOriginFromCustomDomain('http://localhost:8080/foo'), 'http://localhost:8080');
  assert.equal(oidc.resolveOriginFromCustomDomain('bad host with spaces'), null);
  assert.equal(oidc.resolveOriginFromCustomDomain(''), null);
});
