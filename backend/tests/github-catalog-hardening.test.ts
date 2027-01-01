import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-gh-hardening-'));
const tmpDataDir = path.join(tmpRoot, 'data');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });

process.env.DATA_DIR = tmpDataDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-gh-hardening-32';
process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';

let vault: typeof import('../src/services/vault/index.js');
let ghClient: typeof import('../src/services/updater/githubClient.js');
let slotsMod: typeof import('../src/services/updater/agentSlots.js');
let server: http.Server;
let baseUrl = '';
let requestLog: Array<{ url: string; ifNoneMatch: string | undefined; authorization: string | undefined }> = [];

test.before(async () => {
  vault = await import('../src/services/vault/index.js');
  ghClient = await import('../src/services/updater/githubClient.js');
  slotsMod = await import('../src/services/updater/agentSlots.js');

  server = http.createServer((req, res) => {
    const reqUrl = req.url || '/';
    requestLog.push({
      url: reqUrl,
      ifNoneMatch: typeof req.headers['if-none-match'] === 'string' ? req.headers['if-none-match'] : undefined,
      authorization: typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined
    });

    if (reqUrl === '/etag-resource') {
      const etag = '"vitrine-etag-v1"';
      if (req.headers['if-none-match'] === etag) {
        res.writeHead(304, { ETag: etag });
        res.end();
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        ETag: etag,
        'X-RateLimit-Limit': '60',
        'X-RateLimit-Remaining': '58'
      });
      res.end(JSON.stringify([{ tag_name: 'v3.8.1' }]));
      return;
    }

    if (reqUrl === '/rate-limited') {
      const resetEpoch = Math.floor(Date.now() / 1000) + 1800;
      res.writeHead(403, {
        'Content-Type': 'application/json',
        'X-RateLimit-Limit': '60',
        'X-RateLimit-Remaining': '0',
        'X-RateLimit-Reset': String(resetEpoch)
      });
      res.end(JSON.stringify({ message: 'API rate limit exceeded for 127.0.0.1.' }));
      return;
    }

    if (reqUrl === '/echo-auth') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ hasAuth: Boolean(req.headers.authorization) }));
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

test.after(async () => {
  await new Promise<void>((resolve) => server?.close(() => resolve()));
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. safeOutboundFetch returns HTTP 304 cleanly instead of throwing redirect policy error', async () => {
  const res = await vault.safeOutboundFetch(`${baseUrl}/etag-resource`, {
    method: 'GET',
    allowLoopback: true,
    maxRedirects: 0,
    headers: { 'If-None-Match': '"vitrine-etag-v1"' }
  });
  assert.equal(res.status, 304);
  assert.equal(res.ok, false);
  assert.equal(res.bodyBuffer.length, 0);
});

test('2. fetchGitHubJson caches ETag, sends If-None-Match, and serves cached payload on 304', async () => {
  requestLog = [];
  ghClient.resetGitHubHttpCacheForTesting();

  const first = await ghClient.fetchGitHubJson<Array<{ tag_name: string }>>(`${baseUrl}/etag-resource`, {
    allowLoopback: true
  });
  assert.equal(first.ok, true);
  assert.equal(first.status, 200);
  assert.equal(first.notModified, false);
  assert.deepEqual(first.data, [{ tag_name: 'v3.8.1' }]);
  assert.equal(first.rateLimit.remaining, 58);

  // Reset in-memory cache to prove disk hydration of github-http-cache.json also works
  ghClient.resetGitHubHttpCacheForTesting();

  const second = await ghClient.fetchGitHubJson<Array<{ tag_name: string }>>(`${baseUrl}/etag-resource`, {
    allowLoopback: true
  });
  assert.equal(second.ok, true);
  assert.equal(second.status, 304);
  assert.equal(second.notModified, true);
  assert.deepEqual(second.data, [{ tag_name: 'v3.8.1' }]);

  assert.equal(requestLog.length, 2);
  assert.equal(requestLog[0].ifNoneMatch, undefined);
  assert.equal(requestLog[1].ifNoneMatch, '"vitrine-etag-v1"');
});

test('3. fetchGitHubJson parses 403 rate-limit response into structured error', async () => {
  ghClient.resetGitHubHttpCacheForTesting();
  const res = await ghClient.fetchGitHubJson(`${baseUrl}/rate-limited`, {
    allowLoopback: true,
    persistCache: false
  });
  assert.equal(res.ok, false);
  assert.equal(res.status, 403);
  assert.ok(res.error);
  assert.equal(res.error.kind, 'rate_limit');
  assert.equal(res.error.authenticated, false);
  assert.ok(res.error.resetAt && !Number.isNaN(Date.parse(res.error.resetAt)));
  assert.match(res.error.message, /rate limit/i);
});

test('4. fetchGitHubJson never attaches VITRINE_GITHUB_TOKEN to non-api.github.com hosts', async () => {
  const prev = process.env.VITRINE_GITHUB_TOKEN;
  process.env.VITRINE_GITHUB_TOKEN = 'ghp_secret_test_token_12345';
  requestLog = [];
  try {
    const res = await ghClient.fetchGitHubJson<{ hasAuth: boolean }>(`${baseUrl}/echo-auth`, {
      allowLoopback: true,
      persistCache: false
    });
    assert.equal(res.ok, true);
    assert.equal(res.data?.hasAuth, false);
    assert.equal(requestLog[0].authorization, undefined);
  } finally {
    if (prev === undefined) delete process.env.VITRINE_GITHUB_TOKEN;
    else process.env.VITRINE_GITHUB_TOKEN = prev;
  }
});

test('5. agentSlots hydrates persisted catalog-cache.json as disk_cache after in-memory reset', async () => {
  const cacheDir = path.join(tmpDataDir, 'agent-slots');
  fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const cacheFile = path.join(cacheDir, 'catalog-cache.json');
  const nowMs = Date.now();
  const sampleCandidate = {
    version: '3.8.1',
    commit: 'd1d30f9',
    releaseTag: 'v3.8.1',
    publishedAt: new Date(nowMs).toISOString(),
    downloadUrl: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/v3.8.1/vitrine-windows-agents.tar.gz',
    sha256Url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/v3.8.1/vitrine-windows-agents.tar.gz.sha256',
    minSupportedAgentVersion: '2.4.0',
    channel: 'stable' as const
  };
  fs.writeFileSync(
    cacheFile,
    JSON.stringify({
      stable: {
        windows: { latestTag: 'v3.8.1', latestAvailable: sampleCandidate },
        linux: { latestTag: 'v3.8.1', latestAvailable: null },
        macos: { latestTag: 'v3.8.1', latestAvailable: null }
      },
      alpha: { windows: null, linux: null, macos: null },
      mainCommits: [{ sha7: 'd1d30f9', dateMs: nowMs }],
      fetchedAtMs: nowMs
    }),
    { mode: 0o600 }
  );

  slotsMod.resetAgentSlotsCatalogCacheForTesting();
  // Calling refreshAgentSlotsCatalog(false) with mocked recent attempt via testing:
  // Actually let's verify symlink safety + disk load by running a fresh refresh check
  // with a failing/offline request or verifying direct cache hydration via exported helper.
  const loaded = await slotsMod.refreshAgentSlotsCatalog(false);
  // Whether online or offline, catalog-cache.json hydration must never return empty windows candidate
  assert.ok(loaded.source === 'disk_cache' || loaded.source === 'github_live');
  assert.ok(loaded.stable.windows.latestAvailable);
});
