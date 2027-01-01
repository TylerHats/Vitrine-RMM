import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import Fastify from 'fastify';

test('Policy section overrides climb chain, target edits, cloning, and agent slot 3-way alignment', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-pol-slot-'));
  process.env.DATA_DIR = tmpDir;
  process.env.VITRINE_MASTER_KEY = 'test-master-key-for-vitrine-32-chars-minimum-ok!!';

  const { db, initDatabase, closeDatabase } = await import('../src/db/index.js');
  initDatabase();
  const authMod = await import('../src/services/auth/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const { computeAgentSlotAlignment } = await import('../src/services/updater/agentSlots.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    db.prepare("INSERT INTO tenants (id, name, slug, contact_email) VALUES ('t-ps-1', 'Tenant One', 't-ps-1', 'one@ps.test')").run();
    db.prepare("INSERT INTO tenants (id, name, slug, contact_email) VALUES ('t-ps-2', 'Tenant Two', 't-ps-2', 'two@ps.test')").run();
    db.prepare("INSERT INTO sites (id, tenant_id, name, subnet) VALUES ('s-ps-1', 't-ps-1', 'Site One', '10.50.0.0/24')").run();
    db.prepare(
      "INSERT INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, ip_address) VALUES ('d-ps-1', 'node//ps-1', 't-ps-1', 's-ps-1', 'PS-PC1', 'windows', 'online', '10.50.0.10')"
    ).run();
    db.prepare(
      "INSERT INTO users (id, username, email, role, password_hash, totp_enabled, active) VALUES ('u-ps-super', 'pssuper', 'super@ps.test', 'msp_super_admin', 'scrypt:test-placeholder', 0, 1)"
    ).run();

    const sess = authMod.createUserSession('u-ps-super');
    const headers = { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(sess.rawToken)}`, 'x-vitrine-csrf': '1' };

    // Global baseline sets max_snooze_hours = 12
    db.prepare("UPDATE policies SET max_snooze_hours = 12, telemetry_interval_sec = 45 WHERE tier = 'global'").run();

    // 1. Create a device policy overriding BOTH telemetry and snooze
    const createRes = await app.inject({
      method: 'POST',
      url: '/api/policies',
      headers,
      payload: {
        name: 'Device Override',
        tier: 'device',
        target_id: 'd-ps-1',
        telemetry_interval_sec: 15,
        max_snooze_hours: 2,
        is_active: 1,
        overrides: ['telemetry_interval_sec', 'max_snooze_hours']
      }
    });
    assert.equal(createRes.statusCode, 200);
    const polId = createRes.json().policy.id as string;

    let eff = (await app.inject({ method: 'GET', url: '/api/policies/effective/d-ps-1', headers })).json();
    assert.equal(eff.telemetryIntervalSec, 15);
    assert.equal(eff.maxSnoozeHours, 2);

    // 2. Disable snooze override with overridesExplicit: true -> climbs back to Global (12h) while keeping telemetry (15s)
    const updRes = await app.inject({
      method: 'PUT',
      url: `/api/policies/${polId}`,
      headers,
      payload: {
        overridesExplicit: true,
        overrides: ['telemetry_interval_sec'],
        telemetry_interval_sec: 15,
        max_snooze_hours: 2
      }
    });
    assert.equal(updRes.statusCode, 200);
    eff = (await app.inject({ method: 'GET', url: '/api/policies/effective/d-ps-1', headers })).json();
    assert.equal(eff.telemetryIntervalSec, 15);
    assert.equal(eff.maxSnoozeHours, 12);

    // 3. Change policy target after creation (device -> client t-ps-2)
    const retargetRes = await app.inject({
      method: 'PUT',
      url: `/api/policies/${polId}`,
      headers,
      payload: {
        tier: 'client',
        target_id: 't-ps-2'
      }
    });
    assert.equal(retargetRes.statusCode, 200);
    assert.equal(retargetRes.json().policy.tier, 'client');
    assert.equal(retargetRes.json().policy.target_id, 't-ps-2');

    // Global policy cannot change tier or target
    const globalRow = db.prepare("SELECT id FROM policies WHERE tier = 'global' LIMIT 1").get() as { id: string };
    const blockGlobal = await app.inject({
      method: 'PUT',
      url: `/api/policies/${globalRow.id}`,
      headers,
      payload: { tier: 'client', target_id: 't-ps-1' }
    });
    assert.equal(blockGlobal.statusCode, 400);

    // 4. Clone policy to another target
    const cloneRes = await app.inject({
      method: 'POST',
      url: `/api/policies/${polId}/clone`,
      headers,
      payload: {
        name: 'Cloned Site Policy',
        tier: 'site',
        target_id: 's-ps-1'
      }
    });
    assert.equal(cloneRes.statusCode, 200);
    assert.equal(cloneRes.json().policy.name, 'Cloned Site Policy');
    assert.equal(cloneRes.json().policy.tier, 'site');
    assert.equal(cloneRes.json().policy.target_id, 's-ps-1');
    assert.deepEqual(cloneRes.json().policy.overrides, ['telemetry_interval_sec']);

    // 5. 3-way agent slot alignment classifications
    const baseCand = {
      downloadUrl: 'https://example.com/a.tar.gz',
      sha256Url: 'https://example.com/a.sha256',
      minSupportedAgentVersion: '2.4.0',
      publishedAt: '2026-12-31T18:00:00Z'
    };
    assert.equal(
      computeAgentSlotAlignment({
        channel: 'alpha',
        serverVersion: '3.7.0',
        serverCommit: 'bbbbbbb22222',
        installedVersion: '3.7.0',
        installedCommit: 'aaaaaaa11111',
        installedAt: '2026-12-31T16:00:00Z',
        latestAvailable: { ...baseCand, version: '3.7.0', commit: 'bbbbbbb22222', releaseTag: 'alpha-agents', channel: 'alpha' }
      }).status,
      'update_ready'
    );
    assert.equal(
      computeAgentSlotAlignment({
        channel: 'alpha',
        serverVersion: '3.7.0',
        serverCommit: 'ccccccc33333',
        installedVersion: '3.7.0',
        installedCommit: 'aaaaaaa11111',
        installedAt: '2026-12-31T16:00:00Z',
        latestAvailable: { ...baseCand, version: '3.7.0', commit: 'bbbbbbb22222', releaseTag: 'alpha-agents', channel: 'alpha' }
      }).status,
      'newer_not_matching_server'
    );
    assert.equal(
      computeAgentSlotAlignment({
        channel: 'alpha',
        serverVersion: '3.7.0',
        serverCommit: 'bbbbbbb22222',
        installedVersion: '3.7.0',
        installedCommit: 'aaaaaaa11111',
        installedAt: '2026-12-31T16:00:00Z',
        latestAvailable: { ...baseCand, version: '3.7.0', commit: 'aaaaaaa11111', releaseTag: 'alpha-agents', channel: 'alpha' }
      }).status,
      'installed_behind_server'
    );
    assert.equal(
      computeAgentSlotAlignment({
        channel: 'stable',
        serverVersion: '3.7.0',
        serverCommit: 'aaaaaaa11111',
        installedVersion: '3.8.0',
        installedCommit: 'ddddddd44444',
        installedAt: '2026-12-31T16:00:00Z',
        latestAvailable: { ...baseCand, version: '3.7.0', commit: 'aaaaaaa11111', releaseTag: 'v3.7.0', channel: 'stable' }
      }).status,
      'remote_older_than_installed'
    );
    assert.equal(
      computeAgentSlotAlignment({
        channel: 'stable',
        serverVersion: '3.7.0',
        serverCommit: 'aaaaaaa11111',
        installedVersion: '3.7.0',
        installedCommit: 'aaaaaaa11111',
        installedAt: '2026-12-31T16:00:00Z',
        latestAvailable: { ...baseCand, version: '3.7.0', commit: 'aaaaaaa11111', releaseTag: 'v3.7.0', channel: 'stable' }
      }).status,
      'up_to_date'
    );

    // 6. Authoritative alpha commit ordering (mainCommits timeline oldest -> newest)
    const timeline = [
      { sha7: 'aaaaaaa', dateMs: Date.parse('2027-01-01T10:00:00Z') },
      { sha7: '4bca1cc', dateMs: Date.parse('2027-01-01T12:00:00Z') },
      { sha7: 'bbbbbbb', dateMs: Date.parse('2027-01-01T14:00:00Z') },
      { sha7: 'd190bb2', dateMs: Date.parse('2027-01-01T16:00:00Z') }
    ];

    // Regression: server === installed slot (4bca1cc), GitHub alpha is NEWER (d190bb2) -> MUST be remote_ahead_of_server (NOT downgrade!)
    const aheadRes = computeAgentSlotAlignment({
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: '4bca1cc12345',
      installedVersion: '3.7.0',
      installedCommit: '4bca1cc12345',
      installedAt: '2027-01-01T12:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: 'd190bb298765', publishedAt: '2027-01-01T16:05:00Z', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: timeline
    });
    assert.equal(aheadRes.status, 'remote_ahead_of_server');
    assert.equal(aheadRes.remoteVsInstalled, 'newer');
    assert.equal(aheadRes.remoteVsServer, 'ahead');
    assert.equal(aheadRes.canOfferPrimaryUpdate, false);

    // Genuine alpha downgrade: installed (d190bb2) > remote (4bca1cc) -> remote_older_than_installed
    const downgradeRes = computeAgentSlotAlignment({
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: 'd190bb298765',
      installedVersion: '3.7.0',
      installedCommit: 'd190bb298765',
      installedAt: '2027-01-01T16:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: '4bca1cc12345', publishedAt: '2027-01-01T12:05:00Z', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: timeline
    });
    assert.equal(downgradeRes.status, 'remote_older_than_installed');
    assert.equal(downgradeRes.remoteVsInstalled, 'older');

    // Intermediate alpha behind server: installed (aaaaaaa) < remote (bbbbbbb) < server (d190bb2)
    const interRes = computeAgentSlotAlignment({
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: 'd190bb298765',
      installedVersion: '3.7.0',
      installedCommit: 'aaaaaaa00000',
      installedAt: '2027-01-01T10:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: 'bbbbbbb11111', publishedAt: '2027-01-01T14:05:00Z', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: timeline
    });
    assert.equal(interRes.status, 'newer_not_matching_server');
    assert.equal(interRes.remoteVsInstalled, 'newer');
    assert.equal(interRes.remoteVsServer, 'behind');

    // Alpha exact match ready: installed (aaaaaaa) < remote (bbbbbbb) === server (bbbbbbb)
    const readyRes = computeAgentSlotAlignment({
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: 'bbbbbbb11111',
      installedVersion: '3.7.0',
      installedCommit: 'aaaaaaa00000',
      installedAt: '2027-01-01T10:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: 'bbbbbbb11111', publishedAt: '2027-01-01T14:05:00Z', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: timeline
    });
    assert.equal(readyRes.status, 'update_ready');
    assert.equal(readyRes.canOfferPrimaryUpdate, true);

    // Offline timestamp transitivity: installed === server, mainCommits empty, publishedAt > installedPublishedAt
    const tsAheadRes = computeAgentSlotAlignment({
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: '4bca1cc12345',
      installedVersion: '3.7.0',
      installedCommit: '4bca1cc12345',
      installedAt: '2027-01-01T12:05:00Z',
      installedPublishedAt: '2027-01-01T12:00:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: 'd190bb298765', publishedAt: '2027-01-01T16:00:00Z', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: []
    });
    assert.equal(tsAheadRes.status, 'remote_ahead_of_server');
    assert.equal(tsAheadRes.remoteVsInstalled, 'newer');
    assert.equal(tsAheadRes.remoteVsServer, 'ahead');

    // 7. Unchanged-agent source detection: commits between remote and server only touch backend/frontend TS
    const unchangedTimeline = [
      { sha7: '4bca1cc', dateMs: Date.parse('2027-01-01T12:00:00Z') },
      { sha7: '0abc14f', dateMs: Date.parse('2027-01-01T14:00:00Z') },
      { sha7: 'db826d1', dateMs: Date.parse('2027-01-01T16:00:00Z') }
    ];
    const unchangedReady = computeAgentSlotAlignment({
      family: 'windows',
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: 'db826d198765',
      installedVersion: '3.7.0',
      installedCommit: '4bca1cc12345',
      installedAt: '2027-01-01T12:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: '0abc14f11111', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: unchangedTimeline,
      changedFilesByPair: {
        '0abc14f..db826d1': ['backend/src/services/updater/agentSlots.ts', 'frontend/src/views/settings/AgentSlotsSection.tsx']
      }
    });
    assert.equal(unchangedReady.status, 'update_ready');
    assert.equal(unchangedReady.matchesServer, true);
    assert.equal(unchangedReady.canOfferPrimaryUpdate, true);
    assert.match(unchangedReady.detail, /no windows agent source changes/i);

    const unchangedUpToDate = computeAgentSlotAlignment({
      family: 'windows',
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: 'db826d198765',
      installedVersion: '3.7.0',
      installedCommit: '0abc14f11111',
      installedAt: '2027-01-01T14:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: '0abc14f11111', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: unchangedTimeline,
      changedFilesByPair: {
        '0abc14f..db826d1': ['backend/src/services/updater/agentSlots.ts', 'frontend/src/views/settings/AgentSlotsSection.tsx']
      }
    });
    assert.equal(unchangedUpToDate.status, 'up_to_date');
    assert.equal(unchangedUpToDate.matchesServer, true);

    // Changed Windows agent file: Windows warns newer_not_matching_server, Linux stays update_ready
    const winChanged = computeAgentSlotAlignment({
      family: 'windows',
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: 'db826d198765',
      installedVersion: '3.7.0',
      installedCommit: '4bca1cc12345',
      installedAt: '2027-01-01T12:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: '0abc14f11111', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: unchangedTimeline,
      changedFilesByPair: {
        '0abc14f..db826d1': ['backend/windows-agent/win_media.hpp']
      }
    });
    assert.equal(winChanged.status, 'newer_not_matching_server');
    assert.equal(winChanged.matchesServer, false);

    const linuxUnchanged = computeAgentSlotAlignment({
      family: 'linux',
      channel: 'alpha',
      serverVersion: '3.7.0',
      serverCommit: 'db826d198765',
      installedVersion: '3.7.0',
      installedCommit: '4bca1cc12345',
      installedAt: '2027-01-01T12:05:00Z',
      latestAvailable: { ...baseCand, version: '3.7.0', commit: '0abc14f11111', releaseTag: 'alpha-agents', channel: 'alpha' },
      mainCommits: unchangedTimeline,
      changedFilesByPair: {
        '0abc14f..db826d1': ['backend/windows-agent/win_media.hpp']
      }
    });
    assert.equal(linuxUnchanged.status, 'update_ready');
    assert.equal(linuxUnchanged.matchesServer, true);
  } finally {
    await app.close();
    try { closeDatabase(); } catch {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
