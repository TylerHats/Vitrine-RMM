import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-rel-pwr-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.NODE_ENV = 'test';
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-rel-pwr-32b!!';
process.env.VITRINE_SETUP_CODE = 'TEST-REL-PWR-0001';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let telemetryMod: typeof import('../src/services/telemetry/index.js');
let policyMod: typeof import('../src/services/policy/index.js');
let adminCookie = '';
const tenantId = 't-rel-pwr';
const devId = 'dev-rel-pwr-1';

function extractCookie(setCookieHeader: string | string[] | undefined, name: string): string {
  const arr = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : [];
  for (const raw of arr) {
    const first = raw.split(';')[0];
    const eqIdx = first.indexOf('=');
    if (eqIdx > 0 && first.slice(0, eqIdx).trim() === name) {
      return `${name}=${first.slice(eqIdx + 1).trim()}`;
    }
  }
  return '';
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  telemetryMod = await import('../src/services/telemetry/index.js');
  policyMod = await import('../src/services/policy/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  app = Fastify({ logger: false });
  await registerApiRoutes(app);
  await app.ready();

  dbMod.db
    .prepare(
      "INSERT OR REPLACE INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state) VALUES (?, 'RelPwr Corp', 'relpwr-corp', 'ops@relpwr.local', 1, 'active')"
    )
    .run(tenantId);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        companion_installed, disk_total_gb, disk_free_gb, cpu_usage, ram_total_gb, ram_used_gb
      ) VALUES (?, 'node//relpwr1', ?, 'RELPWR-01', 'windows', 'online', 'active', 1, 500, 300, 20, 16, 6)`
    )
    .run(devId, tenantId);

  const pw = 'Str0ng!RelPwr99';
  const pwHash = await vault.hashPasswordScryptAsync(pw);
  const totpSecret = vault.generateRandomBase32(20);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (
        id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
      ) VALUES ('u-rp-admin', 'rpadmin', 'rpadmin@relpwr.local', 'super_admin', NULL, ?, ?, 1, CURRENT_TIMESTAMP)`
    )
    .run(pwHash, vault.encryptVaultSecret(totpSecret));

  const loginRes = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { username: 'rpadmin', password: pw }
  });
  const loginBody = loginRes.json() as any;
  const code = vault.generateTotpForStep(totpSecret, Math.floor(Date.now() / 1000 / 30));
  if (loginBody.mfaRequired && loginBody.mfaChallengeToken) {
    const verifyRes = await app.inject({
      method: 'POST',
      url: '/api/auth/login/verify-mfa',
      payload: { mfaChallengeToken: loginBody.mfaChallengeToken, code }
    });
    adminCookie = extractCookie(verifyRes.headers['set-cookie'], authMod.SESSION_COOKIE_NAME);
  } else {
    adminCookie = extractCookie(loginRes.headers['set-cookie'], authMod.SESSION_COOKIE_NAME);
  }
  assert.ok(adminCookie, 'Expected verified admin session cookie');
});

test.after(async () => {
  await app?.close();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('recordDeviceTelemetrySample ignores transient 0/0 disk payload without 100% spike', () => {
  const res = telemetryMod.recordDeviceTelemetrySample(devId, {
    cpuUsage: 15,
    diskTotalGb: 0,
    diskFreeGb: 0,
    forceHistoryInsert: true
  });
  assert.equal(res.recorded, true);
  assert.equal(res.point?.disk_total_gb, 500);
  assert.equal(res.point?.disk_free_gb, 300);
  assert.equal(res.point?.disk_used_pct, 40);
});

test('truthful availability events return no_data before first event, offline intervals, actualStart before view, and support custom zoom window', () => {
  const zoomDev = 'dev-rel-zoom';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, companion_installed
      ) VALUES (?, 'node//relzoom', ?, 'ZOOM-01', 'linux', 'online', 'active', 1)`
    )
    .run(zoomDev, tenantId);

  const now = Date.now();
  const threeHoursAgo = new Date(now - 3 * 3600_000).toISOString();
  const fortyMinAgo = new Date(now - 40 * 60_000).toISOString();
  const thirtyMinAgo = new Date(now - 30 * 60_000).toISOString();

  telemetryMod.recordDeviceAvailabilityTransition(zoomDev, 'online', threeHoursAgo);
  telemetryMod.recordDeviceAvailabilityTransition(zoomDev, 'offline', fortyMinAgo);
  telemetryMod.recordDeviceAvailabilityTransition(zoomDev, 'online', thirtyMinAgo);

  // 1) In 1h window, first online block started 3h ago -> actualStart must be before 1h windowStart
  const oneHourRes = telemetryMod.queryDeviceTelemetryHistory(zoomDev, '1h');
  const firstSeg = oneHourRes.uptimeSegments[0];
  assert.equal(firstSeg.state, 'online');
  assert.ok(Date.parse(firstSeg.actualStart || '') < Date.parse(oneHourRes.windowStart) - 60_000);
  assert.equal(oneHourRes.offlineIntervals.length, 1);

  // 2) In 7d window, time before 3h ago must be 'no_data', never 'online'
  const sevenDayRes = telemetryMod.queryDeviceTelemetryHistory(zoomDev, '7d');
  assert.equal(sevenDayRes.uptimeSegments[0].state, 'no_data');

  // 3) Custom zoom window query returns range='custom' and respects exact start/end
  const zStart = new Date(now - 50 * 60_000).toISOString();
  const zEnd = new Date(now - 20 * 60_000).toISOString();
  const zoomRes = telemetryMod.queryDeviceTelemetryHistory(zoomDev, '24h', { start: zStart, end: zEnd });
  assert.equal(zoomRes.range, 'custom');
  assert.equal(zoomRes.offlineIntervals.length, 1);
});

test('disk_free_low sustain period prevents single-sample false alert and triggers after sustained breach', async () => {
  const alertDev = 'dev-rel-alert';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        companion_installed, disk_total_gb, disk_free_gb
      ) VALUES (?, 'node//relalert', ?, 'ALERT-01', 'windows', 'online', 'active', 1, 500, 10)`
    )
    .run(alertDev, tenantId);

  // First evaluation starts breach timer -> should NOT trigger disk_free_low alert yet
  const eval1 = await policyMod.evaluateFleetAlertConditions();
  const fired1 = eval1.triggeredConditions.filter(
    (c: any) => c.entityName === 'ALERT-01' && c.conditionId === 'disk_free_low'
  );
  assert.equal(fired1.length, 0);

  // Backdate first_breached_at by 20 minutes -> next evaluation should trigger
  const twentyMinAgo = new Date(Date.now() - 20 * 60_000).toISOString();
  dbMod.db
    .prepare(
      "UPDATE alert_condition_breach_state SET first_breached_at = ? WHERE device_id = ? AND condition_id = 'disk_free_low'"
    )
    .run(twentyMinAgo, alertDev);

  const eval2 = await policyMod.evaluateFleetAlertConditions();
  const fired2 = eval2.triggeredConditions.filter(
    (c: any) => c.entityName === 'ALERT-01' && c.conditionId === 'disk_free_low'
  );
  assert.equal(fired2.length, 1);
});

test('POST /api/devices/:id/power supports immediate reboot, scheduled shutdown, and rejects past schedule', async () => {
  const immRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/power`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { action: 'reboot' }
  });
  assert.equal(immRes.statusCode, 200);
  const immBody = immRes.json() as any;
  assert.equal(immBody.success, true);
  assert.equal(immBody.scheduled, false);
  assert.ok(immBody.taskId);

  const futureIso = new Date(Date.now() + 3600_000).toISOString();
  const schedRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/power`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { action: 'shutdown', scheduleAt: futureIso }
  });
  assert.equal(schedRes.statusCode, 200);
  const schedBody = schedRes.json() as any;
  assert.equal(schedBody.success, true);
  assert.equal(schedBody.scheduled, true);
  const autoRow = dbMod.db
    .prepare('SELECT id, schedule_type, trigger_type, target_type, target_id FROM scheduled_automations WHERE id = ?')
    .get(schedBody.automationId) as any;
  assert.equal(autoRow?.schedule_type, 'once');
  assert.equal(autoRow?.target_type, 'device');
  assert.equal(autoRow?.target_id, devId);

  const pastRes = await app.inject({
    method: 'POST',
    url: `/api/devices/${devId}/power`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { action: 'reboot', scheduleAt: new Date(Date.now() - 60_000).toISOString() }
  });
  assert.equal(pastRes.statusCode, 400);
});

test('resolvePublicIpForDevice strictly prefers IPv4 over IPv6 and preserves existing IPv4', async () => {
  const checkin = await import('../src/services/agent/checkinProcessor.js');
  // IPv6 incoming must NOT overwrite existing public IPv4
  assert.equal(
    checkin.resolvePublicIpForDevice('2001:db8::1', '2001:db8::2', '198.51.100.42'),
    '198.51.100.42'
  );
  // Public IPv4 overrides existing IPv6
  assert.equal(
    checkin.resolvePublicIpForDevice('', '198.51.100.99', '2001:db8::1'),
    '198.51.100.99'
  );
  // Fallback to public IPv6 only when no IPv4 exists
  assert.equal(checkin.resolvePublicIpForDevice('', '2001:db8::abcd', ''), '2001:db8::abcd');
  // Dedicated IPv6 resolver captures IPv6 independently
  assert.equal(
    checkin.resolvePublicIpv6ForDevice('2001:db8::55', '198.51.100.42', '198.51.100.42', ''),
    '2001:db8::55'
  );
});

test('recordDeviceTelemetrySample and queryDeviceTelemetryHistory persist per-NIC state and knownNics', () => {
  const nicDev = 'dev-rel-nics';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, companion_installed
      ) VALUES (?, 'node//relnics', ?, 'NIC-01', 'linux', 'online', 'active', 1)`
    )
    .run(nicDev, tenantId);

  telemetryMod.recordDeviceTelemetrySample(nicDev, {
    cpuUsage: 12,
    netRxMbps: 4.5,
    netTxMbps: 1.2,
    nics: [
      { name: 'eth0', mac: 'AA:BB:CC:DD:EE:01', connected: true, rxMbps: 4.5, txMbps: 1.2 },
      { name: 'wlan0', mac: 'AA:BB:CC:DD:EE:02', connected: false, rxMbps: 99, txMbps: 99 }
    ],
    forceHistoryInsert: true
  });

  const hist = telemetryMod.queryDeviceTelemetryHistory(nicDev, '1h');
  assert.ok(hist.points.length >= 1);
  const ptNics = hist.points[hist.points.length - 1].nics || [];
  assert.equal(ptNics.length, 2);
  const wlan = ptNics.find((n) => n.name === 'wlan0');
  assert.equal(wlan?.connected, false);
  assert.equal(wlan?.rxMbps, 0);
  assert.equal(wlan?.txMbps, 0);
  assert.ok(hist.knownNics.some((n) => n.name === 'eth0'));
  assert.ok(hist.knownNics.some((n) => n.name === 'wlan0'));
});

test('6h and 24h downsampled telemetry keeps continuous chartGapThresholdMs and truthful uptimePct', () => {
  const downDevId = 'dev-down-uptime-1';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        companion_installed, disk_total_gb, disk_free_gb, cpu_usage, ram_total_gb, ram_used_gb
      ) VALUES (?, 'node//down1', ?, 'DOWN-UP-01', 'windows', 'online', 'active', 1, 500, 300, 20, 16, 6)`
    )
    .run(downDevId, tenantId);

  const nowMs = Date.now();
  const insertStmt = dbMod.db.prepare(
    `INSERT INTO device_telemetry_history (
       device_id, cpu_usage, ram_used_gb, ram_total_gb, disk_used_pct, disk_free_gb, disk_total_gb,
       net_rx_mbps, net_tx_mbps, recorded_at
     ) VALUES (?, 25, 6, 16, 40, 300, 500, 1.0, 0.5, ?)`
  );
  // Insert 360 samples (6h @ 60s) with ONE genuine 10-minute gap (minutes 100..109 omitted)
  dbMod.db.transaction(() => {
    for (let m = 359; m >= 0; m--) {
      if (m >= 100 && m <= 109) continue;
      insertStmt.run(downDevId, new Date(nowMs - m * 60_000).toISOString());
    }
  })();

  const hist6h = telemetryMod.queryDeviceTelemetryHistory(downDevId, '6h');
  assert.ok(hist6h.uptimePct !== null && hist6h.uptimePct > 90 && hist6h.uptimePct < 99.5, `Expected ~97% uptime at 6h, got ${hist6h.uptimePct}`);
  assert.equal(hist6h.offlineIntervals.length, 1, 'Expected exactly 1 genuine offline interval');
  assert.ok(hist6h.gapThresholdMs >= 300_000, `Expected chartGapThresholdMs to exceed downsampled step, got ${hist6h.gapThresholdMs}`);
});
