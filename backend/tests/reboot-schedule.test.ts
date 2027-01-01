import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-reboot-sched-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.NODE_ENV = 'test';
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-rbsch-32b!!';
process.env.VITRINE_SETUP_CODE = 'TEST-RBSCH-0001';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let schedMod: typeof import('../src/services/scheduler/index.js');
let rsMod: typeof import('../src/services/scheduler/rebootSchedule.js');
let adminCookie = '';
const tenantId = 't-rbsch';
const devId = 'dev-rbsch-1';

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
  schedMod = await import('../src/services/scheduler/index.js');
  rsMod = await import('../src/services/scheduler/rebootSchedule.js');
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
      "INSERT OR REPLACE INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state) VALUES (?, 'RebootSched Corp', 'rbsch-corp', 'ops@rbsch.local', 1, 'active')"
    )
    .run(tenantId);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
        companion_installed, pending_reboot
      ) VALUES (?, 'node//rbsch1', ?, 'RBSCH-01', 'windows', 'online', 'active', 1, 0)`
    )
    .run(devId, tenantId);

  const pw = 'Str0ng!Reboot99';
  const pwHash = await vault.hashPasswordScryptAsync(pw);
  const totpSecret = vault.generateRandomBase32(20);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (
        id, username, email, role, tenant_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
      ) VALUES ('u-rb-admin', 'rbadmin', 'rbadmin@rbsch.local', 'super_admin', NULL, ?, ?, 1, CURRENT_TIMESTAMP)`
    )
    .run(pwHash, vault.encryptVaultSecret(totpSecret));

  const loginRes = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { username: 'rbadmin', password: pw }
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
  assert.ok(adminCookie, 'expected authenticated admin session cookie');
});

test.after(async () => {
  await app.close();
  dbMod.db.close();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('computeNextRebootRunIso handles all 7 frequencies, clamping, nth weekday, and IANA timezones', () => {
  // Base: Wed Jan 6, 2027 10:00:00 UTC
  const base = new Date('2027-01-06T10:00:00.000Z');

  // 1. Daily in UTC at 03:00 -> next day Jan 7 03:00Z
  const daily = rsMod.computeNextRebootRunIso(
    { enabled: true, frequency: 'daily', time: '03:00', timezone: 'UTC' },
    base
  );
  assert.equal(daily, '2027-01-07T03:00:00.000Z');

  // 2. Daily in America/New_York (EST, UTC-5) at 06:00 -> Jan 6 11:00Z
  const dailyNy = rsMod.computeNextRebootRunIso(
    { enabled: true, frequency: 'daily', time: '06:00', timezone: 'America/New_York' },
    base
  );
  assert.equal(dailyNy, '2027-01-06T11:00:00.000Z');

  // 3. Weekly on Sunday (0) at 04:30 UTC -> Jan 10 04:30Z
  const weekly = rsMod.computeNextRebootRunIso(
    { enabled: true, frequency: 'weekly', dayOfWeek: 0, time: '04:30', timezone: 'UTC' },
    base
  );
  assert.equal(weekly, '2027-01-10T04:30:00.000Z');

  // 4. Biweekly on Wednesday (3) anchored 2027-01-01 (aligns to Wed Jan 6; 10:00 > 02:00 so next is Jan 20)
  const biweekly = rsMod.computeNextRebootRunIso(
    {
      enabled: true,
      frequency: 'biweekly',
      dayOfWeek: 3,
      anchorDate: '2027-01-01',
      time: '02:00',
      timezone: 'UTC'
    },
    base
  );
  assert.equal(biweekly, '2027-01-20T02:00:00.000Z');

  // 5. Monthly day_of_month=31 clamping on non-leap Feb 2027 -> Feb 28
  const febClamp = rsMod.computeNextRebootRunIso(
    {
      enabled: true,
      frequency: 'monthly',
      monthlyMode: 'day_of_month',
      dayOfMonth: 31,
      time: '01:00',
      timezone: 'UTC'
    },
    new Date('2027-02-01T00:00:00.000Z')
  );
  assert.equal(febClamp, '2027-02-28T01:00:00.000Z');

  // 6. Monthly nth_weekday: 2nd Tuesday of Jan 2027 -> Jan 12
  const secondTue = rsMod.computeNextRebootRunIso(
    {
      enabled: true,
      frequency: 'monthly',
      monthlyMode: 'nth_weekday',
      nthWeek: 2,
      nthWeekday: 2,
      time: '03:00',
      timezone: 'UTC'
    },
    base
  );
  assert.equal(secondTue, '2027-01-12T03:00:00.000Z');

  // 7. Monthly nth_weekday: Last Sunday of Jan 2027 -> Jan 31
  const lastSun = rsMod.computeNextRebootRunIso(
    {
      enabled: true,
      frequency: 'monthly',
      monthlyMode: 'nth_weekday',
      nthWeek: -1,
      nthWeekday: 0,
      time: '03:00',
      timezone: 'UTC'
    },
    base
  );
  assert.equal(lastSun, '2027-01-31T03:00:00.000Z');

  // 8. Quarterly (monthOfYear=1 -> Jan/Apr/Jul/Oct) day 1 -> Apr 1 2027
  const quarterly = rsMod.computeNextRebootRunIso(
    {
      enabled: true,
      frequency: 'quarterly',
      monthOfYear: 1,
      monthlyMode: 'day_of_month',
      dayOfMonth: 1,
      time: '04:00',
      timezone: 'UTC'
    },
    base
  );
  assert.equal(quarterly, '2027-04-01T04:00:00.000Z');

  // 9. Semiannual (monthOfYear=1 -> Jan/Jul) day 15 -> Jan 15 2027 (after Jan 6 base)
  const semiannual = rsMod.computeNextRebootRunIso(
    {
      enabled: true,
      frequency: 'semiannual',
      monthOfYear: 1,
      monthlyMode: 'day_of_month',
      dayOfMonth: 15,
      time: '05:00',
      timezone: 'UTC'
    },
    base
  );
  assert.equal(semiannual, '2027-01-15T05:00:00.000Z');

  // 10. Annually in December on 1st Tuesday -> Dec 7 2027
  const annually = rsMod.computeNextRebootRunIso(
    {
      enabled: true,
      frequency: 'annually',
      monthOfYear: 12,
      monthlyMode: 'nth_weekday',
      nthWeek: 1,
      nthWeekday: 2,
      time: '02:30',
      timezone: 'UTC'
    },
    base
  );
  assert.equal(annually, '2027-12-07T02:30:00.000Z');
  assert.match(
    rsMod.formatRebootScheduleSummary({
      enabled: true,
      frequency: 'monthly',
      monthlyMode: 'nth_weekday',
      nthWeek: 2,
      nthWeekday: 2,
      time: '03:00',
      timezone: 'America/New_York'
    }) || '',
    /Monthly on the 2nd Tuesday at 03:00 \(America\/New_York\)/
  );
});

test('PUT /api/devices/:id/reboot-schedule round-trips via GET device and tasks/activity', async () => {
  const payload = {
    enabled: true,
    frequency: 'monthly',
    monthlyMode: 'nth_weekday',
    nthWeek: 2,
    nthWeekday: 2,
    time: '03:30',
    timezone: 'UTC',
    skipIfOffline: true,
    onlyIfPendingReboot: false
  };

  const putRes = await app.inject({
    method: 'PUT',
    url: `/api/devices/${devId}/reboot-schedule`,
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload
  });
  assert.equal(putRes.statusCode, 200);
  const putBody = putRes.json();
  assert.equal(putBody.success, true);
  assert.equal(putBody.schedule.frequency, 'monthly');
  assert.ok(putBody.next_run_at);
  assert.match(putBody.summary, /2nd Tuesday/);

  const devRes = await app.inject({
    method: 'GET',
    url: `/api/devices/${devId}`,
    headers: { cookie: adminCookie }
  });
  assert.equal(devRes.statusCode, 200);
  const devBody = devRes.json();
  assert.equal(devBody.reboot_schedule.enabled, true);
  assert.equal(devBody.reboot_schedule_next_run_at, putBody.next_run_at);

  // Case 1: next run > 24h in the future -> hidden from tasks/activity
  const farFutureIso = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();
  dbMod.db
    .prepare('UPDATE devices SET reboot_schedule_next_run_at = ? WHERE id = ?')
    .run(farFutureIso, devId);
  const actFarRes = await app.inject({
    method: 'GET',
    url: `/api/tasks/activity?deviceId=${devId}`,
    headers: { cookie: adminCookie }
  });
  assert.equal(actFarRes.statusCode, 200);
  const actFarBody = actFarRes.json();
  assert.equal(
    actFarBody.items.find((it: any) => it.id === `sched-reboot-${devId}`),
    undefined,
    'scheduled reboot > 24h away should not appear in tasks/activity'
  );

  // Case 2: next run within 24h -> visible in tasks/activity
  const soonIso = new Date(Date.now() + 6 * 60 * 60 * 1000).toISOString();
  dbMod.db
    .prepare('UPDATE devices SET reboot_schedule_next_run_at = ? WHERE id = ?')
    .run(soonIso, devId);
  const actRes = await app.inject({
    method: 'GET',
    url: `/api/tasks/activity?deviceId=${devId}`,
    headers: { cookie: adminCookie }
  });
  assert.equal(actRes.statusCode, 200);
  const actBody = actRes.json();
  const schedItem = actBody.items.find((it: any) => it.id === `sched-reboot-${devId}`);
  assert.ok(schedItem, 'expected scheduled reboot item within 24h in tasks/activity');
  assert.equal(schedItem.status, 'scheduled');
  assert.equal(schedItem.action, 'Scheduled Reboot');
});

test('processScheduledDeviceReboots honors skipIfOffline, onlyIfPendingReboot, and dispatches when due', () => {
  const pastIso = '2026-01-01T00:00:00.000Z';
  const now = new Date('2027-01-06T12:00:00.000Z');

  // Case A: onlyIfPendingReboot=true and pending_reboot=0 -> skip & advance
  dbMod.db
    .prepare('UPDATE devices SET status = ?, pending_reboot = 0, reboot_schedule_json = ?, reboot_schedule_next_run_at = ?, reboot_schedule_last_run_at = NULL WHERE id = ?')
    .run(
      'online',
      JSON.stringify({
        enabled: true,
        frequency: 'daily',
        time: '03:00',
        timezone: 'UTC',
        skipIfOffline: true,
        onlyIfPendingReboot: true
      }),
      pastIso,
      devId
    );
  assert.equal(schedMod.processScheduledDeviceReboots(now), 0);
  const afterSkipPending = dbMod.db
    .prepare('SELECT reboot_schedule_next_run_at FROM devices WHERE id = ?')
    .get(devId) as { reboot_schedule_next_run_at: string };
  assert.equal(afterSkipPending.reboot_schedule_next_run_at, '2027-01-07T03:00:00.000Z');

  // Case B: skipIfOffline=true and status=offline -> skip & advance
  dbMod.db
    .prepare('UPDATE devices SET status = ?, pending_reboot = 1, reboot_schedule_json = ?, reboot_schedule_next_run_at = ?, reboot_schedule_last_run_at = NULL WHERE id = ?')
    .run(
      'offline',
      JSON.stringify({
        enabled: true,
        frequency: 'daily',
        time: '03:00',
        timezone: 'UTC',
        skipIfOffline: true,
        onlyIfPendingReboot: false
      }),
      pastIso,
      devId
    );
  assert.equal(schedMod.processScheduledDeviceReboots(now), 0);

  // Case C: online and due -> creates agent_tasks reboot entry & advances next_run_at
  dbMod.db
    .prepare('UPDATE devices SET status = ?, pending_reboot = 1, reboot_schedule_next_run_at = ?, reboot_schedule_last_run_at = NULL WHERE id = ?')
    .run('online', pastIso, devId);
  assert.equal(schedMod.processScheduledDeviceReboots(now), 1);

  const taskRow = dbMod.db
    .prepare("SELECT task_type, created_by, payload_json FROM agent_tasks WHERE device_id = ? ORDER BY created_at DESC LIMIT 1")
    .get(devId) as { task_type: string; created_by: string; payload_json: string };
  assert.equal(taskRow.task_type, 'script');
  assert.equal(taskRow.created_by, 'scheduler');
  const parsedPayload = JSON.parse(taskRow.payload_json);
  assert.equal(parsedPayload.action, 'reboot');
  assert.equal(parsedPayload.name, 'Scheduled Reboot');
});
