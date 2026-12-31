import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-task-activity-'));
process.env.DATA_DIR = path.join(tmpRoot, 'data');
process.env.BRANDING_DIR = path.join(tmpRoot, 'branding');
fs.mkdirSync(process.env.DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.BRANDING_DIR, { recursive: true });
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-task-activity-32b';
process.env.NODE_ENV = 'test';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');

const tenantA = 't-task-a';
const tenantB = 't-task-b';
const devA = 'dev-task-a';
let superHeaders: Record<string, string> = {};
let tenantBHeaders: Record<string, string> = {};

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      `INSERT INTO tenants (id, name, slug, contact_email, lifecycle_state)
       VALUES
         (?, 'Tenant Alpha', 'tenant-alpha', 'a@test.local', 'active'),
         (?, 'Tenant Beta', 'tenant-beta', 'b@test.local', 'active')`
    )
    .run(tenantA, tenantB);

  dbMod.db
    .prepare(
      `INSERT INTO devices (
         id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state,
         pending_reboot, pending_reboot_since, pending_reboot_reasons_json
       ) VALUES (?, 'node//task-a', ?, 'JOY-TEST-PC', 'windows', 'online', 'active', 1, '2026-12-30T10:00:00Z', '["Windows Update"]')`
    )
    .run(devA, tenantA);

  dbMod.db
    .prepare(
      `INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, exit_code, stderr, created_by, created_at)
       VALUES
         ('task-ota-1', ?, ?, 'self_update', '{"targetVersion":"3.6.2","secretToken":"SHOULD_NEVER_LEAK"}', 'queued', NULL, '', 'tyler', '2026-12-30T11:00:00Z'),
         ('task-scr-1', ?, ?, 'script', '{"scriptName":"Disk Cleanup"}', 'failed', 1, 'Access denied', 'tyler', '2026-12-30T09:00:00Z')`
    )
    .run(devA, tenantA, devA, tenantA);

  dbMod.db
    .prepare(
      `INSERT INTO patches (id, device_id, title, kb_id, category, severity, status, release_date)
       VALUES
         ('p-crit', ?, 'Cumulative Security Update', 'KB5001234', 'Security Updates', 'Critical', 'Pending', '2026-12-29'),
         ('p-mod', ?, 'Definition Update', 'KB5005678', 'Update Rollups', 'Moderate', 'Pending', '2026-12-28'),
         ('p-inst', ?, 'Servicing Stack Update', 'KB5009999', 'Security Updates', 'Important', 'Installed', '2026-12-20')`
    )
    .run(devA, devA, devA);

  dbMod.db
    .prepare(
      `INSERT INTO software_deployments (id, package_id, package_name, device_id, hostname, action, status, output, triggered_by, created_at)
       VALUES ('sd-run-1', 'pkg-1', '7-Zip', ?, 'JOY-TEST-PC', 'install', 'running', 'Downloading installer...', 'tyler', '2026-12-30T11:05:00Z')`
    )
    .run(devA);

  dbMod.db
    .prepare(
      `INSERT INTO scripts (id, name, description, language, code, category)
       VALUES ('scr-rem-1', 'Restart Spooler', 'Restarts spooler', 'powershell', 'Restart-Service Spooler', 'Remediation')`
    )
    .run();

  dbMod.db
    .prepare(
      `INSERT INTO remediation_logs (id, monitor_id, monitor_name, device_id, hostname, script_id, status, output, executed_at)
       VALUES ('rem-fail-1', 'mon-1', 'Spooler Watchdog', ?, 'JOY-TEST-PC', 'scr-rem-1', 'Failed', 'Service stuck stopping', '2026-12-30T10:30:00Z')`
    )
    .run(devA);

  dbMod.db
    .prepare(
      `INSERT INTO scheduled_automations (id, name, description, script_id, trigger_type, cron_expression, target_type, target_id, enabled, next_run_at, last_status, created_by)
       VALUES ('sched-1', 'Nightly Temp Cleanup', 'Clears temp files', 'scr-rem-1', 'cron', '0 3 * * *', 'tenant', ?, 1, '2026-12-31T03:00:00Z', 'Success', 'admin')`
    )
    .run(tenantA);

  const pwHash = await vault.hashPasswordScryptAsync('Str0ng!TaskPass99');
  dbMod.db
    .prepare(
      `INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_enabled, role_manual)
       VALUES
         ('u-super-task', 'supertask', 'super@task.test', 'super_admin', NULL, ?, 0, 1),
         ('u-tenant-b', 'tenantb', 'b@task.test', 'technician', ?, ?, 0, 1)`
    )
    .run(pwHash, tenantB, pwHash);

  const superSess = authMod.createUserSession('u-super-task', '127.0.0.1', 'test-agent', { mfaVerified: true });
  const tenantBSess = authMod.createUserSession('u-tenant-b', '127.0.0.1', 'test-agent', { mfaVerified: true });
  superHeaders = {
    cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(superSess.rawToken)}`,
    'x-vitrine-csrf': '1'
  };
  tenantBHeaders = {
    cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(tenantBSess.rawToken)}`,
    'x-vitrine-csrf': '1'
  };

  app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();
});

test.after(async () => {
  await app?.close();
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. Device overview task activity aggregates tasks, updates, reboot flags, patches, software, remediation, and schedules without leaking secrets', async () => {
  const res = await app.inject({
    method: 'GET',
    url: `/api/tasks/activity?deviceId=${encodeURIComponent(devA)}`,
    headers: superHeaders
  });
  assert.equal(res.statusCode, 200);
  const rawBody = res.body;
  assert.equal(rawBody.includes('SHOULD_NEVER_LEAK'), false, 'secretToken from payload_json must never leak');

  const { items, summary } = res.json() as {
    items: Array<Record<string, any>>;
    summary: { total: number; scheduled: number; pending: number; running: number; completed: number; failed: number };
  };

  // Running software_deployment should be ordered first
  assert.equal(items[0]?.id, 'sd-sd-run-1');
  assert.equal(items[0]?.kind, 'software_deploy');
  assert.equal(items[0]?.status, 'running');

  const byId = new Map(items.map((it) => [it.id, it]));
  assert.equal(byId.get('at-task-ota-1')?.kind, 'agent_update');
  assert.equal(byId.get('at-task-ota-1')?.action, 'Agent Update → v3.6.2');
  assert.equal(byId.get('at-task-ota-1')?.severity, 'warning');
  assert.equal(byId.get('at-task-ota-1')?.triggeredBy, 'tyler');

  assert.equal(byId.get('at-task-scr-1')?.kind, 'script');
  assert.equal(byId.get('at-task-scr-1')?.status, 'failed');
  assert.equal(byId.get('at-task-scr-1')?.severity, 'critical');
  assert.equal(byId.get('at-task-scr-1')?.action, 'Script: Disk Cleanup');

  assert.equal(byId.get(`cond-reboot-${devA}`)?.kind, 'pending_reboot');
  assert.equal(byId.get(`cond-reboot-${devA}`)?.severity, 'warning');
  assert.equal(byId.get(`cond-reboot-${devA}`)?.status, 'pending');
  assert.match(String(byId.get(`cond-reboot-${devA}`)?.output || ''), /Windows Update/);

  assert.equal(byId.get('patch-p-crit')?.kind, 'os_patch');
  assert.equal(byId.get('patch-p-crit')?.severity, 'critical');
  assert.equal(byId.get('patch-p-crit')?.status, 'pending');

  assert.equal(byId.get('patch-p-mod')?.severity, 'warning');
  assert.equal(byId.get('patch-p-inst')?.status, 'completed');
  assert.equal(byId.get('patch-p-inst')?.severity, 'success');

  assert.equal(byId.get('rem-rem-fail-1')?.kind, 'remediation');
  assert.equal(byId.get('rem-rem-fail-1')?.status, 'failed');
  assert.equal(byId.get('rem-rem-fail-1')?.severity, 'high');

  assert.equal(byId.get(`sched-sched-1-${devA}`)?.kind, 'scheduled_script');
  assert.equal(byId.get(`sched-sched-1-${devA}`)?.status, 'scheduled');

  // Verify summary counts: 1 running (sd-run-1), 1 scheduled (sched-1), 4 pending (ota, reboot, p-crit, p-mod), 1 completed (p-inst), 2 failed (scr-1, rem-fail-1)
  assert.equal(summary.total, 9);
  assert.equal(summary.running, 1);
  assert.equal(summary.scheduled, 1);
  assert.equal(summary.pending, 4);
  assert.equal(summary.completed, 1);
  assert.equal(summary.failed, 2);
});

test('2. Tenant B technician cannot view Tenant A device task activity', async () => {
  const res = await app.inject({
    method: 'GET',
    url: `/api/tasks/activity?deviceId=${encodeURIComponent(devA)}`,
    headers: tenantBHeaders
  });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.equal(body.items.length, 0);
  assert.equal(body.summary.total, 0);
});
