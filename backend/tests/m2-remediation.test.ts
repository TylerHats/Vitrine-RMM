import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-m2-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-m2-remediation-32b';
process.env.VITRINE_SETUP_CODE = 'TEST-M2-CODE-0001';
process.env.VITRINE_DISABLE_GIT_SELF_PULL = 'true';
process.env.SEED_DEMO_DATA = 'true';
process.env.ENABLE_LAB_DEMO = 'true';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let authMod: typeof import('../src/services/auth/index.js');
let auditMod: typeof import('../src/services/audit/index.js');
let deviceExecMod: typeof import('../src/services/agent/deviceExecutor.js');
let socketHubMod: typeof import('../src/services/agent/socketHub.js');
let policyMod: typeof import('../src/services/policy/index.js');
let signingMod: typeof import('../src/services/signing/index.js');
let osvMod: typeof import('../src/services/vulnerability/osv.js');
let itflowMod: typeof import('../src/services/itflow/index.js');
let checkinMod: typeof import('../src/services/agent/checkinProcessor.js');
let meshMod: typeof import('../src/services/meshcentral/index.js');
let backupMod: typeof import('../src/services/backup/index.js');
let updaterMod: typeof import('../src/services/updater/index.js');
let agentSlotsMod: typeof import('../src/services/updater/agentSlots.js');
let agentRolloutMod: typeof import('../src/services/updater/agentRollout.js');

let superAdminCookie = '';
let superAdminId = '';
let baseTenantId = 't-m2-acme';
let secondTenantId = 't-m2-beta';
let siteAId = 's-m2-hq';
let siteBId = 's-m2-beta';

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

async function createVerifiedUserCookie(opts: {
  id: string;
  username: string;
  email: string;
  role: string;
  tenantId?: string | null;
  customRoleId?: string | null;
}): Promise<string> {
  const pw = 'Str0ng!M2TestPass99';
  const pwHash = await vault.hashPasswordScryptAsync(pw);
  const totpSecret = vault.generateRandomBase32(20);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO users (
        id, username, email, role, tenant_id, custom_role_id, password_hash, totp_secret, totp_enabled, totp_confirmed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)`
    )
    .run(
      opts.id,
      opts.username,
      opts.email,
      opts.role,
      opts.tenantId ?? null,
      opts.customRoleId ?? null,
      pwHash,
      vault.encryptVaultSecret(totpSecret)
    );

  const loginRes = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { username: opts.username, password: pw }
  });
  assert.equal(loginRes.statusCode, 200);
  const loginBody = loginRes.json() as any;
  const step = Math.floor(Date.now() / 1000 / 30);
  const code = vault.generateTotpForStep(totpSecret, step);
  if (loginBody.mfaRequired && loginBody.mfaChallengeToken) {
    const mfaRes = await app.inject({
      method: 'POST',
      url: '/api/auth/login/verify-mfa',
      payload: { mfaChallengeToken: loginBody.mfaChallengeToken, code }
    });
    assert.equal(mfaRes.statusCode, 200);
    return extractCookie(mfaRes.headers['set-cookie'], 'vitrine_session');
  }
  const cookie = extractCookie(loginRes.headers['set-cookie'], 'vitrine_session');
  const stepUpRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie, 'x-vitrine-csrf': '1' },
    payload: { code }
  });
  assert.equal(stepUpRes.statusCode, 200);
  return cookie;
}

class MockAgentSocket extends EventEmitter {
  public readyState = 1;
  public bufferedAmount = 0;
  public sentJson: Array<Record<string, any>> = [];
  public closeArgs: { code?: number; reason?: string } | null = null;
  public onJsonSent?: (msg: Record<string, any>) => void;

  public send(data: string | Buffer): void {
    const parsed = JSON.parse(String(data)) as Record<string, any>;
    this.sentJson.push(parsed);
    this.onJsonSent?.(parsed);
  }
  public ping(): void {}
  public close(code?: number, reason?: string): void {
    this.readyState = 3;
    this.closeArgs = { code, reason };
    this.emit('close');
  }
  public terminate(): void {
    this.readyState = 3;
    this.emit('close');
  }
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  authMod = await import('../src/services/auth/index.js');
  auditMod = await import('../src/services/audit/index.js');
  deviceExecMod = await import('../src/services/agent/deviceExecutor.js');
  socketHubMod = await import('../src/services/agent/socketHub.js');
  policyMod = await import('../src/services/policy/index.js');
  signingMod = await import('../src/services/signing/index.js');
  osvMod = await import('../src/services/vulnerability/osv.js');
  itflowMod = await import('../src/services/itflow/index.js');
  checkinMod = await import('../src/services/agent/checkinProcessor.js');
  meshMod = await import('../src/services/meshcentral/index.js');
  backupMod = await import('../src/services/backup/index.js');
  updaterMod = await import('../src/services/updater/index.js');
  agentSlotsMod = await import('../src/services/updater/agentSlots.js');
  agentRolloutMod = await import('../src/services/updater/agentRollout.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  const { registerApiRoutes } = await import('../src/routes/api.js');
  app = Fastify({ bodyLimit: 16 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  // Bootstrap initial super admin with verified TOTP
  const setupRes = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: {
      setupCode: 'TEST-M2-CODE-0001',
      username: 'm2admin',
      email: 'm2admin@acme.test',
      password: 'Str0ng!M2AdminPassword99'
    }
  });
  assert.equal(setupRes.statusCode, 200);
  const setupBody = setupRes.json() as any;
  superAdminCookie = extractCookie(setupRes.headers['set-cookie'], 'vitrine_session');
  const step = Math.floor(Date.now() / 1000 / 30);
  const mfaRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { code: vault.generateTotpForStep(setupBody.totpSecret, step), totpOnly: true }
  });
  assert.equal(mfaRes.statusCode, 200);
  superAdminId = (dbMod.db.prepare("SELECT id FROM users WHERE username = 'm2admin'").get() as { id: string }).id;

  dbMod.db
    .prepare("INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'M2 Acme', 'm2-acme', 'ops@acme.test', 'active')")
    .run(baseTenantId);
  dbMod.db
    .prepare("INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'M2 Beta', 'm2-beta', 'ops@beta.test', 'active')")
    .run(secondTenantId);
  dbMod.db
    .prepare("INSERT OR IGNORE INTO sites (id, tenant_id, name, subnet) VALUES (?, ?, 'HQ', '192.168.10.0/24')")
    .run(siteAId, baseTenantId);
  dbMod.db
    .prepare("INSERT OR IGNORE INTO sites (id, tenant_id, name, subnet) VALUES (?, ?, 'Beta Branch', '10.20.0.0/24')")
    .run(siteBId, secondTenantId);
});

test.after(async () => {
  try {
    osvMod?.setOsvFetcherForTests(null);
  } catch {}
  try {
    await app?.close();
  } catch {}
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. Zero-mock removal: seedDemoDataset, /api/demo/seed, and /simulate-checkin are completely gone', async () => {
  assert.equal((dbMod as any).seedDemoDataset, undefined);
  const demoTenants = dbMod.db
    .prepare("SELECT id FROM tenants WHERE id IN ('t-apex', 't-nexus')")
    .all();
  assert.equal(demoTenants.length, 0);

  const seedRes = await app.inject({
    method: 'POST',
    url: '/api/demo/seed',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
  });
  assert.equal(seedRes.statusCode, 404);

  const simRes = await app.inject({
    method: 'POST',
    url: '/api/devices/dev-nonexistent/simulate-checkin',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { triggerType: 'wake_checkin' }
  });
  assert.equal(simRes.statusCode, 404);
});

test('2. Cache consistency: v3Routes mutations invalidate process/service/registry/task caches & file delete prefix-purges nested cache', async () => {
  const devId = 'dev-m2-cache-win';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, lifecycle_state)
       VALUES (?, ?, ?, ?, 'M2-CACHE-WIN', 'windows', 'online', 'active')`
    )
    .run(devId, `node//${devId}`, baseTenantId, siteAId);

  const execAny = deviceExecMod.deviceExecutor as any;
  const calls: string[] = [];
  let processRun = 0;
  let serviceRun = 0;
  let taskRun = 0;
  let regRun = 0;

  const origExec = execAny.executeCommandOnNode.bind(execAny);
  execAny.executeCommandOnNode = async (_id: string, cmd: string) => {
    calls.push(cmd);
    if (cmd.includes('Get-Process')) {
      processRun++;
      return {
        live: true,
        exitCode: 0,
        output: JSON.stringify(processRun === 1 ? [{ Id: 9999, ProcessName: 'ping', CpuSec: 0, MemMb: 2, Threads: 1 }] : [])
      };
    }
    if (cmd.includes('Get-Service')) {
      serviceRun++;
      return {
        live: true,
        exitCode: 0,
        output: JSON.stringify([{ Name: 'Spooler', DisplayName: 'Print Spooler', StatusStr: 'Running', StartStr: serviceRun === 1 ? 'Manual' : 'Automatic' }])
      };
    }
    if (cmd.includes('Write-Output "__VJ_START__"; Get-ScheduledTask')) {
      taskRun++;
      return {
        live: true,
        exitCode: 0,
        output: JSON.stringify(taskRun === 1 ? [{ TaskName: 'LabTask', TaskPath: '\\Vitrine\\', StateStr: 'Ready' }] : [])
      };
    }
    if (cmd.includes('Get-ChildItem -LiteralPath') && cmd.includes('PSChildName')) {
      regRun++;
      return {
        live: true,
        exitCode: 0,
        output: JSON.stringify({
          subkeys: [],
          values: [{ path: 'HKLM\\SOFTWARE\\LabTest', name: 'Mode', type: 'REG_SZ', value: regRun === 1 ? 'v1' : 'v2' }]
        })
      };
    }
    return { live: true, exitCode: 0, output: 'OK' };
  };

  try {
    // 1) Process cache invalidated on kill-tree
    const p1 = await deviceExecMod.deviceExecutor.getProcesses(devId);
    assert.equal(p1.length, 1);
    assert.equal((await deviceExecMod.deviceExecutor.getProcesses(devId)).length, 1);
    assert.equal(processRun, 1);

    const killRes = await app.inject({
      method: 'POST',
      url: `/api/devices/${devId}/processes/9999/kill-tree`,
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
    });
    assert.equal(killRes.statusCode, 200);
    const p2 = await deviceExecMod.deviceExecutor.getProcesses(devId);
    assert.equal(p2.length, 0);
    assert.equal(processRun, 2);

    // 2) Service cache invalidated on startup-type
    const s1 = await deviceExecMod.deviceExecutor.getServices(devId);
    assert.equal(s1[0].startType, 'Manual');
    const svcMut = await app.inject({
      method: 'POST',
      url: `/api/devices/${devId}/services/Spooler/startup-type`,
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { startupType: 'Automatic' }
    });
    assert.equal(svcMut.statusCode, 200);
    const s2 = await deviceExecMod.deviceExecutor.getServices(devId);
    assert.equal(s2[0].startType, 'Automatic');
    assert.equal(serviceRun, 2);

    // 3) Registry cache normalization (case + trailing slash) & invalidation on value-full / delete
    const r1 = await deviceExecMod.deviceExecutor.getRegistryKeys('HKLM\\SOFTWARE\\LabTest\\', devId);
    assert.equal(r1.values[0].value, 'v1');
    const rCached = await deviceExecMod.deviceExecutor.getRegistryKeys('hklm\\software\\labtest', devId);
    assert.equal(rCached.values[0].value, 'v1');
    assert.equal(regRun, 1);

    const regMut = await app.inject({
      method: 'POST',
      url: `/api/devices/${devId}/registry/value-full`,
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { path: 'hklm\\software\\labtest', name: 'Mode', type: 'REG_SZ', value: 'v2' }
    });
    assert.equal(regMut.statusCode, 200);
    const r2 = await deviceExecMod.deviceExecutor.getRegistryKeys('HKLM\\SOFTWARE\\LabTest', devId);
    assert.equal(r2.values[0].value, 'v2');
    assert.equal(regRun, 2);

    const regDel = await app.inject({
      method: 'DELETE',
      url: `/api/devices/${devId}/registry/key?path=${encodeURIComponent('HKLM\\SOFTWARE\\LabTest')}`,
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
    });
    assert.equal(regDel.statusCode, 200);
    await deviceExecMod.deviceExecutor.getRegistryKeys('HKLM\\SOFTWARE\\LabTest', devId);
    assert.equal(regRun, 3);

    // 4) Task cache invalidated on create / update / delete + ?taskPath= support & manageScheduledTask -TaskPath
    const t1 = await deviceExecMod.deviceExecutor.getScheduledTasks(devId);
    assert.equal(t1.length, 1);
    const tCreate = await app.inject({
      method: 'POST',
      url: `/api/devices/${devId}/tasks/create`,
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { name: 'LabTask', command: 'cmd.exe', arguments: '/c echo ok' }
    });
    assert.equal(tCreate.statusCode, 200);
    await deviceExecMod.deviceExecutor.getScheduledTasks(devId);
    assert.equal(taskRun, 2);

    await deviceExecMod.deviceExecutor.manageScheduledTask(devId, 'LabTask', 'run', 'm2admin', '\\Vitrine\\');
    assert.ok(calls.some((c) => c.includes("Start-ScheduledTask -TaskName 'LabTask' -TaskPath '\\Vitrine\\'")));
    assert.equal(taskRun, 3);

    await deviceExecMod.deviceExecutor.manageScheduledTask(devId, 'LabTask', 'run', 'm2admin');
    assert.ok(calls.some((c) => c.includes('Get-ScheduledTask -TaskName') && c.includes('Start-ScheduledTask -InputObject $__t')));
    assert.equal(taskRun, 4);

    const tDel = await app.inject({
      method: 'DELETE',
      url: `/api/devices/${devId}/tasks/LabTask?taskPath=${encodeURIComponent('\\Vitrine\\')}`,
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
    });
    assert.equal(tDel.statusCode, 200);
    const t2 = await deviceExecMod.deviceExecutor.getScheduledTasks(devId);
    assert.equal(t2.length, 0);
    assert.equal(taskRun, 5);

    // 5) manageFile delete prefix-invalidates nested child dir/content caches without touching siblings
    execAny.fileCache.set(`${devId}::C:\\Temp`, [{ name: 'Sub', path: 'C:\\Temp\\Sub', size: 0, isDirectory: true, modified: '', permissions: '' }]);
    execAny.fileCache.set(`${devId}::C:\\Temp\\Sub`, [{ name: 'a.txt', path: 'C:\\Temp\\Sub\\a.txt', size: 5, isDirectory: false, modified: '', permissions: '' }]);
    execAny.fileCache.set(`${devId}::C:\\Temp\\Sub\\Deep`, []);
    execAny.fileCache.set(`${devId}::C:\\Temp\\SubSibling`, [{ name: 'keep.txt', path: 'C:\\Temp\\SubSibling\\keep.txt', size: 4, isDirectory: false, modified: '', permissions: '' }]);
    execAny.fileContentCache.set(`${devId}::C:\\Temp\\Sub\\a.txt`, Buffer.from('hello'));
    execAny.fileContentCache.set(`${devId}::C:\\Temp\\SubSibling\\keep.txt`, Buffer.from('keep'));

    await deviceExecMod.deviceExecutor.manageFile(devId, 'C:\\Temp', 'delete', 'Sub', 0, undefined, 'm2admin');
    assert.equal(execAny.fileCache.get(`${devId}::C:\\Temp\\Sub`), undefined);
    assert.equal(execAny.fileCache.get(`${devId}::C:\\Temp\\Sub\\Deep`), undefined);
    assert.equal(execAny.fileContentCache.get(`${devId}::C:\\Temp\\Sub\\a.txt`), undefined);
    assert.ok(execAny.fileCache.get(`${devId}::C:\\Temp\\SubSibling`), 'sibling directory cache must remain intact');
    assert.ok(execAny.fileContentCache.get(`${devId}::C:\\Temp\\SubSibling\\keep.txt`), 'sibling file buffer must remain intact');
  } finally {
    execAny.executeCommandOnNode = origExec;
  }
});

test('3. Security hardening: scripts:run RBAC, GET /api/settings safe projection, and GET /api/audit-logs/verify', async () => {
  const devId = 'dev-m2-rbac';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, lifecycle_state)
       VALUES (?, ?, ?, ?, 'M2-RBAC-WIN', 'windows', 'online', 'active')`
    )
    .run(devId, `node//${devId}`, baseTenantId, siteAId);

  const noScriptsRoleId = 'role-m2-no-scripts';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO custom_roles (id, name, description, base_tier, permissions_json, allowed_tenant_ids_json, is_system)
       VALUES (?, 'M2 Device Mgr No Scripts', 'No scripts:run', 'technician', ?, '["*"]', 0)`
    )
    .run(noScriptsRoleId, JSON.stringify(['devices:read', 'devices:manage', 'remote:connect']));

  const noScriptsCookie = await createVerifiedUserCookie({
    id: 'u-m2-noscripts',
    username: 'm2_noscripts',
    email: 'noscripts@acme.test',
    role: 'technician',
    customRoleId: noScriptsRoleId
  });

  const mutChecks: Array<{ method: 'POST' | 'PUT' | 'DELETE'; url: string; payload?: any }> = [
    { method: 'POST', url: `/api/devices/${devId}/tasks/create`, payload: { name: 'Evil', command: 'whoami' } },
    { method: 'PUT', url: `/api/devices/${devId}/tasks/update`, payload: { name: 'Evil', command: 'whoami' } },
    { method: 'DELETE', url: `/api/devices/${devId}/tasks/Evil` },
    { method: 'POST', url: `/api/devices/${devId}/startup-items`, payload: { name: 'Evil', command: 'whoami' } },
    { method: 'DELETE', url: `/api/devices/${devId}/startup-items`, payload: { name: 'Evil' } },
    { method: 'POST', url: `/api/devices/${devId}/processes/1234/kill-tree` }
  ];

  for (const chk of mutChecks) {
    const res = await app.inject({
      method: chk.method,
      url: chk.url,
      headers: { cookie: noScriptsCookie, 'x-vitrine-csrf': '1' },
      payload: chk.payload
    });
    assert.equal(res.statusCode, 403, `${chk.method} ${chk.url} must require scripts:run`);
    assert.equal(res.json().requiredPermission, 'scripts:run');
  }

  // Settings projection: Super Admin sees full infra fields; technician sees minimal UI-safe projection only
  dbMod.db
    .prepare(
      `UPDATE settings SET backup_offsite_bucket = 'secret-s3-bucket', siem_endpoint_url = 'https://siem.internal',
       smtp_host = 'smtp.internal', oidc_issuer_url = 'https://idp.internal', code_signing_url = 'http://10.10.10.20:5000/sign',
       itflow_url = 'https://psa.internal', amt_mps_fqdn = 'amt.internal', brand_name = 'M2 Brand' WHERE id = 1`
    )
    .run();

  const techSettingsRes = await app.inject({
    method: 'GET',
    url: '/api/settings',
    headers: { cookie: noScriptsCookie }
  });
  assert.equal(techSettingsRes.statusCode, 200);
  const techSettings = techSettingsRes.json() as Record<string, any>;
  assert.equal(techSettings.brand_name, 'M2 Brand');
  assert.ok('enabled_modules' in techSettings);
  assert.equal(techSettings.backup_offsite_bucket, undefined);
  assert.equal(techSettings.siem_endpoint_url, undefined);
  assert.equal(techSettings.smtp_host, undefined);
  assert.equal(techSettings.oidc_issuer_url, undefined);
  assert.equal(techSettings.code_signing_url, undefined);
  assert.equal(techSettings.itflow_url, undefined);
  assert.equal(techSettings.amt_mps_fqdn, undefined);

  const adminSettingsRes = await app.inject({
    method: 'GET',
    url: '/api/settings',
    headers: { cookie: superAdminCookie }
  });
  assert.equal(adminSettingsRes.statusCode, 200);
  const adminSettings = adminSettingsRes.json() as Record<string, any>;
  assert.equal(adminSettings.backup_offsite_bucket, 'secret-s3-bucket');
  assert.equal(adminSettings.siem_endpoint_url, 'https://siem.internal');
  assert.equal(adminSettingsRes.headers.etag, undefined);
  assert.match(String(adminSettingsRes.headers['cache-control'] || ''), /no-store/);
  assert.match(String(adminSettingsRes.headers['cache-control'] || ''), /no-cache/);
  assert.equal(adminSettingsRes.headers.pragma, 'no-cache');
  assert.equal(adminSettingsRes.headers.expires, '0');

  // R5 strict no-cache policy: GET /api/settings and GET /api/devices never return ETag or 304 Not Modified
  const settingsNo304 = await app.inject({
    method: 'GET',
    url: '/api/settings',
    headers: { cookie: noScriptsCookie, 'if-none-match': '"stale-etag"' }
  });
  assert.equal(settingsNo304.statusCode, 200);

  const devRes = await app.inject({
    method: 'GET',
    url: '/api/devices',
    headers: { cookie: noScriptsCookie }
  });
  assert.equal(devRes.statusCode, 200);
  assert.equal(devRes.headers.etag, undefined);
  assert.match(String(devRes.headers['cache-control'] || ''), /no-store/);
  const devNo304 = await app.inject({
    method: 'GET',
    url: '/api/devices',
    headers: { cookie: noScriptsCookie, 'if-none-match': '"stale-etag"' }
  });
  assert.equal(devNo304.statusCode, 200);

  // Audit verify permissions: global auditor allowed, scoped auditor & technician blocked
  const globalAudCookie = await createVerifiedUserCookie({
    id: 'u-m2-aud-global',
    username: 'm2_aud_global',
    email: 'aud.global@acme.test',
    role: 'auditor',
    tenantId: null
  });
  const scopedAudCookie = await createVerifiedUserCookie({
    id: 'u-m2-aud-scoped',
    username: 'm2_aud_scoped',
    email: 'aud.scoped@acme.test',
    role: 'auditor',
    tenantId: baseTenantId
  });

  const adminVerify = await app.inject({ method: 'GET', url: '/api/audit-logs/verify', headers: { cookie: superAdminCookie } });
  assert.equal(adminVerify.statusCode, 200);
  const globalAudVerify = await app.inject({ method: 'GET', url: '/api/audit-logs/verify', headers: { cookie: globalAudCookie } });
  assert.equal(globalAudVerify.statusCode, 200);
  const scopedAudVerify = await app.inject({ method: 'GET', url: '/api/audit-logs/verify', headers: { cookie: scopedAudCookie } });
  assert.equal(scopedAudVerify.statusCode, 403);
  const techVerify = await app.inject({ method: 'GET', url: '/api/audit-logs/verify', headers: { cookie: noScriptsCookie } });
  assert.equal(techVerify.statusCode, 403);
});

test('4. Clear signed template cache purges signed-agents/ and signingConfigFingerprint invalidates stale signed cache', async () => {
  const signedTplDir = path.join(tmpDataDir, 'signed-agent-templates');
  const signedAgentsDir = path.join(tmpDataDir, 'signed-agents');
  fs.mkdirSync(signedTplDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(signedAgentsDir, { recursive: true, mode: 0o700 });

  const tplFile = path.join(signedTplDir, 'vitrine-companion-template.exe');
  const brandedFile = path.join(signedAgentsDir, 'vitrine-companion-deadbeef.signed.exe');
  const symlinkTarget = path.join(tmpRoot, 'keep-target.txt');
  fs.writeFileSync(symlinkTarget, 'do-not-delete');
  const symPath = path.join(signedAgentsDir, 'skip-symlink.exe');
  fs.writeFileSync(tplFile, 'tpl');
  fs.writeFileSync(brandedFile, 'branded');
  fs.symlinkSync(symlinkTarget, symPath);

  signingMod.codeSigningService.clearSignedTemplateCache();
  assert.equal(fs.existsSync(tplFile), false);
  assert.equal(fs.existsSync(brandedFile), false);
  assert.equal(fs.existsSync(symPath), true, 'symlinks must be skipped');
  assert.equal(fs.existsSync(symlinkTarget), true);

  // Signing config fingerprint changes when api key or auth mode changes
  dbMod.db
    .prepare("UPDATE settings SET code_signing_url = 'http://127.0.0.1:5000/sign', code_signing_auth_mode = 'bearer', code_signing_api_key = ? WHERE id = 1")
    .run(vault.encryptVaultSecret('key-alpha'));
  const fp1 = signingMod.codeSigningService.getSigningConfigFingerprint();
  dbMod.db
    .prepare("UPDATE settings SET code_signing_api_key = ? WHERE id = 1")
    .run(vault.encryptVaultSecret('key-beta'));
  const fp2 = signingMod.codeSigningService.getSigningConfigFingerprint();
  assert.notEqual(fp1, fp2);
});

test('5. Device policy tier precedence + PATCH /api/devices/:id/site & /role push tray config', async () => {
  const devId = 'dev-m2-policy-tier';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, device_role, lifecycle_state)
       VALUES (?, ?, ?, ?, 'M2-POL-WIN', 'windows', 'online', 'Workstation', 'active')`
    )
    .run(devId, `node//${devId}`, baseTenantId, siteAId);

  dbMod.db.prepare("UPDATE policies SET telemetry_interval_sec = 60 WHERE tier = 'global'").run();
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO policies (id, name, tier, target_id, telemetry_interval_sec, overrides_json)
       VALUES ('pol-m2-client', 'Client Override', 'client', ?, 45, '["telemetry_interval_sec"]')`
    )
    .run(baseTenantId);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO policies (id, name, tier, target_id, telemetry_interval_sec, overrides_json)
       VALUES ('pol-m2-site', 'Site Override', 'site', ?, 30, '["telemetry_interval_sec"]')`
    )
    .run(siteAId);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO policies (id, name, tier, target_id, telemetry_interval_sec, overrides_json)
       VALUES ('pol-m2-role', 'Role Override', 'role', 'Workstation', 20, '["telemetry_interval_sec"]')`
    )
    .run();
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO policies (id, name, tier, target_id, telemetry_interval_sec, overrides_json)
       VALUES ('pol-m2-device', 'Device Override', 'device', ?, 10, '["telemetry_interval_sec"]')`
    )
    .run(devId);

  const eff = policyMod.resolveEffectiveDevicePolicy(devId);
  assert.equal(eff.telemetryIntervalSec, 10);
  assert.equal(eff.inheritanceChain[eff.inheritanceChain.length - 1]?.tier, 'device');

  // Attach mock WSS socket and verify PATCH /role and PATCH /site push tray_config
  const sock = new MockAgentSocket();
  socketHubMod.agentSocketHub.handleConnection(sock as any, {
    headers: { 'x-vitrine-device-id': devId, 'x-vitrine-agent-token': 'bad' },
    query: {},
    ip: '127.0.0.1'
  } as any);
  // Register session directly via hub map for pushTrayConfigIfConnected verification
  const rawTok = 'tok-m2-wss-tray-push';
  dbMod.db
    .prepare('UPDATE devices SET agent_auth_token = ?, agent_token_hash = ? WHERE id = ?')
    .run(vault.encryptVaultSecret(rawTok), vault.computeAgentTokenHash(rawTok), devId);
  const liveSock = new MockAgentSocket();
  socketHubMod.agentSocketHub.handleConnection(liveSock as any, {
    headers: { 'x-vitrine-device-id': devId, 'x-vitrine-agent-token': rawTok },
    query: {},
    ip: '127.0.0.1'
  } as any);

  const rolePatch = await app.inject({
    method: 'PATCH',
    url: `/api/devices/${devId}/role`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { device_role: 'Database Server' }
  });
  assert.equal(rolePatch.statusCode, 200);
  assert.ok(liveSock.sentJson.some((m) => m.type === 'tray_config'), 'PATCH /role must push tray_config');

  liveSock.sentJson.length = 0;
  // Cross-tenant site rejected with 400
  const badSitePatch = await app.inject({
    method: 'PATCH',
    url: `/api/devices/${devId}/site`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { site_id: siteBId }
  });
  assert.equal(badSitePatch.statusCode, 400);

  // Valid site clear & reassign pushes tray_config
  const clearSitePatch = await app.inject({
    method: 'PATCH',
    url: `/api/devices/${devId}/site`,
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { site_id: null }
  });
  assert.equal(clearSitePatch.statusCode, 200);
  assert.equal(clearSitePatch.json().site_id, null);
  assert.ok(liveSock.sentJson.some((m) => m.type === 'tray_config'), 'PATCH /site must push tray_config');

  socketHubMod.agentSocketHub.disconnectDevice(devId, 1000, 'test done');
  dbMod.db.prepare("DELETE FROM policies WHERE id LIKE 'pol-m2-%'").run();
});

test('6. OSV.dev chunks querybatch into 200-package batches & adaptively splits oversized responses', async () => {
  const devId = 'dev-m2-osv-chunk';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, os_version, status, lifecycle_state)
       VALUES (?, ?, ?, 'm2-ubuntu', 'linux', 'Ubuntu 24.04.1 LTS', 'online', 'active')`
    )
    .run(devId, `node//${devId}`, baseTenantId);
  dbMod.db.prepare('DELETE FROM software_inventory WHERE device_id = ?').run(devId);
  const insSw = dbMod.db.prepare(
    `INSERT INTO software_inventory (id, device_id, name, version, source_name, source_version, package_manager)
     VALUES (?, ?, ?, ?, ?, ?, 'apt')`
  );
  dbMod.db.transaction(() => {
    for (let i = 0; i < 450; i++) {
      insSw.run(`sw-m2-${i}`, devId, `pkg-${i}`, '1.0.0-1', `src-${i}`, '1.0.0-1');
    }
  })();

  const batchSizes: number[] = [];
  osvMod.resetOsvClientStateForTests();
  osvMod.setOsvFetcherForTests(async (url, init) => {
    if (url.endsWith('/v1/querybatch')) {
      const parsed = JSON.parse(init.body || '{}');
      const len = parsed.queries.length;
      batchSizes.push(len);
      // Simulate >32MiB error if a batch has more than 120 items to test adaptive split too!
      if (len > 120) {
        throw new Error('Outbound response exceeded 33554432 bytes limit');
      }
      return { status: 200, json: () => ({ results: parsed.queries.map(() => ({ vulns: [] })) }) };
    }
    return { status: 200, json: () => ({}) };
  });

  const res = await osvMod.checkDeviceSoftwareVulnerabilities(devId, { force: true });
  assert.equal(res.status, 'checked');
  // Initial chunks of 200, 200, 50; the two 200s adaptively split into 100 + 100
  assert.deepEqual(batchSizes, [200, 100, 100, 200, 100, 100, 50]);
  osvMod.setOsvFetcherForTests(null);
});

test('7. Migration Wizard Bug #1 (no meshcentral_enabled) & Bug #2 (VITRINE_ALLOW_LOOPBACK_INTEGRATIONS / VITRINE_PUBLIC_URL)', async () => {
  const origDiscover = meshMod.meshBridge.discoverServerResources.bind(meshMod.meshBridge);
  const origReconnect = meshMod.meshBridge.reconnectAndWait.bind(meshMod.meshBridge);
  meshMod.meshBridge.discoverServerResources = async () => ({
    reachable: true,
    authenticated: true,
    source: 'live_ws_control',
    latencyMs: 5,
    agents: []
  }) as any;
  meshMod.meshBridge.reconnectAndWait = async () => true;

  const prevLoop = process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
  const prevPub = process.env.VITRINE_PUBLIC_URL;
  try {
    const discRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral/disconnect',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { clearCredentials: true }
    });
    assert.equal(discRes.statusCode, 200);
    assert.equal(discRes.json().success, true);

    const impRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral/import',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { url: 'https://127.0.0.1:4430', apiToken: 'tok:pass', allowSelfSigned: true }
    });
    assert.equal(impRes.statusCode, 200);
    assert.equal(impRes.json().success, true);

    // Bug #2: deploy respects VITRINE_ALLOW_LOOPBACK_INTEGRATIONS and VITRINE_PUBLIC_URL
    delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    delete process.env.VITRINE_PUBLIC_URL;
    const blockedDeploy = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral2/deploy',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { deviceIds: [], vitrineServerUrl: 'https://127.0.0.1:8443' }
    });
    assert.equal(blockedDeploy.statusCode, 400);

    process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
    const allowedByLoopback = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral2/deploy',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { deviceIds: [], vitrineServerUrl: 'https://127.0.0.1:8443' }
    });
    assert.equal(allowedByLoopback.statusCode, 200);

    delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    process.env.VITRINE_PUBLIC_URL = 'https://127.0.0.1:9443';
    const allowedByPublicUrl = await app.inject({
      method: 'POST',
      url: '/api/migrations/meshcentral2/deploy',
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
      payload: { deviceIds: [], vitrineServerUrl: 'https://127.0.0.1:9443' }
    });
    assert.equal(allowedByPublicUrl.statusCode, 200);
  } finally {
    meshMod.meshBridge.discoverServerResources = origDiscover;
    meshMod.meshBridge.reconnectAndWait = origReconnect;
    meshMod.meshBridge.disconnect();
    dbMod.db.prepare("UPDATE settings SET meshcentral_url = '', meshcentral_api_token = '' WHERE id = 1").run();
    if (prevLoop === undefined) delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    else process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = prevLoop;
    if (prevPub === undefined) delete process.env.VITRINE_PUBLIC_URL;
    else process.env.VITRINE_PUBLIC_URL = prevPub;
  }
});

test('8. Quirks: ITFlow UTC timestamps + header-only auth, AMT key alias, Approvals camelCase, QS clean retire, multi-homed IP, async PE verify', async () => {
  // ITFlow UTC normalization
  const utcIso = itflowMod.normalizeItflowTimestampToUtc('2026-12-29T00:15:57-05:00');
  assert.equal(utcIso, '2026-12-29 05:15:57');
  const utcZ = itflowMod.normalizeItflowTimestampToUtc('2026-12-29T05:15:57Z');
  assert.equal(utcZ, '2026-12-29 05:15:57');

  // ITFlow POST body no longer leaks api_key (sent in X-API-Key header)
  const seenBodies: any[] = [];
  const seenHeaders: any[] = [];
  const mockItflow = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seenHeaders.push(req.headers);
      try {
        seenBodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {}
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: 'True', insert_id: 91 }));
    });
  });
  await new Promise<void>((r) => mockItflow.listen(0, '127.0.0.1', () => r()));
  const port = (mockItflow.address() as { port: number }).port;
  const prevLoop = process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
  try {
    process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
    dbMod.db
      .prepare('UPDATE settings SET itflow_url = ?, itflow_api_key = ?, itflow_enabled = 1 WHERE id = 1')
      .run(`http://127.0.0.1:${port}`, vault.encryptVaultSecret('itflow-hdr-secret'));
    dbMod.db
      .prepare(
        `INSERT OR REPLACE INTO psa_tickets (id, ticket_number, title, client_name, status, priority, external_provider, external_ticket_id, external_client_id)
         VALUES ('tkt-m2-itf', 'TKT-M2-1', 'Header Test', 'Acme', 'Open', 'Medium', 'itflow', '88', 2)`
      )
      .run();
    await itflowMod.addItflowTicketNote({ localTicketId: 'tkt-m2-itf', author: 'tech', body: 'hi' });
    assert.equal(seenHeaders[0]['x-api-key'], 'itflow-hdr-secret');
    assert.equal(seenBodies[0].api_key, undefined);
  } finally {
    mockItflow.close();
    if (prevLoop === undefined) delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    else process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = prevLoop;
  }

  // AMT key alias amt_mps_tls_key_pem
  const amtSave = await app.inject({
    method: 'PUT',
    url: '/api/settings',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: { amt_mps_tls_key_pem: '-----BEGIN PRIVATE KEY-----\nM2ALIASKEY\n-----END PRIVATE KEY-----' }
  });
  assert.equal(amtSave.statusCode, 200);
  assert.equal(amtSave.json().settings.has_amt_mps_tls_key, true);

  // Approvals camelCase
  const aprSave = await app.inject({
    method: 'PUT',
    url: '/api/approvals/rules/script_run_default',
    headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' },
    payload: {
      enabled: true,
      approvalMode: 'single_super_admin',
      requiredApprovals: 1,
      soloSuperAdminBreakGlass: true
    }
  });
  assert.equal(aprSave.statusCode, 200);
  const aprRule = dbMod.db.prepare("SELECT approval_mode FROM approval_rules WHERE action_key = 'script_run_default'").get() as any;
  assert.equal(aprRule.approval_mode, 'single_super_admin');

  // QuickSupport promotion cleanly archives dev-qs-* with ws_connected = 0 and disconnects WSS
  const sandboxTenantId = dbMod.ensureQuickSupportSandboxTenant();
  const qsId = 'dev-qs-m2clean';
  const qsTok = 'tok-qs-m2clean';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, ws_connected, device_scope, agent_auth_token, agent_token_hash
      ) VALUES (?, ?, ?, 'WIN11-HOST', 'windows', 'online', 1, 'quicksupport', ?, ?)`
    )
    .run(qsId, `node//${qsId}`, sandboxTenantId, vault.encryptVaultSecret(qsTok), vault.computeAgentTokenHash(qsTok));
  const qsSock = new MockAgentSocket();
  socketHubMod.agentSocketHub.handleConnection(qsSock as any, {
    headers: { 'x-vitrine-device-id': qsId, 'x-vitrine-agent-token': qsTok },
    query: {},
    ip: '127.0.0.1'
  } as any);
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO quicksupport_sessions (id, session_code, client_name, platform, status, device_id, promoted_device_id, expires_at)
       VALUES ('qs-sess-m2', '999-888-777', 'Test', 'windows', 'connected', ?, ?, ?)`
    )
    .run(qsId, qsId, new Date(Date.now() + 3600_000).toISOString());
  const promoTok = 'tok-promo-m2-std';
  dbMod.db
    .prepare(
      `INSERT INTO installer_audit_log (id, token_id, token_hash, tenant_id, technician, ticket_number, platform, max_uses, use_count)
       VALUES ('ia-m2-promo', 'tok-promo...', ?, ?, 'quicksupport-promote', '999-888-777', 'windows', 1, 0)`
    )
    .run(crypto.createHash('sha256').update(promoTok).digest('hex'), baseTenantId);
  const enrRes = await app.inject({
    method: 'POST',
    url: '/api/agent/enroll',
    payload: { token: promoTok, hostname: 'WIN11-HOST', osType: 'windows' }
  });
  assert.equal(enrRes.statusCode, 200);
  const qsRowAfter = dbMod.db.prepare('SELECT lifecycle_state, status, ws_connected FROM devices WHERE id = ?').get(qsId) as any;
  assert.equal(qsRowAfter.lifecycle_state, 'archived');
  assert.equal(qsRowAfter.status, 'offline');
  assert.equal(qsRowAfter.ws_connected, 0);
  assert.equal(qsSock.readyState, 3);

  // Multi-homed IP selection prefers physical LAN over Tailscale CGNAT 100.64.0.9
  const lan = checkinMod.selectPrimaryLanNetworkInfo('100.64.0.9', '00:00:00:00:00:00', {
    networkAdapters: [
      { name: 'Tailscale', ipv4: '100.64.0.9', mac: '00:00:00:00:00:00' },
      { name: 'Ethernet0', ipv4: '192.168.122.114', mac: '52:54:00:AA:BB:CC' }
    ]
  });
  assert.equal(lan.ipAddress, '192.168.122.114');
  assert.equal(lan.macAddress, '52:54:00:AA:BB:CC');

  const meshNorm = meshMod.extractSysInfoAndNetInfo(
    {},
    {
      netif2: {
        Tailscale: [{ family: 'IPv4', address: '100.64.0.9', mac: '00:00:00:00:00:00' }],
        Ethernet: [{ family: 'IPv4', address: '192.168.122.114', mac: '52:54:00:11:22:33' }]
      }
    }
  );
  assert.equal(meshNorm.ipAddress, '192.168.122.114');
  assert.equal(meshNorm.macAddress, '52:54:00:11:22:33');

  // verifySignedPeAuthenticode is async
  const pePromise = signingMod.verifySignedPeAuthenticode(Buffer.from('not-a-pe'));
  assert.ok(pePromise instanceof Promise);
  const peCheck = await pePromise;
  assert.equal(peCheck.valid, false);
});

test('9. Backup finalizeRestoredStateAndAssets invalidates caches in compatibility_safe_import + getCachedCustomRoles caches empty rows', async () => {
  // getCachedCustomRoles caches empty table result without re-querying until epoch bumps
  const prevRoles = dbMod.db.prepare('SELECT * FROM custom_roles').all();
  dbMod.db.prepare('DELETE FROM custom_roles').run();
  authMod.bumpAuthEpoch();
  const r1 = authMod.hasUserPermission(
    { id: 'u-x', username: 'u-x', email: 'u-x@test.local', tenant_id: null, totp_enabled: false, role: 'technician', custom_role_id: 'role-missing' },
    'devices:read'
  );
  assert.equal(r1, true);
  // Restore roles
  const insRole = dbMod.db.prepare(
    `INSERT OR REPLACE INTO custom_roles (id, name, description, base_tier, permissions_json, allowed_tenant_ids_json, is_system)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  for (const r of prevRoles as any[]) {
    insRole.run(r.id, r.name, r.description, r.base_tier, r.permissions_json, r.allowed_tenant_ids_json, r.is_system);
  }
  authMod.bumpAuthEpoch();

  // Compatibility import invalidates auth epoch, security header caches, signed template cache, and OTA SHA cache
  const epochBefore = authMod.getAuthEpoch();
  const headerEpochBefore = (await import('../src/routes/api/middleware.js')).getSecurityHeaderCacheEpoch();
  const signedAgentsDir = path.join(tmpDataDir, 'signed-agents');
  fs.mkdirSync(signedAgentsDir, { recursive: true, mode: 0o700 });
  const sentinel = path.join(signedAgentsDir, 'stale-pre-restore.signed.exe');
  fs.writeFileSync(sentinel, 'stale');

  (backupMod.backupService as any).finalizeRestoredStateAndAssets({
    row: { filename: 'compat.bak', trigger_type: 'manual' },
    parsed: {},
    actualSchemaVersion: dbMod.APP_SCHEMA_VERSION,
    compat: { status: 'compatible', message: 'ok' },
    resolutionMode: 'compatibility_safe_import',
    safetyBackupId: null,
    actorUsername: 'm2admin',
    preservedBackups: [],
    actorSessionRow: null
  });

  assert.ok(authMod.getAuthEpoch() > epochBefore);
  assert.ok((await import('../src/routes/api/middleware.js')).getSecurityHeaderCacheEpoch() > headerEpochBefore);
  assert.equal(fs.existsSync(sentinel), false);
});

test('10. Updater /status & /agent-slots memoization and branded Windows OTA async signing on cache miss', async () => {
  // Memoization avoids repeated GitHub fetches on subsequent calls
  const s1 = await updaterMod.systemUpdaterService.getStatusAsync(false);
  const s2 = await updaterMod.systemUpdaterService.getStatusAsync(false);
  assert.equal(s1.installedVersion, s2.installedVersion);

  const a1 = await agentSlotsMod.getAgentSlotsStatus(false);
  const a2 = await agentSlotsMod.getAgentSlotsStatus(false);
  assert.equal(a1.serverVersion, a2.serverVersion);

  // Branded Windows OTA async resolution signs & caches on cache miss when signing is enabled
  const { installerGenerator } = await import('../src/services/agent/installerGenerator.js');
  const devId = 'dev-m2-ota-sign';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state)
       VALUES (?, ?, ?, 'M2-OTA-SIGN', 'windows', 'online', 'active')`
    )
    .run(devId, `node//${devId}`, baseTenantId);
  dbMod.db
    .prepare(
      `UPDATE settings SET brand_name = 'M2 Signed Brand', code_signing_enabled = 1, code_signing_sign_agents = 1, code_signing_url = 'http://127.0.0.1:5000/sign' WHERE id = 1`
    )
    .run();
  agentRolloutMod.clearOtaPlatformCache();
  signingMod.codeSigningService.clearSignedTemplateCache();

  let buildCalls = 0;
  const origBuild = installerGenerator.getOrBuildSignedWindowsComponent.bind(installerGenerator);
  installerGenerator.getOrBuildSignedWindowsComponent = async (component) => {
    buildCalls++;
    const fakeSigned = Buffer.from(`SIGNED-BRANDED-${component}`);
    return {
      buffer: fakeSigned,
      filename: component === 'tray' ? 'vitrine-tray.exe' : 'vitrine-companion.exe',
      sha256: crypto.createHash('sha256').update(fakeSigned).digest('hex'),
      signed: true
    };
  };
  try {
    const meta = await agentRolloutMod.resolveOtaPlatformMetaAsync('windows', { deviceId: devId });
    assert.ok(meta, 'async OTA resolution must return signed branded artifact on cache miss');
    assert.equal(meta.signed, true);
    assert.ok(buildCalls >= 1);
  } finally {
    installerGenerator.getOrBuildSignedWindowsComponent = origBuild;
    dbMod.db.prepare("UPDATE settings SET brand_name = 'Vitrine RMM', code_signing_enabled = 0 WHERE id = 1").run();
    agentRolloutMod.clearOtaPlatformCache();
  }
});

test('11. OSV.dev next_page_token pagination uses /v1/querybatch with page_token and handles oversized/truncated/cyclic pages cleanly', async () => {
  const prevInterval = process.env.VITRINE_OSV_MIN_INTERVAL_MS;
  process.env.VITRINE_OSV_MIN_INTERVAL_MS = '0';
  const devId = 'dev-m2-osv-pagination';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, os_version, os_release_id, os_release_version_id, status, lifecycle_state)
       VALUES (?, ?, ?, 'm2-ubuntu26', 'linux', 'Ubuntu 26.04 LTS', 'ubuntu', '26.04', 'online', 'active')`
    )
    .run(devId, `node//${devId}`, baseTenantId);
  dbMod.db.prepare('DELETE FROM software_inventory WHERE device_id = ?').run(devId);
  const insSw = dbMod.db.prepare(
    `INSERT INTO software_inventory (id, device_id, name, version, source_name, source_version, package_manager)
     VALUES (?, ?, ?, ?, ?, ?, 'apt')`
  );
  insSw.run('sw-m2-pag-1', devId, 'bpftool', '7.0.0-48.48', 'linux', '7.0.0-48.48');
  insSw.run('sw-m2-pag-2', devId, 'oversized-pkg', '1.0.0', 'oversized-src', '1.0.0');
  insSw.run('sw-m2-pag-3', devId, 'loop-pkg', '1.0.0', 'loop-src', '1.0.0');
  insSw.run('sw-m2-pag-4', devId, 'truncated-pkg', '1.0.0', 'truncated-src', '1.0.0');
  insSw.run('sw-m2-pag-5', devId, 'clean-pkg', '2.0.0', 'clean-src', '2.0.0');

  const seenEndpoints: string[] = [];
  const paginatedPayloads: Array<{ name: string; ecosystem: string; version: string; page_token?: string }> = [];
  let legacyQueryCalls = 0;

  osvMod.resetOsvClientStateForTests();
  const mockFetcher = async (url: string, init: { method: 'GET' | 'POST'; body?: string }) => {
    seenEndpoints.push(`${init.method} ${url}`);
    if (url.endsWith('/v1/query')) {
      legacyQueryCalls += 1;
      throw new Error('Bug #9 regression: /v1/query must not be used for pagination');
    }
    if (url.endsWith('/v1/querybatch')) {
      const parsed = JSON.parse(init.body || '{}');
      const queries = Array.isArray(parsed.queries) ? parsed.queries : [];
      for (const q of queries) {
        paginatedPayloads.push({
          ecosystem: q.package?.ecosystem,
          name: q.package?.name,
          version: q.version,
          page_token: q.page_token
        });
      }
      if (queries.length > 1 && queries.some((q: any) => q.page_token)) {
        throw new Error('Outbound response exceeded 33554432 bytes limit');
      }
      if (queries.length === 1 && queries[0].package?.name === 'oversized-src' && queries[0].page_token) {
        throw new Error('Outbound response exceeded 33554432 bytes limit');
      }
      if (queries.length === 1 && queries[0].package?.name === 'truncated-src' && queries[0].page_token) {
        return {
          status: 200,
          json: () => {
            throw new SyntaxError('Unexpected end of JSON input');
          }
        };
      }
      return {
        status: 200,
        json: () => ({
          results: queries.map((q: any) => {
            const name = q.package?.name;
            const tok = q.page_token;
            if (name === 'linux') {
              assert.equal(q.package?.ecosystem, 'Ubuntu:26.04:LTS');
              if (!tok) {
                return {
                  vulns: [{ id: 'UBUNTU-CVE-2026-0001', modified: '2026-04-01T00:00:00Z' }],
                  next_page_token: 'linux-page-2'
                };
              }
              if (tok === 'linux-page-2') {
                return {
                  vulns: [{ id: 'UBUNTU-CVE-2026-0002', modified: '2026-04-01T00:00:00Z' }],
                  next_page_token: 'linux-page-3'
                };
              }
              if (tok === 'linux-page-3') {
                return {
                  vulns: [{ id: 'UBUNTU-CVE-2026-0003', modified: '2026-04-01T00:00:00Z' }]
                };
              }
            }
            if (name === 'oversized-src') {
              return {
                vulns: [{ id: 'UBUNTU-CVE-2026-0010', modified: '2026-04-01T00:00:00Z' }],
                next_page_token: 'oversized-page-2'
              };
            }
            if (name === 'loop-src') {
              return {
                vulns: [{ id: 'UBUNTU-CVE-2026-0020', modified: '2026-04-01T00:00:00Z' }],
                next_page_token: 'same-loop-token'
              };
            }
            if (name === 'truncated-src') {
              return {
                vulns: [{ id: 'UBUNTU-CVE-2026-0030', modified: '2026-04-01T00:00:00Z' }],
                next_page_token: 'truncated-page-2'
              };
            }
            return { vulns: [] };
          })
        })
      };
    }
    if (url.includes('/v1/vulns/')) {
      const id = decodeURIComponent(url.split('/v1/vulns/').pop() || '');
      return {
        status: 200,
        json: () => ({
          id,
          upstream: [id.replace(/^UBUNTU-/, '')],
          modified: '2026-04-01T00:00:00Z',
          severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }],
          summary: `Advisory ${id}`
        })
      };
    }
    return { status: 404, json: () => ({}) };
  };

  osvMod.setOsvFetcherForTests(mockFetcher);
  try {
    const res = await osvMod.checkDeviceSoftwareVulnerabilities(devId, { force: true });
    assert.equal(res.status, 'checked');
    assert.equal(res.checked, 5);
    assert.equal(res.vulnerable, 4);
    assert.equal(legacyQueryCalls, 0, 'Must never call /v1/query during pagination');
    assert.ok(seenEndpoints.some((e) => e.endsWith('/v1/querybatch')));
    assert.equal(osvMod.getOsvClientState().offlineUntil, 0, 'Per-package truncation/size errors must not mark OSV offline');

    // Verify linux received page_token pages 2 and 3 via /v1/querybatch
    assert.ok(
      paginatedPayloads.some((p) => p.name === 'linux' && p.ecosystem === 'Ubuntu:26.04:LTS' && p.page_token === 'linux-page-2'),
      'Expected linux page 2 querybatch with page_token'
    );
    assert.ok(
      paginatedPayloads.some((p) => p.name === 'linux' && p.ecosystem === 'Ubuntu:26.04:LTS' && p.page_token === 'linux-page-3'),
      'Expected linux page 3 querybatch with page_token'
    );

    const rows = dbMod.db
      .prepare('SELECT name, cve_check_status, cve_count, cve_list_json FROM software_inventory WHERE device_id = ? ORDER BY name')
      .all(devId) as Array<{ name: string; cve_check_status: string; cve_count: number; cve_list_json: string }>;
    const byName = Object.fromEntries(rows.map((r) => [r.name, r]));
    assert.equal(byName.bpftool.cve_check_status, 'checked');
    assert.equal(byName.bpftool.cve_count, 3);
    assert.deepEqual(JSON.parse(byName.bpftool.cve_list_json), ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003']);
    // Oversized, cyclic, and truncated-JSON packages preserve page 1 results cleanly
    assert.equal(byName['oversized-pkg'].cve_check_status, 'checked');
    assert.equal(byName['oversized-pkg'].cve_count, 1);
    assert.equal(byName['loop-pkg'].cve_check_status, 'checked');
    assert.equal(byName['loop-pkg'].cve_count, 1);
    assert.equal(byName['truncated-pkg'].cve_check_status, 'checked');
    assert.equal(byName['truncated-pkg'].cve_count, 1);
    assert.equal(byName['clean-pkg'].cve_check_status, 'checked');
    assert.equal(byName['clean-pkg'].cve_count, 0);
  } finally {
    osvMod.setOsvFetcherForTests(null);
    osvMod.resetOsvClientStateForTests();
    if (prevInterval === undefined) delete process.env.VITRINE_OSV_MIN_INTERVAL_MS;
    else process.env.VITRINE_OSV_MIN_INTERVAL_MS = prevInterval;
  }
});

test('12. Final remediation: network.adapters + virtual NICs + IPv6 fallback, registry parent cache invalidation, weak W/ ETag 304, PS1 PKCS#7 verification, ITFlow naive UTC', async () => {
  // (a) selectPrimaryLanNetworkInfo with hardwareDetails.network.adapters, tailscale0, docker0, virbr0, veth/vmnet/vbox/zerotier, IPv6 fallback
  const lanNative = checkinMod.selectPrimaryLanNetworkInfo('172.17.0.1', '02:42:AC:11:00:02', {
    network: {
      adapters: [
        { name: 'docker0', ipv4: '172.17.0.1', mac: '02:42:AC:11:00:02' },
        { name: 'virbr0', ipv4: '192.168.122.1', mac: '52:54:00:12:34:56' },
        { name: 'tailscale0', ipv4: '100.64.0.9', mac: '00:00:00:00:00:00' },
        { name: 'veth3a4e184', ipv4: '169.254.10.1', mac: '02:42:00:00:00:01' },
        { name: 'vmnet8', ipv4: '192.168.233.1', mac: '00:50:56:C0:00:08' },
        { name: 'vboxnet0', ipv4: '192.168.56.1', mac: '0A:00:27:00:00:00' },
        { name: 'zerotier0', ipv4: '10.147.20.5', mac: '62:11:22:33:44:55' },
        { name: 'enp3s0', ipv4: '192.168.1.50', mac: 'AA:BB:CC:DD:EE:FF' }
      ]
    }
  });
  assert.equal(lanNative.ipAddress, '192.168.1.50');
  assert.equal(lanNative.macAddress, 'AA:BB:CC:DD:EE:FF');

  const lanVirbrReported = checkinMod.selectPrimaryLanNetworkInfo('192.168.122.1', '52:54:00:12:34:56', {
    network: {
      adapters: [
        { name: 'virbr0', ipv4: '192.168.122.1', mac: '52:54:00:12:34:56' },
        { name: 'eth0', ipv4: '10.0.0.25', mac: '00:11:22:33:44:55' }
      ]
    }
  });
  assert.equal(lanVirbrReported.ipAddress, '10.0.0.25');
  assert.equal(lanVirbrReported.macAddress, '00:11:22:33:44:55');

  const lanIpv6Fallback = checkinMod.selectPrimaryLanNetworkInfo('172.17.0.1', '02:42:AC:11:00:02', {
    network: {
      adapters: [
        { name: 'docker0', ipv4: '172.17.0.1', mac: '02:42:AC:11:00:02' },
        { name: 'enp3s0', ipv6: '2001:db8:1::42', mac: 'AA:BB:CC:DD:EE:FF' }
      ]
    }
  });
  assert.equal(lanIpv6Fallback.ipAddress, '2001:db8:1::42');
  assert.equal(lanIpv6Fallback.macAddress, 'AA:BB:CC:DD:EE:FF');

  // (b) Registry parent subkey invalidation on DELETE /api/devices/:id/registry/key
  const regDevId = 'dev-m2-reg-parent';
  dbMod.db
    .prepare(
      `INSERT OR REPLACE INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, lifecycle_state)
       VALUES (?, ?, ?, ?, 'M2-REG-PARENT', 'windows', 'online', 'active')`
    )
    .run(regDevId, `node//${regDevId}`, baseTenantId, siteAId);
  const execAny = deviceExecMod.deviceExecutor as any;
  const origExec = execAny.executeCommandOnNode.bind(execAny);
  let parentReads = 0;
  let deletedKey = false;
  execAny.executeCommandOnNode = async (_id: string, cmd: string) => {
    if (cmd.includes('Remove-Item -LiteralPath')) {
      deletedKey = true;
      return { live: true, exitCode: 0, output: 'OK' };
    }
    if (cmd.includes('Get-ChildItem -LiteralPath') && cmd.includes('PSChildName')) {
      parentReads++;
      return {
        live: true,
        exitCode: 0,
        output: JSON.stringify({
          subkeys: deletedKey ? ['KeepKey'] : ['TargetKey', 'KeepKey'],
          values: []
        })
      };
    }
    return { live: true, exitCode: 0, output: 'OK' };
  };
  try {
    const parentBefore = await deviceExecMod.deviceExecutor.getRegistryKeys('HKLM\\SOFTWARE', regDevId);
    assert.deepEqual(parentBefore.subkeys, ['TargetKey', 'KeepKey']);
    assert.equal(parentReads, 1);

    const delRes = await app.inject({
      method: 'DELETE',
      url: `/api/devices/${regDevId}/registry/key?path=${encodeURIComponent('HKLM\\SOFTWARE\\TargetKey')}`,
      headers: { cookie: superAdminCookie, 'x-vitrine-csrf': '1' }
    });
    assert.equal(delRes.statusCode, 200);

    const parentAfter = await deviceExecMod.deviceExecutor.getRegistryKeys('HKLM\\SOFTWARE', regDevId);
    assert.deepEqual(parentAfter.subkeys, ['KeepKey']);
    assert.equal(parentReads, 2);
  } finally {
    execAny.executeCommandOnNode = origExec;
  }

  // (c) Strict no-cache headers & no ETag / 304 on /api/devices and /api/settings (R5)
  const devListRes = await app.inject({ method: 'GET', url: '/api/devices', headers: { cookie: superAdminCookie } });
  assert.equal(devListRes.statusCode, 200);
  assert.equal(devListRes.headers.etag, undefined);
  assert.match(String(devListRes.headers['cache-control'] || ''), /no-store/);
  const devWeakNo304 = await app.inject({
    method: 'GET',
    url: '/api/devices',
    headers: { cookie: superAdminCookie, 'if-none-match': 'W/"12345"' }
  });
  assert.equal(devWeakNo304.statusCode, 200);

  const setRes = await app.inject({ method: 'GET', url: '/api/settings', headers: { cookie: superAdminCookie } });
  assert.equal(setRes.statusCode, 200);
  assert.equal(setRes.headers.etag, undefined);
  assert.match(String(setRes.headers['cache-control'] || ''), /no-store/);
  const setWeakNo304 = await app.inject({
    method: 'GET',
    url: '/api/settings',
    headers: { cookie: superAdminCookie, 'if-none-match': 'W/"12345"' }
  });
  assert.equal(setWeakNo304.statusCode, 200);

  // (d) Malformed # SIG # PKCS#7 .ps1 rejection in signFile() and wrapPowerShellExecutionIfSigningEnabled()
  const psScriptBody = "Write-Output 'hello-m2'\n";
  const malformedSignedPs1 = `${psScriptBody}# SIG # Begin signature block\n# bm90LWEtcGtjczctZGVy\n# SIG # End signature block\n`;

  // Generate a valid self-signed DER PKCS#7 bundle for positive control
  const psCertDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-ps7-'));
  const keyPath = path.join(psCertDir, 'key.pem');
  const certPath = path.join(psCertDir, 'cert.pem');
  const p7Path = path.join(psCertDir, 'sig.p7b');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-keyout', keyPath, '-out', certPath,
    '-days', '7', '-nodes', '-subj', '/CN=VitrineM2TestSigner'
  ], { stdio: 'ignore' });
  execFileSync('openssl', ['crl2pkcs7', '-nocrl', '-certfile', certPath, '-outform', 'DER', '-out', p7Path], { stdio: 'ignore' });
  const validP7B64 = fs.readFileSync(p7Path).toString('base64');
  const wrappedB64Lines = (validP7B64.match(/.{1,64}/g) || []).map((l) => `# ${l}`).join('\n');
  const validSignedPs1 = `${psScriptBody}# SIG # Begin signature block\n${wrappedB64Lines}\n# SIG # End signature block\n`;

  let serveBody = malformedSignedPs1;
  const mockSigner = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
    res.end(serveBody);
  });
  await new Promise<void>((r) => mockSigner.listen(0, '127.0.0.1', () => r()));
  const signPort = (mockSigner.address() as { port: number }).port;
  const prevLoop = process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
  const prevSignSettings = dbMod.db
    .prepare('SELECT code_signing_enabled, code_signing_sign_scripts, code_signing_url, code_signing_strict_verify FROM settings WHERE id = 1')
    .get() as any;
  const signingStagingDir = path.join(tmpDataDir, 'signing-staging');
  fs.mkdirSync(signingStagingDir, { recursive: true, mode: 0o700 });
  const unsignedPs1Path = path.join(signingStagingDir, `test-${crypto.randomUUID()}.ps1`);
  fs.writeFileSync(unsignedPs1Path, psScriptBody, 'utf8');

  try {
    process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';
    dbMod.db
      .prepare(
        `UPDATE settings SET code_signing_enabled = 1, code_signing_sign_scripts = 1, code_signing_url = ?, code_signing_strict_verify = 1 WHERE id = 1`
      )
      .run(`http://127.0.0.1:${signPort}/sign`);

    const svc = new signingMod.CodeSigningService();
    const badSignRes = await svc.signFile(unsignedPs1Path);
    assert.equal(badSignRes.success, false);
    assert.match(String(badSignRes.error || ''), /PKCS#7|OpenSSL|base64|truncated/i);

    serveBody = validSignedPs1;
    const goodSignRes = await svc.signFile(unsignedPs1Path);
    assert.equal(goodSignRes.success, true);
    if (goodSignRes.signedFilePath && fs.existsSync(goodSignRes.signedFilePath)) {
      fs.unlinkSync(goodSignRes.signedFilePath);
    }

    // Also test fail-closed inside wrapPowerShellExecutionIfSigningEnabled when signFile returns malformed # SIG #
    const badWrappedTmp = path.join(psCertDir, 'bad-wrapped.ps1');
    fs.writeFileSync(badWrappedTmp, malformedSignedPs1, 'utf8');
    (svc as any).signFile = async () => ({ success: true, signedFilePath: badWrappedTmp, durationMs: 1 });
    const wrapRes = await svc.wrapPowerShellExecutionIfSigningEnabled(psScriptBody, true);
    assert.equal(wrapRes.signed, false);
    assert.equal(wrapRes.command, '');
    assert.ok(wrapRes.error);
  } finally {
    mockSigner.close();
    if (fs.existsSync(unsignedPs1Path)) fs.unlinkSync(unsignedPs1Path);
    fs.rmSync(psCertDir, { recursive: true, force: true });
    if (prevLoop === undefined) delete process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS;
    else process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = prevLoop;
    dbMod.db
      .prepare(
        `UPDATE settings SET code_signing_enabled = ?, code_signing_sign_scripts = ?, code_signing_url = ?, code_signing_strict_verify = ? WHERE id = 1`
      )
      .run(
        prevSignSettings?.code_signing_enabled ?? 0,
        prevSignSettings?.code_signing_sign_scripts ?? 1,
        prevSignSettings?.code_signing_url ?? '',
        prevSignSettings?.code_signing_strict_verify ?? 1
      );
  }

  // (e) normalizeItflowTimestampToUtc on naive UTC + explicit offsets
  assert.equal(itflowMod.normalizeItflowTimestampToUtc('2026-12-29 08:35:29'), '2026-12-29 08:35:29');
  assert.equal(itflowMod.normalizeItflowTimestampToUtc('2026-12-29T08:35:29'), '2026-12-29 08:35:29');
  assert.equal(itflowMod.normalizeItflowTimestampToUtc('2026-12-29T00:15:57-05:00'), '2026-12-29 05:15:57');
  assert.equal(itflowMod.normalizeItflowTimestampToUtc('2026-12-29 10:15:57+02:00'), '2026-12-29 08:15:57');
  assert.equal(itflowMod.normalizeItflowTimestampToUtc('Tue, 29 Dec 2026 08:35:29 GMT'), '2026-12-29 08:35:29');
  assert.equal(itflowMod.normalizeItflowTimestampToUtc('2026-12-29T05:15:57Z'), '2026-12-29 05:15:57');
});
