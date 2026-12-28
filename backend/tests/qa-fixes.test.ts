import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { classifyFileTransferError } from '../src/utils/fileTransferErrors.js';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-qafix-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-qa-fixes-32bytes!';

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
  } catch {
    // ignore
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('classifyFileTransferError maps agent file errors to friendly HTTP responses', () => {
  assert.equal(classifyFileTransferError('Path is a directory').status, 400);
  assert.equal(classifyFileTransferError(new Error('No such file or directory')).status, 404);
  assert.equal(classifyFileTransferError('NOT_FOUND').status, 404);
  assert.equal(classifyFileTransferError('Permission denied').status, 403);
  assert.equal(classifyFileTransferError('File exceeds 10MB download limit').status, 413);
  assert.equal(classifyFileTransferError('Remote file unreadable').status, 422);
  const offline = classifyFileTransferError("[Tunnel Unavailable] Neither a live session nor an agent is connected for 'x'");
  assert.equal(offline.status, 503);
  assert.match(offline.error, /offline or reconnecting/);
  assert.equal(classifyFileTransferError('something odd').status, 502);
});

test('QuickSupport Linux and macOS scripts authenticate with the session code', async () => {
  for (const osName of ['linux', 'macos'] as const) {
    const res = await installerMod.installerGenerator.generateInstaller({
      os: osName,
      macFormat: 'sh',
      mode: 'quicksupport',
      tenantId: 't-quicksupport',
      sessionCode: '123-456-789',
      vitrineServerUrl: 'https://rmm.example.test'
    } as any);
    const script = String(res.content);
    assert.match(script, /^ENROLLMENT_TOKEN='123-456-789'$/m, `${osName} QuickSupport script must carry the session code`);
  }
});

test('Generated Linux Python companion and tray stay Python 3.6 compatible', async (t) => {
  const { spawnSync } = await import('node:child_process');
  const tpl = await import('../src/services/agent/linuxAgentTemplates.js');
  const sources = { companion: tpl.buildLinuxCompanionPy(30), tray: tpl.buildLinuxTrayPy() };
  for (const src of Object.values(sources)) {
    assert.match(src, /class _VitrinePopen36\(subprocess\.Popen\)/, 'subprocess capture_output/text shim for Python 3.6 must be present');
  }
  const probe = spawnSync('python3', ['-c', 'import sys; print(sys.version_info >= (3, 12))'], { encoding: 'utf8' });
  if (probe.status !== 0 || probe.stdout.trim() !== 'True') {
    t.skip('python3 >= 3.12 not available for the f-string tokenizer check');
    return;
  }
  // Python 3.12+ tokenizes f-strings, so nested strings reusing the enclosing quote
  // (PEP 701, a SyntaxError before 3.12) can be detected. feature_version catches walrus etc.
  const checker = [
    'import ast, io, sys, tokenize',
    'src = sys.stdin.read()',
    'ast.parse(src, feature_version=(3, 6))',
    'stack = []',
    'for tok in tokenize.generate_tokens(io.StringIO(src).readline):',
    '    name = tokenize.tok_name[tok.type]',
    '    if name == "FSTRING_START": stack.append(tok.string.lstrip("rRfFbBuU"))',
    '    elif name == "FSTRING_END": stack.pop()',
    '    elif stack and name == "STRING" and any(q in tok.string for q in stack):',
    '        print("line %d: %s" % (tok.start[0], tok.line.strip())); sys.exit(1)'
  ].join('\n');
  for (const [name, src] of Object.entries(sources)) {
    const res = spawnSync('python3', ['-c', checker], { input: src, encoding: 'utf8' });
    assert.equal(res.status, 0, `${name}: ${res.stdout}${res.stderr}`);
  }
});

test('Linux installer verifies enrollment and agent health before reporting success', async () => {
  const res = await installerMod.installerGenerator.generateInstaller({
    os: 'linux',
    mode: 'permanent',
    linuxVariant: 'headless',
    tenantId: 't-x',
    vitrineServerUrl: 'https://rmm.example.test'
  } as any);
  const script = String(res.content);
  assert.match(script, /agent_process_running\(\)/);
  assert.match(script, /if \[ "\$ENROLLED_OK" != "1" \]; then[\s\S]*?exit 1/);
  assert.match(script, /if \[ "\$HEALTH_OK" != "1" \]; then[\s\S]*?exit 1/);
  assert.ok(script.indexOf('agent_process_running()') < script.indexOf('[OK]'), 'success line must come after the health check');
  assert.doesNotMatch(script, /HOSTNAME_VAL="\$\(hostname\)"/, 'must not hard-require the hostname binary');
  assert.doesNotMatch(script, /MeshCentral binary download skipped/);
});

test('Stale device sweep marks devices that stopped checking in as offline', async () => {
  const { db } = dbMod;
  const sched = await import('../src/services/scheduler/index.js');
  const tenantId = (await import('../src/db/index.js')).ensureDefaultClientTenant();
  const ins = db.prepare(
    `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, status, ws_connected, last_seen)
     VALUES (?, ?, ?, ?, ?, ?, datetime('now', ?))`
  );
  ins.run('dev-sweep-stale', 'n1', tenantId, 'stale', 'online', 0, '-20 minutes');
  ins.run('dev-sweep-fresh', 'n2', tenantId, 'fresh', 'online', 0, '-1 minutes');
  ins.run('dev-sweep-ws', 'n3', tenantId, 'ws-live', 'online', 1, '-20 minutes');
  ins.run('dev-sweep-iso', 'n4', tenantId, 'isolated', 'isolated', 0, '-20 minutes');

  const res = sched.sweepStaleDeviceStatus(300);
  assert.deepEqual(res.markedOffline, ['dev-sweep-stale']);
  const status = (id: string) => (db.prepare('SELECT status FROM devices WHERE id = ?').get(id) as any).status;
  assert.equal(status('dev-sweep-stale'), 'offline');
  assert.equal(status('dev-sweep-fresh'), 'online');
  assert.equal(status('dev-sweep-ws'), 'online');
  assert.equal(status('dev-sweep-iso'), 'isolated');
  assert.ok(sched.resolveOfflineThresholdSec() >= 300);
});

test('Fabricated hardware placeholders are reset to "not reported"', () => {
  const { db } = dbMod;
  const tenantId = dbMod.ensureDefaultClientTenant();
  db.prepare(
    `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, ram_total_gb, disk_total_gb, disk_free_gb, cpu_cores, tpm_version, smart_status)
     VALUES ('dev-ghost', 'node//dev-ghost', ?, 'ghost', 8, 256, 128, 4, '2.0', 'Healthy')`
  ).run(tenantId);
  db.prepare(
    `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, ram_total_gb, disk_total_gb, disk_free_gb, cpu_cores, tpm_version, smart_status, smart_details_json, hardware_details_json)
     VALUES ('dev-real', 'node//dev-real', ?, 'real', 8, 256, 128, 4, '2.0', 'Healthy', '[{"health":"Healthy"}]', '{"system":{"tpmVersion":"2.0"}}')`
  ).run(tenantId);
  db.prepare(`INSERT INTO device_telemetry_history (device_id, cpu_usage, ram_used_gb) VALUES ('dev-real', 1, 1)`).run();
  dbMod.clearFabricatedHardwareDefaults();
  const ghost = db.prepare('SELECT * FROM devices WHERE id = ?').get('dev-ghost') as any;
  const real = db.prepare('SELECT * FROM devices WHERE id = ?').get('dev-real') as any;
  assert.equal(ghost.smart_status, 'Unknown');
  assert.equal(ghost.tpm_version, '');
  assert.equal(ghost.ram_total_gb, 0);
  assert.equal(ghost.disk_total_gb, 0);
  assert.equal(real.smart_status, 'Healthy');
  assert.equal(real.tpm_version, '2.0');
  assert.equal(real.ram_total_gb, 8);
});

test('Queued script tasks that are never picked up expire with a clear status', async () => {
  const { db } = dbMod;
  const sched = await import('../src/services/scheduler/index.js');
  const tenantId = dbMod.ensureDefaultClientTenant();
  db.prepare(
    `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, status) VALUES ('dev-expire', 'nx', ?, 'expire-host', 'offline')`
  ).run(tenantId);
  const insTask = db.prepare(
    `INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status, created_at)
     VALUES (?, 'dev-expire', ?, ?, ?, datetime('now', ?))`
  );
  insTask.run('task-old', 'script', JSON.stringify({ executionId: 'exec-old' }), 'queued', '-2 days');
  insTask.run('task-new', 'script', JSON.stringify({ executionId: 'exec-new' }), 'queued', '-1 hours');
  insTask.run('task-patch', 'patch_install', '{}', 'queued', '-2 days');
  insTask.run('task-disp', 'script', '{}', 'dispatched', '-2 days');
  const insExec = db.prepare(
    `INSERT INTO script_executions (id, script_id, script_name, device_id, hostname, status, exit_code, output, triggered_by)
     VALUES (?, 's1', 'Test', 'dev-expire', 'expire-host', 'Queued (Companion)', -1, '', 'tester')`
  );
  insExec.run('exec-old');
  insExec.run('exec-new');

  const res = sched.expireStaleQueuedScriptTasks(24 * 3600);
  assert.deepEqual(res.expired, ['task-old']);
  const task = (id: string) => db.prepare('SELECT status, stderr FROM agent_tasks WHERE id = ?').get(id) as any;
  assert.equal(task('task-old').status, 'failed');
  assert.match(task('task-old').stderr, /Expired/);
  assert.equal(task('task-new').status, 'queued');
  assert.equal(task('task-patch').status, 'queued');
  assert.equal(task('task-disp').status, 'dispatched');
  const exec = (id: string) => db.prepare('SELECT status FROM script_executions WHERE id = ?').get(id) as any;
  assert.equal(exec('exec-old').status, 'Expired');
  assert.equal(exec('exec-new').status, 'Queued (Companion)');
});

test('Condition alert titles fill in thresholds and avoid BitLocker on Linux', async () => {
  const { conditionDisplayLabel } = await import('../src/services/policy/index.js');
  assert.equal(
    conditionDisplayLabel({ conditionId: 'disk_free_low', label: 'System Storage Free Space < X%', thresholdValue: 15, thresholdUnit: 'percent' }),
    'System Storage Free Space Below 15%'
  );
  assert.equal(
    conditionDisplayLabel({ conditionId: 'cpu_ram_sustained', label: 'Sustained High CPU / RAM Load > X%', thresholdValue: 90, thresholdUnit: 'percent' }),
    'Sustained High CPU / RAM Load Above 90%'
  );
  assert.equal(
    conditionDisplayLabel({ conditionId: 'endpoint_offline', label: 'Endpoint Offline > X Duration', thresholdValue: 7, thresholdUnit: 'days' }),
    'Endpoint Offline Over 7 days'
  );
  assert.equal(
    conditionDisplayLabel({ conditionId: 'critical_cve_detected', label: 'Zero-Day / Critical Software Vulnerability (CVSS >= X)', thresholdValue: 9, thresholdUnit: 'cvss' }),
    'Zero-Day / Critical Software Vulnerability (CVSS 9 or Higher)'
  );
  const bit = { conditionId: 'bitlocker_unencrypted', label: 'BitLocker / Disk Encryption Suspended or Decrypted', thresholdValue: 1, thresholdUnit: 'state' as const };
  assert.equal(conditionDisplayLabel(bit, 'linux'), 'Disk Not Encrypted');
  assert.equal(conditionDisplayLabel(bit, 'windows'), 'BitLocker Disk Encryption Off or Suspended');
  assert.equal(conditionDisplayLabel({ conditionId: 'custom', label: 'My Rule', thresholdValue: 1, thresholdUnit: 'state' }), 'My Rule');
});

test('Script timeouts are clamped to the range agents enforce', async () => {
  const { clampScriptTimeoutSec } = await import('../src/routes/api/scriptsAndHealing.js');
  assert.equal(clampScriptTimeoutSec(undefined), 300);
  assert.equal(clampScriptTimeoutSec(1), 5);
  assert.equal(clampScriptTimeoutSec(60), 60);
  assert.equal(clampScriptTimeoutSec(99999), 3600);
  assert.equal(clampScriptTimeoutSec('abc', 120), 120);
});
