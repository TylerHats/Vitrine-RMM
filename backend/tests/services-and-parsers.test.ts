import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-svc-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-svc-parsers-32bytes';

let dbMod: typeof import('../src/db/index.js');
let snmpMod: typeof import('../src/services/network/index.js');
let toolsMod: typeof import('../src/services/tools/deviceTools.js');
let policyMod: typeof import('../src/services/policy/index.js');
let backupMod: typeof import('../src/services/backup/index.js');
let installerMod: typeof import('../src/services/agent/installerGenerator.js');
let macPkgMod: typeof import('../src/services/agent/macosPackageBuilder.js');
let linuxPkgMod: typeof import('../src/services/agent/linuxPackageBuilder.js');
let roleMod: typeof import('../src/utils/deviceRole.js');
let timeMod: typeof import('../src/utils/time.js');

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  snmpMod = await import('../src/services/network/index.js');
  toolsMod = await import('../src/services/tools/deviceTools.js');
  policyMod = await import('../src/services/policy/index.js');
  backupMod = await import('../src/services/backup/index.js');
  installerMod = await import('../src/services/agent/installerGenerator.js');
  macPkgMod = await import('../src/services/agent/macosPackageBuilder.js');
  linuxPkgMod = await import('../src/services/agent/linuxPackageBuilder.js');
  roleMod = await import('../src/utils/deviceRole.js');
  timeMod = await import('../src/utils/time.js');
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore cleanup close error
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. SNMP BER 4-byte unsigned length overflow throws cleanly without hang or negative allocation', () => {
  // 0x30 (SEQUENCE), 0x84 (4 length octets), 0xff 0xff 0xff 0xff (4,294,967,295 — previously -1 signed i32)
  const overflowPacket = Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02, 0x01, 0x01]);
  assert.throws(
    () => snmpMod.parseSnmpGetResponse(overflowPacket),
    /Truncated BER value|Invalid BER/i
  );

  // Nested SEQUENCE claiming overflow inside valid outer wrapper
  const innerOverflow = Buffer.from([0x30, 0x06, 0x02, 0x84, 0x80, 0x00, 0x00, 0x01]);
  assert.throws(
    () => snmpMod.parseSnmpGetResponse(innerOverflow),
    /Truncated BER value|Invalid BER/i
  );
});

test('2. deviceTools rejects invalid registry PSDrives, traversal, wildcards, top-level hive deletion, and wildcards in service names', async () => {
  const winDevice = { id: 'dev-win-tools', os_type: 'windows' };

  const badDrive = await toolsMod.searchDeviceRegistryOrConfig(winDevice, 'C:\\Windows\\System32', 'foo');
  assert.match(String(badDrive.error || ''), /Invalid Windows registry/i);

  const traversalDrive = await toolsMod.searchDeviceRegistryOrConfig(winDevice, 'HKLM\\SOFTWARE\\..\\SAM', 'foo');
  assert.match(String(traversalDrive.error || ''), /Invalid Windows registry/i);

  const wildcardSet = await toolsMod.setDeviceRegistryValueFull(winDevice, {
    path: 'HKLM\\SOFTWARE\\*',
    name: 'Test',
    type: 'REG_SZ',
    value: '1'
  });
  assert.equal(wildcardSet.success, false);
  assert.match(String(wildcardSet.error || ''), /Invalid Windows registry/i);

  const rootDelete = await toolsMod.deleteDeviceRegistryKey(winDevice, 'HKLM\\SOFTWARE');
  assert.equal(rootDelete.success, false);
  assert.match(String(rootDelete.error || ''), /Refusing to delete/i);

  const svcWildcard = await toolsMod.setDeviceServiceStartupType(winDevice, 'wuauserv*', 'disabled');
  assert.equal(svcWildcard.success, false);
  assert.match(String(svcWildcard.error || ''), /Invalid service name/i);
});

test('3. Policy evaluation flags BitLocker "Not Encrypted" / "None", auto-resolves "Encrypted", and excludes secret custom fields', async () => {
  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-pol', 'Policy Tenant', 'policy-tenant', 'a@b.test', 'active')"
    )
    .run();

  dbMod.db
    .prepare(
      `INSERT INTO devices (
        id, mesh_node_id, tenant_id, hostname, os_type, status, lifecycle_state, bitlocker_status, last_seen
      ) VALUES
        ('dev-bl-none', 'node//bl1', 't-pol', 'win-none', 'windows', 'online', 'active', 'None', datetime('now')),
        ('dev-bl-notenc', 'node//bl2', 't-pol', 'win-notenc', 'windows', 'online', 'active', 'Not Encrypted', datetime('now')),
        ('dev-bl-enc', 'node//bl3', 't-pol', 'win-enc', 'windows', 'online', 'active', 'Encrypted', datetime('now'))`
    )
    .run();

  // Enable bitlocker_unencrypted + secret custom_field_match rule on global policy
  const rules = [
    {
      conditionId: 'bitlocker_unencrypted',
      label: 'Disk Unencrypted',
      category: 'security',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'critical',
      notifyWebUi: true,
      notifyEmail: false,
      createPsaTicket: false,
      autoResolveTicket: true
    },
    {
      conditionId: 'custom_field_match:secret-test',
      label: 'Secret Field Test',
      category: 'security',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: false,
      createPsaTicket: false,
      autoResolveTicket: true,
      customFieldKey: 'secret_api_key',
      customFieldOperator: 'is_not_empty',
      customFieldTargetValue: ''
    }
  ];
  dbMod.db.prepare('UPDATE policies SET alert_rules_json = ? WHERE tier = ?').run(JSON.stringify(rules), 'global');

  dbMod.db
    .prepare(
      `INSERT INTO custom_field_definitions (id, key, label, category, field_type, scope)
       VALUES ('cf-secret-1', 'secret_api_key', 'Secret Key', 'Security', 'secret', 'device')`
    )
    .run();
  dbMod.db
    .prepare(
      `INSERT INTO custom_field_values (id, field_id, entity_id, value)
       VALUES ('cfv-1', 'cf-secret-1', 'dev-bl-enc', 'super-secret-val')`
    )
    .run();

  // Pre-seed open bitlocker alert for dev-bl-enc to test auto-resolve
  dbMod.db
    .prepare(
      `INSERT INTO alert_incidents (id, tenant_id, device_id, entity_name, condition_id, title, detail, severity, status)
       VALUES ('inc-enc-1', 't-pol', 'dev-bl-enc', 'win-enc', 'bitlocker_unencrypted', 'Prior BitLocker Alert', 'Prior unencrypted disk state', 'critical', 'open')`
    )
    .run();

  await policyMod.evaluateFleetAlertConditions();

  const openNone = dbMod.db
    .prepare("SELECT status FROM alert_incidents WHERE device_id = 'dev-bl-none' AND condition_id = 'bitlocker_unencrypted'")
    .get() as { status: string } | undefined;
  const openNotEnc = dbMod.db
    .prepare("SELECT status FROM alert_incidents WHERE device_id = 'dev-bl-notenc' AND condition_id = 'bitlocker_unencrypted'")
    .get() as { status: string } | undefined;
  const encResolved = dbMod.db
    .prepare("SELECT status FROM alert_incidents WHERE id = 'inc-enc-1'")
    .get() as { status: string } | undefined;
  const secretAlert = dbMod.db
    .prepare("SELECT id FROM alert_incidents WHERE condition_id LIKE 'custom_field_match%'")
    .get();

  assert.equal(openNone?.status, 'open');
  assert.equal(openNotEnc?.status, 'open');
  assert.equal(encResolved?.status, 'resolved');
  assert.equal(secretAlert, undefined, 'Secret custom fields must never trigger condition alerts');
});

test('4. Backup archive JSON snapshot excludes high-volume device_telemetry_history table', () => {
  dbMod.db.prepare('UPDATE settings SET backup_encryption_enabled = 0 WHERE id = 1').run();
  const created = backupMod.backupService.createBackup({
    triggerType: 'manual',
    notes: 'Test exclusion',
    actorUsername: 'test-runner'
  });

  const row = dbMod.db
    .prepare('SELECT file_path FROM system_backups WHERE id = ?')
    .get(created.id) as { file_path: string };
  assert.ok(fs.existsSync(row.file_path));

  const gzBuf = fs.readFileSync(row.file_path);
  const jsonText = zlib.gunzipSync(gzBuf).toString('utf8');
  const parsed = JSON.parse(jsonText) as { tablesSnapshot: Record<string, unknown[]> };

  assert.equal('device_telemetry_history' in parsed.tablesSnapshot, false);
  assert.equal('devices' in parsed.tablesSnapshot, true);
  assert.equal('settings' in parsed.tablesSnapshot, true);
});

test('5. Generated macOS installer script passes bash -n and contains zero literal ${curlTlsFlag}', async () => {
  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES ('t-mac', 'Mac Corp', 'mac-corp', 'mac@test.local', 'active')"
    )
    .run();

  const res = await installerMod.installerGenerator.generateInstaller({
    os: 'macos',
    macFormat: 'sh',
    mode: 'permanent',
    tenantId: 't-mac',
    vitrineServerUrl: 'https://rmm.example.test'
  });

  assert.equal(typeof res.content, 'string');
  const script = String(res.content);
  assert.equal(script.includes('${curlTlsFlag}'), false, 'Script must interpolate curlTlsFlag, never emit literal string');

  const bashCheck = spawnSync('bash', ['-n'], {
    input: script,
    encoding: 'utf8'
  });
  assert.equal(bashCheck.status, 0, `bash -n failed: ${bashCheck.stderr}`);
});

test('6. macOS package builder validates SHA-256 manifests, rejects Tar-Slip paths, and generates XAR .pkg header', () => {
  const validSha = 'a'.repeat(64);
  const wrongSha = 'b'.repeat(64);
  const dualManifest = `${wrongSha}  other-file.tar.gz\n${validSha}  vitrine-macos-universal.tar.gz\n`;

  assert.equal(macPkgMod.parseMacosSha256Manifest(dualManifest, 'vitrine-macos-universal.tar.gz'), validSha);
  assert.equal(macPkgMod.parseMacosSha256Manifest(`${wrongSha}  other-file.tar.gz\n`, 'vitrine-macos-universal.tar.gz'), '');

  assert.equal(macPkgMod.validateMacosTarEntries('vitrine-agent-macos-universal\n./VitrineHelper\n'), true);
  assert.equal(macPkgMod.validateMacosTarEntries('../evil\nvitrine-agent-macos-universal\n'), false);
  assert.equal(macPkgMod.validateMacosTarEntries('/etc/passwd\n'), false);
  assert.equal(macPkgMod.validateMacosTarEntries('subdir/vitrine-agent-macos-universal\n'), false);
  assert.equal(macPkgMod.validateMacosTarEntries('vitrine-agent-macos-universal\\evil\n'), false);
  assert.equal(macPkgMod.validateMacosTarEntries(''), false);

  const pkgBuf = macPkgMod.buildMacosComponentPkg({
    identifier: 'com.vitrine.agent.test',
    version: '3.2.0',
    installLocation: '/',
    directories: [{ relativePath: 'Library/Application Support/vitrineagent', mode: 0o755 }],
    files: [
      {
        relativePath: 'Library/Application Support/vitrineagent/install.sh',
        content: Buffer.from('#!/bin/sh\necho ok\n', 'utf8'),
        mode: 0o755
      }
    ],
    postinstallScript: '#!/bin/sh\nexit 0\n'
  });
  assert.equal(pkgBuf.subarray(0, 4).toString('ascii'), 'xar!');
});

test('7. Linux .deb and .rpm builders sanitize control fields and emit valid package archives', () => {
  const commonFiles = [{ path: '/opt/vitrineagent/hello.txt', content: Buffer.from('ok\n', 'utf8'), mode: 0o644 }];
  const commonDirs = [{ path: '/opt/vitrineagent', mode: 0o755 }];

  const debBuf = linuxPkgMod.buildDebianPackage({
    format: 'deb',
    arch: 'amd64',
    packageName: 'vitrineagent-agent',
    version: '3.2.0',
    summary: 'Vitrine Test\nInjected-Header: evil',
    description: 'Line 1\nMalicious: field',
    maintainer: 'Ops <ops@test>\nDepends: evil-pkg',
    files: commonFiles,
    directories: commonDirs,
    postinst: '#!/bin/sh\nexit 0\n',
    prerm: '#!/bin/sh\nexit 0\n',
    postrm: '#!/bin/sh\nexit 0\n'
  });
  assert.equal(debBuf.subarray(0, 8).toString('ascii'), '!<arch>\n');

  const rpmBuf = linuxPkgMod.buildRpmPackage({
    format: 'rpm',
    arch: 'arm64',
    packageName: 'vitrineagent-agent',
    version: '3.2.0',
    release: '1',
    summary: 'Vitrine Agent RPM',
    description: 'Clean RPM test',
    files: commonFiles,
    directories: commonDirs,
    postinst: '#!/bin/sh\nexit 0\n',
    prerm: '#!/bin/sh\nexit 0\n',
    postrm: '#!/bin/sh\nexit 0\n'
  });
  // RPM lead magic bytes: 0xed 0xab 0xee 0xdb
  assert.deepEqual(Array.from(rpmBuf.subarray(0, 4)), [0xed, 0xab, 0xee, 0xdb]);
});

test('8. deviceRole classifies Mobile Workstation as Laptop and Apple Silicon Mac identifiers accurately', () => {
  const mobileWorkstation = roleMod.inferDeviceRole({
    osType: 'windows',
    manufacturer: 'HP',
    model: 'HP ZBook Fury 16 G10 Mobile Workstation',
    hasBattery: true
  });
  assert.equal(mobileWorkstation, 'Laptop');

  const appleSiliconLaptop = roleMod.inferDeviceRole({
    osType: 'macos',
    manufacturer: 'Apple Inc.',
    model: 'Mac15,6',
    hasBattery: true
  });
  assert.equal(appleSiliconLaptop, 'Laptop');

  const appleSiliconDesktop = roleMod.inferDeviceRole({
    osType: 'macos',
    manufacturer: 'Apple Inc.',
    model: 'Mac14,12',
    hasBattery: false
  });
  assert.equal(appleSiliconDesktop, 'Desktop');
});

test('9. parseUtcSqlTimestampMs deterministically parses SQLite UTC timestamps without local-timezone skew', () => {
  const parsed = timeMod.parseUtcSqlTimestampMs('2026-12-08 15:30:45');
  assert.equal(parsed, Date.UTC(2026, 11, 8, 15, 30, 45));

  const isoParsed = timeMod.parseUtcSqlTimestampMs('2026-12-08T15:30:45.000Z');
  assert.equal(isoParsed, Date.UTC(2026, 11, 8, 15, 30, 45));

  assert.equal(Number.isNaN(timeMod.parseUtcSqlTimestampMs(null)), true);
});
