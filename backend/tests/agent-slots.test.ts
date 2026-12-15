import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-agent-slots-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });

process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-agent-slots-32b';
process.env.VITRINE_SETUP_CODE = 'TEST-SETUP-SLOTS-0001';
process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS = 'true';

let app: FastifyInstance;
let dbMod: typeof import('../src/db/index.js');
let vault: typeof import('../src/services/vault/index.js');
let auditMod: typeof import('../src/services/audit/index.js');
let slotsMod: typeof import('../src/services/updater/agentSlots.js');
let rolloutMod: typeof import('../src/services/updater/agentRollout.js');
let checkinMod: typeof import('../src/services/agent/checkinProcessor.js');
let signingMod: typeof import('../src/services/signing/index.js');
let winBuilderMod: typeof import('../src/services/agent/windowsPeBuilder.js');
let linBuilderMod: typeof import('../src/services/agent/linuxPackageBuilder.js');
let macBuilderMod: typeof import('../src/services/agent/macosPackageBuilder.js');

let adminCookie = '';
const tenantId = 't-slots-acme';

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

function makeFakeBinary(magic: 'pe' | 'elf' | 'macho' | 'bad', byteLen = 8192): Buffer {
  const buf = crypto.randomBytes(byteLen);
  if (magic === 'pe') {
    buf[0] = 0x4d; // M
    buf[1] = 0x5a; // Z
  } else if (magic === 'elf') {
    buf[0] = 0x7f;
    buf[1] = 0x45; // E
    buf[2] = 0x4c; // L
    buf[3] = 0x46; // F
  } else if (magic === 'macho') {
    buf.writeUInt32BE(0xcafebabe, 0);
  } else {
    buf.write('BAD!', 0, 'ascii');
  }
  return buf;
}

function packFlatTarGzBase64(files: Record<string, Buffer>): string {
  const work = fs.mkdtempSync(path.join(tmpRoot, 'tar-pack-'));
  try {
    const names = Object.keys(files);
    for (const name of names) {
      fs.writeFileSync(path.join(work, name), files[name], { mode: 0o755 });
    }
    const outTar = path.join(work, 'bundle.tar.gz');
    execFileSync('tar', ['-czf', outTar, ...names], { cwd: work });
    return fs.readFileSync(outTar).toString('base64');
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  vault = await import('../src/services/vault/index.js');
  auditMod = await import('../src/services/audit/index.js');
  slotsMod = await import('../src/services/updater/agentSlots.js');
  rolloutMod = await import('../src/services/updater/agentRollout.js');
  checkinMod = await import('../src/services/agent/checkinProcessor.js');
  signingMod = await import('../src/services/signing/index.js');
  winBuilderMod = await import('../src/services/agent/windowsPeBuilder.js');
  linBuilderMod = await import('../src/services/agent/linuxPackageBuilder.js');
  macBuilderMod = await import('../src/services/agent/macosPackageBuilder.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');

  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();

  dbMod.db
    .prepare(
      "INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, lifecycle_state) VALUES (?, 'Slots Lab Inc', 'slots-lab', 'ops@slots.test', 'active')"
    )
    .run(tenantId);

  app = Fastify({ bodyLimit: 60 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  const setupRes = await app.inject({
    method: 'POST',
    url: '/api/auth/setup-initial-admin',
    payload: {
      setupCode: 'TEST-SETUP-SLOTS-0001',
      username: 'slotsadmin',
      email: 'slotsadmin@acme.test',
      password: 'Str0ng!SlotsPassword99'
    }
  });
  assert.equal(setupRes.statusCode, 200);
  const setupBody = setupRes.json() as { totpSecret: string };
  adminCookie = extractCookie(setupRes.headers['set-cookie'], 'vitrine_session');
  const code = vault.generateTotpForStep(setupBody.totpSecret, Math.floor(Date.now() / 1000 / 30));
  const mfaRes = await app.inject({
    method: 'POST',
    url: '/api/auth/verify-mfa',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { code, totpOnly: true }
  });
  assert.equal(mfaRes.statusCode, 200);
});

test.after(async () => {
  try {
    await app?.close();
  } catch {}
  try {
    dbMod?.closeDatabase();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('1. Release catalog parser handles scoped agent-* releases, pending macOS CI, and alpha-agents manifests', () => {
  const releases = [
    {
      tag_name: 'v3.6.0',
      draft: false,
      prerelease: false,
      published_at: '2026-12-15T10:00:00Z',
      target_commitish: 'abcdef123456',
      assets: [
        {
          name: 'vitrine-windows-agents.tar.gz',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/v3.6.0/vitrine-windows-agents.tar.gz'
        },
        {
          name: 'vitrine-windows-agents.tar.gz.sha256',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/v3.6.0/vitrine-windows-agents.tar.gz.sha256'
        },
        {
          name: 'vitrine-linux-agents.tar.gz',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/v3.6.0/vitrine-linux-agents.tar.gz'
        },
        {
          name: 'vitrine-linux-agents.tar.gz.sha256',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/v3.6.0/vitrine-linux-agents.tar.gz.sha256'
        }
      ]
    },
    {
      tag_name: 'agent-macos-v3.5.0',
      draft: false,
      prerelease: false,
      published_at: '2026-12-14T10:00:00Z',
      target_commitish: '1234567abcdef',
      assets: [
        {
          name: 'vitrine-macos-universal.tar.gz',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/agent-macos-v3.5.0/vitrine-macos-universal.tar.gz'
        },
        {
          name: 'vitrine-macos-universal.tar.gz.sha256',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/agent-macos-v3.5.0/vitrine-macos-universal.tar.gz.sha256'
        }
      ]
    },
    {
      tag_name: 'agent-windows-v3.6.1',
      draft: false,
      prerelease: false,
      published_at: '2026-12-15T12:00:00Z',
      target_commitish: '9988776655',
      assets: [
        {
          name: 'vitrine-windows-agents.tar.gz',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/agent-windows-v3.6.1/vitrine-windows-agents.tar.gz'
        },
        {
          name: 'vitrine-windows-agents.tar.gz.sha256',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/agent-windows-v3.6.1/vitrine-windows-agents.tar.gz.sha256'
        }
      ]
    },
    {
      tag_name: 'alpha-agents',
      draft: false,
      prerelease: true,
      published_at: '2026-12-15T13:00:00Z',
      assets: [
        {
          name: 'vitrine-linux-agents.tar.gz',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/alpha-agents/vitrine-linux-agents.tar.gz'
        },
        {
          name: 'vitrine-linux-agents.tar.gz.sha256',
          browser_download_url: 'https://github.com/TylerHats/Vitrine-RMM/releases/download/alpha-agents/vitrine-linux-agents.tar.gz.sha256'
        }
      ]
    }
  ];

  const alphaManifest = {
    schema: 1,
    families: {
      linux: {
        version: '3.7.0',
        commit: 'deadbeef1234',
        minSupportedAgentVersion: '2.4.0'
      }
    }
  };

  const catalog = slotsMod.parseAgentReleasesCatalog(releases, alphaManifest);
  assert.equal(catalog.stable.windows.latestTag, 'agent-windows-v3.6.1');
  assert.equal(catalog.stable.windows.latestAvailable?.version, '3.6.1');
  assert.equal(catalog.stable.linux.latestTag, 'v3.6.0');
  assert.equal(catalog.stable.linux.latestAvailable?.version, '3.6.0');
  // macOS latest release tag is v3.6.0, yet latest downloadable asset safely falls back to agent-macos-v3.5.0
  assert.equal(catalog.stable.macos.latestTag, 'v3.6.0');
  assert.equal(catalog.stable.macos.latestAvailable?.releaseTag, 'agent-macos-v3.5.0');
  assert.equal(catalog.stable.macos.latestAvailable?.version, '3.5.0');
  // Rolling alpha manifest
  assert.equal(catalog.alpha.linux?.version, '3.7.0');
  assert.equal(catalog.alpha.linux?.commit, 'deadbeef1234');
  assert.equal(catalog.alpha.linux?.releaseTag, 'alpha-agents');
});

test('2. Tarball & SHA-256 validators reject path traversal, symlinks, subdirectories, and mismatched checksums', () => {
  const allowed = new Set(['vitrine-agent-linux-x86_64', 'vitrine-agent-linux-arm64']);
  assert.equal(slotsMod.validateTarBundleEntries('vitrine-agent-linux-x86_64\n./vitrine-agent-linux-arm64\n', allowed), true);
  assert.equal(slotsMod.validateTarBundleEntries('../vitrine-agent-linux-x86_64\n', allowed), false);
  assert.equal(slotsMod.validateTarBundleEntries('/vitrine-agent-linux-x86_64\n', allowed), false);
  assert.equal(slotsMod.validateTarBundleEntries('subdir/vitrine-agent-linux-x86_64\n', allowed), false);
  assert.equal(slotsMod.validateTarBundleEntries('vitrine-agent-linux-x86_64/\n', allowed), false);
  assert.equal(slotsMod.validateTarBundleEntries('unexpected.bin\n', allowed), false);

  assert.equal(
    slotsMod.validateTarBundleVerboseEntries(
      '-rwxr-xr-x 0/0 8192 2026-12-15 10:00 vitrine-agent-linux-x86_64\n',
      allowed
    ),
    true
  );
  assert.equal(
    slotsMod.validateTarBundleVerboseEntries(
      'lrwxr-xr-x 0/0 0 2026-12-15 10:00 vitrine-agent-linux-x86_64 -> /etc/passwd\n',
      allowed
    ),
    false
  );
  assert.equal(
    slotsMod.validateTarBundleVerboseEntries(
      '-rwxr-xr-x 0/0 0 2026-12-15 10:00 vitrine-agent-linux-arm64 link to vitrine-agent-linux-x86_64\n',
      allowed
    ),
    false
  );

  const hash = 'a'.repeat(64);
  assert.equal(
    slotsMod.parseBundleSha256Manifest(`${hash}  dist/vitrine-windows-agents.tar.gz\n`, 'vitrine-windows-agents.tar.gz'),
    hash
  );
  assert.equal(
    slotsMod.parseBundleSha256Manifest(`${hash}  wrong-file.tar.gz\n`, 'vitrine-windows-agents.tar.gz'),
    ''
  );
});

test('3. Manual slot uploads validate binary magic/tar safety, override resolvers, and rollback cleanly via .prev', async () => {
  // Reject symlink tarball for Linux (paired with >=4KB payload so tar validator rejects the symlink itself)
  const badWork = fs.mkdtempSync(path.join(tmpRoot, 'bad-tar-'));
  fs.writeFileSync(path.join(badWork, 'vitrine-agent-linux-arm64'), makeFakeBinary('elf', 8192));
  fs.symlinkSync('/etc/passwd', path.join(badWork, 'vitrine-agent-linux-x86_64'));
  const symTar = path.join(badWork, 'bad.tar.gz');
  execFileSync('tar', ['-czf', symTar, 'vitrine-agent-linux-arm64', 'vitrine-agent-linux-x86_64'], { cwd: badWork });
  await assert.rejects(
    () =>
      slotsMod.installAgentSlotFromUpload('linux', {
        base64Data: fs.readFileSync(symTar).toString('base64'),
        version: '3.9.9'
      }),
    /Invalid or unsafe archive contents/
  );
  fs.rmSync(badWork, { recursive: true, force: true });

  // Reject invalid magic header on Linux binary
  const badMagicB64 = packFlatTarGzBase64({
    'vitrine-agent-linux-x86_64': makeFakeBinary('bad', 8192)
  });
  await assert.rejects(
    () => slotsMod.installAgentSlotFromUpload('linux', { base64Data: badMagicB64, version: '3.4.0' }),
    /failed ELF header/
  );

  // Upload Windows v3.8.0 bundle
  const winFilesV1 = {
    'vitrine-companion-template.exe': makeFakeBinary('pe'),
    'vitrine-tray-template.exe': makeFakeBinary('pe'),
    'vitrine-installer-template.exe': makeFakeBinary('pe'),
    'vitrine-companion-setup-template.exe': makeFakeBinary('pe'),
    'vitrine-quicksupport-template.exe': makeFakeBinary('pe')
  };
  const winV1 = await slotsMod.installAgentSlotFromUpload('windows', {
    base64Data: packFlatTarGzBase64(winFilesV1),
    filename: 'win-3.8.0.tar.gz',
    version: '3.8.0',
    commit: '1111aaaa',
    actor: 'testadmin'
  });
  assert.equal(winV1.success, true);
  assert.equal(slotsMod.getActiveAgentSlotVersion('windows'), '3.8.0');
  const winCompPath = slotsMod.getActiveAgentSlotBinaryPath('windows', 'vitrine-companion-template.exe');
  assert.ok(winCompPath && winCompPath.includes(path.join('agent-slots', 'windows')));
  assert.equal(signingMod.codeSigningService.getRawWindowsAgentsDir(), slotsMod.getAgentSlotDir('windows'));
  assert.equal(
    winBuilderMod.resolveWindowsTemplatePath('vitrine-companion-template.exe'),
    winCompPath
  );

  // Upgrade Windows to v3.9.0 -> check .prev rollback -> restore v3.8.0 -> reset to bundled
  await slotsMod.installAgentSlotFromUpload('windows', {
    base64Data: packFlatTarGzBase64(winFilesV1),
    filename: 'win-3.9.0.tar.gz',
    version: '3.9.0',
    commit: '2222bbbb',
    actor: 'testadmin'
  });
  assert.equal(slotsMod.getActiveAgentSlotVersion('windows'), '3.9.0');

  const rbPrev = await slotsMod.rollbackAgentSlot('windows', { mode: 'previous', actor: 'testadmin' });
  assert.equal(rbPrev.mode, 'previous');
  assert.equal(slotsMod.getActiveAgentSlotVersion('windows'), '3.8.0');

  // Upload Linux v3.4.5 and macOS v3.3.0 bundles
  await slotsMod.installAgentSlotFromUpload('linux', {
    base64Data: packFlatTarGzBase64({
      'vitrine-agent-linux-x86_64': makeFakeBinary('elf'),
      'vitrine-agent-linux-arm64': makeFakeBinary('elf'),
      'vitrine-agent-linux-headless-x86_64': makeFakeBinary('elf'),
      'vitrine-agent-linux-headless-arm64': makeFakeBinary('elf')
    }),
    version: '3.4.5',
    actor: 'testadmin'
  });
  const macAgentBuf = makeFakeBinary('macho');
  const macHelperBuf = makeFakeBinary('macho');
  await slotsMod.installAgentSlotFromUpload('macos', {
    base64Data: packFlatTarGzBase64({
      'vitrine-agent-macos-universal': macAgentBuf,
      VitrineHelper: macHelperBuf
    }),
    version: '3.3.0',
    actor: 'testadmin'
  });

  assert.equal(slotsMod.getActiveAgentSlotVersion('linux'), '3.4.5');
  assert.equal(slotsMod.getActiveAgentSlotVersion('macos'), '3.3.0');
  assert.ok(
    linBuilderMod.resolveCompiledPosixBinaryPath('linux', 'amd64', false)?.includes(path.join('agent-slots', 'linux'))
  );
  const macRes = await macBuilderMod.resolveCompiledMacosArtifacts();
  assert.ok(macRes.agentBuffer && Buffer.compare(macRes.agentBuffer, macAgentBuf) === 0);
  assert.ok(macRes.helperBuffer && Buffer.compare(macRes.helperBuffer, macHelperBuf) === 0);
});

test('4. Per-OS OTA manifests, check-ins, and macOS legacy cache avoid false mismatch loops', () => {
  const legacyCacheDir = path.join(tmpDataDir, 'macos-cache');
  fs.mkdirSync(legacyCacheDir, { recursive: true });
  const legacyBin = path.join(legacyCacheDir, 'vitrine-agent-macos-universal');
  fs.writeFileSync(legacyBin, makeFakeBinary('macho', 8192));
  fs.writeFileSync(path.join(legacyCacheDir, 'version.txt'), '3.1.9\n');

  rolloutMod.clearOtaPlatformCache();
  const manifest = rolloutMod.buildOtaManifestPayload();
  assert.equal(manifest.familyVersions.windows, '3.8.0');
  assert.equal(manifest.familyVersions.linux, '3.4.5');
  assert.equal(manifest.familyVersions.macos, '3.3.0');
  assert.equal(manifest.platforms['windows']?.version, '3.8.0');
  assert.equal(manifest.platforms['linux-x86_64']?.version, '3.4.5');
  assert.equal(manifest.platforms['macos-universal']?.version, '3.3.0');
  // Legacy macos-cache is retained intact and never deleted across calls
  assert.equal(fs.existsSync(legacyBin), true);

  rolloutMod.upsertAgentUpdatePolicy({
    scope_tier: 'client',
    target_id: tenantId,
    mode: 'auto_immediate',
    update_tray: true,
    auto_rollback: true,
    allow_newer_agents: true
  });

  // Enroll test devices to verify check-in OTA target comparison uses OS-specific slot versions
  const tokenHashMac = crypto.createHash('sha256').update('mac-slot-tok').digest('hex');
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, companion_installed, companion_version, agent_protocol_version, agent_token_hash, last_ota_status)
       VALUES ('dev-mac-330', 'mesh-mac-330', ?, 'MAC-330-OK', 'macos', 'online', 1, '3.3.0', 2, ?, 'idle')`
    )
    .run(tenantId, tokenHashMac);
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, companion_installed, companion_version, agent_protocol_version, agent_token_hash, last_ota_status)
       VALUES ('dev-lin-330', 'mesh-lin-330', ?, 'LNX-330-UPG', 'linux', 'online', 1, '3.3.0', 2, ?, 'idle')`
    )
    .run(tenantId, crypto.createHash('sha256').update('lin-slot-tok').digest('hex'));

  const macRow = dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get('dev-mac-330') as any;
  const macRes = checkinMod.processAgentCheckin(
    macRow,
    { hostname: 'MAC-330-OK', osType: 'macos', companionVersion: '3.3.0', agentProtocolVersion: 2 },
    '127.0.0.1',
    'http'
  );
  // macOS at 3.3.0 matches macOS slot 3.3.0 even though Windows is 3.8.0 and Linux is 3.4.5
  assert.equal(macRes.otaUpdate, null);

  const macOldRes = checkinMod.processAgentCheckin(
    macRow,
    { hostname: 'MAC-330-OK', osType: 'macos', companionVersion: '3.2.0', agentProtocolVersion: 2 },
    '127.0.0.1',
    'http'
  );
  assert.equal(macOldRes.otaUpdate?.available, true);
  assert.equal(macOldRes.otaUpdate?.targetVersion, '3.3.0');
  assert.ok(macOldRes.otaUpdate?.signature);

  const linRow = dbMod.db.prepare('SELECT * FROM devices WHERE id = ?').get('dev-lin-330') as any;
  const linRes = checkinMod.processAgentCheckin(
    linRow,
    { hostname: 'LNX-330-UPG', osType: 'linux', companionVersion: '3.3.0', agentProtocolVersion: 2 },
    '127.0.0.1',
    'http'
  );
  assert.equal(linRes.otaUpdate?.available, true);
  assert.equal(linRes.otaUpdate?.targetVersion, '3.4.5');
  assert.ok(linRes.otaUpdate?.signature);
});

test('5. Preflight risk checker & HTTP slot routes report unsupported devices and persist channel changes', async () => {
  dbMod.db
    .prepare(
      `INSERT INTO devices (id, mesh_node_id, tenant_id, hostname, os_type, status, companion_installed, companion_version, agent_protocol_version, lifecycle_state)
       VALUES
       ('dev-win-legacy', 'mesh-w-leg', ?, 'WIN-OLD-215', 'windows', 'online', 1, '2.1.5', 1, 'active'),
       ('dev-lin-unknown', 'mesh-l-unk', ?, 'LNX-UNKNOWN', 'linux', 'offline', 1, '', 2, 'active'),
       ('dev-lin-proto1', 'mesh-l-p1', ?, 'LNX-PROTO1', 'linux', 'online', 1, '3.1.0', 1, 'active')`
    )
    .run(tenantId, tenantId, tenantId);

  const winPreflight = slotsMod.getAgentSlotUpdatePreflight('windows');
  assert.equal(winPreflight.criticalCount, 1);
  assert.equal(winPreflight.atRiskDevices[0]?.riskType, 'below_min_supported');
  assert.equal(winPreflight.atRiskDevices[0]?.hostname, 'WIN-OLD-215');

  const linPreflight = slotsMod.getAgentSlotUpdatePreflight('linux', { targetVersion: '3.4.5' });
  assert.equal(linPreflight.criticalCount, 0);
  assert.equal(linPreflight.warningCount, 2);
  assert.deepEqual(
    linPreflight.atRiskDevices.map((d) => d.riskType).sort(),
    ['legacy_protocol', 'unknown_version']
  );

  const macPreflight = slotsMod.getAgentSlotUpdatePreflight('macos');
  assert.equal(macPreflight.atRiskCount, 0);

  const srvPreflight = slotsMod.getAgentSlotUpdatePreflight('server');
  assert.equal(srvPreflight.criticalCount, 1);
  assert.equal(srvPreflight.warningCount, 2);
  assert.equal(srvPreflight.atRiskCount, 3);

  // HTTP API verification
  const overviewRes = await app.inject({
    method: 'GET',
    url: '/api/updater/agent-slots',
    headers: { cookie: adminCookie }
  });
  assert.equal(overviewRes.statusCode, 200);
  const overviewBody = overviewRes.json() as {
    deploymentMode: 'docker' | 'bare_metal';
    dockerAgentUpdatesSupported: boolean;
    slots: Record<'windows' | 'linux' | 'macos', { installedVersion: string; preflight: { atRiskCount: number } }>;
  };
  assert.ok(['docker', 'bare_metal'].includes(overviewBody.deploymentMode));
  assert.equal(overviewBody.dockerAgentUpdatesSupported, true);
  assert.equal(overviewBody.slots.windows.installedVersion, '3.8.0');
  assert.equal(overviewBody.slots.windows.preflight.atRiskCount, 1);

  const preflightRes = await app.inject({
    method: 'GET',
    url: '/api/updater/agent-slots/windows/preflight',
    headers: { cookie: adminCookie }
  });
  assert.equal(preflightRes.statusCode, 200);
  assert.equal((preflightRes.json() as any).criticalCount, 1);

  const chanRes = await app.inject({
    method: 'POST',
    url: '/api/updater/agent-slots/macos/channel',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { channel: 'alpha' }
  });
  assert.equal(chanRes.statusCode, 200);
  assert.equal(slotsMod.getAgentSlotChannels().macos, 'alpha');

  // Bundled rollback clears override slot
  const resetRes = await app.inject({
    method: 'POST',
    url: '/api/updater/agent-slots/windows/rollback',
    headers: { cookie: adminCookie, 'x-vitrine-csrf': '1' },
    payload: { mode: 'bundled' }
  });
  assert.equal(resetRes.statusCode, 200);
  assert.equal((resetRes.json() as any).mode, 'bundled');
});
