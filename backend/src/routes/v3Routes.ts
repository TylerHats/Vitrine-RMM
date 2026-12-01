import type { FastifyInstance } from 'fastify';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { db, APP_VERSION } from '../db/index.js';
import { verifyAuditLogChain } from '../services/audit/index.js';
import { sendHealthDigestSummaryIfDue } from '../services/smtp/index.js';
import {
  ensureInitialScriptVersion,
  rollbackScriptToVersion
} from '../services/automation/customFields.js';
import { codeSigningService } from '../services/signing/index.js';
import { resolveCompiledPosixBinary } from '../services/agent/linuxPackageBuilder.js';
import { agentSocketHub } from '../services/agent/socketHub.js';
import { executeOnDevice } from '../services/meshcentral/index.js';
import { quoteBashLiteral } from '../services/agent/installerGenerator.js';
import {
  getDeviceProcessTree,
  setDeviceServiceStartupType,
  searchDeviceRegistryOrConfig,
  setDeviceRegistryValueFull,
  deleteDeviceRegistryKey,
  upsertDeviceScheduledTask,
  deleteDeviceScheduledTask,
  getDeviceStartupItems,
  addOrRemoveStartupItem,
  getDeviceFilePermissions,
  updateDeviceFilePermissions,
  getChunkStagingDir,
  pushFileBufferToDevice,
  pullFileBufferFromDevice,
  extractJsonBetweenMarkers
} from '../services/tools/deviceTools.js';
import { computeAgentTokenHash, decryptVaultSecret, encryptVaultSecret } from '../services/vault/index.js';
import {
  cancelRemoteConsentRequest,
  createRemoteConsentRequest,
  getRemoteConsentRequestStatus,
  recordAgentConsentResponse
} from '../services/consent/index.js';
import {
  runDeepHardwareAndPackageScan,
  uninstallDeviceSoftwarePackage,
  enforceWindowsDefenderPolicy
} from '../services/tools/telemetryDeepScan.js';
import {
  getStoredOemUpdates,
  scanOemDriverUpdates,
  applyOemDriverUpdates
} from '../services/tools/oemDrivers.js';
import {
  listShadowItDetections,
  scanShadowItFromInventory,
  updateShadowItStatus,
  remediateShadowItDetection
} from '../services/shadowIt/index.js';
import {
  generateQbrPdfBuffer,
  dispatchScheduledQbrReportsIfDue,
  upsertQbrSchedule
} from '../services/reports/qbrPdf.js';
import {
  listBackupStorageTargets,
  createBackupStorageTarget,
  runEndpointResticBackup,
  listEndpointResticSnapshots,
  browseEndpointResticSnapshotFiles,
  restoreEndpointResticSnapshot
} from '../services/backup/endpointBackups.js';
import {
  resolveEffectiveDevicePolicy,
  parsePolicyBannerConfig
} from '../services/policy/index.js';
import {
  canUserAccessTenant,
  getActorUsername,
  getAllowedTenantIds,
  hasUserPermission,
  isSuperAdminRole,
  isTechnicianOrAbove
} from '../services/auth/index.js';
import {
  listRelayConfiguration,
  setTenantRelays,
  setSiteRelays,
  getDeviceRelayAssignments
} from '../services/relays/index.js';
import {
  walkL2Topology,
  inspectRedfishAppliance,
  dispatchRedfishAction
} from '../services/network/redfishAndSnmp.js';
import {
  listMigrationProviders,
  getMigrationProvider
} from '../services/migrations/index.js';
import { amtMpsServer } from '../services/amt/mpsServer.js';
import { dispatchAmtPowerAction, type AmtPowerAction } from '../services/amt/wsmanClient.js';
import { execFile } from 'child_process';
import { promisify } from 'util';
import os from 'os';

const execFileAsyncV3 = promisify(execFile);

function constantTimeEquals(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function authenticateAgentRequest(request: any): any | null {
  const token = String(request.headers?.['x-vitrine-agent-token'] || '').trim();
  if (!token) return null;
  const tokHash = computeAgentTokenHash(token);
  const direct = db
    .prepare(
      "SELECT id, hostname, os_type, agent_binary_variant, agent_auth_token FROM devices WHERE agent_token_hash = ? AND COALESCE(lifecycle_state, 'active') != 'archived' LIMIT 1"
    )
    .get(tokHash) as any;
  if (direct) {
    const decrypted = decryptVaultSecret(direct.agent_auth_token) || String(direct.agent_auth_token || '');
    if (decrypted && constantTimeEquals(token, decrypted)) {
      return direct;
    }
  }
  const legacyDevs = db
    .prepare(
      "SELECT id, hostname, os_type, agent_binary_variant, agent_auth_token FROM devices WHERE agent_token_hash IS NULL AND agent_auth_token IS NOT NULL AND COALESCE(lifecycle_state, 'active') != 'archived'"
    )
    .all() as any[];
  for (const d of legacyDevs) {
    const decrypted = decryptVaultSecret(d.agent_auth_token) || String(d.agent_auth_token || '');
    if (decrypted && constantTimeEquals(token, decrypted)) {
      try {
        db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokHash, d.id);
      } catch {}
      return d;
    }
  }
  return null;
}

function authorizeDeviceRequest(
  request: any,
  reply: any,
  deviceId: string,
  opts: { allowReadOnlyAuditor?: boolean } = {}
): any | null {
  const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(deviceId) as any;
  if (!dev) {
    reply.code(404).send({ error: 'Device not found' });
    return null;
  }
  const user = request.auth?.user;
  if (!canUserAccessTenant(user, dev.tenant_id)) {
    reply.code(403).send({ error: 'Forbidden' });
    return null;
  }
  if (!opts.allowReadOnlyAuditor && !isTechnicianOrAbove(user?.role)) {
    reply.code(403).send({ error: 'Technician role or higher is required.' });
    return null;
  }
  return dev;
}

function resolveOtaPlatformBuffer(platform: string): { buffer: Buffer; signed: boolean; filename: string } | null {
  const p = String(platform || '').toLowerCase();
  if (p === 'windows' || p === 'win64' || p === 'windows-x86_64') {
    const resolved = codeSigningService.getSignedOrRawTemplatePath('vitrine-companion-template.exe');
    if (resolved && fs.existsSync(resolved.path)) {
      return {
        buffer: fs.readFileSync(resolved.path),
        signed: resolved.signed,
        filename: 'vitrine-companion.exe'
      };
    }
    return null;
  }
  const map: Record<string, { target: 'linux-desktop' | 'linux-headless' | 'macos'; arch: 'amd64' | 'arm64' | 'universal'; fn: string }> = {
    'linux-x86_64': { target: 'linux-desktop', arch: 'amd64', fn: 'vitrine-agent-linux-x86_64' },
    'linux-arm64': { target: 'linux-desktop', arch: 'arm64', fn: 'vitrine-agent-linux-arm64' },
    'linux-headless-x86_64': { target: 'linux-headless', arch: 'amd64', fn: 'vitrine-agent-linux-headless-x86_64' },
    'linux-headless-arm64': { target: 'linux-headless', arch: 'arm64', fn: 'vitrine-agent-linux-headless-arm64' },
    'macos-universal': { target: 'macos', arch: 'universal', fn: 'vitrine-agent-macos-universal' }
  };
  const cfg = map[p];
  if (!cfg) return null;
  const buf = resolveCompiledPosixBinary(cfg.target, cfg.arch);
  if (!buf) return null;
  return { buffer: buf, signed: false, filename: cfg.fn };
}

export async function registerV3Routes(server: FastifyInstance) {
  // Cryptographic HMAC-SHA256 Audit Log Chain Verification (#28)
  server.get('/api/audit-logs/verify', async (request: any, reply: any) => {
    const user = request.auth?.user;
    const isAdminOrAudit =
      isSuperAdminRole(user?.role) ||
      isTechnicianOrAbove(user?.role) ||
      hasUserPermission(user, 'audit:export');
    if (!isAdminOrAudit) {
      return reply.code(403).send({ error: 'Insufficient permissions to verify audit log integrity' });
    }
    return {
      success: true,
      ...verifyAuditLogChain()
    };
  });

  // Script Version History & Rollback (#21)
  server.get('/api/scripts/:id/versions', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const user = request.auth?.user;
    const script = db.prepare('SELECT * FROM scripts WHERE id = ?').get(id) as any;
    if (!script) {
      return reply.code(404).send({ error: 'Script not found' });
    }
    if (script.tenant_id && !canUserAccessTenant(user, script.tenant_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    ensureInitialScriptVersion(script);
    const versions = db
      .prepare('SELECT * FROM script_versions WHERE script_id = ? ORDER BY version_number DESC')
      .all(id);
    return {
      success: true,
      scriptId: id,
      versions
    };
  });

  server.post('/api/scripts/:id/rollback/:versionId', async (request: any, reply: any) => {
    const { id, versionId } = request.params as { id: string; versionId: string };
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) {
      return reply.code(403).send({ error: 'Technician role required' });
    }
    const script = db.prepare('SELECT * FROM scripts WHERE id = ?').get(id) as any;
    if (!script) {
      return reply.code(404).send({ error: 'Script not found' });
    }
    if (script.tenant_id ? !canUserAccessTenant(user, script.tenant_id) : !isSuperAdminRole(user?.role)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const isProtected =
      Boolean(script.is_builtin) ||
      ['admin', 'super_admin', 'msp_super_admin'].includes(String(script.required_role || '').toLowerCase());
    if (isProtected && !isSuperAdminRole(user?.role)) {
      return reply.code(403).send({ error: 'Only Super Administrators can roll back built-in or admin scripts.' });
    }
    if (isProtected && !request.auth?.mfaVerified) {
      const mfaRow = (db.prepare('SELECT require_mfa_for_secrets FROM policies WHERE is_global = 1 LIMIT 1').get() || {}) as any;
      if (Number(mfaRow.require_mfa_for_secrets ?? 1) === 1) {
        return reply.code(403).send({
          error: 'Two-factor authentication verification is required for this action.',
          code: 'MFA_REQUIRED',
          mfaRequired: true
        });
      }
    }
    const actor = getActorUsername(request);
    const res = rollbackScriptToVersion(id, versionId, actor);
    if (!res.success) {
      return reply.code(404).send({ error: res.error || 'Rollback failed' });
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Script Version Rollback', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      actor,
      `Rolled back script '${res.script?.name || id}' to v${res.restoredFromVersion} (new head v${res.newVersion})`
    );
    return {
      success: true,
      script: res.script,
      newVersion: res.newVersion,
      restoredFromVersion: res.restoredFromVersion
    };
  });

  // Trigger Scheduled Health Digest Email Immediately (#29)
  server.post('/api/smtp/digest-now', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isSuperAdminRole(user?.role) && !hasUserPermission(user, 'settings:write')) {
      return reply.code(403).send({ error: 'Administrator permission required' });
    }
    const res = await sendHealthDigestSummaryIfDue(true);
    if (!res.sent) {
      return reply.code(400).send({ error: res.reason || 'Failed to send health digest' });
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Health Digest Dispatched', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Manually dispatched scheduled fleet health digest to ${res.recipients || 0} recipient(s)`
    );
    return { success: true, ...res };
  });

  // ============================================================================
  // Milestone 3: Agent OTA Self-Update & Re-Signing (#5)
  // ============================================================================
  server.get('/api/agent/ota-manifest', async (request: any, reply: any) => {
    const agent = authenticateAgentRequest(request);
    if (!agent && !request.auth?.user) {
      return reply.code(401).send({ error: 'Valid agent token or authenticated session required' });
    }
    const plats = ['windows', 'linux-x86_64', 'linux-arm64', 'linux-headless-x86_64', 'linux-headless-arm64', 'macos-universal'];
    const entries: Record<string, any> = {};
    for (const p of plats) {
      const resolved = resolveOtaPlatformBuffer(p);
      if (resolved) {
        entries[p] = {
          size: resolved.buffer.length,
          signed: resolved.signed,
          sha256: crypto.createHash('sha256').update(resolved.buffer).digest('hex'),
          url: `/api/agent/ota-binary/${p}`
        };
      }
    }
    return { version: APP_VERSION, platforms: entries };
  });

  server.get('/api/agent/ota-binary/:platform', async (request: any, reply: any) => {
    const agent = authenticateAgentRequest(request);
    if (!agent && !request.auth?.user) {
      return reply.code(401).send({ error: 'Valid agent token or authenticated session required' });
    }
    const { platform } = request.params as { platform: string };
    const resolved = resolveOtaPlatformBuffer(platform);
    if (!resolved) {
      return reply.code(404).send({ error: `OTA binary unavailable for platform '${platform}'` });
    }
    reply.header('Content-Type', 'application/octet-stream');
    reply.header('Content-Disposition', `attachment; filename="${resolved.filename}"`);
    reply.header('X-Vitrine-OTA-Signed', resolved.signed ? 'true' : 'false');
    return reply.send(resolved.buffer);
  });

  server.post('/api/devices/:id/ota-update', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const osNorm = String(dev.os_type || 'windows').toLowerCase();
    const isArm = /arm64|aarch64/i.test(String(dev.os_version || '') + String(dev.cpu_model || ''));
    const isHeadless = String(dev.agent_binary_variant || '').includes('headless');
    const platKey =
      osNorm === 'windows'
        ? 'windows'
        : osNorm === 'macos'
          ? 'macos-universal'
          : isHeadless
            ? isArm ? 'linux-headless-arm64' : 'linux-headless-x86_64'
            : isArm ? 'linux-arm64' : 'linux-x86_64';

    const resolved = resolveOtaPlatformBuffer(platKey);
    if (!resolved) {
      return reply.code(404).send({ error: `No compiled OTA agent template found for ${platKey}` });
    }
    const sha256 = crypto.createHash('sha256').update(resolved.buffer).digest('hex');
    const taskId = `task-ota-${crypto.randomUUID().slice(0, 10)}`;
    const payloadJson = JSON.stringify({
      targetVersion: APP_VERSION,
      platform: platKey,
      sha256,
      signed: resolved.signed
    });
    db.prepare(`
      INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
      VALUES (?, ?, ?, 'self_update', ?, 'queued')
    `).run(taskId, dev.id, dev.tenant_id || null, payloadJson);

    const liveSent = agentSocketHub.dispatchTaskIfConnected(dev.id, {
      id: taskId,
      task_type: 'self_update',
      payload_json: payloadJson
    });

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Agent OTA Self-Update Queued', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Dispatched OTA update v${APP_VERSION} (${platKey}, signed=${resolved.signed})`);

    return { success: true, taskId, liveDispatched: liveSent, version: APP_VERSION, signed: resolved.signed, sha256 };
  });

  // ============================================================================
  // Milestone 3: 2 MiB Reverse-Proxy-Safe Chunked File Transfer & Permissions (#15)
  // ============================================================================
  server.post('/api/devices/:id/files/chunked-upload/init', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const body = (request.body || {}) as { directory?: string; fileName?: string; totalSize?: number; totalChunks?: number; expectedSha256?: string };
    if (!body.fileName?.trim()) return reply.code(400).send({ error: 'fileName required' });
    const totalSize = Number(body.totalSize || 0);
    if (!Number.isFinite(totalSize) || totalSize < 0 || totalSize > 50 * 1024 * 1024) {
      return reply.code(400).send({ error: 'File size must be <= 50 MiB' });
    }
    const uploadId = `upl-${crypto.randomUUID()}`;
    const dir = getChunkStagingDir(uploadId);
    fs.writeFileSync(
      path.join(dir, 'meta.json'),
      JSON.stringify({
        deviceId: dev.id,
        userId: request.auth?.user?.id || null,
        createdAt: Date.now(),
        directory: String(body.directory || ''),
        fileName: path.basename(body.fileName),
        totalSize,
        totalChunks: Math.max(1, Number(body.totalChunks || 1)),
        expectedSha256: body.expectedSha256 ? String(body.expectedSha256).toLowerCase() : null
      })
    );
    return { success: true, uploadId, chunkSize: 2 * 1024 * 1024 };
  });

  server.post('/api/devices/:id/files/chunked-upload/chunk', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const query = (request.query || {}) as { uploadId?: string; index?: string };
    const body = request.body as any;
    const uploadId = String(query.uploadId || body?.uploadId || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const index = parseInt(String(query.index ?? body?.index ?? '0'), 10);
    if (!uploadId || Number.isNaN(index) || index < 0 || index > 500) {
      return reply.code(400).send({ error: 'File upload session is invalid. Please retry the upload.' });
    }
    const dir = getChunkStagingDir(uploadId);
    const metaPath = path.join(dir, 'meta.json');
    if (!fs.existsSync(metaPath)) return reply.code(404).send({ error: 'File upload session expired or missing. Please retry.' });
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (meta.deviceId !== dev.id || (meta.userId && meta.userId !== request.auth?.user?.id && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (Date.now() - Number(meta.createdAt || 0) > 3600_000) {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      return reply.code(410).send({ error: 'File upload session expired. Please retry.' });
    }
    const chunkBuf = Buffer.isBuffer(body)
      ? body
      : body?.chunkBase64
        ? Buffer.from(String(body.chunkBase64), 'base64')
        : null;
    if (!chunkBuf || chunkBuf.length === 0) return reply.code(400).send({ error: 'Uploaded file chunk was empty.' });
    fs.writeFileSync(path.join(dir, `chunk-${index}.bin`), chunkBuf);
    return { success: true, index, receivedBytes: chunkBuf.length };
  });

  server.post('/api/devices/:id/files/chunked-upload/finalize', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const body = (request.body || {}) as { uploadId?: string };
    const uploadId = String(body.uploadId || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!uploadId) return reply.code(400).send({ error: 'File upload session expired or invalid. Please retry the upload.' });
    const dir = getChunkStagingDir(uploadId);
    const metaPath = path.join(dir, 'meta.json');
    if (!fs.existsSync(metaPath)) return reply.code(404).send({ error: 'File upload session expired or missing. Please retry.' });

    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (meta.deviceId !== dev.id || (meta.userId && meta.userId !== request.auth?.user?.id && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const parts: Buffer[] = [];
    for (let i = 0; i < Number(meta.totalChunks || 1); i++) {
      const p = path.join(dir, `chunk-${i}.bin`);
      if (!fs.existsSync(p)) {
        fs.rmSync(dir, { recursive: true, force: true });
        return reply.code(400).send({ error: 'File upload was incomplete. Please retry the upload.' });
      }
      parts.push(fs.readFileSync(p));
    }
    const combined = Buffer.concat(parts);
    fs.rmSync(dir, { recursive: true, force: true });

    if (meta.expectedSha256) {
      const actualSha = crypto.createHash('sha256').update(combined).digest('hex');
      if (actualSha !== meta.expectedSha256) {
        return reply.code(400).send({ error: 'Uploaded file failed integrity verification. Please try again.' });
      }
    }

    const pushRes = await pushFileBufferToDevice(dev, meta.directory, meta.fileName, combined);
    if (!pushRes.success) {
      return reply.code(502).send({ error: pushRes.error || 'Endpoint rejected uploaded file' });
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote File Chunked Upload', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      getActorUsername(request),
      dev.id,
      `Uploaded '${meta.fileName}' (${combined.length} bytes) to ${pushRes.remotePath}`
    );
    return { success: true, remotePath: pushRes.remotePath, bytes: combined.length };
  });

  server.get('/api/devices/:id/files/chunked-download', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const filePath = String((request.query as any)?.path || '').trim();
    if (!filePath) return reply.code(400).send({ error: 'path query parameter required' });

    const pull = await pullFileBufferFromDevice(dev, filePath);
    if (!pull.buffer) {
      return reply.code(502).send({ error: pull.error || 'Failed retrieving file from endpoint' });
    }
    const cleanName = path.basename(filePath).replace(/[\r\n"\\<>|?*:\0]/g, '_') || 'download.bin';
    reply.header('Content-Type', 'application/octet-stream');
    reply.header('Content-Disposition', `attachment; filename="${cleanName}"; filename*=UTF-8''${encodeURIComponent(cleanName)}`);
    return reply.send(pull.buffer);
  });

  server.get('/api/devices/:id/files/permissions', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const filePath = String((request.query as any)?.path || '').trim();
    if (!filePath) return reply.code(400).send({ error: 'path query parameter required' });
    return await getDeviceFilePermissions(dev, filePath);
  });

  server.post('/api/devices/:id/files/permissions', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await updateDeviceFilePermissions(dev, request.body || {});
    if (!res.success) return reply.code(400).send(res);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote File Permissions Modified', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      getActorUsername(request),
      dev.id,
      `Updated ACL/permissions on '${String((request.body as any)?.path || '')}'`
    );
    return res;
  });

  // ============================================================================
  // Milestone 3: Process Tree, Service Startup Types (#11)
  // ============================================================================
  server.get('/api/devices/:id/processes-tree', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    return await getDeviceProcessTree(dev);
  });

  server.post('/api/devices/:id/processes/:pid/kill-tree', async (request: any, reply: any) => {
    const { id, pid } = request.params as { id: string; pid: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const pidNum = parseInt(pid, 10);
    if (!Number.isFinite(pidNum) || pidNum <= 0) return reply.code(400).send({ error: 'Invalid PID' });
    const osType = String(dev.os_type || 'windows').toLowerCase();
    const cmd =
      osType === 'windows'
        ? `& taskkill.exe /F /T /PID ${pidNum}`
        : `pkill -9 -P ${pidNum} 2>/dev/null || true; kill -9 ${pidNum}`;
    const res = await executeOnDevice(dev.id, cmd, { shell: osType === 'windows' ? 'powershell' : 'bash', timeoutMs: 10_000 });
    return { success: res.live && res.exitCode === 0, output: res.output };
  });

  server.post('/api/devices/:id/services/:name/startup-type', async (request: any, reply: any) => {
    const { id, name } = request.params as { id: string; name: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const startupType = String((request.body as any)?.startupType || '');
    const res = await setDeviceServiceStartupType(dev, name, startupType);
    if (!res.success) return reply.code(400).send(res);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Service Startup Type Changed', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Set service '${name}' startup mode to '${startupType}'`);
    return res;
  });

  // ============================================================================
  // Milestone 3: Registry Search + All-Type CRUD + sysctl/defaults (#12)
  // ============================================================================
  server.post('/api/devices/:id/registry/search', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const body = (request.body || {}) as { rootPath?: string; query?: string; maxResults?: number };
    return await searchDeviceRegistryOrConfig(dev, body.rootPath || 'HKLM\\SOFTWARE', body.query || '', body.maxResults);
  });

  server.post('/api/devices/:id/registry/value-full', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const body = (request.body || {}) as { path: string; name: string; type: string; value: string };
    const res = await setDeviceRegistryValueFull(dev, body);
    if (!res.success) return reply.code(400).send(res);
    return res;
  });

  server.delete('/api/devices/:id/registry/key', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const keyPath = String((request.query as any)?.path || (request.body as any)?.path || '').trim();
    const res = await deleteDeviceRegistryKey(dev, keyPath);
    if (!res.success) return reply.code(400).send(res);
    return res;
  });

  server.get('/api/devices/:id/os-config', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const osType = String(dev.os_type || 'linux').toLowerCase();
    const rawPrefix = String((request.query as any)?.prefix ?? (osType === 'macos' ? 'NSGlobalDomain' : 'kernel.')).trim();
    if (rawPrefix && (!/^[a-zA-Z0-9_.*-]+$/.test(rawPrefix) || rawPrefix.startsWith('-') || rawPrefix.length > 96)) {
      return reply.code(400).send({ error: 'Invalid configuration prefix.' });
    }
    if (osType === 'macos') {
      const cmd = `defaults read ${quoteBashLiteral(rawPrefix || 'NSGlobalDomain')} 2>&1 || true`;
      const res = await executeOnDevice(dev.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
      return { osType, path: rawPrefix, rawText: res.output };
    }
    const cmd = `sysctl ${rawPrefix ? quoteBashLiteral(rawPrefix) : '-a'} 2>/dev/null || sysctl -a 2>/dev/null | grep -F -- ${quoteBashLiteral(rawPrefix)} | head -n 120`;
    const res = await executeOnDevice(dev.id, cmd, { shell: 'bash', timeoutMs: 12_000 });
    const entries = String(res.output || '')
      .split(/\r?\n/)
      .filter((l) => l.includes('='))
      .map((l) => {
        const idx = l.indexOf('=');
        return { name: l.slice(0, idx).trim(), value: l.slice(idx + 1).trim() };
      });
    return { osType, path: rawPrefix, entries, rawText: res.output };
  });

  // ============================================================================
  // Milestone 3: Rich Scheduled Tasks & Startup Programs Manager (#13)
  // ============================================================================
  server.post('/api/devices/:id/tasks/create', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await upsertDeviceScheduledTask(dev, request.body || {});
    if (!res.success) return reply.code(400).send(res);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Scheduled Task Created/Updated', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Created/updated scheduled task '${String((request.body as any)?.name || '')}'`);
    return res;
  });

  server.put('/api/devices/:id/tasks/update', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await upsertDeviceScheduledTask(dev, request.body || {});
    if (!res.success) return reply.code(400).send(res);
    return res;
  });

  server.delete('/api/devices/:id/tasks/:name', async (request: any, reply: any) => {
    const { id, name } = request.params as { id: string; name: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await deleteDeviceScheduledTask(dev, decodeURIComponent(name));
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Scheduled Task Deleted', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Deleted scheduled task '${decodeURIComponent(name)}'`);
    return res;
  });

  server.get('/api/devices/:id/startup-items', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    return await getDeviceStartupItems(dev);
  });

  server.post('/api/devices/:id/startup-items', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await addOrRemoveStartupItem(dev, 'add', request.body || {});
    if (!res.success) return reply.code(400).send(res);
    return res;
  });

  server.delete('/api/devices/:id/startup-items', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await addOrRemoveStartupItem(dev, 'remove', request.body || request.query || {});
    if (!res.success) return reply.code(400).send(res);
    return res;
  });

  // ============================================================================
  // Milestone 4: Client/Site Relays, L2 Topology Walker, Redfish OOB & Virt
  // ============================================================================
  server.get('/api/relays', async (request: any) => {
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    return listRelayConfiguration(allowedTenants);
  });

  server.put('/api/relays/tenant/:tenantId', async (request: any, reply: any) => {
    const { tenantId } = request.params as { tenantId: string };
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !canUserAccessTenant(user, tenantId)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const body = (request.body || {}) as { primaryRelayDeviceId?: string | null; fallbackRelayDeviceId?: string | null };
    try {
      return {
        success: true,
        ...setTenantRelays(tenantId, body, getActorUsername(request))
      };
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Failed to update client relays' });
    }
  });

  server.put('/api/relays/site/:siteId', async (request: any, reply: any) => {
    const { siteId } = request.params as { siteId: string };
    const site = db.prepare('SELECT id, tenant_id FROM sites WHERE id = ?').get(siteId) as any;
    if (!site) return reply.code(404).send({ error: 'Site not found' });
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !canUserAccessTenant(user, site.tenant_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const body = (request.body || {}) as { primaryRelayDeviceId?: string | null; fallbackRelayDeviceId?: string | null };
    try {
      return {
        success: true,
        ...setSiteRelays(siteId, body, getActorUsername(request))
      };
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Failed to update site relays' });
    }
  });

  server.get('/api/devices/:id/relay-assignments', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id, { allowReadOnlyAuditor: true });
    if (!dev) return reply;
    return getDeviceRelayAssignments(dev.id);
  });

  server.get('/api/discovery/links', async (request: any) => {
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    const rows = db.prepare('SELECT * FROM network_topology_links ORDER BY protocol ASC, target_name ASC').all() as any[];
    return rows.filter((r) => allowedTenants === null || (Boolean(r.tenant_id) && allowedTenants.includes(r.tenant_id)));
  });

  server.post('/api/discovery/lldp-walk', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const body = (request.body || {}) as {
      tenantId?: string;
      siteId?: string | null;
      relayDeviceId?: string | null;
      switchIp?: string;
      switchName?: string;
      snmpCommunity?: string;
      snmpVersion?: '1' | '2c' | '3';
    };
    const allowedTenants = getAllowedTenantIds(user);
    const fallbackTenant =
      allowedTenants && allowedTenants.length > 0
        ? allowedTenants[0]
        : (db.prepare('SELECT id FROM tenants ORDER BY created_at ASC LIMIT 1').get() as any)?.id || 'default';
    const tenantId = body.tenantId || fallbackTenant;
    if (!canUserAccessTenant(user, tenantId)) {
      return reply.code(403).send({ error: 'Forbidden for target tenant scope' });
    }
    if (body.relayDeviceId) {
      const relayDev = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(body.relayDeviceId) as any;
      if (!relayDev || !canUserAccessTenant(user, relayDev.tenant_id) || (relayDev.tenant_id && relayDev.tenant_id !== tenantId)) {
        return reply.code(403).send({ error: 'Selected site relay is outside the authorized client scope.' });
      }
    }
    try {
      return await walkL2Topology({
        tenantId,
        siteId: body.siteId || null,
        relayDeviceId: body.relayDeviceId || null,
        switchIp: body.switchIp || null,
        switchName: body.switchName || null,
        snmpCommunity: body.snmpCommunity || 'public',
        snmpVersion: body.snmpVersion || '2c'
      });
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Switch topology discovery failed.' });
    }
  });

  server.post('/api/network-appliances/:id/redfish/inspect', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const appRow = db.prepare('SELECT id, tenant_id FROM network_appliances WHERE id = ?').get(id) as any;
    if (!appRow) return reply.code(404).send({ error: 'Network appliance not found' });
    if (!canUserAccessTenant(request.auth?.user, appRow.tenant_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    try {
      return await inspectRedfishAppliance(id);
    } catch (err: any) {
      return reply.code(502).send({ success: false, error: err?.message || 'Redfish OOB inspection failed' });
    }
  });

  server.post('/api/network-appliances/:id/redfish/action', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const appRow = db.prepare('SELECT id, tenant_id, name FROM network_appliances WHERE id = ?').get(id) as any;
    if (!appRow) return reply.code(404).send({ error: 'Network appliance not found' });
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !canUserAccessTenant(user, appRow.tenant_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const body = (request.body || {}) as {
      action?: 'power' | 'boot' | 'insert_iso' | 'eject_iso';
      powerOp?: string;
      bootTarget?: string;
      imageUrl?: string;
      systemPath?: string;
    };
    if (!body.action) return reply.code(400).send({ error: 'Redfish action is required' });
    try {
      const res = await dispatchRedfishAction(id, body.action, body);
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, NULL, 'Redfish Out-of-Band Action', ?)
      `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), `${appRow.name}: ${res.detail} (${res.transport})`);
      return res;
    } catch (err: any) {
      return reply.code(502).send({ success: false, error: err?.message || 'Redfish action failed' });
    }
  });

  server.put('/api/virtualization/hosts/:id', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const host = db.prepare('SELECT * FROM virtualization_hosts WHERE id = ?').get(id) as any;
    if (!host) return reply.code(404).send({ error: 'Virtualization host not found' });
    const user = request.auth?.user;
    if (host.tenant_id ? !canUserAccessTenant(user, host.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const body = (request.body || {}) as {
      relayDeviceId?: string | null;
      linkedDeviceId?: string | null;
      allowSelfSigned?: boolean;
      name?: string;
    };
    for (const devRef of [body.relayDeviceId, body.linkedDeviceId]) {
      if (devRef) {
        const refDev = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(devRef) as any;
        if (!refDev || !canUserAccessTenant(user, refDev.tenant_id) || (host.tenant_id && refDev.tenant_id !== host.tenant_id)) {
          return reply.code(403).send({ error: 'Selected relay or linked device is outside this client scope.' });
        }
      }
    }
    db.prepare(`
      UPDATE virtualization_hosts
      SET name = COALESCE(?, name),
          relay_device_id = ?,
          linked_device_id = ?,
          allow_self_signed = COALESCE(?, allow_self_signed)
      WHERE id = ?
    `).run(
      body.name !== undefined ? String(body.name).trim() || host.name : null,
      body.relayDeviceId !== undefined ? body.relayDeviceId || null : host.relay_device_id,
      body.linkedDeviceId !== undefined ? body.linkedDeviceId || null : host.linked_device_id,
      body.allowSelfSigned !== undefined ? (body.allowSelfSigned ? 1 : 0) : null,
      id
    );
    return { success: true, host: db.prepare('SELECT id, name, tenant_id, relay_device_id, linked_device_id, allow_self_signed FROM virtualization_hosts WHERE id = ?').get(id) };
  });

  // ============================================================================
  // Milestone 5: Dynamic Notice & Reboot Banner Dispatch + Ack Telemetry
  // ============================================================================
  server.post('/api/devices/:id/send-notice', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Technician role or higher required' });
    }
    const eff = resolveEffectiveDevicePolicy(dev.id);
    const body = (request.body || {}) as Record<string, any>;
    const cfg = parsePolicyBannerConfig(
      JSON.stringify({
        ...eff.bannerConfig,
        title: body.title ?? eff.bannerConfig.title,
        body: body.message ?? body.body ?? eff.bannerConfig.body,
        accentColor: body.accentColor ?? eff.bannerConfig.accentColor,
        headerLabel: body.headerLabel ?? eff.bannerConfig.headerLabel,
        themeMode: body.themeMode ?? eff.bannerConfig.themeMode,
        openUrlLabel: body.openUrlLabel ?? eff.bannerConfig.openUrlLabel,
        openUrlTarget: body.openUrlTarget ?? eff.bannerConfig.openUrlTarget,
        allowAcknowledge: body.allowAcknowledge ?? eff.bannerConfig.allowAcknowledge,
        allowDismiss: body.allowDismiss ?? eff.bannerConfig.allowDismiss,
        allowSnooze: body.allowSnooze ?? eff.bannerConfig.allowSnooze,
        snoozeIntervalsMin: body.snoozeIntervalsMin ?? eff.bannerConfig.snoozeIntervalsMin,
        allowRebootNow: body.allowRebootNow ?? eff.bannerConfig.allowRebootNow,
        countdownSec: body.countdownSec ?? eff.bannerConfig.countdownSec
      })
    );
    const bannerType = body.bannerType === 'reboot_prompt' ? 'reboot_prompt' : 'show_notice';
    const noticeId = `ntc-${crypto.randomUUID().slice(0, 10)}`;
    const taskId = `task-notice-${crypto.randomUUID()}`;
    const payload = {
      noticeId,
      bannerType,
      title: cfg.title,
      message: cfg.body,
      accentColor: cfg.accentColor,
      headerLabel: cfg.headerLabel,
      themeMode: cfg.themeMode,
      openUrlLabel: cfg.openUrlLabel,
      openUrlTarget: cfg.openUrlTarget,
      allowAcknowledge: cfg.allowAcknowledge,
      allowDismiss: cfg.allowDismiss,
      allowSnooze: cfg.allowSnooze,
      snoozeIntervalsMin: cfg.snoozeIntervalsMin,
      allowRebootNow: cfg.allowRebootNow,
      countdownSec: cfg.countdownSec
    };
    const payloadJson = JSON.stringify(payload);
    db.prepare(`
      INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
      VALUES (?, ?, ?, ?, ?, 'queued')
    `).run(taskId, dev.id, dev.tenant_id || null, bannerType, payloadJson);

    const dispatched = agentSocketHub.dispatchTaskIfConnected(dev.id, {
      id: taskId,
      task_type: bannerType,
      payload_json: payloadJson
    });

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Interactive Banner Notice Sent', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      getActorUsername(request),
      dev.id,
      `Dispatched ${bannerType} "${cfg.title}" (${dispatched ? 'WSS real-time' : 'queued for check-in'})`
    );

    return {
      success: true,
      taskId,
      noticeId,
      bannerType,
      dispatchedLive: dispatched,
      payload
    };
  });

  server.post('/api/agent/banner-ack', async (request: any, reply: any) => {
    const dev = authenticateAgentRequest(request);
    if (!dev) return reply.code(401).send({ error: 'Unauthorized agent token' });
    const body = (request.body || {}) as {
      noticeId?: string;
      bannerType?: string;
      action?: string;
      snoozeMinutes?: number;
      acknowledgedBy?: string;
    };
    const noticeId = String(body.noticeId || 'manual-banner').slice(0, 64);
    const bannerType = String(body.bannerType || 'notice').slice(0, 32);
    const action = String(body.action || 'acknowledge').slice(0, 32);
    const snoozeMin = Math.max(0, Number(body.snoozeMinutes || 0));
    const ackBy = String(body.acknowledgedBy || 'Desktop User').slice(0, 80);

    db.prepare(`
      INSERT INTO device_banner_acks (id, device_id, notice_id, banner_type, action, snooze_minutes, acknowledged_by)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(`ack-${crypto.randomUUID().slice(0, 10)}`, dev.id, noticeId, bannerType, action, snoozeMin, ackBy);

    if (action === 'reboot_now') {
      db.prepare('UPDATE devices SET pending_reboot = 0, reboot_required = 0 WHERE id = ?').run(dev.id);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Endpoint Banner Response', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      `endpoint:${ackBy}`,
      dev.id,
      `User response to ${bannerType} (${noticeId}): ${action}${snoozeMin > 0 ? ` (${snoozeMin}m)` : ''}`
    );

    return { success: true };
  });

  server.get('/api/devices/:id/banner-acks', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    return db
      .prepare('SELECT * FROM device_banner_acks WHERE device_id = ? ORDER BY created_at DESC LIMIT 25')
      .all(dev.id);
  });

  // FileVault Personal Recovery Key (PRK) Escrow (macOS native agent / helper)
  server.post('/api/agent/filevault-escrow', async (request: any, reply: any) => {
    const dev = authenticateAgentRequest(request);
    if (!dev) return reply.code(401).send({ error: 'Unauthorized agent token' });
    const body = (request.body || {}) as {
      personalRecoveryKey?: string;
      prk?: string;
      recoveryKey?: string;
      status?: string;
    };
    const prk = String(body.personalRecoveryKey || body.prk || body.recoveryKey || '').trim();
    const statusText = String(body.status || (prk ? 'FileVault Encrypted (PRK Escrowed)' : 'FileVault Active')).slice(0, 120);

    if (prk.length >= 8) {
      const enc = encryptVaultSecret(prk);
      db.prepare('UPDATE devices SET bitlocker_key = ?, bitlocker_status = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(
        enc,
        statusText,
        dev.id
      );
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, 'macos-agent', ?, 'FileVault PRK Escrowed', ?)
      `).run(
        `aud-fv-${crypto.randomUUID()}`,
        dev.id,
        `Escrowed FileVault Personal Recovery Key for macOS endpoint ${dev.hostname || dev.id}`
      );
    } else {
      db.prepare('UPDATE devices SET bitlocker_status = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(statusText, dev.id);
    }
    return { success: true, escrowed: prk.length >= 8, status: statusText };
  });

  // ============================================================================
  // Milestone 6: Deep Telemetry, OS Keys, 1-Click Uninstall, Defender, Shadow IT, QBR PDF, Endpoint Backups
  // ============================================================================
  const enforceDeviceMfa = (request: any, reply: any, deviceId: string): boolean => {
    let mfaReq = true;
    try {
      mfaReq = Boolean(resolveEffectiveDevicePolicy(deviceId).requireMfaForSecrets);
    } catch {
      mfaReq = true;
    }
    if (mfaReq && !request.auth?.mfaVerified) {
      reply.code(403).send({
        error: 'Two-factor authentication verification is required for this action.',
        code: 'MFA_REQUIRED',
        mfaRequired: true
      });
      return false;
    }
    return true;
  };

  server.post('/api/devices/:id/telemetry/deep-scan', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const res = await runDeepHardwareAndPackageScan(dev);
    if (!res.success) return reply.code(502).send(res);
    return res;
  });

  server.get('/api/devices/:id/telemetry/extended', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id, { allowReadOnlyAuditor: true });
    if (!dev) return reply;
    const safeJson = <T>(raw: string | null | undefined, fb: T): T => {
      if (!raw) return fb;
      try {
        return JSON.parse(raw) as T;
      } catch {
        return fb;
      }
    };
    return {
      hasOsProductKey: Boolean(dev.os_product_key_encrypted),
      smartDetails: safeJson(dev.smart_details_json, []),
      avProducts: safeJson(dev.av_products_json, []),
      oemDrivers: safeJson(dev.oem_drivers_json, []),
      pendingRebootReasons: safeJson(dev.pending_reboot_reasons_json, [])
    };
  });

  server.post('/api/devices/:id/reveal-os-key', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const isScopedKeyOk = !request.auth?.isApiKey || (Array.isArray(request.auth?.apiKeyScopes) && request.auth.apiKeyScopes.includes('laps:reveal'));
    if (!isScopedKeyOk || (!hasUserPermission(request.auth?.user, 'laps:reveal') && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Insufficient permission to reveal vaulted OS keys' });
    }
    if (!enforceDeviceMfa(request, reply, dev.id)) return reply;
    const plain = decryptVaultSecret(dev.os_product_key_encrypted);
    if (!plain) {
      return reply.code(404).send({ error: 'No OS product key captured for this endpoint yet. Run Deep Telemetry Scan first.' });
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'OS Product Key Revealed (MFA)', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Revealed vaulted OS product key on ${dev.hostname}`);
    return { success: true, osProductKey: plain };
  });

  server.post('/api/devices/:id/software/:softId/uninstall', async (request: any, reply: any) => {
    const { id, softId } = request.params as { id: string; softId: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const soft = db
      .prepare('SELECT * FROM software_inventory WHERE id = ? AND device_id = ?')
      .get(softId, dev.id) as any;
    if (!soft) return reply.code(404).send({ error: 'Software entry not found' });
    return await uninstallDeviceSoftwarePackage(dev, soft, getActorUsername(request));
  });

  server.post('/api/devices/:id/defender/apply', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    return await enforceWindowsDefenderPolicy(dev, (request.body || {}) as Record<string, any>, getActorUsername(request));
  });

  server.get('/api/devices/:id/oem-drivers/updates', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id, { allowReadOnlyAuditor: true });
    if (!dev) return reply;
    return getStoredOemUpdates(dev);
  });

  server.post('/api/devices/:id/oem-drivers/scan', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const b = (request.body || {}) as { autoInstallTool?: boolean };
    return await scanOemDriverUpdates(dev, {
      autoInstallTool: Boolean(b.autoInstallTool),
      actorUsername: getActorUsername(request)
    });
  });

  server.post('/api/devices/:id/oem-drivers/apply', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const b = (request.body || {}) as {
      updateIds?: string[];
      includeBios?: boolean;
      autoReboot?: boolean;
      autoInstallTool?: boolean;
    };
    return await applyOemDriverUpdates(dev, {
      updateIds: b.updateIds,
      includeBios: Boolean(b.includeBios),
      autoReboot: Boolean(b.autoReboot),
      autoInstallTool: Boolean(b.autoInstallTool),
      actorUsername: getActorUsername(request)
    });
  });

  server.post('/api/patches/third-party-auto', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const body = (request.body || {}) as { deviceId?: string };

    const kbRows = db
      .prepare("SELECT LOWER(COALESCE(NULLIF(kb_or_pkg_id, ''), kb_id)) as pkg, LOWER(COALESCE(title, '')) as title, LOWER(COALESCE(platform, 'all')) as platform, tenant_id FROM kb_blacklist")
      .all() as Array<{ pkg: string; title: string; platform: string; tenant_id: string | null }>;

    const devs = body.deviceId
      ? ([db.prepare("SELECT * FROM devices WHERE id = ? AND status = 'online'").get(body.deviceId)].filter(Boolean) as any[])
      : (db.prepare("SELECT * FROM devices WHERE status = 'online' AND COALESCE(lifecycle_state, 'active') = 'active' LIMIT 25").all() as any[]);
    const results: Array<{ deviceId: string; hostname: string; ok: boolean; skippedCount: number; output: string }> = [];
    const matchedRuleTokens = new Set<string>();

    for (const d of devs) {
      if (!canUserAccessTenant(user, d.tenant_id)) continue;
      const osLower = String(d.os_type || '').toLowerCase();
      const isWin = osLower === 'windows';
      const isMac = osLower === 'macos';

      const scopedTokens = new Set<string>();
      for (const r of kbRows) {
        if (r.tenant_id && r.tenant_id !== d.tenant_id) continue;
        if (r.platform !== 'all' && r.platform !== osLower) continue;
        for (const rawTok of [r.pkg, r.title]) {
          const clean = String(rawTok || '').trim().replace(/[^a-z0-9._-]/gi, '').toLowerCase();
          if (clean) {
            scopedTokens.add(clean);
            matchedRuleTokens.add(clean);
          }
        }
      }
      const blArray = Array.from(scopedTokens);

      let cmd = '';
      if (isWin) {
        if (blArray.length === 0) {
          cmd = 'winget upgrade --all --silent --accept-package-agreements --accept-source-agreements';
        } else {
          const psBl = blArray.map((b) => `'${b}'`).join(',');
          cmd = `
$bl = @(${psBl})
$raw = @(winget list --upgrade-available --source winget --accept-source-agreements 2>$null)
$upgraded = 0; $skipped = 0
foreach ($line in $raw) {
  if ($line -match '^(.+?)\\s{2,}([A-Za-z0-9][A-Za-z0-9._+-]{2,})\\s+\\S+\\s+\\S+') {
    $pkgName = $Matches[1].Trim().ToLower()
    $pkgId = $Matches[2].Trim()
    $pkgIdLow = $pkgId.ToLower()
    if ($pkgIdLow -eq 'id' -or $pkgIdLow -match '^-+$') { continue }
    $blocked = $false
    foreach ($b in $bl) {
      if ($pkgIdLow -like "*$b*" -or $pkgName -like "*$b*") { $blocked = $true; break }
    }
    if ($blocked) {
      Write-Output "SKIP_BLACKLIST: $pkgId"
      $skipped++
    } else {
      winget upgrade --id $pkgId --silent --accept-package-agreements --accept-source-agreements
      $upgraded++
    }
  }
}
Write-Output "Winget summary: upgraded=$upgraded skipped_blacklisted=$skipped"
`;
        }
      } else if (isMac) {
        if (blArray.length === 0) {
          cmd = 'brew upgrade';
        } else {
          const blRegex = blArray.map((b) => b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
          cmd = `
OUTDATED=$(brew outdated --quiet 2>/dev/null || true)
ALLOWED=$(printf '%s\\n' "$OUTDATED" | grep -Eiv '^(${blRegex})$' || true)
if [ -n "$ALLOWED" ]; then
  echo "$ALLOWED" | xargs brew upgrade
else
  echo "No non-blacklisted Homebrew upgrades pending."
fi
`;
        }
      } else {
        const exclCsv = blArray.join(',');
        if (blArray.length === 0) {
          cmd = 'DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get upgrade -y -qq 2>/dev/null || dnf upgrade -y -q';
        } else {
          const blRegex = blArray.map((b) => b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
          cmd = `
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  PKGS=$(apt list --upgradable 2>/dev/null | awk -F/ 'NR>1 && $1!="" {print $1}' | grep -Eiv '(${blRegex})' | tr '\\n' ' ')
  if [ -n "$PKGS" ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -qq $PKGS
  else
    echo "No non-blacklisted APT upgrades pending."
  fi
elif command -v dnf >/dev/null 2>&1; then
  dnf upgrade -y -q --exclude='${exclCsv}'
fi
`;
        }
      }

      const exec = await executeOnDevice(d.id, cmd, { runAs: 'system', timeoutMs: 45000 });
      results.push({
        deviceId: d.id,
        hostname: d.hostname,
        ok: Boolean(exec.live && exec.exitCode === 0),
        skippedCount: blArray.length,
        output: exec.output.slice(0, 600)
      });
    }

    const totalBlacklisted = matchedRuleTokens.size > 0 ? matchedRuleTokens.size : kbRows.length;
    return { success: true, processed: results.length, blacklistedExcluded: totalBlacklisted, results };
  });

  // Shadow IT (Opt-in module gated in api.ts central preHandler; zero usage/hours metering)
  server.get('/api/shadow-it', async (request: any) => {
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    const tenantId = (request.query as any)?.tenant_id || null;
    return listShadowItDetections(allowedTenants, tenantId);
  });

  server.post('/api/shadow-it/scan', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const allowedTenants = getAllowedTenantIds(user);
    const tenantId = (request.body as any)?.tenant_id || null;
    if (tenantId && tenantId !== 'all' && !canUserAccessTenant(user, tenantId)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    return scanShadowItFromInventory(allowedTenants, tenantId);
  });

  server.put('/api/shadow-it/:id/status', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const { id } = request.params as { id: string };
    const det = db.prepare('SELECT id, tenant_id FROM shadow_it_detections WHERE id = ?').get(id) as any;
    if (!det) return reply.code(404).send({ error: 'Detection not found' });
    if (!canUserAccessTenant(user, det.tenant_id)) return reply.code(403).send({ error: 'Forbidden' });
    const status = (request.body as any)?.status || 'acknowledged';
    return { success: true, detection: updateShadowItStatus(id, status) };
  });

  server.post('/api/shadow-it/:id/remediate', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !hasUserPermission(user, 'software:deploy')) {
      return reply.code(403).send({ error: 'Software deployment permission required' });
    }
    const { id } = request.params as { id: string };
    const det = db.prepare('SELECT id, tenant_id FROM shadow_it_detections WHERE id = ?').get(id) as any;
    if (!det) return reply.code(404).send({ error: 'Detection not found' });
    if (!canUserAccessTenant(user, det.tenant_id)) return reply.code(403).send({ error: 'Forbidden' });
    try {
      return await remediateShadowItDetection(id, getActorUsername(request));
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Remediation failed' });
    }
  });

  // Pure-Node QBR PDF & Scheduled Email Delivery
  server.get('/api/reports/qbr.pdf', async (request: any, reply: any) => {
    const query = (request.query || {}) as { tenant_id?: string };
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (query.tenant_id && query.tenant_id !== 'all' && !canUserAccessTenant(user, query.tenant_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const { buffer, filename } = await generateQbrPdfBuffer({
      tenantId: query.tenant_id || 'all',
      allowedTenants
    });
    reply.header('Content-Type', 'application/pdf');
    reply.header('Content-Disposition', `attachment; filename="${filename}"`);
    return reply.send(buffer);
  });

  server.get('/api/reports/qbr/schedules', async (request: any) => {
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    const rows = db.prepare('SELECT * FROM qbr_schedules ORDER BY created_at DESC').all() as any[];
    return rows.filter((r) => allowedTenants === null || !r.tenant_id || r.tenant_id === 'all' || allowedTenants.includes(r.tenant_id));
  });

  server.post('/api/reports/qbr/schedules', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const body = (request.body || {}) as { tenant_id?: string; recipients_csv?: string; frequency?: string };
    const reqTenant = body.tenant_id || 'all';
    const allowedTenants = getAllowedTenantIds(user);
    if (reqTenant === 'all' ? allowedTenants !== null : !canUserAccessTenant(user, reqTenant)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    try {
      return {
        success: true,
        schedule: upsertQbrSchedule({
          tenantId: reqTenant,
          recipientsCsv: body.recipients_csv || '',
          frequency: body.frequency || 'monthly'
        })
      };
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Failed to schedule QBR' });
    }
  });

  server.delete('/api/reports/qbr/schedules/:id', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Forbidden' });
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT id, tenant_id FROM qbr_schedules WHERE id = ?').get(id) as any;
    if (!existing) return reply.code(404).send({ error: 'Schedule not found' });
    const allowedTenants = getAllowedTenantIds(user);
    if (!existing.tenant_id || existing.tenant_id === 'all' ? allowedTenants !== null : !canUserAccessTenant(user, existing.tenant_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    db.prepare('DELETE FROM qbr_schedules WHERE id = ?').run(id);
    return { success: true };
  });

  server.post('/api/reports/qbr/send-now', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const body = (request.body || {}) as { tenant_id?: string; recipients?: string };
    const allowedTenants = getAllowedTenantIds(user);
    const reqTenant = body.tenant_id || 'all';
    if (reqTenant === 'all' ? allowedTenants !== null : !canUserAccessTenant(user, reqTenant)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const recList = String(body.recipients || '')
      .split(/[;,]/)
      .map((s) => s.trim())
      .filter((s) => s.includes('@'));
    if (recList.length > 0) {
      const { buffer, data, filename } = await generateQbrPdfBuffer({
        tenantId: reqTenant,
        allowedTenants
      });
      const { sendAlertEmailUsingStoredSettings } = await import('../services/smtp/index.js');
      const sent = await sendAlertEmailUsingStoredSettings({
        explicitRecipients: recList,
        subject: `Vitrine QBR Report: ${data.tenantName} (${data.quarter})`,
        headline: `Executive Business Review — ${data.tenantName}`,
        bodyContent: `Attached is the generated QBR PDF report for ${data.tenantName} (${data.quarter}).`,
        severity: 'Info',
        attachments: [{ filename, content: buffer, contentType: 'application/pdf' }]
      });
      return { success: sent.dispatched, error: sent.error };
    }
    if (allowedTenants !== null) {
      return reply.code(403).send({ error: 'Super Admin permission required to flush all tenant schedules.' });
    }
    return await dispatchScheduledQbrReportsIfDue();
  });

  // Modular Endpoint Backups & Auto-Restic (gated by 'backups' module in api.ts)
  server.get('/api/backup-storage-targets', async (request: any) => {
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    return listBackupStorageTargets(allowedTenants, (request.query as any)?.tenant_id || null);
  });

  server.post('/api/backup-storage-targets', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const b = (request.body || {}) as any;
    const reqTenant = b.tenant_id ? String(b.tenant_id).trim() : null;
    if (reqTenant ? !canUserAccessTenant(user, reqTenant) : !isSuperAdminRole(user?.role)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    try {
      const created = createBackupStorageTarget({
        tenantId: reqTenant,
        name: b.name,
        targetType: b.target_type || 'local',
        endpointOrPath: b.endpoint_or_path,
        bucketOrShare: b.bucket_or_share,
        username: b.username,
        secret: b.secret,
        resticPassword: b.restic_password,
        retentionDaily: b.retention_daily,
        retentionWeekly: b.retention_weekly
      });
      return { success: true, target: created };
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Invalid storage target' });
    }
  });

  server.delete('/api/backup-storage-targets/:id', async (request: any, reply: any) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role)) return reply.code(403).send({ error: 'Forbidden' });
    const { id } = request.params as { id: string };
    const tgt = db.prepare('SELECT id, tenant_id FROM backup_storage_targets WHERE id = ?').get(id) as any;
    if (!tgt) return reply.code(404).send({ error: 'Backup storage target not found' });
    if (tgt.tenant_id ? !canUserAccessTenant(user, tgt.tenant_id) : !isSuperAdminRole(user?.role)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    db.prepare('DELETE FROM backup_storage_targets WHERE id = ?').run(id);
    return { success: true };
  });

  const verifyBackupTargetForDevice = (user: any, dev: any, targetId?: string | null): boolean => {
    if (!targetId) return true;
    const tgt = db.prepare('SELECT id, tenant_id FROM backup_storage_targets WHERE id = ?').get(targetId) as any;
    if (!tgt) return false;
    if (tgt.tenant_id) {
      return tgt.tenant_id === dev.tenant_id && canUserAccessTenant(user, tgt.tenant_id);
    }
    return true;
  };

  server.post('/api/devices/:id/backup/restic-run', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const b = (request.body || {}) as { targetId?: string; includePaths?: string[]; excludePaths?: string[] };
    if (!verifyBackupTargetForDevice(request.auth?.user, dev, b.targetId)) {
      return reply.code(403).send({ error: 'Backup storage target is outside the authorized client scope.' });
    }
    try {
      return await runEndpointResticBackup({
        device: dev,
        targetId: b.targetId,
        includePaths: b.includePaths,
        excludePaths: b.excludePaths,
        actorUsername: getActorUsername(request)
      });
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Backup execution failed' });
    }
  });

  server.get('/api/devices/:id/backup/snapshots', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const targetId = (request.query as any)?.targetId;
    if (!verifyBackupTargetForDevice(request.auth?.user, dev, targetId)) {
      return reply.code(403).send({ error: 'Backup storage target is outside the authorized client scope.' });
    }
    return await listEndpointResticSnapshots(dev, targetId);
  });

  server.get('/api/devices/:id/backup/snapshots/:snapshotId/files', async (request: any, reply: any) => {
    const { id, snapshotId } = request.params as { id: string; snapshotId: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const q = (request.query || {}) as { targetId?: string; pathPrefix?: string };
    if (!verifyBackupTargetForDevice(request.auth?.user, dev, q.targetId)) {
      return reply.code(403).send({ error: 'Backup storage target is outside the authorized client scope.' });
    }
    return await browseEndpointResticSnapshotFiles({
      device: dev,
      snapshotId,
      targetId: q.targetId,
      pathPrefix: q.pathPrefix
    });
  });

  server.post('/api/devices/:id/backup/restore', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const b = (request.body || {}) as { targetId?: string; snapshotId: string; restorePath: string; includePaths?: string[] };
    if (!verifyBackupTargetForDevice(request.auth?.user, dev, b.targetId)) {
      return reply.code(403).send({ error: 'Backup storage target is outside the authorized client scope.' });
    }
    try {
      return await restoreEndpointResticSnapshot({
        device: dev,
        targetId: b.targetId,
        snapshotId: b.snapshotId,
        restorePath: b.restorePath,
        includePaths: b.includePaths
      });
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Restore failed' });
    }
  });

  // ============================================================================
  // Milestone 7: Extensible Agent Migrations Hub (Super Admin Only)
  // ============================================================================
  server.get('/api/migrations/providers', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    return listMigrationProviders();
  });

  server.post('/api/migrations/:providerId/scan', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const { providerId } = request.params as { providerId: string };
    const prov = getMigrationProvider(providerId);
    if (!prov) return reply.code(404).send({ error: `Unknown migration provider '${providerId}'` });
    const b = (request.body || {}) as { tenantId?: string };
    return await prov.scan({ tenantId: b.tenantId });
  });

  server.post('/api/migrations/:providerId/deploy', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const { providerId } = request.params as { providerId: string };
    const prov = getMigrationProvider(providerId);
    if (!prov) return reply.code(404).send({ error: `Unknown migration provider '${providerId}'` });
    const b = (request.body || {}) as { deviceIds?: string[]; vitrineServerUrl?: string };
    return await prov.deployNative(Array.isArray(b.deviceIds) ? b.deviceIds : [], b.vitrineServerUrl);
  });

  server.post('/api/migrations/:providerId/verify', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const { providerId } = request.params as { providerId: string };
    const prov = getMigrationProvider(providerId);
    if (!prov) return reply.code(404).send({ error: `Unknown migration provider '${providerId}'` });
    const b = (request.body || {}) as { deviceIds?: string[] };
    return await prov.verifyHealth(Array.isArray(b.deviceIds) ? b.deviceIds : []);
  });

  server.post('/api/migrations/:providerId/uninstall', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const { providerId } = request.params as { providerId: string };
    const prov = getMigrationProvider(providerId);
    if (!prov) return reply.code(404).send({ error: `Unknown migration provider '${providerId}'` });
    const b = (request.body || {}) as { deviceIds?: string[] };
    return await prov.uninstallLegacy(Array.isArray(b.deviceIds) ? b.deviceIds : [], getActorUsername(request));
  });

  // ============================================================================
  // Milestone 9: Opt-In Intel AMT / vPro Out-of-Band Endpoints (Module-Gated)
  // ============================================================================
  server.get('/api/amt/status', async () => {
    const s = (db
      .prepare('SELECT amt_mps_fqdn, amt_mps_port, amt_mps_tls_cert_pem, amt_mps_tls_key_encrypted, amt_randomize_mebx_passwords FROM settings WHERE id = 1')
      .get() || {}) as any;
    return {
      mps: amtMpsServer.getStatus(),
      prerequisites: {
        amt_mps_fqdn: String(s.amt_mps_fqdn || ''),
        amt_mps_port: Number(s.amt_mps_port || 4433),
        hasCert: Boolean(String(s.amt_mps_tls_cert_pem || '').trim()),
        hasKey: Boolean(String(s.amt_mps_tls_key_encrypted || '').trim()),
        amt_randomize_mebx_passwords: Boolean(s.amt_randomize_mebx_passwords)
      }
    };
  });

  server.post('/api/amt/generate-cert', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const b = (request.body || {}) as { commonName?: string };
    const settings = (db.prepare('SELECT amt_mps_fqdn, custom_domain FROM settings WHERE id = 1').get() || {}) as any;
    const cn = String(b.commonName || settings.amt_mps_fqdn || settings.custom_domain || 'mps.vitrine.local')
      .replace(/[^a-zA-Z0-9.-]/g, '')
      .slice(0, 64) || 'mps.vitrine.local';

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-amt-cert-'));
    const keyPath = path.join(tmpDir, 'mps.key');
    const certPath = path.join(tmpDir, 'mps.crt');
    try {
      await execFileAsyncV3('openssl', [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1825',
        '-subj',
        `/CN=${cn}`
      ]);
      const certPem = fs.readFileSync(certPath, 'utf8');
      const keyPem = fs.readFileSync(keyPath, 'utf8');
      const encKey = encryptVaultSecret(keyPem);

      db.prepare(`
        UPDATE settings
        SET amt_mps_fqdn = COALESCE(NULLIF(amt_mps_fqdn, ''), ?),
            amt_mps_tls_cert_pem = ?,
            amt_mps_tls_key_encrypted = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = 1
      `).run(cn, certPem, encKey);

      amtMpsServer.syncFromDatabase();
      return { success: true, commonName: cn, certPem };
    } catch (err: any) {
      return reply.code(500).send({ success: false, error: err?.message || 'Failed generating MPS TLS certificate via openssl' });
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {}
    }
  });

  server.post('/api/devices/:id/amt/provision-mebx', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });

    const s = (db.prepare('SELECT amt_randomize_mebx_passwords, amt_mps_fqdn, amt_mps_port FROM settings WHERE id = 1').get() || {}) as any;
    if (Number(s.amt_randomize_mebx_passwords || 0) !== 1) {
      return reply.code(400).send({ error: 'Enable per-device randomized Intel vPro passwords in Settings first.' });
    }

    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const syms = '!@#$%^&*';
    const pick = (pool: string) => pool[crypto.randomInt(0, pool.length)];
    const all = upper + lower + digits + syms;
    const rawPw = [pick(upper), pick(lower), pick(digits), pick(syms), ...Array.from({ length: 14 }, () => pick(all))]
      .sort(() => crypto.randomInt(0, 3) - 1)
      .join('');

    const encPw = encryptVaultSecret(rawPw);
    db.prepare('UPDATE devices SET amt_mebx_password_encrypted = ? WHERE id = ?').run(encPw, dev.id);

    const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
    const probeCmd = isWin
      ? "$amt = Get-PnpDevice -Class System -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'Management Engine|AMT|SOL|HECI' } | Select-Object -First 1 FriendlyName, Status; if ($amt -and $amt.Status -eq 'OK') { Write-Output ('AMT_HW_OK:' + $amt.FriendlyName); exit 0 } else { Write-Error 'Intel Management Engine interface not active'; exit 2 }"
      : "if [ -e /dev/mei0 ]; then echo 'AMT_HW_OK:/dev/mei0'; exit 0; else echo 'Intel MEI interface (/dev/mei0) not found' >&2; exit 2; fi";
    const execRes = await executeOnDevice(dev.id, probeCmd, {
      shell: isWin ? 'powershell' : 'bash',
      timeoutMs: 15_000
    });
    const hwVerified = Boolean(execRes.live && execRes.exitCode === 0 && execRes.output.includes('AMT_HW_OK:'));
    if (hwVerified) {
      db.prepare('UPDATE devices SET amt_provisioned = 1, intel_amt_enabled = 1 WHERE id = ?').run(dev.id);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Intel vPro Hardware Password Vaulted', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      getActorUsername(request),
      dev.id,
      `Vaulted randomized Intel vPro password for ${dev.hostname} (hardwareVerified=${hwVerified})`
    );
    return {
      success: hwVerified,
      hasMebxPassword: true,
      provisioned: hwVerified,
      vaultedOnly: !hwVerified,
      output: execRes.output || 'Endpoint offline or Intel vPro interface not detected.'
    };
  });

  server.post('/api/devices/:id/amt/reveal-mebx', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const isScopedKeyOk = !request.auth?.isApiKey || (Array.isArray(request.auth?.apiKeyScopes) && request.auth.apiKeyScopes.includes('laps:reveal'));
    if (!isScopedKeyOk || (!hasUserPermission(request.auth?.user, 'laps:reveal') && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Insufficient permission to reveal Intel vPro passwords' });
    }
    if (!enforceDeviceMfa(request, reply, dev.id)) return reply;
    const plain = decryptVaultSecret(dev.amt_mebx_password_encrypted);
    if (!plain) {
      return reply.code(404).send({ error: 'No Intel vPro hardware password is stored for this device.' });
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Intel vPro Password Revealed (MFA)', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Revealed Intel vPro password for ${dev.hostname}`);
    return { success: true, mebxPassword: plain };
  });

  // ============================================================================
  // Two-Way Endpoint Remote Consent Flow (Allow / Deny / Timeout / Role & Lock Skip)
  // ============================================================================
  server.post('/api/devices/:id/remote-consent/request', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const user = request.auth?.user;
    if (!hasUserPermission(user, 'remote:connect') && !isSuperAdminRole(user?.role)) {
      return reply.code(403).send({ error: 'Remote control permission required.' });
    }
    const body = (request.body || {}) as { mode?: 'interactive' | 'screen' | 'ghost' | 'amt_kvm'; reason?: string };
    const mode = body.mode === 'ghost' ? 'ghost' : 'screen';
    const reason = String(body.reason || 'Interactive remote support session').slice(0, 240);
    const requestedBy = getActorUsername(request);

    const created = createRemoteConsentRequest({
      deviceId: dev.id,
      requestedBy,
      mode,
      reason
    });

    return {
      success: true,
      ...created,
      liveDispatched: Boolean(created.deliveredViaWss)
    };
  });

  server.get('/api/devices/:id/remote-consent/:requestId', async (request: any, reply: any) => {
    const { id, requestId } = request.params as { id: string; requestId: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const status = getRemoteConsentRequestStatus(dev.id, requestId);
    if (!status) {
      return reply.code(404).send({ error: 'Consent request not found' });
    }
    return { success: true, ...status };
  });

  server.post('/api/devices/:id/remote-consent/:requestId/cancel', async (request: any, reply: any) => {
    const { id, requestId } = request.params as { id: string; requestId: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const ok = cancelRemoteConsentRequest(dev.id, requestId, getActorUsername(request));
    return { success: ok };
  });

  server.post('/api/agent/consent-response', async (request: any, reply: any) => {
    const dev = authenticateAgentRequest(request);
    if (!dev) {
      return reply.code(401).send({ error: 'Unauthorized agent token' });
    }
    const b = (request.body || {}) as {
      requestId?: string;
      decision?: string;
      autoReason?: string | null;
    };
    const requestId = String(b.requestId || '').trim();
    if (!requestId) {
      return reply.code(400).send({ error: 'requestId is required' });
    }
    const rawDecision = String(b.decision || '').trim().toLowerCase();
    const mappedDecision =
      rawDecision === 'approved' || rawDecision === 'allow'
        ? b.autoReason === 'login_screen_or_locked'
          ? 'locked_skip'
          : 'approved'
        : 'denied';
    const respondedBy = b.autoReason ? `Agent (${b.autoReason})` : 'Endpoint User';
    const res = recordAgentConsentResponse(dev.id, requestId, mappedDecision, respondedBy);
    return { success: res.updated || res.status !== 'not_found', ...res };
  });

  server.post('/api/devices/:id/amt/power', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role)) return reply.code(403).send({ error: 'Technician role required' });
    const b = (request.body || {}) as { action?: AmtPowerAction };
    const validActions = new Set<AmtPowerAction>(['power_on', 'hard_off', 'graceful_off', 'hard_reset', 'power_cycle', 'boot_bios', 'boot_sol']);
    const action = b.action && validActions.has(b.action) ? b.action : 'power_on';

    const res = await dispatchAmtPowerAction(dev.id, action);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Intel AMT OOB Power Command', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `${action} on ${dev.hostname}: ${res.detail}`);
    return res;
  });

  // Unused helper import safeguard for future extensions
  void extractJsonBetweenMarkers;
}
