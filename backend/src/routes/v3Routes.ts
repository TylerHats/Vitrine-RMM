import { formatRebootScheduleSummary, parseStoredRebootSchedule } from '../services/scheduler/rebootSchedule.js';
import type { FastifyInstance } from 'fastify';
import { classifyFileTransferError } from '../utils/fileTransferErrors.js';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { Readable } from 'stream';
import { db, APP_VERSION, DATA_DIR_PATH } from '../db/index.js';
import { evaluateOrConsumeApproval } from '../services/approvals/index.js';
import {
  buildOtaManifestPayload,
  queueAgentOtaUpdateForDevice,
  resolveOtaPlatformMetaAsync
} from '../services/updater/agentRollout.js';
import { verifyAuditLogChain } from '../services/audit/index.js';
import { sendHealthDigestSummaryIfDue } from '../services/smtp/index.js';
import {
  ensureInitialScriptVersion,
  rollbackScriptToVersion
} from '../services/automation/customFields.js';
import { codeSigningService } from '../services/signing/index.js';
import { resolveCompiledPosixBinaryPath } from '../services/agent/linuxPackageBuilder.js';
import { agentSocketHub } from '../services/agent/socketHub.js';
import { deviceExecutor, executeOnDevice } from '../services/agent/deviceExecutor.js';
import { meshBridge, generateMeshLoginToken } from '../services/meshcentral/index.js';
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
  streamUploadToDevice,
  streamDownloadFromDevice
} from '../services/tools/deviceTools.js';
import {
  buildSafeContentDisposition,
  getVerifiedNonMfaUser,
  requireStepUpMfaIfEnforced,
  setBackgroundToolHeaders
} from './api/middleware.js';
import {
  decryptVaultSecret,
  encryptVaultSecret,
  isLoopbackIntegrationAllowed,
  validateOutboundHostSafety
} from '../services/vault/index.js';
import { authenticateAgentRequest } from '../services/agent/agentAuth.js';
import { sanitizeLapsAccountName } from '../services/laps/index.js';
import {
  buildConsentActorKey,
  cancelRemoteConsentRequest,
  createRemoteConsentRequest,
  getRemoteConsentRequestStatus,
  hasActiveConsentReconnectGrace,
  recordAgentConsentResponse,
  resolveDeviceRemoteConsentPolicy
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
  scanShadowItFleet,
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
  checkRateLimit,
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
import { clearDeviceCisResults } from '../services/compliance/cisBenchmarks.js';
import { listEligibleJitUsers } from '../services/compliance/jitElevation.js';
import { amtMpsServer } from '../services/amt/mpsServer.js';
import { dispatchAmtPowerAction, type AmtPowerAction } from '../services/amt/wsmanClient.js';
import { execFile } from 'child_process';
import { promisify } from 'util';
import os from 'os';

const execFileAsyncV3 = promisify(execFile);

const MAX_CHUNK_PART_BYTES = Math.floor(10 * 1024 * 1024); // 10 MiB per HTTP chunk
const MAX_CHUNK_TOTAL_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB
const MAX_CHUNK_COUNT = 65_536;
const CHUNK_STAGING_TTL_MS = 6 * 3600_000; // 6 hours idle timeout since last chunk/activity
const TRANSFER_STATUS_TTL_MS = 30 * 60_000;
const MAX_TRANSFER_STATUS_ENTRIES = 1000;

function isChunkStagingExpired(meta: { createdAt?: number; updatedAt?: number }, now = Date.now()): boolean {
  const lastActivityAt = Math.max(Number(meta?.createdAt || 0), Number(meta?.updatedAt || 0));
  return now - lastActivityAt > CHUNK_STAGING_TTL_MS;
}

interface ChunkTransferStatus {
  uploadId: string;
  deviceId: string;
  userId: string | null;
  fileName: string;
  stage: 'uploading' | 'assembling' | 'verifying' | 'pushing' | 'completed' | 'failed';
  bytesTransferred: number;
  totalBytes: number;
  percent: number;
  remotePath?: string;
  error?: string;
  updatedAt: number;
}

const chunkTransferStatusMap = new Map<string, ChunkTransferStatus>();

function updateChunkTransferStatus(entry: ChunkTransferStatus): void {
  if (!chunkTransferStatusMap.has(entry.uploadId) && chunkTransferStatusMap.size >= MAX_TRANSFER_STATUS_ENTRIES) {
    const oldest = chunkTransferStatusMap.keys().next().value;
    if (oldest !== undefined) chunkTransferStatusMap.delete(oldest);
  }
  chunkTransferStatusMap.set(entry.uploadId, entry);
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

function validateSafeUploadId(rawUploadId: string): string | null {
  const trimmed = String(rawUploadId || '').trim();
  const safe = trimmed.replace(/[^a-zA-Z0-9_-]/g, '');
  return safe && safe === trimmed ? safe : null;
}

async function ensureChunkStagingDirAsync(uploadId: string): Promise<string> {
  const safe = validateSafeUploadId(uploadId);
  if (!safe) throw new Error('Invalid uploadId');
  const stagingRoot = path.resolve(DATA_DIR_PATH, 'file-staging');
  const dir = path.resolve(stagingRoot, path.basename(safe));
  if (!dir.startsWith(stagingRoot + path.sep)) {
    throw new Error('Invalid upload staging directory');
  }
  await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
  return dir;
}

async function getExistingChunkStagingDirAsync(uploadId: string): Promise<string | null> {
  const safe = validateSafeUploadId(uploadId);
  if (!safe) return null;
  const stagingRoot = path.resolve(DATA_DIR_PATH, 'file-staging');
  const dir = path.resolve(stagingRoot, path.basename(safe));
  if (!dir.startsWith(stagingRoot + path.sep)) return null;
  try {
    await fs.promises.access(path.resolve(dir, 'meta.json'), fs.constants.F_OK);
    return dir;
  } catch {
    return null;
  }
}

async function writeFileAtomic(targetPath: string, content: string | Buffer): Promise<void> {
  const realRoot = path.resolve(DATA_DIR_PATH);
  const resolvedTarget = path.resolve(targetPath);
  if (!resolvedTarget.startsWith(realRoot + path.sep)) {
    throw new Error('Refusing atomic write outside DATA_DIR_PATH');
  }
  const tmpPath = `${resolvedTarget}.tmp-${crypto.randomUUID().slice(0, 8)}`;
  await fs.promises.writeFile(tmpPath, content, { mode: 0o600 });
  await fs.promises.rename(tmpPath, resolvedTarget);
}

async function sweepExpiredChunkStagingDirs(): Promise<void> {
  const now = Date.now();
  for (const [k, st] of chunkTransferStatusMap.entries()) {
    if (now - st.updatedAt > TRANSFER_STATUS_TTL_MS) {
      chunkTransferStatusMap.delete(k);
    }
  }
  try {
    const stagingRoot = path.join(DATA_DIR_PATH, 'file-staging');
    const entries = await fs.promises.readdir(stagingRoot, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const dirPath = path.join(stagingRoot, entry.name);
      const metaPath = path.join(dirPath, 'meta.json');
      let expired = false;
      try {
        const rawMeta = await fs.promises.readFile(metaPath, 'utf8');
        const meta = JSON.parse(rawMeta);
        expired = isChunkStagingExpired(meta, now);
      } catch {
        try {
          const st = await fs.promises.stat(dirPath);
          expired = now - st.mtimeMs > CHUNK_STAGING_TTL_MS;
        } catch {
          expired = true;
        }
      }
      if (expired) {
        await fs.promises.rm(dirPath, { recursive: true, force: true }).catch(() => {});
      }
    }
  } catch {}
}

export async function registerV3Routes(server: FastifyInstance) {
  const chunkStagingSweepTimer = setInterval(() => {
    void sweepExpiredChunkStagingDirs();
  }, 10 * 60_000);
  chunkStagingSweepTimer.unref();
  server.addHook('onClose', (_instance, done) => {
    clearInterval(chunkStagingSweepTimer);
    done();
  });
  // Cryptographic HMAC-SHA256 Audit Log Chain Verification (#28)
  server.get('/api/audit-logs/verify', async (request: any, reply: any) => {
    const user = request.auth?.user;
    const isGlobalAuditor =
      String(user?.role || '').trim().toLowerCase() === 'auditor' &&
      hasUserPermission(user, 'audit:export') &&
      getAllowedTenantIds(user) === null;
    if ((!isSuperAdminRole(user?.role) && !isGlobalAuditor) || request.auth?.isApiKey || user?.is_api_key) {
      return reply.code(403).send({ error: 'Forbidden: MSP Super Admin or global Compliance Auditor privileges are required to verify the global audit log chain.' });
    }
    const rate = checkRateLimit(`audit-verify:${user?.id || request.ip}`, 10, 5 * 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({
        error: `Too many audit verification requests. Retry in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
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
      const mfaRow = (db.prepare("SELECT require_mfa_for_secrets FROM policies WHERE tier = 'global' LIMIT 1").get() || {}) as any;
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
    const rate = checkRateLimit(`smtp-digest:${user?.id || request.ip}`, 10, 5 * 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({
        error: `Too many digest dispatch requests. Retry in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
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
    const rate = checkRateLimit(`agent-ota-manifest:${request.ip}`, 60, 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({ error: 'Too many OTA manifest requests', retryAfterSec: rate.retryAfterSec });
    }
    const agentAuth = authenticateAgentRequest(request, { allowTombstone: false });
    const agent = agentAuth.valid ? agentAuth.device : null;
    const verifiedUser = getVerifiedNonMfaUser(request);
    if (!agent && !verifiedUser) {
      return reply.code(401).send({ error: 'Valid agent token or authenticated session required' });
    }
    if (!agent && verifiedUser && !hasUserPermission(verifiedUser, 'devices:manage')) {
      return reply.code(403).send({
        error: "Forbidden: missing required permission 'devices:manage'.",
        requiredPermission: 'devices:manage'
      });
    }
    return buildOtaManifestPayload();
  });

  server.get('/api/agent/ota-binary/:platform', async (request: any, reply: any) => {
    const rate = checkRateLimit(`agent-ota-bin:${request.ip}`, 30, 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({ error: 'Too many OTA binary download requests', retryAfterSec: rate.retryAfterSec });
    }
    const agentAuth = authenticateAgentRequest(request, { allowTombstone: false });
    const agent = agentAuth.valid ? agentAuth.device : null;
    const verifiedUser = getVerifiedNonMfaUser(request);
    if (!agent && !verifiedUser) {
      return reply.code(401).send({ error: 'Valid agent token or authenticated session required' });
    }
    if (!agent && verifiedUser && !hasUserPermission(verifiedUser, 'devices:manage')) {
      return reply.code(403).send({
        error: "Forbidden: missing required permission 'devices:manage'.",
        requiredPermission: 'devices:manage'
      });
    }
    const { platform } = request.params as { platform: string };
    const reqQuery = (request.query || {}) as { deviceId?: string };
    const otaOpts = agent ? { device: agent } : reqQuery.deviceId ? { deviceId: String(reqQuery.deviceId).trim() } : undefined;
    const meta = await resolveOtaPlatformMetaAsync(platform, otaOpts);
    if (!meta || (!meta.inlineBuffer && (!meta.filePath || !fs.existsSync(meta.filePath)))) {
      return reply.code(404).send({ error: `OTA binary unavailable for platform '${platform}'` });
    }
    reply.header('Content-Type', meta.contentType);
    reply.header('Content-Length', meta.size);
    reply.header('Content-Disposition', `attachment; filename="${meta.filename}"`);
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Vitrine-OTA-Signed', meta.signed ? 'true' : 'false');
    if (meta.inlineBuffer) {
      // Binary OTA attachment (never rendered HTML); filename is generated internally by resolveOtaPlatformMeta.
      // nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write
      return reply.send(meta.inlineBuffer);
    }
    // nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write
    return reply.send(fs.createReadStream(meta.filePath!));
  });

  server.post('/api/devices/:id/ota-update', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const body = (request.body || {}) as { includeTray?: boolean; force?: boolean; allowRollback?: boolean };
    const res = await queueAgentOtaUpdateForDevice(dev.id, {
      actor: getActorUsername(request),
      includeTray: body.includeTray,
      force: body.force ?? true,
      allowRollback: body.allowRollback
    });
    if (!res.success) {
      return reply.code(res.statusCode || 400).send({ error: res.reason || 'Failed queuing OTA update' });
    }
    return res;
  });

  // ============================================================================
  // Milestone 3: Async Streaming Chunked File Transfer (up to 10 GiB) & Range Downloads
  // ============================================================================
  server.post('/api/devices/:id/files/chunked-upload/init', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const body = (request.body || {}) as { directory?: string; fileName?: string; totalSize?: number; totalChunks?: number; expectedSha256?: string };
    if (!body.fileName?.trim()) return reply.code(400).send({ error: 'fileName required' });
    const totalSize = Number(body.totalSize ?? 0);
    if (!Number.isFinite(totalSize) || totalSize < 0 || totalSize > MAX_CHUNK_TOTAL_BYTES) {
      return reply.code(400).send({ error: 'File size must be <= 10 GiB' });
    }
    const totalChunks = Number(body.totalChunks ?? 1);
    if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > MAX_CHUNK_COUNT) {
      return reply.code(400).send({ error: `totalChunks must be an integer between 1 and ${MAX_CHUNK_COUNT}` });
    }
    const uploadId = `upl-${crypto.randomUUID()}`;
    const dir = await ensureChunkStagingDirAsync(uploadId);
    const cleanFileName = path.basename(body.fileName);
    if (!cleanFileName || cleanFileName === '.' || cleanFileName === '..' || cleanFileName.includes('\0')) {
      return reply.code(400).send({ error: "That file name isn't allowed. Choose a different name." });
    }
    const nowMs = Date.now();
    await writeFileAtomic(
      path.join(dir, 'meta.json'),
      JSON.stringify({
        deviceId: dev.id,
        userId: request.auth?.user?.id || null,
        createdAt: nowMs,
        updatedAt: nowMs,
        directory: String(body.directory || ''),
        fileName: cleanFileName,
        totalSize,
        totalChunks,
        expectedSha256: body.expectedSha256 ? String(body.expectedSha256).toLowerCase() : null,
        status: 'uploading'
      })
    );
    updateChunkTransferStatus({
      uploadId,
      deviceId: dev.id,
      userId: request.auth?.user?.id || null,
      fileName: cleanFileName,
      stage: 'uploading',
      bytesTransferred: 0,
      totalBytes: totalSize,
      percent: 0,
      updatedAt: nowMs
    });
    return { success: true, uploadId, chunkSize: 2 * 1024 * 1024, maxTotalBytes: MAX_CHUNK_TOTAL_BYTES };
  });

  server.get('/api/devices/:id/files/chunked-upload/status', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const safeUploadId = validateSafeUploadId(String((request.query as any)?.uploadId || ''));
    if (!safeUploadId) {
      return reply.code(400).send({ error: 'Valid uploadId query parameter is required.' });
    }
    const dir = await getExistingChunkStagingDirAsync(safeUploadId);
    if (!dir) return reply.code(404).send({ error: 'File upload session expired or missing.' });
    const meta = JSON.parse(await fs.promises.readFile(path.join(dir, 'meta.json'), 'utf8'));
    if (meta.deviceId !== dev.id || (meta.userId && meta.userId !== request.auth?.user?.id && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (isChunkStagingExpired(meta)) {
      await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
      return reply.code(410).send({ error: 'File upload session expired.' });
    }

    const entries = await fs.promises.readdir(dir, { withFileTypes: true });
    const receivedSet = new Set<number>();
    let receivedBytes = 0;
    for (const entry of entries) {
      if (!entry.isFile()) continue;
      const m = entry.name.match(/^chunk-(\d+)\.bin$/);
      if (!m) continue;
      const idx = Number(m[1]);
      receivedSet.add(idx);
      try {
        const st = await fs.promises.stat(path.join(dir, entry.name));
        receivedBytes += st.size;
      } catch {}
    }

    const totalChunks = Number(meta.totalChunks || 1);
    const receivedChunks = Array.from(receivedSet).sort((a, b) => a - b);
    const missingChunks: number[] = [];
    for (let i = 0; i < totalChunks; i++) {
      if (!receivedSet.has(i)) missingChunks.push(i);
    }

    return {
      success: true,
      uploadId: safeUploadId,
      deviceId: dev.id,
      fileName: meta.fileName,
      totalSize: Number(meta.totalSize || 0),
      totalChunks,
      receivedChunks,
      missingChunks,
      receivedBytes,
      status: meta.status || 'uploading'
    };
  });

  server.get('/api/devices/:id/files/transfer-status/:uploadId', async (request: any, reply: any) => {
    const { id, uploadId } = request.params as { id: string; uploadId: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const safeUploadId = validateSafeUploadId(uploadId);
    if (!safeUploadId) {
      return reply.code(400).send({ error: 'Invalid uploadId' });
    }

    const tracked = chunkTransferStatusMap.get(safeUploadId);
    if (tracked) {
      if (
        tracked.deviceId !== dev.id ||
        (tracked.userId && tracked.userId !== request.auth?.user?.id && !isSuperAdminRole(request.auth?.user?.role))
      ) {
        return reply.code(403).send({ error: 'Forbidden' });
      }
      return { success: true, ...tracked };
    }

    const dir = await getExistingChunkStagingDirAsync(safeUploadId);
    if (!dir) {
      return reply.code(404).send({ error: 'Transfer status not found or expired.' });
    }
    const meta = JSON.parse(await fs.promises.readFile(path.join(dir, 'meta.json'), 'utf8'));
    if (meta.deviceId !== dev.id || (meta.userId && meta.userId !== request.auth?.user?.id && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    return {
      success: true,
      uploadId: safeUploadId,
      deviceId: dev.id,
      fileName: meta.fileName,
      stage: meta.status || 'uploading',
      bytesTransferred: Number(meta.bytesTransferred || 0),
      totalBytes: Number(meta.totalSize || 0),
      percent: Number(meta.percent || 0),
      remotePath: meta.remotePath,
      error: meta.error,
      updatedAt: Number(meta.updatedAt || meta.createdAt || Date.now())
    };
  });

  server.post('/api/devices/:id/files/chunked-upload/chunk', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const query = (request.query || {}) as { uploadId?: string; index?: string };
    const body = request.body as any;
    const rawUploadId = String(query.uploadId || body?.uploadId || '').trim();
    const safeUploadId = validateSafeUploadId(rawUploadId);
    if (!safeUploadId) {
      return reply.code(400).send({ error: 'File upload session is invalid. Please retry the upload.' });
    }
    const dir = await getExistingChunkStagingDirAsync(safeUploadId);
    if (!dir) return reply.code(404).send({ error: 'File upload session expired or missing. Please retry.' });
    const metaPath = path.join(dir, 'meta.json');
    const meta = JSON.parse(await fs.promises.readFile(metaPath, 'utf8'));
    if (meta.deviceId !== dev.id || (meta.userId && meta.userId !== request.auth?.user?.id && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (isChunkStagingExpired(meta)) {
      await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
      return reply.code(410).send({ error: 'File upload session expired. Please retry.' });
    }
    const totalChunks = Number(meta.totalChunks || 1);
    const rawIndex = query.index !== undefined ? query.index : body?.index;
    const index =
      rawIndex === undefined
        ? 0
        : typeof rawIndex === 'number'
          ? rawIndex
          : typeof rawIndex === 'string' && /^\d+$/.test(rawIndex.trim())
            ? Number(rawIndex.trim())
            : NaN;
    if (!Number.isInteger(index) || index < 0 || index >= totalChunks) {
      return reply.code(400).send({ error: 'Uploaded chunk index is out of range.' });
    }
    const chunkBuf = Buffer.isBuffer(body)
      ? body
      : body?.chunkBase64
        ? Buffer.from(String(body.chunkBase64), 'base64')
        : null;
    if (!chunkBuf || chunkBuf.length === 0) return reply.code(400).send({ error: 'Uploaded file chunk was empty.' });
    if (chunkBuf.length > MAX_CHUNK_PART_BYTES) {
      return reply.code(400).send({ error: 'Uploaded file chunk exceeds 10 MiB maximum.' });
    }
    let cumulativeBytes = chunkBuf.length;
    const currentChunkName = `chunk-${index}.bin`;
    const entries = await fs.promises.readdir(dir);
    for (const entry of entries) {
      if (entry === currentChunkName || !/^chunk-\d+\.bin$/.test(entry)) continue;
      try {
        const st = await fs.promises.stat(path.join(dir, entry));
        cumulativeBytes += st.size;
      } catch {}
    }
    if (cumulativeBytes > MAX_CHUNK_TOTAL_BYTES) {
      return reply.code(400).send({ error: 'Cumulative uploaded size exceeds 10 GiB maximum.' });
    }
    await writeFileAtomic(path.join(dir, currentChunkName), chunkBuf);
    const touchedAt = Date.now();
    await writeFileAtomic(metaPath, JSON.stringify({ ...meta, updatedAt: touchedAt }));
    const totalBytesEst = Number(meta.totalSize || cumulativeBytes);
    updateChunkTransferStatus({
      uploadId: safeUploadId,
      deviceId: dev.id,
      userId: meta.userId ?? null,
      fileName: meta.fileName,
      stage: 'uploading',
      bytesTransferred: cumulativeBytes,
      totalBytes: totalBytesEst,
      percent: totalBytesEst > 0 ? Math.min(99, Math.round((cumulativeBytes / totalBytesEst) * 100)) : 0,
      updatedAt: touchedAt
    });
    return { success: true, index, receivedBytes: chunkBuf.length, cumulativeBytes };
  });

  const activeFinalizeUploads = new Set<string>();
  server.post('/api/devices/:id/files/chunked-upload/finalize', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const body = (request.body || {}) as { uploadId?: string };
    const safeUploadId = validateSafeUploadId(String(body.uploadId || ''));
    if (!safeUploadId) {
      return reply.code(400).send({ error: 'File upload session expired or invalid. Please retry the upload.' });
    }
    if (activeFinalizeUploads.has(safeUploadId)) {
      return reply.code(409).send({ error: 'This upload is already being finalized. Please wait.' });
    }
    activeFinalizeUploads.add(safeUploadId);
    try {
    const dir = await getExistingChunkStagingDirAsync(safeUploadId);
    if (!dir) return reply.code(404).send({ error: 'File upload session expired or missing. Please retry.' });
    const metaPath = path.join(dir, 'meta.json');

    const meta = JSON.parse(await fs.promises.readFile(metaPath, 'utf8'));
    if (meta.deviceId !== dev.id || (meta.userId && meta.userId !== request.auth?.user?.id && !isSuperAdminRole(request.auth?.user?.role))) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (isChunkStagingExpired(meta)) {
      await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
      return reply.code(410).send({ error: 'File upload session expired. Please retry.' });
    }

    const totalChunks = Number(meta.totalChunks || 1);
    const assembledPath = path.join(dir, 'assembled.bin');
    const assembledTmpPath = `${assembledPath}.tmp-${crypto.randomUUID().slice(0, 8)}`;

    updateChunkTransferStatus({
      uploadId: safeUploadId,
      deviceId: dev.id,
      userId: meta.userId ?? null,
      fileName: meta.fileName,
      stage: 'assembling',
      bytesTransferred: 0,
      totalBytes: Number(meta.totalSize || 0),
      percent: 0,
      updatedAt: Date.now()
    });

    let cumulativeBytes = 0;
    const shaHash = crypto.createHash('sha256');
    let assembledReady = false;
    try {
      const existingAssembledStat = await fs.promises.stat(assembledPath).catch(() => null);
      if (existingAssembledStat && existingAssembledStat.isFile()) {
        // Retry of a previously assembled upload: verify digest and size by streaming
        cumulativeBytes = existingAssembledStat.size;
        await new Promise<void>((resolve, reject) => {
          const rs = fs.createReadStream(assembledPath);
          rs.on('data', (chunk) => shaHash.update(chunk));
          rs.on('end', resolve);
          rs.on('error', reject);
        });
        assembledReady = true;
      }
    } catch {
      assembledReady = false;
    }

    if (!assembledReady) {
      const outStream = fs.createWriteStream(assembledTmpPath, { mode: 0o600 });
      let streamWriteError: Error | null = null;
      const onOutError = (err: Error) => {
        streamWriteError = err;
      };
      outStream.on('error', onOutError);
      try {
        for (let i = 0; i < totalChunks; i++) {
          if (streamWriteError) throw streamWriteError;
          const partPath = path.join(dir, `chunk-${i}.bin`);
          let st: fs.Stats;
          try {
            st = await fs.promises.stat(partPath);
          } catch {
            outStream.destroy();
            await fs.promises.unlink(assembledTmpPath).catch(() => {});
            return reply.code(400).send({ error: `File upload was incomplete (missing chunk ${i}). Resume or retry the upload.` });
          }
          cumulativeBytes += st.size;
          if (cumulativeBytes > MAX_CHUNK_TOTAL_BYTES) {
            outStream.destroy();
            await fs.promises.unlink(assembledTmpPath).catch(() => {});
            await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
            return reply.code(400).send({ error: 'Uploaded file exceeds 10 GiB maximum limit.' });
          }
          await new Promise<void>((resolve, reject) => {
            if (streamWriteError) {
              reject(streamWriteError);
              return;
            }
            const rs = fs.createReadStream(partPath);
            const cleanup = () => {
              outStream.off('error', onChunkOutError);
            };
            const onChunkOutError = (err: Error) => {
              cleanup();
              rs.destroy();
              reject(err);
            };
            outStream.once('error', onChunkOutError);
            rs.on('data', (chunk) => shaHash.update(chunk));
            rs.on('error', (err) => {
              cleanup();
              reject(err);
            });
            rs.on('end', () => {
              cleanup();
              resolve();
            });
            rs.pipe(outStream, { end: false });
          });
        }
        await new Promise<void>((resolve, reject) => {
          if (streamWriteError) {
            reject(streamWriteError);
            return;
          }
          outStream.once('error', reject);
          outStream.once('finish', resolve);
          outStream.end();
        });
        outStream.off('error', onOutError);
        await fs.promises.rename(assembledTmpPath, assembledPath);
      } catch (err: any) {
        outStream.off('error', onOutError);
        outStream.destroy();
        await fs.promises.unlink(assembledTmpPath).catch(() => {});
        return reply.code(500).send({ error: err?.message || 'Failed assembling uploaded file chunks.' });
      }
    }

    const actualSha = shaHash.digest('hex');
    if (meta.expectedSha256 && actualSha !== meta.expectedSha256) {
      await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
      updateChunkTransferStatus({
        uploadId: safeUploadId,
        deviceId: dev.id,
        userId: meta.userId ?? null,
        fileName: meta.fileName,
        stage: 'failed',
        bytesTransferred: 0,
        totalBytes: cumulativeBytes,
        percent: 0,
        error: 'SHA-256 integrity verification failed',
        updatedAt: Date.now()
      });
      return reply.code(400).send({ error: 'Uploaded file failed integrity verification. Please try again.' });
    }

    updateChunkTransferStatus({
      uploadId: safeUploadId,
      deviceId: dev.id,
      userId: meta.userId ?? null,
      fileName: meta.fileName,
      stage: 'pushing',
      bytesTransferred: 0,
      totalBytes: cumulativeBytes,
      percent: 0,
      updatedAt: Date.now()
    });
    await writeFileAtomic(
      metaPath,
      JSON.stringify({ ...meta, status: 'pushing', totalSize: cumulativeBytes, sha256: actualSha, updatedAt: Date.now() })
    ).catch(() => {});

    const ac = new AbortController();
    request.raw?.once?.('close', () => ac.abort());
    const pushRes = await streamUploadToDevice(
      dev,
      meta.directory,
      meta.fileName,
      assembledPath,
      cumulativeBytes,
      actualSha,
      (bytesSent: number, totalBytes: number) => {
        const denom = totalBytes || cumulativeBytes || 1;
        updateChunkTransferStatus({
          uploadId: safeUploadId,
          deviceId: dev.id,
          userId: meta.userId ?? null,
          fileName: meta.fileName,
          stage: 'pushing',
          bytesTransferred: bytesSent,
          totalBytes: totalBytes || cumulativeBytes,
          percent: Math.min(99, Math.round((bytesSent / denom) * 100)),
          updatedAt: Date.now()
        });
      },
      ac.signal
    );

    if (!pushRes.success) {
      // Keep staging dir intact so caller can retry delivery without re-uploading chunks
      updateChunkTransferStatus({
        uploadId: safeUploadId,
        deviceId: dev.id,
        userId: meta.userId ?? null,
        fileName: meta.fileName,
        stage: 'failed',
        bytesTransferred: 0,
        totalBytes: cumulativeBytes,
        percent: 0,
        error: pushRes.error || 'Endpoint rejected uploaded file',
        updatedAt: Date.now()
      });
      await writeFileAtomic(
        metaPath,
        JSON.stringify({ ...meta, status: 'failed', error: pushRes.error || 'Endpoint rejected uploaded file', updatedAt: Date.now() })
      ).catch(() => {});
      return reply.code(502).send({ error: pushRes.error || 'Endpoint rejected uploaded file', uploadId: safeUploadId });
    }

    await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
    updateChunkTransferStatus({
      uploadId: safeUploadId,
      deviceId: dev.id,
      userId: meta.userId ?? null,
      fileName: meta.fileName,
      stage: 'completed',
      bytesTransferred: cumulativeBytes,
      totalBytes: cumulativeBytes,
      percent: 100,
      remotePath: pushRes.remotePath,
      updatedAt: Date.now()
    });

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote File Chunked Upload', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      getActorUsername(request),
      dev.id,
      `Uploaded '${meta.fileName}' (${cumulativeBytes} bytes) to ${pushRes.remotePath}`
    );
    return {
      success: true,
      uploadId: safeUploadId,
      remotePath: pushRes.remotePath,
      bytes: cumulativeBytes,
      sha256: actualSha
    };
    } finally {
      activeFinalizeUploads.delete(safeUploadId);
    }
  });

  server.get('/api/devices/:id/files/chunked-download', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const filePath = String((request.query as any)?.path || '').trim();
    if (!filePath) return reply.code(400).send({ error: 'path query parameter required' });

    const cleanName = path.basename(filePath).replace(/[\r\n"\\<>|?*:\0]/g, '_') || 'download.bin';
    const ac = new AbortController();
    request.raw?.once?.('close', () => ac.abort());

    const rawRange = typeof request.headers?.range === 'string' ? request.headers.range.trim() : '';
    let rangeSpec: { start: number; end?: number } | undefined;
    let knownTotalSize: number | undefined;

    if (rawRange) {
      const rangeMatch = /^bytes=(\d*)-(\d*)$/i.exec(rawRange);
      if (!rangeMatch || (rangeMatch[1] === '' && rangeMatch[2] === '')) {
        return reply.code(416).send({ error: 'Requested Range Not Satisfiable' });
      }
      if (rangeMatch[1] === '' && rangeMatch[2] !== '') {
        const suffixLen = Number.parseInt(rangeMatch[2], 10);
        if (!Number.isFinite(suffixLen) || suffixLen <= 0) {
          return reply.code(416).send({ error: 'Requested Range Not Satisfiable' });
        }
        const probe = await streamDownloadFromDevice(dev, filePath, { offset: 0, length: 0 }, ac.signal);
        probe.stream?.destroy();
        if (probe.error) {
          const info = classifyFileTransferError(probe.error);
          return reply.code(info.status).send({ error: info.error, detail: info.detail });
        }
        knownTotalSize = Number(probe.totalSize ?? probe.size ?? 0);
        if (knownTotalSize <= 0) {
          reply.header('Content-Range', `bytes */${knownTotalSize}`);
          return reply.code(416).send({ error: 'Requested Range Not Satisfiable' });
        }
        rangeSpec = { start: Math.max(0, knownTotalSize - suffixLen), end: knownTotalSize - 1 };
      } else {
        const start = Number.parseInt(rangeMatch[1], 10);
        const end = rangeMatch[2] !== '' ? Number.parseInt(rangeMatch[2], 10) : undefined;
        if (!Number.isFinite(start) || start < 0 || (end !== undefined && (!Number.isFinite(end) || end < start))) {
          return reply.code(416).send({ error: 'Requested Range Not Satisfiable' });
        }
        rangeSpec = { start, ...(end !== undefined ? { end } : {}) };
      }
    }

    const pulled = await streamDownloadFromDevice(dev, filePath, rangeSpec, ac.signal);
    if (!pulled.stream || pulled.error) {
      const info = classifyFileTransferError(pulled.error || 'Failed retrieving file from endpoint');
      return reply.code(info.status).send({ error: info.error, detail: info.detail });
    }
    const stream = pulled.stream;
    const totalSize = Number(pulled.totalSize ?? knownTotalSize ?? pulled.size ?? 0);
    const sliceLen = Number(pulled.size ?? 0);

    reply.header('Accept-Ranges', 'bytes');
    reply.header('Cache-Control', 'no-transform');
    reply.header('Content-Type', 'application/octet-stream');
    reply.header('Content-Disposition', buildSafeContentDisposition(pulled.filename || cleanName));

    if (rangeSpec) {
      if (totalSize <= 0 || rangeSpec.start >= totalSize || sliceLen <= 0) {
        stream.destroy();
        reply.header('Content-Range', `bytes */${totalSize}`);
        return reply.code(416).send({ error: 'Requested Range Not Satisfiable' });
      }
      const actualEnd = Math.min(totalSize - 1, rangeSpec.start + sliceLen - 1);
      reply.code(206);
      reply.header('Content-Range', `bytes ${rangeSpec.start}-${actualEnd}/${totalSize}`);
      reply.header('Content-Length', sliceLen);
      return reply.send(stream);
    }

    reply.header('Content-Length', sliceLen);
    return reply.send(stream);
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
    const items = await getDeviceProcessTree(dev);
    setBackgroundToolHeaders(reply, dev, !Array.isArray(items) || items.length === 0);
    return items;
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
    if (res.live && res.exitCode === 0) {
      deviceExecutor.invalidateProcessCache(dev.id);
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Process Tree Killed', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Killed process tree PID ${pidNum} (success=${res.live && res.exitCode === 0})`);
    return { success: res.live && res.exitCode === 0, output: res.output };
  });

  server.post('/api/devices/:id/services/:name/startup-type', async (request: any, reply: any) => {
    const { id, name } = request.params as { id: string; name: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const startupType = String((request.body as any)?.startupType || '');
    const res = await setDeviceServiceStartupType(dev, name, startupType);
    if (!res.success) return reply.code(400).send(res);
    deviceExecutor.invalidateServiceCache(dev.id);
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
    deviceExecutor.invalidateRegistryCache(dev.id, body.path);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Registry Value Modified', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Set registry value '${body.path}\\${body.name}' (type=${body.type})`);
    return res;
  });

  server.delete('/api/devices/:id/registry/key', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const keyPath = String((request.query as any)?.path || (request.body as any)?.path || '').trim();
    const res = await deleteDeviceRegistryKey(dev, keyPath);
    if (!res.success) return reply.code(400).send(res);
    deviceExecutor.invalidateRegistryCache(dev.id, keyPath);
    let trimmedEnd = keyPath.length;
    while (trimmedEnd > 0 && (keyPath[trimmedEnd - 1] === '\\' || keyPath[trimmedEnd - 1] === '/')) {
      trimmedEnd--;
    }
    const cleanKeyPath = keyPath.slice(0, trimmedEnd);
    const lastSepIdx = Math.max(cleanKeyPath.lastIndexOf('\\'), cleanKeyPath.lastIndexOf('/'));
    if (lastSepIdx > 0) {
      deviceExecutor.invalidateRegistryCache(dev.id, cleanKeyPath.slice(0, lastSepIdx));
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Registry Key Deleted', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Deleted registry key '${keyPath}'`);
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
    deviceExecutor.invalidateTaskCache(dev.id);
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
    deviceExecutor.invalidateTaskCache(dev.id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Scheduled Task Updated', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Updated scheduled task '${String((request.body as any)?.name || '')}'`);
    return res;
  });

  server.delete('/api/devices/:id/tasks/:name', async (request: any, reply: any) => {
    const { id, name } = request.params as { id: string; name: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const taskPath = String((request.query as any)?.taskPath || (request.body as any)?.taskPath || '').trim() || undefined;
    const res = await deleteDeviceScheduledTask(dev, name, taskPath);
    if (!res.success) return reply.code(400).send(res);
    deviceExecutor.invalidateTaskCache(dev.id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Scheduled Task Deleted', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Deleted scheduled task '${taskPath ? `${taskPath}${name}` : name}'`);
    return res;
  });

  server.get('/api/devices/:id/startup-items', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const items = await getDeviceStartupItems(dev);
    setBackgroundToolHeaders(reply, dev, !Array.isArray(items) || items.length === 0);
    return items;
  });

  server.post('/api/devices/:id/startup-items', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await addOrRemoveStartupItem(dev, 'add', request.body || {});
    if (!res.success) return reply.code(400).send(res);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Startup Item Added', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Added startup item '${String((request.body as any)?.name || '')}'`);
    return res;
  });

  server.delete('/api/devices/:id/startup-items', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await addOrRemoveStartupItem(dev, 'remove', request.body || request.query || {});
    if (!res.success) return reply.code(400).send(res);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Startup Item Removed', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `Removed startup item '${String((request.body as any)?.name || (request.query as any)?.name || '')}'`);
    return res;
  });

  // ============================================================================
  // Milestone 4: Client/Site Relays, L2 Topology Walker, Redfish OOB & Virt
  // ============================================================================
  server.get('/api/relays', async (request: any, reply: any) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    const qTenantRaw = String((request.query as { tenantId?: string } | undefined)?.tenantId || '').trim();
    const filterTenantId = qTenantRaw && qTenantRaw !== 'all' ? qTenantRaw : null;
    if (filterTenantId && !canUserAccessTenant(user, filterTenantId)) {
      return reply.code(403).send({ error: 'Forbidden for requested client scope.' });
    }
    return listRelayConfiguration(allowedTenants, filterTenantId);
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

  server.get('/api/discovery/links', async (request: any, reply: any) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    const qTenantRaw = String((request.query as { tenantId?: string } | undefined)?.tenantId || '').trim();
    const filterTenantId = qTenantRaw && qTenantRaw !== 'all' ? qTenantRaw : null;
    if (filterTenantId && !canUserAccessTenant(user, filterTenantId)) {
      return reply.code(403).send({ error: 'Forbidden for requested client scope.' });
    }
    const rows = db.prepare('SELECT * FROM network_topology_links ORDER BY protocol ASC, target_name ASC').all() as any[];
    return rows.filter((r) => {
      if (filterTenantId) return r.tenant_id === filterTenantId;
      return allowedTenants === null || (Boolean(r.tenant_id) && allowedTenants.includes(r.tenant_id));
    });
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
    if (body.openUrlTarget !== undefined) {
      const rawOpenUrl = String(body.openUrlTarget || '').trim();
      if (rawOpenUrl) {
        let validUrl = false;
        if (/^https?:\/\//i.test(rawOpenUrl) && !/[\r\n\0]/.test(rawOpenUrl)) {
          try {
            const parsedOpenUrl = new URL(rawOpenUrl);
            validUrl = parsedOpenUrl.protocol === 'http:' || parsedOpenUrl.protocol === 'https:';
          } catch {
            validUrl = false;
          }
        }
        if (!validUrl) {
          return reply.code(400).send({ error: 'openUrlTarget must start with http:// or https://.' });
        }
      }
    }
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
    const trimmedOpenTarget = String(cfg.openUrlTarget || '').trim();
    if (trimmedOpenTarget) {
      let safeOpenTarget = '';
      if (/^https?:\/\//i.test(trimmedOpenTarget) && !/[\r\n\0]/.test(trimmedOpenTarget)) {
        try {
          const parsedTarget = new URL(trimmedOpenTarget);
          if (parsedTarget.protocol === 'http:' || parsedTarget.protocol === 'https:') {
            safeOpenTarget = trimmedOpenTarget;
          }
        } catch {}
      }
      cfg.openUrlTarget = safeOpenTarget;
    } else {
      cfg.openUrlTarget = '';
    }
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
    const rate = checkRateLimit(`agent-banner-ack:${request.ip}`, 60, 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({ error: 'Too many banner ack requests', retryAfterSec: rate.retryAfterSec });
    }
    const body = (request.body || {}) as {
      deviceId?: string;
      noticeId?: string;
      bannerType?: string;
      action?: string;
      snoozeMinutes?: number;
      acknowledgedBy?: string;
    };
    const agentAuth = authenticateAgentRequest(request, { deviceIdHint: body.deviceId, allowTombstone: false });
    const dev = agentAuth.valid ? agentAuth.device : null;
    if (!dev) return reply.code(401).send({ error: 'Unauthorized agent token' });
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
  // Initial LAPS seed from the Windows installer: it creates the policy's local admin account with a
  // random password and escrows it here once, right after enrollment. Only the first seed is accepted;
  // later changes go through the verified server-side rotation.
  server.post('/api/agent/laps-escrow', async (request: any, reply: any) => {
    const rate = checkRateLimit(`agent-laps-escrow:${request.ip}`, 30, 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({ error: 'Too many LAPS escrow requests', retryAfterSec: rate.retryAfterSec });
    }
    const body = (request.body || {}) as { deviceId?: string; accountName?: string; password?: string };
    const agentAuth = authenticateAgentRequest(request, { deviceIdHint: body.deviceId, allowTombstone: false });
    const dev = agentAuth.valid ? agentAuth.device : null;
    if (!dev) return reply.code(401).send({ error: 'Unauthorized agent token' });
    const full = db.prepare('SELECT id, hostname, device_scope FROM devices WHERE id = ?').get(dev.id) as
      | { id: string; hostname?: string; device_scope?: string }
      | undefined;
    if (!full || full.device_scope === 'quicksupport') {
      return reply.code(409).send({ error: 'LAPS does not apply to QuickSupport devices.' });
    }
    let policy: any = null;
    try {
      policy = resolveEffectiveDevicePolicy(dev.id);
    } catch {}
    if (policy && policy.lapsEnabled === false) {
      return reply.code(409).send({ error: 'LAPS is disabled by policy.' });
    }
    const expectedAccount = sanitizeLapsAccountName(policy?.lapsAccountName || 'LocalAdmin');
    const accountName = sanitizeLapsAccountName(String(body.accountName || ''));
    const password = String(body.password || '');
    if (accountName !== expectedAccount || password.length < 12 || password.length > 256) {
      return reply.code(400).send({ error: 'Invalid LAPS escrow payload.' });
    }
    const existing = db.prepare('SELECT device_id FROM laps_vault WHERE device_id = ?').get(dev.id);
    if (existing) {
      return reply.code(409).send({ error: 'LAPS credential already escrowed for this device.' });
    }
    const rotationDays = Math.max(0, Number(policy?.lapsRotationDays ?? 30));
    const expiresAt =
      rotationDays === 0
        ? new Date(Date.now() + 3650 * 24 * 60 * 60 * 1000).toISOString()
        : new Date(Date.now() + rotationDays * 24 * 60 * 60 * 1000).toISOString();
    const enc = encryptVaultSecret(password);
    db.prepare(`
      INSERT INTO laps_vault (device_id, account_name, encrypted_password, iv, expires_at, last_rotated, sid500_builtin_disabled, rotation_pending_online)
      VALUES (?, ?, ?, ?, ?, ?, ?, 0)
    `).run(dev.id, accountName, enc, enc.split(':')[2] || '', expiresAt, new Date().toISOString(), policy?.lapsDisableBuiltinSid500Admin !== false ? 1 : 0);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, 'windows-installer', ?, 'LAPS Initial Credential Escrowed', ?)
    `).run(`aud-laps-seed-${crypto.randomUUID()}`, dev.id, `Installer escrowed the initial '${accountName}' password for ${full.hostname || dev.id}.`);
    return { success: true };
  });

  server.post('/api/agent/filevault-escrow', async (request: any, reply: any) => {
    const rate = checkRateLimit(`agent-fv-escrow:${request.ip}`, 30, 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({ error: 'Too many FileVault escrow requests', retryAfterSec: rate.retryAfterSec });
    }
    const body = (request.body || {}) as {
      deviceId?: string;
      personalRecoveryKey?: string;
      prk?: string;
      recoveryKey?: string;
      status?: string;
    };
    const agentAuth = authenticateAgentRequest(request, { deviceIdHint: body.deviceId, allowTombstone: false });
    const dev = agentAuth.valid ? agentAuth.device : null;
    if (!dev) return reply.code(401).send({ error: 'Unauthorized agent token' });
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
        mfaRequired: true,
        ssoStepUp: request.auth?.authMethod === 'oidc'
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
    if (!hasUserPermission(request.auth?.user, 'laps:reveal') && !isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Insufficient permission to reveal vaulted OS keys' });
    }
    if (!enforceDeviceMfa(request, reply, dev.id)) return reply;
    const body = (request.body || {}) as { approvalRequestId?: string; soloSuperAdminBreakGlass?: boolean };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'laps_reveal_export',
      actorUser: request.auth?.user,
      targetSummary: `Reveal OS product key for ${dev.hostname}`,
      payloadForHash: { kind: 'reveal_os_key', deviceId: dev.id },
      tenantId: dev.tenant_id || null,
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });
    if (!approvalRes.approved) {
      if (approvalRes.approvalRequired) {
        return reply.code(202).send({
          success: false,
          approvalRequired: true,
          approvalRequest: approvalRes.approvalRequest ?? approvalRes.request,
          message: approvalRes.message
        });
      }
      return reply.code(approvalRes.statusCode || approvalRes.status || approvalRes.errorStatus || 403).send({
        error: approvalRes.error || approvalRes.errorMessage || approvalRes.message || 'Dual-Control approval required.'
      });
    }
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
    const body = (request.body || {}) as { deviceId?: string; tenantId?: string };
    const requestedTenantId = body.tenantId && body.tenantId !== 'all' ? String(body.tenantId).trim() : null;
    if (requestedTenantId && !canUserAccessTenant(user, requestedTenantId)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }

    const kbRows = db
      .prepare("SELECT LOWER(COALESCE(NULLIF(kb_or_pkg_id, ''), kb_id)) as pkg, LOWER(COALESCE(title, '')) as title, LOWER(COALESCE(platform, 'all')) as platform, tenant_id FROM kb_blacklist")
      .all() as Array<{ pkg: string; title: string; platform: string; tenant_id: string | null }>;

    const allowedTenants = getAllowedTenantIds(user);
    let devs: any[] = [];
    if (body.deviceId) {
      devs = [db.prepare("SELECT * FROM devices WHERE id = ? AND status = 'online' AND COALESCE(companion_installed, 0) = 1").get(body.deviceId)].filter(Boolean) as any[];
    } else {
      const where = ["status = 'online'", "COALESCE(lifecycle_state, 'active') = 'active'", 'COALESCE(companion_installed, 0) = 1'];
      const params: any[] = [];
      if (allowedTenants !== null) {
        if (allowedTenants.length === 0) return { success: true, processed: 0, results: [] };
        where.push(`tenant_id IN (${allowedTenants.map(() => '?').join(',')})`);
        params.push(...allowedTenants);
      }
      if (requestedTenantId) {
        where.push('tenant_id = ?');
        params.push(requestedTenantId);
      }
      devs = db.prepare(`SELECT * FROM devices WHERE ${where.join(' AND ')} LIMIT 25`).all(...params) as any[];
    }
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
printf '%s\\n' "$OUTDATED" | grep -Ei '^(${blRegex})$' | while IFS= read -r sk; do [ -n "$sk" ] && echo "SKIP_BLACKLIST: $sk"; done || true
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
  UPG_LIST=$(apt list --upgradable 2>/dev/null | awk -F/ 'NR>1 && $1!="" {print $1}' || true)
  printf '%s\\n' "$UPG_LIST" | grep -Ei '(${blRegex})' | while IFS= read -r sk; do [ -n "$sk" ] && echo "SKIP_BLACKLIST: $sk"; done || true
  PKGS=$(printf '%s\\n' "$UPG_LIST" | grep -Eiv '(${blRegex})' | tr '\\n' ' ')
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
      const outStr = String(exec.output || '');
      let actualSkippedCount = outStr
        .split(/\r?\n/)
        .filter((line) => line.trim().startsWith('SKIP_BLACKLIST:'))
        .length;
      if (actualSkippedCount === 0) {
        const summaryMatch = outStr.match(/skipped_blacklisted=(\d+)/i);
        if (summaryMatch) {
          actualSkippedCount = Number(summaryMatch[1]) || 0;
        }
      }
      results.push({
        deviceId: d.id,
        hostname: d.hostname,
        ok: Boolean(exec.live && exec.exitCode === 0),
        skippedCount: actualSkippedCount,
        output: outStr.slice(0, 600)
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
    return await scanShadowItFleet(allowedTenants, tenantId, getActorUsername(request));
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
    const rows = db
      .prepare(`
        SELECT q.*, COALESCE(t.name, CASE WHEN q.tenant_id = 'all' THEN 'All Clients' ELSE q.tenant_id END) as tenant_name
        FROM qbr_schedules q
        LEFT JOIN tenants t ON q.tenant_id = t.id
        ORDER BY q.created_at DESC
      `)
      .all() as any[];
    return rows.filter((r) => {
      if (!r.tenant_id || r.tenant_id === 'all') {
        return allowedTenants === null;
      }
      return allowedTenants === null || allowedTenants.includes(r.tenant_id);
    });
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
    const rate = checkRateLimit(`qbr-send:${user?.id || request.ip}`, 10, 5 * 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({
        error: `Too many QBR email requests. Retry in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }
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
      return { success: sent.dispatched, sentCount: sent.dispatched ? 1 : 0, error: sent.error };
    }
    if (allowedTenants !== null) {
      return reply.code(403).send({ error: 'Super Admin permission required to flush all tenant schedules.' });
    }
    const dispatchRes = await dispatchScheduledQbrReportsIfDue();
    return { success: true, ...dispatchRes };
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
        includePaths: b.includePaths,
        actorUsername: getActorUsername(request)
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
    let safeServerUrl: string | undefined;
    if (b.vitrineServerUrl !== undefined && String(b.vitrineServerUrl).trim() !== '') {
      const rawUrl = String(b.vitrineServerUrl).trim();
      let parsed: URL;
      try {
        parsed = new URL(rawUrl);
      } catch {
        return reply.code(400).send({ error: 'vitrineServerUrl must be a valid http:// or https:// URL.' });
      }
      if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || /[\r\n\0'"`$\\]/.test(rawUrl)) {
        return reply.code(400).send({ error: 'vitrineServerUrl must use http:// or https:// without invalid characters.' });
      }
      const configuredPublicOrigins = new Set<string>();
      const rawPubEnv = String(process.env.VITRINE_PUBLIC_URL || process.env.PUBLIC_URL || '').trim();
      if (rawPubEnv) {
        try {
          configuredPublicOrigins.add(new URL(rawPubEnv).origin);
        } catch {}
      }
      try {
        const sRow = db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() as
          | { custom_domain?: string | null }
          | undefined;
        const dom = String(sRow?.custom_domain || '').trim();
        if (dom) {
          const domUrl = /^https?:\/\//i.test(dom) ? dom : `https://${dom}`;
          configuredPublicOrigins.add(new URL(domUrl).origin);
        }
      } catch {}

      const matchesConfiguredPublicUrl = configuredPublicOrigins.has(parsed.origin);
      if (!matchesConfiguredPublicUrl) {
        const safety = await validateOutboundHostSafety(parsed.origin, {
          allowLoopback: isLoopbackIntegrationAllowed(),
          allowPrivateLan: true
        });
        if (!safety.safe) {
          return reply.code(400).send({ error: safety.reason || 'vitrineServerUrl is not permitted by outbound security policy.' });
        }
      }
      safeServerUrl = parsed.origin;
    }
    return await prov.deployNative(Array.isArray(b.deviceIds) ? b.deviceIds : [], safeServerUrl, getActorUsername(request));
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

  // Self-contained MeshCentral 2 connection & import routes for the Agent Migration Wizard only
  server.get('/api/migrations/meshcentral/config', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const s = (db
      .prepare('SELECT meshcentral_url, meshcentral_api_token, meshcentral_allow_self_signed FROM settings WHERE id = 1')
      .get() || {}) as { meshcentral_url?: string; meshcentral_api_token?: string; meshcentral_allow_self_signed?: number };
    const status = meshBridge.getStatus();
    return {
      url: String(s.meshcentral_url || ''),
      hasToken: Boolean(s.meshcentral_api_token && String(s.meshcentral_api_token).trim()),
      allowSelfSigned: Boolean(s.meshcentral_allow_self_signed),
      connected: status.connected,
      lastError: status.error || null
    };
  });

  server.post('/api/migrations/meshcentral/generate-token', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const b = (request.body || {}) as {
      url?: string;
      username?: string;
      password?: string;
      totp?: string;
      tokenName?: string;
      allowSelfSigned?: boolean;
    };
    const res = await generateMeshLoginToken({
      url: String(b.url || '').trim(),
      username: String(b.username || '').trim(),
      password: String(b.password || ''),
      totp: b.totp ? String(b.totp).trim() : undefined,
      tokenName: b.tokenName ? String(b.tokenName).trim() : 'Vitrine Migration',
      allowSelfSigned: Boolean(b.allowSelfSigned)
    });
    if (!res.success) return reply.code(400).send({ error: res.error || 'Unable to generate MeshCentral Login Token.' });
    return { success: true, tokenUser: res.tokenUser, tokenPass: res.tokenPass, combined: `${res.tokenUser}:${res.tokenPass}` };
  });

  server.post('/api/migrations/meshcentral/test-discover', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const b = (request.body || {}) as { url?: string; apiToken?: string; allowSelfSigned?: boolean };
    const saved = (db
      .prepare('SELECT meshcentral_url, meshcentral_api_token, meshcentral_allow_self_signed FROM settings WHERE id = 1')
      .get() || {}) as { meshcentral_url?: string; meshcentral_api_token?: string; meshcentral_allow_self_signed?: number };
    const rawUrl = String(b.url || saved.meshcentral_url || '').trim();
    if (!rawUrl) return reply.code(400).send({ error: 'MeshCentral URL is required.' });
    let tokenToUse = String(b.apiToken || '').trim();
    if (!tokenToUse && saved.meshcentral_api_token) {
      tokenToUse = decryptVaultSecret(String(saved.meshcentral_api_token));
    }
    const report = await meshBridge.discoverServerResources({
      url: rawUrl,
      apiToken: tokenToUse,
      allowSelfSigned: b.allowSelfSigned !== undefined ? Boolean(b.allowSelfSigned) : Boolean(saved.meshcentral_allow_self_signed)
    });
    return report;
  });

  server.post('/api/migrations/meshcentral/import', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const b = (request.body || {}) as {
      url?: string;
      apiToken?: string;
      allowSelfSigned?: boolean;
      selectedNodeIds?: string[];
      tenantId?: string;
      groupMappings?: Record<string, {
        mode?: 'create' | 'existing' | 'unassigned' | 'skip';
        tenantId?: string;
        newTenantName?: string;
        contactEmail?: string;
      }>;
    };
    const saved = (db
      .prepare('SELECT meshcentral_url, meshcentral_api_token, meshcentral_allow_self_signed FROM settings WHERE id = 1')
      .get() || {}) as { meshcentral_url?: string; meshcentral_api_token?: string; meshcentral_allow_self_signed?: number };
    const rawUrl = String(b.url || saved.meshcentral_url || '').trim();
    if (!rawUrl) return reply.code(400).send({ error: 'MeshCentral URL is required.' });
    const allowSelfSigned = b.allowSelfSigned !== undefined ? Boolean(b.allowSelfSigned) : Boolean(saved.meshcentral_allow_self_signed);
    let plainToken = String(b.apiToken || '').trim();
    const encToken = plainToken ? encryptVaultSecret(plainToken) : saved.meshcentral_api_token || '';
    if (!plainToken && saved.meshcentral_api_token) {
      plainToken = decryptVaultSecret(String(saved.meshcentral_api_token));
    }
    db.prepare(
      'UPDATE settings SET meshcentral_url = ?, meshcentral_api_token = ?, meshcentral_allow_self_signed = ? WHERE id = 1'
    ).run(rawUrl, encToken, allowSelfSigned ? 1 : 0);

    const report = await meshBridge.discoverServerResources({ url: rawUrl, apiToken: plainToken, allowSelfSigned });
    if (!report.reachable || !report.authenticated) {
      return reply.code(400).send({ error: report.error || 'Failed to connect to MeshCentral.' });
    }

    const ensureUnassignedTenant = (): string => {
      const existing = db.prepare("SELECT id FROM tenants WHERE id = 't-unassigned'").get() as { id?: string } | undefined;
      if (!existing?.id) {
        db.prepare(
          "INSERT INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state, is_system_sandbox) VALUES ('t-unassigned', 'Unassigned Endpoints', 'unassigned-endpoints', 'admin@internal', 0, 'active', 0)"
        ).run();
      }
      return 't-unassigned';
    };

    const createOrReuseTenantByName = (rawName: string, contactEmail?: string): { id: string; created: boolean } => {
      const cleanName = String(rawName || '').trim() || 'Imported MeshCentral Client';
      const existing = db
        .prepare(
          "SELECT id FROM tenants WHERE LOWER(TRIM(name)) = LOWER(TRIM(?)) AND COALESCE(is_system_sandbox, 0) = 0 AND COALESCE(lifecycle_state, 'active') != 'deleted' LIMIT 1"
        )
        .get(cleanName) as { id?: string } | undefined;
      if (existing?.id) return { id: existing.id, created: false };

      const id = `t-${crypto.randomUUID().slice(0, 8)}`;
      const rawSlug = cleanName.toLowerCase().replace(/[^a-z0-9]+/g, '-');
      let slugStart = 0;
      let slugEnd = rawSlug.length;
      while (slugStart < slugEnd && rawSlug.charCodeAt(slugStart) === 45) slugStart += 1;
      while (slugEnd > slugStart && rawSlug.charCodeAt(slugEnd - 1) === 45) slugEnd -= 1;
      const baseSlug = rawSlug.slice(slugStart, slugEnd) || 'client';
      const slugTaken = db.prepare('SELECT id FROM tenants WHERE slug = ?').get(baseSlug) as { id?: string } | undefined;
      const slug = slugTaken?.id ? `${baseSlug}-${id.slice(2, 6)}` : baseSlug;
      const email = String(contactEmail || '').trim() || `admin@${slug}.local`;
      db.prepare(
        "INSERT INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state, is_system_sandbox) VALUES (?, ?, ?, ?, 0, 'active', 0)"
      ).run(id, cleanName, slug, email);
      return { id, created: true };
    };

    const wantedIds = Array.isArray(b.selectedNodeIds) && b.selectedNodeIds.length > 0 ? new Set(b.selectedNodeIds) : null;
    const defaultTenantId =
      b.tenantId && db.prepare('SELECT id FROM tenants WHERE id = ?').get(b.tenantId)
        ? b.tenantId
        : null;

    let importedCount = 0;
    let createdTenants = 0;
    let skippedCount = 0;
    const touchedTenantIds = new Set<string>();

    for (const agent of report.agents || []) {
      if (wantedIds && !wantedIds.has(agent.nodeId)) continue;
      const gm = b.groupMappings && agent.meshId ? b.groupMappings[agent.meshId] : undefined;
      if (gm?.mode === 'skip') {
        skippedCount++;
        continue;
      }

      let targetTenantId: string;
      if (gm?.mode === 'create') {
        const res = createOrReuseTenantByName(gm.newTenantName || agent.meshName || 'Imported MeshCentral Client', gm.contactEmail);
        targetTenantId = res.id;
        if (res.created) createdTenants++;
      } else if (gm?.mode === 'existing' && gm.tenantId && db.prepare('SELECT id FROM tenants WHERE id = ?').get(gm.tenantId)) {
        targetTenantId = gm.tenantId;
      } else if (gm?.mode === 'unassigned') {
        targetTenantId = ensureUnassignedTenant();
      } else if (defaultTenantId) {
        targetTenantId = defaultTenantId;
      } else {
        targetTenantId = ensureUnassignedTenant();
      }
      touchedTenantIds.add(targetTenantId);

      const existing = db.prepare('SELECT id, tenant_id FROM devices WHERE mesh_node_id = ?').get(agent.nodeId) as
        | { id?: string; tenant_id?: string }
        | undefined;
      if (existing?.id) {
        if (gm && gm.mode !== 'unassigned' && existing.tenant_id === 't-unassigned' && targetTenantId !== 't-unassigned') {
          db.prepare('UPDATE devices SET tenant_id = ? WHERE id = ?').run(targetTenantId, existing.id);
          touchedTenantIds.add('t-unassigned');
        }
        importedCount++;
        continue;
      }

      const newId = `dev-${crypto.randomUUID().slice(0, 8)}`;
      db.prepare(`
        INSERT INTO devices (
          id, mesh_node_id, tenant_id, hostname, os_type, os_version, ip_address,
          status, lifecycle_state, companion_installed, companion_deploy_pending,
          manufacturer, model, serial_number
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 0, 0, ?, ?, ?)
      `).run(
        newId,
        agent.nodeId,
        targetTenantId,
        String(agent.hostname || agent.nodeId.slice(0, 24) || 'Unknown'),
        String(agent.osType || 'windows'),
        String(agent.osDesc || 'Unknown OS'),
        String(agent.ipAddress || '0.0.0.0'),
        agent.online ? 'online' : 'offline',
        String(agent.manufacturer || ''),
        String(agent.model || ''),
        String(agent.serialNumber || '')
      );
      importedCount++;
    }

    const updateTenantCount = db.prepare(
      "UPDATE tenants SET device_count = (SELECT COUNT(*) FROM devices WHERE tenant_id = tenants.id AND COALESCE(lifecycle_state, 'active') = 'active') WHERE id = ?"
    );
    for (const tid of touchedTenantIds) {
      updateTenantCount.run(tid);
    }

    await meshBridge.reconnectAndWait(3500);
    return {
      success: true,
      importedCount,
      createdTenants,
      skippedCount,
      totalDiscovered: (report.agents || []).length
    };
  });

  server.post('/api/migrations/meshcentral/disconnect', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const b = (request.body || {}) as { clearCredentials?: boolean };
    meshBridge.disconnect();
    if (b.clearCredentials) {
      db.prepare("UPDATE settings SET meshcentral_url = '', meshcentral_api_token = '' WHERE id = 1").run();
    }
    return { success: true, connected: false };
  });

  server.get('/api/migrations/meshcentral/queue', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    return meshBridge.listMigrationQueue();
  });

  server.delete('/api/migrations/meshcentral/queue/:deviceId', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const { deviceId } = request.params as { deviceId: string };
    const cancelled = meshBridge.cancelQueuedMigration(deviceId);
    if (!cancelled) {
      return reply.code(404).send({
        success: false,
        error: 'No active queued MeshCentral migration found for this device.'
      });
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'MeshCentral Queued Push Cancelled', ?)
    `).run(
      `aud-mqcan-${crypto.randomUUID().slice(0, 8)}`,
      getActorUsername(request),
      deviceId,
      `Cancelled queued MeshCentral native agent auto-push for device ${deviceId}.`
    );
    return { success: true, cancelled: true };
  });

  const purgeUnenrolledImportedDevice = (
    deviceId: string,
    actorUsername: string,
    auditAction: string,
    auditDetail: string
  ): { ok: true; hostname: string; tenantId: string } | { ok: false; statusCode: number; error: string } => {
    const dev = db
      .prepare(
        `SELECT id, hostname, tenant_id, mesh_node_id, COALESCE(companion_installed, 0) AS companion_installed
         FROM devices
         WHERE id = ?`
      )
      .get(deviceId) as { id: string; hostname: string; tenant_id: string; mesh_node_id?: string | null; companion_installed?: number } | undefined;
    if (!dev) {
      return { ok: false, statusCode: 404, error: 'Device not found.' };
    }
    const meshNode = String(dev.mesh_node_id || '').trim();
    const hasLegacyAgent = Boolean(meshNode && !meshNode.startsWith('native-migrated-'));
    if (!hasLegacyAgent || Number(dev.companion_installed || 0) === 1 || agentSocketHub.isConnected(deviceId)) {
      return {
        ok: false,
        statusCode: 409,
        error: 'Cannot remove an endpoint that already has a deployed or verified Vitrine agent.'
      };
    }

    db.transaction(() => {
      db.prepare('DELETE FROM mesh_migration_queue WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM remote_consent_requests WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM shadow_it_detections WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM device_banner_acks WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM alert_incidents WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM maintenance_windows WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM script_executions WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM remediation_logs WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM network_topology_links WHERE source_device_id = ? OR discovered_via_relay_id = ?').run(deviceId, deviceId);
      db.prepare('DELETE FROM session_recordings WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM device_backup_jobs WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM software_deployments WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM agent_tasks WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM chat_messages WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM custom_field_values WHERE entity_id = ?').run(deviceId);
      db.prepare('DELETE FROM patches WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM laps_vault WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM oem_warranties WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM hardware_history WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM network_history WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM software_inventory WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM device_notes WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM device_telemetry_history WHERE device_id = ?').run(deviceId);
      db.prepare('DELETE FROM itflow_asset_links WHERE device_id = ?').run(deviceId);
      db.prepare("DELETE FROM policies WHERE tier = 'device' AND target_id = ?").run(deviceId);
      db.prepare('UPDATE psa_tickets SET device_id = NULL WHERE device_id = ?').run(deviceId);
      db.prepare('UPDATE documentation_articles SET device_id = NULL WHERE device_id = ?').run(deviceId);
      db.prepare('UPDATE quicksupport_sessions SET device_id = NULL WHERE device_id = ?').run(deviceId);
      db.prepare('UPDATE installer_audit_log SET redeemed_device_id = NULL WHERE redeemed_device_id = ?').run(deviceId);
      db.prepare('UPDATE virtualization_hosts SET linked_device_id = NULL WHERE linked_device_id = ?').run(deviceId);
      db.prepare('DELETE FROM devices WHERE id = ?').run(deviceId);
      db.prepare(
        "UPDATE tenants SET device_count = (SELECT COUNT(*) FROM devices WHERE tenant_id = tenants.id AND COALESCE(lifecycle_state, 'active') = 'active') WHERE id = ?"
      ).run(dev.tenant_id);
      db.prepare(
        `INSERT INTO audit_logs (id, username, device_id, action, details)
         VALUES (?, ?, ?, ?, ?)`
      ).run(`aud-migdel-${crypto.randomUUID().slice(0, 8)}`, actorUsername, deviceId, auditAction, auditDetail);
    })();

    if (!meshBridge.hasPendingMigrationQueue()) {
      meshBridge.stopMigrationQueueMonitor();
    }
    return { ok: true, hostname: dev.hostname, tenantId: dev.tenant_id };
  };

  server.delete('/api/migrations/meshcentral/imported/:deviceId', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const { deviceId } = request.params as { deviceId: string };
    const actor = getActorUsername(request);
    const res = purgeUnenrolledImportedDevice(
      deviceId,
      actor,
      'Imported MeshCentral Endpoint Removed',
      `Removed imported MeshCentral endpoint ${deviceId} (and cancelled any pending deployment).`
    );
    if (!res.ok) {
      return reply.code(res.statusCode).send({ success: false, error: res.error });
    }
    return { success: true, removed: true, deviceId, hostname: res.hostname };
  });

  const loadMeshCredsForAction = (body: { url?: string; apiToken?: string; allowSelfSigned?: boolean }) => {
    const saved = (db
      .prepare('SELECT meshcentral_url, meshcentral_api_token, meshcentral_allow_self_signed FROM settings WHERE id = 1')
      .get() || {}) as { meshcentral_url?: string; meshcentral_api_token?: string; meshcentral_allow_self_signed?: number };
    const rawUrl = String(body.url || saved.meshcentral_url || '').trim();
    let plainToken = String(body.apiToken || '').trim();
    if (!plainToken && saved.meshcentral_api_token) {
      plainToken = decryptVaultSecret(String(saved.meshcentral_api_token));
    }
    const allowSelfSigned =
      body.allowSelfSigned !== undefined ? Boolean(body.allowSelfSigned) : Boolean(saved.meshcentral_allow_self_signed);
    return { rawUrl, plainToken, allowSelfSigned };
  };

  server.post('/api/migrations/meshcentral/refresh-status', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const b = (request.body || {}) as { url?: string; apiToken?: string; allowSelfSigned?: boolean };
    const { rawUrl, plainToken, allowSelfSigned } = loadMeshCredsForAction(b);
    if (!rawUrl) {
      return reply.code(400).send({ success: false, error: 'MeshCentral URL is required.' });
    }
    const report = await meshBridge.discoverServerResources({ url: rawUrl, apiToken: plainToken, allowSelfSigned });
    if (!report.reachable || !report.authenticated) {
      return reply.code(400).send({ success: false, error: report.error || 'Unable to reach MeshCentral.' });
    }

    const agents = report.agents || [];
    const syncRes = meshBridge.syncDiscoveredOnlineStates(agents);
    const liveNodeIds = new Set(agents.map((a) => String(a.nodeId || '').trim()).filter(Boolean));
    const importedRows = db
      .prepare(
        `SELECT id, mesh_node_id
         FROM devices
         WHERE COALESCE(lifecycle_state, 'active') = 'active'
           AND mesh_node_id IS NOT NULL AND TRIM(mesh_node_id) != ''
           AND mesh_node_id NOT LIKE 'native-migrated-%'
           AND COALESCE(companion_installed, 0) = 0`
      )
      .all() as Array<{ id: string; mesh_node_id: string }>;
    const staleCount = importedRows.filter((r) => !liveNodeIds.has(String(r.mesh_node_id || '').trim())).length;

    let triggeredQueueCount = 0;
    if (meshBridge.hasPendingMigrationQueue()) {
      if (!meshBridge.getStatus().connected) {
        await meshBridge.reconnectAndWait(3500);
      }
      triggeredQueueCount = await meshBridge.processQueuedMigrations();
    }

    return {
      success: true,
      totalDiscovered: agents.length,
      onlineCount: syncRes.onlineCount,
      offlineCount: syncRes.offlineCount,
      updatedCount: syncRes.updatedCount,
      staleCount,
      triggeredQueueCount
    };
  });

  server.post('/api/migrations/meshcentral/resync', async (request: any, reply: any) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    const b = (request.body || {}) as { url?: string; apiToken?: string; allowSelfSigned?: boolean };
    const { rawUrl, plainToken, allowSelfSigned } = loadMeshCredsForAction(b);
    if (!rawUrl) {
      return reply.code(400).send({ success: false, error: 'MeshCentral URL is required.' });
    }
    const report = await meshBridge.discoverServerResources({ url: rawUrl, apiToken: plainToken, allowSelfSigned });
    if (!report.reachable || !report.authenticated) {
      return reply.code(400).send({ success: false, error: report.error || 'Unable to reach MeshCentral to resync.' });
    }

    const agents = report.agents || [];
    const syncRes = meshBridge.syncDiscoveredOnlineStates(agents);
    const liveNodeIds = new Set(agents.map((a) => String(a.nodeId || '').trim()).filter(Boolean));
    const importedRows = db
      .prepare(
        `SELECT id, hostname, mesh_node_id, tenant_id
         FROM devices
         WHERE COALESCE(lifecycle_state, 'active') = 'active'
           AND mesh_node_id IS NOT NULL AND TRIM(mesh_node_id) != ''
           AND mesh_node_id NOT LIKE 'native-migrated-%'
           AND COALESCE(companion_installed, 0) = 0`
      )
      .all() as Array<{ id: string; hostname: string; mesh_node_id: string; tenant_id: string }>;

    const actor = getActorUsername(request);
    const removedDeviceIds: string[] = [];
    const removedHostnames: string[] = [];
    for (const row of importedRows) {
      const nid = String(row.mesh_node_id || '').trim();
      if (liveNodeIds.has(nid)) continue;
      if (agentSocketHub.isConnected(row.id)) continue;
      const purged = purgeUnenrolledImportedDevice(
        row.id,
        actor,
        'Stale MeshCentral Endpoint Pruned on Resync',
        `Removed stale imported endpoint ${row.hostname} (${nid}) because it no longer exists in MeshCentral.`
      );
      if (purged.ok) {
        removedDeviceIds.push(row.id);
        removedHostnames.push(row.hostname || row.id);
      }
    }

    return {
      success: true,
      removedCount: removedDeviceIds.length,
      removedDeviceIds,
      removedHostnames,
      onlineCount: syncRes.onlineCount,
      offlineCount: syncRes.offlineCount,
      totalDiscovered: agents.length
    };
  });

  // ============================================================================
  // JIT Eligible Non-Admin Users & CIS Benchmark Clear
  // ============================================================================
  server.get('/api/devices/:id/jit/eligible-users', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    const res = await listEligibleJitUsers(id);
    return {
      success: !res.error,
      users: res.users,
      ...(res.error ? { error: res.error } : {})
    };
  });

  server.delete('/api/devices/:id/cis', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    try {
      return clearDeviceCisResults(id, getActorUsername(request));
    } catch (err: any) {
      return reply.code(400).send({ success: false, error: err?.message || 'Failed to clear CIS benchmark results.' });
    }
  });

  // ============================================================================
  // Milestone 9: Opt-In Intel AMT / vPro Out-of-Band Endpoints (Module-Gated)
  // ============================================================================
  server.get('/api/amt/status', async (request: any, reply: any) => {
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Technician role or higher required' });
    }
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
    if (!isSuperAdminRole(request.auth?.user?.role) || request.auth?.isApiKey || request.auth?.user?.is_api_key) {
      return reply.code(403).send({ error: 'Super Admin role required' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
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
    if (!requireStepUpMfaIfEnforced(request, reply, dev.id)) {
      return reply;
    }

    const s = (db.prepare('SELECT amt_randomize_mebx_passwords, amt_mps_fqdn, amt_mps_port FROM settings WHERE id = 1').get() || {}) as any;
    if (Number(s.amt_randomize_mebx_passwords || 0) !== 1) {
      return reply.code(400).send({ error: 'Enable per-device randomized Intel vPro passwords in Settings first.' });
    }

    const body = (request.body || {}) as { force?: boolean };
    if ((Boolean(dev.amt_provisioned) || Boolean(dev.amt_mebx_password_encrypted)) && !body.force) {
      return reply.code(409).send({
        success: false,
        alreadyProvisioned: Boolean(dev.amt_provisioned),
        hasMebxPassword: Boolean(dev.amt_mebx_password_encrypted),
        error: 'Device already has an Intel vPro MEBx password or active AMT provisioning. Pass force: true to overwrite.'
      });
    }

    const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
    const probeCmd = isWin
      ? "$amt = Get-PnpDevice -Class System -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'Management Engine|AMT|SOL|HECI' } | Select-Object -First 1 FriendlyName, Status; if ($amt -and $amt.Status -eq 'OK') { Write-Output ('AMT_HW_OK:' + $amt.FriendlyName); exit 0 } else { Write-Error 'Intel Management Engine interface not active'; exit 2 }"
      : "if [ -e /dev/mei0 ]; then echo 'AMT_HW_OK:/dev/mei0'; exit 0; else echo 'Intel MEI interface (/dev/mei0) not found' >&2; exit 2; fi";
    const execRes = await executeOnDevice(dev.id, probeCmd, {
      shell: isWin ? 'powershell' : 'bash',
      timeoutMs: 15_000
    });
    const hwVerified = Boolean(execRes.live && execRes.exitCode === 0 && execRes.output.includes('AMT_HW_OK:'));
    if (!hwVerified) {
      return reply.code(409).send({
        success: false,
        hardwareDetected: false,
        provisioned: Boolean(dev.amt_provisioned),
        hasMebxPassword: Boolean(dev.amt_mebx_password_encrypted),
        error: 'Endpoint offline or Intel Management Engine interface not detected; existing MEBx password and provisioning state preserved.',
        output: execRes.output || 'Endpoint offline or Intel vPro interface not detected.'
      });
    }

    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const syms = '!@#$%^&*';
    const pick = (pool: string) => pool[crypto.randomInt(0, pool.length)];
    const all = upper + lower + digits + syms;
    const pwChars = [pick(upper), pick(lower), pick(digits), pick(syms), ...Array.from({ length: 14 }, () => pick(all))];
    for (let i = pwChars.length - 1; i > 0; i--) {
      const j = crypto.randomInt(0, i + 1);
      [pwChars[i], pwChars[j]] = [pwChars[j], pwChars[i]];
    }
    const rawPw = pwChars.join('');

    const encPw = encryptVaultSecret(rawPw);
    db.prepare('UPDATE devices SET amt_mebx_password_encrypted = ?, amt_supported = 1, amt_provisioned = 0 WHERE id = ?').run(
      encPw,
      dev.id
    );

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Intel vPro Hardware Password Vaulted', ?)
    `).run(
      `aud-${crypto.randomUUID()}`,
      getActorUsername(request),
      dev.id,
      `Vaulted randomized Intel vPro MEBx password for ${dev.hostname} (status=vaulted_pending_mebx_sync, hardwareDetected=true)`
    );
    return {
      success: true,
      status: 'vaulted_pending_mebx_sync',
      hasMebxPassword: true,
      provisioned: false,
      vaultedOnly: true,
      hardwareDetected: true,
      output: execRes.output
    };
  });

  server.post('/api/devices/:id/amt/reveal-mebx', async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const dev = authorizeDeviceRequest(request, reply, id);
    if (!dev) return reply;
    if (!hasUserPermission(request.auth?.user, 'laps:reveal') && !isSuperAdminRole(request.auth?.user?.role)) {
      return reply.code(403).send({ error: 'Insufficient permission to reveal Intel vPro passwords' });
    }
    if (!enforceDeviceMfa(request, reply, dev.id)) return reply;
    const body = (request.body || {}) as { approvalRequestId?: string; soloSuperAdminBreakGlass?: boolean };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'laps_reveal_export',
      actorUser: request.auth?.user,
      targetSummary: `Reveal Intel vPro MEBx password for ${dev.hostname}`,
      payloadForHash: { kind: 'reveal_amt_mebx', deviceId: dev.id },
      tenantId: dev.tenant_id || null,
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });
    if (!approvalRes.approved) {
      if (approvalRes.approvalRequired) {
        return reply.code(202).send({
          success: false,
          approvalRequired: true,
          approvalRequest: approvalRes.approvalRequest ?? approvalRes.request,
          message: approvalRes.message
        });
      }
      return reply.code(approvalRes.statusCode || approvalRes.status || approvalRes.errorStatus || 403).send({
        error: approvalRes.error || approvalRes.errorMessage || approvalRes.message || 'Dual-Control approval required.'
      });
    }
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
    const actorKey = buildConsentActorKey({ userId: user?.id, username: requestedBy });
    const evaluation = resolveDeviceRemoteConsentPolicy(dev.id, mode);
    if (evaluation.required) {
      const grace = hasActiveConsentReconnectGrace({ deviceId: dev.id, mode, actorKey });
      if (grace.valid) {
        return {
          success: true,
          required: false,
          approved: true,
          requestId: null,
          status: 'auto_skipped',
          skippedReason: 'reconnect_grace',
          reconnectGraceRemainingSec: grace.remainingSec,
          timeoutSec: evaluation.timeoutSec,
          timeoutAction: evaluation.timeoutAction,
          skipWhenLocked: evaluation.skipWhenLocked,
          skipRoles: evaluation.skipRoles,
          liveDispatched: false
        };
      }
    }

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
    const rate = checkRateLimit(`agent-consent-resp:${request.ip}`, 60, 60_000);
    if (!rate.allowed) {
      return reply.code(429).send({ error: 'Too many consent response requests', retryAfterSec: rate.retryAfterSec });
    }
    const b = (request.body || {}) as {
      deviceId?: string;
      requestId?: string;
      decision?: string;
      autoReason?: string | null;
    };
    const agentAuth = authenticateAgentRequest(request, { deviceIdHint: b.deviceId, allowTombstone: false });
    const dev = agentAuth.valid ? agentAuth.device : null;
    if (!dev) {
      return reply.code(401).send({ error: 'Unauthorized agent token' });
    }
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
    const b = (request.body || {}) as { action?: string };
    const validActions = new Set<AmtPowerAction>(['power_on', 'hard_off', 'graceful_off', 'hard_reset', 'power_cycle', 'boot_bios', 'boot_sol']);
    const rawAction = String(b.action || '').trim() as AmtPowerAction;
    if (!validActions.has(rawAction)) {
      return reply.code(400).send({
        error: `Invalid Intel AMT power action '${b.action ?? ''}'. Allowed actions: ${Array.from(validActions).join(', ')}.`
      });
    }
    const action = rawAction;

    const res = await dispatchAmtPowerAction(dev.id, action);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Intel AMT OOB Power Command', ?)
    `).run(`aud-${crypto.randomUUID()}`, getActorUsername(request), dev.id, `${action} on ${dev.hostname}: ${res.detail}`);
    return res;
  });

  // ============================================================================
  // Unified Fleet Task & Activity Log
  // ============================================================================
  server.get('/api/tasks/activity', async (request: any) => {
    const user = request.auth?.user;
    const isSuper = isSuperAdminRole(user?.role);
    const q = (request.query || {}) as {
      id?: string;
      category?: string;
      status?: string;
      tenantId?: string;
      deviceId?: string;
      search?: string;
      limit?: string;
    };

    type CategoryKey = 'scripts' | 'updates' | 'patches' | 'backups' | 'compliance' | 'remote';
    type StatusKey = 'scheduled' | 'pending' | 'running' | 'completed' | 'failed';
    type ActivitySource =
      | 'agent_task'
      | 'script_execution'
      | 'backup_job'
      | 'cis_scan'
      | 'system_update'
      | 'software_deployment'
      | 'remediation'
      | 'patch'
      | 'device_condition'
      | 'scheduled_automation';
    type ActivityKind =
      | 'agent_update'
      | 'server_update'
      | 'pending_reboot'
      | 'os_patch'
      | 'software_deploy'
      | 'script'
      | 'scheduled_script'
      | 'remediation'
      | 'backup'
      | 'compliance'
      | 'elevation'
      | 'wol'
      | 'notice'
      | 'offboard'
      | 'remote_task';
    type ActivitySeverity = 'critical' | 'high' | 'warning' | 'info' | 'success';

    const emptySummary = {
      total: 0,
      scheduled: 0,
      pending: 0,
      running: 0,
      completed: 0,
      failed: 0,
      byCategory: { scripts: 0, updates: 0, patches: 0, backups: 0, compliance: 0, remote: 0 }
    };

    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return { items: [], summary: emptySummary };
    }
    const requestedTenantFilter = q.tenantId && q.tenantId !== 'all' ? String(q.tenantId).trim() : null;
    if (requestedTenantFilter && !canUserAccessTenant(user, requestedTenantFilter)) {
      return { items: [], summary: emptySummary };
    }

    const pushTenantSql = (colExpr: string, where: string[], params: any[]) => {
      if (allowedTenants !== null) {
        where.push(`${colExpr} IN (${allowedTenants.map(() => '?').join(',')})`);
        params.push(...allowedTenants);
      }
      if (requestedTenantFilter) {
        where.push(`${colExpr} = ?`);
        params.push(requestedTenantFilter);
      }
    };

    const requestedId = String(q.id || '').trim();
    const requestedCategory = String(q.category || 'all').toLowerCase();
    const requestedStatus = String(q.status || 'all').toLowerCase();
    const requestedDeviceId = String(q.deviceId || '').trim();
    const search = String(q.search || '').trim().toLowerCase();
    const limit = Math.max(1, Math.min(500, Number(q.limit) || 150));

    const SOURCE_LABELS: Record<ActivitySource, string> = {
      agent_task: 'Agent Task Queue',
      script_execution: 'Script Execution',
      software_deployment: 'Software Deployment',
      remediation: 'Self-Healing Watchdog',
      backup_job: 'Backup Job',
      cis_scan: 'CIS Compliance Scan',
      device_condition: 'Endpoint Condition',
      patch: 'OS Patch Management',
      system_update: 'Server / System Update',
      scheduled_automation: 'Scheduled Automation'
    };

    const parseTimestampMs = (raw: string | null | undefined): number | null => {
      if (!raw) return null;
      const trimmed = String(raw).trim();
      if (!trimmed) return null;
      // Treat bare SQLite "YYYY-MM-DD HH:MM:SS" timestamps as UTC
      const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)
        ? `${trimmed.replace(' ', 'T')}Z`
        : trimmed;
      const ms = Date.parse(normalized);
      return Number.isFinite(ms) ? ms : null;
    };

    const computeDurationMs = (startRaw: string | null | undefined, endRaw: string | null | undefined): number | null => {
      const s = parseTimestampMs(startRaw);
      const e = parseTimestampMs(endRaw);
      if (s === null || e === null || e < s) return null;
      return Math.round(e - s);
    };

    interface ActivityRow {
      id: string;
      source: ActivitySource;
      sourceLabel: string;
      category: CategoryKey;
      kind: ActivityKind;
      severity: ActivitySeverity;
      action: string;
      status: StatusKey;
      rawStatus: string;
      taskType: string | null;
      schedule: string | null;
      deviceId: string | null;
      hostname: string | null;
      tenantId: string | null;
      tenantName: string | null;
      triggeredBy: string | null;
      createdAt: string;
      startedAt: string | null;
      completedAt: string | null;
      durationMs: number | null;
      output: string;
      exitCode: number | null;
    }

    const normalizeStatus = (raw: string): StatusKey => {
      const s = String(raw || '').trim().toLowerCase();
      if (s === 'queued' || s === 'pending' || s === 'scheduled') return 'pending';
      if (s === 'running' || s === 'dispatched' || s === 'in_progress' || s === 'executing' || s === 'installing') {
        return 'running';
      }
      if (s === 'failed' || s === 'error' || s === 'timed_out' || s === 'timeout' || s === 'cancelled' || s === 'canceled') {
        return 'failed';
      }
      return 'completed';
    };

    const parseSafePayloadFields = (rawJson: unknown): Record<string, string> => {
      const out: Record<string, string> = {};
      if (!rawJson || typeof rawJson !== 'string') return out;
      try {
        const parsed = JSON.parse(rawJson);
        if (!parsed || typeof parsed !== 'object') return out;
        for (const key of ['targetVersion', 'channel', 'commit', 'releaseTag', 'name', 'scriptName', 'packageName', 'title'] as const) {
          const val = (parsed as Record<string, unknown>)[key];
          if (typeof val === 'string' && val.trim()) {
            out[key] = val.trim().slice(0, 120);
          }
        }
      } catch {
        // Ignore malformed JSON payloads
      }
      return out;
    };

    const describeAgentTask = (
      taskType: string,
      payloadJson: unknown,
      status: StatusKey
    ): { category: CategoryKey; kind: ActivityKind; action: string; severity: ActivitySeverity } => {
      const t = String(taskType || '').trim().toLowerCase();
      const safe = parseSafePayloadFields(payloadJson);
      let category: CategoryKey = 'remote';
      let kind: ActivityKind = 'remote_task';
      let action = String(taskType || 'agent_task').replace(/_/g, ' ');

      if (t === 'self_update' || t === 'agent_update' || t.includes('ota')) {
        category = 'updates';
        kind = 'agent_update';
        const isAlphaOta = safe.channel === 'alpha' || safe.releaseTag === 'alpha-agents';
        if (safe.targetVersion && isAlphaOta) {
          const cleanBase = safe.targetVersion.replace(/^v/i, '');
          const m = cleanBase.match(/^(\d+)\.(\d+)\.(\d+)/);
          const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : cleanBase;
          const sha7 = safe.commit && /^[0-9a-f]{7,}$/i.test(safe.commit) ? safe.commit.slice(0, 7).toLowerCase() : '';
          action = `Agent Update → v${nextVer}-alpha${sha7 ? `.${sha7}` : ''}`;
        } else {
          action = safe.targetVersion ? `Agent Update → v${safe.targetVersion}` : 'Agent Update';
        }
      } else if (t === 'script' || t === 'run_script' || t === 'script_exec' || t === 'scheduled_script' || t.includes('script')) {
        category = 'scripts';
        kind = t === 'scheduled_script' ? 'scheduled_script' : 'script';
        const nm = safe.scriptName || safe.name;
        action = nm ? `Script: ${nm}` : 'Run Script';
      } else if (t.startsWith('software_') || t.startsWith('winget_') || t.startsWith('choco_')) {
        category = 'patches';
        kind = 'software_deploy';
        const nm = safe.packageName || safe.name;
        action = nm ? `Software: ${nm}` : action;
      } else if (t === 'patch_scan') {
        category = 'patches';
        kind = 'os_patch';
        action = 'OS Patch Scan';
      } else if (t === 'third_party_patch') {
        category = 'patches';
        kind = 'software_deploy';
        action = '3rd-Party Auto-Patch';
      } else if (t === 'shadow_it_scan') {
        category = 'compliance';
        kind = 'compliance';
        action = 'Shadow IT & Rogue Tool Scan';
      } else if (t.includes('patch')) {
        category = 'patches';
        kind = 'os_patch';
        action = safe.title || safe.name || action;
      } else if (t.startsWith('backup_') || t.startsWith('restic_')) {
        category = 'backups';
        kind = 'backup';
        action = safe.name ? `Backup: ${safe.name}` : action;
      } else if (t.startsWith('cis_') || t.startsWith('compliance_')) {
        category = 'compliance';
        kind = 'compliance';
        action = safe.name ? `Compliance: ${safe.name}` : action;
      } else if (t === 'elevate_session') {
        category = 'remote';
        kind = 'elevation';
        action = 'Agent Session Elevation';
      } else if (t === 'jit_elevate') {
        category = 'remote';
        kind = 'elevation';
        action = 'JIT Admin Elevation';
      } else if (t === 'jit_revoke') {
        category = 'remote';
        kind = 'elevation';
        action = 'JIT Admin Revocation';
      } else if (t === 'enable_wol') {
        category = 'remote';
        kind = 'wol';
        action = 'Enable Wake-on-LAN';
      } else if (t === 'wol_relay') {
        category = 'remote';
        kind = 'wol';
        action = 'Wake-on-LAN Relay';
      } else if (t === 'tray_notify' || t === 'banner' || t === 'reboot_banner' || t === 'notice') {
        category = 'remote';
        kind = 'notice';
        action = safe.title ? `Desktop Notice: ${safe.title}` : 'Desktop Notice';
      } else if (t === 'self_uninstall') {
        category = 'remote';
        kind = 'offboard';
        action = 'Agent Offboarding / Uninstall';
      }

      let severity: ActivitySeverity = 'info';
      if (status === 'failed') severity = 'critical';
      else if (status === 'completed') severity = 'success';
      else if (status === 'pending' && (kind === 'agent_update' || kind === 'offboard')) severity = 'warning';

      return { category, kind, action, severity };
    };

    const mapPatchSeverity = (rawSev: string, status: StatusKey): ActivitySeverity => {
      if (status === 'completed') return 'success';
      const s = String(rawSev || '').trim().toLowerCase();
      if (s === 'critical') return 'critical';
      if (s === 'important' || s === 'high') return 'high';
      if (s === 'moderate' || s === 'medium') return 'warning';
      return status === 'failed' ? 'high' : 'info';
    };

    const items: ActivityRow[] = [];

    // 1. agent_tasks
    {
      const params: any[] = [];
      const where: string[] = [];
      pushTenantSql('d.tenant_id', where, params);
      if (requestedDeviceId) {
        where.push('t.device_id = ?');
        params.push(requestedDeviceId);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db
        .prepare(
          `SELECT t.id, t.device_id, t.task_type, t.payload_json, t.created_by, t.status, t.exit_code, t.stdout, t.stderr, t.created_at, t.dispatched_at, t.completed_at,
                  d.hostname, d.tenant_id, tn.name AS tenant_name
           FROM agent_tasks t
           LEFT JOIN devices d ON d.id = t.device_id
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           ${whereSql}
           ORDER BY t.created_at DESC
           LIMIT 250`
        )
        .all(...params) as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        const desc = describeAgentTask(r.task_type, r.payload_json, status);
        const combinedOut = [r.stdout, r.stderr].filter((v) => String(v || '').trim()).join('\n').slice(0, 24000);
        const startedAt = r.dispatched_at ? String(r.dispatched_at) : null;
        const completedAt = r.completed_at ? String(r.completed_at) : null;
        items.push({
          id: `at-${r.id}`,
          source: 'agent_task',
          sourceLabel: SOURCE_LABELS.agent_task,
          category: desc.category,
          kind: desc.kind,
          severity: desc.severity,
          action: desc.action,
          status,
          rawStatus: String(r.status || 'queued'),
          taskType: r.task_type ? String(r.task_type) : null,
          schedule: null,
          deviceId: r.device_id || null,
          hostname: r.hostname || r.device_id || null,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: r.created_by ? String(r.created_by) : 'System / Agent Queue',
          createdAt: String(r.created_at || ''),
          startedAt,
          completedAt,
          durationMs: computeDurationMs(startedAt || r.created_at, completedAt),
          output: combinedOut,
          exitCode: r.exit_code !== null && r.exit_code !== undefined ? Number(r.exit_code) : null
        });
      }
    }

    // 2. script_executions
    {
      const params: any[] = [];
      const where: string[] = [];
      pushTenantSql('d.tenant_id', where, params);
      if (requestedDeviceId) {
        where.push('se.device_id = ?');
        params.push(requestedDeviceId);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db
        .prepare(
          `SELECT se.id, se.script_name, se.device_id, se.hostname, se.status, se.exit_code, se.output, se.triggered_by, se.executed_at,
                  d.tenant_id, tn.name AS tenant_name
           FROM script_executions se
           LEFT JOIN devices d ON d.id = se.device_id
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           ${whereSql}
           ORDER BY se.executed_at DESC
           LIMIT 200`
        )
        .all(...params) as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        items.push({
          id: `se-${r.id}`,
          source: 'script_execution',
          sourceLabel: SOURCE_LABELS.script_execution,
          category: 'scripts',
          kind: 'script',
          severity: status === 'failed' ? 'critical' : status === 'completed' ? 'success' : 'info',
          action: `Script: ${String(r.script_name || 'Unnamed Script')}`,
          status,
          rawStatus: String(r.status || 'Completed'),
          taskType: 'script',
          schedule: null,
          deviceId: r.device_id || null,
          hostname: r.hostname || r.device_id || null,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: r.triggered_by ? String(r.triggered_by) : null,
          createdAt: String(r.executed_at || ''),
          startedAt: String(r.executed_at || ''),
          completedAt: String(r.executed_at || ''),
          durationMs: null,
          output: String(r.output || '').slice(0, 24000),
          exitCode: r.exit_code !== null && r.exit_code !== undefined ? Number(r.exit_code) : null
        });
      }
    }

    // 3. software_deployments
    {
      const params: any[] = [];
      const where: string[] = [];
      pushTenantSql('d.tenant_id', where, params);
      if (requestedDeviceId) {
        where.push('sd.device_id = ?');
        params.push(requestedDeviceId);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db
        .prepare(
          `SELECT sd.id, sd.package_name, sd.device_id, sd.hostname, sd.action, sd.status, sd.output, sd.triggered_by, sd.created_at, sd.completed_at,
                  d.tenant_id, tn.name AS tenant_name
           FROM software_deployments sd
           LEFT JOIN devices d ON d.id = sd.device_id
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           ${whereSql}
           ORDER BY sd.created_at DESC
           LIMIT 100`
        )
        .all(...params) as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        const rawVerb = String(r.action || 'install').trim();
        const verb = rawVerb ? rawVerb.charAt(0).toUpperCase() + rawVerb.slice(1).toLowerCase() : 'Install';
        const completedAt = r.completed_at ? String(r.completed_at) : null;
        items.push({
          id: `sd-${r.id}`,
          source: 'software_deployment',
          sourceLabel: SOURCE_LABELS.software_deployment,
          category: 'patches',
          kind: 'software_deploy',
          severity: status === 'failed' ? 'critical' : status === 'completed' ? 'success' : 'info',
          action: `${verb} Software: ${String(r.package_name || 'Package')}`,
          status,
          rawStatus: String(r.status || 'queued'),
          taskType: rawVerb.toLowerCase(),
          schedule: null,
          deviceId: r.device_id || null,
          hostname: r.hostname || r.device_id || null,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: r.triggered_by ? String(r.triggered_by) : null,
          createdAt: String(r.created_at || ''),
          startedAt: String(r.created_at || ''),
          completedAt,
          durationMs: computeDurationMs(r.created_at, completedAt),
          output: String(r.output || '').slice(0, 24000),
          exitCode: null
        });
      }
    }

    // 4. remediation_logs
    {
      const params: any[] = [];
      const where: string[] = [];
      pushTenantSql('d.tenant_id', where, params);
      if (requestedDeviceId) {
        where.push('rl.device_id = ?');
        params.push(requestedDeviceId);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db
        .prepare(
          `SELECT rl.id, rl.monitor_name, rl.device_id, rl.hostname, rl.status, rl.output, rl.executed_at,
                  d.tenant_id, tn.name AS tenant_name
           FROM remediation_logs rl
           LEFT JOIN devices d ON d.id = rl.device_id
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           ${whereSql}
           ORDER BY rl.executed_at DESC
           LIMIT 100`
        )
        .all(...params) as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        items.push({
          id: `rem-${r.id}`,
          source: 'remediation',
          sourceLabel: SOURCE_LABELS.remediation,
          category: 'scripts',
          kind: 'remediation',
          severity: status === 'failed' ? 'high' : status === 'completed' ? 'success' : 'info',
          action: `Self-Healing: ${String(r.monitor_name || 'Monitor')}`,
          status,
          rawStatus: String(r.status || 'Success'),
          taskType: 'remediation',
          schedule: null,
          deviceId: r.device_id || null,
          hostname: r.hostname || r.device_id || null,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: 'Self-Healing Watchdog',
          createdAt: String(r.executed_at || ''),
          startedAt: String(r.executed_at || ''),
          completedAt: String(r.executed_at || ''),
          durationMs: null,
          output: String(r.output || '').slice(0, 24000),
          exitCode: null
        });
      }
    }

    // 5. device_backup_jobs
    {
      const params: any[] = [];
      const where: string[] = [];
      pushTenantSql('d.tenant_id', where, params);
      if (requestedDeviceId) {
        where.push('bj.device_id = ?');
        params.push(requestedDeviceId);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db
        .prepare(
          `SELECT bj.id, bj.device_id, bj.engine, bj.status, bj.details, bj.size_gb, bj.duration_sec, bj.executed_at,
                  d.hostname, d.tenant_id, tn.name AS tenant_name
           FROM device_backup_jobs bj
           LEFT JOIN devices d ON d.id = bj.device_id
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           ${whereSql}
           ORDER BY bj.executed_at DESC
           LIMIT 100`
        )
        .all(...params) as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        const durSec = Number(r.duration_sec || 0);
        items.push({
          id: `bj-${r.id}`,
          source: 'backup_job',
          sourceLabel: SOURCE_LABELS.backup_job,
          category: 'backups',
          kind: 'backup',
          severity: status === 'failed' ? 'high' : status === 'completed' ? 'success' : 'info',
          action: `Backup (${String(r.engine || 'restic')})`,
          status,
          rawStatus: String(r.status || 'Completed'),
          taskType: String(r.engine || 'backup'),
          schedule: null,
          deviceId: r.device_id || null,
          hostname: r.hostname || r.device_id || null,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: 'Backup Scheduler',
          createdAt: String(r.executed_at || ''),
          startedAt: String(r.executed_at || ''),
          completedAt: String(r.executed_at || ''),
          durationMs: durSec > 0 ? Math.round(durSec * 1000) : null,
          output: String(r.details || `${Number(r.size_gb || 0).toFixed(2)} GB in ${durSec}s`).slice(0, 24000),
          exitCode: null
        });
      }
    }

    // 6. cis_scan_runs
    {
      const params: any[] = [];
      const where: string[] = [];
      pushTenantSql('c.tenant_id', where, params);
      if (requestedDeviceId) {
        where.push('c.device_id = ?');
        params.push(requestedDeviceId);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db
        .prepare(
          `SELECT c.id, c.device_id, c.tenant_id, c.benchmark_id, c.status, c.score_pct, c.passed_checks, c.failed_checks, c.total_checks, c.triggered_by, c.started_at, c.completed_at, c.error_message,
                  d.hostname, tn.name AS tenant_name
           FROM cis_scan_runs c
           LEFT JOIN devices d ON d.id = c.device_id
           LEFT JOIN tenants tn ON tn.id = c.tenant_id
           ${whereSql}
           ORDER BY c.started_at DESC
           LIMIT 100`
        )
        .all(...params) as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        const hasScore = r.score_pct !== null && r.score_pct !== undefined;
        const score = hasScore ? Number(r.score_pct) : null;
        let severity: ActivitySeverity = 'info';
        if (status === 'failed' || (score !== null && score < 50)) severity = 'high';
        else if (score !== null && score < 80) severity = 'warning';
        else if (status === 'completed') severity = 'success';
        const completedAt = r.completed_at ? String(r.completed_at) : null;
        const outParts = [
          hasScore
            ? `Score: ${Number(r.score_pct).toFixed(1)}% (${r.passed_checks}/${r.total_checks} passed, ${r.failed_checks} failed)`
            : `Status: ${String(r.status || 'queued')}`
        ];
        if (r.error_message) outParts.push(String(r.error_message));
        items.push({
          id: `cis-${r.id}`,
          source: 'cis_scan',
          sourceLabel: SOURCE_LABELS.cis_scan,
          category: 'compliance',
          kind: 'compliance',
          severity,
          action: `CIS Scan (${String(r.benchmark_id || 'benchmark')})`,
          status,
          rawStatus: String(r.status || 'queued'),
          taskType: String(r.benchmark_id || 'cis_scan'),
          schedule: null,
          deviceId: r.device_id || null,
          hostname: r.hostname || r.device_id || null,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: r.triggered_by ? String(r.triggered_by) : null,
          createdAt: String(r.started_at || ''),
          startedAt: String(r.started_at || ''),
          completedAt,
          durationMs: computeDurationMs(r.started_at, completedAt),
          output: outParts.join('\n').slice(0, 24000),
          exitCode: null
        });
      }
    }

    // 7. Pending System Reboots (device condition)
    {
      const params: any[] = [];
      const where: string[] = ['COALESCE(d.pending_reboot, 0) = 1'];
      pushTenantSql('d.tenant_id', where, params);
      if (requestedDeviceId) {
        where.push('d.id = ?');
        params.push(requestedDeviceId);
      }
      const rows = db
        .prepare(
          `SELECT d.id, d.hostname, d.tenant_id, d.pending_reboot_since, d.pending_reboot_reasons_json, d.last_seen, d.enrolled_at,
                  tn.name AS tenant_name
           FROM devices d
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           WHERE ${where.join(' AND ')}
           LIMIT 100`
        )
        .all(...params) as any[];
      for (const r of rows) {
        let reasons: string[] = [];
        try {
          const parsed = JSON.parse(String(r.pending_reboot_reasons_json || '[]'));
          if (Array.isArray(parsed)) {
            reasons = parsed.map((v) => String(v || '').trim()).filter(Boolean).slice(0, 8);
          }
        } catch {}
        items.push({
          id: `cond-reboot-${r.id}`,
          source: 'device_condition',
          sourceLabel: SOURCE_LABELS.device_condition,
          category: 'updates',
          kind: 'pending_reboot',
          severity: 'warning',
          action: 'Pending System Reboot',
          status: 'pending',
          rawStatus: 'pending_reboot',
          taskType: 'pending_reboot',
          schedule: null,
          deviceId: r.id,
          hostname: r.hostname || r.id,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: 'OS Watchdog',
          createdAt: String(r.pending_reboot_since || r.last_seen || r.enrolled_at || ''),
          startedAt: null,
          completedAt: null,
          durationMs: null,
          output: reasons.length > 0 ? reasons.join(', ') : 'Endpoint reported a pending reboot to complete updates.',
          exitCode: null
        });
      }
    }

    // 8. OS Patches
    {
      const params: any[] = [];
      const where: string[] = requestedDeviceId
        ? ["LOWER(p.status) != 'superseded'", 'p.device_id = ?']
        : ["LOWER(p.status) IN ('pending', 'installing', 'failed')"];
      if (requestedDeviceId) params.push(requestedDeviceId);
      pushTenantSql('d.tenant_id', where, params);
      const patchLimit = requestedDeviceId ? 60 : 100;
      const rows = db
        .prepare(
          `SELECT p.id, p.device_id, p.title, p.kb_id, p.category, p.severity, p.status, p.release_date,
                  d.hostname, d.tenant_id, tn.name AS tenant_name
           FROM patches p
           JOIN devices d ON d.id = p.device_id
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           WHERE ${where.join(' AND ')}
           ORDER BY
             CASE LOWER(p.status)
               WHEN 'installing' THEN 0
               WHEN 'failed' THEN 1
               WHEN 'pending' THEN 2
               ELSE 3
             END ASC,
             CASE LOWER(p.severity)
               WHEN 'critical' THEN 0
               WHEN 'important' THEN 1
               WHEN 'high' THEN 1
               WHEN 'moderate' THEN 2
               WHEN 'medium' THEN 2
               ELSE 3
             END ASC,
             p.release_date DESC
           LIMIT ${patchLimit}`
        )
        .all(...params) as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        const kb = String(r.kb_id || '').trim();
        const title = String(r.title || 'OS Update').trim();
        items.push({
          id: `patch-${r.id}`,
          source: 'patch',
          sourceLabel: SOURCE_LABELS.patch,
          category: 'patches',
          kind: 'os_patch',
          severity: mapPatchSeverity(r.severity, status),
          action: kb ? `${kb} — ${title}` : title,
          status,
          rawStatus: String(r.status || 'Pending'),
          taskType: String(r.category || 'os_patch'),
          schedule: null,
          deviceId: r.device_id || null,
          hostname: r.hostname || r.device_id || null,
          tenantId: r.tenant_id || null,
          tenantName: r.tenant_name || null,
          triggeredBy: 'Patch Manager',
          createdAt: String(r.release_date || ''),
          startedAt: null,
          completedAt: status === 'completed' ? String(r.release_date || '') : null,
          durationMs: null,
          output: `Category: ${String(r.category || 'Update')} • Severity: ${String(r.severity || 'Unknown')} • Status: ${String(r.status || 'Pending')}`,
          exitCode: null
        });
      }
    }

    // 9. Upcoming Scheduled Scripts (when scoped to a single device)
    if (requestedDeviceId) {
      const devParams: any[] = [requestedDeviceId];
      const devWhere: string[] = ['d.id = ?'];
      pushTenantSql('d.tenant_id', devWhere, devParams);
      const devRow = db
        .prepare(
          `SELECT d.id, d.hostname, d.tenant_id, tn.name AS tenant_name,
                  d.reboot_schedule_json, d.reboot_schedule_next_run_at, d.reboot_schedule_last_run_at
           FROM devices d
           LEFT JOIN tenants tn ON tn.id = d.tenant_id
           WHERE ${devWhere.join(' AND ')}
           LIMIT 1`
        )
        .get(...devParams) as
        | {
            id: string;
            hostname: string;
            tenant_id: string | null;
            tenant_name: string | null;
            reboot_schedule_json?: string | null;
            reboot_schedule_next_run_at?: string | null;
            reboot_schedule_last_run_at?: string | null;
          }
        | undefined;

      if (devRow) {
        const parsedReboot = parseStoredRebootSchedule(devRow.reboot_schedule_json);
        const REBOOT_LOOKAHEAD_MS = 24 * 60 * 60 * 1000;
        const nextRebootMs = devRow.reboot_schedule_next_run_at
          ? Date.parse(String(devRow.reboot_schedule_next_run_at))
          : Number.NaN;
        if (
          parsedReboot &&
          parsedReboot.enabled &&
          devRow.reboot_schedule_next_run_at &&
          Number.isFinite(nextRebootMs) &&
          nextRebootMs <= Date.now() + REBOOT_LOOKAHEAD_MS
        ) {
          const rebootSummary = formatRebootScheduleSummary(parsedReboot) || 'Recurring reboot';
          const outParts = [rebootSummary, `Next run: ${devRow.reboot_schedule_next_run_at}`];
          if (parsedReboot.skipIfOffline !== false) outParts.push('Skip if offline');
          if (parsedReboot.onlyIfPendingReboot) outParts.push('Only if reboot pending');
          if (devRow.reboot_schedule_last_run_at) outParts.push(`Last run: ${devRow.reboot_schedule_last_run_at}`);
          items.push({
            id: `sched-reboot-${devRow.id}`,
            source: 'scheduled_automation',
            sourceLabel: 'Scheduled Reboot',
            category: 'scripts',
            kind: 'scheduled_script',
            severity: 'info',
            action: 'Scheduled Reboot',
            status: 'scheduled',
            rawStatus: 'scheduled',
            taskType: 'reboot',
            schedule: rebootSummary,
            deviceId: devRow.id,
            hostname: devRow.hostname || devRow.id,
            tenantId: devRow.tenant_id || null,
            tenantName: devRow.tenant_name || null,
            triggeredBy: 'Scheduler',
            createdAt: String(devRow.reboot_schedule_next_run_at),
            startedAt: null,
            completedAt: null,
            durationMs: null,
            output: outParts.join(' • '),
            exitCode: null
          });
        }
        const schedRows = db
          .prepare(
            `SELECT id, name, trigger_type, cron_expression, next_run_at, last_status, created_by, created_at
             FROM scheduled_automations
             WHERE enabled = 1
               AND (
                 target_type = 'global'
                 OR (target_type = 'tenant' AND target_id = ?)
                 OR (target_type = 'device' AND target_id = ?)
               )
             ORDER BY COALESCE(next_run_at, created_at) ASC
             LIMIT 25`
          )
          .all(devRow.tenant_id || '', devRow.id) as any[];
        for (const sa of schedRows) {
          const outParts = [
            `Trigger: ${String(sa.trigger_type || 'cron')} (${String(sa.cron_expression || '')})`
          ];
          if (sa.next_run_at) outParts.push(`Next run: ${String(sa.next_run_at)}`);
          if (sa.last_status) outParts.push(`Last status: ${String(sa.last_status)}`);
          const scheduleExpr = sa.cron_expression ? `${String(sa.trigger_type || 'cron')}: ${String(sa.cron_expression)}` : String(sa.trigger_type || 'cron');
          items.push({
            id: `sched-${sa.id}-${devRow.id}`,
            source: 'scheduled_automation',
            sourceLabel: SOURCE_LABELS.scheduled_automation,
            category: 'scripts',
            kind: 'scheduled_script',
            severity: 'info',
            action: `Scheduled: ${String(sa.name || 'Automation')}`,
            status: 'scheduled',
            rawStatus: 'scheduled',
            taskType: String(sa.trigger_type || 'cron'),
            schedule: scheduleExpr,
            deviceId: devRow.id,
            hostname: devRow.hostname || devRow.id,
            tenantId: devRow.tenant_id || null,
            tenantName: devRow.tenant_name || null,
            triggeredBy: sa.created_by ? String(sa.created_by) : 'Scheduler',
            createdAt: String(sa.next_run_at || sa.created_at || ''),
            startedAt: null,
            completedAt: null,
            durationMs: null,
            output: outParts.join(' • '),
            exitCode: null
          });
        }
      }
    }

    // 10. system_updates (global Super Admin only)
    if (isSuper && allowedTenants === null && !requestedTenantFilter && !requestedDeviceId) {
      const rows = db
        .prepare(
          `SELECT id, channel, from_version, to_version, from_commit, to_commit, status, error_log, executed_at
           FROM system_updates
           ORDER BY executed_at DESC
           LIMIT 50`
        )
        .all() as any[];
      for (const r of rows) {
        const status = normalizeStatus(r.status);
        items.push({
          id: `su-${r.id}`,
          source: 'system_update',
          sourceLabel: SOURCE_LABELS.system_update,
          category: 'updates',
          kind: 'server_update',
          severity: status === 'failed' ? 'critical' : status === 'completed' ? 'success' : 'info',
          action: `Server Update (${String(r.channel || 'stable').toUpperCase()}): ${r.from_version} (${r.from_commit}) -> ${r.to_version} (${r.to_commit})`,
          status,
          rawStatus: String(r.status || 'completed'),
          taskType: String(r.channel || 'stable'),
          schedule: null,
          deviceId: null,
          hostname: 'Control Plane',
          tenantId: null,
          tenantName: 'Global',
          triggeredBy: 'Administrator',
          createdAt: String(r.executed_at || ''),
          startedAt: String(r.executed_at || ''),
          completedAt: String(r.executed_at || ''),
          durationMs: null,
          output: String(r.error_log || `Channel: ${r.channel}`).slice(0, 24000),
          exitCode: null
        });
      }
    }

    const byCategory: Record<CategoryKey, number> = {
      scripts: 0,
      updates: 0,
      patches: 0,
      backups: 0,
      compliance: 0,
      remote: 0
    };
    let scheduled = 0;
    let pending = 0;
    let running = 0;
    let completed = 0;
    let failed = 0;
    for (const item of items) {
      byCategory[item.category] = (byCategory[item.category] || 0) + 1;
      if (item.status === 'scheduled') scheduled++;
      else if (item.status === 'pending') pending++;
      else if (item.status === 'running') running++;
      else if (item.status === 'failed') failed++;
      else completed++;
    }

    const statusRank: Record<StatusKey, number> = {
      running: 0,
      pending: 1,
      scheduled: 2,
      failed: 3,
      completed: 4
    };
    const severityRank: Record<ActivitySeverity, number> = {
      critical: 4,
      high: 3,
      warning: 2,
      info: 1,
      success: 0
    };

    const filtered = items
      .filter((item) => {
        if (requestedId && item.id !== requestedId) return false;
        if (requestedCategory !== 'all' && item.category !== requestedCategory) return false;
        if (requestedStatus === 'active' && item.status !== 'pending' && item.status !== 'running') return false;
        if (requestedStatus === 'complete' && item.status !== 'completed' && item.status !== 'failed') return false;
        if (
          requestedStatus !== 'all' &&
          requestedStatus !== 'active' &&
          requestedStatus !== 'complete' &&
          item.status !== requestedStatus
        ) {
          return false;
        }
        if (search) {
          const hay = `${item.action} ${item.kind} ${item.severity} ${item.hostname || ''} ${item.tenantName || ''} ${item.triggeredBy || ''} ${item.output}`.toLowerCase();
          if (!hay.includes(search)) return false;
        }
        return true;
      })
      .sort((a, b) => {
        const sr = statusRank[a.status] - statusRank[b.status];
        if (sr !== 0) return sr;
        if (a.status === 'pending') {
          const sevr = severityRank[b.severity] - severityRank[a.severity];
          if (sevr !== 0) return sevr;
        }
        return String(b.createdAt).localeCompare(String(a.createdAt));
      })
      .slice(0, limit);

    return {
      items: filtered,
      summary: {
        total: items.length,
        scheduled,
        pending,
        running,
        completed,
        failed,
        byCategory
      }
    };
  });
}
