import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { db, RECORDINGS_DIR_PATH, DATA_DIR_PATH } from '../../db/index.js';
import { deviceExecutor } from '../../services/agent/deviceExecutor.js';
import { exportLapsBreakGlassSheet } from '../../services/laps/index.js';
import { assertDeviceNotActiveRelay } from '../../services/relays/index.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { backupService } from '../../services/backup/index.js';
import { systemUpdaterService } from '../../services/updater/index.js';
import {
  deleteAgentUpdatePolicy,
  listAgentFleetUpdateStatus,
  listAgentUpdatePolicies,
  pushAgentUpdatesForScope,
  upsertAgentUpdatePolicy
} from '../../services/updater/agentRollout.js';
import {
  compileAgentSlotLocally,
  getAllAgentSlotProgress,
  getAgentSlotUpdatePreflight,
  getAgentSlotsStatus,
  installAgentSlotFromGithub,
  installAgentSlotFromUpload,
  isAgentFamily,
  rollbackAgentSlot,
  setAgentSlotChannel
} from '../../services/updater/agentSlots.js';
import {
  initiateDeviceOffboardAsync,
  offboardClientTenantAsync,
  reactivateArchivedClient
} from '../../services/offboarding/index.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  maskSecretValue,
  isMaskedSecret,
  validateOutboundHostSafety
} from '../../services/vault/index.js';
import {
  checkRateLimit,
  isSuperAdminRole,
  isTechnicianOrAbove,
  getAllowedTenantIds,
  canUserAccessTenant,
  getActorUsername
} from '../../services/auth/index.js';
import {
  canonicalPayloadHash,
  evaluateOrConsumeApproval,
  registerApprovalExecutor,
  type EvaluateApprovalResult
} from '../../services/approvals/index.js';
import {
  buildSafeContentDisposition,
  resolveSafeRequestOriginParts,
  resolveServerBaseOrigin,
  isSameUrlOrigin,
  isValidOutboundHttpUrl,
  sanitizeDeviceRowForResponse,
  ensureDeviceTenantAccess,
  requireStepUpMfaIfEnforced,
  sendApprovalBlockedResponse
} from './middleware.js';

const ephemeralBackupRestorePassphrases = new Map<string, { passphrase: string; expiresAt: number }>();

  function storeEphemeralRestorePassphrase(payloadSha256: string, passphrase?: string): void {
  const now = Date.now();
  for (const [k, v] of ephemeralBackupRestorePassphrases.entries()) {
    if (v.expiresAt <= now) ephemeralBackupRestorePassphrases.delete(k);
  }
  while (ephemeralBackupRestorePassphrases.size >= 100) {
    const oldest = ephemeralBackupRestorePassphrases.keys().next().value;
    if (oldest === undefined) break;
    ephemeralBackupRestorePassphrases.delete(oldest);
  }
  if (passphrase) {
    ephemeralBackupRestorePassphrases.set(payloadSha256, {
      passphrase,
      expiresAt: now + 24 * 60 * 60_000
    });
  }
}

function consumeEphemeralRestorePassphrase(payloadSha256: string): string | undefined {
  const entry = ephemeralBackupRestorePassphrases.get(payloadSha256);
  ephemeralBackupRestorePassphrases.delete(payloadSha256);
  if (!entry || entry.expiresAt <= Date.now()) return undefined;
  return entry.passphrase;
}

export function registerMeshAndBackupsRoutes(server: FastifyInstance): void {
  registerApprovalExecutor('backup_restore', async (reqRow) => {
    const payload = reqRow.payload || {};
    if (!payload.backupId) {
      throw new Error('Invalid backup_restore approval payload.');
    }
    const passphrase =
      payload.passphraseDigest && reqRow.payload_sha256
        ? consumeEphemeralRestorePassphrase(String(reqRow.payload_sha256))
        : undefined;
    const res = await backupService.restoreFromBackupAsync(
      String(payload.backupId),
      payload.resolutionMode || undefined,
      passphrase,
      String(reqRow.requester_username || 'super_admin')
    );
    if (!res.success && !res.requiresResolution && !res.requiresSoftwareUpgrade) {
      throw new Error(res.error || 'Backup restore failed.');
    }
    return res;
  });

  registerApprovalExecutor('device_offboard', async (reqRow) => {
    const payload = reqRow.payload || {};
    const actorUsername = String(reqRow.requester_username || 'super_admin');
    if (payload.kind === 'tenant_offboard' && payload.tenantId) {
      return await offboardClientTenantAsync(String(payload.tenantId), {
        mode: payload.mode || 'archive_client',
        reason: payload.reason || undefined,
        overrideLapsAction: payload.overrideLapsAction || undefined,
        forceArchiveOfflineDevices: Boolean(payload.forceArchiveOfflineDevices),
        actorUsername
      });
    }
    if (payload.kind === 'device_offboard' && payload.deviceId) {
      return await initiateDeviceOffboardAsync(String(payload.deviceId), {
        reason: payload.reason || undefined,
        triggerSource: 'explicit_device',
        overrideLapsAction: payload.overrideLapsAction || undefined,
        forceImmediateArchive: Boolean(payload.forceImmediateArchive),
        actorUsername
      });
    }
    if (payload.kind === 'device_force_archive' && payload.deviceId) {
      return await initiateDeviceOffboardAsync(String(payload.deviceId), {
        reason: payload.reason || undefined,
        triggerSource: 'explicit_device',
        forceImmediateArchive: true,
        actorUsername
      });
    }
    if (payload.kind === 'tenant_delete' && payload.tenantId) {
      const action = payload.action === 'move_to_unassigned' ? 'move_to_unassigned' : 'uninstall';
      return await deviceExecutor.handleClientDeletion(String(payload.tenantId), action, actorUsername);
    }
    throw new Error('Invalid device_offboard approval payload.');
  });

  registerApprovalExecutor('updater_apply', async (reqRow) => {
    const payload = reqRow.payload || {};
    const actorUsername = String(reqRow.requester_username || 'super_admin');
    const kind = String(payload.kind || 'updater_apply');
    if (kind === 'updater_apply' || kind === 'server_update') {
      return await systemUpdaterService.executeUpdate({ actorUsername });
    }
    if (kind === 'updater_rollback' || kind === 'server_rollback') {
      return await systemUpdaterService.executeRollback({
        backupId: payload.backupId || undefined,
        targetCommit: payload.targetCommit || undefined,
        actorUsername
      });
    }
    if (kind === 'updater_channel') {
      const channel = payload.channel === 'alpha' ? 'alpha' : 'stable';
      const res = systemUpdaterService.setChannel(channel);
      if (!res.success) {
        throw new Error((res as any).error || 'Failed to switch update channel.');
      }
      return res;
    }
    if (kind === 'agent_slot_update' && payload.family && isAgentFamily(String(payload.family))) {
      const clean = String(payload.family) as 'windows' | 'linux' | 'macos';
      const result =
        payload.source === 'local'
          ? await compileAgentSlotLocally(clean, actorUsername)
          : await installAgentSlotFromGithub(clean, {
              channel: payload.channel === 'alpha' ? 'alpha' : payload.channel === 'stable' ? 'stable' : undefined,
              actor: actorUsername
            });
      let pushResult: Awaited<ReturnType<typeof pushAgentUpdatesForScope>> | null = null;
      if (payload.pushAfterUpdate) {
        pushResult = await pushAgentUpdatesForScope({
          scopeTier: 'all',
          osFamily: clean,
          actor: `${actorUsername}:slot-update`
        });
      }
      return { ...result, pushResult };
    }
    if (kind === 'agent_slot_rollback' && payload.family && isAgentFamily(String(payload.family))) {
      const clean = String(payload.family) as 'windows' | 'linux' | 'macos';
      return await rollbackAgentSlot(clean, {
        mode: payload.mode === 'bundled' ? 'bundled' : 'previous',
        actor: actorUsername
      });
    }
    if (kind === 'push_agents') {
      return await pushAgentUpdatesForScope({
        scopeTier: payload.scopeTier || 'all',
        targetId: payload.targetId || null,
        deviceIds: Array.isArray(payload.deviceIds) ? payload.deviceIds : undefined,
        osFamily: payload.osFamily && isAgentFamily(String(payload.osFamily)) ? payload.osFamily : undefined,
        force: Boolean(payload.force),
        actor: actorUsername
      });
    }
    throw new Error(`Invalid updater_apply approval payload kind '${kind}'.`);
  });
  const requirePostOobeStepUpMfa = (request: FastifyRequest, reply: FastifyReply): boolean => {
    const settings = (db.prepare('SELECT is_onboarded, oobe_completed FROM settings WHERE id = 1').get() || {}) as any;
    if (Boolean(settings.is_onboarded || settings.oobe_completed)) {
      return requireStepUpMfaIfEnforced(request, reply, null);
    }
    return true;
  };

  // ============================================================================
  // MeshCentral Sync & Legacy Client Delete Cascade
  // ============================================================================
  server.delete('/api/tenants/:id', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const existingTenant = db
      .prepare('SELECT id, name, is_system_sandbox FROM tenants WHERE id = ?')
      .get(id) as { id: string; name?: string; is_system_sandbox?: number } | undefined;
    if (!existingTenant) {
      return reply.status(404).send({ success: false, error: 'Client organization not found.' });
    }
    if (id === 't-unassigned' || id === 't-quicksupport' || Number(existingTenant.is_system_sandbox || 0) === 1) {
      return reply.status(400).send({
        success: false,
        error: 'Built-in system client cannot be deleted or offboarded.'
      });
    }
    const query = (request.query || {}) as {
      action?: 'uninstall' | 'move_to_unassigned';
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const body = (request.body || {}) as {
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const settings = (db.prepare('SELECT mesh_client_delete_action FROM settings WHERE id = 1').get() || {}) as any;
    const action: 'uninstall' | 'move_to_unassigned' =
      query.action === 'move_to_unassigned' || query.action === 'uninstall'
        ? query.action
        : settings.mesh_client_delete_action === 'move_to_unassigned'
          ? 'move_to_unassigned'
          : 'uninstall';

    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'device_offboard',
      actorUser: request.auth?.user,
      targetSummary: `Delete client tenant ${id} (action=${action})`,
      payloadForHash: { kind: 'tenant_delete', tenantId: id, action },
      tenantId: id,
      approvalRequestId: body.approvalRequestId || query.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass || query.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to delete tenant ${id} (request ${approvalRes.request?.id}).`
      );
    }

    const result = await deviceExecutor.handleClientDeletion(id, action, getActorUsername(request));
    return { success: true, ...result };
  });

  // ============================================================================
  // Multi-Instance MeshCentral Server Management & Fleet Import
  // ============================================================================
  const sanitizeMeshServerRow = (row: any) => ({
    ...row,
    api_token: maskSecretValue(row.api_token),
    is_primary: Boolean(row.is_primary),
    keep_agents_signed: Boolean(row.keep_agents_signed),
    auto_push_companion: Boolean(row.auto_push_companion)
  });

  const validateMeshUrlOrFail = async (
    rawUrl: string
  ): Promise<{ ok: true; url: string } | { ok: false; error: string }> => {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) return { ok: false, error: 'MeshCentral URL cannot be empty.' };
    if (!isValidOutboundHttpUrl(trimmed)) {
      return { ok: false, error: 'MeshCentral URL must use http:// or https://.' };
    }
    const urlSafety = await validateOutboundHostSafety(trimmed, {
      allowLoopback: true,
      allowPrivateLan: true
    });
    if (!urlSafety.safe) {
      return { ok: false, error: urlSafety.reason || 'Blocked unsafe MeshCentral URL.' };
    }
    return { ok: true, url: trimmed };
  };

  server.get('/api/backups', async () => {
    return backupService.listBackups();
  });

  server.post('/api/backups', async (request) => {
    const body = (request.body || {}) as { notes?: string };
    const created = await backupService.createBackupAsync({
      triggerType: 'manual',
      notes: body.notes
    });
    return { success: true, backup: created };
  });

  server.get('/api/backups/:id/download', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const row = db.prepare('SELECT * FROM system_backups WHERE id = ?').get(id) as any;
    if (!row || !backupService.isPathInsideBackupsDir(row.file_path) || !fs.existsSync(row.file_path)) {
      return reply.status(404).send({ error: 'Backup archive file not found.' });
    }
    reply.header('Content-Type', 'application/gzip');
    reply.header('Content-Disposition', buildSafeContentDisposition(row.filename));
    return reply.send(fs.createReadStream(row.file_path));
  });

  server.post('/api/backups/upload', { bodyLimit: 100 * 1024 * 1024 }, async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      filename?: string;
      base64Data?: string;
      passphrase?: string;
      notes?: string;
    };
    try {
      return backupService.importUploadedBackup({
        filename: body.filename || `uploaded-${Date.now()}.vrmm-backup.gz`,
        base64Data: body.base64Data,
        passphrase: body.passphrase,
        notes: body.notes
      });
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Backup import failed.' });
    }
  });

  server.post('/api/backups/:id/restore', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import';
      passphrase?: string;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const backupRow = db.prepare('SELECT id, filename FROM system_backups WHERE id = ?').get(id) as
      | { id: string; filename?: string }
      | undefined;
    if (!backupRow) {
      return reply.status(400).send({ success: false, error: 'Backup record not found.' });
    }

    const passphraseDigest = body.passphrase
      ? crypto.createHash('sha256').update(body.passphrase, 'utf8').digest('hex')
      : null;
    const payloadForHash = {
      kind: 'backup_restore',
      backupId: id,
      resolutionMode: body.resolutionMode || null,
      passphraseDigest
    };
    const { sha256 } = canonicalPayloadHash(payloadForHash);
    if (body.passphrase) {
      storeEphemeralRestorePassphrase(sha256, body.passphrase);
    }

    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'backup_restore',
      actorUser: request.auth?.user,
      targetSummary: `Restore system backup '${backupRow.filename || id}'`,
      payloadForHash,
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to restore backup '${backupRow.filename || id}' (request ${approvalRes.request?.id}).`
      );
    }

    const effectivePassphrase = body.passphrase || consumeEphemeralRestorePassphrase(sha256);
    const res = await backupService.restoreFromBackupAsync(
      id,
      body.resolutionMode,
      effectivePassphrase,
      getActorUsername(request),
      (request.auth as any)?.sessionId || request.auth?.tokenHash
    );
    if (!res.success && !res.requiresResolution && !res.requiresSoftwareUpgrade) {
      return reply.status(400).send(res);
    }
    return {
      ...res,
      ...(approvalRes.usedBreakGlass ? { usedBreakGlass: true } : {}),
      ...(approvalRes.consumedRequestId ? { consumedRequestId: approvalRes.consumedRequestId } : {})
    };
  });

  server.delete('/api/backups/:id', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    return backupService.deleteBackup(id);
  });

  server.post('/api/backups/sync-offsite', async () => {
    return await backupService.syncAllToOffsiteVault();
  });

  server.post('/api/backups/recovery-key', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const info = backupService.getOrGenerateRecoveryPassphrase(true);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Backup Encryption Key Revealed', 'MSP Super Admin viewed/exported the Disaster Recovery Backup Encryption Passphrase')
    `).run(`aud-bkkey-${crypto.randomUUID()}`, getActorUsername(request));
    return {
      success: true,
      passphrase: info.passphrase,
      encryptionEnabled: info.encryptionEnabled,
      acknowledged: true
    };
  });

  server.post('/api/backups/acknowledge-key', async (request) => {
    db.prepare('UPDATE settings SET backup_key_acknowledged = 1 WHERE id = 1').run();
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Backup Recovery Key Acknowledged', 'Administrator confirmed external escrow of Backup Encryption Passphrase')
    `).run(`aud-bkack-${crypto.randomUUID()}`, getActorUsername(request));
    return { success: true, acknowledged: true };
  });

  server.post('/api/laps/break-glass-export', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      tenantId?: string;
      includeArchived?: boolean;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const includeArchived = body.includeArchived !== false;
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'laps_reveal_export',
      actorUser: request.auth?.user,
      targetSummary: `Break-glass LAPS & recovery export (${body.tenantId || 'all tenants'})`,
      payloadForHash: { kind: 'laps_break_glass_export', tenantId: body.tenantId || 'all', includeArchived },
      tenantId: body.tenantId && body.tenantId !== 'all' ? body.tenantId : null,
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required for break-glass LAPS export (request ${approvalRes.request?.id}).`
      );
    }
    return exportLapsBreakGlassSheet(body.tenantId, includeArchived, getActorUsername(request));
  });

  server.get('/api/updater/status', async (request) => {
    const query = (request.query || {}) as { refresh?: string };
    return await systemUpdaterService.getStatusAsync(query.refresh === 'true');
  });

  server.post('/api/updater/channel', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      channel?: 'stable' | 'alpha';
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const channel = body.channel === 'alpha' ? 'alpha' : 'stable';
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'updater_apply',
      actorUser: request.auth?.user,
      targetSummary: `Switch control-plane update channel to ${channel}`,
      payloadForHash: { kind: 'updater_channel', channel },
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to change update channel (request ${approvalRes.request?.id}).`
      );
    }
    const res = systemUpdaterService.setChannel(channel);
    if (!res.success) {
      return reply.status(409).send(res);
    }
    return res;
  });

  server.post('/api/updater/execute', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'updater_apply',
      actorUser: request.auth?.user,
      targetSummary: 'Apply control-plane server self-update',
      payloadForHash: { kind: 'updater_apply' },
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to apply server update (request ${approvalRes.request?.id}).`
      );
    }
    const res = await systemUpdaterService.executeUpdate({
      actorUsername: getActorUsername(request)
    });
    return {
      ...res,
      ...(approvalRes.usedBreakGlass ? { usedBreakGlass: true } : {}),
      ...(approvalRes.consumedRequestId ? { consumedRequestId: approvalRes.consumedRequestId } : {})
    };
  });

  server.post('/api/updater/notify', async () => {
    return await systemUpdaterService.notifyAdminsOfAvailableUpdate();
  });

  server.post('/api/updater/rollback', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      backupId?: string;
      targetCommit?: string;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'updater_apply',
      actorUser: request.auth?.user,
      targetSummary: `Roll back control-plane (${body.backupId || body.targetCommit || 'previous'})`,
      payloadForHash: { kind: 'updater_rollback', backupId: body.backupId || null, targetCommit: body.targetCommit || null },
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to roll back control plane (request ${approvalRes.request?.id}).`
      );
    }
    try {
      return await systemUpdaterService.executeRollback({
        backupId: body.backupId,
        targetCommit: body.targetCommit,
        actorUsername: getActorUsername(request)
      });
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Rollback failed' });
    }
  });

  server.post('/api/updater/resign-agents', async (request, reply) => {
    try {
      return await systemUpdaterService.rebuildAndResignAgentArtifacts(getActorUsername(request));
    } catch (err: any) {
      return reply.status(500).send({ success: false, error: err?.message || 'Failed re-signing agent artifacts' });
    }
  });

  server.get('/api/updater/agent-policies', async (request) => {
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    return {
      policies: listAgentUpdatePolicies(allowedTenants)
    };
  });

  server.put('/api/updater/agent-policies', async (request, reply) => {
    const body = (request.body || {}) as Record<string, any>;
    try {
      const policy = upsertAgentUpdatePolicy(body, getActorUsername(request));
      return { success: true, policy };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Invalid agent update policy' });
    }
  });

  server.delete('/api/updater/agent-policies/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    try {
      const deleted = deleteAgentUpdatePolicy(id, getActorUsername(request));
      if (!deleted) {
        return reply.status(404).send({ success: false, error: 'Agent update policy not found' });
      }
      return { success: true };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Cannot delete policy' });
    }
  });

  server.get('/api/updater/agent-fleet', async (request) => {
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    return {
      fleet: listAgentFleetUpdateStatus(allowedTenants)
    };
  });

  server.get('/api/updater/progress', async (request) => {
    const isSuper = Boolean(request.auth?.user && isSuperAdminRole(request.auth.user.role));
    return systemUpdaterService.getOperationProgress(isSuper);
  });

  server.get('/api/updater/agent-slots/progress', async () => {
    return { slots: getAllAgentSlotProgress() };
  });

  server.get('/api/updater/agent-slots', async (request) => {
    const query = (request.query || {}) as { refresh?: string };
    return await getAgentSlotsStatus(query.refresh === 'true');
  });

  server.get('/api/updater/agent-slots/:family/preflight', async (request, reply) => {
    const { family } = request.params as { family: string };
    const clean = String(family || '').trim().toLowerCase();
    if (clean !== 'server' && !isAgentFamily(clean)) {
      return reply.status(400).send({ success: false, error: `Unsupported update slot '${family}'.` });
    }
    const query = (request.query || {}) as { targetVersion?: string; minSupported?: string };
    return getAgentSlotUpdatePreflight(clean, {
      targetVersion: query.targetVersion,
      minSupportedOverride: query.minSupported
    });
  });

  server.post('/api/updater/agent-slots/:family/channel', async (request, reply) => {
    const { family } = request.params as { family: string };
    const clean = String(family || '').trim().toLowerCase();
    if (!isAgentFamily(clean)) {
      return reply.status(400).send({ success: false, error: `Unsupported agent family '${family}'.` });
    }
    const body = (request.body || {}) as { channel?: 'stable' | 'alpha' };
    const channel = body.channel === 'alpha' ? 'alpha' : 'stable';
    const channels = setAgentSlotChannel(clean, channel);
    return {
      success: true,
      family: clean,
      channel,
      channels,
      slotsOverview: await getAgentSlotsStatus(false)
    };
  });

  server.post('/api/updater/agent-slots/:family/update', async (request, reply) => {
    const { family } = request.params as { family: string };
    const clean = String(family || '').trim().toLowerCase();
    if (!isAgentFamily(clean)) {
      return reply.status(400).send({ success: false, error: `Unsupported agent family '${family}'.` });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      source?: 'github' | 'local';
      channel?: 'stable' | 'alpha';
      pushAfterUpdate?: boolean;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'updater_apply',
      actorUser: request.auth?.user,
      targetSummary: `Update ${clean} agent binary slot (${body.source || 'github'})`,
      payloadForHash: {
        kind: 'agent_slot_update',
        family: clean,
        source: body.source || 'github',
        channel: body.channel || null,
        pushAfterUpdate: Boolean(body.pushAfterUpdate)
      },
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to update ${clean} agent slot (request ${approvalRes.request?.id}).`
      );
    }
    const actor = getActorUsername(request);
    try {
      const result =
        body.source === 'local'
          ? await compileAgentSlotLocally(clean, actor)
          : await installAgentSlotFromGithub(clean, {
              channel: body.channel === 'alpha' ? 'alpha' : body.channel === 'stable' ? 'stable' : undefined,
              actor
            });
      let pushResult: Awaited<ReturnType<typeof pushAgentUpdatesForScope>> | null = null;
      if (body.pushAfterUpdate) {
        pushResult = await pushAgentUpdatesForScope({
          scopeTier: 'all',
          osFamily: clean,
          actor: `${actor}:slot-update`
        });
      }
      return {
        ...result,
        pushResult,
        slotsOverview: await getAgentSlotsStatus(false)
      };
    } catch (err: any) {
      return reply.status(400).send({
        success: false,
        error: err?.message || `Failed updating ${clean} agent slot.`
      });
    }
  });

  server.post('/api/updater/agent-slots/:family/upload', { bodyLimit: 50 * 1024 * 1024 }, async (request, reply) => {
    const { family } = request.params as { family: string };
    const clean = String(family || '').trim().toLowerCase();
    if (!isAgentFamily(clean)) {
      return reply.status(400).send({ success: false, error: `Unsupported agent family '${family}'.` });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      base64Data?: string;
      filename?: string;
      version?: string;
      commit?: string;
      minSupportedAgentVersion?: string;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'updater_apply',
      actorUser: request.auth?.user,
      targetSummary: `Upload ${clean} agent binary slot (${body.filename || 'bundle.tar.gz'})`,
      payloadForHash: {
        kind: 'agent_slot_upload',
        family: clean,
        filename: body.filename || null,
        version: body.version || null,
        bundleSha256: crypto
          .createHash('sha256')
          .update(String(body.base64Data || ''))
          .digest('hex')
      },
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to upload ${clean} agent slot (request ${approvalRes.request?.id}).`
      );
    }
    try {
      const result = await installAgentSlotFromUpload(clean, {
        base64Data: body.base64Data || '',
        filename: body.filename,
        version: body.version,
        commit: body.commit,
        minSupportedAgentVersion: body.minSupportedAgentVersion,
        actor: getActorUsername(request)
      });
      return {
        ...result,
        slotsOverview: await getAgentSlotsStatus(false)
      };
    } catch (err: any) {
      return reply.status(400).send({
        success: false,
        error: err?.message || `Failed uploading bundle for ${clean} agent slot.`
      });
    }
  });

  server.post('/api/updater/agent-slots/:family/rollback', async (request, reply) => {
    const { family } = request.params as { family: string };
    const clean = String(family || '').trim().toLowerCase();
    if (!isAgentFamily(clean)) {
      return reply.status(400).send({ success: false, error: `Unsupported agent family '${family}'.` });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      mode?: 'previous' | 'bundled';
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'updater_apply',
      actorUser: request.auth?.user,
      targetSummary: `Roll back ${clean} agent binary slot (${body.mode || 'previous'})`,
      payloadForHash: { kind: 'agent_slot_rollback', family: clean, mode: body.mode || 'previous' },
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified),
      skipExecutorAutoRun: true
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to roll back ${clean} agent slot (request ${approvalRes.request?.id}).`
      );
    }
    try {
      const result = await rollbackAgentSlot(clean, {
        mode: body.mode === 'bundled' ? 'bundled' : 'previous',
        actor: getActorUsername(request)
      });
      return {
        ...result,
        slotsOverview: await getAgentSlotsStatus(false)
      };
    } catch (err: any) {
      return reply.status(400).send({
        success: false,
        error: err?.message || `Failed rolling back ${clean} agent slot.`
      });
    }
  });

  server.post('/api/updater/push-agents', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      scopeTier?: 'all' | 'client' | 'site' | 'device';
      targetId?: string | null;
      deviceIds?: string[];
      osFamily?: 'windows' | 'linux' | 'macos';
      force?: boolean;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const scopeTier = body.scopeTier || 'all';
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'updater_apply',
      actorUser: request.auth?.user,
      targetSummary: `Push agent updates (${scopeTier}${body.osFamily ? `, ${body.osFamily}` : ''})`,
      payloadForHash: {
        kind: 'push_agents',
        scopeTier,
        targetId: body.targetId || null,
        deviceIds: Array.isArray(body.deviceIds) ? [...body.deviceIds].sort() : null,
        osFamily: body.osFamily && isAgentFamily(body.osFamily) ? body.osFamily : null,
        force: Boolean(body.force)
      },
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to push agent updates (request ${approvalRes.request?.id}).`
      );
    }
    return await pushAgentUpdatesForScope({
      scopeTier,
      targetId: body.targetId || null,
      deviceIds: body.deviceIds,
      osFamily: body.osFamily && isAgentFamily(body.osFamily) ? body.osFamily : undefined,
      force: Boolean(body.force),
      actor: getActorUsername(request)
    });
  });

  // ============================================================================
  // Endpoint & Client Offboarding, Archive Vault & Tombstone Lifecycle
  // ============================================================================
  server.post('/api/devices/:id/offboard', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return reply;
    const body = (request.body || {}) as {
      reason?: string;
      overrideLapsAction?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
      forceImmediateArchive?: boolean;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    try {
      assertDeviceNotActiveRelay(id);
      const approvalRes = evaluateOrConsumeApproval({
        actionKey: 'device_offboard',
        actorUser: request.auth?.user,
        targetSummary: `Offboard endpoint '${access.device?.hostname || id}' (${id})`,
        payloadForHash: {
          kind: 'device_offboard',
          deviceId: id,
          reason: body.reason || null,
          overrideLapsAction: body.overrideLapsAction || null,
          forceImmediateArchive: Boolean(body.forceImmediateArchive)
        },
        tenantId: access.device?.tenant_id || null,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!approvalRes.approved) {
        return sendApprovalBlockedResponse(
          reply,
          approvalRes,
          `Dual-Control approval required to offboard endpoint '${access.device?.hostname || id}' (request ${approvalRes.request?.id}).`
        );
      }

      const res = await initiateDeviceOffboardAsync(id, {
        reason: body.reason,
        triggerSource: 'explicit_device',
        overrideLapsAction: body.overrideLapsAction,
        forceImmediateArchive: body.forceImmediateArchive,
        actorUsername: getActorUsername(request)
      });
      return {
        ...res,
        ...(approvalRes.usedBreakGlass ? { usedBreakGlass: true } : {}),
        ...(approvalRes.consumedRequestId ? { consumedRequestId: approvalRes.consumedRequestId } : {})
      };
    } catch (err: any) {
      if (err?.statusCode === 409 || err?.code === 'RELAY_ASSIGNED_BLOCK') {
        return reply.status(409).send({
          success: false,
          code: 'RELAY_ASSIGNED_BLOCK',
          error: err.message,
          assignments: err.assignments
        });
      }
      return reply.status(400).send({ success: false, error: err?.message || 'Offboard failed' });
    }
  });

  server.post('/api/devices/:id/force-archive', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return reply;
    const body = (request.body || {}) as {
      reason?: string;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const approvalRes = evaluateOrConsumeApproval({
      actionKey: 'device_offboard',
      actorUser: request.auth?.user,
      targetSummary: `Force-archive device ${access.device?.hostname || id}`,
      payloadForHash: { kind: 'device_force_archive', deviceId: id, reason: body.reason || '' },
      tenantId: access.device?.tenant_id || null,
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });
    if (!approvalRes.approved) {
      return sendApprovalBlockedResponse(
        reply,
        approvalRes,
        `Dual-Control approval required to force-archive device ${id} (request ${approvalRes.request?.id}).`
      );
    }
    try {
      return await initiateDeviceOffboardAsync(id, {
        reason: body.reason || 'Administrator forced immediate Archive Vault transition',
        triggerSource: 'explicit_device',
        forceImmediateArchive: true,
        actorUsername: getActorUsername(request)
      });
    } catch (err: any) {
      if (err?.statusCode === 409 || err?.code === 'RELAY_ASSIGNED_BLOCK') {
        return reply.status(409).send({
          success: false,
          code: 'RELAY_ASSIGNED_BLOCK',
          error: err.message,
          assignments: err.assignments
        });
      }
      return reply.status(400).send({ success: false, error: err?.message || 'Force archive failed' });
    }
  });

  server.delete('/api/devices/:id/archive-purge', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const dev = db.prepare('SELECT id, hostname, tenant_id, lifecycle_state FROM devices WHERE id = ?').get(id) as any;
    if (!dev) return reply.status(404).send({ error: 'Device not found.' });
    if (!canUserAccessTenant(request.auth?.user, dev.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    try {
      assertDeviceNotActiveRelay(id);
    } catch (err: any) {
      return reply.status(409).send({
        success: false,
        code: 'RELAY_ASSIGNED_BLOCK',
        error: err?.message || 'Endpoint is assigned as an active relay.',
        assignments: err?.assignments
      });
    }
    if (dev.lifecycle_state !== 'archived') {
      return reply.status(400).send({
        error: 'Only Archived endpoints can be permanently purged. Offboard or archive the endpoint first.'
      });
    }
    const recRows = db
      .prepare('SELECT video_path FROM session_recordings WHERE device_id = ?')
      .all(id) as Array<{ video_path?: string | null }>;
    for (const rec of recRows) {
      if (rec.video_path && fs.existsSync(RECORDINGS_DIR_PATH) && fs.existsSync(rec.video_path)) {
        try {
          const realRoot = fs.realpathSync(RECORDINGS_DIR_PATH);
          if (!fs.lstatSync(rec.video_path).isSymbolicLink()) {
            const resolved = fs.realpathSync(rec.video_path);
            if (
              resolved.startsWith(realRoot + path.sep) &&
              !fs.lstatSync(resolved).isSymbolicLink() &&
              fs.statSync(resolved).isFile()
            ) {
              fs.unlinkSync(resolved);
            }
          }
        } catch {}
      }
    }

    const chatAttachmentsRoot = path.join(DATA_DIR_PATH, 'chat-attachments');
    if (fs.existsSync(chatAttachmentsRoot)) {
      try {
        const realChatRoot = fs.realpathSync(chatAttachmentsRoot);
        const attRows = db
          .prepare('SELECT attachment_data_path FROM chat_messages WHERE device_id = ? AND attachment_data_path IS NOT NULL')
          .all(id) as Array<{ attachment_data_path?: string | null }>;
        for (const att of attRows) {
          if (att.attachment_data_path && fs.existsSync(att.attachment_data_path)) {
            try {
              if (!fs.lstatSync(att.attachment_data_path).isSymbolicLink()) {
                const resolvedAtt = fs.realpathSync(att.attachment_data_path);
                if (resolvedAtt.startsWith(realChatRoot + path.sep) && fs.statSync(resolvedAtt).isFile()) {
                  fs.unlinkSync(resolvedAtt);
                }
              }
            } catch {}
          }
        }
        const safeDevDirName = path.basename(String(id || '')).replace(/[^a-zA-Z0-9._-]/g, '_');
        if (safeDevDirName && safeDevDirName !== '.' && safeDevDirName !== '..') {
          const devChatDir = path.resolve(realChatRoot, safeDevDirName);
          if (devChatDir.startsWith(realChatRoot + path.sep) && fs.existsSync(devChatDir)) {
            const realDevChatDir = fs.realpathSync(devChatDir);
            if (realDevChatDir.startsWith(realChatRoot + path.sep)) {
              fs.rmSync(realDevChatDir, { recursive: true, force: true });
            }
          }
        }
      } catch {}
    }

    const purgeTx = db.transaction(() => {
      db.prepare('DELETE FROM mesh_migration_queue WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM remote_consent_requests WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM shadow_it_detections WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM device_banner_acks WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM alert_incidents WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM maintenance_windows WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM script_executions WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM remediation_logs WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM network_topology_links WHERE source_device_id = ? OR discovered_via_relay_id = ?').run(
        id,
        id
      );
      db.prepare('DELETE FROM session_recordings WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM device_backup_jobs WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM software_deployments WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM agent_tasks WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM chat_messages WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM custom_field_values WHERE entity_id = ?').run(id);
      db.prepare('DELETE FROM patches WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM laps_vault WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM oem_warranties WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM hardware_history WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM network_history WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM software_inventory WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM device_notes WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM device_telemetry_history WHERE device_id = ?').run(id);
      db.prepare('DELETE FROM itflow_asset_links WHERE device_id = ?').run(id);
      db.prepare("DELETE FROM policies WHERE tier = 'device' AND target_id = ?").run(id);
      db.prepare('UPDATE psa_tickets SET device_id = NULL WHERE device_id = ?').run(id);
      db.prepare('UPDATE documentation_articles SET device_id = NULL WHERE device_id = ?').run(id);
      db.prepare('UPDATE quicksupport_sessions SET device_id = NULL WHERE device_id = ?').run(id);
      db.prepare('UPDATE installer_audit_log SET redeemed_device_id = NULL WHERE redeemed_device_id = ?').run(id);
      db.prepare('UPDATE virtualization_hosts SET linked_device_id = NULL WHERE linked_device_id = ?').run(id);
      db.prepare('DELETE FROM devices WHERE id = ?').run(id);
      db.prepare(`
        INSERT INTO audit_logs (id, username, action, details)
        VALUES (?, ?, 'Archived Endpoint Permanently Purged', ?)
      `).run(
        `aud-purge-${crypto.randomUUID()}`,
        getActorUsername(request),
        `Permanently purged archived endpoint '${dev.hostname}' (${id}) and its escrowed vault records`
      );
    });
    purgeTx();
    agentSocketHub.disconnectDevice(id, 4010, 'Endpoint purged');
    return { success: true };
  });

  server.post('/api/tenants/:id/offboard', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      mode?: 'archive_client' | 'delete_client_permanently';
      reason?: string;
      overrideLapsAction?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
      forceArchiveOfflineDevices?: boolean;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    try {
      const tenantRow = db.prepare('SELECT id, name, is_system_sandbox FROM tenants WHERE id = ?').get(id) as
        | { id: string; name?: string; is_system_sandbox?: number }
        | undefined;
      if (!tenantRow) {
        return reply.status(400).send({ success: false, error: `Client tenant '${id}' not found.` });
      }
      if (id === 't-unassigned' || id === 't-quicksupport' || Number(tenantRow.is_system_sandbox || 0) === 1) {
        return reply.status(400).send({
          success: false,
          error: 'Built-in system client cannot be deleted or offboarded.'
        });
      }
      const mode = body.mode || 'archive_client';
      const approvalRes = evaluateOrConsumeApproval({
        actionKey: 'device_offboard',
        actorUser: request.auth?.user,
        targetSummary: `Offboard client tenant '${tenantRow.name || id}' (${mode})`,
        payloadForHash: {
          kind: 'tenant_offboard',
          tenantId: id,
          mode,
          reason: body.reason || null,
          overrideLapsAction: body.overrideLapsAction || null,
          forceArchiveOfflineDevices: Boolean(body.forceArchiveOfflineDevices)
        },
        tenantId: id,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!approvalRes.approved) {
        return sendApprovalBlockedResponse(
          reply,
          approvalRes,
          `Dual-Control approval required to offboard client tenant '${tenantRow.name || id}' (request ${approvalRes.request?.id}).`
        );
      }

      const res = await offboardClientTenantAsync(id, {
        mode,
        reason: body.reason,
        overrideLapsAction: body.overrideLapsAction,
        forceArchiveOfflineDevices: body.forceArchiveOfflineDevices,
        actorUsername: getActorUsername(request)
      });
      return {
        ...res,
        ...(approvalRes.usedBreakGlass ? { usedBreakGlass: true } : {}),
        ...(approvalRes.consumedRequestId ? { consumedRequestId: approvalRes.consumedRequestId } : {})
      };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Client offboard failed' });
    }
  });

  server.post('/api/tenants/:id/reactivate', async (request, reply) => {
    const { id } = request.params as { id: string };
    try {
      return reactivateArchivedClient(id);
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Client reactivation failed' });
    }
  });
}
