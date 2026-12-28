import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { db, RECORDINGS_DIR_PATH } from '../../db/index.js';
import {
  meshBridge,
  detectLocalMeshCentralInstallation,
  generateMeshLoginToken,
  applyLocalMeshCentralConfig
} from '../../services/meshcentral/index.js';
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
  reactivateArchivedClient,
  handleAgentCheckInOrWake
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
  requireStepUpMfaIfEnforced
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

function sendApprovalBlockedResponse(reply: FastifyReply, evalRes: EvaluateApprovalResult, pendingMessage: string) {
  if (evalRes.approvalRequired) {
    return reply.status(202).send({
      success: false,
      approvalRequired: true,
      approvalRequest: evalRes.request,
      message: pendingMessage
    });
  }
  return reply.status(evalRes.errorStatus || 403).send({
    success: false,
    error: evalRes.errorMessage || 'Dual-Control approval check failed.'
  });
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
      return await meshBridge.handleClientDeletion(String(payload.tenantId), action, actorUsername);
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
  server.post('/api/meshcentral/sync', async (request, reply) => {
    const user = request.auth?.user;
    if (!isSuperAdminRole(user?.role) || request.auth?.isApiKey || user?.is_api_key) {
      return reply.status(403).send({ error: 'Forbidden: Super Admin human privileges are required.' });
    }
    return await meshBridge.syncDeviceGroupsWithClients();
  });

  server.delete('/api/tenants/:id', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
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

    const result = await meshBridge.handleClientDeletion(id, action, getActorUsername(request));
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

  server.get('/api/mesh-servers', async () => {
    const rows = db
      .prepare('SELECT * FROM mesh_servers ORDER BY is_primary DESC, created_at ASC')
      .all() as any[];
    return rows.map(sanitizeMeshServerRow);
  });

  server.post('/api/mesh-servers', async (request, reply) => {
    if (!requirePostOobeStepUpMfa(request, reply)) {
      return reply;
    }
    const body = (request.body || {}) as {
      name?: string;
      url?: string;
      api_token?: string;
      is_primary?: boolean;
      allow_self_signed?: boolean;
      local_config_path?: string;
      agent_service_name?: string;
      agent_display_name?: string;
      agent_custom_text?: string;
      keep_agents_signed?: boolean;
      auto_push_companion?: boolean;
    };

    if (!body.name?.trim() || !body.url?.trim()) {
      return reply.status(400).send({ error: 'MeshCentral instance name and URL are required.' });
    }
    const urlCheck = await validateMeshUrlOrFail(body.url);
    if (!urlCheck.ok) {
      return reply.status(400).send({ error: urlCheck.error });
    }

    const id = `ms2-${crypto.randomUUID().slice(0, 8)}`;
    const rawToken = body.api_token && !isMaskedSecret(body.api_token) ? body.api_token.trim() : '';
    const encryptedToken = rawToken ? encryptVaultSecret(rawToken) : '';
    const allowSelfSigned = Boolean(body.allow_self_signed);

    const probe = await meshBridge.discoverServerResources({
      url: urlCheck.url,
      apiToken: rawToken,
      localConfigPath: body.local_config_path,
      allowSelfSigned
    });

    const existingCount = (db.prepare('SELECT COUNT(*) as c FROM mesh_servers').get() as { c: number }).c;
    const isPrimary = body.is_primary !== undefined ? Boolean(body.is_primary) : existingCount === 0;

    if (isPrimary) {
      db.prepare('UPDATE mesh_servers SET is_primary = 0').run();
      db.prepare(
        `UPDATE settings
         SET meshcentral_url = ?,
             meshcentral_api_token = COALESCE(NULLIF(?, ''), meshcentral_api_token),
             meshcentral_allow_self_signed = COALESCE(?, meshcentral_allow_self_signed)
         WHERE id = 1`
      ).run(urlCheck.url, encryptedToken, body.allow_self_signed !== undefined ? (allowSelfSigned ? 1 : 0) : null);
    }

    db.prepare(`
      INSERT INTO mesh_servers (
        id, name, url, api_token, is_primary, allow_self_signed, status, local_config_path,
        agent_service_name, agent_display_name, agent_custom_text,
        keep_agents_signed, auto_push_companion, discovered_groups_count, discovered_agents_count, last_synced
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).run(
      id,
      body.name.trim(),
      urlCheck.url,
      encryptedToken,
      isPrimary ? 1 : 0,
      allowSelfSigned ? 1 : 0,
      probe.reachable ? (probe.authenticated ? 'Connected' : 'Reachable (Token Unverified)') : 'Disconnected',
      body.local_config_path || null,
      body.agent_service_name || 'VitrineAgent',
      body.agent_display_name || 'Vitrine RMM Remote Engine',
      body.agent_custom_text || 'Managed by Enterprise IT Support',
      body.keep_agents_signed !== false ? 1 : 0,
      body.auto_push_companion !== false ? 1 : 0,
      probe.groups.length,
      probe.agents.length
    );

    await meshBridge.reconnectAndWait(3500);

    const created = db.prepare('SELECT * FROM mesh_servers WHERE id = ?').get(id);
    return {
      success: true,
      server: sanitizeMeshServerRow(created),
      discovery: probe
    };
  });

  server.put('/api/mesh-servers/:id', async (request, reply) => {
    if (!requirePostOobeStepUpMfa(request, reply)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM mesh_servers WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'MeshCentral server entry not found.' });

    const body = (request.body || {}) as Record<string, any>;
    if (body.url !== undefined) {
      const urlCheck = await validateMeshUrlOrFail(String(body.url || ''));
      if (!urlCheck.ok) {
        return reply.status(400).send({ error: urlCheck.error });
      }
      body.url = urlCheck.url;
    }
    const nextEncryptedToken =
      body.api_token !== undefined && !isMaskedSecret(String(body.api_token))
        ? String(body.api_token).trim()
          ? encryptVaultSecret(String(body.api_token).trim())
          : ''
        : existing.api_token;

    const makePrimary = body.is_primary !== undefined ? Boolean(body.is_primary) : Boolean(existing.is_primary);
    const nextAllowSelfSigned =
      body.allow_self_signed != null ? (body.allow_self_signed ? 1 : 0) : null;

    if (makePrimary) {
      db.prepare('UPDATE mesh_servers SET is_primary = 0 WHERE id != ?').run(id);
      db.prepare(
        `UPDATE settings
         SET meshcentral_url = ?,
             meshcentral_api_token = ?,
             meshcentral_allow_self_signed = COALESCE(?, meshcentral_allow_self_signed)
         WHERE id = 1`
      ).run(body.url || existing.url, nextEncryptedToken, nextAllowSelfSigned);
    }

    db.prepare(`
      UPDATE mesh_servers SET
        name = COALESCE(?, name),
        url = COALESCE(?, url),
        api_token = ?,
        is_primary = ?,
        allow_self_signed = COALESCE(?, allow_self_signed),
        local_config_path = COALESCE(?, local_config_path),
        agent_service_name = COALESCE(?, agent_service_name),
        agent_display_name = COALESCE(?, agent_display_name),
        agent_custom_text = COALESCE(?, agent_custom_text),
        keep_agents_signed = COALESCE(?, keep_agents_signed),
        auto_push_companion = COALESCE(?, auto_push_companion),
        last_synced = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(
      body.name ?? null,
      body.url ?? null,
      nextEncryptedToken,
      makePrimary ? 1 : 0,
      nextAllowSelfSigned,
      body.local_config_path ?? null,
      body.agent_service_name ?? null,
      body.agent_display_name ?? null,
      body.agent_custom_text ?? null,
      body.keep_agents_signed != null ? (body.keep_agents_signed ? 1 : 0) : null,
      body.auto_push_companion != null ? (body.auto_push_companion ? 1 : 0) : null,
      id
    );

    await meshBridge.reconnectAndWait(3500);

    const updated = db.prepare('SELECT * FROM mesh_servers WHERE id = ?').get(id);
    return { success: true, server: sanitizeMeshServerRow(updated) };
  });

  server.delete('/api/mesh-servers/:id', async (request, reply) => {
    if (!requirePostOobeStepUpMfa(request, reply)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    db.prepare('DELETE FROM mesh_servers WHERE id = ?').run(id);
    await meshBridge.reconnectAndWait(3500);
    return { success: true };
  });

  server.get('/api/mesh-servers/local-detect', async () => {
    return detectLocalMeshCentralInstallation();
  });

  server.post('/api/mesh-servers/generate-token', async (request, reply) => {
    if (!requirePostOobeStepUpMfa(request, reply)) {
      return reply;
    }
    const rate = checkRateLimit(`mesh-gen-tok:${request.ip}:${getActorUsername(request)}`, 10, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        success: false,
        error: `Too many token generation attempts. Try again in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }

    const body = (request.body || {}) as {
      url?: string;
      username?: string;
      password?: string;
      totp?: string;
      tokenName?: string;
      allowSelfSigned?: boolean;
    };

    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const targetUrl = String(body.url || settings.meshcentral_url || '').trim();
    const username = String(body.username || '').trim();
    const password = String(body.password || '');

    if (!targetUrl || !username || !password) {
      return reply.status(400).send({
        success: false,
        error: 'MeshCentral URL, admin username, and password are required to generate a Login Token.'
      });
    }
    const urlCheck = await validateMeshUrlOrFail(targetUrl);
    if (!urlCheck.ok) {
      return reply.status(400).send({ success: false, error: urlCheck.error });
    }

    const res = await generateMeshLoginToken({
      url: urlCheck.url,
      username,
      password,
      totp: body.totp,
      tokenName: body.tokenName || 'Vitrine RMM',
      allowSelfSigned: body.allowSelfSigned ?? Boolean(settings.meshcentral_allow_self_signed)
    });

    if (!res.success) {
      return reply.status(400).send(res);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'MeshCentral Login Token Generated', ?)
    `).run(
      `aud-mstok-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Generated persistent MeshCentral Login Token '${res.tokenName || 'Vitrine RMM'}' on ${urlCheck.url}`
    );

    return res;
  });

  server.post('/api/mesh-servers/local-apply-config', async (request, reply) => {
    if (!requirePostOobeStepUpMfa(request, reply)) {
      return reply;
    }

    const body = (request.body || {}) as {
      allowFraming?: boolean;
      disableAgentUpdate?: boolean;
    };

    if (!body.allowFraming && !body.disableAgentUpdate) {
      return reply.status(400).send({
        success: false,
        error: 'Select at least one setting (allowFraming or disableAgentUpdate) to apply.'
      });
    }

    const result = applyLocalMeshCentralConfig({
      allowFraming: Boolean(body.allowFraming),
      disableAgentUpdate: Boolean(body.disableAgentUpdate)
    });

    if (!result.success) {
      return reply.status(400).send(result);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Local MeshCentral Config Updated', ?)
    `).run(
      `aud-mscfg-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Updated ${result.configPath} (backup: ${result.backupPath}; allowFraming=${result.applied?.allowFraming}, disableAgentUpdate=${result.applied?.disableAgentUpdate})`
    );

    return result;
  });

  server.post('/api/mesh-servers/test-discover', async (request, reply) => {
    if (!requirePostOobeStepUpMfa(request, reply)) {
      return reply;
    }
    const body = (request.body || {}) as {
      id?: string;
      url?: string;
      api_token?: string;
      api_username?: string;
      api_password?: string;
      local_config_path?: string;
      allowSelfSigned?: boolean;
    };

    const storedServer = body.id
      ? (db.prepare('SELECT * FROM mesh_servers WHERE id = ?').get(body.id) as any)
      : null;
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;

    const targetUrl = String(body.url || storedServer?.url || settings.meshcentral_url || '').trim();
    if (targetUrl) {
      const urlCheck = await validateMeshUrlOrFail(targetUrl);
      if (!urlCheck.ok) {
        return reply.status(400).send({ success: false, error: urlCheck.error });
      }
    }
    const allowStoredCreds =
      !body.url ||
      (storedServer?.url ? isSameUrlOrigin(targetUrl, storedServer.url) : isSameUrlOrigin(targetUrl, settings.meshcentral_url));

    let rawToken = '';
    if (body.api_token && !isMaskedSecret(body.api_token)) {
      rawToken = body.api_token.trim();
    } else if (body.api_username?.trim() && body.api_password) {
      rawToken = `${body.api_username.trim()}:${body.api_password}`;
    } else if (allowStoredCreds && storedServer?.api_token) {
      rawToken = decryptVaultSecret(storedServer.api_token);
    } else if (allowStoredCreds && !storedServer && settings.meshcentral_api_token) {
      rawToken = decryptVaultSecret(settings.meshcentral_api_token);
    }

    const report = await meshBridge.discoverServerResources({
      url: targetUrl,
      apiToken: rawToken,
      localConfigPath: body.local_config_path || storedServer?.local_config_path,
      allowSelfSigned:
        body.allowSelfSigned ?? Boolean(storedServer ? storedServer.allow_self_signed : settings.meshcentral_allow_self_signed)
    });

    if (storedServer) {
      db.prepare(`
        UPDATE mesh_servers
        SET status = ?,
            discovered_groups_count = ?,
            discovered_agents_count = ?,
            last_synced = CURRENT_TIMESTAMP
        WHERE id = ?
      `).run(
        report.reachable ? (report.authenticated ? 'Connected' : 'Reachable') : 'Disconnected',
        report.groups.length,
        report.agents.length,
        storedServer.id
      );
    }

    return {
      success: report.reachable,
      ...report
    };
  });

  server.post('/api/mesh-servers/import', async (request, reply) => {
    if (!requirePostOobeStepUpMfa(request, reply)) {
      return reply;
    }
    const body = (request.body || {}) as {
      mesh_server_id?: string;
      url?: string;
      api_token?: string;
      api_username?: string;
      api_password?: string;
      local_config_path?: string;
      group_mapping_mode?: 'groups_as_clients' | 'single_client_sites';
      target_tenant_id?: string;
      selected_group_ids?: string[];
      import_agents?: boolean;
      import_new_groups?: boolean;
      deploy_vitrine_addons?: boolean;
      auto_deploy_companion?: boolean;
      enforce_laps_on_import?: boolean;
      lock_signed_binary_updates?: boolean;
      allowSelfSigned?: boolean;
    };

    if (body.target_tenant_id) {
      const targetTenantRow = db.prepare('SELECT id FROM tenants WHERE id = ?').get(body.target_tenant_id);
      if (!targetTenantRow) {
        return reply.status(404).send({ error: `Target client tenant '${body.target_tenant_id}' not found.` });
      }
    }

    const storedServer = body.mesh_server_id
      ? (db.prepare('SELECT * FROM mesh_servers WHERE id = ?').get(body.mesh_server_id) as any)
      : null;
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const targetUrl = (body.url || storedServer?.url || settings.meshcentral_url || '').trim();
    if (targetUrl) {
      const urlCheck = await validateMeshUrlOrFail(targetUrl);
      if (!urlCheck.ok) {
        return reply.status(400).send({ error: urlCheck.error });
      }
    }
    const allowStoredCreds =
      !body.url ||
      (storedServer?.url ? isSameUrlOrigin(targetUrl, storedServer.url) : isSameUrlOrigin(targetUrl, settings.meshcentral_url));
    const rawToken =
      body.api_token && !isMaskedSecret(body.api_token)
        ? body.api_token.trim()
        : body.api_username?.trim() && body.api_password
          ? `${body.api_username.trim()}:${body.api_password}`
          : allowStoredCreds
            ? decryptVaultSecret(storedServer ? storedServer.api_token : settings.meshcentral_api_token)
            : '';
    const allowSelfSigned =
      body.allowSelfSigned !== undefined
        ? Boolean(body.allowSelfSigned)
        : Boolean(storedServer?.allow_self_signed ?? settings.meshcentral_allow_self_signed);

    const autoDeploy =
      body.auto_deploy_companion !== undefined
        ? Boolean(body.auto_deploy_companion)
        : body.deploy_vitrine_addons !== false;
    const enforceLaps = body.enforce_laps_on_import !== false;
    const lockSignedUpdates = body.lock_signed_binary_updates !== false;
    const importNewGroups = body.import_new_groups !== false;

    const discovered = await meshBridge.discoverServerResources({
      url: targetUrl,
      apiToken: rawToken,
      localConfigPath: body.local_config_path || storedServer?.local_config_path,
      allowSelfSigned
    });

    // Persist MS2 credentials & OOBE import preferences before syncing fleet
    const encryptedToken = rawToken ? encryptVaultSecret(rawToken) : storedServer?.api_token || settings.meshcentral_api_token || '';
    const primaryServerId = storedServer?.id || 'ms2-primary';
    if (targetUrl) {
      db.prepare(`
        UPDATE settings SET
          meshcentral_url = ?,
          meshcentral_api_token = COALESCE(NULLIF(?, ''), meshcentral_api_token),
          meshcentral_allow_self_signed = ?,
          oobe_auto_deploy_companion = ?,
          oobe_enforce_laps_on_import = ?,
          oobe_lock_signed_updates = ?,
          updated_at = CURRENT_TIMESTAMP
        WHERE id = 1
      `).run(
        targetUrl,
        encryptedToken,
        allowSelfSigned ? 1 : 0,
        autoDeploy ? 1 : 0,
        enforceLaps ? 1 : 0,
        lockSignedUpdates ? 1 : 0
      );

      const existingMsRow = db.prepare('SELECT id FROM mesh_servers WHERE id = ?').get(primaryServerId);
      const serverStatus = discovered.reachable
        ? discovered.authenticated
          ? 'Connected'
          : 'Reachable (Token Unverified)'
        : 'Disconnected';
      if (existingMsRow) {
        db.prepare(`
          UPDATE mesh_servers SET
            url = ?,
            api_token = COALESCE(NULLIF(?, ''), api_token),
            allow_self_signed = ?,
            status = ?,
            local_config_path = COALESCE(?, local_config_path),
            auto_push_companion = ?,
            keep_agents_signed = ?,
            discovered_groups_count = ?,
            discovered_agents_count = ?,
            last_synced = CURRENT_TIMESTAMP
          WHERE id = ?
        `).run(
          targetUrl,
          encryptedToken,
          allowSelfSigned ? 1 : 0,
          serverStatus,
          body.local_config_path || null,
          autoDeploy ? 1 : 0,
          lockSignedUpdates ? 1 : 0,
          discovered.groups.length,
          discovered.agents.length,
          primaryServerId
        );
      } else {
        db.prepare('UPDATE mesh_servers SET is_primary = 0').run();
        db.prepare(`
          INSERT INTO mesh_servers (
            id, name, url, api_token, is_primary, allow_self_signed, status, local_config_path,
            keep_agents_signed, auto_push_companion, discovered_groups_count, discovered_agents_count, last_synced
          ) VALUES (?, 'Primary MeshCentral 2 Engine', ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        `).run(
          primaryServerId,
          targetUrl,
          encryptedToken,
          allowSelfSigned ? 1 : 0,
          serverStatus,
          body.local_config_path || null,
          lockSignedUpdates ? 1 : 0,
          autoDeploy ? 1 : 0,
          discovered.groups.length,
          discovered.agents.length
        );
      }
    }

    const conn = await meshBridge.reconnectAndWait(3500);

    const selectedSet =
      Array.isArray(body.selected_group_ids) && body.selected_group_ids.length > 0
        ? new Set(body.selected_group_ids)
        : null;
    const groupsToImport = selectedSet
      ? discovered.groups.filter((g) => selectedSet.has(g.meshid))
      : discovered.groups;

    let importedClients = 0;
    let importedSites = 0;
    let importedAgents = 0;
    const groupTenantMap = new Map<string, { tenantId: string; siteId: string | null }>();

    for (const grp of groupsToImport) {
      if (body.group_mapping_mode === 'single_client_sites' && body.target_tenant_id) {
        const existingSite = db
          .prepare('SELECT id FROM sites WHERE tenant_id = ? AND LOWER(name) = LOWER(?) LIMIT 1')
          .get(body.target_tenant_id, grp.name) as { id: string } | undefined;
        let siteId = existingSite?.id;
        if (!siteId && importNewGroups) {
          siteId = `s-${crypto.randomUUID().slice(0, 8)}`;
          db.prepare('INSERT INTO sites (id, tenant_id, name, subnet) VALUES (?, ?, ?, ?)').run(
            siteId,
            body.target_tenant_id,
            grp.name,
            '0.0.0.0/0'
          );
          importedSites++;
        }
        groupTenantMap.set(grp.meshid, { tenantId: body.target_tenant_id, siteId: siteId || null });
      } else {
        const existingTenant = db
          .prepare('SELECT id FROM tenants WHERE mesh_group_id = ? OR LOWER(name) = LOWER(?) LIMIT 1')
          .get(grp.meshid, grp.name) as { id: string } | undefined;
        let tenantId = existingTenant?.id;
        if (!tenantId && importNewGroups) {
          const baseSlug =
            grp.name
              .toLowerCase()
              .replace(/[^a-z0-9]/g, '-')
              .replace(/-+/g, '-')
              .replace(/^-|-$/g, '') || 'client';
          const slug = `${baseSlug}-${crypto.randomUUID().slice(0, 4)}`;
          tenantId = `t-${slug}`;
          db.prepare(`
            INSERT INTO tenants (id, name, slug, contact_email, device_count, mesh_group_id)
            VALUES (?, ?, ?, ?, ?, ?)
          `).run(tenantId, grp.name, slug, `ops@${baseSlug}.local`, grp.deviceCount || 0, grp.meshid);
          importedClients++;
        }
        if (tenantId) {
          groupTenantMap.set(grp.meshid, { tenantId, siteId: null });
        }
      }
    }

    const deployCandidates: Array<{ id: string; online: boolean }> = [];

    if (body.import_agents !== false) {
      for (const ag of discovered.agents) {
        let mapping = groupTenantMap.get(ag.meshId);
        if (!mapping && body.target_tenant_id) {
          mapping = { tenantId: body.target_tenant_id, siteId: null };
        }
        if (!mapping) continue;

        const existingDev = db
          .prepare('SELECT id, companion_installed FROM devices WHERE mesh_node_id = ? OR (tenant_id = ? AND LOWER(hostname) = LOWER(?)) LIMIT 1')
          .get(ag.nodeId, mapping.tenantId, ag.hostname) as { id: string; companion_installed?: number } | undefined;

        if (!existingDev) {
          const devId = `dev-${crypto.randomUUID().slice(0, 8)}`;
          db.prepare(`
            INSERT INTO devices (
              id, mesh_node_id, mesh_server_id, tenant_id, site_id, hostname,
              os_type, os_version, os_build, cpu_model, cpu_cores, ram_total_gb,
              disk_total_gb, disk_free_gb, ip_address, mac_address, serial_number,
              manufacturer, model, bios_version, tpm_version, amt_supported,
              intel_amt_enabled, amt_provisioned, amt_version, edr_name, edr_status,
              pending_reboot, logged_in_user, agent_privilege_mode,
              status, companion_installed, companion_deploy_pending, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, CURRENT_TIMESTAMP)
          `).run(
            devId,
            ag.nodeId,
            primaryServerId,
            mapping.tenantId,
            mapping.siteId,
            ag.hostname,
            ag.osType,
            ag.osDesc,
            ag.osBuild || '',
            ag.cpuModel || '',
            Number(ag.cpuCores ?? 0),
            Number(ag.ramTotalGb ?? 0),
            Number(ag.diskTotalGb ?? 0),
            Number(ag.diskFreeGb ?? 0),
            ag.ipAddress || '',
            ag.macAddress || '',
            ag.serialNumber || '',
            ag.manufacturer || '',
            ag.model || '',
            ag.biosVersion || '',
            ag.tpmVersion || '',
            ag.amtSupported ? 1 : 0,
            ag.intelAmtEnabled ? 1 : 0,
            ag.amtProvisioned ? 1 : 0,
            ag.amtVersion || '',
            ag.edrName || '',
            ag.edrStatus || '',
            ag.pendingReboot ? 1 : 0,
            ag.loggedInUser || null,
            ag.agentPrivilegeMode || 'system_service',
            ag.online ? 'online' : 'offline',
            autoDeploy ? 1 : 0
          );
          importedAgents++;
          if (autoDeploy) {
            deployCandidates.push({ id: devId, online: Boolean(ag.online) });
          }
        } else {
          db.prepare(`
            UPDATE devices SET
              mesh_node_id = COALESCE(NULLIF(?, ''), mesh_node_id),
              mesh_server_id = ?,
              os_type = COALESCE(NULLIF(?, ''), os_type),
              os_version = COALESCE(NULLIF(?, ''), os_version),
              os_build = COALESCE(NULLIF(?, ''), os_build),
              cpu_model = COALESCE(NULLIF(?, ''), CASE WHEN cpu_model = 'Discovered Node' THEN '' ELSE cpu_model END),
              cpu_cores = CASE WHEN ? > 0 THEN ? ELSE cpu_cores END,
              ram_total_gb = CASE WHEN ? > 0 THEN ? ELSE ram_total_gb END,
              disk_total_gb = CASE WHEN ? > 0 THEN ? ELSE disk_total_gb END,
              disk_free_gb = CASE WHEN ? > 0 THEN ? ELSE disk_free_gb END,
              ip_address = COALESCE(NULLIF(?, ''), CASE WHEN ip_address = '0.0.0.0' THEN '' ELSE ip_address END),
              mac_address = COALESCE(NULLIF(?, ''), CASE WHEN mac_address = '00:00:00:00:00:00' THEN '' ELSE mac_address END),
              serial_number = COALESCE(NULLIF(?, ''), serial_number),
              manufacturer = COALESCE(NULLIF(?, ''), manufacturer),
              model = COALESCE(NULLIF(?, ''), model),
              bios_version = COALESCE(NULLIF(?, ''), bios_version),
              tpm_version = COALESCE(NULLIF(?, ''), tpm_version),
              amt_supported = CASE WHEN ? = 1 THEN 1 ELSE amt_supported END,
              intel_amt_enabled = CASE WHEN ? = 1 THEN 1 ELSE intel_amt_enabled END,
              amt_provisioned = CASE WHEN ? = 1 THEN 1 ELSE amt_provisioned END,
              amt_version = COALESCE(NULLIF(?, ''), amt_version),
              logged_in_user = COALESCE(?, logged_in_user),
              status = CASE WHEN quarantined = 1 THEN 'isolated' ELSE ? END,
              companion_deploy_pending = CASE WHEN COALESCE(companion_installed, 0) = 0 AND ? = 1 THEN 1 ELSE COALESCE(companion_deploy_pending, 0) END,
              last_seen = CURRENT_TIMESTAMP
            WHERE id = ?
          `).run(
            ag.nodeId,
            primaryServerId,
            ag.osType,
            ag.osDesc,
            ag.osBuild || '',
            ag.cpuModel || '',
            Number(ag.cpuCores ?? 0),
            Number(ag.cpuCores ?? 0),
            Number(ag.ramTotalGb ?? 0),
            Number(ag.ramTotalGb ?? 0),
            Number(ag.diskTotalGb ?? 0),
            Number(ag.diskTotalGb ?? 0),
            Number(ag.diskFreeGb ?? 0),
            Number(ag.diskFreeGb ?? 0),
            ag.ipAddress || '',
            ag.macAddress || '',
            ag.serialNumber || '',
            ag.manufacturer || '',
            ag.model || '',
            ag.biosVersion || '',
            ag.tpmVersion || '',
            ag.amtSupported ? 1 : 0,
            ag.intelAmtEnabled ? 1 : 0,
            ag.amtProvisioned ? 1 : 0,
            ag.amtVersion || '',
            ag.loggedInUser || null,
            ag.online ? 'online' : 'offline',
            autoDeploy ? 1 : 0,
            existingDev.id
          );
          if (autoDeploy && !existingDev.companion_installed) {
            deployCandidates.push({ id: existingDev.id, online: Boolean(ag.online) });
          }
        }
      }
    }

    const refreshedSettings = (db.prepare('SELECT oobe_completed, is_onboarded, custom_domain FROM settings WHERE id = 1').get() || {}) as any;
    const isPostOobe = Boolean(refreshedSettings.oobe_completed || refreshedSettings.is_onboarded);
    let companionsDispatchedOnline = 0;
    let companionsQueuedPending = 0;
    let companionDeployTiming: 'after_oobe' | 'immediate' | 'disabled' = 'disabled';

    if (autoDeploy) {
      if (!isPostOobe) {
        companionDeployTiming = 'after_oobe';
        companionsQueuedPending = deployCandidates.length;
      } else {
        companionDeployTiming = 'immediate';
        const { proto: protoHdr, host: hostHdr } = resolveSafeRequestOriginParts(request);
        const customDom = String(refreshedSettings.custom_domain || '').trim();
        const reqOrigin = customDom
          ? customDom.startsWith('http')
            ? customDom
            : `https://${customDom}`
          : hostHdr
            ? `${protoHdr}://${hostHdr}`
            : undefined;

        for (const cand of deployCandidates) {
          if (cand.online && conn) {
            try {
              const push = await meshBridge.deployCompanionOverMesh(cand.id, reqOrigin);
              if (push.dispatched) {
                companionsDispatchedOnline++;
              } else {
                companionsQueuedPending++;
              }
            } catch {
              companionsQueuedPending++;
            }
          } else {
            companionsQueuedPending++;
          }
        }
      }
    }

    return {
      success: true,
      source: discovered.source,
      importedClients,
      importedSites,
      importedAgents,
      companionsDispatchedOnline,
      companionsQueuedPending,
      companionDeployTiming,
      meshBridgeConnected: conn
    };
  });

  // ============================================================================
  // System Backups, Offsite S3 Vault, Break-Glass Export & Self-Updater
  // ============================================================================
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

  server.post('/api/devices/:id/simulate-checkin', async (request, reply) => {
    if (process.env.NODE_ENV === 'production' || process.env.ENABLE_LAB_DEMO !== 'true') {
      return reply.status(404).send({ error: 'Not found' });
    }
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const body = (request.body || {}) as { triggerType?: 'wake_checkin' | 'reinstall_agent' };
    return handleAgentCheckInOrWake(id, body.triggerType || 'wake_checkin');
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

    const purgeTx = db.transaction(() => {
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
      const tenantRow = db.prepare('SELECT id, name FROM tenants WHERE id = ?').get(id) as
        | { id: string; name?: string }
        | undefined;
      if (!tenantRow) {
        return reply.status(400).send({ success: false, error: `Client tenant '${id}' not found.` });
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

  // ============================================================================
  // Endpoint Companion Deploy, Live MS2 Hardware Sync & Uninstall Companion Cleanup
  // ============================================================================
  server.post('/api/devices/:id/deploy-companion', async (request, reply) => {
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Technician or Super Admin privileges required.' });
    }
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    db.prepare('UPDATE devices SET companion_deploy_pending = 1 WHERE id = ?').run(id);
    const res = await meshBridge.deployCompanionOverMesh(id, resolveServerBaseOrigin(request));
    const isLivePush = Boolean(res.dispatched && !res.queuedOffline);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Vitrine Companion Deployment Dispatched', ?)
    `).run(
      `aud-cmp-${crypto.randomUUID()}`,
      getActorUsername(request),
      id,
      `Triggered companion & tray deployment for ${access.device.hostname} (live=${isLivePush}, dispatched=${res.dispatched}, queuedOffline=${Boolean(res.queuedOffline)})`
    );
    return {
      success: res.dispatched,
      dispatched: res.dispatched,
      live: isLivePush,
      queuedOffline: Boolean(res.queuedOffline),
      output: res.output
    };
  });

  server.post('/api/devices/:id/sync-hardware', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const enrichRes = await meshBridge.enrichDeviceFromMesh(id);
    if (access.device.status === 'online' && meshBridge.getStatus().connected) {
      void meshBridge.sampleLiveTelemetry(id, { includeDetailedHardware: true }).catch(() => {});
    }
    const updatedRow = db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
    return {
      success: true,
      updated: enrichRes.updated,
      fields: enrichRes.fields,
      device: sanitizeDeviceRowForResponse(updatedRow)
    };
  });

  server.post('/api/system/cleanup-vitrine-companions', async (request, reply) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Forbidden: Super Admin privileges required.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as { removeLapsAccount?: boolean };
    const candidates = db
      .prepare(`
        SELECT id, hostname, status, mesh_node_id
        FROM devices
        WHERE mesh_node_id IS NOT NULL
          AND COALESCE(lifecycle_state, 'active') = 'active'
          AND (
            COALESCE(companion_installed, 0) = 1
            OR COALESCE(companion_deploy_pending, 0) = 1
            OR agent_auth_token IS NOT NULL
          )
      `)
      .all() as Array<{ id: string; hostname: string; status: string; mesh_node_id: string }>;

    let cleaned = 0;
    let failed = 0;
    let skippedOffline = 0;
    const results: Array<{ deviceId: string; hostname: string; status: string; live: boolean; output: string }> = [];

    for (const dev of candidates) {
      if (dev.status !== 'online') {
        skippedOffline++;
        results.push({
          deviceId: dev.id,
          hostname: dev.hostname,
          status: 'skipped_offline',
          live: false,
          output: 'Endpoint offline'
        });
        continue;
      }
      const res = await meshBridge.removeVitrineCompanionOnlyOverMesh(dev.id, {
        removeLapsAccount: Boolean(body.removeLapsAccount)
      });
      if (res.live) {
        cleaned++;
        db.prepare('UPDATE devices SET companion_installed = 0, companion_deploy_pending = 0 WHERE id = ?').run(dev.id);
      } else {
        failed++;
      }
      results.push({
        deviceId: dev.id,
        hostname: dev.hostname,
        status: res.live ? 'cleaned' : 'failed',
        live: res.live,
        output: res.output
      });
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Vitrine Companion Fleet Cleanup', ?)
    `).run(
      `aud-cln-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Cleaned Vitrine companion software on ${cleaned} online endpoint(s) (${failed} failed, ${skippedOffline} offline). MeshCentral MeshAgents left untouched.`
    );

    return {
      success: true,
      cleaned,
      failed,
      skippedOffline,
      meshAgentTouched: false,
      results
    };
  });
}
