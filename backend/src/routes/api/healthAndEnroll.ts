import type { FastifyInstance } from 'fastify';
import { getUpdateSigningPublicKey } from '../../services/agent/updateSigning.js';
import crypto from 'crypto';
import {
  db,
  APP_VERSION,
  APP_SCHEMA_VERSION,
  ensureDefaultClientTenant,
  ensureQuickSupportSandboxTenant
} from '../../db/index.js';
import { resolvePublicIpForDevice, selectPrimaryLanNetworkInfo } from '../../services/agent/checkinProcessor.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { getItflowRuntimeConfig, syncDeviceAssetToItflow } from '../../services/itflow/index.js';
import { getEnabledModules } from '../../services/modules/index.js';
import { resolveActiveTlsPinFromSettings } from '../../utils/tlsPin.js';
import { handleAgentCheckInOrWake } from '../../services/offboarding/index.js';
import { recordDeviceTelemetrySample, mergeHardwareDetailsJson } from '../../services/telemetry/index.js';
import {
  extractSignalsFromHardwareDetails,
  inferDeviceRole,
  isAutoRolePlaceholder,
  shouldAutoUpdateDeviceRole
} from '../../utils/deviceRole.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  computeAgentTokenHash,
  computeLegacyAgentTokenHash
} from '../../services/vault/index.js';
import {
  checkRateLimit,
  isTechnicianOrAbove,
  canUserAccessTenant,
  hasUserPermission
} from '../../services/auth/index.js';
import { constantTimeEquals, getVerifiedNonMfaUser } from './middleware.js';
import { systemUpdaterService } from '../../services/updater/index.js';

export function registerHealthAndEnrollRoutes(server: FastifyInstance): void {
  // ============================================================================
  // System Health, Agent Heartbeat & Token Enrollment
  // ============================================================================
  server.get('/api/health', async (_request, reply) => {
    try {
      db.prepare('SELECT 1').get();
      return {
        status: 'ok',
        version: APP_VERSION,
        schemaVersion: APP_SCHEMA_VERSION,
        uptime: Math.floor(process.uptime()),
        maintenanceActive: systemUpdaterService.isOperationInProgress()
      };
    } catch {
      return reply.status(503).send({
        status: 'error',
        error: 'Database unreachable'
      });
    }
  });

  server.post('/api/health', async (request, reply) => {
    const rate = checkRateLimit(`health-post:${request.ip}`, 120, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many heartbeat requests', retryAfterSec: rate.retryAfterSec });
    }

    const body = (request.body || {}) as {
      deviceId?: string;
      hostname?: string;
      cpu?: number | string;
      cpuUsage?: number | string;
      ramUsedGb?: number | string;
      ramTotalGb?: number | string;
      diskFreeGb?: number | string;
      diskTotalGb?: number | string;
      netRxMbps?: number | string;
      netTxMbps?: number | string;
    };
    const rawAgentHdr = request.headers['x-vitrine-agent-token'];
    const providedToken = String(Array.isArray(rawAgentHdr) ? rawAgentHdr[0] : rawAgentHdr || '').trim();
    const verifiedSessionUser = getVerifiedNonMfaUser(request);
    const isTechSession = Boolean(
      verifiedSessionUser &&
        !request.auth?.isApiKey &&
        isTechnicianOrAbove(verifiedSessionUser.role) &&
        hasUserPermission(verifiedSessionUser, 'devices:manage')
    );

    let targetDevice: any = null;
    let tokenMatched = false;
    let usedSessionFallback = false;

    if (body.deviceId) {
      const candidate = db.prepare('SELECT * FROM devices WHERE id = ?').get(body.deviceId) as any;
      if (candidate) {
        const deviceToken = candidate.agent_auth_token ? decryptVaultSecret(candidate.agent_auth_token) : '';
        if (providedToken && deviceToken && constantTimeEquals(providedToken, deviceToken)) {
          targetDevice = candidate;
          tokenMatched = true;
        } else if (!providedToken && isTechSession && canUserAccessTenant(verifiedSessionUser, candidate.tenant_id)) {
          targetDevice = candidate;
          tokenMatched = true;
          usedSessionFallback = true;
        }
      }
    } else if (providedToken) {
      const tokHash = computeAgentTokenHash(providedToken);
      const legacyTokHash = computeLegacyAgentTokenHash(providedToken);
      const indexed = db
        .prepare(
          "SELECT * FROM devices WHERE (agent_token_hash = ? OR agent_token_hash = ?) AND COALESCE(lifecycle_state, 'active') != 'archived' LIMIT 1"
        )
        .get(tokHash, legacyTokHash) as any;
      if (indexed?.agent_auth_token) {
        const deviceToken = decryptVaultSecret(indexed.agent_auth_token);
        if (deviceToken && constantTimeEquals(providedToken, deviceToken)) {
          if (indexed.agent_token_hash !== tokHash) {
            try {
              db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokHash, indexed.id);
            } catch {}
          }
          targetDevice = indexed;
          tokenMatched = true;
        }
      }
      if (!tokenMatched && body.hostname) {
        const candidates = db
          .prepare("SELECT * FROM devices WHERE LOWER(hostname) = LOWER(?) AND agent_token_hash IS NULL AND COALESCE(lifecycle_state, 'active') != 'archived'")
          .all(body.hostname) as any[];
        for (const candidate of candidates) {
          const deviceToken = candidate.agent_auth_token ? decryptVaultSecret(candidate.agent_auth_token) : '';
          if (deviceToken && constantTimeEquals(providedToken, deviceToken)) {
            try {
              db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokHash, candidate.id);
            } catch {}
            targetDevice = candidate;
            tokenMatched = true;
            break;
          }
        }
      }
    } else if (!providedToken && isTechSession && !body.deviceId && !body.hostname) {
      tokenMatched = true;
      usedSessionFallback = true;
    }

    if (usedSessionFallback && request.auth?.authSource === 'cookie') {
      const csrfHeader = String(request.headers['x-vitrine-csrf'] || '').trim();
      if (csrfHeader !== '1') {
        return reply.status(403).send({
          error: 'Session security check failed. Please refresh the page and try again.',
          code: 'CSRF_REQUIRED'
        });
      }
    }

    if (!tokenMatched) {
      return reply.status(401).send({ error: 'Invalid or missing per-device x-vitrine-agent-token header' });
    }

    if (targetDevice) {
      const cpuRaw = body.cpuUsage ?? body.cpu;
      const cpuVal = cpuRaw != null ? Number(cpuRaw) : null;
      const ramVal = body.ramUsedGb != null ? Number(body.ramUsedGb) : null;
      const ramTotVal = body.ramTotalGb != null ? Number(body.ramTotalGb) : null;
      const diskVal = body.diskFreeGb != null ? Number(body.diskFreeGb) : null;
      const diskTotVal = body.diskTotalGb != null ? Number(body.diskTotalGb) : null;
      const netRxVal = body.netRxMbps != null ? Number(body.netRxMbps) : null;
      const netTxVal = body.netTxMbps != null ? Number(body.netTxMbps) : null;

      recordDeviceTelemetrySample(targetDevice.id, {
        cpuUsage: Number.isFinite(cpuVal) ? cpuVal : null,
        ramUsedGb: Number.isFinite(ramVal) ? ramVal : null,
        ramTotalGb: Number.isFinite(ramTotVal) ? ramTotVal : null,
        diskFreeGb: Number.isFinite(diskVal) ? diskVal : null,
        diskTotalGb: Number.isFinite(diskTotVal) ? diskTotVal : null,
        netRxMbps: Number.isFinite(netRxVal) ? netRxVal : null,
        netTxMbps: Number.isFinite(netTxVal) ? netTxVal : null
      });

      const lifecycleResult = handleAgentCheckInOrWake(targetDevice.id, 'wake_checkin');
      return { status: 'ack', lifecycle: lifecycleResult, timestamp: new Date().toISOString() };
    }

    return { status: 'ack', timestamp: new Date().toISOString() };
  });

  server.post('/api/agent/enroll', async (request, reply) => {
    const rate = checkRateLimit(`enroll:${request.ip}`, 20, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many enrollment requests', retryAfterSec: rate.retryAfterSec });
    }

    const body = (request.body || {}) as {
      token?: string;
      enrollmentToken?: string;
      deviceId?: string;
      hostname?: string;
      osType?: 'windows' | 'linux' | 'macos' | 'darwin' | string;
      osVersion?: string;
      osBuild?: string;
      deviceRole?: string;
      ipAddress?: string;
      publicIp?: string;
      agentVariant?: string;
      macAddress?: string;
      cpuModel?: string;
      cpuCores?: number;
      ramTotalGb?: number;
      diskTotalGb?: number;
      diskFreeGb?: string | number;
      serialNumber?: string;
      manufacturer?: string;
      model?: string;
      biosVersion?: string;
      meshNodeId?: string;
      hardwareDetails?: Record<string, any>;
      reEnroll?: boolean;
      forceReenroll?: boolean;
    };

    const rawEnrollHdr = request.headers['x-vitrine-enrollment-token'];
    const hdrToken = Array.isArray(rawEnrollHdr) ? rawEnrollHdr[0] : rawEnrollHdr;
    const token = String(body.token || body.enrollmentToken || hdrToken || '').trim();
    const hostname = String(body.hostname || '').trim();
    if (!token || !hostname) {
      return reply.status(400).send({ error: 'Valid deployment token and hostname are required' });
    }
    if (token.includes('•')) {
      return reply.status(401).send({ error: 'Invalid deployment token' });
    }

    const rawExistingAgentHdr = request.headers['x-vitrine-agent-token'];
    const existingAgentTokenHeader = String(
      Array.isArray(rawExistingAgentHdr) ? rawExistingAgentHdr[0] : rawExistingAgentHdr || ''
    ).trim();

    const reqIp = String(request.ip || '').trim();
    const reqIsLoopback = reqIp === '127.0.0.1' || reqIp === '::1' || reqIp === '::ffff:127.0.0.1';
    const selectedLan = selectPrimaryLanNetworkInfo(body.ipAddress, body.macAddress, body.hardwareDetails);
    const rawReportedIp = String(selectedLan.ipAddress || body.ipAddress || '').trim();
    const reportedIsLoopback =
      rawReportedIp === '127.0.0.1' ||
      rawReportedIp === '::1' ||
      rawReportedIp.toLowerCase() === 'localhost';
    const safeIpAddress =
      rawReportedIp && (!reportedIsLoopback || reqIsLoopback)
        ? rawReportedIp
        : reqIp || null;
    const safeMacAddress = selectedLan.macAddress || body.macAddress || '';
    const enrollPublicIp = resolvePublicIpForDevice(body.publicIp, request.ip, null);
    const enrollVariant = body.agentVariant ? String(body.agentVariant).trim().slice(0, 48) : '';
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

    let retiredQsDeviceIdToDisconnect: string | null = null;

    const enrollTx = db.transaction((): { status: number; payload: Record<string, any> } => {
      const tokenRow = db
        .prepare('SELECT * FROM installer_audit_log WHERE token_hash = ? OR (token_hash IS NULL AND token_id = ?) LIMIT 1')
        .get(tokenHash, token) as any;

      if (!tokenRow) {
        const qsRow = db
          .prepare('SELECT * FROM quicksupport_sessions WHERE session_code = ? OR id = ?')
          .get(token, token) as any;
        if (!qsRow) {
          return { status: 401, payload: { error: 'Invalid deployment token' } };
        }
        if (qsRow.expires_at && new Date(qsRow.expires_at).getTime() <= Date.now()) {
          return { status: 401, payload: { error: 'QuickSupport session has expired.' } };
        }

        const qsAgentToken = crypto.randomBytes(32).toString('hex');
        const qsEncToken = encryptVaultSecret(qsAgentToken);
        const qsTokenHash = computeAgentTokenHash(qsAgentToken);
        const qsDeviceId = `dev-qs-${crypto.randomUUID().slice(0, 8)}`;

        const claimQsRes = db
          .prepare(`
            UPDATE quicksupport_sessions
            SET status = 'connected',
                device_id = ?,
                hostname = COALESCE(?, hostname),
                username = COALESCE(?, username)
            WHERE id = ?
              AND status IN ('waiting', 'pending')
              AND (device_id IS NULL OR device_id = '')
          `)
          .run(qsDeviceId, hostname, null, qsRow.id);
        if (claimQsRes.changes !== 1) {
          return { status: 409, payload: { error: 'QuickSupport session code has already been claimed.' } };
        }

        const qsRawOs = String(body.osType || qsRow.platform || 'windows').trim().toLowerCase();
        const qsNormalizedOs: 'windows' | 'linux' | 'macos' =
          qsRawOs === 'darwin' || qsRawOs === 'macos' ? 'macos' : qsRawOs === 'linux' ? 'linux' : 'windows';

        // Always isolate QuickSupport into the sandbox tenant (never into the first customer tenant / t-default)
        const sandboxTenantId = ensureQuickSupportSandboxTenant();
        const qsHwJson = mergeHardwareDetailsJson('{}', body.hardwareDetails || null);

        db.prepare(`
          INSERT INTO devices (
            id, mesh_node_id, tenant_id, site_id, hostname, os_type, os_version, os_build,
            ip_address, public_ip, mac_address, status, device_role, device_role_manual, device_scope,
            manufacturer, model, cpu_model, cpu_cores,
            ram_total_gb, disk_total_gb, disk_free_gb, serial_number, hardware_details_json,
            companion_installed, agent_binary_variant, agent_auth_token, agent_token_hash,
            smart_status, tpm_version
          ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'online', 'QuickSupport', 1, 'quicksupport', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'Unknown', '')
        `).run(
          qsDeviceId,
          body.meshNodeId || `node//${qsDeviceId}`,
          sandboxTenantId,
          hostname,
          qsNormalizedOs,
          body.osVersion || 'Unknown OS',
          body.osBuild || '',
          safeIpAddress || '0.0.0.0',
          enrollPublicIp,
          safeMacAddress || '00:00:00:00:00:00',
          body.manufacturer || '',
          body.model || '',
          body.cpuModel || 'Unknown CPU',
          Number(body.cpuCores || 0),
          Number(body.ramTotalGb || 0),
          Number(body.diskTotalGb || 0),
          Number(body.diskFreeGb || 0),
          body.serialNumber || '',
          qsHwJson,
          enrollVariant,
          qsEncToken,
          qsTokenHash
        );

        return {
          status: 200,
          payload: {
            success: true,
            mode: 'quicksupport',
            deviceId: qsDeviceId,
            agentToken: qsAgentToken,
            updateSigningKey: getUpdateSigningPublicKey()
          }
        };
      }

      if (tokenRow.expires_at && new Date(tokenRow.expires_at).getTime() <= Date.now()) {
        return { status: 401, payload: { error: 'Deployment token has expired' } };
      }
      const maxUses = Number(tokenRow.max_uses ?? 1);
      const currentUses = Number(tokenRow.use_count ?? (tokenRow.redeemed_at ? 1 : 0));
      if (maxUses > 0 && currentUses >= maxUses) {
        return {
          status: 401,
          payload: { error: 'Deployment token has already reached its maximum enrollment limit.' }
        };
      }

      let parentTenant = db
        .prepare('SELECT id, name, lifecycle_state FROM tenants WHERE id = ?')
        .get(tokenRow.tenant_id) as any;
      const deletedTombstone = db
        .prepare('SELECT * FROM deleted_tenants_tombstones WHERE tenant_id = ?')
        .get(tokenRow.tenant_id) as any;

      if (!parentTenant && !deletedTombstone && tokenRow.tenant_id === 'default') {
        ensureDefaultClientTenant();
        parentTenant = db
          .prepare('SELECT id, name, lifecycle_state FROM tenants WHERE id = ?')
          .get(tokenRow.tenant_id) as any;
      }

      if (!parentTenant || deletedTombstone) {
        const lapsAction = deletedTombstone?.laps_offboard_action || 'remove_account';
        db.prepare(`
          INSERT INTO audit_logs (id, username, action, details)
          VALUES (?, 'system', 'Quiet Offboard on Stale Enrollment', ?)
        `).run(
          `aud-qenr-${crypto.randomUUID()}`,
          `Endpoint '${hostname}' attempted enrollment with token for deleted client '${deletedTombstone?.tenant_name || tokenRow.tenant_id}'. Instructed immediate quiet self-uninstall (${lapsAction}).`
        );
        return {
          status: 200,
          payload: {
            success: true,
            quietOffboard: true,
            actionTaken: 'quiet_offboard_executed',
            lapsAction
          }
        };
      }

      const rawOs = String(body.osType || tokenRow.platform || 'windows').trim().toLowerCase();
      const normalizedOs: 'windows' | 'linux' | 'macos' =
        rawOs === 'darwin' || rawOs === 'macos' ? 'macos' : rawOs === 'linux' ? 'linux' : 'windows';

      if (body.deviceId) {
        const byIdAnyTenant = db
          .prepare('SELECT id, tenant_id FROM devices WHERE id = ? LIMIT 1')
          .get(String(body.deviceId)) as { id: string; tenant_id: string } | undefined;
        if (byIdAnyTenant && byIdAnyTenant.tenant_id !== tokenRow.tenant_id) {
          return {
            status: 403,
            payload: { error: 'Forbidden: deviceId belongs to a different client tenant.' }
          };
        }
      }
      if (body.meshNodeId) {
        const byNodeAnyTenant = db
          .prepare('SELECT id, tenant_id FROM devices WHERE mesh_node_id = ? LIMIT 1')
          .get(String(body.meshNodeId)) as { id: string; tenant_id: string } | undefined;
        if (byNodeAnyTenant && byNodeAnyTenant.tenant_id !== tokenRow.tenant_id) {
          return {
            status: 403,
            payload: { error: 'Forbidden: meshNodeId belongs to a different client tenant.' }
          };
        }
      }

      const existing = ((body.deviceId
        ? db
            .prepare(
              'SELECT id, device_role, device_role_manual, hardware_details_json, manufacturer, model, bios_version, agent_auth_token, agent_token_hash, lifecycle_state FROM devices WHERE id = ? AND tenant_id = ? LIMIT 1'
            )
            .get(String(body.deviceId), tokenRow.tenant_id)
        : null) ||
        (body.meshNodeId
          ? db
              .prepare(
                'SELECT id, device_role, device_role_manual, hardware_details_json, manufacturer, model, bios_version, agent_auth_token, agent_token_hash, lifecycle_state FROM devices WHERE mesh_node_id = ? AND tenant_id = ? LIMIT 1'
              )
              .get(String(body.meshNodeId), tokenRow.tenant_id)
          : null) ||
        db
          .prepare(
            'SELECT id, device_role, device_role_manual, hardware_details_json, manufacturer, model, bios_version, agent_auth_token, agent_token_hash, lifecycle_state FROM devices WHERE tenant_id = ? AND LOWER(hostname) = LOWER(?) LIMIT 1'
          )
          .get(tokenRow.tenant_id, hostname)) as any;

      // Guard against overwriting an already-enrolled active device (e.g. DC01 hostname collision with multi-use token)
      const isAlreadyActiveEnrolled =
        Boolean(existing) &&
        (existing.lifecycle_state || 'active') === 'active' &&
        Boolean(existing.agent_auth_token || existing.agent_token_hash);

      if (isAlreadyActiveEnrolled) {
        const existingPlain = existing.agent_auth_token ? decryptVaultSecret(existing.agent_auth_token) : '';
        const provesExistingToken = Boolean(
          existingAgentTokenHeader &&
            ((existingPlain && constantTimeEquals(existingAgentTokenHeader, existingPlain)) ||
              (existing.agent_token_hash &&
                (constantTimeEquals(computeAgentTokenHash(existingAgentTokenHeader), String(existing.agent_token_hash)) ||
                  constantTimeEquals(computeLegacyAgentTokenHash(existingAgentTokenHeader), String(existing.agent_token_hash)))))
        );
        const verifiedUser = getVerifiedNonMfaUser(request);
        const isReenrollRequested = Boolean(body.reEnroll || body.forceReenroll);
        if (
          !provesExistingToken &&
          isReenrollRequested &&
          request.auth?.authSource === 'cookie' &&
          String(request.headers['x-vitrine-csrf'] || '').trim() !== '1'
        ) {
          return {
            status: 403,
            payload: {
              error: 'Session security check failed. Please refresh the page and try again.',
              code: 'CSRF_REQUIRED'
            }
          };
        }
        const cookieCsrfOk =
          request.auth?.authSource !== 'cookie' ||
          String(request.headers['x-vitrine-csrf'] || '').trim() === '1';
        const hasTechReenrollAuth =
          Boolean(
            verifiedUser &&
              !request.auth?.isApiKey &&
              cookieCsrfOk &&
              isTechnicianOrAbove(verifiedUser.role) &&
              hasUserPermission(verifiedUser, 'devices:manage') &&
              canUserAccessTenant(verifiedUser, tokenRow.tenant_id) &&
              isReenrollRequested
          ) || tokenRow.technician === 'ms2-companion-push' || tokenRow.technician === 'quicksupport-promote';

        if (!provesExistingToken && !hasTechReenrollAuth) {
          return {
            status: 409,
            payload: {
              error:
                'An active enrolled device with this hostname or identifier already exists. Provide the existing x-vitrine-agent-token header or technician re-enrollment authorization.'
            }
          };
        }
      }

      // Atomically verify & increment token use_count inside the immediate DB transaction
      const claimTokenRes = db
        .prepare(
          `UPDATE installer_audit_log
           SET redeemed_at = CURRENT_TIMESTAMP,
               use_count = COALESCE(use_count, 0) + 1
           WHERE id = ? AND (COALESCE(max_uses, 1) = 0 OR COALESCE(use_count, 0) < COALESCE(max_uses, 1))`
        )
        .run(tokenRow.id);
      if (claimTokenRes.changes === 0) {
        return {
          status: 401,
          payload: { error: 'Deployment token has already reached its maximum enrollment limit.' }
        };
      }

      // A QuickSupport session made permanent: the temporary QuickSupport device record is retired
      // now that the machine has re-enrolled as a standard device.
      if (tokenRow.technician === 'quicksupport-promote' && tokenRow.ticket_number) {
        const promotedQs = db
          .prepare('SELECT id, promoted_device_id FROM quicksupport_sessions WHERE session_code = ? LIMIT 1')
          .get(tokenRow.ticket_number) as { id?: string; promoted_device_id?: string } | undefined;
        if (promotedQs?.promoted_device_id) {
          retiredQsDeviceIdToDisconnect = promotedQs.promoted_device_id;
          db.prepare(
            "UPDATE devices SET lifecycle_state = 'archived', status = 'offline', ws_connected = 0 WHERE id = ? AND device_scope = 'quicksupport'"
          ).run(promotedQs.promoted_device_id);
          // Mark any pending/dispatched permanent-promotion task on the retired QuickSupport device
          // completed immediately; once archived, the temporary agent may exit before its task
          // result POST lands (or arrive after archival).
          const promoteDoneMsg = 'PROMOTED_PERMANENT_SERVICE: re-enrolled as a standard managed device';
          db.prepare(`
            UPDATE agent_tasks
            SET status = 'completed',
                exit_code = 0,
                stdout = CASE WHEN stdout IS NULL OR stdout = '' THEN ? ELSE stdout END,
                result_json = COALESCE(result_json, ?),
                completed_at = CURRENT_TIMESTAMP
            WHERE device_id = ?
              AND task_type = 'elevate_session'
              AND status IN ('pending', 'dispatched')
              AND payload_json LIKE '%"promote_permanent_service"%'
          `).run(
            promoteDoneMsg,
            JSON.stringify({ stdout: promoteDoneMsg, stderr: '', exitCode: 0, durationMs: 0 }),
            promotedQs.promoted_device_id
          );
        }
        if (promotedQs?.id) {
          db.prepare(`
            UPDATE quicksupport_sessions
            SET status = 'promoted_permanent', promote_authorized_until = NULL
            WHERE id = ?
          `).run(promotedQs.id);
        }
      }

      const rawAgentToken = crypto.randomBytes(32).toString('hex');
      const encryptedAgentToken = encryptVaultSecret(rawAgentToken);
      const agentTokenHash = computeAgentTokenHash(rawAgentToken);

      const deviceId = (existing as { id: string } | undefined)?.id || `dev-${crypto.randomUUID().slice(0, 8)}`;

      const tokenRoleRaw = String(tokenRow.device_role || '').trim();
      const tokenRoleLower = tokenRoleRaw.toLowerCase();
      const isExplicitManualTokenRole = Boolean(
        tokenRoleRaw && tokenRoleLower !== 'auto' && tokenRoleLower !== 'auto-detect' && tokenRoleLower !== 'workstation'
      );

      const mergedEnrollHwJson = mergeHardwareDetailsJson(existing?.hardware_details_json, body.hardwareDetails || null);
      const roleSignals = extractSignalsFromHardwareDetails(mergedEnrollHwJson, {
        os_type: normalizedOs,
        os_version: body.osVersion || null,
        manufacturer: body.manufacturer || existing?.manufacturer || null,
        model: body.model || existing?.model || null,
        bios_version: body.biosVersion || existing?.bios_version || null
      });
      const inferredEnrollRole =
        inferDeviceRole(roleSignals) ||
        (body.deviceRole && !isAutoRolePlaceholder(body.deviceRole) ? String(body.deviceRole).trim() : '') ||
        'Workstation';

      if (existing) {
        const nextRole = isExplicitManualTokenRole
          ? tokenRoleRaw
          : shouldAutoUpdateDeviceRole(existing.device_role, existing.device_role_manual, inferredEnrollRole)
            ? inferredEnrollRole
            : existing.device_role;
        const nextRoleManual = isExplicitManualTokenRole ? 1 : Number(existing.device_role_manual || 0);

        db.prepare(`
          UPDATE devices
          SET status = CASE WHEN quarantined = 1 THEN 'isolated' ELSE 'online' END,
              os_type = ?,
              ip_address = COALESCE(?, ip_address),
              public_ip = COALESCE(NULLIF(?, ''), public_ip),
              os_version = COALESCE(?, os_version),
              manufacturer = COALESCE(NULLIF(?, ''), manufacturer),
              model = COALESCE(NULLIF(?, ''), model),
              bios_version = COALESCE(NULLIF(?, ''), bios_version),
              cpu_model = COALESCE(NULLIF(?, ''), cpu_model),
              cpu_cores = COALESCE(?, cpu_cores),
              serial_number = COALESCE(NULLIF(?, ''), serial_number),
              device_role = ?,
              device_role_manual = ?,
              hardware_details_json = ?,
              companion_installed = 1,
              companion_deploy_pending = 0,
              agent_binary_variant = COALESCE(NULLIF(?, ''), agent_binary_variant),
              agent_auth_token = ?,
              agent_token_hash = ?,
              last_seen = CURRENT_TIMESTAMP
          WHERE id = ? AND tenant_id = ?
        `).run(
          normalizedOs,
          safeIpAddress,
          enrollPublicIp,
          body.osVersion || null,
          body.manufacturer || '',
          body.model || '',
          body.biosVersion || '',
          body.cpuModel || '',
          body.cpuCores != null && Number.isFinite(Number(body.cpuCores)) ? Number(body.cpuCores) : null,
          body.serialNumber || '',
          nextRole,
          nextRoleManual,
          mergedEnrollHwJson,
          enrollVariant,
          encryptedAgentToken,
          agentTokenHash,
          deviceId,
          tokenRow.tenant_id
        );
        handleAgentCheckInOrWake(deviceId, 'reinstall_agent');
      } else {
        const initialRole = isExplicitManualTokenRole ? tokenRoleRaw : inferredEnrollRole;
        const initialManual = isExplicitManualTokenRole ? 1 : 0;

        db.prepare(`
          INSERT INTO devices (
            id, mesh_node_id, tenant_id, site_id, hostname, os_type, os_version, os_build,
            ip_address, public_ip, mac_address, status, device_role, device_role_manual, manufacturer, model, bios_version, cpu_model, cpu_cores,
            ram_total_gb, disk_total_gb, disk_free_gb, serial_number, hardware_details_json, companion_installed, agent_binary_variant, agent_auth_token, agent_token_hash,
            smart_status, tpm_version
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'Unknown', '')
        `).run(
          deviceId,
          body.meshNodeId || `node//${deviceId}`,
          tokenRow.tenant_id,
          tokenRow.site_id || null,
          hostname,
          normalizedOs,
          body.osVersion || 'Unknown OS',
          body.osBuild || '',
          safeIpAddress || '0.0.0.0',
          enrollPublicIp,
          safeMacAddress || '00:00:00:00:00:00',
          initialRole,
          initialManual,
          body.manufacturer || '',
          body.model || '',
          body.biosVersion || '',
          body.cpuModel || 'Unknown CPU',
          Number(body.cpuCores || 0),
          Number(body.ramTotalGb || 0),
          Number(body.diskTotalGb || 0),
          Number(body.diskFreeGb || 0),
          body.serialNumber || '',
          mergedEnrollHwJson,
          enrollVariant,
          encryptedAgentToken,
          agentTokenHash
        );
      }

      db.prepare('UPDATE installer_audit_log SET redeemed_device_id = ? WHERE id = ?').run(deviceId, tokenRow.id);

      return {
        status: 200,
        payload: {
          success: true,
          deviceId,
          agentToken: rawAgentToken,
          updateSigningKey: getUpdateSigningPublicKey()
        }
      };
    });

    const outcome = enrollTx.immediate();
    if (outcome.status === 200 && retiredQsDeviceIdToDisconnect) {
      agentSocketHub.disconnectDevice(retiredQsDeviceIdToDisconnect, 4010, 'QuickSupport promoted to permanent agent');
    }
    if (outcome.status === 200 && outcome.payload?.deviceId) {
      const itflowCfg = getItflowRuntimeConfig();
      if (itflowCfg.enabled && itflowCfg.options.autoSyncNewDevices) {
        syncDeviceAssetToItflow(outcome.payload.deviceId).catch(() => {});
      }
    }
    return reply.status(outcome.status).send(outcome.payload);
  });

  // ============================================================================
  // Safe Public Portal Config (Zero Secrets Exposed)
  // ============================================================================
  server.get('/api/public/portal-config', async () => {
    const row = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const qsPolicy = (db
      .prepare(
        "SELECT tray_brand_name, tray_icon_url, tray_theme_mode, tray_tooltip FROM policies WHERE id = 'pol-quicksupport' OR tier = 'quicksupport' LIMIT 1"
      )
      .get() || {}) as any;
    const qsBrandName = String(qsPolicy.tray_brand_name || '').trim() || row.brand_name || 'Vitrine RMM';
    const qsIconUrl = String(qsPolicy.tray_icon_url || '').trim() || row.brand_logo_url || '/branding/logo.png';
    const qsThemeMode =
      qsPolicy.tray_theme_mode === 'light' || qsPolicy.tray_theme_mode === 'dark' || qsPolicy.tray_theme_mode === 'system'
        ? qsPolicy.tray_theme_mode
        : row.theme_mode || 'system';
    return {
      brand_name: row.brand_name || 'Vitrine RMM',
      brand_logo_url: row.brand_logo_url || '/branding/logo.png',
      primary_color: row.primary_color || '#00f2fe',
      glass_blur_level: row.glass_blur_level || 'high',
      theme_mode: row.theme_mode || 'system',
      quicksupport_enabled: Boolean(row.quicksupport_enabled ?? 1),
      quicksupport_require_tech_code: Boolean(row.quicksupport_require_tech_code),
      quicksupport_url_path: row.quicksupport_url_path || '/remote',
      quicksupport_custom_domain: row.quicksupport_custom_domain || '',
      quicksupport_brand_name: qsBrandName,
      quicksupport_icon_url: qsIconUrl,
      quicksupport_theme_mode: qsThemeMode,
      code_signing_enabled: Boolean(row.code_signing_enabled),
      enabled_modules: getEnabledModules(),
      ...(() => {
        const tlsPin = resolveActiveTlsPinFromSettings(row);
        return {
          tlsPinnedPubKey: tlsPin.pinnedPubKey,
          tlsAllowSelfSigned: tlsPin.allowSelfSigned
        };
      })()
    };
  });
}
