import fs from 'fs';
import { runOsvVulnerabilitySweep } from '../vulnerability/osv.js';
import path from 'path';
import crypto from 'crypto';
import { db, RECORDINGS_DIR_PATH } from '../../db/index.js';
import { rotateLapsPasswordVerifiedAsync } from '../laps/index.js';
import { sweepPendingOffboards } from '../offboarding/index.js';
import { backupService, registerDatabaseSwapHooks } from '../backup/index.js';
import { buildScheduledResticBackupCommand } from '../backup/endpointBackups.js';
import {
  evaluateFleetAlertConditions,
  isEntityInMaintenanceSuppression,
  resolveEffectiveDevicePolicy,
  syncTicketWithExternalPsas
} from '../policy/index.js';
import { computeNextCronRunIso, executeScheduledAutomationNow, matchesCronExpression } from '../automation/index.js';
import { quoteBashLiteral, quotePowerShellLiteral } from '../agent/installerGenerator.js';
import { agentSocketHub } from '../agent/socketHub.js';
import { deviceExecutor } from '../agent/deviceExecutor.js';
import { pruneTelemetryHistory, recordDeviceAvailabilityTransition } from '../telemetry/index.js';
import { decryptVaultSecret, encryptVaultSecret } from '../vault/index.js';
import { codeSigningService } from '../signing/index.js';
import { sendHealthDigestSummaryIfDue } from '../smtp/index.js';
import { dispatchScheduledQbrReportsIfDue } from '../reports/qbrPdf.js';
import { evaluateScheduledAgentUpdates } from '../updater/agentRollout.js';
import { addItflowTicketNote, getItflowRuntimeConfig, pullItflowTicketUpdates, syncAllItflowAssets } from '../itflow/index.js';
import { anchorAuditChainTip } from '../audit/index.js';
import { sweepExpiredJitElevationGrants } from '../compliance/jitElevation.js';
import { parseUtcSqlTimestampMs } from '../../utils/time.js';
import {
  computeNextRebootRunIso,
  formatRebootScheduleSummary,
  parseStoredRebootSchedule
} from './rebootSchedule.js';

let fastTimer: ReturnType<typeof setInterval> | null = null;
let conditionTimer: ReturnType<typeof setInterval> | null = null;
let tickInProgress = false;
let conditionTickInProgress = false;
let itflowAssetSyncInProgress = false;
let itflowTicketPullInProgress = false;
let auditAnchorInProgress = false;
let telemetrySampleInProgress = false;
let scheduledBackupInProgress = false;
const inFlightAutomationIds = new Set<string>();
let lastItflowTicketPullAtMs = 0;
let lastHourlyTelemetryPruneMs = 0;
let lastDailyOpsPruneMs = 0;
let schedulerPausedForDbSwap = false;

// Ensure atomic SQLite restores pause background ticks and drain active ticks cleanly
registerDatabaseSwapHooks(
  async () => {
    schedulerPausedForDbSwap = true;
    const deadline = Date.now() + 10_000;
    while (
      Date.now() < deadline &&
      (tickInProgress ||
        conditionTickInProgress ||
        scheduledBackupInProgress ||
        telemetrySampleInProgress ||
        itflowAssetSyncInProgress ||
        itflowTicketPullInProgress ||
        auditAnchorInProgress ||
        inFlightAutomationIds.size > 0)
    ) {
      await new Promise((r) => setTimeout(r, 50));
    }
  },
  () => {
    schedulerPausedForDbSwap = false;
  }
);

const hourlyWatchdogRuns = new Map<string, { hourBucket: number; count: number }>();
const monitorCooldownMap = new Map<string, number>();

function parseSafePathsArray(
  rawJson: string | null | undefined,
  isWindows: boolean,
  fallbackDefaults: string[]
): string[] {
  try {
    const parsed = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
    if (Array.isArray(parsed)) {
      const valid = parsed
        .filter(
          (p): p is string =>
            typeof p === 'string' &&
            p.trim().length > 0 &&
            !/[\0\r\n]/.test(p) &&
            !p.trim().startsWith('-')
        )
        .map((p) => p.trim());
      const filtered = isWindows
        ? valid.filter((p) => /^[a-zA-Z]:\\|^\\\\/.test(p))
        : valid.filter((p) => p.startsWith('/'));
      if (filtered.length > 0) return filtered;
    }
  } catch {}
  return fallbackDefaults;
}

function parseSafeExcludeGlobs(rawJson: string | null | undefined, fallbackDefaults: string[] = []): string[] {
  try {
    const parsed = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
    if (Array.isArray(parsed)) {
      const valid = parsed
        .filter(
          (p): p is string =>
            typeof p === 'string' &&
            p.trim().length > 0 &&
            !/[\0\r\n]/.test(p) &&
            !p.trim().startsWith('-')
        )
        .map((p) => p.trim())
        .slice(0, 100);
      return valid;
    }
  } catch {}
  return fallbackDefaults;
}

function buildBackupJobCommand(
  device: { id: string; tenant_id?: string | null; hostname?: string | null; os_type?: string | null },
  engineRaw: string | undefined,
  targetRepoRaw: string | undefined,
  includePathsJson: string | undefined,
  jobId: string,
  excludePathsJson?: string | null,
  hasResticPassword = false,
  retentionDays = 7
): {
  code: string;
  shell: 'powershell' | 'bash';
  includePaths: string[];
  excludePaths: string[];
  encryptedEnv?: Record<string, string>;
} {
  const isWindows = String(device.os_type || '').toLowerCase() === 'windows';
  const engine = String(engineRaw || 'restic').toLowerCase();
  const targetRepo = String(targetRepoRaw || '').trim();
  const includePaths = parseSafePathsArray(includePathsJson, isWindows, isWindows ? ['C:\\Users'] : ['/etc', '/home']);
  const excludePaths = parseSafeExcludeGlobs(excludePathsJson, []);
  const safeJobSlug = jobId.replace(/[^a-zA-Z0-9_-]/g, '');

  if (engine === 'restic') {
    const resticCmd = buildScheduledResticBackupCommand({
      device,
      targetRepoRaw: targetRepo,
      includePaths,
      excludePaths,
      retentionDays,
      hasPolicyPassword: hasResticPassword
    });
    return {
      ...resticCmd,
      includePaths,
      excludePaths
    };
  }

  if (isWindows) {
    if (engine === 'vss' || !targetRepo) {
      return {
        code: `vssadmin list shadows`,
        shell: 'powershell',
        includePaths,
        excludePaths
      };
    }
    const quotedArchive = quotePowerShellLiteral(`C:\\ProgramData\\VitrineBackup-${safeJobSlug}.zip`);
    const quotedPaths = includePaths.map((p) => quotePowerShellLiteral(p)).join(', ');
    return {
      code: `Compress-Archive -Path @(${quotedPaths}) -DestinationPath ${quotedArchive} -Force -ErrorAction Stop; Write-Output "Snapshot saved: ${safeJobSlug}"`,
      shell: 'powershell',
      includePaths,
      excludePaths
    };
  }

  // POSIX (Linux / macOS) fallback tar archive
  const quotedPaths = includePaths.map((p) => quoteBashLiteral(p)).join(' ');
  const tarExcludeArgs = excludePaths.map((p) => `--exclude=${quoteBashLiteral(p)}`).join(' ');
  const archiveDest = targetRepo
    ? quoteBashLiteral(`${targetRepo.replace(/\/+$/, '')}/vitrine-snap-${safeJobSlug}.tar.gz`)
    : quoteBashLiteral(`/tmp/vitrine-snap-${safeJobSlug}.tar.gz`);
  const tarExPart = tarExcludeArgs ? `${tarExcludeArgs} ` : '';
  const cleanupTail = targetRepo ? '' : ` && rm -f ${archiveDest}`;
  return {
    code: `tar -czf ${archiveDest} ${tarExPart}-- ${quotedPaths} 2>/dev/null && ls -lh ${archiveDest}${cleanupTail}`,
    shell: 'bash',
    includePaths,
    excludePaths
  };
}

/**
 * Marks devices offline when they have stopped checking in.
 *
 * Agents report over HTTP check-ins (every telemetry interval) and native agents also
 * hold a WebSocket. A device is considered offline when it has no live WebSocket and
 * its last check-in is older than 3x the longest configured telemetry interval
 * (minimum 5 minutes). Without this sweep, dead or never-started agents stayed
 * "online" forever, which hid them from offline alerts and inflated availability.
 * Override with VITRINE_OFFLINE_AFTER_SEC.
 */
export function getDeviceRetryPollIntervalSec(_deviceId?: string): number {
  let pollSec = 60;
  try {
    const row = db
      .prepare("SELECT telemetry_interval_sec FROM policies WHERE tier = 'global' LIMIT 1")
      .get() as { telemetry_interval_sec?: number } | undefined;
    if (row?.telemetry_interval_sec && Number.isFinite(Number(row.telemetry_interval_sec))) {
      pollSec = Math.max(15, Math.min(3600, Number(row.telemetry_interval_sec)));
    }
  } catch {}
  return Math.min(60, Math.max(5, Math.round(pollSec / 4)));
}

export function resolveOfflineThresholdSec(): number {
  const override = Number(process.env.VITRINE_OFFLINE_AFTER_SEC || '');
  if (Number.isFinite(override) && override >= 60) return Math.floor(override);
  let maxInterval = 60;
  try {
    const row = db.prepare('SELECT MAX(telemetry_interval_sec) AS m FROM policies').get() as { m?: number } | undefined;
    if (row?.m && Number.isFinite(Number(row.m))) maxInterval = Math.max(15, Number(row.m));
  } catch {}
  const retryStep = Math.min(60, Math.max(5, Math.round(maxInterval / 4)));
  return Math.max(90, Math.min(3600, Math.ceil(maxInterval + retryStep * 2)));
}

export function sweepStaleDeviceStatus(
  thresholdSec = resolveOfflineThresholdSec(),
  opts?: { reconcileDisconnectedWs?: boolean }
): { markedOffline: string[] } {
  const markedOffline: string[] = [];
  try {
    const reconcileWs = Boolean(opts?.reconcileDisconnectedWs);
    const stale = reconcileWs
      ? (db
          .prepare(
            `SELECT id, ws_connected FROM devices
              WHERE status = 'online'
                AND COALESCE(lifecycle_state, 'active') = 'active'
                AND julianday(COALESCE(last_seen, created_at)) < julianday('now') - (? / 86400.0)`
          )
          .all(thresholdSec) as Array<{ id: string; ws_connected?: number | null }>)
      : (db
          .prepare(
            `SELECT id, ws_connected FROM devices
              WHERE status = 'online'
                AND COALESCE(ws_connected, 0) = 0
                AND COALESCE(lifecycle_state, 'active') = 'active'
                AND julianday(COALESCE(last_seen, created_at)) < julianday('now') - (? / 86400.0)`
          )
          .all(thresholdSec) as Array<{ id: string; ws_connected?: number | null }>);
    const mark = reconcileWs
      ? db.prepare("UPDATE devices SET status = 'offline', ws_connected = 0 WHERE id = ? AND status = 'online'")
      : db.prepare("UPDATE devices SET status = 'offline' WHERE id = ? AND status = 'online'");
    for (const row of stale) {
      if (agentSocketHub.isConnected(row.id)) continue;
      if (mark.run(row.id).changes > 0) {
        markedOffline.push(row.id);
        recordDeviceAvailabilityTransition(row.id, 'offline');
      }
    }
  } catch (err) {
    console.error('[Scheduler] Stale device status sweep failed:', err);
  }
  return { markedOffline };
}

/**
 * Script runs queued for a device that never picks them up used to stay
 * "Queued (Companion)" forever. Queued (never dispatched) script tasks older
 * than the expiry window are marked failed, and their execution record is
 * updated so the operator sees why. Default 24 hours; override with
 * VITRINE_SCRIPT_TASK_EXPIRE_SEC (minimum 10 minutes).
 */
export function expireStaleQueuedScriptTasks(
  expireAfterSec = (() => {
    const v = Number(process.env.VITRINE_SCRIPT_TASK_EXPIRE_SEC || '');
    return Number.isFinite(v) && v >= 600 ? Math.floor(v) : 24 * 3600;
  })()
): { expired: string[] } {
  const expired: string[] = [];
  try {
    // Purge any legacy queued live-telemetry scripts so offline devices never accumulate phantom script tasks
    db.prepare(
      `DELETE FROM agent_tasks
       WHERE status = 'queued'
         AND task_type = 'script'
         AND payload_json LIKE '%__VJ_START__%'`
    ).run();
    const rows = db
      .prepare(
        `SELECT id, payload_json FROM agent_tasks
          WHERE status = 'queued'
            AND task_type = 'script'
            AND julianday(created_at) < julianday('now') - (? / 86400.0)`
      )
      .all(expireAfterSec) as Array<{ id: string; payload_json: string }>;
    const hours = Math.round((expireAfterSec / 3600) * 10) / 10;
    const msg = `Expired: the device did not pick up this script within ${hours} hour(s), so it was not run.`;
    const markTask = db.prepare(
      "UPDATE agent_tasks SET status = 'failed', exit_code = -1, stderr = ?, completed_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'queued'"
    );
    const markExec = db.prepare(
      "UPDATE script_executions SET status = 'Expired', exit_code = -1, output = ?, stderr = ? WHERE id = ? AND status LIKE 'Queued%'"
    );
    for (const row of rows) {
      if (markTask.run(msg, row.id).changes === 0) continue;
      expired.push(row.id);
      let executionId = '';
      try {
        executionId = String(JSON.parse(row.payload_json || '{}')?.executionId || '');
      } catch {}
      if (executionId) {
        try {
          markExec.run(msg, msg, executionId);
        } catch {}
      }
    }
  } catch (err) {
    console.error('[Scheduler] Queued script task expiry failed:', err);
  }
  return { expired };
}

export async function runMaintenanceAndLifecycleTick(options?: {
  nonBlockingBackground?: boolean;
}): Promise<{
  expiredMaintenanceCleared: number;
  lapsEvaluated: number;
  autoArchivedOffboards: number;
  scheduledBackupCreated: boolean;
  automationsTriggered: number;
}> {
  const nonBlocking = Boolean(options?.nonBlockingBackground);
  if (schedulerPausedForDbSwap) {
    return {
      expiredMaintenanceCleared: 0,
      lapsEvaluated: 0,
      autoArchivedOffboards: 0,
      scheduledBackupCreated: false,
      automationsTriggered: 0
    };
  }

  const now = new Date();
  const nowIso = now.toISOString();
  let expiredMaintenanceCleared = 0;
  let lapsEvaluated = 0;
  let autoArchivedOffboards = 0;
  let scheduledBackupCreated = false;
  let automationsTriggered = 0;

  // 0. Mark devices that stopped checking in as offline (and clear stale ws_connected flags)
  sweepStaleDeviceStatus(resolveOfflineThresholdSec(), { reconcileDisconnectedWs: true });
  expireStaleQueuedScriptTasks();

  // 1. Clear expired per-device maintenance_until flags & deactivate (do NOT delete!) completed maintenance windows
  try {
    const res = db
      .prepare(
        'UPDATE devices SET maintenance_until = NULL WHERE maintenance_until IS NOT NULL AND datetime(maintenance_until) <= datetime(?)'
      )
      .run(nowIso);
    expiredMaintenanceCleared += res.changes;

    db.prepare(
      'UPDATE maintenance_windows SET is_active = 0 WHERE is_active = 1 AND datetime(end_time) <= datetime(?)'
    ).run(nowIso);
  } catch {}

  // 2. Sweep pending offboard timeouts
  try {
    const sweep = sweepPendingOffboards();
    autoArchivedOffboards = sweep.autoArchivedCount;
  } catch {}

  // 3. Scheduled LAPS password expiry check & deferred online retry (verified live delivery before vault commit)
  try {
    const dueRows = db
      .prepare(`
        SELECT v.device_id
        FROM laps_vault v
        JOIN devices d ON d.id = v.device_id
        WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
          AND (
            (COALESCE(v.rotation_pending_online, 0) = 1 AND d.status = 'online')
            OR (
              COALESCE(v.rotation_pending_online, 0) = 0
              AND v.expires_at IS NOT NULL
              AND datetime(v.expires_at) <= datetime(?)
            )
          )
      `)
      .all(nowIso) as Array<{ device_id: string }>;

    for (const row of dueRows) {
      try {
        await rotateLapsPasswordVerifiedAsync(row.device_id, { actorUsername: 'scheduler' });
        lapsEvaluated++;
      } catch {}
    }
  } catch {}

  // 3b. Companion auto-deploy sweep for online MS2-managed devices queued after OOBE
  // 4. Prune expired auth sessions & aged session recordings (cleaning up .webm video files strictly inside RECORDINGS_DIR_PATH!)
  try {
    db.prepare('DELETE FROM auth_sessions WHERE datetime(expires_at) <= datetime(?)').run(nowIso);

    let retentionDays = 90;
    try {
      const settingsRow = db
        .prepare('SELECT session_recording_retention_days FROM settings WHERE id = 1')
        .get() as { session_recording_retention_days?: number } | undefined;
      if (settingsRow?.session_recording_retention_days && settingsRow.session_recording_retention_days > 0) {
        retentionDays = settingsRow.session_recording_retention_days;
      } else {
        const globalPol = db
          .prepare("SELECT session_recording_retention_days FROM policies WHERE tier = 'global' LIMIT 1")
          .get() as { session_recording_retention_days?: number } | undefined;
        if (globalPol?.session_recording_retention_days && globalPol.session_recording_retention_days > 0) {
          retentionDays = globalPol.session_recording_retention_days;
        }
      }
    } catch {}
    const cutoffIso = new Date(Date.now() - retentionDays * 86400 * 1000).toISOString();
    const expiredRecs = db
      .prepare('SELECT id, video_path, file_path FROM session_recordings WHERE datetime(created_at) <= datetime(?)')
      .all(cutoffIso) as Array<{ id: string; video_path?: string | null; file_path?: string | null }>;

    const realRecordingsRoot = fs.existsSync(RECORDINGS_DIR_PATH) ? fs.realpathSync(RECORDINGS_DIR_PATH) : null;
    const unlinkRecordingFileSafely = (candidatePath: string | null | undefined) => {
      if (!candidatePath || !realRecordingsRoot || !fs.existsSync(candidatePath)) return;
      try {
        const rawStat = fs.lstatSync(candidatePath);
        if (rawStat.isSymbolicLink()) return;
        const resolved = fs.realpathSync(candidatePath);
        if (
          resolved.startsWith(realRecordingsRoot + path.sep) &&
          !fs.lstatSync(resolved).isSymbolicLink() &&
          fs.statSync(resolved).isFile()
        ) {
          fs.unlinkSync(resolved);
        }
      } catch {}
    };

    for (const rec of expiredRecs) {
      const uniquePaths = new Set([rec.video_path, rec.file_path].filter(Boolean));
      for (const recPath of uniquePaths) {
        unlinkRecordingFileSafely(recPath);
      }
      db.prepare('DELETE FROM session_recordings WHERE id = ?').run(rec.id);
    }

    const nowMs = Date.now();
    if (nowMs - lastHourlyTelemetryPruneMs >= 3600_000) {
      lastHourlyTelemetryPruneMs = nowMs;
      pruneTelemetryHistory();
    }
    if (nowMs - lastDailyOpsPruneMs >= 24 * 3600_000) {
      lastDailyOpsPruneMs = nowMs;
      const safePrune = (label: string, sql: string) => {
        try {
          db.prepare(sql).run();
        } catch (err) {
          console.warn(`[Scheduler] Daily retention prune failed for ${label}:`, err instanceof Error ? err.message : err);
        }
      };
      safePrune('agent_tasks', "DELETE FROM agent_tasks WHERE status IN ('completed', 'failed') AND datetime(created_at) <= datetime('now', '-30 days')");
      safePrune('script_executions', "DELETE FROM script_executions WHERE datetime(executed_at) <= datetime('now', '-90 days')");
      safePrune('alert_incidents', "DELETE FROM alert_incidents WHERE status = 'resolved' AND resolved_at IS NOT NULL AND datetime(resolved_at) <= datetime('now', '-90 days')");
      safePrune('quicksupport_sessions', "DELETE FROM quicksupport_sessions WHERE status != 'waiting' AND datetime(created_at) <= datetime('now', '-30 days')");
      safePrune('guest_access_grants', "DELETE FROM guest_access_grants WHERE datetime(expires_at) <= datetime('now', '-30 days')");
      safePrune('remote_consent_requests', "DELETE FROM remote_consent_requests WHERE status != 'pending' AND datetime(created_at) <= datetime('now', '-30 days')");
      safePrune('installer_audit_log', "DELETE FROM installer_audit_log WHERE datetime(downloaded_at) <= datetime('now', '-180 days')");
      safePrune('notifications', "DELETE FROM notifications WHERE datetime(created_at) <= datetime('now', '-90 days')");
      safePrune('network_history', "DELETE FROM network_history WHERE disconnected_at IS NOT NULL AND datetime(disconnected_at) <= datetime('now', '-90 days')");
      safePrune('hardware_history', "DELETE FROM hardware_history WHERE COALESCE(acknowledged, 0) = 1 AND datetime(timestamp) <= datetime('now', '-180 days')");
      safePrune('remediation_logs', "DELETE FROM remediation_logs WHERE datetime(executed_at) <= datetime('now', '-90 days')");
      safePrune('user_email_tokens', "DELETE FROM user_email_tokens WHERE datetime(expires_at) <= datetime('now', '-7 days')");
      safePrune('osv_query_cache', "DELETE FROM osv_query_cache WHERE datetime(checked_at) <= datetime('now', '-30 days')");
      safePrune('osv_vuln_cache', "DELETE FROM osv_vuln_cache WHERE datetime(fetched_at) <= datetime('now', '-90 days')");
      safePrune('approval_requests', "DELETE FROM approval_requests WHERE status != 'pending' AND datetime(created_at) <= datetime('now', '-180 days')");
      safePrune('device_banner_acks', "DELETE FROM device_banner_acks WHERE datetime(created_at) <= datetime('now', '-90 days')");
    }
  } catch {}

  // 4c. Periodic ITFlow Asset Sync (respecting configured interval)
  try {
    const itfCfg = getItflowRuntimeConfig();
    if (itfCfg.enabled && itfCfg.apiBase && itfCfg.apiKey && !itflowAssetSyncInProgress) {
      const lastMs = itfCfg.lastAssetSyncAt ? parseUtcSqlTimestampMs(String(itfCfg.lastAssetSyncAt)) : 0;
      const intervalMs = Math.max(5, Number(itfCfg.syncIntervalMin || 60)) * 60_000;
      if (!lastMs || Number.isNaN(lastMs) || Date.now() - lastMs >= intervalMs) {
        itflowAssetSyncInProgress = true;
        const runAssetSync = async () => {
          try {
            await syncAllItflowAssets({ force: false });
          } catch {
          } finally {
            itflowAssetSyncInProgress = false;
          }
        };
        if (nonBlocking) {
          void runAssetSync();
        } else {
          await runAssetSync();
        }
      }
    }
  } catch {}

  // 4d. Periodic Bidirectional ITFlow Ticket & Reply Pull (every 5 minutes)
  try {
    const itfCfg = getItflowRuntimeConfig();
    if (
      itfCfg.enabled &&
      itfCfg.apiBase &&
      itfCfg.apiKey &&
      !itflowTicketPullInProgress &&
      Date.now() - lastItflowTicketPullAtMs >= 5 * 60_000
    ) {
      itflowTicketPullInProgress = true;
      lastItflowTicketPullAtMs = Date.now();
      const runTicketPull = async () => {
        try {
          await pullItflowTicketUpdates();
        } catch {
        } finally {
          itflowTicketPullInProgress = false;
        }
      };
      if (nonBlocking) {
        void runTicketPull();
      } else {
        await runTicketPull();
      }
    }
  } catch {}

  // 4e. Periodic External Audit Chain Anchoring
  try {
    const anchorCfg = db
      .prepare(
        'SELECT audit_anchor_enabled, audit_anchor_url, siem_endpoint_url, audit_anchor_interval_min, last_audit_anchor_at FROM settings WHERE id = 1'
      )
      .get() as
      | {
          audit_anchor_enabled?: number;
          audit_anchor_url?: string;
          siem_endpoint_url?: string;
          audit_anchor_interval_min?: number;
          last_audit_anchor_at?: string | null;
        }
      | undefined;

    if (
      anchorCfg &&
      Number(anchorCfg.audit_anchor_enabled || 0) === 1 &&
      (String(anchorCfg.audit_anchor_url || '').trim() || String(anchorCfg.siem_endpoint_url || '').trim()) &&
      !auditAnchorInProgress
    ) {
      const intervalMin = Math.max(5, Math.min(10080, Number(anchorCfg.audit_anchor_interval_min || 60)));
      const lastAnchorMs = anchorCfg.last_audit_anchor_at
        ? parseUtcSqlTimestampMs(String(anchorCfg.last_audit_anchor_at))
        : 0;
      if (!lastAnchorMs || Number.isNaN(lastAnchorMs) || Date.now() - lastAnchorMs >= intervalMin * 60_000) {
        auditAnchorInProgress = true;
        const runAuditAnchor = async () => {
          try {
            await anchorAuditChainTip('system:scheduler', 'scheduled');
          } catch {
          } finally {
            auditAnchorInProgress = false;
          }
        };
        if (nonBlocking) {
          void runAuditAnchor();
        } else {
          await runAuditAnchor();
        }
      }
    }
  } catch {}

  // 5. Drift-Free Scheduled Backup Execution & Offsite Sync
  try {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    if (settings.is_onboarded && settings.backup_schedule_enabled && !scheduledBackupInProgress) {
      const freq: string = settings.backup_schedule_frequency || 'daily';
      const targetTime: string = settings.backup_schedule_time || '02:00';
      const [targetH, targetM] = targetTime.split(':').map((n: string) => parseInt(n, 10) || 0);

      const lastRow = db
        .prepare("SELECT created_at FROM system_backups WHERE trigger_type = 'scheduled' ORDER BY created_at DESC LIMIT 1")
        .get() as { created_at?: string } | undefined;
      const lastMsRaw = lastRow?.created_at ? parseUtcSqlTimestampMs(lastRow.created_at) : NaN;
      const lastMs = Number.isFinite(lastMsRaw) ? lastMsRaw : 0;
      const lastDateObj = lastMs > 0 ? new Date(lastMs) : null;

      const todayTarget = new Date(now);
      todayTarget.setHours(targetH, targetM, 0, 0);

      let shouldRunBackup = false;
      if (freq === 'hourly') {
        shouldRunBackup = Date.now() - lastMs >= 58 * 60 * 1000;
      } else if (freq === 'weekly') {
        shouldRunBackup = Date.now() - lastMs >= 6.95 * 24 * 3600 * 1000 && now.getTime() >= todayTarget.getTime();
      } else {
        // Exact calendar-day comparison prevents daily 23h schedule drift!
        const sameCalendarDay =
          lastDateObj &&
          lastDateObj.getFullYear() === now.getFullYear() &&
          lastDateObj.getMonth() === now.getMonth() &&
          lastDateObj.getDate() === now.getDate();
        shouldRunBackup = !sameCalendarDay && now.getTime() >= todayTarget.getTime();
      }

      if (shouldRunBackup) {
        scheduledBackupInProgress = true;
        const runScheduledBackup = async () => {
          try {
            await backupService.createBackupAsync({
              triggerType: 'scheduled',
              notes: `Automated ${freq} scheduled backup`
            });
            scheduledBackupCreated = true;
            if (settings.backup_offsite_enabled) {
              const syncRes = await backupService.syncAllToOffsiteVault(false);
              if (syncRes && !syncRes.success && syncRes.errors?.length) {
                console.error('[Scheduler] Scheduled offsite backup sync errors:', syncRes.errors.join('; '));
              }
            }
          } catch (err) {
            console.error('[Scheduler] Scheduled system backup failed:', err);
          } finally {
            scheduledBackupInProgress = false;
          }
        };
        if (nonBlocking) {
          scheduledBackupCreated = true;
          void runScheduledBackup();
        } else {
          await runScheduledBackup();
        }
      }
    }
  } catch (err) {
    console.error('[Scheduler] Scheduled system backup sweep error:', err);
  }

  // 6. Execute Scheduled Cron Automations (`scheduled_automations`) with `next_run_at` tracking & missed-minute catchup
  try {
    const automations = db
      .prepare('SELECT * FROM scheduled_automations WHERE enabled = 1')
      .all() as Array<any>;

    const pendingExecs: Promise<void>[] = [];
    for (const auto of automations) {
      if (inFlightAutomationIds.has(auto.id)) continue;

      if (auto.last_run_at) {
        const lastRunMs = parseUtcSqlTimestampMs(auto.last_run_at);
        if (!Number.isNaN(lastRunMs) && Date.now() - lastRunMs < 55_000) continue;
      }

      if (auto.schedule_type === 'once') {
        const runAtMs = auto.next_run_at ? parseUtcSqlTimestampMs(auto.next_run_at) : 0;
        if (runAtMs > 0 && Date.now() >= runAtMs && !auto.last_run_at) {
          db.prepare('UPDATE scheduled_automations SET enabled = 0, last_run_at = ? WHERE id = ?').run(nowIso, auto.id);
          automationsTriggered++;
          inFlightAutomationIds.add(auto.id);
          const p = executeScheduledAutomationNow(auto.id, 'scheduler')
            .then(() => undefined)
            .catch(() => undefined)
            .finally(() => {
              inFlightAutomationIds.delete(auto.id);
            });
          if (nonBlocking) void p;
          else pendingExecs.push(p);
        }
        continue;
      }

      const cronExpr = auto.cron_expression || auto.cron_expr || '0 3 * * *';
      const nextRunMs = auto.next_run_at ? parseUtcSqlTimestampMs(auto.next_run_at) : NaN;
      let isDue = false;
      if (Number.isFinite(nextRunMs)) {
        if (now.getTime() >= nextRunMs) {
          const missedByMs = now.getTime() - nextRunMs;
          const allowCatchup = auto.missed_run_catchup !== 0;
          if (!allowCatchup && missedByMs > 120_000) {
            db.prepare('UPDATE scheduled_automations SET next_run_at = ? WHERE id = ?').run(
              computeNextCronRunIso(cronExpr, now),
              auto.id
            );
            continue;
          }
          isDue = true;
        }
      } else {
        if (matchesCronExpression(cronExpr, now)) {
          isDue = true;
        } else {
          db.prepare('UPDATE scheduled_automations SET next_run_at = ? WHERE id = ?').run(
            computeNextCronRunIso(cronExpr, now),
            auto.id
          );
        }
      }

      if (isDue) {
        const nextIso = computeNextCronRunIso(cronExpr, now);
        db.prepare('UPDATE scheduled_automations SET last_run_at = ?, next_run_at = ? WHERE id = ?').run(
          nowIso,
          nextIso,
          auto.id
        );
        automationsTriggered++;
        inFlightAutomationIds.add(auto.id);
        const p = executeScheduledAutomationNow(auto.id, 'scheduler')
          .then(() => undefined)
          .catch(() => undefined)
          .finally(() => {
            inFlightAutomationIds.delete(auto.id);
          });
        if (nonBlocking) void p;
        else pendingExecs.push(p);
      }
    }
    if (!nonBlocking && pendingExecs.length > 0) {
      await Promise.allSettled(pendingExecs);
    }
  } catch {}

  // 6b. Execute Per-Device Recurring Reboot Schedules
  try {
    automationsTriggered += processScheduledDeviceReboots(now);
  } catch (err) {
    console.error('[Scheduler] Scheduled device reboot sweep failed:', err);
  }

  // 7. Execute Scheduled Endpoint Backup Policies (`backup_policies`) with cron catchup
  try {
    const bPolicies = db.prepare('SELECT * FROM backup_policies WHERE enabled = 1').all() as Array<any>;
    for (const bp of bPolicies) {
      const cronExpr = bp.schedule_cron || '0 1 * * *';
      let isPolicyDue = false;
      if (bp.last_run_at) {
        const lastRunMs = parseUtcSqlTimestampMs(bp.last_run_at);
        if (!Number.isNaN(lastRunMs)) {
          if (Date.now() - lastRunMs < 55_000) continue;
          const nextDueMs = Date.parse(computeNextCronRunIso(cronExpr, new Date(lastRunMs)));
          isPolicyDue = Number.isFinite(nextDueMs) ? now.getTime() >= nextDueMs : matchesCronExpression(cronExpr, now);
        } else {
          isPolicyDue = matchesCronExpression(cronExpr, now);
        }
      } else {
        isPolicyDue = matchesCronExpression(cronExpr, now);
      }
      if (!isPolicyDue) continue;

      try {
        db.prepare('UPDATE backup_policies SET last_run_at = ? WHERE id = ?').run(nowIso, bp.id);
      } catch {}

      const onlineDevs = db
        .prepare(
          "SELECT id, hostname, tenant_id, os_type FROM devices WHERE status = 'online' AND COALESCE(lifecycle_state, 'active') = 'active' AND (? IS NULL OR tenant_id = ?)"
        )
        .all(bp.tenant_id || null, bp.tenant_id || null) as Array<{
        id: string;
        hostname: string;
        tenant_id: string;
        os_type?: string;
      }>;

      const rawResticPass =
        bp.repository_password_encrypted ||
        bp.restic_password_encrypted ||
        bp.repo_password_encrypted ||
        bp.password_encrypted ||
        '';
      const resticPassword = rawResticPass ? decryptVaultSecret(rawResticPass) : '';
      const policyRepo = bp.target_repo || bp.repository_url || '';

      for (const dev of onlineDevs) {
        try {
          const eff = resolveEffectiveDevicePolicy(dev.id);
          if (eff.backupPolicyId !== bp.id) continue;
          const jobId = `bjob-${crypto.randomUUID()}`;
          const built = buildBackupJobCommand(
            dev,
            bp.engine,
            policyRepo,
            bp.include_paths_json,
            jobId,
            bp.exclude_paths_json,
            Boolean(resticPassword),
            Number(bp.retention_days || 7)
          );

          db.prepare(`
            INSERT INTO device_backup_jobs (id, device_id, policy_id, engine, status, details, started_at, executed_at, hostname)
            VALUES (?, ?, ?, ?, 'Queued', ?, ?, ?, ?)
          `).run(
            jobId,
            dev.id,
            bp.id,
            bp.engine || 'restic',
            `Scheduled backup policy: ${bp.name || bp.id}`,
            nowIso,
            nowIso,
            dev.hostname || dev.id
          );

          // Store encrypted secret reference inside agent_tasks; unwrap ONLY at live dispatch time (H9)
          const taskPayload = JSON.stringify({
            backupJobId: jobId,
            jobId,
            engine: bp.engine || 'restic',
            targetRepo: policyRepo,
            includePaths: built.includePaths,
            excludePaths: built.excludePaths,
            ...(resticPassword ? { resticPasswordEncrypted: encryptVaultSecret(resticPassword) } : {}),
            ...(built.encryptedEnv ? { encryptedEnv: built.encryptedEnv } : {}),
            shell: built.shell,
            language: built.shell,
            code: built.code
          });
          const taskId = `task-bak-${crypto.randomUUID()}`;
          try {
            db.prepare(`
              INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
              VALUES (?, ?, ?, 'backup_job', ?, 'queued')
            `).run(taskId, dev.id, dev.tenant_id, taskPayload);
          } catch {
            db.prepare(`
              INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status)
              VALUES (?, ?, 'backup_job', ?, 'queued')
            `).run(taskId, dev.id, taskPayload);
          }
          agentSocketHub.dispatchTaskIfConnected(dev.id, {
            id: taskId,
            task_type: 'backup_job',
            payload_json: taskPayload
          });
        } catch (devErr) {
          console.error(`[Scheduler] Failed scheduling backup policy ${bp.id} for device ${dev.id}:`, devErr);
        }
      }
    }
  } catch (err) {
    console.error('[Scheduler] Scheduled backup policies sweep failed:', err);
  }

  return {
    expiredMaintenanceCleared,
    lapsEvaluated,
    autoArchivedOffboards,
    scheduledBackupCreated,
    automationsTriggered
  };
}

export async function runSelfHealingWatchdogSweep(): Promise<void> {
  if (schedulerPausedForDbSwap) return;
  try {
    const hourBucket = Math.floor(Date.now() / 3600_000);
    // Prune stale hourly rate-limit buckets and expired cooldown entries (> 24h old)
    for (const [key, entry] of hourlyWatchdogRuns.entries()) {
      if (entry.hourBucket < hourBucket) {
        hourlyWatchdogRuns.delete(key);
      }
    }
    const staleCooldownCutoff = Date.now() - 24 * 3600_000;
    for (const [key, ts] of monitorCooldownMap.entries()) {
      if (ts < staleCooldownCutoff) {
        monitorCooldownMap.delete(key);
      }
    }

    const monitors = db.prepare('SELECT * FROM self_healing_monitors WHERE enabled = 1').all() as any[];
    if (monitors.length === 0) return;

    const onlineDevices = db
      .prepare(
        "SELECT id, hostname, tenant_id, os_type, maintenance_until, disk_total_gb, disk_free_gb, cpu_usage, ram_total_gb, ram_used_gb FROM devices WHERE status = 'online' AND COALESCE(lifecycle_state, 'active') = 'active'"
      )
      .all() as any[];

    const deviceServicesCache = new Map<string, ReturnType<typeof deviceExecutor.getServices>>();
    const getCachedServicesForSweep = (deviceId: string) => {
      let cached = deviceServicesCache.get(deviceId);
      if (!cached) {
        cached = deviceExecutor.getServices(deviceId);
        deviceServicesCache.set(deviceId, cached);
      }
      return cached;
    };

    const evalDeviceForMonitor = async (mon: any, scriptRow: any, dev: any) => {
      const condType = String(mon.condition_type || '').toLowerCase();
      const condValStr = String(mon.condition_value ?? mon.target_service ?? '').trim();
      const cooldownMs = Math.max(1, Number(mon.cooldown_min || 15)) * 60_000;

      if (mon.tenant_id && mon.tenant_id !== dev.tenant_id) return;
      if (isEntityInMaintenanceSuppression(dev.id, dev.tenant_id, dev.maintenance_until)) return;

      let eff: ReturnType<typeof resolveEffectiveDevicePolicy>;
      try {
        eff = resolveEffectiveDevicePolicy(dev.id);
      } catch {
        return;
      }
      if (!eff.selfHealingEnabled) return;

      const rateKey = `${mon.id}::${dev.id}`;
      const lastCooldownTs = monitorCooldownMap.get(rateKey) || 0;
      if (Date.now() - lastCooldownTs < cooldownMs) return;

      const bucket = hourlyWatchdogRuns.get(rateKey);
      if (bucket && bucket.hourBucket === hourBucket && bucket.count >= (eff.selfHealingMaxHourlyRuns || 3)) {
        return;
      }

      let triggered = false;
      let remStatus: 'Success' | 'Failed' = 'Success';
      let remOutput = '';

      const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
      const scriptLang = scriptRow?.language === 'powershell' ? 'powershell' : scriptRow?.language === 'python' ? 'python' : 'bash';
      const isScriptCompatible = Boolean(
        scriptRow?.code && ((isWin && scriptLang === 'powershell') || (!isWin && scriptLang === 'bash') || scriptLang === 'python')
      );

      const runCompatibleRemediation = async (): Promise<{ ok: boolean; output: string; queued?: boolean }> => {
        if (!scriptRow?.code || !isScriptCompatible) {
          return { ok: false, output: 'No OS-compatible remediation script configured.' };
        }
        let codeToRun = scriptRow.code;
        if (isWin && scriptLang === 'powershell') {
          const wrapped = await codeSigningService.wrapPowerShellExecutionIfSigningEnabled(codeToRun);
          if (wrapped.error && !wrapped.command) {
            return { ok: false, output: wrapped.error };
          }
          codeToRun = wrapped.command;
        }
        const execRes = await deviceExecutor.executeCommandOnNode(dev.id, codeToRun, {
          shell: scriptLang,
          timeoutMs: 20000
        });
        return {
          ok: execRes.exitCode === 0 || Boolean(execRes.queued),
          output: execRes.output || `Executed remediation script ${scriptRow.name}.`,
          queued: execRes.queued
        };
      };

      if (condType === 'service_stopped' && condValStr) {
        const svcs = await getCachedServicesForSweep(dev.id);
        const match = svcs.find((s) => s.name.toLowerCase() === condValStr.toLowerCase());
        if (match && match.status === 'Stopped') {
          triggered = true;
          const maxRetries = Math.max(1, Math.min(4, Number(mon.max_retries || 2)));
          const verifyWaitMs = Math.max(2000, Math.min(20000, Number(mon.verify_after_sec || 10) * 1000));
          let verifiedRunning = false;
          const logs: string[] = [];

          for (let attempt = 1; attempt <= maxRetries; attempt++) {
            const svcOk = await deviceExecutor.manageService(dev.id, match.name, 'start', 'watchdog');
            logs.push(`Attempt ${attempt}/${maxRetries}: start '${match.name}' -> ${svcOk ? 'dispatched' : 'error'}`);
            if (isScriptCompatible) {
              const remRes = await runCompatibleRemediation();
              if (remRes.output) logs.push(remRes.output.slice(0, 600));
            }
            await new Promise((r) => setTimeout(r, verifyWaitMs));
            deviceServicesCache.delete(dev.id);
            const recheckSvcs = await deviceExecutor.getServices(dev.id);
            const afterMatch = recheckSvcs.find((s) => s.name.toLowerCase() === condValStr.toLowerCase());
            if (afterMatch && afterMatch.status === 'Running') {
              verifiedRunning = true;
              logs.push(`Post-remediation verification passed after ${Math.round(verifyWaitMs / 1000)}s: '${match.name}' is Running.`);
              break;
            }
            logs.push(
              afterMatch
                ? `Post-remediation verification failed: '${match.name}' status is '${afterMatch.status}'.`
                : `Post-remediation verification failed: '${match.name}' was not present in service list.`
            );
          }
          remOutput = logs.join('\n');
          if (!verifiedRunning) remStatus = 'Failed';
        }
      } else if ((condType === 'disk_space_low' || condType === 'disk_low') && dev.disk_total_gb > 0) {
        const thresholdPct = Number(condValStr || 10);
        const freePct = (Number(dev.disk_free_gb || 0) / Number(dev.disk_total_gb)) * 100;
        if (freePct < thresholdPct && isScriptCompatible) {
          triggered = true;
          const remRes = await runCompatibleRemediation();
          remOutput = remRes.output;
          if (!remRes.ok) remStatus = 'Failed';
        }
      } else if (condType === 'cpu_high' || condType === 'high_cpu') {
        const thresholdPct = Number(condValStr || 90);
        if (Number(dev.cpu_usage || 0) >= thresholdPct && isScriptCompatible) {
          triggered = true;
          const remRes = await runCompatibleRemediation();
          remOutput = remRes.output;
          if (!remRes.ok) remStatus = 'Failed';
        }
      } else if (condType === 'ram_high' || condType === 'high_ram' || condType === 'memory_high') {
        const thresholdPct = Number(condValStr || 90);
        const ramPct = dev.ram_total_gb > 0 ? (Number(dev.ram_used_gb || 0) / Number(dev.ram_total_gb)) * 100 : 0;
        if (ramPct >= thresholdPct && isScriptCompatible) {
          triggered = true;
          const remRes = await runCompatibleRemediation();
          remOutput = remRes.output;
          if (!remRes.ok) remStatus = 'Failed';
        }
      }

      if (triggered) {
        monitorCooldownMap.set(rateKey, Date.now());
        hourlyWatchdogRuns.set(rateKey, {
          hourBucket,
          count: bucket && bucket.hourBucket === hourBucket ? bucket.count + 1 : 1
        });
        try {
          db.prepare(`
            INSERT INTO remediation_logs (
              id, monitor_id, monitor_name, device_id, hostname, script_id, status, output, executed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(
            `rem-${crypto.randomUUID()}`,
            mon.id,
            mon.name || mon.id,
            dev.id,
            dev.hostname || dev.id,
            mon.remediation_script_id || 'service-restart',
            remStatus,
            remOutput.slice(0, 4000),
            new Date().toISOString()
          );
        } catch {}
        try {
          const openTkt = db
            .prepare(
              "SELECT id FROM psa_tickets WHERE device_id = ? AND status NOT IN ('Resolved', 'Closed') AND external_provider = 'itflow' AND external_ticket_id IS NOT NULL ORDER BY created_at DESC LIMIT 1"
            )
            .get(dev.id) as { id?: string } | undefined;
          if (openTkt?.id) {
            await addItflowTicketNote({
              localTicketId: openTkt.id,
              author: 'Vitrine Self-Healing Watchdog',
              body: `[Self-Healing ${remStatus}] Monitor '${mon.name || condType}':\n${remOutput.slice(0, 1500)}`,
              source: 'condition'
            });
          }
        } catch {}
        if (remStatus === 'Failed' && Boolean(mon.alert_on_failure)) {
          try {
            db.prepare(`
              INSERT INTO notifications (id, tenant_id, type, title, message, severity)
              VALUES (?, ?, 'self_healing_failure', ?, ?, 'warning')
            `).run(
              `notif-rem-${crypto.randomUUID()}`,
              dev.tenant_id || null,
              `Self-Healing Remediation Failed: ${mon.name || condType} on ${dev.hostname || dev.id}`,
              remOutput.slice(0, 500) || 'Watchdog remediation returned a failure status.'
            );
          } catch {}
        }
        if (remStatus === 'Failed' && eff.selfHealingAlertPsa) {
          try {
            const ticketTitle = `[Self-Healing Failed] ${dev.hostname || dev.id}: ${mon.name || condType}`;
            const existingTkt = db
              .prepare(
                "SELECT id FROM psa_tickets WHERE device_id = ? AND status NOT IN ('Resolved', 'Closed') AND title = ? LIMIT 1"
              )
              .get(dev.id, ticketTitle) as { id?: string } | undefined;
            if (!existingTkt) {
              const tktId = `tkt-sh-${crypto.randomUUID()}`;
              const tktNum = `INC-${crypto.randomInt(10000, 99999)}`;
              const tenantRow = dev.tenant_id
                ? (db.prepare('SELECT name FROM tenants WHERE id = ?').get(dev.tenant_id) as { name?: string } | undefined)
                : undefined;
              const clientName = tenantRow?.name || 'Global MSP';
              const detailText = remOutput.slice(0, 2000) || `Watchdog monitor '${mon.name || condType}' failed remediation on ${dev.hostname || dev.id}.`;
              db.prepare(`
                INSERT INTO psa_tickets (id, ticket_number, title, description, client_name, tenant_id, device_id, status, priority)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', 'High')
              `).run(tktId, tktNum, ticketTitle, detailText, clientName, dev.tenant_id || null, dev.id);
              await syncTicketWithExternalPsas({
                localTicketId: tktId,
                ticketNumber: tktNum,
                title: ticketTitle,
                clientName,
                priority: 'High',
                details: detailText,
                deviceId: dev.id,
                tenantId: dev.tenant_id || null,
                source: 'condition'
              }).catch(() => {});
            }
          } catch {}
        }
      }
    };

    const CONCURRENCY = 5;
    for (const mon of monitors) {
      const scriptRow = mon.remediation_script_id
        ? (db.prepare('SELECT id, name, language, code FROM scripts WHERE id = ?').get(mon.remediation_script_id) as
            | { id: string; name: string; language: string; code: string }
            | undefined)
        : undefined;

      for (let i = 0; i < onlineDevices.length; i += CONCURRENCY) {
        const chunk = onlineDevices.slice(i, i + CONCURRENCY);
        await Promise.allSettled(chunk.map((dev) => evalDeviceForMonitor(mon, scriptRow, dev)));
      }
    }
  } catch {}
}

export function processScheduledDeviceReboots(now: Date = new Date()): number {
  const nowIso = now.toISOString();
  const dueDevices = db
    .prepare(
      `SELECT id, hostname, os_type, tenant_id, status, pending_reboot,
              reboot_schedule_json, reboot_schedule_next_run_at, reboot_schedule_last_run_at
       FROM devices
       WHERE COALESCE(lifecycle_state, 'active') = 'active'
         AND reboot_schedule_json IS NOT NULL
         AND reboot_schedule_next_run_at IS NOT NULL
         AND datetime(reboot_schedule_next_run_at) <= datetime(?)`
    )
    .all(nowIso) as Array<{
    id: string;
    hostname: string;
    os_type?: string | null;
    tenant_id?: string | null;
    status?: string | null;
    pending_reboot?: number | null;
    reboot_schedule_json?: string | null;
    reboot_schedule_next_run_at?: string | null;
    reboot_schedule_last_run_at?: string | null;
  }>;

  let dispatchedCount = 0;
  for (const dev of dueDevices) {
    const schedule = parseStoredRebootSchedule(dev.reboot_schedule_json);
    if (!schedule || !schedule.enabled) {
      db.prepare('UPDATE devices SET reboot_schedule_next_run_at = NULL WHERE id = ?').run(dev.id);
      continue;
    }

    if (dev.reboot_schedule_last_run_at) {
      const lastMs = parseUtcSqlTimestampMs(dev.reboot_schedule_last_run_at);
      if (!Number.isNaN(lastMs) && now.getTime() - lastMs < 55_000) {
        continue;
      }
    }

    const nextRunIso = computeNextRebootRunIso(schedule, now);
    db.prepare(
      'UPDATE devices SET reboot_schedule_last_run_at = ?, reboot_schedule_next_run_at = ? WHERE id = ?'
    ).run(nowIso, nextRunIso, dev.id);

    const summary = formatRebootScheduleSummary(schedule) || schedule.frequency;

    if (schedule.onlyIfPendingReboot && !dev.pending_reboot) {
      try {
        db.prepare(
          `INSERT INTO audit_logs (id, username, device_id, action, details)
           VALUES (?, 'scheduler', ?, 'Scheduled Reboot Skipped', ?)`
        ).run(
          `aud-rbsk-${crypto.randomUUID().slice(0, 8)}`,
          dev.id,
          `Skipped scheduled reboot on ${dev.hostname} (${summary}): no reboot pending.`
        );
      } catch {}
      continue;
    }

    if (schedule.skipIfOffline !== false && dev.status !== 'online') {
      try {
        db.prepare(
          `INSERT INTO audit_logs (id, username, device_id, action, details)
           VALUES (?, 'scheduler', ?, 'Scheduled Reboot Skipped', ?)`
        ).run(
          `aud-rbsk-${crypto.randomUUID().slice(0, 8)}`,
          dev.id,
          `Skipped scheduled reboot on ${dev.hostname} (${summary}): device is offline.`
        );
      } catch {}
      continue;
    }

    const isWin = String(dev.os_type || 'windows').toLowerCase() === 'windows';
    const powerCmd = isWin ? 'shutdown.exe /r /t 5 /f' : 'shutdown -r now';
    const taskId = `task-pwr-${crypto.randomUUID().slice(0, 10)}`;
    const payloadJson = JSON.stringify({
      name: 'Scheduled Reboot',
      shell: isWin ? 'powershell' : 'bash',
      language: isWin ? 'powershell' : 'bash',
      code: powerCmd,
      runAs: 'system',
      action: 'reboot',
      scheduleSummary: summary
    });

    db.prepare(
      `INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
       VALUES (?, ?, ?, 'script', ?, 'queued', 'scheduler')`
    ).run(taskId, dev.id, dev.tenant_id || null, payloadJson);

    const dispatched = agentSocketHub.dispatchTaskIfConnected(dev.id, {
      id: taskId,
      task_type: 'script',
      payload_json: payloadJson
    });

    try {
      db.prepare(
        `INSERT INTO audit_logs (id, username, device_id, action, details)
         VALUES (?, 'scheduler', ?, 'Scheduled Reboot Dispatched', ?)`
      ).run(
        `aud-rbd-${crypto.randomUUID().slice(0, 8)}`,
        dev.id,
        `${dispatched ? 'Dispatched' : 'Queued'} scheduled reboot on ${dev.hostname} (${summary})${nextRunIso ? `; next run ${nextRunIso}` : ''}.`
      );
    } catch {}

    dispatchedCount++;
  }

  return dispatchedCount;
}

export function startScheduler(): void {
  if (fastTimer) return;

  // Run maintenance/LAPS/backup/cron automation sweep every 60 seconds
  fastTimer = setInterval(async () => {
    if (tickInProgress || schedulerPausedForDbSwap) return;
    tickInProgress = true;
    try {
      await runMaintenanceAndLifecycleTick({ nonBlockingBackground: true });
    } catch {
      // Never crash daemon on background tick error
    }
    try {
      sweepExpiredJitElevationGrants();
    } catch {
      // Never crash daemon on JIT sweep error
    } finally {
      tickInProgress = false;
    }
  }, 60_000);
  if (typeof fastTimer.unref === 'function') fastTimer.unref();

  // Run fleet alert condition evaluation + self-healing watchdogs every 5 minutes once onboarded
  conditionTimer = setInterval(async () => {
    if (conditionTickInProgress || schedulerPausedForDbSwap) return;
    conditionTickInProgress = true;
    try {
      const settings = db.prepare('SELECT is_onboarded FROM settings WHERE id = 1').get() as
        | { is_onboarded?: number }
        | undefined;
      if (settings?.is_onboarded) {
        try {
          await runSelfHealingWatchdogSweep();
        } catch (err) {
          console.error('[Scheduler] Self-healing watchdog sweep failed:', err);
        }
        try {
          await evaluateFleetAlertConditions();
        } catch (err) {
          console.error('[Scheduler] Fleet alert condition evaluation failed:', err);
        }
        try {
          await sendHealthDigestSummaryIfDue();
        } catch (err) {
          console.error('[Scheduler] Health digest summary dispatch failed:', err);
        }
        try {
          await dispatchScheduledQbrReportsIfDue();
        } catch (err) {
          console.error('[Scheduler] Scheduled QBR dispatch failed:', err);
        }
        try {
          // Queue devices whose packages haven't been checked against OSV.dev recently (rate limited inside).
          runOsvVulnerabilitySweep();
        } catch (err) {
          console.error('[Scheduler] OSV vulnerability sweep failed:', err);
        }
        try {
          await evaluateScheduledAgentUpdates();
        } catch (err) {
          console.error('[Scheduler] Scheduled agent OTA sweep failed:', err);
        }
      }
    } catch {
      // Ignore
    } finally {
      conditionTickInProgress = false;
    }
  }, 5 * 60_000);
  if (typeof conditionTimer.unref === 'function') conditionTimer.unref();
}

export function stopScheduler(): void {
  if (fastTimer) {
    clearInterval(fastTimer);
    fastTimer = null;
  }
  if (conditionTimer) {
    clearInterval(conditionTimer);
    conditionTimer = null;
  }
}
