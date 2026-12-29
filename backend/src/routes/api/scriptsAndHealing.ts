import type { FastifyInstance } from 'fastify';
import crypto from 'crypto';
import { db } from '../../db/index.js';
import { deviceExecutor } from '../../services/agent/deviceExecutor.js';
import { resolveEffectiveDevicePolicy } from '../../services/policy/index.js';
import {
  ensureInitialScriptVersion,
  recordScriptVersion,
  ingestScriptCustomFieldsFromOutput
} from '../../services/automation/customFields.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { codeSigningService } from '../../services/signing/index.js';
import {
  evaluateSmartGroupDevices,
  buildSafeScriptEnvParams,
  resolveVitrineScriptEnvTokens
} from '../../services/automation/index.js';
import {
  isSuperAdminRole,
  canUserAccessTenant,
  getAllowedTenantIds,
  canUserRunScriptRole,
  getActorUsername,
  hasUserPermission,
  hydrateUserRow
} from '../../services/auth/index.js';
import {
  evaluateOrConsumeApproval,
  isScriptApprovalChangeWeakening,
  isSuperAdminHumanUser,
  registerApprovalExecutor,
  resolveEffectiveScriptApprovalPolicy,
  SCRIPT_APPROVAL_MODES,
  validateApprovalRulePolicy,
  type ApprovalMode,
  type ScriptApprovalMode
} from '../../services/approvals/index.js';
import {
  safeJsonParse,
  ensureDeviceTenantAccess,
  requireStepUpMfaIfEnforced
} from './middleware.js';

/** Script timeout bounds (seconds). Agents enforce the same 3600 s ceiling. */
export const SCRIPT_TIMEOUT_MIN_SEC = 5;
export const SCRIPT_TIMEOUT_MAX_SEC = 3600;
export function clampScriptTimeoutSec(raw: unknown, fallback = 300): number {
  const n = Math.floor(Number(raw));
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.max(SCRIPT_TIMEOUT_MIN_SEC, Math.min(SCRIPT_TIMEOUT_MAX_SEC, n));
}

function formatScriptRow(s: any) {
  return {
    ...s,
    parameters_schema: safeJsonParse<any[]>(s.parameters_schema_json, [])
  };
}

function insertScriptRecord(fields: {
  id?: string;
  name: string;
  description: string;
  language: string;
  code: string;
  category: string;
  enabled: number;
  required_role: string;
  tenant_id: string | null;
  parameters_schema_json: string;
  custom_field_key: string;
  custom_field_mode: string;
  custom_field_pattern: string;
  approval_mode: ScriptApprovalMode;
  approval_required_count: number;
  timeout_sec?: number;
  change_note?: string;
}, actorUsername: string) {
  const id = fields.id || `scr-custom-${crypto.randomUUID().slice(0, 8)}`;
  db.prepare(`
    INSERT INTO scripts (
      id, name, description, language, code, category, enabled, required_role, is_builtin, tenant_id,
      parameters_schema_json, custom_field_key, custom_field_mode, custom_field_pattern,
      approval_mode, approval_required_count, timeout_sec
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    fields.name,
    fields.description,
    fields.language,
    fields.code,
    fields.category,
    fields.enabled,
    fields.required_role,
    fields.tenant_id,
    fields.parameters_schema_json,
    fields.custom_field_key,
    fields.custom_field_mode,
    fields.custom_field_pattern,
    fields.approval_mode,
    fields.approval_required_count,
    clampScriptTimeoutSec(fields.timeout_sec)
  );
  recordScriptVersion({
    scriptId: id,
    name: fields.name,
    language: fields.language,
    code: fields.code,
    changeNote: fields.change_note || 'Initial version',
    createdBy: actorUsername
  });
  return { success: true, id, script: formatScriptRow(db.prepare('SELECT * FROM scripts WHERE id = ?').get(id)) };
}

function updateScriptRecord(existing: any, fields: {
  name: string | null;
  description: string | null;
  language: string | null;
  code: string | null;
  category: string | null;
  enabled: number | null;
  required_role: string | null;
  tenant_id: string | null;
  parameters_schema_json: string | null;
  custom_field_key: string | null;
  custom_field_mode: string | null;
  custom_field_pattern: string | null;
  approval_mode: ScriptApprovalMode | null;
  approval_required_count: number | null;
  timeout_sec?: number | null;
  change_note?: string;
}, actorUsername: string) {
  ensureInitialScriptVersion(existing);

  db.prepare(`
    UPDATE scripts SET
      name = COALESCE(?, name),
      description = COALESCE(?, description),
      language = COALESCE(?, language),
      code = COALESCE(?, code),
      category = COALESCE(?, category),
      enabled = COALESCE(?, enabled),
      required_role = COALESCE(?, required_role),
      tenant_id = ?,
      parameters_schema_json = COALESCE(?, parameters_schema_json),
      custom_field_key = COALESCE(?, custom_field_key),
      custom_field_mode = COALESCE(?, custom_field_mode),
      custom_field_pattern = COALESCE(?, custom_field_pattern),
      approval_mode = COALESCE(?, approval_mode),
      approval_required_count = COALESCE(?, approval_required_count),
      timeout_sec = COALESCE(?, timeout_sec),
      updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(
    fields.name,
    fields.description,
    fields.language,
    fields.code,
    fields.category,
    fields.enabled,
    fields.required_role,
    fields.tenant_id,
    fields.parameters_schema_json,
    fields.custom_field_key,
    fields.custom_field_mode,
    fields.custom_field_pattern,
    fields.approval_mode,
    fields.approval_required_count,
    fields.timeout_sec != null ? clampScriptTimeoutSec(fields.timeout_sec) : null,
    existing.id
  );

  const updatedRow = db.prepare('SELECT * FROM scripts WHERE id = ?').get(existing.id) as any;
  if (
    (fields.code !== null && fields.code !== existing.code) ||
    (fields.language !== null && fields.language !== existing.language) ||
    (fields.name !== null && fields.name !== existing.name)
  ) {
    recordScriptVersion({
      scriptId: existing.id,
      name: updatedRow?.name || existing.name,
      language: updatedRow?.language || existing.language,
      code: updatedRow?.code || existing.code,
      changeNote: fields.change_note || 'Script updated',
      createdBy: actorUsername
    });
  }
  return { success: true, script: formatScriptRow(updatedRow) };
}

/**
 * Applies an approved Dual-Control script creation or policy-weakening update payload.
 */
export function applyApprovedScriptPolicyPayload(payload: any, actorUsername: string): any {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Invalid dual-control script payload.');
  }
  if (payload.kind === 'script_policy_create') {
    return insertScriptRecord(payload.fields, actorUsername);
  }
  if (payload.kind === 'script_policy_update') {
    const existing = db.prepare('SELECT * FROM scripts WHERE id = ?').get(payload.scriptId) as any;
    if (!existing) {
      throw new Error(`Script '${payload.scriptId}' not found.`);
    }
    return updateScriptRecord(existing, payload.fields, actorUsername);
  }
  throw new Error(`Unsupported script dual-control payload kind '${payload.kind}'.`);
}

/**
 * Dispatches a script across target device IDs and records execution and audit logs.
 * Shared by both direct script runs and approved Dual-Control script executions.
 */
export interface ScriptRunExecutionRef {
  executionId: string;
  deviceId: string;
  hostname: string;
  status: string;
}

const SCRIPT_RUN_CONCURRENCY = 8;

export async function executeScriptOnTargetDevices(params: {
  script: any;
  targetDeviceIds: string[];
  runAs: 'system' | 'user';
  runtimeParams: Record<string, string>;
  actorUsername: string;
  actingUser?: any;
  /**
   * true (default for internal callers): wait for every device to finish and return
   * the combined output. false: record each run as 'Running', start them in the
   * background and return the execution ids right away.
   */
  waitForCompletion?: boolean;
}): Promise<
  | {
      ok: true;
      success: true;
      dispatchedCount: number;
      executionId: string;
      executions: ScriptRunExecutionRef[];
      running?: boolean;
      output: string;
    }
  | { ok: false; status: number; error: string }
> {
  const { script, targetDeviceIds, runAs, runtimeParams, actorUsername, actingUser } = params;
  const waitForCompletion = params.waitForCompletion !== false;
  const outputs: string[] = [];
  const executions: ScriptRunExecutionRef[] = [];
  const jobs: Array<() => Promise<void>> = [];
  let dispatchedCount = 0;

  const signingSettings = (db
    .prepare('SELECT code_signing_enabled, code_signing_sign_scripts, code_signing_strict_verify FROM settings WHERE id = 1')
    .get() || {}) as {
    code_signing_enabled?: number;
    code_signing_sign_scripts?: number;
    code_signing_strict_verify?: number;
  };

  const insertExec = db.prepare(`
    INSERT INTO script_executions (
      id, script_id, script_name, device_id, hostname, run_as, params_json, status, exit_code, output, stdout, stderr, duration_ms, triggered_by
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const insertAudit = db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, ?, 'Script Executed', ?)
  `);

  for (const devId of targetDeviceIds) {
    const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(devId) as any;
    if (!dev) continue;
    if (actingUser && !canUserAccessTenant(actingUser, dev.tenant_id)) continue;

    const shellLang: 'powershell' | 'bash' | 'python' | 'batch' =
      script.language === 'bash'
        ? 'bash'
        : script.language === 'python'
          ? 'python'
          : script.language === 'batch' || script.language === 'cmd'
            ? 'batch'
            : 'powershell';

    // Bind parameters strictly via VITRINE_PARAM_* environment variables (NEVER string-substitute raw user text into code!)
    const rawEnvVars = buildSafeScriptEnvParams(script.parameters_schema_json, {
      ...runtimeParams,
      HOSTNAME: dev.hostname,
      IP_ADDRESS: dev.ip_address,
      DEVICE_ID: dev.id,
      TENANT_ID: dev.tenant_id
    });
    const customFieldRows = db
      .prepare(`
        SELECT d.key, d.field_type, v.value
        FROM custom_field_definitions d
        JOIN custom_field_values v ON d.id = v.field_id
        WHERE v.entity_id = ? AND d.field_type != 'secret' AND (d.tenant_id IS NULL OR d.tenant_id = ?)
      `)
      .all(dev.id, dev.tenant_id) as Array<{ key: string; value?: string | null }>;
    const customFieldsMap: Record<string, string> = {};
    for (const cf of customFieldRows) {
      if (cf.key) customFieldsMap[cf.key] = String(cf.value ?? '');
    }
    const envVars = resolveVitrineScriptEnvTokens(rawEnvVars, {
      id: dev.id,
      hostname: dev.hostname,
      tenant_id: dev.tenant_id,
      customFields: customFieldsMap
    });
    const secretParamKeys = new Set<string>();
    for (const def of safeJsonParse<Array<{ name?: string; type?: string }>>(script.parameters_schema_json, [])) {
      if (def?.name && (def.type === 'secret' || /pass|secret|token|key|pwd/i.test(def.name))) {
        secretParamKeys.add(def.name.toLowerCase());
      }
    }
    const redactedRuntimeParams: Record<string, unknown> = {};
    for (const [pk, pv] of Object.entries(runtimeParams)) {
      if (secretParamKeys.has(pk.toLowerCase()) || /pass|secret|token|key|pwd/i.test(pk)) {
        redactedRuntimeParams[pk] = pv ? '••••••••' : '';
      } else {
        redactedRuntimeParams[pk] = pv;
      }
    }
    const safeRenderedCode = String(script.code || '');

    let bridgeCommand = safeRenderedCode;
    let companionTaskCode = safeRenderedCode;
    let bridgeShell: 'powershell' | 'bash' | 'batch' =
      shellLang === 'bash' ? 'bash' : shellLang === 'batch' ? 'batch' : 'powershell';

    if (shellLang === 'python') {
      const b64Py = Buffer.from(safeRenderedCode, 'utf8').toString('base64');
      if (dev.os_type === 'windows') {
        bridgeShell = 'powershell';
        bridgeCommand = `$pyCode = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${b64Py}')); if (Get-Command py -ErrorAction SilentlyContinue) { $pyCode | py -3 - } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { $pyCode | python3 - } else { $pyCode | python - }`;
      } else {
        bridgeShell = 'bash';
        bridgeCommand = `if command -v python3 >/dev/null 2>&1; then printf '%s' '${b64Py}' | (base64 -d 2>/dev/null || base64 -D) | python3 -; else printf '%s' '${b64Py}' | (base64 -d 2>/dev/null || base64 -D) | python -; fi`;
      }
    } else if (
      dev.os_type === 'windows' &&
      shellLang === 'powershell' &&
      signingSettings.code_signing_enabled &&
      signingSettings.code_signing_sign_scripts
    ) {
      const signedWrap = await codeSigningService.wrapPowerShellExecutionIfSigningEnabled(
        safeRenderedCode,
        Boolean(signingSettings.code_signing_strict_verify)
      );
      if (signedWrap.error && signingSettings.code_signing_strict_verify) {
        return {
          ok: false,
          status: 502,
          error: `Code signing policy blocked unsigned PowerShell execution: ${signedWrap.error}`
        };
      }
      bridgeCommand = signedWrap.command;
      if (signedWrap.signed) {
        companionTaskCode = signedWrap.command;
      }
    }

    const execId = `exec-${crypto.randomUUID().slice(0, 8)}`;
    const timeoutSec = clampScriptTimeoutSec(script.timeout_sec);
    const redactedParamsJson = JSON.stringify(redactedRuntimeParams);

    // Record the run up front as 'Running' so API clients and the UI can poll it by id
    // while the command executes (scripts may run up to the script's timeout_sec).
    insertExec.run(
      execId,
      script.id,
      script.name,
      dev.id,
      dev.hostname,
      runAs,
      redactedParamsJson,
      'Running',
      -1,
      '',
      '',
      '',
      0,
      actorUsername
    );
    executions.push({ executionId: execId, deviceId: dev.id, hostname: dev.hostname, status: 'Running' });
    dispatchedCount++;

    const devSnapshot = dev;
    jobs.push(async () => {
      const startMs = Date.now();
      let execRes: Awaited<ReturnType<typeof deviceExecutor.executeCommandOnNode>>;
      try {
        execRes = await deviceExecutor.executeCommandOnNode(devSnapshot.id, bridgeCommand, {
          runAs,
          shell: bridgeShell,
          timeoutMs: timeoutSec * 1000,
          env: envVars,
          executionId: execId
        });
      } catch (err: any) {
        execRes = { live: true, exitCode: -1, output: `The run failed to start: ${err?.message || err}` };
      }
      const durationMs = Date.now() - startMs;

      const isQueuedCompanion = Boolean(execRes.queued || execRes.output.startsWith('[Vitrine Companion Queue]'));
      let statusLabel = isQueuedCompanion
        ? 'Queued (Companion)'
        : execRes.exitCode === 0
          ? execRes.live
            ? 'Completed (Live)'
            : 'Queued'
          : execRes.timedOut || execRes.exitCode === 124
            ? 'Timed Out'
            : 'Failed';

      if (!execRes.live && !isQueuedCompanion && devSnapshot.companion_installed) {
        const taskId = `task-${crypto.randomUUID().slice(0, 10)}`;
        const payloadStr = JSON.stringify({
          scriptId: script.id,
          executionId: execId,
          language: shellLang,
          shell: shellLang,
          code: companionTaskCode,
          env: envVars,
          runAs,
          timeoutSec
        });
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status)
          VALUES (?, ?, 'script', ?, 'queued')
        `).run(taskId, devSnapshot.id, payloadStr);
        agentSocketHub.dispatchTaskIfConnected(devSnapshot.id, { id: taskId, task_type: 'script', payload_json: payloadStr });
        statusLabel = 'Queued (Companion)';
      }

      const stdoutCol = execRes.live
        ? typeof execRes.stdout === 'string'
          ? execRes.stdout
          : execRes.exitCode === 0
            ? execRes.output
            : ''
        : '';
      const stderrCol = execRes.live
        ? typeof execRes.stderr === 'string'
          ? execRes.stderr
          : execRes.exitCode !== 0
            ? execRes.output
            : ''
        : '';
      // Only replace the 'Running' placeholder: a queued companion task may already have
      // completed and written its own result through the check-in processor.
      db.prepare(`
        UPDATE script_executions
        SET status = ?, exit_code = ?, output = ?, stdout = ?, stderr = ?, duration_ms = ?
        WHERE id = ? AND status = 'Running'
      `).run(
        statusLabel,
        execRes.live ? (execRes.exitCode ?? 0) : -1,
        execRes.output,
        stdoutCol,
        stderrCol,
        durationMs,
        execId
      );
      insertAudit.run(
        `aud-scr-${crypto.randomUUID()}`,
        actorUsername,
        devSnapshot.id,
        `Executed "${script.name}" as ${runAs.toUpperCase()} (${statusLabel})`
      );

      if (execRes.live && execRes.exitCode === 0 && execRes.output) {
        ingestScriptCustomFieldsFromOutput(devSnapshot.id, execRes.output, script);
      }
      for (const e of executions) {
        if (e.executionId === execId) e.status = statusLabel;
      }
      outputs.push(`[${devSnapshot.hostname}] ${execRes.output}`);
    });
  }

  const runAll = async () => {
    // Run devices in parallel (bounded) instead of one after another.
    const queue = [...jobs];
    const workers = Array.from({ length: Math.min(SCRIPT_RUN_CONCURRENCY, queue.length) }, async () => {
      while (queue.length > 0) {
        const job = queue.shift();
        if (!job) break;
        try {
          await job();
        } catch (err) {
          console.error('[Scripts] Script run job failed:', err);
        }
      }
    });
    await Promise.all(workers);
  };

  const batchId = `batch-${crypto.randomUUID().slice(0, 8)}`;
  if (waitForCompletion) {
    await runAll();
    return {
      ok: true,
      success: true,
      dispatchedCount,
      executionId: batchId,
      executions,
      output: outputs.join('\n') || 'No eligible online devices matched.'
    };
  }

  void runAll();
  return {
    ok: true,
    success: true,
    dispatchedCount,
    executionId: batchId,
    executions,
    running: dispatchedCount > 0,
    output:
      dispatchedCount > 0
        ? `Started on ${dispatchedCount} device(s). Results will appear as each run finishes (timeout ${clampScriptTimeoutSec(script.timeout_sec)}s).`
        : 'No eligible online devices matched.'
  };
}

export function registerScriptsAndHealingRoutes(server: FastifyInstance): void {
  // ============================================================================
  // Centralized Scripting Library & Execution Ledger (Typed Params, Zero Injection)
  // ============================================================================
  const runApprovedScriptExecutor = async (reqRow: any) => {
    const payload = reqRow.payload || safeJsonParse<any>(reqRow.payload_json, null);
    if (!payload?.scriptId || !Array.isArray(payload.deviceIds)) {
      throw new Error('Invalid approved script execution payload.');
    }
    const script = db.prepare('SELECT * FROM scripts WHERE id = ?').get(payload.scriptId) as any;
    if (!script) {
      throw new Error('Target script no longer exists.');
    }
    if (!script.enabled) {
      throw new Error(`Script "${script.name}" is currently disabled.`);
    }
    const requesterRow = db.prepare('SELECT * FROM users WHERE id = ?').get(reqRow.requester_user_id) as any;
    const actingUser = requesterRow ? hydrateUserRow(requesterRow) : undefined;
    if (actingUser && !canUserRunScriptRole(actingUser.role || '', script.required_role)) {
      throw new Error(`Requester lacks permission to run script "${script.name}".`);
    }
    const res = await executeScriptOnTargetDevices({
      script,
      targetDeviceIds: payload.deviceIds,
      runAs: payload.runAs === 'user' ? 'user' : 'system',
      runtimeParams: payload.params && typeof payload.params === 'object' ? payload.params : {},
      actorUsername: String(reqRow.requester_username || 'system'),
      actingUser,
      waitForCompletion: false
    });
    if (!res.ok) {
      const err = new Error(res.error) as Error & { statusCode?: number };
      err.statusCode = res.status;
      throw err;
    }
    return {
      success: true,
      dispatchedCount: res.dispatchedCount,
      executionId: res.executionId,
      output: res.output
    };
  };

  registerApprovalExecutor('bulk_script_run', runApprovedScriptExecutor);
  registerApprovalExecutor('script_run_default', runApprovedScriptExecutor);

  const resolveScriptParametersSchemaJson = (body: Record<string, any>): string | null => {
    const raw = body.parameters_schema !== undefined ? body.parameters_schema : body.parameters_schema_json;
    if (raw === undefined) return null;
    if (Array.isArray(raw)) return JSON.stringify(raw);
    if (typeof raw === 'string') {
      try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? JSON.stringify(parsed) : '[]';
      } catch {
        return '[]';
      }
    }
    return '[]';
  };

  server.get('/api/scripts', async (request, reply) => {
    const user = request.auth?.user;
    const { tenantId } = (request.query || {}) as { tenantId?: string };
    if (tenantId && tenantId !== 'all' && !canUserAccessTenant(user, tenantId)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    const rows = (
      tenantId && tenantId !== 'all'
        ? db
            .prepare(
              "SELECT * FROM scripts WHERE tenant_id IS NULL OR tenant_id = 'all' OR tenant_id = ? ORDER BY is_builtin DESC, name ASC"
            )
            .all(tenantId)
        : db.prepare('SELECT * FROM scripts ORDER BY is_builtin DESC, name ASC').all()
    ) as any[];
    return rows
      .filter((s) => !s.tenant_id || s.tenant_id === 'all' || canUserAccessTenant(user, s.tenant_id))
      .map(formatScriptRow);
  });

  server.get('/api/scripts/executions/:executionId', async (request, reply) => {
    const { executionId } = request.params as { executionId: string };
    const row = db.prepare('SELECT * FROM script_executions WHERE id = ?').get(executionId) as any;
    if (!row) return reply.status(404).send({ error: 'Execution not found' });
    if (!ensureDeviceTenantAccess(request, reply, row.device_id).allowed) return reply;
    return { ...row, finished: !/^(Running|Queued)/.test(String(row.status || '')) };
  });

  server.get('/api/scripts/executions', async (request, reply) => {
    const query = (request.query || {}) as { deviceId?: string; scriptId?: string; script_id?: string };
    const deviceId = query.deviceId;
    const scriptId = query.scriptId || query.script_id;
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;

    if (deviceId) {
      if (!ensureDeviceTenantAccess(request, reply, deviceId).allowed) return reply;
      if (scriptId) {
        return db
          .prepare('SELECT * FROM script_executions WHERE device_id = ? AND script_id = ? ORDER BY executed_at DESC LIMIT 50')
          .all(deviceId, scriptId);
      }
      return db
        .prepare('SELECT * FROM script_executions WHERE device_id = ? ORDER BY executed_at DESC LIMIT 50')
        .all(deviceId);
    }

    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }

    if (allowedTenants === null) {
      return (scriptId
        ? db
            .prepare(`
              SELECT se.*, d.tenant_id
              FROM script_executions se
              LEFT JOIN devices d ON se.device_id = d.id
              WHERE se.script_id = ?
              ORDER BY se.executed_at DESC
              LIMIT 100
            `)
            .all(scriptId)
        : db
            .prepare(`
              SELECT se.*, d.tenant_id
              FROM script_executions se
              LEFT JOIN devices d ON se.device_id = d.id
              ORDER BY se.executed_at DESC
              LIMIT 100
            `)
            .all()) as any[];
    }

    const tenantPh = allowedTenants.map(() => '?').join(',');
    return (scriptId
      ? db
          .prepare(`
            SELECT se.*, d.tenant_id
            FROM script_executions se
            LEFT JOIN devices d ON se.device_id = d.id
            WHERE se.script_id = ? AND d.tenant_id IN (${tenantPh})
            ORDER BY se.executed_at DESC
            LIMIT 100
          `)
          .all(scriptId, ...allowedTenants)
      : db
          .prepare(`
            SELECT se.*, d.tenant_id
            FROM script_executions se
            LEFT JOIN devices d ON se.device_id = d.id
            WHERE d.tenant_id IN (${tenantPh})
            ORDER BY se.executed_at DESC
            LIMIT 100
          `)
          .all(...allowedTenants)) as any[];
  });

  server.post('/api/scripts', async (request, reply) => {
    const body = (request.body || {}) as any;
    const user = request.auth?.user;
    if (!body.name?.trim() || !body.code?.trim()) {
      return reply.status(400).send({ error: 'Script name and code are required.' });
    }
    if (body.required_role !== undefined && !isSuperAdminRole(user?.role)) {
      if (String(body.required_role).trim().toLowerCase() !== 'technician') {
        return reply.status(403).send({ error: 'Only Super Administrators can set the required role for scripts.' });
      }
    }

    const tenantId = body.tenant_id && body.tenant_id !== 'all' ? String(body.tenant_id) : null;
    if (tenantId && !canUserAccessTenant(user, tenantId)) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }
    if (!tenantId && getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Scoped accounts cannot create global (all-tenant) scripts.' });
    }

    const isHumanSuperAdmin = Boolean(isSuperAdminHumanUser(user) && !request.auth?.isApiKey);
    const nextApprovalMode = (
      body.approval_mode !== undefined ? String(body.approval_mode).trim().toLowerCase() : 'inherit'
    ) as ScriptApprovalMode;
    if (!SCRIPT_APPROVAL_MODES.has(nextApprovalMode)) {
      return reply.status(400).send({
        error: "Invalid approval_mode. Allowed values: 'inherit', 'none', 'single_super_admin', 'multi_admin', 'multi_super_admin'."
      });
    }
    const nextApprovalCount =
      body.approval_required_count !== undefined ? Number(body.approval_required_count) : 1;
    if (!Number.isInteger(nextApprovalCount) || nextApprovalCount < 1 || nextApprovalCount > 20) {
      return reply.status(400).send({ error: 'approval_required_count must be an integer between 1 and 20.' });
    }
    if ((nextApprovalMode !== 'inherit' || nextApprovalCount !== 1) && !isHumanSuperAdmin) {
      return reply.status(403).send({
        error: 'Only MSP Super Admins (human session) may set non-default script approval policies.'
      });
    }
    if (nextApprovalMode !== 'inherit' && nextApprovalMode !== 'none') {
      const policyValidation = validateApprovalRulePolicy({
        actionKey: 'script_run_default',
        category: 'admin_action',
        enabled: true,
        approvalMode: nextApprovalMode as ApprovalMode,
        requiredApprovals: nextApprovalCount
      });
      if (!policyValidation.ok) {
        return reply.status(policyValidation.status || 400).send({ error: policyValidation.error });
      }
    }

    const paramsSchemaJson = resolveScriptParametersSchemaJson(body) ?? '[]';
    const fields = {
      name: body.name.trim(),
      description: body.description || '',
      language: body.language || 'powershell',
      code: body.code,
      category: body.category || 'Maintenance',
      enabled: body.enabled != null ? (body.enabled ? 1 : 0) : 1,
      required_role: isSuperAdminRole(user?.role) ? body.required_role || 'technician' : 'technician',
      tenant_id: tenantId,
      parameters_schema_json: paramsSchemaJson,
      custom_field_key: body.custom_field_key ? String(body.custom_field_key).trim() : '',
      custom_field_mode: body.custom_field_mode ? String(body.custom_field_mode).trim() : 'markers',
      custom_field_pattern: body.custom_field_pattern ? String(body.custom_field_pattern) : '',
      approval_mode: nextApprovalMode,
      approval_required_count: nextApprovalCount,
      timeout_sec: clampScriptTimeoutSec(body.timeout_sec ?? body.timeoutSec),
      change_note: body.change_note || 'Initial version'
    };

    if (
      isScriptApprovalChangeWeakening({
        prevMode: null,
        prevCount: null,
        nextMode: nextApprovalMode,
        nextCount: nextApprovalCount
      })
    ) {
      const evalRes = evaluateOrConsumeApproval({
        actionKey: 'dual_control_config',
        actorUser: user,
        targetSummary: `Create script '${fields.name}' with weakened approval policy (${nextApprovalMode})`,
        payloadForHash: { kind: 'script_policy_create', fields },
        tenantId,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!evalRes.approved) {
        if (evalRes.approvalRequired) {
          return reply.status(202).send({
            success: false,
            approvalRequired: true,
            approvalRequest: evalRes.request,
            message: `Dual-Control approval required before weakening script approval policy below global defaults (request ${evalRes.request?.id}).`
          });
        }
        return reply.status(evalRes.errorStatus || 403).send({
          success: false,
          error: evalRes.errorMessage || 'Dual-Control approval check failed.'
        });
      }
    }

    return insertScriptRecord(fields, getActorUsername(request));
  });

  server.put('/api/scripts/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM scripts WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Script not found' });
    const user = request.auth?.user;
    if (!canUserRunScriptRole(user?.role || '', existing.required_role)) {
      return reply.status(403).send({ error: 'Insufficient privileges to modify this script.' });
    }
    const existingTenantId = existing.tenant_id && existing.tenant_id !== 'all' ? existing.tenant_id : null;
    if (!existingTenantId && !isSuperAdminRole(user?.role)) {
      return reply.status(403).send({ error: 'Only MSP Super Admins may modify global scripts.' });
    }
    if (existingTenantId && !canUserAccessTenant(user, existingTenantId)) {
      return reply.status(403).send({ error: 'Forbidden for target script tenant.' });
    }

    const body = (request.body || {}) as any;
    if (
      body.required_role !== undefined &&
      String(body.required_role).trim().toLowerCase() !== String(existing.required_role || 'technician').toLowerCase() &&
      !isSuperAdminRole(user?.role)
    ) {
      return reply.status(403).send({ error: 'Only Super Administrators can change the required role for scripts.' });
    }

    const nextTenantId =
      body.tenant_id !== undefined
        ? body.tenant_id && body.tenant_id !== 'all'
          ? String(body.tenant_id)
          : null
        : existingTenantId;
    if (!nextTenantId && !isSuperAdminRole(user?.role)) {
      return reply.status(403).send({ error: 'Only MSP Super Admins may scope scripts globally.' });
    }
    if (nextTenantId && !canUserAccessTenant(user, nextTenantId)) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }

    const isHumanSuperAdmin = Boolean(isSuperAdminHumanUser(user) && !request.auth?.isApiKey);
    const prevApprovalMode = String(existing.approval_mode || 'inherit').trim().toLowerCase() as ScriptApprovalMode;
    const prevApprovalCount = Math.max(1, Number(existing.approval_required_count ?? 1) || 1);
    const nextApprovalMode = (
      body.approval_mode !== undefined ? String(body.approval_mode).trim().toLowerCase() : prevApprovalMode
    ) as ScriptApprovalMode;
    if (!SCRIPT_APPROVAL_MODES.has(nextApprovalMode)) {
      return reply.status(400).send({
        error: "Invalid approval_mode. Allowed values: 'inherit', 'none', 'single_super_admin', 'multi_admin', 'multi_super_admin'."
      });
    }
    const nextApprovalCount =
      body.approval_required_count !== undefined ? Number(body.approval_required_count) : prevApprovalCount;
    if (!Number.isInteger(nextApprovalCount) || nextApprovalCount < 1 || nextApprovalCount > 20) {
      return reply.status(400).send({ error: 'approval_required_count must be an integer between 1 and 20.' });
    }
    if ((nextApprovalMode !== prevApprovalMode || nextApprovalCount !== prevApprovalCount) && !isHumanSuperAdmin) {
      return reply.status(403).send({
        error: 'Only MSP Super Admins (human session) may modify script approval policies.'
      });
    }
    if (
      (nextApprovalMode !== prevApprovalMode || nextApprovalCount !== prevApprovalCount) &&
      nextApprovalMode !== 'inherit' &&
      nextApprovalMode !== 'none'
    ) {
      const policyValidation = validateApprovalRulePolicy({
        actionKey: 'script_run_default',
        category: 'admin_action',
        enabled: true,
        approvalMode: nextApprovalMode as ApprovalMode,
        requiredApprovals: nextApprovalCount
      });
      if (!policyValidation.ok) {
        return reply.status(policyValidation.status || 400).send({ error: policyValidation.error });
      }
    }

    if (existing.is_builtin && body.code !== undefined && body.code !== existing.code) {
      if (!isSuperAdminRole(user?.role)) {
        return reply.status(403).send({ error: 'Only MSP Super Admins may modify built-in baseline scripts.' });
      }
      if (!requireStepUpMfaIfEnforced(request, reply, null)) {
        return reply;
      }
    }

    const nextSchemaJson = resolveScriptParametersSchemaJson(body);
    const updateFields = {
      name: body.name ?? null,
      description: body.description ?? null,
      language: body.language ?? null,
      code: body.code ?? null,
      category: body.category ?? null,
      enabled: body.enabled != null ? (body.enabled ? 1 : 0) : null,
      required_role: isSuperAdminRole(user?.role) ? body.required_role ?? null : null,
      tenant_id: nextTenantId,
      parameters_schema_json: nextSchemaJson,
      custom_field_key: body.custom_field_key !== undefined ? String(body.custom_field_key || '').trim() : null,
      custom_field_mode: body.custom_field_mode !== undefined ? String(body.custom_field_mode || 'markers').trim() : null,
      custom_field_pattern: body.custom_field_pattern !== undefined ? String(body.custom_field_pattern || '') : null,
      approval_mode: body.approval_mode !== undefined ? nextApprovalMode : null,
      approval_required_count: body.approval_required_count !== undefined ? nextApprovalCount : null,
      timeout_sec:
        body.timeout_sec !== undefined || body.timeoutSec !== undefined
          ? clampScriptTimeoutSec(body.timeout_sec ?? body.timeoutSec)
          : null,
      change_note: body.change_note || 'Script updated'
    };

    if (
      (nextApprovalMode !== prevApprovalMode || nextApprovalCount !== prevApprovalCount) &&
      isScriptApprovalChangeWeakening({
        prevMode: prevApprovalMode,
        prevCount: prevApprovalCount,
        nextMode: nextApprovalMode,
        nextCount: nextApprovalCount
      })
    ) {
      const evalRes = evaluateOrConsumeApproval({
        actionKey: 'dual_control_config',
        actorUser: user,
        scriptId: id,
        targetSummary: `Weaken approval policy on script '${existing.name}' (${prevApprovalMode}/${prevApprovalCount} -> ${nextApprovalMode}/${nextApprovalCount})`,
        payloadForHash: { kind: 'script_policy_update', scriptId: id, fields: updateFields },
        tenantId: nextTenantId,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!evalRes.approved) {
        if (evalRes.approvalRequired) {
          return reply.status(202).send({
            success: false,
            approvalRequired: true,
            approvalRequest: evalRes.request,
            message: `Dual-Control approval required before weakening script approval policy (request ${evalRes.request?.id}).`
          });
        }
        return reply.status(evalRes.errorStatus || 403).send({
          success: false,
          error: evalRes.errorMessage || 'Dual-Control approval check failed.'
        });
      }
    }

    return updateScriptRecord(existing, updateFields, getActorUsername(request));
  });

  server.delete('/api/scripts/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM scripts WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Script not found' });
    const user = request.auth?.user;
    if (!canUserRunScriptRole(user?.role || '', existing.required_role)) {
      return reply.status(403).send({ error: 'Insufficient privileges to delete this script.' });
    }
    const existingTenantId = existing.tenant_id && existing.tenant_id !== 'all' ? existing.tenant_id : null;
    if (!existingTenantId && !isSuperAdminRole(user?.role)) {
      return reply.status(403).send({ error: 'Only MSP Super Admins may delete global scripts.' });
    }
    if (existingTenantId && !canUserAccessTenant(user, existingTenantId)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    if (existing.is_builtin) {
      return reply.status(400).send({ error: 'Built-in baseline scripts cannot be deleted (disable instead).' });
    }
    db.prepare('DELETE FROM scripts WHERE id = ? AND is_builtin = 0').run(id);
    return { success: true };
  });

  server.post('/api/scripts/:id/run', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      deviceId?: string;
      deviceIds?: string[];
      smartGroupId?: string;
      params?: Record<string, string>;
      runAs?: 'system' | 'user';
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const user = request.auth?.user;
    const script = db.prepare('SELECT * FROM scripts WHERE id = ?').get(id) as any;
    if (!script) return reply.status(404).send({ error: 'Script not found' });
    if (!script.enabled) {
      return reply.status(400).send({ error: `Script "${script.name}" is currently disabled.` });
    }
    if (!canUserRunScriptRole(user?.role || '', script.required_role)) {
      return reply.status(403).send({
        error: `Forbidden: Script "${script.name}" requires elevated administrator permissions.`
      });
    }
    if (script.tenant_id && script.tenant_id !== 'all' && !canUserAccessTenant(user, script.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden: script belongs to another client tenant.' });
    }

    const explicitDeviceIds = Array.from(
      new Set([
        ...(Array.isArray(body.deviceIds) ? body.deviceIds.map((d) => String(d || '').trim()).filter(Boolean) : []),
        ...(typeof body.deviceId === 'string' && body.deviceId.trim() ? [body.deviceId.trim()] : [])
      ])
    );
    const resolvedTenants = new Set<string>();
    for (const reqDevId of explicitDeviceIds) {
      const devCheck = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(reqDevId) as
        | { id: string; tenant_id: string }
        | undefined;
      if (devCheck) {
        if (!canUserAccessTenant(user, devCheck.tenant_id)) {
          return reply.status(403).send({ error: 'Forbidden: target endpoint is outside your tenant scope.' });
        }
        if (devCheck.tenant_id) resolvedTenants.add(devCheck.tenant_id);
      }
    }

    let targetDeviceIds = [...explicitDeviceIds];
    if (body.smartGroupId) {
      const sg = db.prepare('SELECT * FROM smart_groups WHERE id = ?').get(body.smartGroupId) as any;
      if (!sg) {
        return reply.status(404).send({ error: 'Smart group not found.' });
      }
      if (sg.tenant_id ? !canUserAccessTenant(user, sg.tenant_id) : getAllowedTenantIds(user) !== null) {
        return reply.status(403).send({ error: 'Forbidden: smart group is outside your tenant scope.' });
      }
      const matched = evaluateSmartGroupDevices(sg.criteria_json, sg.tenant_id).filter((m) =>
        canUserAccessTenant(user, m.tenant_id)
      );
      for (const m of matched) {
        if (m.tenant_id) resolvedTenants.add(m.tenant_id);
      }
      targetDeviceIds = Array.from(new Set([...targetDeviceIds, ...matched.map((m) => m.id)]));
    }
    if (targetDeviceIds.length === 0) {
      return reply.status(400).send({ error: 'Select at least one target device or group.' });
    }

    const runAs: 'system' | 'user' = body.runAs === 'user' ? 'user' : 'system';
    if (runAs !== 'user' && !hasUserPermission(user, 'remote:elevate')) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'remote:elevate' to execute scripts as SYSTEM / root.",
        requiredPermission: 'remote:elevate'
      });
    }
    const runtimeParams = body.params && typeof body.params === 'object' ? body.params : {};
    const sortedDeviceIds = [...targetDeviceIds].sort();
    const effectivePolicy = resolveEffectiveScriptApprovalPolicy(script, sortedDeviceIds.length);
    const singleTenantId =
      resolvedTenants.size === 1
        ? Array.from(resolvedTenants)[0]
        : script.tenant_id && script.tenant_id !== 'all'
          ? script.tenant_id
          : null;

    const approvalResult = evaluateOrConsumeApproval({
      actionKey: effectivePolicy.actionKey,
      actorUser: user,
      targetCount: sortedDeviceIds.length,
      scriptId: script.id,
      scriptApprovalMode: script.approval_mode,
      scriptApprovalCount: script.approval_required_count,
      targetSummary: `Run script "${script.name}" on ${sortedDeviceIds.length} device(s)`,
      payloadForHash: {
        scriptId: script.id,
        deviceIds: sortedDeviceIds,
        smartGroupId: body.smartGroupId || null,
        runAs,
        params: runtimeParams
      },
      tenantId: singleTenantId,
      approvalRequestId: body.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });

    if (!approvalResult.approved) {
      if (approvalResult.approvalRequired) {
        return reply.status(202).send({
          success: false,
          approvalRequired: true,
          approvalRequest: approvalResult.request,
          message: `Dual-Control approval required to execute "${script.name}" on ${sortedDeviceIds.length} endpoint(s) (request ${approvalResult.request?.id}).`
        });
      }
      return reply.status(approvalResult.errorStatus || 403).send({
        success: false,
        error: approvalResult.errorMessage || 'Dual-Control approval check failed.'
      });
    }

    const execRes = await executeScriptOnTargetDevices({
      script,
      targetDeviceIds: sortedDeviceIds,
      runAs,
      runtimeParams,
      actorUsername: getActorUsername(request),
      actingUser: user,
      // Return right away with execution ids unless the caller asks to wait
      // (?wait=true or { "wait": true }) for the old blocking behaviour.
      waitForCompletion: (body as any).wait === true || String((request.query as any)?.wait || '') === 'true'
    });
    if (!execRes.ok) {
      return reply.status(execRes.status).send({
        success: false,
        error: execRes.error
      });
    }

    return {
      success: true,
      dispatchedCount: execRes.dispatchedCount,
      executionId: execRes.executionId,
      executions: execRes.executions,
      running: Boolean(execRes.running),
      output: execRes.output,
      ...(approvalResult.usedBreakGlass ? { usedBreakGlass: true } : {}),
      ...(approvalResult.consumedRequestId ? { consumedRequestId: approvalResult.consumedRequestId } : {})
    };
  });

  // ============================================================================
  // Self-Healing Watchdogs & Auto-Remediation (Policy, Cooldown & Maintenance Aware)
  // ============================================================================
  server.get('/api/self-healing', async (request) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const rows = db.prepare('SELECT * FROM self_healing_monitors ORDER BY id ASC').all() as any[];
    return rows.filter((m) => (m.tenant_id ? canUserAccessTenant(user, m.tenant_id) : isGlobalUser));
  });

  const queryScopedRemediationLogs = (user: any): any[] => {
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }
    if (allowedTenants === null) {
      return db
        .prepare(`
          SELECT r.*, d.tenant_id
          FROM remediation_logs r
          LEFT JOIN devices d ON r.device_id = d.id
          ORDER BY r.executed_at DESC
          LIMIT 50
        `)
        .all() as any[];
    }
    const tenantPh = allowedTenants.map(() => '?').join(',');
    return db
      .prepare(`
        SELECT r.*, d.tenant_id
        FROM remediation_logs r
        LEFT JOIN devices d ON r.device_id = d.id
        WHERE d.tenant_id IN (${tenantPh})
        ORDER BY r.executed_at DESC
        LIMIT 50
      `)
      .all(...allowedTenants) as any[];
  };

  server.get('/api/self-healing/logs', async (request) => {
    return queryScopedRemediationLogs(request.auth?.user);
  });

  const normalizeSelfHealingConditionType = (raw?: string | null): string => {
    const val = String(raw || 'service_stopped').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_');
    if (val.includes('service')) return 'service_stopped';
    if (val.includes('disk')) return 'disk_space_low';
    if (val.includes('cpu')) return 'cpu_high';
    if (val.includes('ram') || val.includes('mem')) return 'ram_high';
    return val || 'service_stopped';
  };

  server.post('/api/self-healing', async (request, reply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      name?: string;
      condition_type?: string;
      condition_value?: string;
      remediation_script_id?: string;
      cooldown_min?: number;
      max_retries?: number;
      verify_after_sec?: number;
      alert_on_failure?: boolean;
      tenant_id?: string | null;
    };
    if (!body.name?.trim()) return reply.status(400).send({ error: 'Watchdog monitor name is required.' });
    const scriptId = body.remediation_script_id || 'scr-1';
    const remScript = db.prepare('SELECT * FROM scripts WHERE id = ?').get(scriptId) as any;
    if (!remScript) return reply.status(404).send({ error: 'Remediation script not found.' });
    if (!canUserRunScriptRole(user?.role || '', remScript.required_role)) {
      return reply.status(403).send({
        error: `Forbidden: remediation script "${remScript.name}" requires role '${remScript.required_role}'.`
      });
    }
    if (remScript.tenant_id && remScript.tenant_id !== 'all' && !canUserAccessTenant(user, remScript.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden: remediation script is outside your tenant scope.' });
    }
    const targetTenantId = body.tenant_id && body.tenant_id !== 'all' ? String(body.tenant_id) : null;
    if (targetTenantId ? !canUserAccessTenant(user, targetTenantId) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }
    const id = `mon-${crypto.randomUUID().slice(0, 8)}`;
    const maxRetries = Math.max(1, Math.min(5, Number(body.max_retries ?? 2) || 2));
    const verifyAfterSec = Math.max(2, Math.min(60, Number(body.verify_after_sec ?? 15) || 15));
    db.prepare(`
      INSERT INTO self_healing_monitors (id, name, condition_type, condition_value, remediation_script_id, cooldown_min, max_retries, verify_after_sec, alert_on_failure, tenant_id, enabled)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
    `).run(
      id,
      body.name.trim(),
      normalizeSelfHealingConditionType(body.condition_type),
      body.condition_value || 'Spooler',
      scriptId,
      Math.max(1, Number(body.cooldown_min || 15)),
      maxRetries,
      verifyAfterSec,
      body.alert_on_failure !== false ? 1 : 0,
      targetTenantId
    );
    return { success: true, monitor: db.prepare('SELECT * FROM self_healing_monitors WHERE id = ?').get(id) };
  });

  server.put('/api/self-healing/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM self_healing_monitors WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Watchdog monitor not found.' });
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    const existingScript = db.prepare('SELECT * FROM scripts WHERE id = ?').get(existing.remediation_script_id) as any;
    if (existingScript && !canUserRunScriptRole(user?.role || '', existingScript.required_role)) {
      return reply.status(403).send({ error: 'Insufficient privileges to modify watchdog using a restricted script.' });
    }

    const body = (request.body || {}) as {
      enabled?: boolean | number;
      cooldown_min?: number;
      max_retries?: number;
      verify_after_sec?: number;
      condition_type?: string;
      condition_value?: string;
      alert_on_failure?: boolean;
      name?: string;
      remediation_script_id?: string;
      tenant_id?: string | null;
    };
    if (body.remediation_script_id) {
      const nextScript = db.prepare('SELECT * FROM scripts WHERE id = ?').get(body.remediation_script_id) as any;
      if (!nextScript) return reply.status(404).send({ error: 'Remediation script not found.' });
      if (!canUserRunScriptRole(user?.role || '', nextScript.required_role)) {
        return reply.status(403).send({
          error: `Forbidden: remediation script "${nextScript.name}" requires role '${nextScript.required_role}'.`
        });
      }
      if (nextScript.tenant_id && nextScript.tenant_id !== 'all' && !canUserAccessTenant(user, nextScript.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: remediation script is outside your tenant scope.' });
      }
    }
    const nextTenantId =
      body.tenant_id !== undefined
        ? body.tenant_id && body.tenant_id !== 'all'
          ? String(body.tenant_id)
          : null
        : existing.tenant_id ?? null;
    if (nextTenantId ? !canUserAccessTenant(user, nextTenantId) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }

    db.prepare(`
      UPDATE self_healing_monitors SET
        enabled = COALESCE(?, enabled),
        cooldown_min = COALESCE(?, cooldown_min),
        max_retries = COALESCE(?, max_retries),
        verify_after_sec = COALESCE(?, verify_after_sec),
        condition_type = COALESCE(?, condition_type),
        condition_value = COALESCE(?, condition_value),
        alert_on_failure = COALESCE(?, alert_on_failure),
        name = COALESCE(?, name),
        remediation_script_id = COALESCE(?, remediation_script_id),
        tenant_id = ?
      WHERE id = ?
    `).run(
      body.enabled !== undefined ? (body.enabled ? 1 : 0) : null,
      body.cooldown_min != null ? Math.max(1, Number(body.cooldown_min)) : null,
      body.max_retries != null ? Math.max(1, Math.min(5, Number(body.max_retries) || 2)) : null,
      body.verify_after_sec != null ? Math.max(2, Math.min(60, Number(body.verify_after_sec) || 15)) : null,
      body.condition_type !== undefined ? normalizeSelfHealingConditionType(body.condition_type) : null,
      body.condition_value ?? null,
      body.alert_on_failure !== undefined ? (body.alert_on_failure ? 1 : 0) : null,
      body.name ?? null,
      body.remediation_script_id ?? null,
      nextTenantId,
      id
    );
    return { success: true, monitor: db.prepare('SELECT * FROM self_healing_monitors WHERE id = ?').get(id) };
  });

  server.delete('/api/self-healing/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM self_healing_monitors WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Watchdog monitor not found.' });
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    const existingScript = db.prepare('SELECT * FROM scripts WHERE id = ?').get(existing.remediation_script_id) as any;
    if (existingScript && !canUserRunScriptRole(user?.role || '', existingScript.required_role)) {
      return reply.status(403).send({ error: 'Insufficient privileges to delete watchdog using a restricted script.' });
    }
    db.prepare('DELETE FROM self_healing_monitors WHERE id = ?').run(id);
    return { success: true };
  });

  server.post('/api/self-healing/evaluate', async (request) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const monitors = (db.prepare('SELECT * FROM self_healing_monitors WHERE enabled = 1').all() as any[]).filter((m) =>
      m.tenant_id ? canUserAccessTenant(user, m.tenant_id) : isGlobalUser
    );
    const devices = (
      db
        .prepare(
          "SELECT d.*, t.name as tenant_name FROM devices d LEFT JOIN tenants t ON d.tenant_id = t.id WHERE d.status = 'online' AND COALESCE(d.lifecycle_state, 'active') = 'active'"
        )
        .all() as any[]
    ).filter((d) => canUserAccessTenant(user, d.tenant_id));
    const signingSettings = (db
      .prepare('SELECT code_signing_enabled, code_signing_sign_scripts, code_signing_strict_verify FROM settings WHERE id = 1')
      .get() || {}) as {
      code_signing_enabled?: number;
      code_signing_sign_scripts?: number;
      code_signing_strict_verify?: number;
    };

    const triggered: any[] = [];
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const oneHourAgoIso = new Date(nowMs - 3600_000).toISOString();

    const activeWindows = db
      .prepare('SELECT device_id, tenant_id FROM maintenance_windows WHERE is_active = 1 AND start_time <= ? AND end_time >= ?')
      .all(nowIso, nowIso) as Array<{ device_id: string | null; tenant_id: string | null }>;
    const hasGlobalMw = activeWindows.some((w) => !w.device_id && !w.tenant_id);
    const mwDeviceIds = new Set(activeWindows.map((w) => w.device_id).filter((id): id is string => Boolean(id)));
    const mwTenantIds = new Set(activeWindows.map((w) => w.tenant_id).filter((id): id is string => Boolean(id)));

    const scriptIds = Array.from(new Set(monitors.map((m: any) => m.remediation_script_id).filter(Boolean)));
    const scriptMap = new Map<string, any>();
    if (scriptIds.length > 0) {
      const ph = scriptIds.map(() => '?').join(',');
      const foundScripts = db.prepare(`SELECT * FROM scripts WHERE id IN (${ph})`).all(...scriptIds) as any[];
      for (const s of foundScripts) scriptMap.set(s.id, s);
    }

    for (const dev of devices) {
      if (hasGlobalMw || mwDeviceIds.has(dev.id) || (dev.tenant_id && mwTenantIds.has(dev.tenant_id))) {
        continue;
      }
      if (dev.maintenance_until && new Date(dev.maintenance_until).getTime() > nowMs) {
        continue;
      }

      const policy = resolveEffectiveDevicePolicy(dev.id);
      if (!policy.selfHealingEnabled) continue;

      const hourlyRuns = (
        db
          .prepare('SELECT COUNT(*) as c FROM remediation_logs WHERE device_id = ? AND executed_at >= ?')
          .get(dev.id, oneHourAgoIso) as { c: number }
      ).c;
      if (hourlyRuns >= (policy.selfHealingMaxHourlyRuns || 3)) {
        continue;
      }

      for (const mon of monitors) {
        if (mon.tenant_id && mon.tenant_id !== dev.tenant_id) continue;
        const scriptCheck = scriptMap.get(mon.remediation_script_id);
        if (scriptCheck && !canUserRunScriptRole(user?.role || '', scriptCheck.required_role)) continue;
        if (scriptCheck?.tenant_id && scriptCheck.tenant_id !== 'all' && !canUserAccessTenant(user, scriptCheck.tenant_id)) {
          continue;
        }

        const cooldownCutoffIso = new Date(nowMs - Math.max(1, Number(mon.cooldown_min || 15)) * 60_000).toISOString();
        const recentRun = db
          .prepare('SELECT id FROM remediation_logs WHERE monitor_id = ? AND device_id = ? AND executed_at >= ? LIMIT 1')
          .get(mon.id, dev.id, cooldownCutoffIso);
        if (recentRun) continue;

        let matchedReason: string | null = null;
        let serviceRestartOk = true;

        if (mon.condition_type === 'disk_space_low') {
          const total = Number(dev.disk_total_gb || 0);
          const freePct = total > 0 ? (Number(dev.disk_free_gb || 0) / total) * 100 : 100;
          if (freePct < Number(mon.condition_value || 10)) {
            matchedReason = `Free disk space ${freePct.toFixed(1)}% < ${mon.condition_value}% threshold`;
          }
        } else if (mon.condition_type === 'cpu_high') {
          if (Number(dev.cpu_usage || 0) >= Number(mon.condition_value || 85)) {
            matchedReason = `CPU load ${dev.cpu_usage}% >= ${mon.condition_value}% threshold`;
          }
        } else if (mon.condition_type === 'ram_high') {
          const totalRam = Number(dev.ram_total_gb || 0);
          const ramPct = totalRam > 0 ? (Number(dev.ram_used_gb || 0) / totalRam) * 100 : 0;
          if (ramPct >= Number(mon.condition_value || 90)) {
            matchedReason = `Memory usage ${ramPct.toFixed(1)}% >= ${mon.condition_value}% threshold`;
          }
        } else if (mon.condition_type === 'service_stopped') {
          const svcs = await deviceExecutor.getServices(dev.id);
          const targetSvc = svcs.find((s) => s.name.toLowerCase() === String(mon.condition_value || '').toLowerCase());
          if (targetSvc && targetSvc.status === 'Stopped') {
            serviceRestartOk = await deviceExecutor.manageService(dev.id, targetSvc.name, 'start', 'watchdog');
            matchedReason = serviceRestartOk
              ? `Service '${targetSvc.name}' was Stopped — restart command dispatched`
              : `Service '${targetSvc.name}' was Stopped — restart failed`;
          }
        }

        if (matchedReason) {
          const scriptRow = db.prepare('SELECT * FROM scripts WHERE id = ?').get(mon.remediation_script_id) as any;
          let runOutput = matchedReason;
          let remediationOk = serviceRestartOk;
          if (scriptRow?.code) {
            let runCmd = String(scriptRow.code);
            let runShell: 'powershell' | 'bash' | 'batch' =
              scriptRow.language === 'bash'
                ? 'bash'
                : scriptRow.language === 'batch' || scriptRow.language === 'cmd'
                  ? 'batch'
                  : dev.os_type === 'windows'
                    ? 'powershell'
                    : 'bash';
            let blockedBySigning = false;

            if (scriptRow.language === 'python') {
              const b64Py = Buffer.from(runCmd, 'utf8').toString('base64');
              if (dev.os_type === 'windows') {
                runShell = 'powershell';
                runCmd = `$pyCode = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${b64Py}')); if (Get-Command py -ErrorAction SilentlyContinue) { $pyCode | py -3 - } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { $pyCode | python3 - } else { $pyCode | python - }`;
              } else {
                runShell = 'bash';
                runCmd = `if command -v python3 >/dev/null 2>&1; then printf '%s' '${b64Py}' | (base64 -d 2>/dev/null || base64 -D) | python3 -; else printf '%s' '${b64Py}' | (base64 -d 2>/dev/null || base64 -D) | python -; fi`;
              }
            } else if (
              dev.os_type === 'windows' &&
              runShell === 'powershell' &&
              signingSettings.code_signing_enabled &&
              signingSettings.code_signing_sign_scripts
            ) {
              const signedWrap = await codeSigningService.wrapPowerShellExecutionIfSigningEnabled(
                runCmd,
                Boolean(signingSettings.code_signing_strict_verify)
              );
              if (signedWrap.error && signingSettings.code_signing_strict_verify) {
                blockedBySigning = true;
                remediationOk = false;
                runOutput = `${matchedReason}. Code signing policy blocked unsigned PowerShell remediation "${scriptRow.name}": ${signedWrap.error}`;
              } else {
                runCmd = signedWrap.command;
              }
            }

            if (!blockedBySigning) {
              const execRes = await deviceExecutor.executeCommandOnNode(dev.id, runCmd, {
                runAs: 'system',
                shell: runShell,
                timeoutMs: 8000
              });
              remediationOk = remediationOk && execRes.exitCode === 0;
              runOutput = `${matchedReason}. Dispatched runbook "${scriptRow.name}": ${execRes.output}`;
            }
          }

          const logId = `rem-${crypto.randomUUID().slice(0, 8)}`;
          const executedAt = new Date().toISOString();
          const remStatus = remediationOk ? 'Success' : 'Failed';
          db.prepare(`
            INSERT INTO remediation_logs (id, monitor_id, monitor_name, device_id, hostname, script_id, status, output, executed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(
            logId,
            mon.id,
            mon.name,
            dev.id,
            dev.hostname,
            mon.remediation_script_id,
            remStatus,
            runOutput,
            executedAt
          );

          if (policy.selfHealingAlertPsa && Boolean(mon.alert_on_failure) && !remediationOk) {
            const tktNum = `SH-${crypto.randomInt(1000, 9999)}`;
            db.prepare(`
              INSERT INTO psa_tickets (id, ticket_number, title, client_name, tenant_id, device_id, status, priority)
              VALUES (?, ?, ?, ?, ?, ?, 'Open', ?)
            `).run(
              `tkt-sh-${crypto.randomUUID().slice(0, 8)}`,
              tktNum,
              `[Self-Healing ${remStatus}] ${mon.name} on ${dev.hostname}`,
              dev.tenant_name || 'Managed Client',
              dev.tenant_id || null,
              dev.id,
              remediationOk ? 'Medium' : 'High'
            );
          }

          triggered.push({ id: logId, monitor_name: mon.name, hostname: dev.hostname, status: remStatus, output: runOutput });
        }
      }
    }

    const scopedLogs = queryScopedRemediationLogs(user);

    return {
      success: true,
      evaluatedMonitors: monitors.length,
      evaluatedDevices: devices.length,
      remediationsTriggered: triggered.length,
      logs: scopedLogs
    };
  });
}
