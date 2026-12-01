import crypto from 'crypto';
import { db } from '../../db/index.js';
import { meshBridge } from '../meshcentral/index.js';
import { decryptVaultSecret } from '../vault/index.js';
import { codeSigningService } from '../signing/index.js';
import { ingestScriptCustomFieldsFromOutput } from './customFields.js';

const ALLOWED_SMART_GROUP_COLUMNS = new Set([
  'id',
  'tenant_id',
  'tenant_name',
  'site_id',
  'site_name',
  'hostname',
  'os_type',
  'os_version',
  'os_build',
  'ip_address',
  'public_ip',
  'mac_address',
  'status',
  'lifecycle_state',
  'manufacturer',
  'model',
  'cpu_model',
  'cpu_cores',
  'cpu_usage',
  'ram_total_gb',
  'ram_used_gb',
  'disk_total_gb',
  'disk_free_gb',
  'smart_status',
  'serial_number',
  'bios_version',
  'tpm_version',
  'edr_name',
  'edr_status',
  'bitlocker_status',
  'bitlocker_encrypted',
  'pending_reboot',
  'logged_in_user',
  'device_role',
  'patch_ring',
  'quarantined',
  'wol_supported',
  'amt_supported',
  'companion_installed',
  'agent_privilege_mode',
  'agent_transport',
  'ws_connected',
  'agent_binary_variant',
  'pending_patch_count',
  'software_count',
  'uptime_seconds',
  'last_seen',
  'created_at',
  'enrolled_at'
]);

export interface SmartGroupRule {
  field: string;
  operator:
    | 'eq'
    | 'is'
    | 'neq'
    | 'is_not'
    | 'contains'
    | 'not_contains'
    | 'starts_with'
    | 'ends_with'
    | 'gt'
    | 'gte'
    | 'lt'
    | 'lte'
    | 'in'
    | 'is_empty'
    | 'is_not_empty';
  value: any;
}

export interface SmartGroupRuleSet {
  combinator?: 'AND' | 'OR';
  rules: SmartGroupRule[];
}

function compareScalarValue(actual: any, op: string, targetVal: any): boolean {
  const actualStr = String(actual ?? '').trim();
  const actualLower = actualStr.toLowerCase();
  const targetStr = String(targetVal ?? '').trim();
  const targetLower = targetStr.toLowerCase();
  const numActual = Number(actual);
  const numTarget = Number(targetVal);

  switch (op) {
    case 'is_empty':
      return actualStr === '' || actual === null || actual === undefined;
    case 'is_not_empty':
      return actualStr !== '' && actual !== null && actual !== undefined;
    case 'eq':
    case 'is':
    case '=':
    case '==':
      return actualLower === targetLower;
    case 'neq':
    case 'is_not':
    case '!=':
    case '<>':
      return actualLower !== targetLower;
    case 'contains':
      return actualLower.includes(targetLower);
    case 'not_contains':
      return !actualLower.includes(targetLower);
    case 'starts_with':
      return actualLower.startsWith(targetLower);
    case 'ends_with':
      return actualLower.endsWith(targetLower);
    case 'gt':
    case '>':
      return actualStr !== '' && targetStr !== '' && !Number.isNaN(numActual) && !Number.isNaN(numTarget) && numActual > numTarget;
    case 'gte':
    case '>=':
      return actualStr !== '' && targetStr !== '' && !Number.isNaN(numActual) && !Number.isNaN(numTarget) && numActual >= numTarget;
    case 'lt':
    case '<':
      return actualStr !== '' && targetStr !== '' && !Number.isNaN(numActual) && !Number.isNaN(numTarget) && numActual < numTarget;
    case 'lte':
    case '<=':
      return actualStr !== '' && targetStr !== '' && !Number.isNaN(numActual) && !Number.isNaN(numTarget) && numActual <= numTarget;
    case 'in': {
      const arr = Array.isArray(targetVal)
        ? targetVal.map((x) => String(x).trim().toLowerCase())
        : String(targetVal ?? '')
            .split(',')
            .map((s) => s.trim().toLowerCase());
      return arr.includes(actualLower);
    }
    default:
      return false;
  }
}

export function evaluateDeviceAgainstRule(device: any, rule: SmartGroupRule): boolean {
  const field = String(rule.field || '').trim();
  const op = String(rule.operator || (rule as any).op || 'eq').trim();
  const targetVal = rule.value;

  if (field === 'installed_software') {
    const swTerm = String(targetVal ?? '').trim().toLowerCase();
    if (op === 'is_empty') {
      const hasAny = db.prepare('SELECT 1 FROM software_inventory WHERE device_id = ? LIMIT 1').get(device.id);
      return !hasAny;
    }
    if (op === 'is_not_empty') {
      const hasAny = db.prepare('SELECT 1 FROM software_inventory WHERE device_id = ? LIMIT 1').get(device.id);
      return Boolean(hasAny);
    }
    if (!swTerm) return true;
    const rows = db
      .prepare('SELECT name, version, publisher FROM software_inventory WHERE device_id = ?')
      .all(device.id) as Array<{ name: string; version?: string; publisher?: string }>;
    const matches = rows.some((sw) => {
      const nameL = String(sw.name || '').toLowerCase();
      const fullL = `${nameL} ${String(sw.version || '').toLowerCase()} ${String(sw.publisher || '').toLowerCase()}`.trim();
      if (op === 'eq' || op === 'is' || op === '=' || op === '==') return nameL === swTerm;
      if (op === 'neq' || op === 'is_not' || op === '!=' || op === '<>') return nameL === swTerm;
      if (op === 'starts_with') return nameL.startsWith(swTerm);
      if (op === 'ends_with') return nameL.endsWith(swTerm);
      return fullL.includes(swTerm);
    });
    if (op === 'not_contains' || op === 'neq' || op === 'is_not' || op === '!=' || op === '<>') {
      return !matches;
    }
    return matches;
  }

  if (field.startsWith('custom_field:')) {
    const cfKey = field.slice('custom_field:'.length).trim();
    if (!cfKey) return false;
    const def = db
      .prepare("SELECT id, field_type FROM custom_field_definitions WHERE key = ? AND field_type != 'secret' LIMIT 1")
      .get(cfKey) as { id: string; field_type: string } | undefined;
    if (!def) return false;
    const valRow = db
      .prepare('SELECT value FROM custom_field_values WHERE field_id = ? AND entity_id = ? LIMIT 1')
      .get(def.id, device.id) as { value?: string | null } | undefined;
    return compareScalarValue(valRow?.value ?? '', op, targetVal);
  }

  let actual: any;
  switch (field) {
    case 'ram_usage_pct':
      actual = device.ram_total_gb > 0 ? Math.round((Number(device.ram_used_gb || 0) / Number(device.ram_total_gb)) * 100) : 0;
      break;
    case 'disk_free_pct':
      actual = device.disk_total_gb > 0 ? Math.round((Number(device.disk_free_gb || 0) / Number(device.disk_total_gb)) * 100) : 100;
      break;
    case 'tags':
      actual = String(device.tags_json || '[]');
      break;
    case 'maintenance_active': {
      const nowIso = new Date().toISOString();
      const hasUntil = Boolean(device.maintenance_until && String(device.maintenance_until) > nowIso);
      const hasWin = Boolean(
        db
          .prepare(
            'SELECT 1 FROM maintenance_windows WHERE (device_id = ? OR tenant_id = ?) AND is_active = 1 AND start_time <= ? AND end_time >= ? LIMIT 1'
          )
          .get(device.id, device.tenant_id, nowIso, nowIso)
      );
      actual = hasUntil || hasWin ? '1' : '0';
      break;
    }
    default:
      if (!ALLOWED_SMART_GROUP_COLUMNS.has(field)) return false;
      actual = device[field];
      break;
  }

  return compareScalarValue(actual, op, targetVal);
}

export function parseSmartGroupRuleSet(rawRulesJson?: string | null): SmartGroupRuleSet {
  if (!rawRulesJson) return { combinator: 'AND', rules: [] };
  try {
    const parsed = JSON.parse(rawRulesJson);
    if (Array.isArray(parsed)) {
      return {
        combinator: 'AND',
        rules: parsed.map((r: any) => ({
          field: r.field || 'os_type',
          operator: r.operator || r.op || 'eq',
          value: r.value
        }))
      };
    }
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.rules)) {
      const comb = String(parsed.combinator || parsed.logic || 'AND').toUpperCase();
      return {
        combinator: comb === 'OR' ? 'OR' : 'AND',
        rules: parsed.rules.map((r: any) => ({
          field: r.field || 'os_type',
          operator: r.operator || r.op || 'eq',
          value: r.value
        }))
      };
    }
    // Legacy simple key-value map support (e.g. {"os_type": "windows", "pending_reboot": 1})
    if (parsed && typeof parsed === 'object') {
      const rules: SmartGroupRule[] = Object.entries(parsed).map(([k, v]) => ({
        field: k,
        operator: 'eq',
        value: v
      }));
      return { combinator: 'AND', rules };
    }
  } catch {}
  return { combinator: 'AND', rules: [] };
}

export function evaluateSmartGroupDevices(rawRulesJson?: string | null, scopedTenantId?: string | null): any[] {
  let sql = "SELECT * FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active'";
  const params: any[] = [];
  if (scopedTenantId && scopedTenantId !== 'all') {
    sql += ' AND tenant_id = ?';
    params.push(scopedTenantId);
  }
  const candidates = db.prepare(sql).all(...params) as any[];
  const ruleSet = parseSmartGroupRuleSet(rawRulesJson);
  if (ruleSet.rules.length === 0) return candidates;

  return candidates.filter((dev) => {
    if (ruleSet.combinator === 'OR') {
      return ruleSet.rules.some((r) => evaluateDeviceAgainstRule(dev, r));
    }
    return ruleSet.rules.every((r) => evaluateDeviceAgainstRule(dev, r));
  });
}

export interface ScriptParameterDef {
  name: string;
  label?: string;
  type: 'string' | 'number' | 'boolean' | 'choice' | 'secret';
  required?: boolean;
  defaultValue?: string | number | boolean;
  choices?: string[];
}

/**
 * Safely validates typed script parameters and maps them exclusively to `VITRINE_PARAM_<NAME>`
 * environment variables — zero string interpolation into PowerShell/Bash code!
 */
export function buildSafeScriptEnvParams(
  parametersSchemaJson?: string | null,
  providedValues?: Record<string, unknown> | null
): Record<string, string> {
  const env: Record<string, string> = {};
  const input = providedValues && typeof providedValues === 'object' ? providedValues : {};

  let schema: ScriptParameterDef[] = [];
  if (parametersSchemaJson) {
    try {
      const parsed = JSON.parse(parametersSchemaJson);
      if (Array.isArray(parsed)) schema = parsed;
    } catch {}
  }

  for (const def of schema) {
    const cleanKey = String(def.name || '')
      .toUpperCase()
      .replace(/[^A-Z0-9_]/g, '')
      .slice(0, 48);
    if (!cleanKey) continue;
    const rawVal =
      input[def.name] !== undefined
        ? input[def.name]
        : def.defaultValue !== undefined
          ? def.defaultValue
          : (def as any).default;
    if ((rawVal === undefined || rawVal === null || rawVal === '') && def.required) {
      throw new Error(`Missing required script parameter: ${def.label || def.name}`);
    }
    if (rawVal === undefined || rawVal === null) continue;

    if (def.type === 'number') {
      const n = Number(rawVal);
      if (Number.isNaN(n)) throw new Error(`Script parameter '${def.name}' must be a valid number.`);
      env[`VITRINE_PARAM_${cleanKey}`] = String(n);
    } else if (def.type === 'boolean') {
      env[`VITRINE_PARAM_${cleanKey}`] = rawVal === true || rawVal === 'true' || rawVal === '1' ? 'true' : 'false';
    } else if (def.type === 'choice' && Array.isArray(def.choices) && def.choices.length > 0) {
      const s = String(rawVal);
      if (!def.choices.includes(s)) {
        throw new Error(`Invalid choice for '${def.name}'. Allowed: ${def.choices.join(', ')}`);
      }
      env[`VITRINE_PARAM_${cleanKey}`] = s;
    } else if (def.type === 'secret') {
      const strVal = String(rawVal);
      env[`VITRINE_PARAM_${cleanKey}`] = strVal.startsWith('enc:') ? decryptVaultSecret(strVal) : strVal;
    } else {
      env[`VITRINE_PARAM_${cleanKey}`] = String(rawVal).slice(0, 4096);
    }
  }

  // Also allow ad-hoc alphanumeric keys from `input` not listed in schema
  for (const [k, v] of Object.entries(input)) {
    const cleanKey = k
      .toUpperCase()
      .replace(/[^A-Z0-9_]/g, '')
      .slice(0, 48);
    if (!cleanKey || env[`VITRINE_PARAM_${cleanKey}`] !== undefined || v === undefined || v === null) continue;
    env[`VITRINE_PARAM_${cleanKey}`] = String(v).slice(0, 4096);
  }

  return env;
}

/**
 * Resolves supported `$vitrine.*` placeholder tokens inside validated environment parameter
 * values (e.g., `$vitrine.device.hostname`, `$vitrine.device.client_id`, `$vitrine.custom.<key>`).
 */
export function resolveVitrineScriptEnvTokens(
  env: Record<string, string>,
  deviceContext?: {
    id?: string | null;
    hostname?: string | null;
    tenant_id?: string | null;
    customFields?: Record<string, string>;
  } | null
): Record<string, string> {
  if (!deviceContext) return env;
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(env)) {
    if (typeof val !== 'string' || !val.includes('$vitrine.')) {
      out[k] = val;
      continue;
    }
    let resolved = val
      .replace(/\$vitrine\.device\.hostname\b/gi, String(deviceContext.hostname || ''))
      .replace(/\$vitrine\.device\.id\b/gi, String(deviceContext.id || ''))
      .replace(/\$vitrine\.device\.client_id\b/gi, String(deviceContext.tenant_id || ''))
      .replace(/\$vitrine\.device\.tenant_id\b/gi, String(deviceContext.tenant_id || ''));
    if (deviceContext.customFields) {
      resolved = resolved.replace(/\$vitrine\.custom\.([a-zA-Z0-9_-]+)/gi, (_m, key) => {
        const cfKey = String(key || '').toLowerCase();
        for (const [ck, cv] of Object.entries(deviceContext.customFields || {})) {
          if (ck.toLowerCase() === cfKey) return String(cv ?? '');
        }
        return '';
      });
    }
    out[k] = resolved.slice(0, 4096);
  }
  return out;
}

function matchesCronField(fieldExpr: string, value: number, min: number, max: number): boolean {
  const expr = fieldExpr.trim();
  if (expr === '*') return true;

  for (const part of expr.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('*/')) {
      const step = parseInt(trimmed.slice(2), 10);
      if (step > 0 && (value - min) % step === 0) return true;
    } else if (trimmed.includes('-')) {
      const [rangePart, stepPart] = trimmed.split('/');
      const [startStr, endStr] = rangePart.split('-');
      const start = parseInt(startStr, 10);
      const end = parseInt(endStr, 10);
      const step = stepPart ? parseInt(stepPart, 10) : 1;
      if (value >= start && value <= end && (value - start) % Math.max(1, step) === 0) return true;
    } else {
      const exact = parseInt(trimmed, 10);
      if (exact === value || (max === 6 && exact === 7 && value === 0)) return true;
    }
  }
  return false;
}

export function matchesCronExpression(cronExpr: string, date = new Date()): boolean {
  const fields = String(cronExpr || '')
    .trim()
    .split(/\s+/);
  if (fields.length !== 5) return false;
  const [minF, hourF, domF, monF, dowF] = fields;
  return (
    matchesCronField(minF, date.getMinutes(), 0, 59) &&
    matchesCronField(hourF, date.getHours(), 0, 23) &&
    matchesCronField(domF, date.getDate(), 1, 31) &&
    matchesCronField(monF, date.getMonth() + 1, 1, 12) &&
    matchesCronField(dowF, date.getDay(), 0, 6)
  );
}

export function computeNextCronRunIso(cronExpr: string, fromDate = new Date()): string {
  const probe = new Date(fromDate.getTime());
  probe.setSeconds(0, 0);
  for (let i = 1; i <= 60 * 24 * 32; i++) {
    const candidate = new Date(probe.getTime() + i * 60_000);
    if (matchesCronExpression(cronExpr, candidate)) {
      return candidate.toISOString();
    }
  }
  return new Date(fromDate.getTime() + 3600_000).toISOString();
}

export async function executeScheduledAutomationNow(
  automationId: string,
  actorUsername = 'scheduler'
): Promise<{
  success: boolean;
  automationId: string;
  targetedDevices: number;
  succeededCount: number;
  failedCount: number;
}> {
  const auto = db.prepare('SELECT * FROM scheduled_automations WHERE id = ?').get(automationId) as any;
  if (!auto) throw new Error('Scheduled automation not found.');

  const script = db.prepare('SELECT * FROM scripts WHERE id = ?').get(auto.script_id) as any;
  if (!script) throw new Error('Linked script no longer exists.');

  let targetDevices: any[] = [];
  if (auto.target_type === 'tenant' && auto.target_id) {
    targetDevices = db
      .prepare("SELECT * FROM devices WHERE tenant_id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
      .all(auto.target_id) as any[];
  } else if (auto.target_type === 'site' && auto.target_id) {
    targetDevices = db
      .prepare("SELECT * FROM devices WHERE site_id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
      .all(auto.target_id) as any[];
  } else if (auto.target_type === 'device' && auto.target_id) {
    targetDevices = db
      .prepare("SELECT * FROM devices WHERE id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
      .all(auto.target_id) as any[];
  } else if (auto.target_type === 'smart_group' && auto.target_id) {
    const sg = db.prepare('SELECT * FROM smart_groups WHERE id = ?').get(auto.target_id) as any;
    if (sg) {
      targetDevices = evaluateSmartGroupDevices(sg.criteria_json, auto.tenant_id || sg.tenant_id || null);
    }
  } else if (auto.target_type === 'device_list' && auto.target_id) {
    let ids: string[] = [];
    try {
      ids = JSON.parse(auto.target_id);
    } catch {
      ids = String(auto.target_id)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    }
    if (ids.length > 0) {
      const ph = ids.map(() => '?').join(',');
      targetDevices = db
        .prepare(`SELECT * FROM devices WHERE id IN (${ph}) AND COALESCE(lifecycle_state, 'active') = 'active'`)
        .all(...ids) as any[];
    }
  } else {
    targetDevices = evaluateSmartGroupDevices(null, auto.tenant_id || null);
  }

  if (auto.tenant_id && auto.tenant_id !== 'all') {
    targetDevices = targetDevices.filter((d) => d.tenant_id === auto.tenant_id);
  }

  let parsedParams: Record<string, unknown> = {};
  try {
    const rawParams = auto.params_json && auto.params_json !== '{}' ? auto.params_json : auto.parameters_json;
    parsedParams = rawParams ? JSON.parse(rawParams) : {};
  } catch {}
  const envParams = buildSafeScriptEnvParams(script.parameters_schema_json, parsedParams);

  let succeededCount = 0;
  let failedCount = 0;

  const scriptLang =
    script.language === 'powershell'
      ? 'powershell'
      : script.language === 'python'
        ? 'python'
        : script.language === 'batch' || script.language === 'cmd'
          ? 'batch'
          : 'bash';

  for (const dev of targetDevices) {
    const startMs = Date.now();
    const execId = `exec-${crypto.randomUUID()}`;
    const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
    let codeToRun = String(script.code || '');

    if (scriptLang === 'powershell' && isWin) {
      const wrapped = await codeSigningService.wrapPowerShellExecutionIfSigningEnabled(codeToRun);
      if (wrapped.error && !wrapped.command) {
        failedCount++;
        db.prepare(`
          INSERT INTO script_executions (
            id, script_id, script_name, device_id, hostname, triggered_by, run_as, params_json, status, exit_code, output, stdout, stderr, duration_ms
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Failed', 1, ?, '', ?, ?)
        `).run(
          execId,
          script.id,
          script.name,
          dev.id,
          dev.hostname,
          actorUsername,
          auto.run_as || 'system',
          JSON.stringify(parsedParams),
          wrapped.error,
          wrapped.error,
          Math.max(1, Date.now() - startMs)
        );
        continue;
      }
      codeToRun = wrapped.command;
    }

    const res = await meshBridge.executeCommandOnNode(dev.id, codeToRun, {
      runAs: auto.run_as === 'user' ? 'user' : 'system',
      shell: scriptLang,
      timeoutMs: Math.max(5000, Number(script.timeout_sec || 120) * 1000),
      env: envParams
    });
    const durationMs = Math.max(1, Date.now() - startMs);
    const queued = Boolean(!res.live && (res.queued || res.output.startsWith('[Vitrine Companion Queue]')));
    const ok = res.live ? res.exitCode === 0 : queued;
    if (ok) {
      succeededCount++;
      if (res.live && res.output) {
        ingestScriptCustomFieldsFromOutput(dev.id, res.output, script);
      }
    } else {
      failedCount++;
    }
    const execStatus = res.live ? (res.exitCode === 0 ? 'Completed' : 'Failed') : queued ? 'Queued' : 'Failed';

    db.prepare(`
      INSERT INTO script_executions (
        id, script_id, script_name, device_id, hostname, triggered_by, run_as, params_json, status, exit_code, output, stdout, stderr, duration_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      execId,
      script.id,
      script.name,
      dev.id,
      dev.hostname,
      actorUsername,
      auto.run_as || 'system',
      JSON.stringify(parsedParams),
      execStatus,
      res.live ? res.exitCode : -1,
      res.output || '',
      ok ? res.output : '',
      ok ? '' : res.output,
      durationMs
    );
  }

  const overallStatus =
    targetDevices.length === 0
      ? 'idle_no_targets'
      : failedCount === 0
      ? `succeeded (${succeededCount}/${targetDevices.length})`
      : `partial_or_failed (${succeededCount}/${targetDevices.length} ok)`;

  db.prepare(`
    UPDATE scheduled_automations
    SET last_run_at = ?, last_status = ?, run_count = COALESCE(run_count, 0) + 1
    WHERE id = ?
  `).run(new Date().toISOString(), overallStatus, automationId);

  return {
    success: failedCount === 0,
    automationId,
    targetedDevices: targetDevices.length,
    succeededCount,
    failedCount
  };
}

export const runScheduledAutomationNow = executeScheduledAutomationNow;
