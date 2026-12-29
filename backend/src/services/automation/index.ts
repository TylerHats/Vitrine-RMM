import crypto from 'crypto';
import { db } from '../../db/index.js';
import { deviceExecutor } from '../agent/deviceExecutor.js';
import { decryptVaultSecret, MASKED_SECRET } from '../vault/index.js';
import { codeSigningService } from '../signing/index.js';
import { parseUtcSqlTimestampMs } from '../../utils/time.js';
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

export interface SmartGroupEvalCache {
  softwareByDevice: Map<string, Array<{ name: string; version?: string; publisher?: string }>>;
  cfDefByKey: Map<string, { id: string; field_type: string }>;
  cfValuesByDeviceField: Map<string, string>;
  globalMaintenanceActive: boolean;
  maintTenantIds: Set<string>;
  maintDeviceIds: Set<string>;
}

export function evaluateDeviceAgainstRule(
  device: any,
  rule: SmartGroupRule,
  preloaded?: SmartGroupEvalCache
): boolean {
  const field = String(rule.field || '').trim();
  const op = String(rule.operator || (rule as any).op || 'eq').trim();
  const targetVal = rule.value;

  if (field === 'installed_software') {
    const swTerm = String(targetVal ?? '').trim().toLowerCase();
    const rows = preloaded
      ? preloaded.softwareByDevice.get(device.id) || []
      : (db
          .prepare('SELECT name, version, publisher FROM software_inventory WHERE device_id = ?')
          .all(device.id) as Array<{ name: string; version?: string; publisher?: string }>);

    if (op === 'is_empty') {
      return rows.length === 0;
    }
    if (op === 'is_not_empty') {
      return rows.length > 0;
    }
    if (!swTerm) return false;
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
    const def = preloaded
      ? preloaded.cfDefByKey.get(cfKey.toLowerCase())
      : (device.tenant_id
          ? (db
              .prepare(
                `SELECT id, field_type FROM custom_field_definitions
                 WHERE LOWER(key) = LOWER(?) AND field_type != 'secret' AND (tenant_id IS NULL OR tenant_id = ?)
                 ORDER BY CASE WHEN tenant_id = ? THEN 0 ELSE 1 END
                 LIMIT 1`
              )
              .get(cfKey, device.tenant_id, device.tenant_id) as { id: string; field_type: string } | undefined)
          : (db
              .prepare(
                "SELECT id, field_type FROM custom_field_definitions WHERE LOWER(key) = LOWER(?) AND field_type != 'secret' AND tenant_id IS NULL LIMIT 1"
              )
              .get(cfKey) as { id: string; field_type: string } | undefined));
    if (!def || def.field_type === 'secret') return false;
    const val = preloaded
      ? preloaded.cfValuesByDeviceField.get(`${device.id}:${def.id}`) ?? ''
      : ((
          db
            .prepare('SELECT value FROM custom_field_values WHERE field_id = ? AND entity_id = ? LIMIT 1')
            .get(def.id, device.id) as { value?: string | null } | undefined
        )?.value ?? '');
    return compareScalarValue(val, op, targetVal);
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
      const nowMs = Date.now();
      const untilMs = device.maintenance_until ? parseUtcSqlTimestampMs(device.maintenance_until) : NaN;
      const hasUntil = Boolean(!Number.isNaN(untilMs) && untilMs > nowMs);
      let hasWin = false;
      if (preloaded) {
        hasWin =
          preloaded.globalMaintenanceActive ||
          preloaded.maintDeviceIds.has(device.id) ||
          Boolean(device.tenant_id && preloaded.maintTenantIds.has(device.tenant_id));
      } else {
        const nowIso = new Date(nowMs).toISOString();
        hasWin = Boolean(
          db
            .prepare(
              'SELECT 1 FROM maintenance_windows WHERE (device_id = ? OR tenant_id = ? OR (device_id IS NULL AND tenant_id IS NULL)) AND is_active = 1 AND datetime(start_time) <= datetime(?) AND datetime(end_time) >= datetime(?) LIMIT 1'
            )
            .get(device.id, device.tenant_id, nowIso, nowIso)
        );
      }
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
  const hasTenantScope = Boolean(scopedTenantId && scopedTenantId !== 'all');
  if (hasTenantScope) {
    sql += ' AND tenant_id = ?';
    params.push(scopedTenantId);
  }
  const candidates = db.prepare(sql).all(...params) as any[];
  if (candidates.length === 0) return [];
  const ruleSet = parseSmartGroupRuleSet(rawRulesJson);
  if (ruleSet.rules.length === 0) return candidates;

  const needsSoftware = ruleSet.rules.some((r) => r.field === 'installed_software');
  const needsCustomFields = ruleSet.rules.some((r) => String(r.field || '').startsWith('custom_field:'));
  const needsMaintenance = ruleSet.rules.some((r) => r.field === 'maintenance_active');

  const cache: SmartGroupEvalCache = {
    softwareByDevice: new Map(),
    cfDefByKey: new Map(),
    cfValuesByDeviceField: new Map(),
    globalMaintenanceActive: false,
    maintTenantIds: new Set(),
    maintDeviceIds: new Set()
  };

  if (needsSoftware) {
    const swRows = (hasTenantScope
      ? db
          .prepare(
            `SELECT sw.device_id, sw.name, sw.version, sw.publisher
             FROM software_inventory sw
             JOIN devices d ON d.id = sw.device_id
             WHERE COALESCE(d.lifecycle_state, 'active') = 'active' AND d.tenant_id = ?`
          )
          .all(scopedTenantId)
      : db
          .prepare(
            `SELECT sw.device_id, sw.name, sw.version, sw.publisher
             FROM software_inventory sw
             JOIN devices d ON d.id = sw.device_id
             WHERE COALESCE(d.lifecycle_state, 'active') = 'active'`
          )
          .all()) as Array<{ device_id: string; name: string; version?: string; publisher?: string }>;
    for (const sw of swRows) {
      let arr = cache.softwareByDevice.get(sw.device_id);
      if (!arr) {
        arr = [];
        cache.softwareByDevice.set(sw.device_id, arr);
      }
      arr.push(sw);
    }
  }

  if (needsCustomFields) {
    const defs = (hasTenantScope
      ? db
          .prepare(
            "SELECT id, key, field_type FROM custom_field_definitions WHERE COALESCE(field_type, 'text') != 'secret' AND (tenant_id IS NULL OR tenant_id = ?)"
          )
          .all(scopedTenantId)
      : db
          .prepare("SELECT id, key, field_type FROM custom_field_definitions WHERE COALESCE(field_type, 'text') != 'secret'")
          .all()) as Array<{ id: string; key: string; field_type: string }>;
    for (const def of defs) {
      if (def.key) cache.cfDefByKey.set(def.key.toLowerCase(), { id: def.id, field_type: def.field_type });
    }
    const vals = (hasTenantScope
      ? db
          .prepare(
            `SELECT v.field_id, v.entity_id, v.value
             FROM custom_field_values v
             JOIN devices d ON d.id = v.entity_id
             WHERE COALESCE(d.lifecycle_state, 'active') = 'active' AND d.tenant_id = ?`
          )
          .all(scopedTenantId)
      : db
          .prepare(
            `SELECT v.field_id, v.entity_id, v.value
             FROM custom_field_values v
             JOIN devices d ON d.id = v.entity_id
             WHERE COALESCE(d.lifecycle_state, 'active') = 'active'`
          )
          .all()) as Array<{ field_id: string; entity_id: string; value?: string | null }>;
    for (const v of vals) {
      cache.cfValuesByDeviceField.set(`${v.entity_id}:${v.field_id}`, String(v.value ?? ''));
    }
  }

  if (needsMaintenance) {
    const nowIso = new Date().toISOString();
    try {
      const wins = (hasTenantScope
        ? db
            .prepare(
              'SELECT device_id, tenant_id FROM maintenance_windows WHERE is_active = 1 AND (tenant_id IS NULL OR tenant_id = ?) AND datetime(start_time) <= datetime(?) AND datetime(end_time) >= datetime(?)'
            )
            .all(scopedTenantId, nowIso, nowIso)
        : db
            .prepare(
              'SELECT device_id, tenant_id FROM maintenance_windows WHERE is_active = 1 AND datetime(start_time) <= datetime(?) AND datetime(end_time) >= datetime(?)'
            )
            .all(nowIso, nowIso)) as Array<{ device_id?: string | null; tenant_id?: string | null }>;
      for (const w of wins) {
        if (w.device_id) cache.maintDeviceIds.add(w.device_id);
        else if (w.tenant_id) cache.maintTenantIds.add(w.tenant_id);
        else cache.globalMaintenanceActive = true;
      }
    } catch {}
  }

  return candidates.filter((dev) => {
    if (ruleSet.combinator === 'OR') {
      return ruleSet.rules.some((r) => evaluateDeviceAgainstRule(dev, r, cache));
    }
    return ruleSet.rules.every((r) => evaluateDeviceAgainstRule(dev, r, cache));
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
  providedValues?: Record<string, unknown> | null,
  opts?: { allowEncryptedStorage?: boolean }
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
      // Never decrypt arbitrary caller-supplied `enc:` blobs (prevents decryption oracle);
      // only decrypt DB-stored scheduled automation parameters when explicitly opted in.
      env[`VITRINE_PARAM_${cleanKey}`] =
        opts?.allowEncryptedStorage === true && strVal.startsWith('enc:')
          ? decryptVaultSecret(strVal)
          : strVal.slice(0, 4096);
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
      .replace(/\$vitrine\.device\.hostname\b/gi, () => String(deviceContext.hostname || ''))
      .replace(/\$vitrine\.device\.id\b/gi, () => String(deviceContext.id || ''))
      .replace(/\$vitrine\.device\.client_id\b/gi, () => String(deviceContext.tenant_id || ''))
      .replace(/\$vitrine\.device\.tenant_id\b/gi, () => String(deviceContext.tenant_id || ''));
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
  const maxAllowed = max === 6 ? 7 : max;

  for (const part of expr.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.includes('/')) {
      const [rangePart, stepPart] = trimmed.split('/');
      const step = parseInt(stepPart, 10);
      if (!Number.isInteger(step) || step <= 0) continue;
      let start = min;
      let end = max;
      if (rangePart === '*') {
        start = min;
        end = max;
      } else if (rangePart.includes('-')) {
        const [startStr, endStr] = rangePart.split('-');
        start = parseInt(startStr, 10);
        end = parseInt(endStr, 10);
      } else {
        start = parseInt(rangePart, 10);
        end = max;
      }
      if (!Number.isInteger(start) || !Number.isInteger(end)) continue;
      const clampedStart = Math.max(min, start);
      const clampedEnd = Math.min(maxAllowed, end);
      for (let v = clampedStart; v <= clampedEnd; v += step) {
        if (v === value || (max === 6 && v === 7 && value === 0)) return true;
      }
    } else if (trimmed.includes('-')) {
      const [startStr, endStr] = trimmed.split('-');
      const start = parseInt(startStr, 10);
      const end = parseInt(endStr, 10);
      if (!Number.isInteger(start) || !Number.isInteger(end)) continue;
      const clampedStart = Math.max(min, start);
      const clampedEnd = Math.min(maxAllowed, end);
      for (let v = clampedStart; v <= clampedEnd; v++) {
        if (v === value || (max === 6 && v === 7 && value === 0)) return true;
      }
    } else {
      const exact = parseInt(trimmed, 10);
      if (!Number.isInteger(exact)) continue;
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
  const minMatch = matchesCronField(minF, date.getMinutes(), 0, 59);
  const hourMatch = matchesCronField(hourF, date.getHours(), 0, 23);
  const monMatch = matchesCronField(monF, date.getMonth() + 1, 1, 12);
  if (!minMatch || !hourMatch || !monMatch) return false;
  const domWildcard = domF.trim() === '*';
  const dowWildcard = dowF.trim() === '*';
  const domMatch = matchesCronField(domF, date.getDate(), 1, 31);
  const dowMatch = matchesCronField(dowF, date.getDay(), 0, 6);
  return domWildcard || dowWildcard ? domMatch && dowMatch : domMatch || dowMatch;
}

export function computeNextCronRunIso(cronExpr: string, fromDate = new Date()): string {
  const fields = String(cronExpr || '')
    .trim()
    .split(/\s+/);
  if (fields.length !== 5) {
    return new Date(fromDate.getTime() + 3600_000).toISOString();
  }
  const [minF, hourF, domF, monF, dowF] = fields;
  const domWildcard = domF.trim() === '*';
  const dowWildcard = dowF.trim() === '*';

  const probe = new Date(fromDate.getTime());
  probe.setSeconds(0, 0);
  probe.setMinutes(probe.getMinutes() + 1);

  for (let dayOffset = 0; dayOffset <= 1465; dayOffset++) {
    const dayDate = new Date(probe.getFullYear(), probe.getMonth(), probe.getDate() + dayOffset, 0, 0, 0, 0);
    if (!matchesCronField(monF, dayDate.getMonth() + 1, 1, 12)) continue;
    const domMatch = matchesCronField(domF, dayDate.getDate(), 1, 31);
    const dowMatch = matchesCronField(dowF, dayDate.getDay(), 0, 6);
    const dayMatch = domWildcard || dowWildcard ? domMatch && dowMatch : domMatch || dowMatch;
    if (!dayMatch) continue;

    const startHour = dayOffset === 0 ? probe.getHours() : 0;
    for (let h = startHour; h <= 23; h++) {
      if (!matchesCronField(hourF, h, 0, 23)) continue;
      const startMin = dayOffset === 0 && h === probe.getHours() ? probe.getMinutes() : 0;
      for (let m = startMin; m <= 59; m++) {
        if (!matchesCronField(minF, m, 0, 59)) continue;
        const cand = new Date(dayDate.getFullYear(), dayDate.getMonth(), dayDate.getDate(), h, m, 0, 0);
        if (cand.getHours() === h && cand.getMinutes() === m) {
          return cand.toISOString();
        }
      }
    }
  }
  return new Date(fromDate.getTime() + 3600_000).toISOString();
}

function redactSecretParamsForExecutionLog(
  parametersSchemaJson?: string | null,
  providedValues?: Record<string, unknown> | null
): Record<string, unknown> {
  const input = providedValues && typeof providedValues === 'object' ? { ...providedValues } : {};
  let schema: ScriptParameterDef[] = [];
  if (parametersSchemaJson) {
    try {
      const parsed = JSON.parse(parametersSchemaJson);
      if (Array.isArray(parsed)) schema = parsed;
    } catch {}
  }
  const secretNames = new Set(
    schema.filter((d) => d?.type === 'secret' && d?.name).map((d) => String(d.name).toLowerCase())
  );
  for (const key of Object.keys(input)) {
    if (secretNames.has(key.toLowerCase())) {
      input[key] = MASKED_SECRET;
    }
  }
  return input;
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

  const targetType = String(auto.target_type || '').trim();
  const targetId = auto.target_id ? String(auto.target_id).trim() : '';

  let targetDevices: any[] = [];
  if (targetType === 'all') {
    targetDevices = evaluateSmartGroupDevices(null, auto.tenant_id || null);
  } else if (targetType === 'tenant') {
    if (!targetId) throw new Error("Scheduled automation target_type='tenant' requires a target_id.");
    targetDevices = db
      .prepare("SELECT * FROM devices WHERE tenant_id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
      .all(targetId) as any[];
  } else if (targetType === 'site') {
    if (!targetId) throw new Error("Scheduled automation target_type='site' requires a target_id.");
    targetDevices = db
      .prepare("SELECT * FROM devices WHERE site_id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
      .all(targetId) as any[];
  } else if (targetType === 'device') {
    if (!targetId) throw new Error("Scheduled automation target_type='device' requires a target_id.");
    targetDevices = db
      .prepare("SELECT * FROM devices WHERE id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
      .all(targetId) as any[];
  } else if (targetType === 'smart_group') {
    if (!targetId) throw new Error("Scheduled automation target_type='smart_group' requires a target_id.");
    const sg = db.prepare('SELECT * FROM smart_groups WHERE id = ?').get(targetId) as any;
    if (!sg) throw new Error(`Target smart group '${targetId}' was not found.`);
    const effectiveTenantScope =
      !auto.tenant_id || auto.tenant_id === 'all'
        ? sg.tenant_id && sg.tenant_id !== 'all'
          ? sg.tenant_id
          : null
        : auto.tenant_id;
    if (
      auto.tenant_id &&
      auto.tenant_id !== 'all' &&
      sg.tenant_id &&
      sg.tenant_id !== 'all' &&
      auto.tenant_id !== sg.tenant_id
    ) {
      targetDevices = [];
    } else {
      targetDevices = evaluateSmartGroupDevices(sg.criteria_json, effectiveTenantScope);
    }
  } else if (targetType === 'device_list') {
    if (!targetId) throw new Error("Scheduled automation target_type='device_list' requires a target_id.");
    let ids: string[] = [];
    try {
      ids = JSON.parse(targetId);
    } catch {
      ids = targetId
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    }
    if (ids.length === 0) {
      throw new Error("Scheduled automation target_type='device_list' resolved to an empty list.");
    }
    const ph = ids.map(() => '?').join(',');
    targetDevices = db
      .prepare(`SELECT * FROM devices WHERE id IN (${ph}) AND COALESCE(lifecycle_state, 'active') = 'active'`)
      .all(...ids) as any[];
  } else {
    throw new Error(`Invalid or unsupported scheduled automation target_type '${targetType || 'empty'}'.`);
  }

  if (auto.tenant_id && auto.tenant_id !== 'all') {
    targetDevices = targetDevices.filter((d) => d.tenant_id === auto.tenant_id);
  }

  let parsedParams: Record<string, unknown> = {};
  try {
    const rawParams = auto.params_json && auto.params_json !== '{}' ? auto.params_json : auto.parameters_json;
    parsedParams = rawParams ? JSON.parse(rawParams) : {};
  } catch {}
  const envParams = buildSafeScriptEnvParams(script.parameters_schema_json, parsedParams, {
    allowEncryptedStorage: true
  });
  const redactedParamsJson = JSON.stringify(redactSecretParamsForExecutionLog(script.parameters_schema_json, parsedParams));

  // Preload non-secret device custom fields scoped to target devices for $vitrine.custom.<key> token resolution
  const deviceCfMaps = new Map<string, Record<string, string>>();
  if (targetDevices.length > 0) {
    try {
      const targetIds = Array.from(new Set(targetDevices.map((d) => String(d.id || '')).filter(Boolean)));
      for (let i = 0; i < targetIds.length; i += 400) {
        const chunk = targetIds.slice(i, i + 400);
        const ph = chunk.map(() => '?').join(',');
        const cfRows = db
          .prepare(`
            SELECT v.entity_id, d.key, v.value
            FROM custom_field_values v
            JOIN custom_field_definitions d ON d.id = v.field_id
            JOIN devices dev ON dev.id = v.entity_id
            WHERE v.entity_id IN (${ph})
              AND COALESCE(d.field_type, 'text') != 'secret'
              AND d.scope = 'device'
              AND (d.tenant_id IS NULL OR d.tenant_id = dev.tenant_id)
          `)
          .all(...chunk) as Array<{ entity_id: string; key: string; value?: string | null }>;
        for (const r of cfRows) {
          let m = deviceCfMaps.get(r.entity_id);
          if (!m) {
            m = {};
            deviceCfMaps.set(r.entity_id, m);
          }
          m[r.key] = String(r.value ?? '');
        }
      }
    } catch {}
  }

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

  const insertExecStmt = db.prepare(`
    INSERT INTO script_executions (
      id, script_id, script_name, device_id, hostname, triggered_by, run_as, params_json, status, exit_code, output, stdout, stderr, duration_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const hasWindowsTarget = targetDevices.some(
    (d: any) => String(d.os_type || '').toLowerCase() === 'windows'
  );
  let preSignedPsCommand: string | null = null;
  let preSignPsError: string | null = null;
  if (scriptLang === 'powershell' && hasWindowsTarget) {
    const wrapped = await codeSigningService.wrapPowerShellExecutionIfSigningEnabled(String(script.code || ''));
    if (wrapped.error && !wrapped.command) {
      preSignPsError = wrapped.error;
    } else {
      preSignedPsCommand = wrapped.command;
    }
  }

  const runOnDevice = async (dev: any) => {
    const startMs = Date.now();
    const execId = `exec-${crypto.randomUUID()}`;
    const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
    let codeToRun = String(script.code || '');

    if (scriptLang === 'powershell' && isWin) {
      if (preSignPsError && preSignedPsCommand === null) {
        failedCount++;
        insertExecStmt.run(
          execId,
          script.id,
          script.name,
          dev.id,
          dev.hostname,
          actorUsername,
          auto.run_as || 'system',
          redactedParamsJson,
          'Failed',
          1,
          preSignPsError,
          '',
          preSignPsError,
          Math.max(1, Date.now() - startMs)
        );
        return;
      }
      if (preSignedPsCommand !== null) {
        codeToRun = preSignedPsCommand;
      }
    }

    const resolvedEnv = resolveVitrineScriptEnvTokens(envParams, {
      id: dev.id,
      hostname: dev.hostname,
      tenant_id: dev.tenant_id,
      customFields: deviceCfMaps.get(dev.id)
    });

    const res = await deviceExecutor.executeCommandOnNode(dev.id, codeToRun, {
      runAs: auto.run_as === 'user' ? 'user' : 'system',
      shell: scriptLang,
      timeoutMs: Math.max(5000, Number(script.timeout_sec || 120) * 1000),
      env: resolvedEnv,
      executionId: execId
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

    insertExecStmt.run(
      execId,
      script.id,
      script.name,
      dev.id,
      dev.hostname,
      actorUsername,
      auto.run_as || 'system',
      redactedParamsJson,
      execStatus,
      res.live ? res.exitCode : -1,
      res.output || '',
      ok ? res.output : '',
      ok ? '' : res.output,
      durationMs
    );
  };

  const CONCURRENCY = 10;
  for (let i = 0; i < targetDevices.length; i += CONCURRENCY) {
    const batch = targetDevices.slice(i, i + CONCURRENCY);
    await Promise.all(batch.map((dev) => runOnDevice(dev)));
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
