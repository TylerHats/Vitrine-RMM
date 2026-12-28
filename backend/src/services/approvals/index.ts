import crypto from 'crypto';
import { db } from '../../db/index.js';
import { canUserAccessTenant, getAllowedTenantIds } from '../auth/index.js';

export type ApprovalMode = 'none' | 'single_super_admin' | 'multi_admin' | 'multi_super_admin';
export type ScriptApprovalMode = 'inherit' | ApprovalMode;
export type ApprovalActionKey =
  | 'bulk_script_run'
  | 'script_run_default'
  | 'laps_reveal_export'
  | 'device_offboard'
  | 'backup_restore'
  | 'dual_control_config'
  | 'updater_apply'
  | 'user_role_elevation'
  | 'jit_admin_elevation';

export interface EvaluateApprovalResult {
  approved: boolean;
  approvalRequired?: boolean;
  request?: any;
  approvalRequest?: any;
  consumedRequestId?: string;
  usedBreakGlass?: boolean;
  errorStatus?: number;
  errorMessage?: string;
  statusCode?: number;
  status?: number;
  error?: string;
  message?: string;
}

export interface ApprovalRuleRecord {
  action_key: ApprovalActionKey;
  label: string;
  description: string;
  category: string;
  enabled: boolean;
  approval_mode: ApprovalMode;
  required_approvals: number;
  expiry_minutes: number;
  min_target_count: number;
  updated_by: string | null;
  updated_at: string;
}

export interface ApprovalVoteRecord {
  userId: string;
  username: string;
  role: string;
  decision: 'approve' | 'reject';
  comment?: string | null;
  decidedAt: string;
}

export type ApprovalExecutorFn = (
  reqRow: any,
  ctx: { approverUsername: string }
) => Promise<unknown> | unknown;

export const APPROVAL_MODES = new Set<ApprovalMode>([
  'none',
  'single_super_admin',
  'multi_admin',
  'multi_super_admin'
]);

export const SCRIPT_APPROVAL_MODES = new Set<ScriptApprovalMode>([
  'inherit',
  'none',
  'single_super_admin',
  'multi_admin',
  'multi_super_admin'
]);

export const APPROVAL_ACTION_KEYS = new Set<ApprovalActionKey>([
  'bulk_script_run',
  'script_run_default',
  'laps_reveal_export',
  'device_offboard',
  'backup_restore',
  'dual_control_config',
  'updater_apply',
  'user_role_elevation',
  'jit_admin_elevation'
]);

export const SUPER_ADMIN_ONLY_ACTIONS = new Set<string>([
  'backup_restore',
  'dual_control_config',
  'updater_apply',
  'user_role_elevation',
  'jit_admin_elevation'
]);

const SUPER_ADMIN_PEER_ROLES = new Set(['super_admin', 'msp_super_admin']);
const ADMIN_AND_SUPER_ADMIN_PEER_ROLES = new Set(['super_admin', 'msp_super_admin', 'admin', 'tenant_admin']);

const executors = new Map<ApprovalActionKey, ApprovalExecutorFn>();
const skipAutoRunRequestIds = new Set<string>();
const executingRequestIds = new Set<string>();

function parseJsonSafe<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function normalizeRole(role?: string | null): string {
  return String(role || '').trim().toLowerCase();
}

export function isSuperAdminHumanUser(user: any): boolean {
  if (!user || user.is_api_key) return false;
  return SUPER_ADMIN_PEER_ROLES.has(normalizeRole(user.role));
}

function isEligibleAdminVoterRole(role?: string | null): boolean {
  return ADMIN_AND_SUPER_ADMIN_PEER_ROLES.has(normalizeRole(role));
}

function insertApprovalAudit(username: string, action: string, details: string, deviceId: string | null = null): void {
  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, ?, ?, ?)
  `).run(`aud-apr-${crypto.randomUUID()}`, username || 'system', deviceId, action, details);
}

function expireStaleApprovalRequests(): void {
  try {
    db.prepare(`
      UPDATE approval_requests
      SET status = 'expired'
      WHERE status IN ('pending', 'approved')
        AND expires_at <= ?
    `).run(new Date().toISOString());
  } catch {
    // Ignore when table is unavailable during early bootstrap
  }
}

function formatApprovalRule(row: any): ApprovalRuleRecord {
  return {
    action_key: row.action_key,
    label: row.label,
    description: row.description || '',
    category: row.category || 'admin_action',
    enabled: Boolean(row.enabled),
    approval_mode: (APPROVAL_MODES.has(normalizeRole(row.approval_mode) as ApprovalMode)
      ? normalizeRole(row.approval_mode)
      : 'none') as ApprovalMode,
    required_approvals: Math.max(1, Number(row.required_approvals ?? 1) || 1),
    expiry_minutes: Math.max(1, Number(row.expiry_minutes ?? 60) || 60),
    min_target_count: Math.max(1, Number(row.min_target_count ?? 1) || 1),
    updated_by: row.updated_by || null,
    updated_at: row.updated_at || ''
  };
}

export function formatApprovalRequest(row: any): any {
  if (!row) return null;
  let actionLabel: string | undefined = row.action_label;
  if (!actionLabel && row.action_key) {
    try {
      const ruleRow = db
        .prepare('SELECT label FROM approval_rules WHERE action_key = ?')
        .get(row.action_key) as { label?: string } | undefined;
      actionLabel = ruleRow?.label || undefined;
    } catch {
      // Ignore if approval_rules lookup fails
    }
  }
  return {
    ...row,
    action_label: actionLabel || row.action_key,
    required_approvals: Math.max(1, Number(row.required_approvals ?? 1) || 1),
    approvals: parseJsonSafe<ApprovalVoteRecord[]>(row.approvals_json, []),
    payload: parseJsonSafe<unknown>(row.payload_json, null),
    execution_result: parseJsonSafe<unknown>(row.execution_result_json, null)
  };
}

function approvalFailure(status: number, message: string): EvaluateApprovalResult {
  return {
    approved: false,
    errorStatus: status,
    errorMessage: message,
    statusCode: status,
    status,
    error: message,
    message
  };
}

/**
 * Counts active login-capable approver accounts separated into strict Super Admins
 * (`super_admin`, `msp_super_admin`) and combined Admin + Super Admin peers.
 */
export function getActiveApproverPeerCounts(): {
  activeSuperAdmins: number;
  activeAdminsAndSuperAdmins: number;
} {
  const row = db
    .prepare(`
      SELECT
        COALESCE(SUM(CASE WHEN LOWER(TRIM(role)) IN ('super_admin', 'msp_super_admin') THEN 1 ELSE 0 END), 0) AS active_super_admins,
        COALESCE(SUM(CASE WHEN LOWER(TRIM(role)) IN ('super_admin', 'msp_super_admin', 'admin', 'tenant_admin') THEN 1 ELSE 0 END), 0) AS active_admins_and_super_admins
      FROM users
      WHERE COALESCE(active, 1) = 1
        AND ((password_hash IS NOT NULL AND password_hash != '')
         OR (oidc_sub IS NOT NULL AND oidc_sub != ''))
    `)
    .get() as { active_super_admins?: number; active_admins_and_super_admins?: number } | undefined;

  return {
    activeSuperAdmins: Number(row?.active_super_admins ?? 0),
    activeAdminsAndSuperAdmins: Number(row?.active_admins_and_super_admins ?? 0)
  };
}

function requiredPeersForPolicy(mode: ApprovalMode, requiredApprovals: number): {
  pool: 'super_admin' | 'admin';
  requiredPeers: number;
} | null {
  const count = Math.max(1, Number(requiredApprovals) || 1);
  if (mode === 'multi_super_admin') {
    return { pool: 'super_admin', requiredPeers: count + 1 };
  }
  if (mode === 'single_super_admin') {
    return { pool: 'super_admin', requiredPeers: 1 };
  }
  if (mode === 'multi_admin') {
    return { pool: 'admin', requiredPeers: count + 1 };
  }
  return null;
}

/**
 * Simulates removing or changing `targetUserId`'s role and verifies that every enabled
 * `approval_rules` entry and custom script approval policy retains quorum without lockout.
 */
export function assertUserChangePreservesApprovalQuorum(
  targetUserId: string,
  nextRole?: string | null,
  isDeleting?: boolean
): {
  allowed: boolean;
  reason?: string;
  conflicts: Array<{ kind: 'rule' | 'script'; id: string; label: string; required: number }>;
} {
  const activeUsers = db
    .prepare(`
      SELECT id, role
      FROM users
      WHERE COALESCE(active, 1) = 1
        AND ((password_hash IS NOT NULL AND password_hash != '')
         OR (oidc_sub IS NOT NULL AND oidc_sub != ''))
    `)
    .all() as Array<{ id: string; role: string }>;

  let remainingSuperAdmins = 0;
  let remainingAdminsAndSuperAdmins = 0;

  for (const u of activeUsers) {
    let effRole = normalizeRole(u.role);
    if (u.id === targetUserId) {
      if (isDeleting) {
        continue;
      }
      if (nextRole !== undefined && nextRole !== null) {
        effRole = normalizeRole(nextRole);
      }
    }
    if (SUPER_ADMIN_PEER_ROLES.has(effRole)) {
      remainingSuperAdmins++;
    }
    if (ADMIN_AND_SUPER_ADMIN_PEER_ROLES.has(effRole)) {
      remainingAdminsAndSuperAdmins++;
    }
  }

  const conflicts: Array<{ kind: 'rule' | 'script'; id: string; label: string; required: number }> = [];

  const checkPolicy = (
    kind: 'rule' | 'script',
    id: string,
    label: string,
    rawMode: string,
    rawRequired: number
  ) => {
    const mode = normalizeRole(rawMode) as ApprovalMode;
    const req = requiredPeersForPolicy(mode, rawRequired);
    if (!req) return;
    const available = req.pool === 'super_admin' ? remainingSuperAdmins : remainingAdminsAndSuperAdmins;
    if (available < req.requiredPeers) {
      conflicts.push({ kind, id, label, required: req.requiredPeers });
    }
  };

  const enabledRules = db
    .prepare("SELECT action_key, label, approval_mode, required_approvals FROM approval_rules WHERE enabled = 1 AND approval_mode != 'none'")
    .all() as Array<{ action_key: string; label: string; approval_mode: string; required_approvals: number }>;

  for (const r of enabledRules) {
    checkPolicy('rule', r.action_key, r.label || r.action_key, r.approval_mode, r.required_approvals);
  }

  const customScripts = db
    .prepare("SELECT id, name, approval_mode, approval_required_count FROM scripts WHERE approval_mode != 'inherit' AND approval_mode != 'none'")
    .all() as Array<{ id: string; name: string; approval_mode: string; approval_required_count: number }>;

  for (const s of customScripts) {
    checkPolicy('script', s.id, s.name || s.id, s.approval_mode, s.approval_required_count);
  }

  if (conflicts.length > 0) {
    const summary = conflicts
      .map((c) => `${c.kind === 'rule' ? 'Rule' : 'Script'} "${c.label}" requires ${c.required} eligible account(s)`)
      .join('; ');
    return {
      allowed: false,
      reason: `Cannot ${isDeleting ? 'delete' : 'change role of'} user because active Dual-Control quorum would be violated: ${summary}.`,
      conflicts
    };
  }

  return { allowed: true, conflicts: [] };
}

/**
 * Validates rule category restrictions (`super_admin_only` only accepts `none` or `multi_super_admin`)
 * and enforces anti-lockout active peer account minimums when enabled.
 */
export function validateApprovalRulePolicy(params: {
  actionKey: string;
  category?: string;
  enabled: boolean;
  approvalMode: ApprovalMode;
  requiredApprovals: number;
  minTargetCount?: number;
  expiryMinutes?: number;
}): { ok: boolean; valid: boolean; status?: number; error?: string } {
  const mode = normalizeRole(params.approvalMode) as ApprovalMode;
  if (!APPROVAL_MODES.has(mode)) {
    return {
      ok: false,
      valid: false,
      status: 400,
      error: `Invalid approval_mode '${params.approvalMode}'. Allowed values: none, single_super_admin, multi_admin, multi_super_admin.`
    };
  }

  const existingRule = db
    .prepare('SELECT category FROM approval_rules WHERE action_key = ?')
    .get(params.actionKey) as { category?: string } | undefined;
  const resolvedCategory =
    params.category ||
    existingRule?.category ||
    (SUPER_ADMIN_ONLY_ACTIONS.has(params.actionKey) ? 'super_admin_only' : 'admin_action');

  if (resolvedCategory === 'super_admin_only' && mode !== 'none' && mode !== 'multi_super_admin') {
    return {
      ok: false,
      valid: false,
      status: 400,
      error: `Super-Admin-only rule '${params.actionKey}' only permits 'none' or 'multi_super_admin' approval mode (rejected '${mode}').`
    };
  }

  const reqApprovals = Number(params.requiredApprovals);
  if (!Number.isInteger(reqApprovals) || reqApprovals < 1 || reqApprovals > 20) {
    return {
      ok: false,
      valid: false,
      status: 400,
      error: 'required_approvals must be an integer between 1 and 20.'
    };
  }

  if (params.minTargetCount !== undefined) {
    const minTargets = Number(params.minTargetCount);
    if (!Number.isInteger(minTargets) || minTargets < 1) {
      return {
        ok: false,
        valid: false,
        status: 400,
        error: 'min_target_count must be an integer >= 1.'
      };
    }
  }

  if (params.expiryMinutes !== undefined) {
    const expMin = Number(params.expiryMinutes);
    if (!Number.isInteger(expMin) || expMin < 1 || expMin > 43_200) {
      return {
        ok: false,
        valid: false,
        status: 400,
        error: 'expiry_minutes must be an integer between 1 and 43200.'
      };
    }
  }

  if (params.enabled && mode !== 'none') {
    const counts = getActiveApproverPeerCounts();
    if (mode === 'multi_super_admin') {
      const needed = reqApprovals + 1;
      if (counts.activeSuperAdmins < needed) {
        return {
          ok: false,
          valid: false,
          status: 400,
          error: `Anti-lockout check failed for '${params.actionKey}': 'multi_super_admin' with ${reqApprovals} required approval(s) requires at least ${needed} active Super Admin account(s) (currently ${counts.activeSuperAdmins}).`
        };
      }
    } else if (mode === 'multi_admin') {
      const needed = reqApprovals + 1;
      if (counts.activeAdminsAndSuperAdmins < needed) {
        return {
          ok: false,
          valid: false,
          status: 400,
          error: `Anti-lockout check failed for '${params.actionKey}': 'multi_admin' with ${reqApprovals} required approval(s) requires at least ${needed} active Admin or Super Admin account(s) (currently ${counts.activeAdminsAndSuperAdmins}).`
        };
      }
    } else if (mode === 'single_super_admin') {
      if (counts.activeSuperAdmins < 1) {
        return {
          ok: false,
          valid: false,
          status: 400,
          error: `Anti-lockout check failed for '${params.actionKey}': 'single_super_admin' requires at least 1 active Super Admin account (currently ${counts.activeSuperAdmins}).`
        };
      }
    }
  }

  return { ok: true, valid: true };
}

function canonicalizeValue(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : canonicalizeValue(item)));
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      const v = obj[key];
      if (v !== undefined) {
        sorted[key] = canonicalizeValue(v);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Produces deterministic sorted-key JSON serialization and its SHA-256 digest.
 */
export function canonicalPayloadHash(payload: unknown): { json: string; sha256: string } {
  const json = JSON.stringify(canonicalizeValue(payload));
  const sha256 = crypto.createHash('sha256').update(json, 'utf8').digest('hex');
  return { json, sha256 };
}

export function getApprovalRule(actionKey: string): ApprovalRuleRecord | null {
  const row = db.prepare('SELECT * FROM approval_rules WHERE action_key = ?').get(actionKey) as any;
  return row ? formatApprovalRule(row) : null;
}

export function isDualControlConfigActive(): boolean {
  const rule = getApprovalRule('dual_control_config');
  return Boolean(rule && rule.enabled && rule.approval_mode !== 'none');
}

/**
 * Resolves the effective approval policy for a script execution based on script override
 * settings and global `bulk_script_run` / `script_run_default` rules.
 */
export function resolveEffectiveScriptApprovalPolicy(
  script: any,
  targetCount: number
): {
  source: 'script' | 'bulk_script_run' | 'script_run_default' | 'none';
  actionKey: 'bulk_script_run' | 'script_run_default';
  enabled: boolean;
  mode: ApprovalMode;
  requiredApprovals: number;
  expiryMinutes: number;
  rule: ApprovalRuleRecord | null;
} {
  const bulkRule = getApprovalRule('bulk_script_run');
  const defaultRule = getApprovalRule('script_run_default');
  const bulkMin = Math.max(1, Number(bulkRule?.min_target_count ?? 2) || 2);
  const safeCount = Math.max(1, Number(targetCount) || 1);
  const defaultActionKey: 'bulk_script_run' | 'script_run_default' =
    safeCount >= bulkMin ? 'bulk_script_run' : 'script_run_default';

  const scriptMode = normalizeRole(script?.approval_mode || 'inherit') as ScriptApprovalMode;
  const scriptCount = Math.max(1, Number(script?.approval_required_count ?? 1) || 1);

  if (scriptMode !== 'inherit' && APPROVAL_MODES.has(scriptMode as ApprovalMode)) {
    const mode = scriptMode as ApprovalMode;
    const refRule = safeCount >= bulkMin ? bulkRule || defaultRule : defaultRule || bulkRule;
    return {
      source: 'script',
      actionKey: defaultActionKey,
      enabled: mode !== 'none',
      mode,
      requiredApprovals: mode === 'none' ? 0 : mode === 'single_super_admin' ? 1 : scriptCount,
      expiryMinutes: Math.max(1, Number(refRule?.expiry_minutes ?? 60) || 60),
      rule: refRule
    };
  }

  if (bulkRule && bulkRule.enabled && bulkRule.approval_mode !== 'none' && safeCount >= bulkMin) {
    return {
      source: 'bulk_script_run',
      actionKey: 'bulk_script_run',
      enabled: true,
      mode: bulkRule.approval_mode,
      requiredApprovals:
        bulkRule.approval_mode === 'single_super_admin' ? 1 : Math.max(1, bulkRule.required_approvals),
      expiryMinutes: Math.max(1, bulkRule.expiry_minutes),
      rule: bulkRule
    };
  }

  if (defaultRule && defaultRule.enabled && defaultRule.approval_mode !== 'none') {
    return {
      source: 'script_run_default',
      actionKey: 'script_run_default',
      enabled: true,
      mode: defaultRule.approval_mode,
      requiredApprovals:
        defaultRule.approval_mode === 'single_super_admin' ? 1 : Math.max(1, defaultRule.required_approvals),
      expiryMinutes: Math.max(1, defaultRule.expiry_minutes),
      rule: defaultRule
    };
  }

  return {
    source: 'none',
    actionKey: defaultActionKey,
    enabled: false,
    mode: 'none',
    requiredApprovals: 0,
    expiryMinutes: 60,
    rule: null
  };
}

function policyStrengthTuple(mode: ApprovalMode, count: number): [number, number] {
  if (mode === 'none') return [0, 0];
  if (mode === 'single_super_admin') return [1, 1];
  if (mode === 'multi_admin') return [2, Math.max(1, count)];
  return [3, Math.max(1, count)];
}

function isStrictlyWeakerStrength(next: [number, number], baseline: [number, number]): boolean {
  if (next[0] !== baseline[0]) return next[0] < baseline[0];
  return next[1] < baseline[1];
}

/**
 * Returns true if creating or updating a script's `approval_mode` / `approval_required_count`
 * weakens its effective policy relative to its previous state or active global script rules.
 */
export function isScriptApprovalChangeWeakening(params: {
  prevMode?: string | null;
  prevCount?: number | null;
  nextMode: string;
  nextCount: number;
}): boolean {
  const bulkRule = getApprovalRule('bulk_script_run');
  const bulkMin = Math.max(1, Number(bulkRule?.min_target_count ?? 2) || 2);
  const nextNorm = normalizeRole(params.nextMode || 'inherit') as ScriptApprovalMode;
  const nextCount = Math.max(1, Number(params.nextCount) || 1);

  const checkPoints = bulkMin === 1 ? [1] : [1, bulkMin];
  for (const tc of checkPoints) {
    const globalEff = resolveEffectiveScriptApprovalPolicy({ approval_mode: 'inherit', approval_required_count: 1 }, tc);
    const nextEff = resolveEffectiveScriptApprovalPolicy({ approval_mode: nextNorm, approval_required_count: nextCount }, tc);

    if (
      nextNorm !== 'inherit' &&
      isStrictlyWeakerStrength(
        policyStrengthTuple(nextEff.mode, nextEff.requiredApprovals),
        policyStrengthTuple(globalEff.mode, globalEff.requiredApprovals)
      )
    ) {
      return true;
    }

    if (params.prevMode !== undefined && params.prevMode !== null) {
      const prevNorm = normalizeRole(params.prevMode || 'inherit') as ScriptApprovalMode;
      const prevCount = Math.max(1, Number(params.prevCount ?? 1) || 1);
      const prevEff = resolveEffectiveScriptApprovalPolicy(
        { approval_mode: prevNorm, approval_required_count: prevCount },
        tc
      );
      if (
        isStrictlyWeakerStrength(
          policyStrengthTuple(nextEff.mode, nextEff.requiredApprovals),
          policyStrengthTuple(prevEff.mode, prevEff.requiredApprovals)
        )
      ) {
        return true;
      }
    }
  }

  return false;
}

function resolveEffectivePolicyForEvaluation(params: {
  actionKey: ApprovalActionKey;
  targetCount?: number;
  scriptId?: string | null;
  scriptApprovalMode?: string | null;
  scriptApprovalCount?: number | null;
}): {
  enabled: boolean;
  mode: ApprovalMode;
  requiredApprovals: number;
  expiryMinutes: number;
  rule: ApprovalRuleRecord | null;
} {
  if (
    params.actionKey === 'bulk_script_run' ||
    params.actionKey === 'script_run_default' ||
    params.scriptId ||
    params.scriptApprovalMode !== undefined
  ) {
    let modeFromDb = params.scriptApprovalMode;
    let countFromDb = params.scriptApprovalCount;
    if (params.scriptId && (modeFromDb === undefined || countFromDb === undefined)) {
      const sRow = db
        .prepare('SELECT approval_mode, approval_required_count FROM scripts WHERE id = ?')
        .get(params.scriptId) as { approval_mode?: string; approval_required_count?: number } | undefined;
      if (sRow) {
        if (modeFromDb === undefined) modeFromDb = sRow.approval_mode;
        if (countFromDb === undefined) countFromDb = sRow.approval_required_count;
      }
    }

    if (params.scriptId || modeFromDb !== undefined) {
      return resolveEffectiveScriptApprovalPolicy(
        {
          id: params.scriptId,
          approval_mode: modeFromDb ?? 'inherit',
          approval_required_count: countFromDb ?? 1
        },
        params.targetCount ?? 1
      );
    }

    if (params.actionKey === 'bulk_script_run' && params.targetCount !== undefined) {
      return resolveEffectiveScriptApprovalPolicy(
        { approval_mode: 'inherit', approval_required_count: 1 },
        params.targetCount
      );
    }
  }

  const rule = getApprovalRule(params.actionKey);
  if (!rule || !rule.enabled || rule.approval_mode === 'none') {
    return {
      enabled: false,
      mode: 'none',
      requiredApprovals: 0,
      expiryMinutes: 60,
      rule
    };
  }

  return {
    enabled: true,
    mode: rule.approval_mode,
    requiredApprovals: rule.approval_mode === 'single_super_admin' ? 1 : Math.max(1, rule.required_approvals),
    expiryMinutes: Math.max(1, rule.expiry_minutes),
    rule
  };
}

/**
 * Evaluates whether an action is immediately permitted, consumes an approved request atomically,
 * processes solo-super-admin emergency break-glass, or creates/reuses a pending approval request.
 */
export function evaluateOrConsumeApproval(params: {
  actionKey: ApprovalActionKey;
  actorUser: any;
  targetCount?: number;
  scriptId?: string | null;
  scriptApprovalMode?: string | null;
  scriptApprovalCount?: number | null;
  targetSummary: string;
  payloadForHash: unknown;
  tenantId?: string | null;
  approvalRequestId?: string | null;
  soloSuperAdminBreakGlass?: boolean;
  mfaVerified?: boolean;
  skipExecutorAutoRun?: boolean;
}): EvaluateApprovalResult {
  expireStaleApprovalRequests();

  const policy = resolveEffectivePolicyForEvaluation(params);
  if (!policy.enabled || policy.mode === 'none') {
    return { approved: true };
  }

  if (policy.mode === 'single_super_admin' && isSuperAdminHumanUser(params.actorUser) && !params.approvalRequestId) {
    return { approved: true };
  }

  const canon = canonicalPayloadHash(params.payloadForHash);

  if (params.approvalRequestId) {
    const txResult = db
      .transaction((): EvaluateApprovalResult => {
        const reqRow = db
          .prepare('SELECT * FROM approval_requests WHERE id = ?')
          .get(params.approvalRequestId) as any;

        if (!reqRow) {
          return approvalFailure(404, 'Approval request not found.');
        }

        if (reqRow.status === 'executed') {
          return approvalFailure(409, 'Approval request has already been consumed.');
        }

        if (reqRow.status !== 'approved') {
          return approvalFailure(409, `Approval request status is '${reqRow.status}', expected 'approved'.`);
        }

        if (!reqRow.expires_at || new Date(reqRow.expires_at).getTime() <= Date.now()) {
          db.prepare("UPDATE approval_requests SET status = 'expired' WHERE id = ? AND status = 'approved'").run(
            reqRow.id
          );
          return approvalFailure(410, 'Approval request has expired.');
        }

        if (reqRow.action_key !== params.actionKey) {
          return approvalFailure(403, 'Approval request action mismatch.');
        }

        if (reqRow.payload_sha256 !== canon.sha256) {
          return approvalFailure(
            403,
            'Approval request payload hash mismatch (action parameters changed after approval).'
          );
        }

        if (
          reqRow.requester_user_id &&
          String(reqRow.requester_user_id) !== String(params.actorUser?.id || '') &&
          !isSuperAdminHumanUser(params.actorUser)
        ) {
          return approvalFailure(
            403,
            'Approval request may only be consumed by its requester or an MSP Super Admin.'
          );
        }

        const upd = db
          .prepare(`
            UPDATE approval_requests
            SET status = 'executed',
                executed_at = CURRENT_TIMESTAMP
            WHERE id = ? AND status = 'approved'
          `)
          .run(reqRow.id);

        if (upd.changes !== 1) {
          return approvalFailure(409, 'Approval request could not be consumed (concurrent state change).');
        }

        insertApprovalAudit(
          String(params.actorUser?.username || 'system'),
          'Approval Request Consumed',
          `Consumed approved Dual-Control request ${reqRow.id} for '${params.actionKey}' (${params.targetSummary})`
        );

        return {
          approved: true,
          consumedRequestId: reqRow.id
        };
      })
      .immediate();

    return txResult;
  }

  if (params.soloSuperAdminBreakGlass === true) {
    if (!isSuperAdminHumanUser(params.actorUser)) {
      return approvalFailure(
        403,
        'Solo-Super-Admin break-glass override requires an authenticated human Super Admin session.'
      );
    }

    if (params.mfaVerified !== true) {
      return approvalFailure(403, 'Step-Up MFA verification is required for Solo-Super-Admin break-glass override.');
    }

    const peerCounts = getActiveApproverPeerCounts();
    if (peerCounts.activeSuperAdmins >= 2) {
      return approvalFailure(
        403,
        'Solo-Super-Admin break-glass is disabled when 2 or more active Super Admins exist'
      );
    }

    const actorName = String(params.actorUser?.username || 'super_admin');
    insertApprovalAudit(
      actorName,
      'Dual-Control Solo-Super-Admin Break-Glass Override',
      `CRITICAL: Solo-Super-Admin break-glass override invoked for '${params.actionKey}' (${params.targetSummary})`
    );
    try {
      db.prepare(`
        INSERT INTO notifications (id, tenant_id, type, title, message, severity, is_read)
        VALUES (?, ?, 'dual_control_break_glass', ?, ?, 'critical', 0)
      `).run(
        `notif-bkgl-${crypto.randomUUID().slice(0, 8)}`,
        params.tenantId || null,
        `CRITICAL: Solo-Super-Admin Break-Glass Used (${params.actionKey})`,
        `${actorName} invoked emergency solo-Super-Admin Dual-Control override for: ${params.targetSummary}`
      );
    } catch {
      // Non-fatal if notifications insert fails in minimal DB fixtures
    }

    return {
      approved: true,
      usedBreakGlass: true
    };
  }

  const requesterUserId = String(params.actorUser?.id || 'system');
  const requesterUsername = String(params.actorUser?.username || 'system');
  const requesterRole = String(params.actorUser?.role || 'technician');
  const nowIso = new Date().toISOString();

  const existingOpen = db
    .prepare(`
      SELECT *
      FROM approval_requests
      WHERE action_key = ?
        AND payload_sha256 = ?
        AND requester_user_id = ?
        AND approval_mode = ?
        AND required_approvals = ?
        AND status IN ('pending', 'approved')
        AND expires_at > ?
      ORDER BY CASE status WHEN 'approved' THEN 0 ELSE 1 END, created_at DESC
      LIMIT 1
    `)
    .get(
      params.actionKey,
      canon.sha256,
      requesterUserId,
      policy.mode,
      policy.requiredApprovals,
      nowIso
    ) as any;

  if (existingOpen) {
    if (params.skipExecutorAutoRun) {
      if (skipAutoRunRequestIds.size >= 1000) {
        const first = skipAutoRunRequestIds.values().next().value;
        if (first !== undefined) skipAutoRunRequestIds.delete(first);
      }
      skipAutoRunRequestIds.add(existingOpen.id);
    }
    const formatted = formatApprovalRequest(existingOpen);
    return {
      approved: false,
      approvalRequired: true,
      request: formatted,
      approvalRequest: formatted,
      message: `Dual-Control approval required (${policy.mode}, quorum=${policy.requiredApprovals}). Existing request ${formatted.id} is awaiting completion.`
    };
  }

  const reqId = `apr-${crypto.randomUUID()}`;
  const expiresAt = new Date(Date.now() + policy.expiryMinutes * 60_000).toISOString();
  const storedPayloadJson = params.skipExecutorAutoRun
    ? JSON.stringify({ ...(parseJsonSafe<Record<string, any>>(canon.json, {}) || {}), __skipAutoRun: true })
    : canon.json;

  db.prepare(`
    INSERT INTO approval_requests (
      id, action_key, script_id, target_summary, payload_json, payload_sha256,
      approval_mode, required_approvals, requester_user_id, requester_username,
      requester_role, tenant_id, status, approvals_json, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '[]', ?)
  `).run(
    reqId,
    params.actionKey,
    params.scriptId || null,
    params.targetSummary,
    storedPayloadJson,
    canon.sha256,
    policy.mode,
    policy.requiredApprovals,
    requesterUserId,
    requesterUsername,
    requesterRole,
    params.tenantId || null,
    expiresAt
  );

  if (params.skipExecutorAutoRun) {
    if (skipAutoRunRequestIds.size >= 1000) {
      const first = skipAutoRunRequestIds.values().next().value;
      if (first !== undefined) skipAutoRunRequestIds.delete(first);
    }
    skipAutoRunRequestIds.add(reqId);
  }

  insertApprovalAudit(
    requesterUsername,
    'Dual-Control Approval Requested',
    `Created approval request ${reqId} for '${params.actionKey}' (${policy.mode}, quorum=${policy.requiredApprovals}): ${params.targetSummary}`
  );

  const inserted = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(reqId);
  const formatted = formatApprovalRequest(inserted);
  return {
    approved: false,
    approvalRequired: true,
    request: formatted,
    approvalRequest: formatted,
    message: `Dual-Control approval required (${policy.mode}, quorum=${policy.requiredApprovals}). Request ${formatted.id} is pending peer approval.`
  };
}

/**
 * Registers an execution callback invoked automatically when a peer vote satisfies quorum
 * for `actionKey` (unless skipped via `skipExecutorAutoRun`).
 */
export function registerApprovalExecutor(actionKey: ApprovalActionKey, fn: ApprovalExecutorFn): void {
  executors.set(actionKey, fn);
}

export function listApprovalRules(): ApprovalRuleRecord[] {
  const rows = db.prepare('SELECT * FROM approval_rules ORDER BY rowid ASC').all() as any[];
  return rows.map(formatApprovalRule);
}

export function listApprovalRequests(status?: string, limit = 100): any[] {
  expireStaleApprovalRequests();
  const safeLimit = Math.max(1, Math.min(500, Number(limit) || 100));
  const cleanStatus = status ? String(status).trim().toLowerCase() : '';
  const rows = (
    cleanStatus && cleanStatus !== 'all'
      ? db
          .prepare('SELECT * FROM approval_requests WHERE status = ? ORDER BY created_at DESC, rowid DESC LIMIT ?')
          .all(cleanStatus, safeLimit)
      : db.prepare('SELECT * FROM approval_requests ORDER BY created_at DESC, rowid DESC LIMIT ?').all(safeLimit)
  ) as any[];
  return rows.map(formatApprovalRequest);
}

/**
 * Records a peer approval or rejection vote on a pending approval request, enforcing
 * non-API-key human sessions, role eligibility, tenant scoping, and no self-approval.
 * Runs any registered executor once quorum is satisfied.
 */
export async function voteOnApprovalRequest(params: {
  requestId: string;
  voter: any;
  decision: 'approve' | 'reject';
  comment?: string;
}): Promise<{
  ok: boolean;
  status: number;
  error?: string;
  request?: any;
  executed?: boolean;
  executionResult?: unknown;
}> {
  const voter = params.voter;
  if (!voter || !voter.id || voter.is_api_key) {
    return {
      ok: false,
      status: 403,
      error: 'API keys and unauthenticated actors cannot vote on approval requests.'
    };
  }

  if (params.decision !== 'approve' && params.decision !== 'reject') {
    return {
      ok: false,
      status: 400,
      error: "Vote decision must be 'approve' or 'reject'."
    };
  }

  expireStaleApprovalRequests();

  const txVote = db
    .transaction((): {
      ok: boolean;
      status: number;
      error?: string;
      reqRow?: any;
      reachedQuorum?: boolean;
      shouldAutoExecute?: boolean;
    } => {
      const reqRow = db
        .prepare('SELECT * FROM approval_requests WHERE id = ?')
        .get(params.requestId) as any;

      if (!reqRow) {
        return { ok: false, status: 404, error: 'Approval request not found.' };
      }

      if (reqRow.status === 'expired' || (reqRow.expires_at && new Date(reqRow.expires_at).getTime() <= Date.now())) {
        if (reqRow.status === 'pending' || reqRow.status === 'approved') {
          db.prepare("UPDATE approval_requests SET status = 'expired' WHERE id = ?").run(reqRow.id);
        }
        return { ok: false, status: 410, error: 'Approval request has expired.' };
      }

      if (reqRow.status !== 'pending') {
        return {
          ok: false,
          status: 409,
          error: `Approval request is '${reqRow.status}' and can no longer receive votes.`
        };
      }

      if (String(voter.id) === String(reqRow.requester_user_id)) {
        return {
          ok: false,
          status: 403,
          error: 'Self-approval is prohibited: requester cannot vote on their own approval request.'
        };
      }

      const mode = normalizeRole(reqRow.approval_mode) as ApprovalMode;
      const voterRole = normalizeRole(voter.role);
      if (mode === 'multi_super_admin' || mode === 'single_super_admin') {
        if (!SUPER_ADMIN_PEER_ROLES.has(voterRole)) {
          return {
            ok: false,
            status: 403,
            error: `Approval mode '${mode}' requires an MSP Super Admin approver.`
          };
        }
      } else if (mode === 'multi_admin') {
        if (!isEligibleAdminVoterRole(voterRole)) {
          return {
            ok: false,
            status: 403,
            error: "Approval mode 'multi_admin' requires an Admin or Super Admin approver."
          };
        }
        if (!SUPER_ADMIN_PEER_ROLES.has(voterRole)) {
          if (reqRow.tenant_id) {
            if (!canUserAccessTenant(voter, reqRow.tenant_id)) {
              return {
                ok: false,
                status: 403,
                error: 'Forbidden: cannot vote on approval request outside your tenant scope.'
              };
            }
          } else if (getAllowedTenantIds(voter) !== null) {
            return {
              ok: false,
              status: 403,
              error: 'Forbidden: tenant-scoped admins cannot vote on fleet-wide approval requests.'
            };
          }
        }
      } else {
        return {
          ok: false,
          status: 400,
          error: `Unsupported approval mode '${reqRow.approval_mode}'.`
        };
      }

      const existingVotes = parseJsonSafe<ApprovalVoteRecord[]>(reqRow.approvals_json, []);
      if (existingVotes.some((v) => String(v.userId) === String(voter.id))) {
        return {
          ok: false,
          status: 409,
          error: 'You have already recorded a vote on this approval request.'
        };
      }

      const nextVotes: ApprovalVoteRecord[] = [
        ...existingVotes,
        {
          userId: String(voter.id),
          username: String(voter.username || 'approver'),
          role: String(voter.role || ''),
          decision: params.decision,
          comment: params.comment ? String(params.comment).trim().slice(0, 500) : null,
          decidedAt: new Date().toISOString()
        }
      ];

      if (params.decision === 'reject') {
        const upd = db
          .prepare(`
            UPDATE approval_requests
            SET status = 'rejected',
                approvals_json = ?
            WHERE id = ? AND status = 'pending'
          `)
          .run(JSON.stringify(nextVotes), reqRow.id);
        if (upd.changes !== 1) {
          return { ok: false, status: 409, error: 'Approval request state changed concurrently.' };
        }
        insertApprovalAudit(
          String(voter.username || 'approver'),
          'Approval Request Rejected',
          `Rejected '${reqRow.action_key}' request ${reqRow.id} (${reqRow.target_summary})`
        );
        const updated = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(reqRow.id);
        return { ok: true, status: 200, reqRow: updated, reachedQuorum: false };
      }

      const approveCount = nextVotes.filter((v) => v.decision === 'approve').length;
      const requiredApprovals = Math.max(1, Number(reqRow.required_approvals ?? 1) || 1);
      const quorumMet = approveCount >= requiredApprovals;
      const nextStatus = quorumMet ? 'approved' : 'pending';

      const upd = db
        .prepare(`
          UPDATE approval_requests
          SET status = ?,
              approvals_json = ?
          WHERE id = ? AND status = 'pending'
        `)
        .run(nextStatus, JSON.stringify(nextVotes), reqRow.id);

      if (upd.changes !== 1) {
        return { ok: false, status: 409, error: 'Approval request state changed concurrently.' };
      }

      insertApprovalAudit(
        String(voter.username || 'approver'),
        quorumMet ? 'Approval Request Approved' : 'Approval Peer Vote Recorded',
        `${quorumMet ? 'Approved' : 'Recorded approval vote for'} '${reqRow.action_key}' request ${reqRow.id} (${approveCount}/${requiredApprovals})`
      );

      const updated = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(reqRow.id);
      const actionKey = reqRow.action_key as ApprovalActionKey;
      const parsedReqPayload = parseJsonSafe<Record<string, any>>(reqRow.payload_json, {});
      const persistedSkipAutoRun = Boolean(parsedReqPayload?.__skipAutoRun);
      const shouldAutoExecute =
        quorumMet && executors.has(actionKey) && !skipAutoRunRequestIds.has(reqRow.id) && !persistedSkipAutoRun;
      if (skipAutoRunRequestIds.has(reqRow.id)) {
        skipAutoRunRequestIds.delete(reqRow.id);
      }
      if (shouldAutoExecute) {
        // Atomically transition approved -> executing inside txVote to prevent TOCTOU double execution
        db.prepare("UPDATE approval_requests SET status = 'executing' WHERE id = ? AND status = 'approved'").run(reqRow.id);
      }
      return {
        ok: true,
        status: 200,
        reqRow: shouldAutoExecute
          ? db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(reqRow.id)
          : updated,
        reachedQuorum: quorumMet,
        shouldAutoExecute
      };
    })
    .immediate();

  if (!txVote.ok || !txVote.reqRow) {
    return { ok: false, status: txVote.status, error: txVote.error };
  }

  const formattedReq = formatApprovalRequest(txVote.reqRow);
  const actionKey = txVote.reqRow.action_key as ApprovalActionKey;
  const executor = executors.get(actionKey);

  if (!txVote.reachedQuorum || !executor || !(txVote as { shouldAutoExecute?: boolean }).shouldAutoExecute) {
    return {
      ok: true,
      status: 200,
      request: formattedReq,
      executed: false
    };
  }

  if (executingRequestIds.has(txVote.reqRow.id)) {
    return {
      ok: false,
      status: 409,
      error: 'Approval request execution is already in progress.',
      request: formattedReq
    };
  }

  executingRequestIds.add(txVote.reqRow.id);
  try {
    const executionResult = await executor(formattedReq, {
      approverUsername: String(voter.username || 'approver')
    });

    let finalReq = {
      ...formattedReq,
      status: 'executed',
      executed_at: new Date().toISOString(),
      execution_result: executionResult ?? null
    };

    try {
      const upd = db
        .prepare(`
          UPDATE approval_requests
          SET status = 'executed',
              executed_at = CURRENT_TIMESTAMP,
              execution_result_json = ?
          WHERE id = ? AND status IN ('approved', 'executing')
        `)
        .run(JSON.stringify(executionResult ?? null), txVote.reqRow.id);

      if (upd.changes === 1) {
        insertApprovalAudit(
          String(voter.username || 'approver'),
          'Approval Request Executed',
          `Auto-executed approved '${actionKey}' request ${txVote.reqRow.id} (${txVote.reqRow.target_summary})`
        );
        const refreshed = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(txVote.reqRow.id);
        if (refreshed) {
          finalReq = formatApprovalRequest(refreshed);
        }
      }
    } catch {
      // Non-fatal when executor (e.g. backup_restore) replaces the live SQLite DB file
    }

    return {
      ok: true,
      status: 200,
      request: finalReq,
      executed: true,
      executionResult
    };
  } catch (err: any) {
    const errMsg = err?.message || 'Approved action execution failed.';
    const errStatus =
      Number(err?.statusCode) >= 400 && Number(err?.statusCode) < 600 ? Number(err.statusCode) : 400;

    let failedReq = formattedReq;
    try {
      db.prepare(`
        UPDATE approval_requests
        SET status = 'failed',
            execution_result_json = ?
        WHERE id = ? AND status IN ('approved', 'executing')
      `).run(JSON.stringify({ error: errMsg }), txVote.reqRow.id);

      insertApprovalAudit(
        String(voter.username || 'approver'),
        'Approval Request Execution Failed',
        `Execution failed for approved '${actionKey}' request ${txVote.reqRow.id}: ${errMsg}`
      );
      const refreshed = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(txVote.reqRow.id);
      if (refreshed) {
        failedReq = formatApprovalRequest(refreshed);
      }
    } catch {
      // Ignore secondary DB logging failure
    }

    return {
      ok: false,
      status: errStatus,
      error: errMsg,
      request: failedReq
    };
  } finally {
    executingRequestIds.delete(txVote.reqRow.id);
  }
}

/**
 * Cancels a pending approval request when requested by the original requester or a human Super Admin.
 */
export function cancelApprovalRequest(
  requestId: string,
  actorUser: any
): {
  ok: boolean;
  status: number;
  error?: string;
  request?: any;
} {
  if (!actorUser || actorUser.is_api_key) {
    return { ok: false, status: 403, error: 'API keys cannot cancel approval requests.' };
  }

  expireStaleApprovalRequests();

  const existing = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(requestId) as any;
  if (!existing) {
    return { ok: false, status: 404, error: 'Approval request not found.' };
  }

  const isRequester = Boolean(actorUser.id && String(actorUser.id) === String(existing.requester_user_id));
  const isSuper = isSuperAdminHumanUser(actorUser);
  if (!isRequester && !isSuper) {
    return {
      ok: false,
      status: 403,
      error: 'Forbidden: only the requester or an MSP Super Admin can cancel this approval request.'
    };
  }

  if (existing.status !== 'pending') {
    return {
      ok: false,
      status: 409,
      error: `Cannot cancel approval request in '${existing.status}' state.`
    };
  }

  const upd = db
    .prepare("UPDATE approval_requests SET status = 'cancelled' WHERE id = ? AND status = 'pending'")
    .run(requestId);
  if (upd.changes !== 1) {
    return { ok: false, status: 409, error: 'Approval request status changed concurrently.' };
  }

  insertApprovalAudit(
    String(actorUser.username || 'user'),
    'Approval Request Cancelled',
    `Cancelled pending '${existing.action_key}' request ${requestId} (${existing.target_summary})`
  );

  const updated = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(requestId);
  return { ok: true, status: 200, request: formatApprovalRequest(updated) };
}
