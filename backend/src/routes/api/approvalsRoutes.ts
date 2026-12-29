import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import crypto from 'crypto';
import { db } from '../../db/index.js';
import {
  canUserAccessTenant,
  getActorUsername,
  getAllowedTenantIds,
  isTechnicianOrAbove
} from '../../services/auth/index.js';
import {
  cancelApprovalRequest,
  evaluateOrConsumeApproval,
  formatApprovalRequest,
  getActiveApproverPeerCounts,
  getApprovalRule,
  isSuperAdminHumanUser,
  listApprovalRequests,
  listApprovalRules,
  registerApprovalExecutor,
  SUPER_ADMIN_ONLY_ACTIONS,
  validateApprovalRulePolicy,
  voteOnApprovalRequest,
  type ApprovalMode
} from '../../services/approvals/index.js';
import { applyApprovedScriptPolicyPayload } from './scriptsAndHealing.js';
import { requireStepUpMfaIfEnforced } from './middleware.js';

interface NormalizedRuleUpdate {
  action_key: string;
  enabled: boolean;
  approval_mode: ApprovalMode;
  required_approvals: number;
  expiry_minutes: number;
  min_target_count: number;
}

function normalizeAndValidateRuleUpdates(rawItems: any[]):
  | { ok: true; updates: NormalizedRuleUpdate[] }
  | { ok: false; status: number; error: string } {
  if (!Array.isArray(rawItems) || rawItems.length === 0) {
    return { ok: false, status: 400, error: 'At least one approval rule update is required.' };
  }

  const deduped = new Map<string, NormalizedRuleUpdate>();
  for (const item of rawItems) {
    const actionKey = String(item?.action_key || item?.actionKey || '').trim();
    if (!actionKey) {
      return { ok: false, status: 400, error: 'Each rule update must specify action_key.' };
    }

    const existing = db.prepare('SELECT * FROM approval_rules WHERE action_key = ?').get(actionKey) as any;
    if (!existing) {
      return { ok: false, status: 404, error: `Approval rule '${actionKey}' not found.` };
    }

    const enabled = item.enabled !== undefined ? Boolean(item.enabled) : Boolean(existing.enabled);
    const rawApprovalMode =
      item.approval_mode !== undefined
        ? item.approval_mode
        : item.approvalMode !== undefined
          ? item.approvalMode
          : existing.approval_mode || 'none';
    const approvalMode = String(rawApprovalMode).trim().toLowerCase() as ApprovalMode;
    const rawRequiredApprovals =
      item.required_approvals !== undefined ? item.required_approvals : item.requiredApprovals;
    const requiredApprovals =
      rawRequiredApprovals !== undefined ? Number(rawRequiredApprovals) : Number(existing.required_approvals ?? 1);
    const rawExpiryMinutes =
      item.expiry_minutes !== undefined ? item.expiry_minutes : item.expiryMinutes;
    const expiryMinutes =
      rawExpiryMinutes !== undefined ? Number(rawExpiryMinutes) : Number(existing.expiry_minutes ?? 60);
    const rawMinTargetCount =
      item.min_target_count !== undefined ? item.min_target_count : item.minTargetCount;
    const minTargetCount =
      rawMinTargetCount !== undefined ? Number(rawMinTargetCount) : Number(existing.min_target_count ?? 1);

    const validation = validateApprovalRulePolicy({
      actionKey,
      category: existing.category,
      enabled,
      approvalMode,
      requiredApprovals,
      minTargetCount,
      expiryMinutes
    });
    if (!validation.ok) {
      return {
        ok: false,
        status: validation.status || 400,
        error: validation.error || `Invalid approval policy for '${actionKey}'.`
      };
    }

    deduped.set(actionKey, {
      action_key: actionKey,
      enabled,
      approval_mode: approvalMode,
      required_approvals: requiredApprovals,
      expiry_minutes: expiryMinutes,
      min_target_count: minTargetCount
    });
  }

  const updates = Array.from(deduped.values()).sort((a, b) => a.action_key.localeCompare(b.action_key));
  return { ok: true, updates };
}

function applyApprovalRuleUpdates(updates: NormalizedRuleUpdate[], actorUsername: string) {
  const tx = db.transaction(() => {
    const stmt = db.prepare(`
      UPDATE approval_rules
      SET enabled = ?,
          approval_mode = ?,
          required_approvals = ?,
          expiry_minutes = ?,
          min_target_count = ?,
          updated_by = ?,
          updated_at = CURRENT_TIMESTAMP
      WHERE action_key = ?
    `);
    for (const u of updates) {
      stmt.run(
        u.enabled ? 1 : 0,
        u.approval_mode,
        u.required_approvals,
        u.expiry_minutes,
        u.min_target_count,
        actorUsername,
        u.action_key
      );
    }
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Dual-Control Rules Updated', ?)
    `).run(
      `aud-dc-${crypto.randomUUID()}`,
      actorUsername,
      `Updated Dual-Control approval rules: ${updates
        .map((u) => `${u.action_key}=${u.enabled ? `${u.approval_mode}(${u.required_approvals})` : 'disabled'}`)
        .join(', ')}`
    );
  });
  tx();
}

function canUserViewApprovalRequest(user: any, reqRow: any): boolean {
  if (!user || user.is_api_key) return false;
  if (isSuperAdminHumanUser(user)) return true;
  if (String(reqRow.requester_user_id) === String(user.id)) return true;

  const lowerRole = String(user.role || '').trim().toLowerCase();
  if (lowerRole === 'auditor') {
    const hasExplicitScope =
      Boolean(user.tenant_id) ||
      (Array.isArray(user.allowed_tenant_ids) && user.allowed_tenant_ids.length > 0);
    if (hasExplicitScope) {
      return Boolean(reqRow.tenant_id && canUserAccessTenant(user, reqRow.tenant_id));
    }
    return true;
  }

  if (lowerRole === 'admin' || lowerRole === 'tenant_admin') {
    const isSuperAdminOnly =
      reqRow.approval_mode === 'multi_super_admin' ||
      reqRow.approval_mode === 'single_super_admin' ||
      SUPER_ADMIN_ONLY_ACTIONS.has(reqRow.action_key);
    if (isSuperAdminOnly) return false;
    if (!reqRow.tenant_id) {
      return getAllowedTenantIds(user) === null;
    }
    return canUserAccessTenant(user, reqRow.tenant_id);
  }

  return false;
}

function requireHumanSuperAdmin(request: FastifyRequest, reply: FastifyReply): any | null {
  const user = request.auth?.user;
  if (!user || request.auth?.isApiKey || user.is_api_key || !isSuperAdminHumanUser(user)) {
    reply.status(403).send({
      error: 'Forbidden: human MSP Super Admin privileges are required to modify Dual-Control rules.'
    });
    return null;
  }
  return user;
}

export function registerApprovalRoutes(server: FastifyInstance): void {
  // Register executor for Dual-Control rule & script policy weakening changes
  registerApprovalExecutor('dual_control_config', async (reqRow, ctx) => {
    const payload = reqRow.payload;
    if (!payload || typeof payload !== 'object') {
      throw new Error('Invalid dual_control_config payload.');
    }

    if (payload.kind === 'rule_update' && Array.isArray(payload.updates)) {
      const validated = normalizeAndValidateRuleUpdates(payload.updates);
      if (!validated.ok) {
        const err = new Error(validated.error) as Error & { statusCode?: number };
        err.statusCode = validated.status;
        throw err;
      }
      applyApprovalRuleUpdates(validated.updates, ctx.approverUsername || reqRow.requester_username || 'super_admin');
      return {
        success: true,
        updatedCount: validated.updates.length,
        rules: listApprovalRules()
      };
    }

    if (payload.kind === 'script_policy_create' || payload.kind === 'script_policy_update') {
      return applyApprovedScriptPolicyPayload(payload, ctx.approverUsername || reqRow.requester_username || 'super_admin');
    }

    throw new Error(`Unsupported dual_control_config payload kind '${payload.kind}'.`);
  });

  server.get('/api/approvals/rules', async (request, reply) => {
    const user = request.auth?.user;
    if (!user || request.auth?.isApiKey || user.is_api_key) {
      return reply.status(403).send({ error: 'Forbidden: interactive session required.' });
    }
    const lowerRole = String(user.role || '').trim().toLowerCase();
    if (!isTechnicianOrAbove(user.role) && lowerRole !== 'admin' && lowerRole !== 'tenant_admin' && lowerRole !== 'auditor') {
      return reply.status(403).send({ error: 'Forbidden: technician or administrator privileges required.' });
    }
    return {
      rules: listApprovalRules(),
      peerCounts: getActiveApproverPeerCounts(),
      canConfigure: isSuperAdminHumanUser(user)
    };
  });

  const handleRuleConfigSave = async (
    request: FastifyRequest,
    reply: FastifyReply,
    rawUpdates: any[],
    opts: { approvalRequestId?: string; soloSuperAdminBreakGlass?: boolean; summary: string; singleActionKey?: string }
  ) => {
    const user = requireHumanSuperAdmin(request, reply);
    if (!user) return reply;
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const validated = normalizeAndValidateRuleUpdates(rawUpdates);
    if (!validated.ok) {
      return reply.status(validated.status).send({ success: false, error: validated.error });
    }

    const evalRes = evaluateOrConsumeApproval({
      actionKey: 'dual_control_config',
      actorUser: user,
      targetSummary: opts.summary,
      payloadForHash: {
        kind: 'rule_update',
        updates: validated.updates
      },
      approvalRequestId: opts.approvalRequestId || null,
      soloSuperAdminBreakGlass: Boolean(opts.soloSuperAdminBreakGlass),
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });

    if (!evalRes.approved) {
      if (evalRes.approvalRequired) {
        return reply.status(202).send({
          success: false,
          approvalRequired: true,
          approvalRequest: evalRes.request,
          message: `Dual-Control approval required to update approval policy (request ${evalRes.request?.id}).`
        });
      }
      return reply.status(evalRes.errorStatus || 403).send({
        success: false,
        error: evalRes.errorMessage || 'Dual-Control approval check failed.'
      });
    }

    applyApprovalRuleUpdates(validated.updates, getActorUsername(request));
    return {
      success: true,
      ...(opts.singleActionKey ? { rule: getApprovalRule(opts.singleActionKey) } : {}),
      rules: listApprovalRules(),
      peerCounts: getActiveApproverPeerCounts(),
      ...(evalRes.usedBreakGlass ? { usedBreakGlass: true } : {}),
      ...(evalRes.consumedRequestId ? { consumedRequestId: evalRes.consumedRequestId } : {})
    };
  };

  server.put('/api/approvals/rules/:actionKey', async (request, reply) => {
    const { actionKey } = request.params as { actionKey: string };
    const body = (request.body || {}) as {
      enabled?: boolean | number;
      approval_mode?: ApprovalMode;
      approvalMode?: ApprovalMode;
      required_approvals?: number;
      requiredApprovals?: number;
      expiry_minutes?: number;
      expiryMinutes?: number;
      min_target_count?: number;
      minTargetCount?: number;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };

    return handleRuleConfigSave(
      request,
      reply,
      [
        {
          action_key: actionKey,
          enabled: body.enabled,
          approval_mode: body.approval_mode !== undefined ? body.approval_mode : body.approvalMode,
          required_approvals: body.required_approvals !== undefined ? body.required_approvals : body.requiredApprovals,
          expiry_minutes: body.expiry_minutes !== undefined ? body.expiry_minutes : body.expiryMinutes,
          min_target_count: body.min_target_count !== undefined ? body.min_target_count : body.minTargetCount
        }
      ],
      {
        approvalRequestId: body.approvalRequestId,
        soloSuperAdminBreakGlass: body.soloSuperAdminBreakGlass,
        summary: `Update Dual-Control rule '${actionKey}'`,
        singleActionKey: actionKey
      }
    );
  });

  server.post('/api/approvals/rules/bulk', async (request, reply) => {
    const body = (request.body || {}) as
      | any[]
      | {
          rules?: any[];
          updates?: any[];
          approvalRequestId?: string;
          soloSuperAdminBreakGlass?: boolean;
        };

    const rawUpdates = Array.isArray(body) ? body : body.rules || body.updates || [];
    const approvalRequestId = Array.isArray(body) ? undefined : body.approvalRequestId;
    const soloSuperAdminBreakGlass = Array.isArray(body) ? false : Boolean(body.soloSuperAdminBreakGlass);

    return handleRuleConfigSave(request, reply, rawUpdates, {
      approvalRequestId,
      soloSuperAdminBreakGlass,
      summary: `Bulk update ${Array.isArray(rawUpdates) ? rawUpdates.length : 0} Dual-Control rule(s)`
    });
  });

  server.get('/api/approvals/requests', async (request, reply) => {
    const user = request.auth?.user;
    if (!user || request.auth?.isApiKey || user.is_api_key) {
      return reply.status(403).send({ error: 'Forbidden: interactive session required.' });
    }
    const lowerRole = String(user.role || '').trim().toLowerCase();
    if (
      !isTechnicianOrAbove(user.role) &&
      lowerRole !== 'admin' &&
      lowerRole !== 'tenant_admin' &&
      lowerRole !== 'auditor'
    ) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const query = (request.query || {}) as { status?: string; limit?: string };
    const all = listApprovalRequests(query.status, query.limit ? Number(query.limit) : undefined);
    const scoped = all.filter((r) => canUserViewApprovalRequest(user, r));
    return {
      requests: scoped,
      pendingCount: scoped.filter((r) => r.status === 'pending').length,
      canApprove: isSuperAdminHumanUser(user) || lowerRole === 'admin' || lowerRole === 'tenant_admin',
      peerCounts: getActiveApproverPeerCounts()
    };
  });

  server.get('/api/approvals/requests/:id', async (request, reply) => {
    const user = request.auth?.user;
    if (!user || request.auth?.isApiKey || user.is_api_key) {
      return reply.status(403).send({ error: 'Forbidden: interactive session required.' });
    }
    const { id } = request.params as { id: string };
    const row = db.prepare('SELECT * FROM approval_requests WHERE id = ?').get(id) as any;
    if (!row) {
      return reply.status(404).send({ error: 'Approval request not found.' });
    }
    if (!canUserViewApprovalRequest(user, row)) {
      return reply.status(403).send({ error: 'Forbidden: insufficient scope to view this approval request.' });
    }
    return { request: formatApprovalRequest(row) };
  });

  server.post('/api/approvals/requests/:id/vote', async (request, reply) => {
    const user = request.auth?.user;
    if (!user || request.auth?.isApiKey || user.is_api_key) {
      return reply.status(403).send({ error: 'Forbidden: API keys cannot vote on approval requests.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const { id } = request.params as { id: string };
    const body = (request.body || {}) as { decision?: 'approve' | 'reject'; comment?: string };
    if (body.decision !== 'approve' && body.decision !== 'reject') {
      return reply.status(400).send({ error: "decision must be 'approve' or 'reject'." });
    }

    const res = await voteOnApprovalRequest({
      requestId: id,
      voter: user,
      decision: body.decision,
      comment: body.comment
    });
    if (!res.ok) {
      return reply.status(res.status || 400).send({
        success: false,
        error: res.error,
        ...(res.request ? { request: res.request } : {})
      });
    }

    return {
      success: true,
      request: res.request,
      executed: Boolean(res.executed),
      ...(res.executionResult !== undefined ? { executionResult: res.executionResult } : {}),
      message: res.executed
        ? `Request ${id} approved and executed.`
        : body.decision === 'reject'
          ? `Request ${id} rejected.`
          : `Recorded approval vote for request ${id}.`
    };
  });

  server.post('/api/approvals/requests/:id/cancel', async (request, reply) => {
    const user = request.auth?.user;
    if (!user || request.auth?.isApiKey || user.is_api_key) {
      return reply.status(403).send({ error: 'Forbidden: API keys cannot cancel approval requests.' });
    }
    const { id } = request.params as { id: string };
    const res = cancelApprovalRequest(id, user);
    if (!res.ok) {
      return reply.status(res.status || 400).send({ success: false, error: res.error });
    }
    return { success: true, request: res.request };
  });
}
