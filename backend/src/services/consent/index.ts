import crypto from 'crypto';
import { db } from '../../db/index.js';
import { resolveEffectiveDevicePolicy } from '../policy/index.js';

export type ConsentSessionMode = 'screen' | 'ghost';

export interface ConsentPolicyEvaluation {
  required: boolean;
  skippedReason?:
    | 'ghost_session_exempt'
    | 'policy_disabled'
    | 'device_role_exempt'
    | 'login_screen_or_locked';
  matchedRole?: string;
  timeoutSec: number;
  timeoutAction: 'allow' | 'deny';
  skipWhenLocked: boolean;
  skipRoles: string[];
  policyId: string;
  policyName: string;
}

export const CONSENT_RECONNECT_GRACE_MS = 60_000;
export const CONSENT_INVOLUNTARY_DISCONNECT_GRACE_MS = 5 * 60_000;

export interface ConsentReconnectGraceEntry {
  deviceId: string;
  mode: ConsentSessionMode;
  actorKey: string;
  actorUsername: string;
  activeSessionId: string | null;
  grantedAtMs: number;
  expiresAtMs: number | null;
}

function getConsentReconnectGraceMap(): Map<string, ConsentReconnectGraceEntry> {
  const sym = Symbol.for('vitrine.consentReconnectGraceMap');
  const g = globalThis as Record<symbol, unknown>;
  if (!(g[sym] instanceof Map)) {
    g[sym] = new Map<string, ConsentReconnectGraceEntry>();
  }
  return g[sym] as Map<string, ConsentReconnectGraceEntry>;
}

function makeConsentGraceKey(deviceId: string, mode: ConsentSessionMode, actorKey: string): string {
  return `${deviceId}|${mode}|${actorKey}`;
}

export function buildConsentActorKey(opts: {
  userId?: string | null;
  guestGrantId?: string | null;
  username?: string | null;
}): string {
  const guestId = String(opts.guestGrantId || '').trim();
  if (guestId) return `guest:${guestId}`;
  const uid = String(opts.userId || '').trim();
  if (uid) return `user:${uid}`;
  const uname = String(opts.username || '').trim().toLowerCase();
  if (uname) return `username:${uname}`;
  return '';
}

export function grantConsentReconnectGrace(params: {
  deviceId: string;
  mode: ConsentSessionMode;
  actorKey: string;
  actorUsername: string;
  sessionId?: string | null;
  durationMs?: number;
  active?: boolean;
}): void {
  if (!params.actorKey) return;
  const durationMs =
    Number.isFinite(params.durationMs) && (params.durationMs as number) > 0
      ? Number(params.durationMs)
      : CONSENT_RECONNECT_GRACE_MS;
  const activeSessionId = params.active !== false && params.sessionId ? params.sessionId : null;
  const now = Date.now();
  getConsentReconnectGraceMap().set(makeConsentGraceKey(params.deviceId, params.mode, params.actorKey), {
    deviceId: params.deviceId,
    mode: params.mode,
    actorKey: params.actorKey,
    actorUsername: params.actorUsername || '',
    activeSessionId,
    grantedAtMs: now,
    expiresAtMs: activeSessionId ? null : now + durationMs
  });
}

export function startConsentReconnectGraceCountdown(params: {
  deviceId: string;
  mode: ConsentSessionMode;
  actorKey: string;
  sessionId?: string | null;
  durationMs?: number;
}): void {
  if (!params.actorKey) return;
  const map = getConsentReconnectGraceMap();
  const key = makeConsentGraceKey(params.deviceId, params.mode, params.actorKey);
  const entry = map.get(key);
  if (!entry) return;
  // Race guard: do not let a superseded session clear a newer replacement session's active grace
  if (entry.activeSessionId && params.sessionId && entry.activeSessionId !== params.sessionId) {
    return;
  }
  const durationMs =
    Number.isFinite(params.durationMs) && (params.durationMs as number) > 0
      ? Number(params.durationMs)
      : CONSENT_RECONNECT_GRACE_MS;
  entry.activeSessionId = null;
  entry.expiresAtMs = Date.now() + durationMs;
}

export function hasActiveConsentReconnectGrace(params: {
  deviceId: string;
  mode: ConsentSessionMode;
  actorKey: string;
  nowMs?: number;
}): { valid: boolean; remainingSec: number } {
  if (!params.actorKey) return { valid: false, remainingSec: 0 };
  const map = getConsentReconnectGraceMap();
  const key = makeConsentGraceKey(params.deviceId, params.mode, params.actorKey);
  const entry = map.get(key);
  if (!entry) return { valid: false, remainingSec: 0 };
  const now = params.nowMs ?? Date.now();
  if (entry.activeSessionId && entry.expiresAtMs === null) {
    return { valid: true, remainingSec: Math.ceil(CONSENT_RECONNECT_GRACE_MS / 1000) };
  }
  if (entry.expiresAtMs !== null && entry.expiresAtMs > now) {
    return { valid: true, remainingSec: Math.max(1, Math.ceil((entry.expiresAtMs - now) / 1000)) };
  }
  map.delete(key);
  return { valid: false, remainingSec: 0 };
}

export function revokeConsentReconnectGraceForDevice(deviceId: string): void {
  const map = getConsentReconnectGraceMap();
  for (const [k, v] of Array.from(map.entries())) {
    if (v.deviceId === deviceId) {
      map.delete(k);
    }
  }
}

export function revokeConsentReconnectGraceForActor(actorKey: string): void {
  if (!actorKey) return;
  const map = getConsentReconnectGraceMap();
  for (const [k, v] of Array.from(map.entries())) {
    if (v.actorKey === actorKey) {
      map.delete(k);
    }
  }
}

export function clearAllConsentReconnectGrace(): void {
  getConsentReconnectGraceMap().clear();
}

// Expose grace lifecycle hooks via global symbol so mediaHub avoids circular ESM imports
(globalThis as Record<symbol, unknown>)[Symbol.for('vitrine.consentGraceHooks')] = {
  grant: grantConsentReconnectGrace,
  startCountdown: startConsentReconnectGraceCountdown,
  defaultDurationMs: CONSENT_RECONNECT_GRACE_MS,
  involuntaryDisconnectDurationMs: CONSENT_INVOLUNTARY_DISCONNECT_GRACE_MS
};

export type ConsentRequestStatus = 'pending' | 'approved' | 'denied' | 'timed_out' | 'auto_skipped' | 'consumed';

type ConsentPromptSenderFn = (deviceId: string, payload: Record<string, any>) => boolean;

function getConsentPromptSender(): ConsentPromptSenderFn | null {
  return ((globalThis as Record<symbol, unknown>)[Symbol.for('vitrine.consentPromptSender')] as ConsentPromptSenderFn | null) ?? null;
}

export function registerConsentPromptSender(
  fn: (deviceId: string, payload: Record<string, any>) => boolean
): void {
  (globalThis as Record<symbol, unknown>)[Symbol.for('vitrine.consentPromptSender')] = fn;
}

function isLoginOrLockedUser(
  loggedInUser?: string | null,
  hardwareDetailsJson?: string | null,
  screenLockedFlag?: number | null,
  atLoginScreenFlag?: number | null
): boolean {
  if (Number(screenLockedFlag) === 1 || Number(atLoginScreenFlag) === 1) {
    return true;
  }
  if (hardwareDetailsJson) {
    try {
      const hw = JSON.parse(hardwareDetailsJson);
      if (
        hw &&
        (hw.session_locked === true ||
          hw.screen_locked === true ||
          hw.desktop_state === 'locked' ||
          hw.desktop_state === 'login')
      ) {
        return true;
      }
    } catch {
      // Ignore malformed hardware json
    }
  }
  const cleanUser = String(loggedInUser || '').trim();
  // Fail-closed: blank/unreported logged_in_user is NOT assumed locked; only explicit lock/greeter signals qualify.
  if (!cleanUser) return false;
  return /^(none|locked|loginwindow|_windowserver|gdm|lightdm|sddm|system|nt authority\\system)$/i.test(
    cleanUser
  );
}

function doesDeviceRoleMatchSkipList(deviceRole: string, skipRoles: string[]): boolean {
  const normRole = String(deviceRole || '').trim().toLowerCase();
  if (!normRole || !Array.isArray(skipRoles) || skipRoles.length === 0) return false;
  for (const entry of skipRoles) {
    const normEntry = String(entry || '').trim().toLowerCase();
    if (!normEntry) continue;
    if (normRole === normEntry) return true;
    if (normEntry === 'server' && (normRole.includes('server') || normRole.includes('domain controller'))) {
      return true;
    }
    if (
      normEntry === 'domain controller' &&
      (normRole.includes('domain controller') || normRole === 'dc')
    ) {
      return true;
    }
  }
  return false;
}

export function resolveDeviceRemoteConsentPolicy(
  deviceId: string,
  mode: ConsentSessionMode = 'screen'
): ConsentPolicyEvaluation {
  const dev = db
    .prepare('SELECT id, device_role, logged_in_user, hardware_details_json, screen_locked, at_login_screen FROM devices WHERE id = ?')
    .get(deviceId) as
    | {
        id: string;
        device_role?: string | null;
        logged_in_user?: string | null;
        hardware_details_json?: string | null;
        screen_locked?: number | null;
        at_login_screen?: number | null;
      }
    | undefined;

  if (!dev) {
    throw new Error('Device not found.');
  }

  const policy = resolveEffectiveDevicePolicy(deviceId);
  const timeoutSec = Math.max(5, Math.min(300, Number(policy.consentTimeoutSec) || 30));
  const timeoutAction: 'allow' | 'deny' = policy.consentTimeoutAction === 'allow' ? 'allow' : 'deny';
  const skipWhenLocked = policy.consentSkipWhenLocked !== false;
  const skipRoles = Array.isArray(policy.consentSkipRoles)
    ? policy.consentSkipRoles
    : ['Server', 'Domain Controller'];

  const base = {
    timeoutSec,
    timeoutAction,
    skipWhenLocked,
    skipRoles,
    policyId: policy.id,
    policyName: policy.name
  };

  if (mode === 'ghost') {
    return { ...base, required: false, skippedReason: 'ghost_session_exempt' };
  }

  if (!policy.requireRemoteConsent) {
    return { ...base, required: false, skippedReason: 'policy_disabled' };
  }

  const role = String(dev.device_role || '').trim();
  if (doesDeviceRoleMatchSkipList(role, skipRoles)) {
    return { ...base, required: false, skippedReason: 'device_role_exempt', matchedRole: role };
  }

  if (skipWhenLocked && isLoginOrLockedUser(dev.logged_in_user, dev.hardware_details_json, dev.screen_locked, dev.at_login_screen)) {
    return { ...base, required: false, skippedReason: 'login_screen_or_locked' };
  }

  return { ...base, required: true };
}

export function createRemoteConsentRequest(params: {
  deviceId: string;
  requestedBy: string;
  mode?: ConsentSessionMode;
  reason?: string;
}): {
  required: boolean;
  approved: boolean;
  requestId: string | null;
  status: ConsentRequestStatus;
  skippedReason?: string;
  timeoutSec: number;
  timeoutAction: 'allow' | 'deny';
  skipWhenLocked: boolean;
  skipRoles: string[];
  expiresAt?: string;
  deliveredViaWss?: boolean;
} {
  const mode: ConsentSessionMode = params.mode === 'ghost' ? 'ghost' : 'screen';
  const evaluation = resolveDeviceRemoteConsentPolicy(params.deviceId, mode);

  if (!evaluation.required) {
    try {
      db.prepare(
        `INSERT INTO audit_logs (id, username, device_id, action, details)
         VALUES (?, ?, ?, 'Remote Consent Skipped', ?)`
      ).run(
        `aud-cns-${crypto.randomUUID().slice(0, 8)}`,
        params.requestedBy,
        params.deviceId,
        `Consent prompt bypassed (${evaluation.skippedReason}) per policy '${evaluation.policyName}'.`
      );
    } catch {}

    return {
      required: false,
      approved: true,
      requestId: null,
      status: 'auto_skipped',
      skippedReason: evaluation.skippedReason,
      timeoutSec: evaluation.timeoutSec,
      timeoutAction: evaluation.timeoutAction,
      skipWhenLocked: evaluation.skipWhenLocked,
      skipRoles: evaluation.skipRoles
    };
  }

  const requestId = `cns-${crypto.randomUUID().slice(0, 12)}`;
  const now = Date.now();
  const expiresAt = new Date(now + evaluation.timeoutSec * 1000).toISOString();
  const reason = String(params.reason || '').trim().slice(0, 300);

  const settings = (db.prepare('SELECT brand_name FROM settings WHERE id = 1').get() || {}) as {
    brand_name?: string;
  };
  const brandName = String(settings.brand_name || 'Vitrine RMM').trim() || 'Vitrine RMM';

  db.prepare(
    `INSERT INTO remote_consent_requests
     (id, device_id, requested_by, session_mode, status, reason, timeout_sec, timeout_action, expires_at)
     VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?)`
  ).run(
    requestId,
    params.deviceId,
    params.requestedBy,
    mode,
    reason,
    evaluation.timeoutSec,
    evaluation.timeoutAction,
    expiresAt
  );

  const promptPayload = {
    type: 'remote_consent_prompt',
    requestId,
    deviceId: params.deviceId,
    technician: params.requestedBy,
    requestedBy: params.requestedBy,
    brandName,
    mode,
    reason,
    timeoutSec: evaluation.timeoutSec,
    timeoutAction: evaluation.timeoutAction,
    skipWhenLocked: evaluation.skipWhenLocked
  };

  const promptSender = getConsentPromptSender();
  const deliveredViaWss = promptSender ? promptSender(params.deviceId, promptPayload) : false;

  if (!deliveredViaWss) {
    // Queue task fallback so HTTP check-in agents also receive the prompt
    db.prepare(
      `INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status, created_by)
       VALUES (?, ?, 'remote_consent_prompt', ?, 'queued', ?)`
    ).run(`tsk-${crypto.randomUUID().slice(0, 10)}`, params.deviceId, JSON.stringify(promptPayload), params.requestedBy);
  }

  db.prepare(
    `INSERT INTO audit_logs (id, username, device_id, action, details)
     VALUES (?, ?, ?, 'Remote Consent Requested', ?)`
  ).run(
    `aud-cns-${crypto.randomUUID().slice(0, 8)}`,
    params.requestedBy,
    params.deviceId,
    `Sent interactive consent request ${requestId} (${evaluation.timeoutSec}s timeout, on timeout: ${evaluation.timeoutAction}).`
  );

  return {
    required: true,
    approved: false,
    requestId,
    status: 'pending',
    timeoutSec: evaluation.timeoutSec,
    timeoutAction: evaluation.timeoutAction,
    skipWhenLocked: evaluation.skipWhenLocked,
    skipRoles: evaluation.skipRoles,
    expiresAt,
    deliveredViaWss
  };
}

export function getRemoteConsentRequestStatus(deviceId: string, requestId: string): {
  requestId: string;
  deviceId: string;
  status: ConsentRequestStatus;
  approved: boolean;
  respondedBy: string | null;
  respondedAt: string | null;
  remainingSec: number;
  timeoutSec: number;
  timeoutAction: 'allow' | 'deny';
  expiresAt: string;
  reason: string;
} | null {
  let row = db
    .prepare('SELECT * FROM remote_consent_requests WHERE id = ? AND device_id = ?')
    .get(requestId, deviceId) as any;
  if (!row) return null;

  const expMs = new Date(row.expires_at).getTime();
  const nowMs = Date.now();

  if (row.status === 'pending' && Number.isFinite(expMs) && expMs <= nowMs) {
    const resolvedStatus: ConsentRequestStatus = row.timeout_action === 'allow' ? 'approved' : 'timed_out';
    const respondedAtIso = new Date(nowMs).toISOString();
    const res = db
      .prepare(
        `UPDATE remote_consent_requests
         SET status = ?, responded_at = ?, responded_by = ?
         WHERE id = ? AND status = 'pending'`
      )
      .run(resolvedStatus, respondedAtIso, 'Consent Timeout Policy', requestId);

    if (res.changes > 0) {
      db.prepare(
        `INSERT INTO audit_logs (id, username, device_id, action, details)
         VALUES (?, 'system', ?, 'Remote Consent Timed Out', ?)`
      ).run(
        `aud-cns-${crypto.randomUUID().slice(0, 8)}`,
        deviceId,
        `Consent request ${requestId} expired after ${row.timeout_sec}s; resolved to '${resolvedStatus}'.`
      );
    }

    row = db.prepare('SELECT * FROM remote_consent_requests WHERE id = ?').get(requestId) as any;
  }

  const remainingSec =
    row.status === 'pending' && Number.isFinite(expMs)
      ? Math.max(0, Math.ceil((expMs - nowMs) / 1000))
      : 0;

  return {
    requestId: row.id,
    deviceId: row.device_id,
    status: row.status,
    approved: row.status === 'approved' || row.status === 'auto_skipped',
    respondedBy: row.responded_by || null,
    respondedAt: row.responded_at || null,
    remainingSec,
    timeoutSec: Number(row.timeout_sec || 30),
    timeoutAction: row.timeout_action === 'allow' ? 'allow' : 'deny',
    expiresAt: row.expires_at,
    reason: row.reason || ''
  };
}

export function recordAgentConsentResponse(
  deviceId: string,
  requestId: string,
  decision: string,
  respondedBy?: string | null
): {
  updated: boolean;
  status: ConsentRequestStatus | 'not_found';
  approved: boolean;
} {
  const cleanId = String(requestId || '').trim();
  if (!cleanId) return { updated: false, status: 'not_found', approved: false };

  const current = getRemoteConsentRequestStatus(deviceId, cleanId);
  if (!current) return { updated: false, status: 'not_found', approved: false };
  if (current.status !== 'pending') {
    return { updated: false, status: current.status, approved: current.approved };
  }

  const normDecision = String(decision || '').trim().toLowerCase();
  let finalStatus: ConsentRequestStatus = 'denied';

  if (normDecision === 'allow' || normDecision === 'approved' || normDecision === 'yes') {
    finalStatus = 'approved';
  } else if (normDecision === 'locked_skip' || normDecision === 'login_screen') {
    let skipWhenLocked = true;
    try {
      skipWhenLocked = resolveEffectiveDevicePolicy(deviceId).consentSkipWhenLocked !== false;
    } catch {}
    finalStatus = skipWhenLocked ? 'auto_skipped' : 'denied';
  } else {
    finalStatus = 'denied';
  }

  const actorLabel = String(respondedBy || 'Endpoint User').trim().slice(0, 100) || 'Endpoint User';
  const nowIso = new Date().toISOString();

  const res = db
    .prepare(
      `UPDATE remote_consent_requests
       SET status = ?, responded_at = ?, responded_by = ?
       WHERE id = ? AND device_id = ? AND status = 'pending'`
    )
    .run(finalStatus, nowIso, actorLabel, cleanId, deviceId);

  if (res.changes > 0) {
    if (finalStatus === 'denied') {
      revokeConsentReconnectGraceForDevice(deviceId);
    }
    db.prepare(
      `INSERT INTO audit_logs (id, username, device_id, action, details)
       VALUES (?, ?, ?, 'Remote Consent Decision', ?)`
    ).run(
      `aud-cns-${crypto.randomUUID().slice(0, 8)}`,
      actorLabel,
      deviceId,
      `Endpoint responded '${finalStatus}' for consent request ${cleanId}.`
    );
  }

  return {
    updated: res.changes > 0,
    status: finalStatus,
    approved: finalStatus === 'approved' || finalStatus === 'auto_skipped'
  };
}

export function dismissRemoteConsentPromptOnAgent(
  deviceId: string,
  requestId?: string | null,
  reason: 'bypassed' | 'cancelled' = 'bypassed',
  actor?: string | null
): { dismissed: boolean; sentViaWss: boolean; updatedCount: number } {
  const cleanReqId = String(requestId || '').trim();
  const label = `${reason === 'bypassed' ? 'Bypassed' : 'Cancelled'} by ${String(actor || 'admin').trim().slice(0, 80) || 'admin'}`;
  const nowIso = new Date().toISOString();

  let updatedCount = 0;
  try {
    if (cleanReqId) {
      updatedCount = db
        .prepare(
          `UPDATE remote_consent_requests
           SET status = 'denied', responded_at = ?, responded_by = ?
           WHERE id = ? AND device_id = ? AND status = 'pending'`
        )
        .run(nowIso, label, cleanReqId, deviceId).changes;
    } else {
      updatedCount = db
        .prepare(
          `UPDATE remote_consent_requests
           SET status = 'denied', responded_at = ?, responded_by = ?
           WHERE device_id = ? AND status = 'pending'`
        )
        .run(nowIso, label, deviceId).changes;
    }
  } catch {
    updatedCount = 0;
  }

  const promptSender = getConsentPromptSender();
  const sentViaWss = promptSender
    ? promptSender(deviceId, {
        type: 'remote_consent_dismiss',
        requestId: cleanReqId,
        deviceId,
        reason
      })
    : false;

  return { dismissed: updatedCount > 0 || sentViaWss, sentViaWss, updatedCount };
}

export function cancelRemoteConsentRequest(deviceId: string, requestId: string, actor: string): boolean {
  const res = dismissRemoteConsentPromptOnAgent(deviceId, requestId, 'cancelled', actor);
  return res.updatedCount > 0;
}

export function verifyApprovedConsentForMediaStart(
  deviceId: string,
  mode: ConsentSessionMode,
  consentRequestId?: string | null,
  actorUsername?: string | null
): { allowed: boolean; error?: string; skippedReason?: string } {
  const evaluation = resolveDeviceRemoteConsentPolicy(deviceId, mode);
  if (!evaluation.required) {
    return { allowed: true, skippedReason: evaluation.skippedReason };
  }

  const reqId = String(consentRequestId || '').trim();
  if (!reqId) {
    return {
      allowed: false,
      error: 'Remote user consent is required by policy before launching an interactive screen session.'
    };
  }

  // Trigger timeout transition if pending & expired before atomic check
  const status = getRemoteConsentRequestStatus(deviceId, reqId);
  if (!status) {
    return { allowed: false, error: 'Consent request record not found for this device.' };
  }

  const rawRow = db
    .prepare('SELECT id, requested_by, session_mode, status, consumed_at FROM remote_consent_requests WHERE id = ? AND device_id = ?')
    .get(reqId, deviceId) as
    | { id: string; requested_by: string; session_mode: string; status: string; consumed_at?: string | null }
    | undefined;

  if (!rawRow) {
    return { allowed: false, error: 'Consent request record not found for this device.' };
  }
  if (rawRow.status === 'consumed' || rawRow.consumed_at) {
    return { allowed: false, error: 'Consent approval token has already been used.' };
  }
  if (actorUsername && rawRow.requested_by !== actorUsername) {
    return { allowed: false, error: 'Consent approval token belongs to a different technician session.' };
  }
  if (rawRow.session_mode && rawRow.session_mode !== mode && !(rawRow.session_mode === 'interactive' && mode === 'screen')) {
    return { allowed: false, error: 'Consent approval token does not match the requested session mode.' };
  }

  if (!status.approved) {
    return {
      allowed: false,
      error:
        status.status === 'pending'
          ? 'Waiting for endpoint user consent decision.'
          : status.status === 'timed_out'
            ? 'Remote consent request timed out and was denied by policy.'
            : 'Remote user declined the screen sharing request.'
    };
  }

  const now = Date.now();
  const resolvedMs = status.respondedAt ? new Date(status.respondedAt).getTime() : now;
  if (!Number.isFinite(resolvedMs) || now - resolvedMs > 180_000) {
    return { allowed: false, error: 'Consent approval expired. Please request consent again.' };
  }

  const consumeRes = db
    .prepare(
      `UPDATE remote_consent_requests
       SET status = 'consumed', consumed_at = ?, consumed_by = ?
       WHERE id = ? AND device_id = ? AND status IN ('approved', 'auto_skipped') AND consumed_at IS NULL`
    )
    .run(new Date(now).toISOString(), actorUsername || rawRow.requested_by || 'technician', reqId, deviceId);

  if (consumeRes.changes === 0) {
    return { allowed: false, error: 'Consent approval token has already been used.' };
  }

  return { allowed: true };
}
