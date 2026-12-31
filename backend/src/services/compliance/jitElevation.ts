import crypto from 'crypto';
import { db, QUICKSUPPORT_SANDBOX_TENANT_ID } from '../../db/index.js';
import { AuthenticatedUser } from '../auth/index.js';
import { evaluateOrConsumeApproval, registerApprovalExecutor } from '../approvals/index.js';
import { agentSocketHub } from '../agent/socketHub.js';
import { deviceExecutor } from '../agent/deviceExecutor.js';
import { extractJsonBetweenMarkers } from '../tools/deviceTools.js';
import { normalizeCisOsFamily } from './cisBenchmarks.js';

const FORBIDDEN_JIT_ACCOUNTS = new Set([
  'root',
  'administrator',
  'system',
  'nt authority\\system',
  'localservice',
  'networkservice',
  'daemon'
]);

export function validateJitTargetUsername(raw: string, osFamily: 'windows' | 'linux' | 'macos'): string {
  const clean = String(raw || '').trim();
  if (!clean) throw new Error('Target username is required.');
  if (FORBIDDEN_JIT_ACCOUNTS.has(clean.toLowerCase())) {
    throw new Error(`Account '${clean}' cannot be targeted for JIT elevation.`);
  }
  if (osFamily === 'windows') {
    if (!/^[a-zA-Z0-9._\\-]{1,64}$/.test(clean) || clean.includes('..')) {
      throw new Error('Invalid Windows username format for JIT elevation.');
    }
  } else {
    if (!/^[a-z_][a-z0-9._-]{0,31}$/.test(clean)) {
      throw new Error('Invalid POSIX username format for JIT elevation.');
    }
  }
  return clean;
}

function dispatchJitGrantTask(grantRow: {
  id: string;
  device_id: string;
  tenant_id: string;
  target_username: string;
  duration_minutes: number;
  expires_at: string;
  reason: string;
  requested_by: string;
}): string {
  const taskId = `task-jitg-${crypto.randomUUID().slice(0, 10)}`;
  const expiresAtEpochSec = Math.floor(new Date(grantRow.expires_at).getTime() / 1000);
  const payloadStr = JSON.stringify({
    jitGrantId: grantRow.id,
    action: 'elevate',
    username: grantRow.target_username,
    durationMinutes: grantRow.duration_minutes,
    expiresAtEpochSec,
    expiresAtIso: grantRow.expires_at,
    reason: grantRow.reason
  });

  db.prepare(`
    INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
    VALUES (?, ?, ?, 'jit_elevate', ?, 'queued', ?)
  `).run(taskId, grantRow.device_id, grantRow.tenant_id, payloadStr, grantRow.requested_by);

  db.prepare("UPDATE jit_elevation_grants SET grant_task_id = ?, status = 'pending_dispatch' WHERE id = ?").run(
    taskId,
    grantRow.id
  );

  agentSocketHub.dispatchTaskIfConnected(grantRow.device_id, {
    id: taskId,
    task_type: 'jit_elevate',
    payload_json: payloadStr
  });

  return taskId;
}

function dispatchJitRevokeTask(
  grantRow: {
    id: string;
    device_id: string;
    tenant_id: string;
    target_username: string;
    was_already_admin?: number;
  },
  actorUsername: string,
  reason: string
): string {
  const taskId = `task-jitr-${crypto.randomUUID().slice(0, 10)}`;
  const payloadStr = JSON.stringify({
    jitGrantId: grantRow.id,
    action: 'revoke',
    username: grantRow.target_username,
    wasAlreadyAdmin: Boolean(grantRow.was_already_admin),
    reason
  });

  db.prepare(`
    INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
    VALUES (?, ?, ?, 'jit_revoke', ?, 'queued', ?)
  `).run(taskId, grantRow.device_id, grantRow.tenant_id, payloadStr, actorUsername);

  db.prepare(`
    UPDATE jit_elevation_grants
    SET revoke_task_id = ?,
        revoked_by = ?,
        revoke_reason = ?,
        status = CASE WHEN status IN ('active', 'pending_dispatch') THEN 'revoking' ELSE status END
    WHERE id = ?
  `).run(taskId, actorUsername, reason, grantRow.id);

  agentSocketHub.dispatchTaskIfConnected(grantRow.device_id, {
    id: taskId,
    task_type: 'jit_revoke',
    payload_json: payloadStr
  });

  return taskId;
}

export function requestJitElevation(params: {
  deviceId: string;
  targetUsername: string;
  durationMinutes?: number;
  reason: string;
  actorUser: AuthenticatedUser;
  mfaVerified: boolean;
  approvalRequestId?: string;
  soloSuperAdminBreakGlass?: boolean;
}) {
  const dev = db
    .prepare('SELECT id, hostname, tenant_id, os_type, lifecycle_state FROM devices WHERE id = ?')
    .get(params.deviceId) as any;
  if (!dev) return { status: 404, error: 'Device not found.' };
  if (dev.tenant_id === QUICKSUPPORT_SANDBOX_TENANT_ID) {
    return { status: 409, error: 'JIT admin elevation is disabled on QuickSupport devices.' };
  }

  const osFamily = normalizeCisOsFamily(dev.os_type);
  let targetUsername: string;
  try {
    targetUsername = validateJitTargetUsername(params.targetUsername, osFamily);
  } catch (err: any) {
    return { status: 400, error: err?.message || 'Invalid target username.' };
  }

  const cleanReason = String(params.reason || '').trim();
  if (cleanReason.length < 4) {
    return { status: 400, error: 'A business reason (at least 4 characters) is required for JIT elevation.' };
  }

  const durationMinutes = Math.max(5, Math.min(480, Math.floor(Number(params.durationMinutes || 30) || 30)));
  const existingActive = db
    .prepare(
      "SELECT id FROM jit_elevation_grants WHERE device_id = ? AND LOWER(target_username) = LOWER(?) AND status IN ('pending_dispatch', 'active', 'revoking') LIMIT 1"
    )
    .get(dev.id, targetUsername);
  if (existingActive) {
    return { status: 409, error: `An active or pending JIT elevation grant already exists for '${targetUsername}' on this device.` };
  }

  const approvalRes = evaluateOrConsumeApproval({
    actionKey: 'jit_admin_elevation',
    actorUser: params.actorUser,
    targetSummary: `JIT Admin (${durationMinutes}m) for '${targetUsername}' on ${dev.hostname}`,
    payloadForHash: {
      deviceId: dev.id,
      hostname: dev.hostname,
      targetUsername,
      durationMinutes,
      reason: cleanReason.slice(0, 300),
      osFamily
    },
    tenantId: dev.tenant_id,
    approvalRequestId: params.approvalRequestId,
    soloSuperAdminBreakGlass: Boolean(params.soloSuperAdminBreakGlass),
    mfaVerified: params.mfaVerified
  });

  if (approvalRes.approvalRequired) {
    return {
      status: 202,
      approvalRequired: true,
      approvalRequest: approvalRes.approvalRequest ?? approvalRes.request,
      message: approvalRes.message
    };
  }
  if (!approvalRes.approved) {
    return { status: approvalRes.errorStatus || 403, error: approvalRes.errorMessage || 'Dual-Control approval denied.' };
  }

  const grantId = `jit-${crypto.randomUUID().slice(0, 12)}`;
  const expiresAt = new Date(Date.now() + durationMinutes * 60_000).toISOString();

  db.prepare(`
    INSERT INTO jit_elevation_grants (
      id, device_id, tenant_id, target_username, os_family, duration_minutes,
      reason, requested_by, approved_by, approval_request_id, status, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_dispatch', ?)
  `).run(
    grantId,
    dev.id,
    dev.tenant_id,
    targetUsername,
    osFamily,
    durationMinutes,
    cleanReason.slice(0, 300),
    params.actorUser.username,
    approvalRes.consumedRequestId ? 'dual_control' : params.actorUser.username,
    approvalRes.consumedRequestId || null,
    expiresAt
  );

  const taskId = dispatchJitGrantTask({
    id: grantId,
    device_id: dev.id,
    tenant_id: dev.tenant_id,
    target_username: targetUsername,
    duration_minutes: durationMinutes,
    expires_at: expiresAt,
    reason: cleanReason,
    requested_by: params.actorUser.username
  });

  db.prepare(
    `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, ?, 'JIT Admin Requested', ?, ?)`
  ).run(
    `aud-jit-req-${crypto.randomUUID()}`,
    params.actorUser.username,
    `Requested ${durationMinutes}m JIT admin access for '${targetUsername}' on ${dev.hostname}. Reason: ${cleanReason}`,
    dev.id
  );

  const grant = db.prepare('SELECT * FROM jit_elevation_grants WHERE id = ?').get(grantId);
  return { status: 201, success: true, grant, taskId };
}

export function revokeJitElevationGrant(
  grantId: string,
  actorUsername: string,
  reason = 'Manual technician revocation',
  expectedDeviceId?: string
) {
  const grant = db.prepare('SELECT * FROM jit_elevation_grants WHERE id = ?').get(grantId) as any;
  if (!grant || (expectedDeviceId && grant.device_id !== expectedDeviceId)) {
    return { status: 404, error: 'JIT elevation grant not found.' };
  }
  if (grant.status === 'revoked' || grant.status === 'expired' || grant.status === 'failed') {
    return { status: 200, success: true, grant };
  }

  // If still queued before reaching endpoint, cancel the grant task immediately
  if (grant.status === 'pending_dispatch' && grant.grant_task_id) {
    const tRow = db.prepare('SELECT status FROM agent_tasks WHERE id = ?').get(grant.grant_task_id) as
      | { status?: string }
      | undefined;
    if (tRow?.status === 'queued') {
      db.prepare("UPDATE agent_tasks SET status = 'failed', stderr = 'Cancelled before dispatch' WHERE id = ?").run(
        grant.grant_task_id
      );
      db.prepare(
        "UPDATE jit_elevation_grants SET status = 'revoked', revoked_at = CURRENT_TIMESTAMP, revoked_by = ?, revoke_reason = ? WHERE id = ?"
      ).run(actorUsername, reason, grant.id);
      return { status: 200, success: true, grant: db.prepare('SELECT * FROM jit_elevation_grants WHERE id = ?').get(grant.id) };
    }
  }

  const taskId = dispatchJitRevokeTask(grant, actorUsername, reason);
  db.prepare(
    `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, ?, 'JIT Admin Revocation Dispatched', ?, ?)`
  ).run(
    `aud-jit-rev-${crypto.randomUUID()}`,
    actorUsername,
    `Dispatched JIT admin revocation for '${grant.target_username}' (${reason}).`,
    grant.device_id
  );

  return {
    status: 200,
    success: true,
    taskId,
    grant: db.prepare('SELECT * FROM jit_elevation_grants WHERE id = ?').get(grant.id)
  };
}

export function handleJitTaskCompletion(
  taskRow: { id: string; task_type: string; device_id: string; payload_json?: string | null },
  finalStatus: string,
  stdout: string,
  stderr: string
): boolean {
  if (taskRow.task_type !== 'jit_elevate' && taskRow.task_type !== 'jit_revoke') return false;
  let payload: any = {};
  try {
    payload = JSON.parse(String(taskRow.payload_json || '{}'));
  } catch {
    return true;
  }
  const grantId = String(payload?.jitGrantId || '').trim();
  if (!grantId) return true;
  const grant = db.prepare('SELECT * FROM jit_elevation_grants WHERE id = ?').get(grantId) as any;
  if (!grant) return true;

  let parsedOut: any = null;
  try {
    const trimmed = String(stdout || '').trim();
    if (trimmed.startsWith('{')) parsedOut = JSON.parse(trimmed);
  } catch {
    parsedOut = null;
  }

  if (taskRow.task_type === 'jit_elevate') {
    if (finalStatus === 'completed') {
      const alreadyAdmin = parsedOut?.wasAlreadyAdmin ? 1 : 0;
      const serverExpMs = new Date(String(grant.expires_at)).getTime();
      const agentExpRaw = parsedOut?.expiresAtIso ? String(parsedOut.expiresAtIso) : '';
      const agentExpMs = agentExpRaw ? new Date(agentExpRaw).getTime() : NaN;
      // Never allow an endpoint to extend a JIT grant past the server-authorized expiry window.
      const effectiveExpIso =
        Number.isFinite(agentExpMs) && Number.isFinite(serverExpMs) && agentExpMs < serverExpMs
          ? new Date(agentExpMs).toISOString()
          : grant.expires_at;
      if (grant.status === 'revoking') {
        db.prepare('UPDATE jit_elevation_grants SET was_already_admin = ?, granted_at = CURRENT_TIMESTAMP, expires_at = ? WHERE id = ?').run(
          alreadyAdmin,
          effectiveExpIso,
          grant.id
        );
        dispatchJitRevokeTask(
          { ...grant, was_already_admin: alreadyAdmin },
          grant.revoked_by || 'system',
          grant.revoke_reason || 'Cancelled while grant was in flight'
        );
        return true;
      }
      db.prepare(`
        UPDATE jit_elevation_grants
        SET status = 'active',
            was_already_admin = ?,
            granted_at = CURRENT_TIMESTAMP,
            expires_at = ?
        WHERE id = ?
      `).run(alreadyAdmin, effectiveExpIso, grant.id);
      db.prepare(
        `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, ?, 'JIT Admin Granted', ?, ?)`
      ).run(
        `aud-jit-act-${crypto.randomUUID()}`,
        grant.requested_by,
        `Temporary local admin granted to '${grant.target_username}' until ${effectiveExpIso} (wasAlreadyAdmin=${Boolean(alreadyAdmin)}).`,
        grant.device_id
      );
    } else {
      db.prepare("UPDATE jit_elevation_grants SET status = 'failed', error_message = ? WHERE id = ?").run(
        (stderr || stdout || 'Failed to apply JIT elevation').trim().slice(0, 500),
        grant.id
      );
    }
    return true;
  }

  // jit_revoke completion
  if (finalStatus === 'completed') {
    const targetStatus = grant.revoke_reason === 'Automatic TTL expiration' ? 'expired' : 'revoked';
    db.prepare(`
      UPDATE jit_elevation_grants
      SET status = ?,
          revoked_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(targetStatus, grant.id);
    db.prepare(
      `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, ?, 'JIT Admin Revoked', ?, ?)`
    ).run(
      `aud-jit-done-${crypto.randomUUID()}`,
      grant.revoked_by || 'system',
      `Temporary local admin revoked for '${grant.target_username}' (${grant.revoke_reason || 'completed'}).`,
      grant.device_id
    );
  } else {
    const errMsg = (stderr || stdout || 'Failed to revoke JIT elevation').trim().slice(0, 500);
    db.prepare("UPDATE jit_elevation_grants SET error_message = ? WHERE id = ?").run(errMsg, grant.id);
    db.prepare(
      `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, ?, 'JIT Admin Revoke Failed', ?, ?)`
    ).run(
      `aud-jit-rfail-${crypto.randomUUID()}`,
      grant.revoked_by || 'system',
      `Failed to revoke temporary local admin for '${grant.target_username}': ${errMsg}`,
      grant.device_id
    );
  }
  return true;
}

export function sweepExpiredJitElevationGrants(): void {
  // Reap pending_dispatch grants whose window elapsed before the offline endpoint picked up the task
  const expiredPending = db
    .prepare(
      "SELECT id, grant_task_id, target_username, device_id FROM jit_elevation_grants WHERE status = 'pending_dispatch' AND datetime(expires_at) <= datetime('now')"
    )
    .all() as Array<{ id: string; grant_task_id?: string | null; target_username: string; device_id: string }>;

  for (const pending of expiredPending) {
    if (pending.grant_task_id) {
      db.prepare(
        "UPDATE agent_tasks SET status = 'failed', stderr = 'JIT elevation window expired before dispatch' WHERE id = ? AND status = 'queued'"
      ).run(pending.grant_task_id);
    }
    db.prepare(
      "UPDATE jit_elevation_grants SET status = 'expired', revoked_at = CURRENT_TIMESTAMP, revoked_by = 'system-scheduler', revoke_reason = 'Expired before endpoint came online' WHERE id = ? AND status = 'pending_dispatch'"
    ).run(pending.id);
    db.prepare(
      `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, 'system-scheduler', 'JIT Admin Window Expired', ?, ?)`
    ).run(
      `aud-jit-pexp-${crypto.randomUUID()}`,
      `Pending JIT admin grant for '${pending.target_username}' expired before endpoint dispatch.`,
      pending.device_id
    );
  }

  const expiredActive = db
    .prepare("SELECT * FROM jit_elevation_grants WHERE status = 'active' AND datetime(expires_at) <= datetime('now')")
    .all() as any[];

  for (const grant of expiredActive) {
    try {
      dispatchJitRevokeTask(grant, 'system-scheduler', 'Automatic TTL expiration');
    } catch {
      // Ignore individual dispatch errors
    }
  }

  // Failsafe transition if device remained offline 15 minutes past expiry while agent also enforces local TTL
  const overdueRevoking = db
    .prepare(
      "SELECT id, target_username, device_id, tenant_id FROM jit_elevation_grants WHERE status = 'revoking' AND datetime(expires_at) <= datetime('now', '-15 minutes')"
    )
    .all() as any[];
  for (const g of overdueRevoking) {
    db.prepare("UPDATE jit_elevation_grants SET status = 'expired', revoked_at = CURRENT_TIMESTAMP WHERE id = ?").run(g.id);
    db.prepare(
      `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, 'system-scheduler', 'JIT Admin Window Expired', ?, ?)`
    ).run(
      `aud-jit-exp-${crypto.randomUUID()}`,
      `JIT grant ${g.id} for '${g.target_username}' expired past server grace window (endpoint agent enforces local TTL offline).`,
      g.device_id
    );
  }
}

export function listDeviceJitGrants(deviceId: string) {
  return db
    .prepare('SELECT * FROM jit_elevation_grants WHERE device_id = ? ORDER BY created_at DESC LIMIT 25')
    .all(deviceId) as any[];
}

export function registerJitApprovalExecutor(): void {
  registerApprovalExecutor('jit_admin_elevation', async (reqRow, ctx) => {
    let p: any = {};
    try {
      p = JSON.parse(String(reqRow.payload_json || '{}'));
    } catch {
      return { executed: false, error: 'Malformed approval payload.' };
    }
    const dev = db
      .prepare('SELECT id, hostname, tenant_id, os_type, lifecycle_state FROM devices WHERE id = ?')
      .get(p.deviceId) as any;
    if (!dev) return { executed: false, error: 'Target device no longer exists.' };
    if (dev.tenant_id === QUICKSUPPORT_SANDBOX_TENANT_ID) {
      return { executed: false, error: 'JIT admin elevation is disabled on QuickSupport devices.' };
    }
    if (String(dev.lifecycle_state || 'active').toLowerCase() === 'archived') {
      return { executed: false, error: 'Cannot grant JIT elevation on an archived device.' };
    }
    const osFamily = normalizeCisOsFamily(dev.os_type);
    let safeUsername: string;
    try {
      safeUsername = validateJitTargetUsername(String(p.targetUsername || ''), osFamily);
    } catch (err: any) {
      return { executed: false, error: err?.message || 'Invalid target username.' };
    }
    const existingActive = db
      .prepare(
        "SELECT id FROM jit_elevation_grants WHERE device_id = ? AND LOWER(target_username) = LOWER(?) AND status IN ('pending_dispatch', 'active', 'revoking') LIMIT 1"
      )
      .get(dev.id, safeUsername);
    if (existingActive) {
      return { executed: false, error: `An active or pending JIT elevation grant already exists for '${safeUsername}'.` };
    }

    const durationMinutes = Math.max(5, Math.min(480, Math.floor(Number(p.durationMinutes || 30) || 30)));
    const grantId = `jit-${crypto.randomUUID().slice(0, 12)}`;
    const expiresAt = new Date(Date.now() + durationMinutes * 60_000).toISOString();
    const requester = String(reqRow.requester_username || ctx.approverUsername);

    db.prepare(`
      INSERT INTO jit_elevation_grants (
        id, device_id, tenant_id, target_username, os_family, duration_minutes,
        reason, requested_by, approved_by, approval_request_id, status, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_dispatch', ?)
    `).run(
      grantId,
      dev.id,
      dev.tenant_id,
      safeUsername,
      osFamily,
      durationMinutes,
      String(p.reason || 'Dual-control approved JIT elevation'),
      requester,
      ctx.approverUsername,
      reqRow.id,
      expiresAt
    );

    db.prepare(
      `INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, ?, 'JIT Admin Requested', ?, ?)`
    ).run(
      `aud-jit-req-${crypto.randomUUID()}`,
      requester,
      `Dual-control approved JIT admin elevation (${durationMinutes}m) for '${safeUsername}' (approver: ${ctx.approverUsername}).`,
      dev.id
    );

    const taskId = dispatchJitGrantTask({
      id: grantId,
      device_id: dev.id,
      tenant_id: dev.tenant_id,
      target_username: safeUsername,
      duration_minutes: durationMinutes,
      expires_at: expiresAt,
      reason: String(p.reason || ''),
      requested_by: requester
    });

    return { executed: true, grantId, taskId };
  });
}

export interface EligibleJitUser {
  username: string;
  fullName?: string;
  uid?: number;
}

export async function listEligibleJitUsers(deviceId: string): Promise<{
  users: EligibleJitUser[];
  error?: string;
}> {
  const dev = db
    .prepare('SELECT id, tenant_id, os_type, status, lifecycle_state FROM devices WHERE id = ?')
    .get(deviceId) as
    | { id: string; tenant_id: string; os_type?: string; status?: string; lifecycle_state?: string }
    | undefined;
  if (!dev) {
    return { users: [], error: 'Device not found.' };
  }
  if (dev.tenant_id === QUICKSUPPORT_SANDBOX_TENANT_ID) {
    return { users: [], error: 'JIT admin elevation is disabled on QuickSupport devices.' };
  }
  if (dev.lifecycle_state === 'archived') {
    return { users: [], error: 'Device is archived.' };
  }
  if (dev.status !== 'online' && dev.status !== 'isolated') {
    return { users: [], error: 'Endpoint is offline; eligible local accounts can only be queried while online.' };
  }

  const osFamily = normalizeCisOsFamily(dev.os_type);
  let cmd = '';
  if (osFamily === 'windows') {
    cmd = `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$adminSids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$adminNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
try {
  Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.SID -and $_.SID.Value) { [void]$adminSids.Add([string]$_.SID.Value) }
    if ($_.Name) {
      $leaf = ([string]$_.Name).Split('\\')[-1]
      if ($leaf) { [void]$adminNames.Add($leaf) }
    }
  }
} catch {}
$eligible = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object {
  $_.Enabled -eq $true -and
  $_.SID.Value -notmatch '-(500|501|503|504)$' -and
  -not $adminSids.Contains([string]$_.SID.Value) -and
  -not $adminNames.Contains([string]$_.Name)
} | ForEach-Object {
  @{
    username = [string]$_.Name
    fullName = [string]$_.FullName
  }
})
Write-Output '__VITRINE_JSON__'
ConvertTo-Json -InputObject $eligible -Depth 3 -Compress
Write-Output '__VITRINE_END__'
`;
  } else if (osFamily === 'macos') {
    cmd = `python3 - <<'PY'
import json, subprocess
admins = set(["root"])
try:
    out = subprocess.check_output(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"], text=True, stderr=subprocess.DEVNULL)
    for tok in out.replace("GroupMembership:", "").split():
        admins.add(tok.strip())
except Exception:
    pass
users = []
try:
    raw = subprocess.check_output(["dscl", ".", "-list", "/Users", "UniqueID"], text=True, stderr=subprocess.DEVNULL)
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 2: continue
        uname = parts[0].strip()
        try: uid = int(parts[1])
        except Exception: continue
        if uid < 501 or uname.startswith("_") or uname in admins or uname in ("daemon", "nobody"):
            continue
        rc = subprocess.call(["dseditgroup", "-o", "checkmember", "-m", uname, "admin"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if rc == 0:
            continue
        fn = ""
        try:
            rn = subprocess.check_output(["dscl", ".", "-read", f"/Users/{uname}", "RealName"], text=True, stderr=subprocess.DEVNULL)
            rn_lines = [l.strip() for l in rn.splitlines() if l.strip() and not l.strip().startswith("RealName:")]
            if rn_lines: fn = rn_lines[0]
        except Exception:
            pass
        users.append({"username": uname, "fullName": fn, "uid": uid})
except Exception:
    pass
print("__VITRINE_JSON__")
print(json.dumps(users))
print("__VITRINE_END__")
PY`;
  } else {
    cmd = `python3 - <<'PY'
import grp, json, pwd
admin_gids = set([0])
admin_users = set(["root", "nobody", "nfsnobody"])
for gname in ("sudo", "wheel", "admin", "root"):
    try:
        gr = grp.getgrnam(gname)
        admin_gids.add(gr.gr_gid)
        for m in gr.gr_mem:
            admin_users.add(m)
    except KeyError:
        pass
users = []
for p in pwd.getpwall():
    if p.pw_uid < 1000 or p.pw_uid >= 65534:
        continue
    if p.pw_name in admin_users or p.pw_gid in admin_gids:
        continue
    sh = (p.pw_shell or "").strip()
    if sh.endswith("/nologin") or sh.endswith("/false") or sh.endswith("/sync"):
        continue
    gecos = (p.pw_gecos or "").split(",")[0].strip()
    users.append({"username": p.pw_name, "fullName": gecos, "uid": p.pw_uid})
print("__VITRINE_JSON__")
print(json.dumps(users))
print("__VITRINE_END__")
PY`;
  }

  const res = await deviceExecutor.executeCommandOnNode(deviceId, cmd, {
    runAs: 'system',
    shell: osFamily === 'windows' ? 'powershell' : 'bash',
    timeoutMs: 12_000,
    noQueue: true
  });

  if (!res.live || res.exitCode !== 0) {
    return {
      users: [],
      error: res.output || 'Unable to query local accounts on endpoint.'
    };
  }

  const parsed = extractJsonBetweenMarkers(res.output);
  const arr = Array.isArray(parsed) ? parsed : parsed && typeof parsed === 'object' ? [parsed] : [];
  const users: EligibleJitUser[] = [];
  const seen = new Set<string>();

  for (const item of arr) {
    if (!item || typeof item !== 'object') continue;
    const uname = String((item as any).username || '').trim();
    if (!uname || FORBIDDEN_JIT_ACCOUNTS.has(uname.toLowerCase())) continue;
    const lower = uname.toLowerCase();
    if (seen.has(lower)) continue;
    seen.add(lower);
    const fullName = typeof (item as any).fullName === 'string' && (item as any).fullName.trim()
      ? (item as any).fullName.trim().slice(0, 120)
      : undefined;
    const uid = Number.isInteger(Number((item as any).uid)) ? Number((item as any).uid) : undefined;
    users.push({
      username: uname,
      ...(fullName ? { fullName } : {}),
      ...(uid !== undefined ? { uid } : {})
    });
  }

  users.sort((a, b) => a.username.localeCompare(b.username));
  return { users };
}
