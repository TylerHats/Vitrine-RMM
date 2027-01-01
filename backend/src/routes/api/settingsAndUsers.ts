import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  getOsvAdminSetting,
  isOsvEnabled,
  isOsvForcedOffByEnv,
  setOsvAdminSetting
} from '../../services/vulnerability/osv.js';
import crypto from 'crypto';
import { normalizeSpkiSha256Pin } from '../../utils/tlsPin.js';
import { db } from '../../db/index.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { initiateDeviceOffboardAsync } from '../../services/offboarding/index.js';
import { codeSigningService } from '../../services/signing/index.js';
import { invalidateOtaShaCache } from '../../services/agent/checkinProcessor.js';
import { resolveCacheBustedBrandingUrl } from '../../services/policy/index.js';
import { rotateLapsPasswordVerifiedAsync } from '../../services/laps/index.js';
import { amtMpsServer } from '../../services/amt/mpsServer.js';
import {
  getEnabledModules,
  setEnabledModules,
  parseEnabledModules,
  FEATURE_MODULE_DEFINITIONS
} from '../../services/modules/index.js';
import { executeGlobalSearch } from '../../services/search/index.js';
import {
  MASKED_SECRET,
  deriveVaultSubkey,
  encryptVaultSecret,
  decryptVaultSecret,
  isMaskedSecret,
  hashPasswordScryptAsync,
  generateRandomBase32,
  validateOutboundHostSafety
} from '../../services/vault/index.js';
import {
  anchorAuditChainTip,
  getSiemAnchorStatus,
  listAuditChainAnchors,
  testSiemDelivery
} from '../../services/audit/index.js';
import {
  assertUserChangePreservesApprovalQuorum,
  canonicalPayloadHash,
  evaluateOrConsumeApproval,
  registerApprovalExecutor,
  type EvaluateApprovalResult
} from '../../services/approvals/index.js';
import { generateQrCodeSvg } from '../../services/auth/qrcode.js';
import {
  isSuperAdminRole,
  canUserAccessTenant,
  getAllowedTenantIds,
  getActorUsername,
  generateOneTimeRecoveryCodes,
  getOrEnrollUserMfaDetails,
  normalizeAndValidateRole,
  revokeUserSessions,
  bumpAuthEpoch
} from '../../services/auth/index.js';
import {
  resolveSafeRequestOriginParts,
  isValidHttpOrBrandingLogoUrl,
  isValidOutboundHttpUrl,
  sanitizeSettingsRowForResponse,
  sanitizeUserRowForResponse,
  requireStepUpMfaIfEnforced,
  saveValidatedBrandingRasterImage,
  invalidateSecurityHeaderCaches,
  sendApprovalBlockedResponse,
  applyStrictNoCacheHeaders
} from './middleware.js';

const ALLOWED_SIEM_FORMATS = new Set(['json', 'cef', 'splunk_hec']);

const pendingUserCreateCredentials = new Map<
  string,
  { passwordHash: string; totpSecret: string; hashedCodesJson: string; expiresAt: number }
>();
const pendingUserElevatePasswords = new Map<string, { passwordHash: string; expiresAt: number }>();

function pruneEphemeralUserStashes(): void {
  const now = Date.now();
  for (const [k, v] of pendingUserCreateCredentials.entries()) {
    if (v.expiresAt <= now) pendingUserCreateCredentials.delete(k);
  }
  for (const [k, v] of pendingUserElevatePasswords.entries()) {
    if (v.expiresAt <= now) pendingUserElevatePasswords.delete(k);
  }
}

function sanitizeSettingsWithSiemAndAnchors(row: any): any {
  const sanitized = sanitizeSettingsRowForResponse(row);
  if (!sanitized) return sanitized;
  const siemAuthPlain = row?.siem_auth_header_encrypted ? decryptVaultSecret(row.siem_auth_header_encrypted) : '';
  const anchorAuthPlain = row?.audit_anchor_auth_encrypted ? decryptVaultSecret(row.audit_anchor_auth_encrypted) : '';
  delete sanitized.siem_auth_header_encrypted;
  delete sanitized.audit_anchor_auth_encrypted;
  sanitized.siem_auth_header_configured = Boolean(siemAuthPlain);
  sanitized.audit_anchor_auth_configured = Boolean(anchorAuthPlain);
  sanitized.siem_auth_header = siemAuthPlain ? MASKED_SECRET : '';
  sanitized.audit_anchor_auth = anchorAuthPlain ? MASKED_SECRET : '';
  sanitized.siem_enabled = Boolean(row?.siem_enabled);
  sanitized.siem_allow_self_signed = Boolean(row?.siem_allow_self_signed);
  sanitized.audit_anchor_enabled = Boolean(row?.audit_anchor_enabled);
  return sanitized;
}

const UI_SAFE_SETTINGS_KEYS = [
  'id',
  'brand_name',
  'brand_logo_url',
  'primary_color',
  'glass_blur_level',
  'theme_mode',
  'tray_theme_mode',
  'quicksupport_enabled',
  'quicksupport_url_path',
  'quicksupport_require_tech_code',
  'enabled_modules',
  'enabled_modules_json',
  'h264_streaming_enabled',
  'media_hw_accel_mode',
  'media_preferred_codec',
  'is_onboarded',
  'oobe_completed',
  'update_notify_webui',
  'installer_require_ticket',
  'installer_service_name',
  'installer_gui_style',
  'installer_welcome_text',
  'maintenance_auto_clear_hours',
  'patch_auto_approve_third_party',
  'patch_canary_delay_days',
  'session_timeout_min',
  'session_idle_timeout_min',
  'passkeys_enabled',
  'osv_checks_enabled',
  'installed_version',
  'updated_at'
] as const;

function sanitizeSettingsUiSafeProjection(row: any): Record<string, any> {
  const full = sanitizeSettingsWithSiemAndAnchors(row);
  if (!full) return {};
  const projected: Record<string, any> = {};
  for (const key of UI_SAFE_SETTINGS_KEYS) {
    if (key in full) {
      projected[key] = full[key];
    }
  }
  return projected;
}

import {
  notifyAccountEvent,
  createEmailToken,
  sendInviteEmail
} from '../../services/email/accountEmails.js';
import {
  getOidcRoleMappingConfig,
  validateOidcRoleMappingRules,
  OIDC_MAPPABLE_ROLES,
  getOidcStepUpWindowMs,
  OIDC_STEPUP_MIN_MIN,
  OIDC_STEPUP_MAX_MIN,
  resolveRequestOrigin as resolveOidcRequestOrigin
} from '../../services/auth/oidc.js';

async function sendUserInvite(request: any, userId: string): Promise<{ sent: boolean; error?: string }> {
  const u = db.prepare('SELECT id, username, email, role, tenant_id FROM users WHERE id = ?').get(userId) as any;
  if (!u) return { sent: false, error: 'User not found' };
  const actor = String(request.auth?.user?.username || 'An administrator');
  const { token } = createEmailToken(u.id, 'invite', actor);
  // Admin-initiated, so the request origin is acceptable when no custom domain is set.
  const origin = resolveOidcRequestOrigin(request);
  const res = await sendInviteEmail(u, origin, token, actor);
  db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'User Invite Sent', ?)`).run(
    `aud-invite-${crypto.randomUUID()}`,
    actor,
    `Invite for '${u.username}' ${res.dispatched ? 'emailed' : `not sent (${res.error || 'unknown'})`}.`
  );
  return { sent: res.dispatched, error: res.dispatched ? undefined : res.error };
}

export function registerSettingsAndUsersRoutes(server: FastifyInstance): void {
  const countOtherActiveLocalSuperAdmins = (excludeUserId: string): number =>
    (
      db
        .prepare(
          "SELECT COUNT(*) as c FROM users WHERE id != ? AND role IN ('msp_super_admin', 'super_admin', 'admin') AND COALESCE(active, 1) = 1 AND password_hash IS NOT NULL AND password_hash != ''"
        )
        .get(excludeUserId) as { c: number }
    ).c;

  const insertElevatedUserRecord = (params: {
    username: string;
    email: string;
    role: string;
    customRoleId: string | null;
    tenantId: string | null;
    passwordHash: string | null;
    totpSecret: string | null;
    hashedCodesJson: string | null;
    totpEnabled?: 0 | 1;
    actorUsername: string;
    auditSuffix?: string;
    /** 1 = role chosen by a super admin (SSO groups ignored), 0 = managed by SSO groups. */
    roleManual?: 0 | 1;
  }) => {
    const id = `u-${crypto.randomUUID().slice(0, 8)}`;
    const totpEnabled = params.totpEnabled ?? (params.passwordHash ? 1 : 0);
    db.prepare(`
      INSERT INTO users (id, username, email, role, custom_role_id, tenant_id, password_hash, totp_secret, totp_enabled, recovery_codes_json, role_manual)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      params.username,
      params.email,
      params.role,
      params.customRoleId,
      params.tenantId,
      params.passwordHash,
      params.totpSecret,
      totpEnabled,
      params.hashedCodesJson,
      params.roleManual ?? 1
    );
    const managedBy = params.roleManual === 0 ? 'managed by SSO groups' : 'set by hand';
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'RBAC User Created', ?)
    `).run(
      `aud-usr-${crypto.randomUUID()}`,
      params.actorUsername,
      `Created user '${params.username}' (${params.role}, ${managedBy}${params.passwordHash ? '' : ', SSO-only'})${params.auditSuffix ? ` ${params.auditSuffix}` : ''}`
    );
    if (params.roleManual === 0) {
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'User Role Returned To SSO', ?)`).run(
        `aud-rolemanual-${crypto.randomUUID()}`,
        params.actorUsername,
        `'${params.username}': created as managed by SSO groups. Until the first SSO sign-in the account is ${params.role} (the fallback role).`
      );
    }
    return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  };

  const applyUserUpdateRecord = (params: {
    id: string;
    existing: any;
    nextRole: string;
    nextCustomRoleId: string | null;
    nextEmail: string | null;
    emailChanged: boolean;
    nextTenantId: string | null;
    nextPassHash: string | null;
    clearLocalPassword?: boolean;
    provisionLocalMfa?: { totpSecret: string; hashedCodesJson: string } | null;
    actorUsername: string;
    auditSuffix?: string;
    /** The request named a role, so a super admin chose it by hand. */
    roleExplicit?: boolean;
    /** The request chose "Managed by SSO". */
    ssoManaged?: boolean;
  }) => {
    if (params.clearLocalPassword) {
      db.prepare(`
        UPDATE users
        SET role = ?,
            custom_role_id = ?,
            email = COALESCE(?, email),
            oidc_issuer = CASE WHEN ? = 1 THEN NULL ELSE oidc_issuer END,
            oidc_sub = CASE WHEN ? = 1 THEN NULL ELSE oidc_sub END,
            tenant_id = ?,
            password_hash = NULL,
            totp_secret = NULL,
            totp_enabled = 0,
            totp_confirmed_at = NULL,
            recovery_codes_json = NULL
        WHERE id = ?
      `).run(
        params.nextRole,
        params.nextCustomRoleId,
        params.nextEmail,
        params.emailChanged ? 1 : 0,
        params.emailChanged ? 1 : 0,
        params.nextTenantId,
        params.id
      );
    } else if (params.provisionLocalMfa) {
      db.prepare(`
        UPDATE users
        SET role = ?,
            custom_role_id = ?,
            email = COALESCE(?, email),
            oidc_issuer = CASE WHEN ? = 1 THEN NULL ELSE oidc_issuer END,
            oidc_sub = CASE WHEN ? = 1 THEN NULL ELSE oidc_sub END,
            tenant_id = ?,
            password_hash = COALESCE(?, password_hash),
            password_changed_at = CASE WHEN ? IS NOT NULL THEN CURRENT_TIMESTAMP ELSE password_changed_at END,
            totp_secret = ?,
            totp_enabled = 1,
            totp_confirmed_at = NULL,
            recovery_codes_json = ?
        WHERE id = ?
      `).run(
        params.nextRole,
        params.nextCustomRoleId,
        params.nextEmail,
        params.emailChanged ? 1 : 0,
        params.emailChanged ? 1 : 0,
        params.nextTenantId,
        params.nextPassHash,
        params.nextPassHash,
        params.provisionLocalMfa.totpSecret,
        params.provisionLocalMfa.hashedCodesJson,
        params.id
      );
    } else {
      db.prepare(`
        UPDATE users
        SET role = ?,
            custom_role_id = ?,
            email = COALESCE(?, email),
            oidc_issuer = CASE WHEN ? = 1 THEN NULL ELSE oidc_issuer END,
            oidc_sub = CASE WHEN ? = 1 THEN NULL ELSE oidc_sub END,
            tenant_id = ?,
            password_hash = COALESCE(?, password_hash),
            password_changed_at = CASE WHEN ? IS NOT NULL THEN CURRENT_TIMESTAMP ELSE password_changed_at END
        WHERE id = ?
      `).run(
        params.nextRole,
        params.nextCustomRoleId,
        params.nextEmail,
        params.emailChanged ? 1 : 0,
        params.emailChanged ? 1 : 0,
        params.nextTenantId,
        params.nextPassHash,
        params.nextPassHash,
        params.id
      );
    }

    if (
      params.nextPassHash ||
      params.clearLocalPassword ||
      params.nextRole !== params.existing.role ||
      params.nextTenantId !== (params.existing.tenant_id ?? null) ||
      params.nextCustomRoleId !== (params.existing.custom_role_id ?? null) ||
      params.emailChanged
    ) {
      revokeUserSessions(params.id);
      bumpAuthEpoch();
    }

    const accessChanged =
      params.nextRole !== params.existing.role ||
      params.nextTenantId !== (params.existing.tenant_id ?? null) ||
      params.nextCustomRoleId !== (params.existing.custom_role_id ?? null);
    const wasManual = Number(params.existing.role_manual || 0) === 1;
    if (params.ssoManaged) {
      if (wasManual) {
        db.prepare('UPDATE users SET role_manual = 0 WHERE id = ?').run(params.id);
        db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'User Role Returned To SSO', ?)`).run(
          `aud-rolemanual-${crypto.randomUUID()}`,
          params.actorUsername,
          `'${params.existing.username}': the role is managed by SSO groups again. It stays ${params.nextRole} until the next SSO sign-in.`
        );
      }
    } else if (params.roleExplicit && (!wasManual || accessChanged)) {
      // A role chosen by a super admin takes priority over SSO group mapping until "Managed by SSO" is chosen.
      db.prepare('UPDATE users SET role_manual = 1 WHERE id = ?').run(params.id);
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'User Role Set Manually', ?)`).run(
        `aud-rolemanual-${crypto.randomUUID()}`,
        params.actorUsername,
        `'${params.existing.username}': ${params.existing.role}${params.existing.tenant_id ? ` (${params.existing.tenant_id})` : ''} -> ${params.nextRole}${params.nextTenantId ? ` (${params.nextTenantId})` : ''}${wasManual ? '' : ' (was managed by SSO groups)'}. SSO groups will no longer change this role until "Managed by SSO" is chosen.`
      );
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'RBAC User Updated', ?)
    `).run(
      `aud-uedit-${crypto.randomUUID()}`,
      params.actorUsername,
      `Updated user '${params.existing.username}' (${params.nextRole})${params.clearLocalPassword ? ' (switched to SSO-only)' : ''}${params.auditSuffix ? ` ${params.auditSuffix}` : ''}`
    );

    return db.prepare('SELECT * FROM users WHERE id = ?').get(params.id);
  };

  registerApprovalExecutor('user_role_elevation', async (reqRow, ctx) => {
    const payload = reqRow.payload || {};
    const shaKey = String(reqRow.payload_sha256 || '');
    const requesterName = String(reqRow.requester_username || ctx.approverUsername || 'super_admin');

    if (payload.kind === 'create_super_admin') {
      const isSsoOnly = Boolean(payload.ssoOnly);
      if (isSsoOnly) {
        if (!payload.username || !payload.email || !payload.role) {
          throw new Error('Pending Super Admin SSO-only user creation fields are missing.');
        }
        const created = insertElevatedUserRecord({
          username: String(payload.username),
          email: String(payload.email),
          role: String(payload.role),
          customRoleId: payload.custom_role_id || null,
          tenantId: null,
          passwordHash: null,
          totpSecret: null,
          hashedCodesJson: null,
          totpEnabled: 0,
          actorUsername: requesterName,
          auditSuffix: `(Dual-Control approved by ${ctx.approverUsername})`
        });
        return { success: true, user: sanitizeUserRowForResponse(created) };
      }
      const stashed = pendingUserCreateCredentials.get(shaKey);
      pendingUserCreateCredentials.delete(shaKey);
      const passwordHash = stashed?.passwordHash || (typeof payload.passwordHash === 'string' ? payload.passwordHash : '');
      if (!passwordHash || !payload.username || !payload.email || !payload.role) {
        throw new Error('Pending Super Admin user creation credentials are missing or expired.');
      }
      const totpSecret = stashed?.totpSecret || encryptVaultSecret(generateRandomBase32(20));
      const hashedCodesJson = stashed?.hashedCodesJson || JSON.stringify(generateOneTimeRecoveryCodes(8).hashedCodes);
      const created = insertElevatedUserRecord({
        username: String(payload.username),
        email: String(payload.email),
        role: String(payload.role),
        customRoleId: payload.custom_role_id || null,
        tenantId: null,
        passwordHash,
        totpSecret,
        hashedCodesJson,
        actorUsername: requesterName,
        auditSuffix: `(Dual-Control approved by ${ctx.approverUsername})`
      });
      return { success: true, user: sanitizeUserRowForResponse(created) };
    }

    if (payload.kind === 'elevate_super_admin' && payload.userId) {
      const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(String(payload.userId)) as any;
      if (!existing) {
        throw new Error('Target user for role elevation no longer exists.');
      }
      const nextRole = normalizeAndValidateRole(String(payload.role));
      const quorumCheck = assertUserChangePreservesApprovalQuorum(existing.id, nextRole, false);
      if (!quorumCheck.allowed) {
        const err = new Error(quorumCheck.reason || 'Quorum check failed.') as Error & { statusCode?: number };
        err.statusCode = 409;
        throw err;
      }
      const stashedPwd = pendingUserElevatePasswords.get(shaKey);
      pendingUserElevatePasswords.delete(shaKey);
      const clearLocalPassword = Boolean(payload.clearLocalPassword);
      const provisionLocalMfa =
        !clearLocalPassword && !String(existing.password_hash || '').trim() && stashedPwd?.passwordHash
          ? {
              totpSecret: encryptVaultSecret(generateRandomBase32(20)),
              hashedCodesJson: JSON.stringify(generateOneTimeRecoveryCodes(8).hashedCodes)
            }
          : null;
      const updated = applyUserUpdateRecord({
        id: existing.id,
        existing,
        nextRole,
        nextCustomRoleId: payload.custom_role_id ?? null,
        nextEmail: payload.email ?? null,
        emailChanged: Boolean(payload.emailChanged),
        nextTenantId: isSuperAdminRole(nextRole) ? null : payload.tenant_id ?? null,
        nextPassHash: clearLocalPassword ? null : stashedPwd?.passwordHash || null,
        clearLocalPassword,
        provisionLocalMfa,
        actorUsername: requesterName,
        auditSuffix: `(Dual-Control approved by ${ctx.approverUsername})`
      });
      return { success: true, user: sanitizeUserRowForResponse(updated) };
    }

    throw new Error('Invalid user_role_elevation approval payload.');
  });

  // ============================================================================
  // Settings & Custom Branding Logo Upload
  // ============================================================================
  server.get('/api/settings', async (request, reply) => {
    const row = db.prepare('SELECT * FROM settings WHERE id = 1').get() as any;
    const isFullAccess = Boolean(
      request.auth &&
      !request.auth.isApiKey &&
      !request.auth.user?.is_api_key &&
      isSuperAdminRole(request.auth.user?.role)
    );
    const payload = isFullAccess
      ? sanitizeSettingsWithSiemAndAnchors(row)
      : sanitizeSettingsUiSafeProjection(row);
    applyStrictNoCacheHeaders(reply);
    return payload;
  });

  // ============================================================================
  // Feature Modules & Deep Global Search
  // ============================================================================
  server.get('/api/modules', async () => {
    return {
      modules: FEATURE_MODULE_DEFINITIONS,
      enabled: getEnabledModules()
    };
  });

  const validateIntelAmtPrerequisites = (cfg: Record<string, any>): string[] => {
    const missingPrerequisites: string[] = [];
    if (!String(cfg.amt_mps_fqdn || '').trim()) missingPrerequisites.push('Server Hostname');
    const port = Number(cfg.amt_mps_port || 0);
    if (!Number.isFinite(port) || port < 1 || port > 65535) missingPrerequisites.push('TLS Port (1-65535)');
    if (!String(cfg.amt_mps_tls_cert_pem || '').trim()) missingPrerequisites.push('TLS Certificate');
    if (!String(cfg.amt_mps_tls_key_encrypted || '').trim()) missingPrerequisites.push('TLS Private Key');
    if (Number(cfg.amt_randomize_mebx_passwords || 0) !== 1) missingPrerequisites.push('Per-Device Randomized Passwords');
    return missingPrerequisites;
  };

  const handleUpdateModules = async (request: FastifyRequest, reply: FastifyReply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as Record<string, unknown>;
    const patch = (body.enabled && typeof body.enabled === 'object' ? body.enabled : body) as Record<string, unknown>;

    if (patch.intel_amt === true) {
      const cfg = (db
        .prepare(
          'SELECT amt_mps_fqdn, amt_mps_port, amt_mps_tls_cert_pem, amt_mps_tls_key_encrypted, amt_randomize_mebx_passwords FROM settings WHERE id = 1'
        )
        .get() || {}) as Record<string, any>;
      const missingPrerequisites = validateIntelAmtPrerequisites(cfg);

      if (missingPrerequisites.length > 0) {
        return reply.status(400).send({
          success: false,
          error: `Intel AMT module cannot be enabled until all security prerequisites are configured: ${missingPrerequisites.join(', ')}`,
          missingPrerequisites
        });
      }
    }

    const updated = setEnabledModules(patch);
    amtMpsServer.syncFromDatabase();
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Feature Modules Updated', ?)
    `).run(`aud-mod-${crypto.randomUUID()}`, getActorUsername(request), JSON.stringify(updated));
    return { success: true, enabled: updated };
  };
  server.put('/api/modules', handleUpdateModules);
  server.post('/api/modules', handleUpdateModules);

  server.get('/api/search', async (request) => {
    const q = request.query as { q?: string; tenantId?: string; limit?: string };
    const user = request.auth?.user;
    return executeGlobalSearch({
      query: q.q || '',
      tenantId: q.tenantId || null,
      allowedTenants: getAllowedTenantIds(user),
      isClientAdmin: user?.role === 'client_admin',
      limit: q.limit ? Number(q.limit) : 50
    });
  });

  const handleSaveSettings = async (request: FastifyRequest, reply: FastifyReply) => {
    const body = (request.body || {}) as Record<string, any>;
    const current = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as Record<string, any>;

    if (
      Boolean(current.is_onboarded) &&
      (body.is_onboarded === false || body.is_onboarded === 0 || body.oobe_completed === false || body.oobe_completed === 0)
    ) {
      return reply.status(403).send({ error: 'Initial onboarding cannot be reverted once completed.' });
    }

    if (body.brand_logo_url !== undefined && String(body.brand_logo_url || '').trim() !== '') {
      if (!isValidHttpOrBrandingLogoUrl(String(body.brand_logo_url))) {
        return reply.status(400).send({
          error: 'Invalid brand_logo_url: must start with /branding/ or https://.'
        });
      }
    }

    const outboundUrlFields: Array<{ field: string; label: string; allowLoopback: boolean }> = [
      {
        field: 'itflow_url',
        label: 'ITFlow URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      },
      {
        field: 'meshcentral_url',
        label: 'MeshCentral URL',
        allowLoopback: true
      },
      {
        field: 'code_signing_url',
        label: 'Code Signing URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      },
      {
        field: 'backup_offsite_endpoint',
        label: 'Backup Offsite Endpoint URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      },
      {
        field: 'oidc_issuer_url',
        label: 'OIDC Issuer URL',
        // Same switch the OIDC client honours at login time (services/auth/oidc.ts allowLocalOidc).
        allowLoopback:
          process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true' || process.env.ALLOW_LOCAL_OIDC === 'true'
      },
      {
        field: 'siem_endpoint_url',
        label: 'SIEM Endpoint URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      },
      {
        field: 'audit_anchor_url',
        label: 'Audit Anchor URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      }
    ];

    if (body.siem_format !== undefined && body.siem_format !== null && String(body.siem_format).trim() !== '') {
      const normalizedSiemFormat = String(body.siem_format).trim().toLowerCase();
      if (!ALLOWED_SIEM_FORMATS.has(normalizedSiemFormat)) {
        return reply.status(400).send({
          error: "Invalid siem_format: must be one of 'json', 'cef', or 'splunk_hec'."
        });
      }
    }

    for (const cfg of outboundUrlFields) {
      if (body[cfg.field] !== undefined && String(body[cfg.field] || '').trim() !== '') {
        const cleanUrl = String(body[cfg.field]).trim();
        if (!isValidOutboundHttpUrl(cleanUrl)) {
          return reply.status(400).send({ error: `Invalid ${cfg.label}: must use http:// or https://.` });
        }
        const safety = await validateOutboundHostSafety(cleanUrl, {
          allowLoopback: cfg.allowLoopback,
          allowPrivateLan: true
        });
        if (!safety.safe) {
          return reply.status(400).send({
            error: safety.reason || `${cfg.label} is not permitted by outbound security policy.`
          });
        }
      }
    }

    const hasPlainSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null) return false;
      return String(body[col]).trim() !== String(current[col] ?? '').trim();
    };

    const hasBoolSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null) return false;
      return Boolean(body[col]) !== Boolean(current[col]);
    };

    const hasNumSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null || body[col] === '') return false;
      return Number(body[col]) !== Number(current[col] ?? 0);
    };

    const hasSecretSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null) return false;
      const incoming = String(body[col]).trim();
      if (isMaskedSecret(incoming)) return false;
      const existingPlain = current[col] ? decryptVaultSecret(current[col]) : '';
      return incoming !== existingPlain;
    };

    const rawAmtTlsKey = body.amt_mps_tls_key !== undefined ? body.amt_mps_tls_key : body.amt_mps_tls_key_pem;
    const hasAmtKeyChanged = (): boolean => {
      if (rawAmtTlsKey === undefined || rawAmtTlsKey === null) return false;
      const incoming = String(rawAmtTlsKey).trim();
      if (!incoming || isMaskedSecret(incoming)) return false;
      const existingPlain = current.amt_mps_tls_key_encrypted ? decryptVaultSecret(current.amt_mps_tls_key_encrypted) : '';
      return incoming !== existingPlain;
    };

    const hasAliasSecretChanged = (bodyKeys: string[], encCol: string): boolean => {
      for (const bk of bodyKeys) {
        if (body[bk] !== undefined && body[bk] !== null) {
          const incoming = String(body[bk]).trim();
          if (isMaskedSecret(incoming)) continue;
          const existingPlain = current[encCol] ? decryptVaultSecret(current[encCol]) : '';
          if (incoming !== existingPlain) return true;
        }
      }
      return false;
    };

    const hasModulesChanged = (): boolean => {
      const rawMod = body.enabled_modules !== undefined ? body.enabled_modules : body.enabled_modules_json;
      if (rawMod === undefined) return false;
      return JSON.stringify(parseEnabledModules(rawMod)) !== JSON.stringify(parseEnabledModules(current.enabled_modules_json));
    };

    // Require Step-Up MFA when critical security settings actually change after OOBE is complete
    const mutatingCriticalSecurity =
      Boolean(current.is_onboarded) &&
      (hasBoolSettingChanged('oidc_enabled') ||
        hasPlainSettingChanged('oidc_issuer_url') ||
        hasPlainSettingChanged('oidc_client_id') ||
        hasSecretSettingChanged('oidc_client_secret') ||
        hasSecretSettingChanged('agent_enrollment_secret') ||
        hasPlainSettingChanged('meshcentral_url') ||
        hasSecretSettingChanged('meshcentral_api_token') ||
        hasBoolSettingChanged('meshcentral_allow_self_signed') ||
        hasPlainSettingChanged('code_signing_url') ||
        hasSecretSettingChanged('code_signing_api_key') ||
        hasBoolSettingChanged('code_signing_enabled') ||
        hasBoolSettingChanged('code_signing_strict_verify') ||
        hasBoolSettingChanged('code_signing_allow_self_signed') ||
        hasSecretSettingChanged('psa_webhook_secret') ||
        hasPlainSettingChanged('backup_offsite_endpoint') ||
        hasSecretSettingChanged('backup_offsite_secret_key') ||
        hasSecretSettingChanged('backup_encryption_passphrase') ||
        hasPlainSettingChanged('custom_domain') ||
        hasPlainSettingChanged('quicksupport_custom_domain') ||
        hasNumSettingChanged('session_timeout_min') ||
        hasNumSettingChanged('session_idle_timeout_min') ||
        hasPlainSettingChanged('smtp_host') ||
        hasNumSettingChanged('smtp_port') ||
        hasPlainSettingChanged('smtp_user') ||
        hasSecretSettingChanged('smtp_pass') ||
        hasPlainSettingChanged('smtp_from') ||
        hasBoolSettingChanged('smtp_tls') ||
        hasPlainSettingChanged('itflow_url') ||
        hasSecretSettingChanged('itflow_api_key') ||
        hasBoolSettingChanged('itflow_enabled') ||
        hasBoolSettingChanged('itflow_allow_self_signed') ||
        hasBoolSettingChanged('itflow_setup_completed') ||
        hasNumSettingChanged('itflow_sync_interval_min') ||
        hasPlainSettingChanged('itflow_config_json') ||
        hasModulesChanged() ||
        hasPlainSettingChanged('amt_mps_fqdn') ||
        hasNumSettingChanged('amt_mps_port') ||
        hasPlainSettingChanged('amt_mps_tls_cert_pem') ||
        hasAmtKeyChanged() ||
        hasBoolSettingChanged('amt_randomize_mebx_passwords') ||
        hasPlainSettingChanged('installer_download_role') ||
        hasBoolSettingChanged('session_recording_enabled') ||
        hasBoolSettingChanged('session_recording_stealth_for_techs') ||
        hasPlainSettingChanged('warranty_dell_client_id') ||
        hasPlainSettingChanged('dell_warranty_client_id') ||
        hasAliasSecretChanged(['warranty_dell_client_secret', 'dell_warranty_client_secret'], 'warranty_dell_client_secret_encrypted') ||
        hasAliasSecretChanged(['warranty_lenovo_api_key', 'lenovo_warranty_api_key'], 'warranty_lenovo_api_key_encrypted') ||
        hasAliasSecretChanged(['warranty_hp_api_key', 'hp_warranty_api_key'], 'warranty_hp_api_key_encrypted') ||
        hasAliasSecretChanged(['warranty_hp_api_secret', 'hp_warranty_api_secret'], 'warranty_hp_api_secret_encrypted') ||
        hasPlainSettingChanged('warranty_ms_tenant_id') ||
        hasPlainSettingChanged('warranty_ms_client_id') ||
        hasAliasSecretChanged(['warranty_ms_client_secret'], 'warranty_ms_client_secret_encrypted') ||
        hasAliasSecretChanged(['cve_nvd_api_key'], 'cve_nvd_api_key_encrypted') ||
        hasBoolSettingChanged('quicksupport_require_tech_code') ||
        hasBoolSettingChanged('siem_enabled') ||
        hasPlainSettingChanged('siem_endpoint_url') ||
        hasAliasSecretChanged(['siem_auth_header', 'siem_auth_header_encrypted'], 'siem_auth_header_encrypted') ||
        hasPlainSettingChanged('siem_format') ||
        hasBoolSettingChanged('siem_allow_self_signed') ||
        hasBoolSettingChanged('audit_anchor_enabled') ||
        hasPlainSettingChanged('audit_anchor_url') ||
        hasAliasSecretChanged(['audit_anchor_auth', 'audit_anchor_auth_encrypted'], 'audit_anchor_auth_encrypted') ||
        hasNumSettingChanged('audit_anchor_interval_min') ||
        hasBoolSettingChanged('tls_cert_pin_enabled') ||
        hasPlainSettingChanged('tls_cert_pin_sha256') ||
        hasPlainSettingChanged('tls_cert_pin_backup_sha256') ||
        hasBoolSettingChanged('passkeys_enabled') ||
        (body.backup_encryption_enabled !== undefined &&
          Boolean(body.backup_encryption_enabled) === false &&
          Boolean(current.backup_encryption_enabled)));

    if (mutatingCriticalSecurity && !requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const nextModulesCandidate =
      body.enabled_modules !== undefined
        ? parseEnabledModules(body.enabled_modules)
        : body.enabled_modules_json !== undefined
          ? parseEnabledModules(body.enabled_modules_json)
          : null;
    if (nextModulesCandidate?.intel_amt === true && !parseEnabledModules(current.enabled_modules_json).intel_amt) {
      const mergedAmtCfg = {
        amt_mps_fqdn: body.amt_mps_fqdn !== undefined ? body.amt_mps_fqdn : current.amt_mps_fqdn,
        amt_mps_port: body.amt_mps_port != null ? Number(body.amt_mps_port) : current.amt_mps_port,
        amt_mps_tls_cert_pem:
          body.amt_mps_tls_cert_pem !== undefined ? body.amt_mps_tls_cert_pem : current.amt_mps_tls_cert_pem,
        amt_mps_tls_key_encrypted:
          rawAmtTlsKey !== undefined && String(rawAmtTlsKey).trim() && !isMaskedSecret(String(rawAmtTlsKey).trim())
            ? 'configured'
            : current.amt_mps_tls_key_encrypted,
        amt_randomize_mebx_passwords:
          body.amt_randomize_mebx_passwords != null
            ? body.amt_randomize_mebx_passwords
              ? 1
              : 0
            : current.amt_randomize_mebx_passwords
      };
      const missingPrerequisites = validateIntelAmtPrerequisites(mergedAmtCfg);
      if (missingPrerequisites.length > 0) {
        return reply.status(400).send({
          success: false,
          error: `Intel AMT module cannot be enabled until all security prerequisites are configured: ${missingPrerequisites.join(', ')}`,
          missingPrerequisites
        });
      }
    }

    const resolveSecretUpdate = (col: string): string | null => {
      if (body[col] === undefined || body[col] === null) return null;
      const strVal = String(body[col]).trim();
      if (isMaskedSecret(strVal)) {
        return current[col] ?? '';
      }
      if (strVal === '') return '';
      return encryptVaultSecret(strVal);
    };

    const resolveAliasSecretUpdate = (plainKey: string, encCol: string, extraAliases: string[] = []): string | null => {
      let incoming: unknown = body[plainKey];
      if (incoming === undefined) {
        for (const alias of extraAliases) {
          if (body[alias] !== undefined) {
            incoming = body[alias];
            break;
          }
        }
      }
      if (incoming === undefined) incoming = body[encCol];
      if (incoming === undefined || incoming === null) return null;
      const strVal = String(incoming).trim();
      if (isMaskedSecret(strVal)) {
        return current[encCol] ?? '';
      }
      if (strVal === '') return '';
      return encryptVaultSecret(strVal);
    };

    const extPromptVal =
      body.mesh_external_delete_prompt !== undefined
        ? body.mesh_external_delete_prompt === 'auto_unassigned' || body.mesh_external_delete_prompt === 0
          ? 0
          : 1
        : null;

    // Only transition is_onboarded when explicitly requested (OOBE completion) so intermediate saves never skip OOBE!
    const nextIsOnboarded =
      body.is_onboarded !== undefined
        ? body.is_onboarded
          ? 1
          : 0
        : body.oobe_completed !== undefined
          ? body.oobe_completed
            ? 1
            : current.is_onboarded
          : null;

    const resolvedOidcEnabled =
      body.oidc_enabled != null
        ? body.oidc_enabled
          ? 1
          : 0
        : body.oidc_issuer_url !== undefined || body.oidc_client_id !== undefined
          ? String(body.oidc_issuer_url ?? current.oidc_issuer_url ?? '').trim() &&
            String(body.oidc_client_id ?? current.oidc_client_id ?? '').trim()
            ? 1
            : 0
          : null;

    const normalizedPrimaryPin = (() => {
      if (body.tls_cert_pin_sha256 === undefined || body.tls_cert_pin_sha256 === null) return null;
      const raw = String(body.tls_cert_pin_sha256).trim();
      if (!raw) return '';
      return normalizeSpkiSha256Pin(raw);
    })();
    if (body.tls_cert_pin_sha256 !== undefined && body.tls_cert_pin_sha256 !== null && normalizedPrimaryPin === null) {
      return reply.status(400).send({
        error: "Invalid Primary SPKI SHA-256 Pin: expected format 'sha256//<44-char base64>'."
      });
    }

    const normalizedBackupPin = (() => {
      if (body.tls_cert_pin_backup_sha256 === undefined || body.tls_cert_pin_backup_sha256 === null) return null;
      const raw = String(body.tls_cert_pin_backup_sha256).trim();
      if (!raw) return '';
      return normalizeSpkiSha256Pin(raw);
    })();
    if (
      body.tls_cert_pin_backup_sha256 !== undefined &&
      body.tls_cert_pin_backup_sha256 !== null &&
      normalizedBackupPin === null
    ) {
      return reply.status(400).send({
        error: "Invalid Backup SPKI SHA-256 Pin: expected format 'sha256//<44-char base64>'."
      });
    }

    const nextPinEnabled =
      body.tls_cert_pin_enabled !== undefined && body.tls_cert_pin_enabled !== null
        ? Boolean(body.tls_cert_pin_enabled)
        : Boolean(current.tls_cert_pin_enabled);
    const effectivePrimaryPin =
      normalizedPrimaryPin !== null ? normalizedPrimaryPin : String(current.tls_cert_pin_sha256 || '').trim();
    if (nextPinEnabled && !normalizeSpkiSha256Pin(effectivePrimaryPin)) {
      return reply.status(400).send({
        error: 'Enter or auto-detect a valid Primary SPKI SHA-256 Pin before enabling TLS certificate pinning.'
      });
    }

    const customBackupPassSet = Boolean(
      body.backup_encryption_passphrase &&
        !isMaskedSecret(String(body.backup_encryption_passphrase)) &&
        String(body.backup_encryption_passphrase).trim().length > 0
    );
    const resolvedBackupAck =
      body.backup_key_acknowledged != null
        ? body.backup_key_acknowledged
          ? 1
          : 0
        : customBackupPassSet
          ? 1
          : null;

    db.prepare(`
      UPDATE settings SET
        brand_name = COALESCE(?, brand_name),
        brand_logo_url = COALESCE(?, brand_logo_url),
        primary_color = COALESCE(?, primary_color),
        glass_blur_level = COALESCE(?, glass_blur_level),
        custom_domain = COALESCE(?, custom_domain),
        meshcentral_url = COALESCE(?, meshcentral_url),
        meshcentral_api_token = COALESCE(?, meshcentral_api_token),
        meshcentral_allow_self_signed = COALESCE(?, meshcentral_allow_self_signed),
        smtp_host = COALESCE(?, smtp_host),
        smtp_port = COALESCE(?, smtp_port),
        smtp_user = COALESCE(?, smtp_user),
        smtp_pass = COALESCE(?, smtp_pass),
        smtp_from = COALESCE(?, smtp_from),
        smtp_tls = COALESCE(?, smtp_tls),
        high_priority_email_recipients = COALESCE(?, high_priority_email_recipients),
        digest_enabled = COALESCE(?, digest_enabled),
        digest_schedule = COALESCE(?, digest_schedule),
        digest_recipients = COALESCE(?, digest_recipients),
        itflow_url = COALESCE(?, itflow_url),
        itflow_api_key = COALESCE(?, itflow_api_key),
        oidc_enabled = COALESCE(?, oidc_enabled),
        oidc_issuer_url = COALESCE(?, oidc_issuer_url),
        oidc_client_id = COALESCE(?, oidc_client_id),
        oidc_client_secret = COALESCE(?, oidc_client_secret),
        psa_webhook_secret = COALESCE(?, psa_webhook_secret),
        agent_enrollment_secret = COALESCE(?, agent_enrollment_secret),
        code_signing_url = COALESCE(?, code_signing_url),
        code_signing_api_key = COALESCE(?, code_signing_api_key),
        code_signing_enabled = COALESCE(?, code_signing_enabled),
        code_signing_auth_mode = COALESCE(?, code_signing_auth_mode),
        code_signing_custom_header = COALESCE(?, code_signing_custom_header),
        code_signing_timeout_ms = COALESCE(?, code_signing_timeout_ms),
        code_signing_allow_self_signed = COALESCE(?, code_signing_allow_self_signed),
        code_signing_auto_resign_on_update = COALESCE(?, code_signing_auto_resign_on_update),
        code_signing_sign_scripts = COALESCE(?, code_signing_sign_scripts),
        code_signing_sign_agents = COALESCE(?, code_signing_sign_agents),
        code_signing_sign_assemblies = COALESCE(?, code_signing_sign_assemblies),
        code_signing_sign_ms2_binary = COALESCE(?, code_signing_sign_ms2_binary),
        code_signing_strict_verify = COALESCE(?, code_signing_strict_verify),
        enabled_modules_json = COALESCE(?, enabled_modules_json),
        installer_download_role = COALESCE(?, installer_download_role),
        installer_require_ticket = COALESCE(?, installer_require_ticket),
        installer_gui_style = COALESCE(?, installer_gui_style),
        installer_service_name = COALESCE(?, installer_service_name),
        installer_welcome_text = COALESCE(?, installer_welcome_text),
        session_recording_enabled = COALESCE(?, session_recording_enabled),
        session_recording_retention_days = COALESCE(?, session_recording_retention_days),
        session_recording_quality = COALESCE(?, session_recording_quality),
        session_recording_visual_indicator = COALESCE(?, session_recording_visual_indicator),
        session_recording_stealth_for_techs = COALESCE(?, session_recording_stealth_for_techs),
        maintenance_auto_clear_hours = COALESCE(?, maintenance_auto_clear_hours),
        mesh_sync_enabled = COALESCE(?, mesh_sync_enabled),
        mesh_client_delete_action = COALESCE(?, mesh_client_delete_action),
        mesh_external_delete_prompt = COALESCE(?, mesh_external_delete_prompt),
        oobe_completed = COALESCE(?, oobe_completed),
        is_onboarded = COALESCE(?, is_onboarded),
        theme_mode = COALESCE(?, theme_mode),
        tray_theme_mode = COALESCE(?, tray_theme_mode),
        quicksupport_enabled = COALESCE(?, quicksupport_enabled),
        quicksupport_require_tech_code = COALESCE(?, quicksupport_require_tech_code),
        quicksupport_custom_domain = COALESCE(?, quicksupport_custom_domain),
        quicksupport_url_path = COALESCE(?, quicksupport_url_path),
        tls_mode = COALESCE(?, tls_mode),
        reverse_proxy_type = COALESCE(?, reverse_proxy_type),
        letsencrypt_email = COALESCE(?, letsencrypt_email),
        update_channel = COALESCE(?, update_channel),
        update_auto_backup = COALESCE(?, update_auto_backup),
        update_auto_rollback = COALESCE(?, update_auto_rollback),
        update_auto_push_agents = COALESCE(?, update_auto_push_agents),
        update_notify_webui = COALESCE(?, update_notify_webui),
        update_notify_email = COALESCE(?, update_notify_email),
        update_create_psa_ticket = COALESCE(?, update_create_psa_ticket),
        backup_schedule_enabled = COALESCE(?, backup_schedule_enabled),
        backup_schedule_frequency = COALESCE(?, backup_schedule_frequency),
        backup_schedule_time = COALESCE(?, backup_schedule_time),
        backup_retention_count = COALESCE(?, backup_retention_count),
        backup_max_storage_mb = COALESCE(?, backup_max_storage_mb),
        backup_include_branding = COALESCE(?, backup_include_branding),
        backup_include_mesh_config = COALESCE(?, backup_include_mesh_config),
        backup_encryption_enabled = COALESCE(?, backup_encryption_enabled),
        backup_encryption_passphrase = COALESCE(?, backup_encryption_passphrase),
        backup_key_acknowledged = COALESCE(?, backup_key_acknowledged),
        backup_offsite_enabled = COALESCE(?, backup_offsite_enabled),
        backup_offsite_provider = COALESCE(?, backup_offsite_provider),
        backup_offsite_endpoint = COALESCE(?, backup_offsite_endpoint),
        backup_offsite_bucket = COALESCE(?, backup_offsite_bucket),
        backup_offsite_region = COALESCE(?, backup_offsite_region),
        backup_offsite_access_key = COALESCE(?, backup_offsite_access_key),
        backup_offsite_secret_key = COALESCE(?, backup_offsite_secret_key),
        patch_auto_approve_third_party = COALESCE(?, patch_auto_approve_third_party),
        patch_canary_delay_days = COALESCE(?, patch_canary_delay_days),
        oobe_auto_deploy_companion = COALESCE(?, oobe_auto_deploy_companion),
        oobe_enforce_laps_on_import = COALESCE(?, oobe_enforce_laps_on_import),
        oobe_lock_signed_updates = COALESCE(?, oobe_lock_signed_updates),
        session_idle_timeout_min = COALESCE(?, session_idle_timeout_min),
        session_timeout_min = COALESCE(?, session_timeout_min),
        amt_mps_fqdn = COALESCE(?, amt_mps_fqdn),
        amt_mps_port = COALESCE(?, amt_mps_port),
        amt_mps_tls_cert_pem = COALESCE(?, amt_mps_tls_cert_pem),
        amt_mps_tls_key_encrypted = COALESCE(?, amt_mps_tls_key_encrypted),
        amt_randomize_mebx_passwords = COALESCE(?, amt_randomize_mebx_passwords),
        itflow_allow_self_signed = COALESCE(?, itflow_allow_self_signed),
        warranty_dell_client_id = COALESCE(?, warranty_dell_client_id),
        warranty_dell_client_secret_encrypted = COALESCE(?, warranty_dell_client_secret_encrypted),
        warranty_lenovo_api_key_encrypted = COALESCE(?, warranty_lenovo_api_key_encrypted),
        warranty_hp_api_key_encrypted = COALESCE(?, warranty_hp_api_key_encrypted),
        warranty_hp_api_secret_encrypted = COALESCE(?, warranty_hp_api_secret_encrypted),
        warranty_ms_tenant_id = COALESCE(?, warranty_ms_tenant_id),
        warranty_ms_client_id = COALESCE(?, warranty_ms_client_id),
        warranty_ms_client_secret_encrypted = COALESCE(?, warranty_ms_client_secret_encrypted),
        cve_nvd_api_key_encrypted = COALESCE(?, cve_nvd_api_key_encrypted),
        siem_enabled = COALESCE(?, siem_enabled),
        siem_endpoint_url = COALESCE(?, siem_endpoint_url),
        siem_auth_header_encrypted = COALESCE(?, siem_auth_header_encrypted),
        siem_format = COALESCE(?, siem_format),
        siem_allow_self_signed = COALESCE(?, siem_allow_self_signed),
        audit_anchor_enabled = COALESCE(?, audit_anchor_enabled),
        audit_anchor_url = COALESCE(?, audit_anchor_url),
        audit_anchor_auth_encrypted = COALESCE(?, audit_anchor_auth_encrypted),
        audit_anchor_interval_min = COALESCE(?, audit_anchor_interval_min),
        tls_cert_pin_enabled = COALESCE(?, tls_cert_pin_enabled),
        tls_cert_pin_sha256 = COALESCE(?, tls_cert_pin_sha256),
        tls_cert_pin_backup_sha256 = COALESCE(?, tls_cert_pin_backup_sha256),
        passkeys_enabled = COALESCE(?, passkeys_enabled),
        h264_streaming_enabled = COALESCE(?, h264_streaming_enabled),
        media_hw_accel_mode = COALESCE(?, media_hw_accel_mode),
        media_preferred_codec = COALESCE(?, media_preferred_codec),
        oidc_stepup_acr_values = COALESCE(?, oidc_stepup_acr_values),
        updated_at = CURRENT_TIMESTAMP
      WHERE id = 1
    `).run(
      body.brand_name ?? null,
      body.brand_logo_url ?? null,
      body.primary_color ?? null,
      body.glass_blur_level ?? null,
      body.custom_domain ?? null,
      body.meshcentral_url ?? null,
      resolveSecretUpdate('meshcentral_api_token'),
      body.meshcentral_allow_self_signed != null ? (body.meshcentral_allow_self_signed ? 1 : 0) : null,
      body.smtp_host ?? null,
      body.smtp_port != null ? Number(body.smtp_port) : null,
      body.smtp_user ?? null,
      resolveSecretUpdate('smtp_pass'),
      body.smtp_from ?? null,
      body.smtp_tls != null ? (body.smtp_tls ? 1 : 0) : null,
      body.high_priority_email_recipients !== undefined ? String(body.high_priority_email_recipients || '').trim() : null,
      body.digest_enabled != null ? (body.digest_enabled ? 1 : 0) : null,
      body.digest_schedule !== undefined ? String(body.digest_schedule || 'daily').trim() : null,
      body.digest_recipients !== undefined ? String(body.digest_recipients || '').trim() : null,
      body.itflow_url ?? null,
      resolveSecretUpdate('itflow_api_key'),
      resolvedOidcEnabled,
      body.oidc_issuer_url ?? null,
      body.oidc_client_id ?? null,
      resolveSecretUpdate('oidc_client_secret'),
      resolveSecretUpdate('psa_webhook_secret'),
      resolveSecretUpdate('agent_enrollment_secret'),
      body.code_signing_url ?? null,
      resolveSecretUpdate('code_signing_api_key'),
      body.code_signing_enabled != null ? (body.code_signing_enabled ? 1 : 0) : null,
      body.code_signing_auth_mode !== undefined ? String(body.code_signing_auth_mode).trim() : null,
      body.code_signing_custom_header !== undefined ? String(body.code_signing_custom_header).trim() : null,
      body.code_signing_timeout_ms != null && Number.isFinite(Number(body.code_signing_timeout_ms))
        ? Math.max(3000, Math.min(180000, Number(body.code_signing_timeout_ms)))
        : null,
      body.code_signing_allow_self_signed != null ? (body.code_signing_allow_self_signed ? 1 : 0) : null,
      body.code_signing_auto_resign_on_update != null ? (body.code_signing_auto_resign_on_update ? 1 : 0) : null,
      body.code_signing_sign_scripts != null ? (body.code_signing_sign_scripts ? 1 : 0) : null,
      body.code_signing_sign_agents != null ? (body.code_signing_sign_agents ? 1 : 0) : null,
      body.code_signing_sign_assemblies != null ? (body.code_signing_sign_assemblies ? 1 : 0) : null,
      body.code_signing_sign_ms2_binary != null ? (body.code_signing_sign_ms2_binary ? 1 : 0) : null,
      body.code_signing_strict_verify != null ? (body.code_signing_strict_verify ? 1 : 0) : null,
      body.enabled_modules !== undefined
        ? JSON.stringify(parseEnabledModules(body.enabled_modules))
        : body.enabled_modules_json !== undefined
          ? JSON.stringify(parseEnabledModules(body.enabled_modules_json))
          : null,
      body.installer_download_role ?? null,
      body.installer_require_ticket != null ? (body.installer_require_ticket ? 1 : 0) : null,
      body.installer_gui_style ?? null,
      body.installer_service_name ?? null,
      body.installer_welcome_text ?? null,
      body.session_recording_enabled != null ? (body.session_recording_enabled ? 1 : 0) : null,
      body.session_recording_retention_days != null ? Number(body.session_recording_retention_days) : null,
      body.session_recording_quality ?? null,
      body.session_recording_visual_indicator != null ? (body.session_recording_visual_indicator ? 1 : 0) : null,
      body.session_recording_stealth_for_techs != null ? (body.session_recording_stealth_for_techs ? 1 : 0) : null,
      body.maintenance_auto_clear_hours != null ? Number(body.maintenance_auto_clear_hours) : null,
      body.mesh_sync_enabled != null ? (body.mesh_sync_enabled ? 1 : 0) : null,
      body.mesh_client_delete_action ?? null,
      extPromptVal,
      body.oobe_completed != null ? (body.oobe_completed ? 1 : 0) : null,
      nextIsOnboarded,
      body.theme_mode ?? null,
      body.tray_theme_mode ?? null,
      body.quicksupport_enabled != null ? (body.quicksupport_enabled ? 1 : 0) : null,
      body.quicksupport_require_tech_code != null ? (body.quicksupport_require_tech_code ? 1 : 0) : null,
      body.quicksupport_custom_domain ?? null,
      body.quicksupport_url_path ?? null,
      body.tls_mode ?? null,
      body.reverse_proxy_type ?? null,
      body.letsencrypt_email ?? null,
      body.update_channel ?? null,
      body.update_auto_backup != null ? (body.update_auto_backup ? 1 : 0) : null,
      body.update_auto_rollback != null ? (body.update_auto_rollback ? 1 : 0) : null,
      body.update_auto_push_agents != null ? (body.update_auto_push_agents ? 1 : 0) : null,
      body.update_notify_webui != null ? (body.update_notify_webui ? 1 : 0) : null,
      body.update_notify_email != null ? (body.update_notify_email ? 1 : 0) : null,
      body.update_create_psa_ticket != null ? (body.update_create_psa_ticket ? 1 : 0) : null,
      body.backup_schedule_enabled != null ? (body.backup_schedule_enabled ? 1 : 0) : null,
      body.backup_schedule_frequency ?? null,
      body.backup_schedule_time ?? null,
      body.backup_retention_count != null ? Number(body.backup_retention_count) : null,
      body.backup_max_storage_mb != null ? Number(body.backup_max_storage_mb) : null,
      body.backup_include_branding != null ? (body.backup_include_branding ? 1 : 0) : null,
      body.backup_include_mesh_config != null ? (body.backup_include_mesh_config ? 1 : 0) : null,
      body.backup_encryption_enabled != null ? (body.backup_encryption_enabled ? 1 : 0) : null,
      resolveSecretUpdate('backup_encryption_passphrase'),
      resolvedBackupAck,
      body.backup_offsite_enabled != null ? (body.backup_offsite_enabled ? 1 : 0) : null,
      body.backup_offsite_provider ?? null,
      body.backup_offsite_endpoint ?? null,
      body.backup_offsite_bucket ?? null,
      body.backup_offsite_region ?? null,
      resolveSecretUpdate('backup_offsite_access_key'),
      resolveSecretUpdate('backup_offsite_secret_key'),
      body.patch_auto_approve_third_party != null ? (body.patch_auto_approve_third_party ? 1 : 0) : null,
      body.patch_canary_delay_days != null ? Number(body.patch_canary_delay_days) : null,
      body.oobe_auto_deploy_companion != null ? (body.oobe_auto_deploy_companion ? 1 : 0) : null,
      body.oobe_enforce_laps_on_import != null ? (body.oobe_enforce_laps_on_import ? 1 : 0) : null,
      body.oobe_lock_signed_updates != null ? (body.oobe_lock_signed_updates ? 1 : 0) : null,
      body.session_idle_timeout_min != null && Number.isFinite(Number(body.session_idle_timeout_min))
        ? Math.max(1, Math.min(43_200, Number(body.session_idle_timeout_min)))
        : null,
      body.session_timeout_min != null && Number.isFinite(Number(body.session_timeout_min))
        ? Math.max(1, Math.min(43_200, Number(body.session_timeout_min)))
        : null,
      body.amt_mps_fqdn !== undefined ? String(body.amt_mps_fqdn || '').trim() : null,
      body.amt_mps_port != null && Number.isFinite(Number(body.amt_mps_port))
        ? Math.max(1, Math.min(65535, Number(body.amt_mps_port)))
        : null,
      body.amt_mps_tls_cert_pem !== undefined ? String(body.amt_mps_tls_cert_pem || '').trim() : null,
      rawAmtTlsKey !== undefined && String(rawAmtTlsKey).trim() && !isMaskedSecret(String(rawAmtTlsKey).trim())
        ? encryptVaultSecret(String(rawAmtTlsKey).trim())
        : null,
      body.amt_randomize_mebx_passwords != null ? (body.amt_randomize_mebx_passwords ? 1 : 0) : null,
      body.itflow_allow_self_signed != null ? (body.itflow_allow_self_signed ? 1 : 0) : null,
      body.warranty_dell_client_id !== undefined
        ? String(body.warranty_dell_client_id || '').trim()
        : body.dell_warranty_client_id !== undefined
          ? String(body.dell_warranty_client_id || '').trim()
          : null,
      resolveAliasSecretUpdate('warranty_dell_client_secret', 'warranty_dell_client_secret_encrypted', ['dell_warranty_client_secret']),
      resolveAliasSecretUpdate('warranty_lenovo_api_key', 'warranty_lenovo_api_key_encrypted', ['lenovo_warranty_api_key']),
      resolveAliasSecretUpdate('warranty_hp_api_key', 'warranty_hp_api_key_encrypted', ['hp_warranty_api_key']),
      resolveAliasSecretUpdate('warranty_hp_api_secret', 'warranty_hp_api_secret_encrypted', ['hp_warranty_api_secret']),
      body.warranty_ms_tenant_id !== undefined ? String(body.warranty_ms_tenant_id || '').trim() : null,
      body.warranty_ms_client_id !== undefined ? String(body.warranty_ms_client_id || '').trim() : null,
      resolveAliasSecretUpdate('warranty_ms_client_secret', 'warranty_ms_client_secret_encrypted'),
      resolveAliasSecretUpdate('cve_nvd_api_key', 'cve_nvd_api_key_encrypted'),
      body.siem_enabled != null ? (body.siem_enabled ? 1 : 0) : null,
      body.siem_endpoint_url !== undefined ? String(body.siem_endpoint_url || '').trim() : null,
      resolveAliasSecretUpdate('siem_auth_header', 'siem_auth_header_encrypted'),
      body.siem_format !== undefined && String(body.siem_format || '').trim() !== ''
        ? String(body.siem_format).trim().toLowerCase()
        : null,
      body.siem_allow_self_signed != null ? (body.siem_allow_self_signed ? 1 : 0) : null,
      body.audit_anchor_enabled != null ? (body.audit_anchor_enabled ? 1 : 0) : null,
      body.audit_anchor_url !== undefined ? String(body.audit_anchor_url || '').trim() : null,
      resolveAliasSecretUpdate('audit_anchor_auth', 'audit_anchor_auth_encrypted'),
      body.audit_anchor_interval_min != null && Number.isFinite(Number(body.audit_anchor_interval_min))
        ? Math.max(5, Math.min(10080, Math.floor(Number(body.audit_anchor_interval_min))))
        : null,
      body.tls_cert_pin_enabled != null ? (body.tls_cert_pin_enabled ? 1 : 0) : null,
      normalizedPrimaryPin,
      normalizedBackupPin,
      body.passkeys_enabled != null ? (body.passkeys_enabled ? 1 : 0) : null,
      body.h264_streaming_enabled != null ? (body.h264_streaming_enabled ? 1 : 0) : null,
      body.media_hw_accel_mode !== undefined &&
        ['auto', 'disabled', 'vaapi', 'nvenc', 'qsv'].includes(String(body.media_hw_accel_mode).trim().toLowerCase())
        ? String(body.media_hw_accel_mode).trim().toLowerCase()
        : null,
      body.media_preferred_codec !== undefined &&
        ['auto', 'h264', 'vp9', 'av1', 'jpeg'].includes(String(body.media_preferred_codec).trim().toLowerCase())
        ? String(body.media_preferred_codec).trim().toLowerCase()
        : null,
      body.oidc_stepup_acr_values !== undefined ? String(body.oidc_stepup_acr_values || '').trim().slice(0, 256) : null
    );

    amtMpsServer.syncFromDatabase();

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'System Settings Updated', 'Control plane configuration saved')
    `).run(`aud-set-${crypto.randomUUID()}`, getActorUsername(request));

    const updated = db.prepare('SELECT * FROM settings WHERE id = 1').get() as any;
    const wasOnboarded = Boolean(current.oobe_completed || current.is_onboarded);
    const nowOnboarded = Boolean(updated?.oobe_completed || updated?.is_onboarded);

    if (!wasOnboarded && nowOnboarded) {
      const { proto: protoHdr, host: hostHdr } = resolveSafeRequestOriginParts(request);
      const customDom = String(updated?.custom_domain || '').trim();
      const reqOrigin = customDom
        ? customDom.startsWith('http')
          ? customDom
          : `https://${customDom}`
        : hostHdr
          ? `${protoHdr}://${hostHdr}`
          : undefined;

      void (async () => {
        try {
          if (updated?.oobe_enforce_laps_on_import) {
            const unprovisionedLapsDevs = db
              .prepare(`
                SELECT d.id FROM devices d
                LEFT JOIN laps_vault v ON v.device_id = d.id
                WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
                  AND d.status = 'online'
                  AND d.mesh_node_id IS NOT NULL
                  AND v.device_id IS NULL
              `)
              .all() as Array<{ id: string }>;
            for (const d of unprovisionedLapsDevs) {
              try {
                await rotateLapsPasswordVerifiedAsync(d.id, { reveal: false, actorUsername: 'oobe-rollout' });
              } catch {}
            }
          }
        } catch {}
      })();
    }

    invalidateSecurityHeaderCaches();
    if (
      body.code_signing_url !== undefined ||
      body.code_signing_enabled !== undefined ||
      body.code_signing_sign_agents !== undefined ||
      body.code_signing_api_key !== undefined ||
      body.code_signing_allow_self_signed !== undefined
    ) {
      codeSigningService.clearSignedTemplateCache();
      invalidateOtaShaCache();
    }
    if (
      body.brand_name !== undefined ||
      body.brand_logo_url !== undefined ||
      body.tray_theme_mode !== undefined
    ) {
      agentSocketHub.broadcastTrayConfigForScope({ tier: 'global' });
    }
    return { success: true, settings: sanitizeSettingsWithSiemAndAnchors(updated) };
  };
  server.post('/api/settings', handleSaveSettings);
  server.put('/api/settings', handleSaveSettings);

  // OSV.dev CVE checks: on/off switch for the whole server (VITRINE_OSV_ENABLED=false still forces off).
  const osvSettingPayload = () => ({
    enabled: isOsvEnabled(),
    settingEnabled: getOsvAdminSetting(),
    forcedOffByEnv: isOsvForcedOffByEnv(),
    explanation:
      'When on, the server sends the names and versions of installed Linux packages to OSV.dev (a free vulnerability database run by Google) to look up known CVEs. Device names, IP addresses and client details are not sent.'
  });
  // SSO group / claim -> role mapping (Settings > SSO)
  const ssoSettingsPayload = () => {
    const row = (db.prepare('SELECT oidc_rp_logout_enabled, oidc_jit_enabled, oidc_stepup_acr_values FROM settings WHERE id = 1').get() || {}) as any;
    return {
      ...getOidcRoleMappingConfig(),
      rpLogoutEnabled: row.oidc_rp_logout_enabled !== 0,
      jitEnabled: Boolean(row.oidc_jit_enabled),
      stepUpAcrValues: String(row.oidc_stepup_acr_values || ''),
      stepUpWindowMinutes: Math.round(getOidcStepUpWindowMs() / 60000),
      stepUpMinMinutes: OIDC_STEPUP_MIN_MIN,
      stepUpMaxMinutes: OIDC_STEPUP_MAX_MIN,
      mappableRoles: Array.from(OIDC_MAPPABLE_ROLES)
    };
  };

  server.get('/api/settings/sso-role-mapping', async () => ssoSettingsPayload());

  server.put('/api/settings/sso-role-mapping', async (request, reply) => {
    if (request.auth?.isApiKey || !isSuperAdminRole(String(request.auth?.user?.role || ''))) {
      return reply.status(403).send({ error: 'Only super admins can change SSO role mapping.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      enabled?: boolean;
      rules?: unknown;
      noMatch?: string;
      rpLogoutEnabled?: boolean;
      jitEnabled?: boolean;
      stepUpWindowMinutes?: number;
      stepUpAcrValues?: string;
    };
    const before = ssoSettingsPayload();
    let rules = before.rules;
    if (body.rules !== undefined) {
      const v = validateOidcRoleMappingRules(body.rules);
      if (v.error) return reply.status(400).send({ error: v.error });
      rules = v.rules;
    }
    let windowMin = before.stepUpWindowMinutes;
    if (body.stepUpWindowMinutes !== undefined) {
      const n = Number(body.stepUpWindowMinutes);
      if (!Number.isInteger(n) || n < OIDC_STEPUP_MIN_MIN || n > OIDC_STEPUP_MAX_MIN) {
        return reply.status(400).send({ error: `The unlock time must be a whole number of minutes from ${OIDC_STEPUP_MIN_MIN} to ${OIDC_STEPUP_MAX_MIN}.` });
      }
      windowMin = n;
    }
    const enabled = body.enabled !== undefined ? Boolean(body.enabled) : before.enabled;
    const noMatch = body.noMatch === 'deny' ? 'deny' : body.noMatch === 'keep' ? 'keep' : before.noMatch;
    const jit = body.jitEnabled !== undefined ? Boolean(body.jitEnabled) : before.jitEnabled;
    const acrValues =
      body.stepUpAcrValues !== undefined ? String(body.stepUpAcrValues || '').trim().slice(0, 256) : before.stepUpAcrValues;
    db.prepare(
      'UPDATE settings SET oidc_role_mapping_enabled = ?, oidc_role_mapping_json = ?, oidc_role_mapping_no_match = ?, oidc_rp_logout_enabled = COALESCE(?, oidc_rp_logout_enabled), oidc_jit_enabled = ?, oidc_stepup_window_min = ?, oidc_stepup_acr_values = ? WHERE id = 1'
    ).run(enabled ? 1 : 0, JSON.stringify(rules), noMatch, body.rpLogoutEnabled === undefined ? null : body.rpLogoutEnabled ? 1 : 0, jit ? 1 : 0, windowMin, acrValues);
    const audit = (action: string, details: string) =>
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, ?, ?)`).run(`aud-sso-${crypto.randomUUID()}`, getActorUsername(request), action, details);
    audit('SSO Role Mapping Updated', `Mapping ${enabled ? 'on' : 'off'}, ${rules.length} rule(s), no match: ${noMatch}.`);
    if (jit !== before.jitEnabled) {
      audit('SSO Account Creation Setting Changed', `Creating accounts on first SSO sign-in (for people who match a rule) was turned ${jit ? 'on' : 'off'}.`);
    }
    if (windowMin !== before.stepUpWindowMinutes) {
      audit('SSO Unlock Time Changed', `The time protected actions stay unlocked after an SSO re-check changed from ${before.stepUpWindowMinutes} to ${windowMin} minutes.`);
    }
    return { success: true, ...ssoSettingsPayload() };
  });

  // Hand the role back to SSO groups after a super admin had set it manually.
  server.post('/api/users/:id/clear-role-override', async (request, reply) => {
    if (request.auth?.isApiKey || !isSuperAdminRole(String(request.auth?.user?.role || ''))) {
      return reply.status(403).send({ error: 'Only super admins can change how a person\'s role is managed.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) return reply;
    const { id } = request.params as { id: string };
    const u = db.prepare('SELECT id, username, role_manual FROM users WHERE id = ?').get(id) as any;
    if (!u) return reply.status(404).send({ error: 'User not found' });
    db.prepare('UPDATE users SET role_manual = 0 WHERE id = ?').run(id);
    db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'User Role Returned To SSO', ?)`).run(
      `aud-rolemanual-${crypto.randomUUID()}`,
      getActorUsername(request),
      `'${u.username}': the role is managed by SSO groups again (it was ${u.role_manual ? 'set by hand' : 'already SSO-managed'}).`
    );
    return { success: true, user: sanitizeUserRowForResponse(db.prepare('SELECT * FROM users WHERE id = ?').get(id)) };
  });

  server.get('/api/settings/vulnerability-checks', async () => osvSettingPayload());
  server.put('/api/settings/vulnerability-checks', async (request, reply) => {
    const user = request.auth?.user;
    if (!isSuperAdminRole(user?.role) || request.auth?.isApiKey || user?.is_api_key) {
      return reply.status(403).send({ error: 'Only a super admin can change CVE check settings.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as { enabled?: unknown };
    if (typeof body.enabled !== 'boolean') {
      return reply.status(400).send({ error: 'enabled must be true or false.' });
    }
    setOsvAdminSetting(body.enabled);
    db.prepare(
      `INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'CVE Check Setting Changed', ?)`
    ).run(`aud-osv-${crypto.randomUUID()}`, String(user?.username || 'unknown'), `OSV.dev CVE checks turned ${body.enabled ? 'on' : 'off'}`);
    return osvSettingPayload();
  });

  server.post('/api/settings/siem/test', async (request, reply) => {
    const user = request.auth?.user;
    if (!isSuperAdminRole(user?.role) || request.auth?.isApiKey || user?.is_api_key) {
      return reply.status(403).send({
        success: false,
        error: 'Forbidden: MSP Super Admin privileges are required to test SIEM delivery.'
      });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const body = (request.body || {}) as Record<string, any>;
    const rawEndpoint = body.endpointUrl ?? body.siem_endpoint_url;
    const rawAuth = body.authHeader ?? body.siem_auth_header;
    const rawFormat = body.format ?? body.siem_format;
    const rawAllowSelfSigned = body.allowSelfSigned ?? body.siem_allow_self_signed;

    if (rawEndpoint !== undefined && String(rawEndpoint || '').trim() !== '') {
      const cleanUrl = String(rawEndpoint).trim();
      if (!isValidOutboundHttpUrl(cleanUrl)) {
        return reply.status(400).send({ success: false, error: 'Invalid SIEM Endpoint URL: must use http:// or https://.' });
      }
      const safety = await validateOutboundHostSafety(cleanUrl, {
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
        allowPrivateLan: true
      });
      if (!safety.safe) {
        return reply.status(400).send({
          success: false,
          error: safety.reason || 'SIEM Endpoint URL is not permitted by outbound security policy.'
        });
      }
    }

    if (rawFormat !== undefined && String(rawFormat || '').trim() !== '') {
      const fmt = String(rawFormat).trim().toLowerCase();
      if (!ALLOWED_SIEM_FORMATS.has(fmt)) {
        return reply.status(400).send({
          success: false,
          error: "Invalid SIEM format: must be one of 'json', 'cef', or 'splunk_hec'."
        });
      }
    }

    const startedAt = Date.now();
    const resolvedFmt =
      rawFormat !== undefined && String(rawFormat || '').trim() !== ''
        ? String(rawFormat).trim().toLowerCase()
        : undefined;
    const res = await testSiemDelivery({
      endpointUrl: rawEndpoint !== undefined ? String(rawEndpoint || '').trim() : undefined,
      authHeader:
        rawAuth !== undefined && !isMaskedSecret(String(rawAuth || '').trim())
          ? String(rawAuth || '').trim()
          : undefined,
      format: resolvedFmt,
      allowSelfSigned: rawAllowSelfSigned !== undefined ? Boolean(rawAllowSelfSigned) : undefined
    });
    const latencyMs = Date.now() - startedAt;
    return {
      ...res,
      statusCode: res.status,
      latencyMs,
      format: resolvedFmt || getSiemAnchorStatus().siemFormat,
      message: res.success
        ? `SIEM test event delivered${res.status ? ` (HTTP ${res.status})` : ''} in ${latencyMs}ms.`
        : res.error || 'SIEM delivery test failed.',
      timestamp: new Date().toISOString()
    };
  });

  server.get('/api/audit/anchors', async (request) => {
    const query = (request.query || {}) as { limit?: string };
    const limit = query.limit ? Number(query.limit) : 50;
    const anchors = listAuditChainAnchors(limit);
    return {
      success: true,
      ...getSiemAnchorStatus(),
      anchors,
      latest: anchors[0] ?? null
    };
  });

  server.post('/api/audit/anchor-now', async (request, reply) => {
    const user = request.auth?.user;
    if (!isSuperAdminRole(user?.role) || request.auth?.isApiKey || user?.is_api_key) {
      return reply.status(403).send({
        success: false,
        error: 'Forbidden: MSP Super Admin privileges are required to anchor the audit log chain.'
      });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const res = await anchorAuditChainTip(getActorUsername(request), 'manual');
    if (!res.success && !res.anchor) {
      return reply.status(400).send(res);
    }
    return res;
  });

  server.post('/api/settings/logo', async (request, reply) => {
    const body = (request.body || {}) as { filename?: string; base64Data?: string };
    const saved = saveValidatedBrandingRasterImage(body.base64Data, 'custom-logo');
    if (!saved.ok) {
      return reply.status(saved.status).send({ error: saved.error });
    }
    const bustedUrl = resolveCacheBustedBrandingUrl(saved.url);
    db.prepare('UPDATE settings SET brand_logo_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1').run(bustedUrl);
    const trayPushCount = agentSocketHub.broadcastTrayConfigForScope({ tier: 'global' });
    return { success: true, brand_logo_url: bustedUrl, trayPushCount };
  });

  // ============================================================================
  // RBAC Users & Technicians Management
  // ============================================================================
  server.get('/api/users', async () => {
    const rows = db
      .prepare(`
        SELECT u.*, t.name as tenant_name
        FROM users u
        LEFT JOIN tenants t ON u.tenant_id = t.id
        ORDER BY u.created_at ASC
      `)
      .all() as any[];
    return rows.map(sanitizeUserRowForResponse);
  });

  server.post('/api/users', async (request, reply) => {
    if (!isSuperAdminRole(String(request.auth?.user?.role || ''))) {
      return reply.status(403).send({ error: 'Only super admins can create accounts or choose their role.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      username?: string;
      email?: string;
      password?: string;
      role?: string;
      custom_role_id?: string | null;
      tenant_id?: string | null;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
      /** Email the person a one-time link to set their own password instead of giving them one. */
      sendInvite?: boolean;
      /** Create a passwordless SSO-only account (local password login, invites, and resets disabled). */
      ssoOnly?: boolean;
    };
    const ssoOnly = Boolean(body.ssoOnly);
    if (ssoOnly && body.password && String(body.password).length > 0) {
      return reply.status(400).send({ error: 'SSO-only accounts cannot have a local password.' });
    }
    const effectiveSendInvite = !ssoOnly && Boolean(body.sendInvite);
    if (effectiveSendInvite && !body.password) {
      // Unusable random password until the invite link is used.
      body.password = crypto.randomBytes(32).toString('base64url');
    }
    const username = String(body.username || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    // role: "sso" = Managed by SSO. The account keeps the Auditor fallback until its first SSO sign-in.
    const ssoManaged = String(body.role || '').trim().toLowerCase() === 'sso';
    let role: string;
    try {
      role = ssoManaged ? 'auditor' : normalizeAndValidateRole(body.role || 'technician');
    } catch (err: any) {
      return reply.status(400).send({
        error: err?.message || 'Invalid user role selected.'
      });
    }

    if (!username || !email || !email.includes('@')) {
      return reply.status(400).send({ error: 'Valid username and email are required.' });
    }
    if (!ssoOnly && (!body.password || body.password.length < 10)) {
      return reply.status(400).send({ error: 'User password must be at least 10 characters.' });
    }
    const cleanTenantId = body.tenant_id ? String(body.tenant_id).trim() : '';
    if (role === 'client_admin' && !cleanTenantId) {
      return reply.status(400).send({ error: 'Client Admin accounts must be scoped to a specific Client tenant.' });
    }

    const existingUserDup = db
      .prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1')
      .get(username, email);
    if (existingUserDup) {
      return reply.status(409).send({ error: 'Username or email already exists.' });
    }

    let passwordHash: string | null = null;
    let totpSecret: string | null = null;
    let plaintextCodes: string[] | null = null;
    let hashedCodesJson: string | null = null;
    if (!ssoOnly) {
      passwordHash = await hashPasswordScryptAsync(String(body.password));
      const rawBase32 = generateRandomBase32(20);
      totpSecret = encryptVaultSecret(rawBase32);
      const generatedCodes = generateOneTimeRecoveryCodes(8);
      plaintextCodes = generatedCodes.plaintextCodes;
      hashedCodesJson = JSON.stringify(generatedCodes.hashedCodes);
    }

    let approvalRes: EvaluateApprovalResult | null = null;
    if (isSuperAdminRole(role)) {
      pruneEphemeralUserStashes();
      const payloadForHash = {
        kind: 'create_super_admin',
        username,
        email,
        role,
        custom_role_id: body.custom_role_id || null,
        tenant_id: null,
        ssoOnly,
        ...(!ssoOnly
          ? {
              passwordCommitment: crypto
                .scryptSync(String(body.password), deriveVaultSubkey('approval-user-payload-v1'), 32)
                .toString('hex')
            }
          : {})
      };
      const { sha256 } = canonicalPayloadHash(payloadForHash);
      if (!ssoOnly && passwordHash && totpSecret && hashedCodesJson) {
        pendingUserCreateCredentials.set(sha256, {
          passwordHash,
          totpSecret,
          hashedCodesJson,
          expiresAt: Date.now() + 24 * 60 * 60_000
        });
      }

      approvalRes = evaluateOrConsumeApproval({
        actionKey: 'user_role_elevation',
        actorUser: request.auth?.user,
        targetSummary: `Create Super Admin account '${username}' (${role}${ssoOnly ? ', SSO-only' : ''})`,
        payloadForHash,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!approvalRes.approved) {
        return sendApprovalBlockedResponse(
          reply,
          approvalRes,
          `Dual-Control approval required to create Super Admin '${username}' (request ${approvalRes.request?.id}).`
        );
      }
      pendingUserCreateCredentials.delete(sha256);
    }

    let created: any;
    try {
      created = insertElevatedUserRecord({
        username,
        email,
        role,
        customRoleId: body.custom_role_id || null,
        tenantId: isSuperAdminRole(role) ? null : cleanTenantId || null,
        passwordHash,
        totpSecret,
        hashedCodesJson,
        totpEnabled: ssoOnly ? 0 : 1,
        actorUsername: getActorUsername(request),
        roleManual: ssoManaged ? 0 : 1
      });
    } catch (err: any) {
      return reply.status(409).send({ error: `Username or email already exists: ${err?.message || ''}` });
    }

    let invite: { sent: boolean; error?: string } | undefined;
    if (effectiveSendInvite && created?.id) {
      invite = await sendUserInvite(request, created.id);
    }

    return {
      success: true,
      user: sanitizeUserRowForResponse(created),
      ...(invite ? { invite } : {}),
      ...(plaintextCodes ? { recoveryCodes: plaintextCodes } : {}),
      ...(approvalRes?.usedBreakGlass ? { usedBreakGlass: true } : {}),
      ...(approvalRes?.consumedRequestId ? { consumedRequestId: approvalRes.consumedRequestId } : {})
    };
  });

  server.put('/api/users/:id', async (request, reply) => {
    if (!isSuperAdminRole(String(request.auth?.user?.role || ''))) {
      return reply.status(403).send({ error: 'Only super admins can change a person\'s account, role or client.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      role?: string;
      custom_role_id?: string | null;
      tenant_id?: string | null;
      password?: string;
      email?: string;
      ssoOnly?: boolean;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'User not found' });

    const currentlyHasLocalPassword = Boolean(String(existing.password_hash || '').trim());
    if (body.ssoOnly === true && body.password && body.password.trim()) {
      return reply.status(400).send({ error: 'SSO-only accounts cannot have a local password.' });
    }
    if (!currentlyHasLocalPassword && body.ssoOnly !== false && body.password && body.password.trim()) {
      return reply.status(400).send({
        error: 'This account is SSO-only. Uncheck SSO-only mode to assign a local password.'
      });
    }
    if (!currentlyHasLocalPassword && body.ssoOnly === false && (!body.password || body.password.length < 10)) {
      return reply.status(400).send({
        error: 'Provide a password (10+ characters) when switching an SSO-only account to local password sign-in.'
      });
    }
    if (body.password !== undefined && body.password !== '' && body.password.length < 10) {
      return reply.status(400).send({ error: 'User password must be at least 10 characters.' });
    }

    let nextRole = existing.role;
    const wantsSsoManaged = body.role !== undefined && String(body.role).trim().toLowerCase() === 'sso';
    if (body.role !== undefined && !wantsSsoManaged) {
      try {
        nextRole = normalizeAndValidateRole(body.role);
      } catch (err: any) {
        return reply.status(400).send({
          error: err?.message || 'Invalid user role selected.'
        });
      }
    }

    const quorumCheck = assertUserChangePreservesApprovalQuorum(
      id,
      body.role !== undefined ? nextRole : existing.role,
      false
    );
    if (!quorumCheck.allowed) {
      return reply.status(409).send({ error: quorumCheck.reason, conflicts: quorumCheck.conflicts });
    }

    if (isSuperAdminRole(existing.role) && !isSuperAdminRole(nextRole)) {
      const adminCount = (
        db
          .prepare("SELECT COUNT(*) as c FROM users WHERE role IN ('msp_super_admin', 'super_admin', 'admin') AND COALESCE(active, 1) = 1")
          .get() as { c: number }
      ).c;
      if (adminCount <= 1) {
        return reply.status(400).send({ error: 'Cannot demote the last MSP Super Admin account.' });
      }
    }
    if (
      currentlyHasLocalPassword &&
      isSuperAdminRole(existing.role) &&
      (!isSuperAdminRole(nextRole) || body.ssoOnly === true) &&
      countOtherActiveLocalSuperAdmins(id) < 1
    ) {
      return reply.status(400).send({
        error:
          'Cannot remove local password sign-in from the last break-glass local MSP Super Admin account. Keep at least one Super Admin with a local password.'
      });
    }

    const nextTenantId = isSuperAdminRole(nextRole)
      ? null
      : body.tenant_id !== undefined
        ? String(body.tenant_id || '').trim() || null
        : existing.tenant_id || null;
    if (nextRole === 'client_admin' && !nextTenantId) {
      return reply.status(400).send({ error: 'Client Admin accounts must be scoped to a specific Client tenant.' });
    }

    const nextEmail = body.email !== undefined ? body.email.trim().toLowerCase() : null;
    if (body.email !== undefined && (!nextEmail || !nextEmail.includes('@'))) {
      return reply.status(400).send({ error: 'Valid email address is required.' });
    }
    const emailChanged =
      nextEmail !== null && nextEmail !== String(existing.email || '').trim().toLowerCase();

    const nextCustomRoleId =
      body.custom_role_id !== undefined ? body.custom_role_id || null : existing.custom_role_id ?? null;

    const clearLocalPassword = Boolean(body.ssoOnly === true && currentlyHasLocalPassword);
    const nextPassHash =
      !clearLocalPassword && body.password && body.password.length >= 10
        ? await hashPasswordScryptAsync(body.password)
        : null;
    const provisionLocalMfa =
      !currentlyHasLocalPassword && body.ssoOnly === false && nextPassHash
        ? {
            totpSecret: encryptVaultSecret(generateRandomBase32(20)),
            hashedCodesJson: JSON.stringify(generateOneTimeRecoveryCodes(8).hashedCodes)
          }
        : null;

    let approvalRes: EvaluateApprovalResult | null = null;
    if (!isSuperAdminRole(existing.role) && isSuperAdminRole(nextRole)) {
      pruneEphemeralUserStashes();
      const payloadForHash = {
        kind: 'elevate_super_admin',
        userId: id,
        username: existing.username,
        fromRole: existing.role,
        role: nextRole,
        custom_role_id: nextCustomRoleId,
        tenant_id: nextTenantId,
        email: nextEmail,
        emailChanged,
        clearLocalPassword,
        ...(body.password && !clearLocalPassword
          ? {
              passwordCommitment: crypto
                .createHmac('sha256', deriveVaultSubkey('approval-user-payload-v1'))
                .update(body.password, 'utf8')
                .digest('hex')
            }
          : {})
      };
      const { sha256 } = canonicalPayloadHash(payloadForHash);
      if (nextPassHash) {
        pendingUserElevatePasswords.set(sha256, {
          passwordHash: nextPassHash,
          expiresAt: Date.now() + 24 * 60 * 60_000
        });
      }

      approvalRes = evaluateOrConsumeApproval({
        actionKey: 'user_role_elevation',
        actorUser: request.auth?.user,
        targetSummary: `Elevate user '${existing.username}' (${existing.role} -> ${nextRole})`,
        payloadForHash,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!approvalRes.approved) {
        return sendApprovalBlockedResponse(
          reply,
          approvalRes,
          `Dual-Control approval required to elevate '${existing.username}' to ${nextRole} (request ${approvalRes.request?.id}).`
        );
      }
      pendingUserElevatePasswords.delete(sha256);
    }

    let updated: any;
    try {
      updated = applyUserUpdateRecord({
        id,
        existing,
        nextRole,
        nextCustomRoleId,
        nextEmail,
        emailChanged,
        nextTenantId,
        nextPassHash,
        clearLocalPassword,
        provisionLocalMfa,
        actorUsername: getActorUsername(request),
        roleExplicit: body.role !== undefined && !wantsSsoManaged,
        ssoManaged: wantsSsoManaged
      });
    } catch (err: any) {
      return reply.status(409).send({ error: `Username or email already exists: ${err?.message || ''}` });
    }

    const actor = getActorUsername(request);
    const selfChange = request.auth?.user.id === id;
    if (nextPassHash) void notifyAccountEvent(id, 'password_changed', { by: selfChange ? undefined : actor, ip: request.ip });
    if (emailChanged) {
      void notifyAccountEvent(id, 'email_changed', { by: actor, oldEmail: existing.email, newEmail: nextEmail || undefined });
    }
    if (nextRole !== existing.role || (nextTenantId || null) !== (existing.tenant_id || null)) {
      void notifyAccountEvent(id, 'role_changed', {
        by: actor,
        fromRole: existing.role,
        toRole: nextRole,
        fromTenant: existing.tenant_id || null,
        toTenant: nextTenantId || null
      });
    }

    return {
      success: true,
      user: sanitizeUserRowForResponse(updated),
      ...(approvalRes?.usedBreakGlass ? { usedBreakGlass: true } : {}),
      ...(approvalRes?.consumedRequestId ? { consumedRequestId: approvalRes.consumedRequestId } : {})
    };
  });

  server.post('/api/users/:id/send-invite', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT id, password_hash, totp_enabled, oidc_sub FROM users WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'User not found' });
    if (!existing.password_hash || (existing.oidc_sub && Number(existing.totp_enabled) !== 1)) {
      return reply.status(400).send({ error: 'This account signs in via SSO only and cannot receive a local password invite.' });
    }
    const invite = await sendUserInvite(request, id);
    if (!invite.sent) return reply.status(502).send({ success: false, error: invite.error || 'The invite email could not be sent.' });
    return { success: true, invite };
  });

  server.post('/api/users/:id/reset-mfa', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'User not found' });
    if (!String(existing.password_hash || '').trim()) {
      return reply.status(400).send({
        error: 'SSO-only accounts authenticate and verify MFA through your identity provider and do not use local TOTP.'
      });
    }

    const details = getOrEnrollUserMfaDetails(id, { resetEnrollment: true, callerMfaVerified: true });
    revokeUserSessions(id);
    bumpAuthEpoch();

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'User MFA Reset by Admin', ?)
    `).run(`aud-mfar-${crypto.randomUUID()}`, getActorUsername(request), `Reset TOTP & recovery codes for '${existing.username}'`);
    void notifyAccountEvent(id, 'mfa_reset', { by: getActorUsername(request) });

    return {
      success: true,
      totpSecret: details.totpSecret,
      otpAuthUri: details.otpAuthUri,
      qrSvg: details.qrCodeSvg || (details.otpAuthUri ? generateQrCodeSvg(details.otpAuthUri) : null),
      recoveryCodes: details.newRecoveryCodes || []
    };
  });

  server.delete('/api/users/:id', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    if (request.auth?.user.id === id) {
      return reply.status(400).send({ error: 'Cannot delete your currently signed-in account.' });
    }
    const target = db.prepare('SELECT id, username, role, password_hash FROM users WHERE id = ?').get(id) as any;
    if (!target) return reply.status(404).send({ error: 'User not found' });

    const quorumCheck = assertUserChangePreservesApprovalQuorum(id, null, true);
    if (!quorumCheck.allowed) {
      return reply.status(409).send({ error: quorumCheck.reason, conflicts: quorumCheck.conflicts });
    }

    if (isSuperAdminRole(target.role)) {
      const adminCount = (
        db
          .prepare("SELECT COUNT(*) as c FROM users WHERE role IN ('msp_super_admin', 'super_admin', 'admin') AND COALESCE(active, 1) = 1")
          .get() as { c: number }
      ).c;
      if (adminCount <= 1) {
        return reply.status(400).send({ error: 'Cannot delete the last MSP Super Admin account.' });
      }
      if (Boolean(String(target.password_hash || '').trim()) && countOtherActiveLocalSuperAdmins(id) < 1) {
        return reply.status(400).send({
          error:
            'Cannot delete the last break-glass local MSP Super Admin account. Keep at least one Super Admin with a local password.'
        });
      }
    }

    db.prepare('DELETE FROM auth_sessions WHERE user_id = ?').run(id);
    bumpAuthEpoch();
    await notifyAccountEvent(id, 'account_removed', { by: getActorUsername(request) });
    db.prepare('DELETE FROM users WHERE id = ?').run(id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'RBAC User Deleted', ?)
    `).run(`aud-udel-${crypto.randomUUID()}`, getActorUsername(request), `Deleted user '${target.username}'`);
    return { success: true };
  });

  // ============================================================================
  // Tenants & Sites (Tenant-Scoped for Client Admins)
  // ============================================================================
  server.get('/api/tenants', async (request) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }

    const query = (request.query || {}) as { includeSandbox?: string };
    const includeSandbox = query.includeSandbox === '1' || query.includeSandbox === 'true';
    const sandboxClause = includeSandbox ? '' : ' AND COALESCE(t.is_system_sandbox, 0) = 0';

    const rawTenants = (allowedTenants !== null
      ? db
          .prepare(`
            SELECT t.*, (SELECT COUNT(*) FROM devices d WHERE d.tenant_id = t.id) as computed_device_count
            FROM tenants t
            WHERE t.id IN (${allowedTenants.map(() => '?').join(',')})${sandboxClause}
            ORDER BY t.name ASC
          `)
          .all(...allowedTenants)
      : db
          .prepare(`
            SELECT t.*, (SELECT COUNT(*) FROM devices d WHERE d.tenant_id = t.id) as computed_device_count
            FROM tenants t
            WHERE 1=1${sandboxClause}
            ORDER BY t.name ASC
          `)
          .all()) as any[];

    const tenants = rawTenants.filter((t) => canUserAccessTenant(user, t.id));

    const allSites = db
      .prepare(`
        SELECT s.*, (SELECT COUNT(*) FROM devices d WHERE d.site_id = s.id AND COALESCE(d.lifecycle_state, 'active') = 'active') as device_count
        FROM sites s
        ORDER BY s.name ASC
      `)
      .all() as any[];
    const sitesByTenant = new Map<string, any[]>();
    for (const s of allSites) {
      const list = sitesByTenant.get(s.tenant_id) || [];
      list.push(s);
      sitesByTenant.set(s.tenant_id, list);
    }

    for (const t of tenants) {
      t.device_count = t.computed_device_count ?? t.device_count;
      t.sites = sitesByTenant.get(t.id) || [];
    }
    return tenants;
  });

  server.post('/api/tenants', async (request, reply) => {
    const body = (request.body || {}) as {
      name?: string;
      contact_email?: string;
      subnet?: string;
      site_name?: string;
    };
    const cleanName = String(body.name || '').trim();
    if (!cleanName) {
      return reply.status(400).send({ error: 'Client organization name is required.' });
    }
    const baseSlug =
      cleanName
        .toLowerCase()
        .replace(/[^a-z0-9]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '') || 'client';
    const slug = `${baseSlug}-${crypto.randomUUID().slice(0, 4)}`;
    const id = `t-${slug}`;
    db.prepare(`
      INSERT INTO tenants (id, name, slug, contact_email, device_count)
      VALUES (?, ?, ?, ?, 0)
    `).run(id, cleanName, slug, body.contact_email || `ops@${baseSlug}.local`);

    const siteId = `s-${slug}-hq`;
    db.prepare(`
      INSERT INTO sites (id, tenant_id, name, subnet)
      VALUES (?, ?, ?, ?)
    `).run(siteId, id, body.site_name || 'Primary HQ Office', body.subnet || '10.100.10.0/24');

    return { success: true, id, siteId };
  });

  server.put('/api/tenants/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM tenants WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Tenant not found.' });

    const body = (request.body || {}) as {
      name?: string;
      contact_email?: string;
      offline_auto_archive_days?: number;
    };

    const nextName = body.name !== undefined ? String(body.name).trim() : existing.name;
    if (!nextName) return reply.status(400).send({ error: 'Client organization name cannot be empty.' });

    const nextEmail =
      body.contact_email !== undefined ? String(body.contact_email).trim() : existing.contact_email;
    const nextArchiveDays =
      body.offline_auto_archive_days != null && Number.isFinite(Number(body.offline_auto_archive_days))
        ? Math.max(1, Number(body.offline_auto_archive_days))
        : existing.offline_auto_archive_days;

    db.prepare(`
      UPDATE tenants
      SET name = ?, contact_email = ?, offline_auto_archive_days = COALESCE(?, offline_auto_archive_days)
      WHERE id = ?
    `).run(nextName, nextEmail, nextArchiveDays ?? null, id);

    return { success: true, tenant: db.prepare('SELECT * FROM tenants WHERE id = ?').get(id) };
  });

  server.post('/api/sites', async (request, reply) => {
    const body = (request.body || {}) as { tenant_id?: string; name?: string; subnet?: string };
    const tenantId = String(body.tenant_id || '').trim();
    if (!tenantId || !body.name?.trim()) {
      return reply.status(400).send({ error: 'Client and site name are required.' });
    }
    const tenantRow = db.prepare('SELECT id FROM tenants WHERE id = ?').get(tenantId) as { id: string } | undefined;
    if (!tenantRow) {
      return reply.status(404).send({ error: 'Client organization not found.' });
    }
    const id = `s-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(`
      INSERT INTO sites (id, tenant_id, name, subnet)
      VALUES (?, ?, ?, ?)
    `).run(id, tenantId, body.name.trim(), body.subnet || '192.168.1.0/24');
    return { success: true, id };
  });

  server.put('/api/sites/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM sites WHERE id = ?').get(id) as any;
    if (!existing) {
      return reply.status(404).send({ success: false, error: 'Site not found.' });
    }
    if (!canUserAccessTenant(request.auth?.user, existing.tenant_id)) {
      return reply.status(403).send({ success: false, error: 'Forbidden' });
    }
    const body = (request.body || {}) as { name?: string; subnet?: string };
    const nextName = body.name !== undefined ? String(body.name).trim() : String(existing.name || '').trim();
    if (!nextName) {
      return reply.status(400).send({ success: false, error: 'Site name cannot be empty.' });
    }
    const nextSubnet = body.subnet !== undefined ? String(body.subnet).trim() : String(existing.subnet || '').trim();
    db.prepare('UPDATE sites SET name = ?, subnet = ? WHERE id = ?').run(nextName, nextSubnet, id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Site Updated', ?)
    `).run(
      `aud-site-${crypto.randomUUID().slice(0, 8)}`,
      getActorUsername(request),
      `Updated site '${nextName}' (${id}, subnet=${nextSubnet || 'none'}).`
    );
    const updated = db
      .prepare(`
        SELECT s.*, (SELECT COUNT(*) FROM devices d WHERE d.site_id = s.id AND COALESCE(d.lifecycle_state, 'active') = 'active') as device_count
        FROM sites s WHERE s.id = ?
      `)
      .get(id);
    return { success: true, site: updated };
  });

  server.delete('/api/sites/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM sites WHERE id = ?').get(id) as any;
    if (!existing) {
      return reply.status(404).send({ success: false, error: 'Site not found.' });
    }
    if (!canUserAccessTenant(request.auth?.user, existing.tenant_id)) {
      return reply.status(403).send({ success: false, error: 'Forbidden' });
    }
    const query = (request.query || {}) as { mode?: string };
    const body = (request.body || {}) as { mode?: string };
    const mode: 'orphan' | 'offboard' =
      (body.mode || query.mode) === 'offboard' ? 'offboard' : 'orphan';

    const siteDevices = db
      .prepare("SELECT id, hostname FROM devices WHERE site_id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
      .all(id) as Array<{ id: string; hostname: string }>;

    if (siteDevices.length > 0 && mode === 'offboard') {
      if (!requireStepUpMfaIfEnforced(request, reply, null)) {
        return reply;
      }
      const actor = getActorUsername(request);
      for (const dev of siteDevices) {
        try {
          await initiateDeviceOffboardAsync(dev.id, {
            triggerSource: 'explicit_device',
            reason: `Site '${existing.name}' removed with agent offboarding`,
            actorUsername: actor
          });
        } catch {
          // Continue offboarding remaining devices in site
        }
      }
    }

    db.prepare('UPDATE devices SET site_id = NULL WHERE site_id = ?').run(id);
    db.prepare("UPDATE policies SET is_active = 0 WHERE tier = 'site' AND target_id = ?").run(id);
    db.prepare('DELETE FROM sites WHERE id = ?').run(id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Site Removed', ?)
    `).run(
      `aud-site-${crypto.randomUUID().slice(0, 8)}`,
      getActorUsername(request),
      `Removed site '${existing.name}' (${id}, mode=${mode}, affectedDevices=${siteDevices.length}).`
    );

    return {
      success: true,
      mode,
      affectedDevices: siteDevices.length
    };
  });
}
