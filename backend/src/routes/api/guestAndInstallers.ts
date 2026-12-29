import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import crypto from 'crypto';
import {
  db,
  ensureDefaultClientTenant,
  ensureQuickSupportSandboxTenant,
  ensurePendingAssignmentTenant,
  QUICKSUPPORT_SANDBOX_TENANT_ID
} from '../../db/index.js';
import { authenticateAgentRequest } from '../../services/agent/agentAuth.js';
import { meshBridge } from '../../services/meshcentral/index.js';
import { getLapsCredential } from '../../services/laps/index.js';
import { resolvePolicyForInstallerScope } from '../../services/policy/index.js';
import {
  createRemoteConsentRequest,
  getRemoteConsentRequestStatus,
  resolveDeviceRemoteConsentPolicy,
  verifyApprovedConsentForMediaStart
} from '../../services/consent/index.js';
import { installerGenerator } from '../../services/agent/installerGenerator.js';
import { resolveCompiledPosixBinary } from '../../services/agent/linuxPackageBuilder.js';
import { resolveCompiledMacosArtifacts } from '../../services/agent/macosPackageBuilder.js';
import { resolveActiveTlsPinFromSettings } from '../../utils/tlsPin.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { mediaHub } from '../../services/media/mediaHub.js';
import {
  hashPasswordScryptAsync,
  verifyPasswordScryptAsync,
  encryptVaultSecret
} from '../../services/vault/index.js';
import {
  checkRateLimit,
  isSuperAdminRole,
  isTechnicianOrAbove,
  canUserAccessTenant,
  getAllowedTenantIds,
  hasUserPermission,
  getActorUsername,
  issueGuestPortalToken,
  verifyGuestPortalRequest,
  issueEphemeralWsTicket
} from '../../services/auth/index.js';
import {
  safeJsonParse,
  buildSafeContentDisposition,
  constantTimeEquals,
  resolvePublicBaseUrl,
  sanitizeDeviceRowForResponse,
  requireStepUpMfaIfEnforced,
  getVerifiedNonMfaUser
} from './middleware.js';

export function registerGuestAndInstallersRoutes(server: FastifyInstance): void {
  // ============================================================================
  // Scoped Guest Vendor Access Grants & Portal Endpoints
  // ============================================================================
  const formatGuestGrantForAdmin = (row: any) => {
    const isExpired =
      row.status !== 'active' || (row.expires_at ? new Date(row.expires_at).getTime() <= Date.now() : false);
    const copy = { ...row };
    copy.device_ids = safeJsonParse<string[]>(row.device_ids_json, []);
    copy.is_expired = isExpired;
    copy.temp_password = '••••••••••••';
    delete copy.password_hash;
    return copy;
  };

  const authorizeGuestGrant = (
    request: FastifyRequest,
    reply: FastifyReply,
    grantId: string,
    opts?: { requiredPermissions?: string[] }
  ): { ok: boolean; grant?: any; deviceIds?: string[]; authMethod?: 'guest_token' | 'admin_session' } => {
    const grant = db.prepare('SELECT * FROM guest_access_grants WHERE id = ?').get(grantId) as any;
    if (!grant) {
      reply.status(404).send({ error: 'Guest access grant not found.' });
      return { ok: false };
    }
    const expired =
      grant.status !== 'active' || (grant.expires_at ? new Date(grant.expires_at).getTime() <= Date.now() : true);
    if (expired) {
      reply.status(410).send({ error: 'This temporary vendor access pass has expired or been revoked.' });
      return { ok: false };
    }

    const isGuestTokenValid = verifyGuestPortalRequest(request, grantId);
    if (!isGuestTokenValid && (request.auth?.isApiKey || request.auth?.user?.is_api_key)) {
      reply.status(403).send({ error: 'API keys are not permitted to access guest vendor portals.' });
      return { ok: false };
    }

    const verifiedUser = getVerifiedNonMfaUser(request);
    const isHumanAdminSession = Boolean(
      verifiedUser &&
        !request.auth?.isApiKey &&
        !verifiedUser.is_api_key &&
        isTechnicianOrAbove(verifiedUser.role)
    );
    if (!isHumanAdminSession && !isGuestTokenValid) {
      reply.status(401).send({
        error: 'Vendor authentication required. Please enter your temporary pass credentials.',
        code: 'GUEST_AUTH_REQUIRED'
      });
      return { ok: false };
    }

    const isSafeMethod = request.method === 'GET' || request.method === 'HEAD' || request.method === 'OPTIONS';
    if (!isSafeMethod && !isGuestTokenValid && request.auth?.authSource === 'cookie') {
      const csrfHeader = String(request.headers['x-vitrine-csrf'] || '').trim();
      if (csrfHeader !== '1') {
        reply.status(403).send({
          error: 'Session security check failed. Please refresh the page and try again.',
          code: 'CSRF_REQUIRED'
        });
        return { ok: false };
      }
    }

    const deviceIds = safeJsonParse<string[]>(grant.device_ids_json, []);
    if (!isGuestTokenValid && isHumanAdminSession) {
      const user = request.auth?.user;
      if (opts?.requiredPermissions && opts.requiredPermissions.length > 0) {
        const missingPerm = opts.requiredPermissions.find((perm) => !hasUserPermission(user, perm));
        if (missingPerm) {
          reply.status(403).send({
            error: `Forbidden: missing required permission '${missingPerm}'.`,
            requiredPermission: missingPerm
          });
          return { ok: false };
        }
      }
      if (deviceIds.length === 0) {
        if (!isSuperAdminRole(user?.role)) {
          reply.status(403).send({ error: 'Forbidden' });
          return { ok: false };
        }
      } else {
        const placeholders = deviceIds.map(() => '?').join(',');
        const devs = db
          .prepare(`SELECT id, tenant_id FROM devices WHERE id IN (${placeholders})`)
          .all(...deviceIds) as Array<{ id: string; tenant_id: string }>;
        if (devs.length !== deviceIds.length || devs.some((d) => !canUserAccessTenant(user, d.tenant_id))) {
          reply.status(403).send({ error: 'Forbidden: vendor pass includes devices outside your tenant scope.' });
          return { ok: false };
        }
      }
    }

    return {
      ok: true,
      grant,
      deviceIds,
      authMethod: isGuestTokenValid ? 'guest_token' : 'admin_session'
    };
  };

  server.get('/api/guest-grants', async (request) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const rows = db.prepare('SELECT * FROM guest_access_grants ORDER BY created_at DESC').all() as any[];
    const grantDeviceIds = rows.map((g) => safeJsonParse<string[]>(g.device_ids_json, []));
    const allDevIds = Array.from(new Set(grantDeviceIds.flat().filter(Boolean)));
    const devTenantMap = new Map<string, string>();
    if (allDevIds.length > 0) {
      const CHUNK = 500;
      for (let i = 0; i < allDevIds.length; i += CHUNK) {
        const slice = allDevIds.slice(i, i + CHUNK);
        const ph = slice.map(() => '?').join(',');
        const found = db
          .prepare(`SELECT id, tenant_id FROM devices WHERE id IN (${ph})`)
          .all(...slice) as Array<{ id: string; tenant_id: string }>;
        for (const d of found) {
          devTenantMap.set(d.id, d.tenant_id);
        }
      }
    }
    const visible = rows.filter((_g, idx) => {
      const devIds = grantDeviceIds[idx];
      if (devIds.length === 0) return isGlobalUser;
      const tenants = devIds.map((id) => devTenantMap.get(id)).filter((t): t is string => Boolean(t));
      return tenants.length > 0 && tenants.every((tid) => canUserAccessTenant(user, tid));
    });
    return visible.map(formatGuestGrantForAdmin);
  });

  server.post('/api/guest-grants', async (request, reply) => {
    const body = (request.body || {}) as {
      vendor_name?: string;
      contact_email?: string;
      temp_username?: string;
      temp_password?: string;
      device_ids?: string[];
      duration_hours?: number;
      expires_in_hours?: number;
      can_remote_screen?: boolean;
      can_ghost_session?: boolean;
      can_view_telemetry?: boolean;
      can_view_hardware?: boolean;
      can_view_custom_fields?: boolean;
      can_run_scripts?: boolean;
    };

    const vendorName = String(body.vendor_name || '').trim();
    const deviceIds = Array.isArray(body.device_ids) ? Array.from(new Set(body.device_ids.filter(Boolean))) : [];
    if (!vendorName || deviceIds.length === 0) {
      return reply.status(400).send({ error: 'Vendor name and at least one device are required.' });
    }

    const caller = request.auth?.user;
    const canRemoteScreen = body.can_remote_screen !== false;
    const canGhostSession = Boolean(body.can_ghost_session);
    const canViewTelemetry = body.can_view_telemetry !== false;
    const canViewHardware = body.can_view_hardware !== false;
    const canViewCustomFields = Boolean(body.can_view_custom_fields);
    const canRunScripts = Boolean(body.can_run_scripts);

    if ((canViewTelemetry || canViewHardware || canViewCustomFields) && !hasUserPermission(caller, 'devices:read')) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'devices:read' to grant device inspection capabilities.",
        requiredPermission: 'devices:read'
      });
    }
    if (canRemoteScreen && !hasUserPermission(caller, 'remote:connect')) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'remote:connect' to grant remote screen access.",
        requiredPermission: 'remote:connect'
      });
    }
    if (canGhostSession && !hasUserPermission(caller, 'remote:unattended')) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'remote:unattended' to grant unattended ghost sessions.",
        requiredPermission: 'remote:unattended'
      });
    }
    if (canRunScripts && !hasUserPermission(caller, 'scripts:run')) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'scripts:run' to grant script execution access.",
        requiredPermission: 'scripts:run'
      });
    }

    for (const devId of deviceIds) {
      const dev = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(devId) as { id: string; tenant_id: string } | undefined;
      if (!dev) {
        return reply.status(404).send({ error: `Scoped device '${devId}' does not exist.` });
      }
      if (!canUserAccessTenant(caller, dev.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: cannot issue a vendor pass for a device outside your tenant scope.' });
      }
    }

    const rawHours = Number(body.duration_hours ?? body.expires_in_hours ?? 4);
    const hours = Number.isFinite(rawHours) ? Math.max(1, Math.min(168, rawHours)) : 4;
    const expiresAt = new Date(Date.now() + hours * 3600_000).toISOString();
    const id = `gg-${crypto.randomUUID().slice(0, 10)}`;
    const slug = vendorName.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10) || 'vendor';
    const customUser = String(body.temp_username || '').trim().replace(/[^a-zA-Z0-9._-]/g, '');
    const tempUsername = customUser.length >= 3 ? customUser : `guest_${slug}_${crypto.randomInt(100, 999)}`;
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';
    let generatedPassword = '';
    for (let i = 0; i < 16; i++) {
      generatedPassword += alphabet[crypto.randomInt(0, alphabet.length)];
    }
    const tempPassword =
      typeof body.temp_password === 'string' && body.temp_password.length >= 8
        ? body.temp_password
        : generatedPassword;
    const passwordHash = await hashPasswordScryptAsync(tempPassword);

    db.prepare(`
      INSERT INTO guest_access_grants (
        id, vendor_name, contact_email, temp_username, temp_password, password_hash,
        device_ids_json, can_remote_screen, can_ghost_session, can_view_telemetry,
        can_view_hardware, can_view_custom_fields, can_run_scripts, expires_at, status
      ) VALUES (?, ?, ?, ?, '••••••••••••', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
    `).run(
      id,
      vendorName,
      body.contact_email || null,
      tempUsername,
      passwordHash,
      JSON.stringify(deviceIds),
      canRemoteScreen ? 1 : 0,
      canGhostSession ? 1 : 0,
      canViewTelemetry ? 1 : 0,
      canViewHardware ? 1 : 0,
      canViewCustomFields ? 1 : 0,
      canRunScripts ? 1 : 0,
      expiresAt
    );

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Guest Vendor Pass Issued', ?)
    `).run(
      `aud-gg-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Issued ${hours}h scoped vendor pass for '${vendorName}' (${deviceIds.length} endpoint(s))`
    );

    const created = db.prepare('SELECT * FROM guest_access_grants WHERE id = ?').get(id) as any;
    return {
      success: true,
      grant: formatGuestGrantForAdmin(created),
      credentials: {
        portalUrl: `/guest/${id}`,
        username: tempUsername,
        password: tempPassword,
        expiresAt
      }
    };
  });

  server.post('/api/guest-grants/:id/revoke', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT device_ids_json FROM guest_access_grants WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Guest access grant not found.' });
    const devIds = safeJsonParse<string[]>(existing.device_ids_json, []);
    if (devIds.length > 0) {
      const placeholders = devIds.map(() => '?').join(',');
      const devs = db
        .prepare(`SELECT tenant_id FROM devices WHERE id IN (${placeholders})`)
        .all(...devIds) as Array<{ tenant_id: string }>;
      if (devs.some((d) => !canUserAccessTenant(request.auth?.user, d.tenant_id))) {
        return reply.status(403).send({ error: 'Forbidden: vendor pass includes devices outside your tenant scope.' });
      }
    }
    db.prepare("UPDATE guest_access_grants SET status = 'revoked' WHERE id = ?").run(id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Guest Vendor Pass Revoked', ?)
    `).run(`aud-ggr-${crypto.randomUUID()}`, getActorUsername(request), `Revoked guest access grant ${id}`);
    return { success: true };
  });

  server.get('/api/guest-portal/:id/meta', async (request, reply) => {
    const { id } = request.params as { id: string };
    const grant = db.prepare('SELECT * FROM guest_access_grants WHERE id = ?').get(id) as any;
    if (!grant) return reply.status(404).send({ error: 'Guest access grant not found.' });
    const settings = (db.prepare('SELECT brand_name, brand_logo_url, primary_color, theme_mode FROM settings WHERE id = 1').get() ||
      {}) as any;
    const isExpired =
      grant.status !== 'active' || (grant.expires_at ? new Date(grant.expires_at).getTime() <= Date.now() : true);
    return {
      id: grant.id,
      status: isExpired ? 'expired' : 'active',
      is_expired: isExpired,
      authRequired: Boolean(grant.password_hash),
      auth_required: Boolean(grant.password_hash),
      brand_name: settings.brand_name || 'Vitrine RMM',
      brand_logo_url: settings.brand_logo_url || '/branding/logo.png',
      primary_color: settings.primary_color || '#00f2fe',
      theme_mode: settings.theme_mode || 'system'
    };
  });

  server.post('/api/guest-portal/:id/auth', async (request, reply) => {
    const { id } = request.params as { id: string };
    const rate = checkRateLimit(`guest-auth:${request.ip}:${id}`, 8, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        error: `Too many authentication attempts. Try again in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }

    const grant = db.prepare('SELECT * FROM guest_access_grants WHERE id = ?').get(id) as any;
    if (!grant) return reply.status(404).send({ error: 'Guest access grant not found.' });
    if (grant.status !== 'active' || new Date(grant.expires_at).getTime() <= Date.now()) {
      return reply.status(410).send({ error: 'This temporary vendor pass has expired or been revoked.' });
    }

    const body = (request.body || {}) as { username?: string; password?: string };
    const providedUser = String(body.username || '').trim();
    const providedPass = String(body.password || '');

    if (!providedUser || !constantTimeEquals(providedUser, String(grant.temp_username || ''))) {
      return reply.status(401).send({ error: 'Invalid temporary vendor username or password.' });
    }

    if (
      !grant.password_hash ||
      !providedPass ||
      !(await verifyPasswordScryptAsync(providedPass, String(grant.password_hash)))
    ) {
      return reply.status(401).send({ error: 'Invalid temporary vendor username or password.' });
    }

    const guestToken = issueGuestPortalToken(id, grant.expires_at);
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Guest Vendor Authenticated', ?)
    `).run(`aud-gga-${crypto.randomUUID()}`, grant.temp_username, `Vendor '${grant.vendor_name}' signed into portal ${id}`);

    return {
      success: true,
      guestToken,
      expiresAt: grant.expires_at
    };
  });

  server.get('/api/guest-portal/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const authz = authorizeGuestGrant(request, reply, id, { requiredPermissions: ['devices:read'] });
    if (!authz.ok || !authz.grant || !authz.deviceIds) return;
    const { grant, deviceIds } = authz;

    const placeholders = deviceIds.map(() => '?').join(',');
    const rawDevices =
      deviceIds.length > 0
        ? (db.prepare(`SELECT * FROM devices WHERE id IN (${placeholders})`).all(...deviceIds) as any[])
        : [];

    const scopedDevices = rawDevices.map((d) => {
      const safe = sanitizeDeviceRowForResponse(d);
      if (!grant.can_view_hardware) {
        delete safe.cpu_model;
        delete safe.serial_number;
        delete safe.bios_version;
        delete safe.mac_address;
        delete safe.manufacturer;
        delete safe.model;
      }
      if (!grant.can_view_telemetry) {
        safe.cpu_usage = 0;
        safe.ram_used_gb = 0;
        safe.disk_free_gb = 0;
      }
      return safe;
    });

    return {
      grant: formatGuestGrantForAdmin(grant),
      devices: scopedDevices
    };
  });

  server.post('/api/guest-portal/:id/remote-consent/request', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      deviceId?: string;
      mode?: 'interactive' | 'screen' | 'ghost' | 'view_only';
      reason?: string;
    };
    const mode = body.mode === 'ghost' ? 'ghost' : 'screen';
    const requiredPerms = mode === 'ghost' ? ['remote:unattended'] : ['remote:connect'];
    const authz = authorizeGuestGrant(request, reply, id, { requiredPermissions: requiredPerms });
    if (!authz.ok || !authz.grant || !authz.deviceIds) return;

    const deviceId = String(body.deviceId || '').trim();
    if (!deviceId || !authz.deviceIds.includes(deviceId)) {
      return reply.status(403).send({ error: 'Device is outside this vendor grant scope.' });
    }
    if (mode === 'ghost' && !authz.grant.can_ghost_session) {
      return reply.status(403).send({ error: 'Ghost background sessions are disabled on this vendor pass.' });
    }
    if (mode !== 'ghost' && !authz.grant.can_remote_screen) {
      return reply.status(403).send({ error: 'Interactive remote screen access is disabled on this vendor pass.' });
    }
    const dev = db.prepare('SELECT id, hostname FROM devices WHERE id = ?').get(deviceId) as
      | { id: string; hostname: string }
      | undefined;
    if (!dev) {
      return reply.status(404).send({ error: 'Device not found.' });
    }

    const actor = authz.authMethod === 'guest_token' ? String(authz.grant.temp_username || '') : getActorUsername(request);
    const reason = String(body.reason || `Vendor remote support (${authz.grant.vendor_name || 'Guest'})`).slice(0, 240);
    const created = createRemoteConsentRequest({
      deviceId: dev.id,
      requestedBy: actor,
      mode,
      reason
    });
    return {
      success: true,
      ...created,
      liveDispatched: Boolean(created.deliveredViaWss)
    };
  });

  server.get('/api/guest-portal/:id/remote-consent/:requestId', async (request, reply) => {
    const { id, requestId } = request.params as { id: string; requestId: string };
    const authz = authorizeGuestGrant(request, reply, id, { requiredPermissions: ['remote:connect'] });
    if (!authz.ok || !authz.grant || !authz.deviceIds) return;

    const reqRow = db
      .prepare('SELECT id, device_id, requested_by FROM remote_consent_requests WHERE id = ?')
      .get(requestId) as { id: string; device_id: string; requested_by: string } | undefined;
    if (!reqRow) {
      return reply.status(404).send({ error: 'Consent request not found.' });
    }
    const expectedActor =
      authz.authMethod === 'guest_token' ? String(authz.grant.temp_username || '') : getActorUsername(request);
    if (
      !authz.deviceIds.includes(reqRow.device_id) ||
      (reqRow.requested_by !== String(authz.grant.temp_username || '') && reqRow.requested_by !== expectedActor)
    ) {
      return reply.status(403).send({ error: 'Consent request does not belong to this vendor session.' });
    }

    const status = getRemoteConsentRequestStatus(reqRow.device_id, requestId);
    if (!status) {
      return reply.status(404).send({ error: 'Consent request not found.' });
    }
    return {
      success: true,
      ...status,
      remainingSeconds: status.remainingSec
    };
  });

  server.get('/api/guest-portal/:id/ws-ticket', async (request, reply) => {
    const { id } = request.params as { id: string };
    const authz = authorizeGuestGrant(request, reply, id);
    if (!authz.ok || !authz.grant) return;
    if (authz.authMethod === 'admin_session') {
      const user = request.auth?.user;
      if (!hasUserPermission(user, 'remote:connect') && !hasUserPermission(user, 'remote:unattended')) {
        return reply.status(403).send({
          error: "Forbidden: missing required permission 'remote:connect' or 'remote:unattended'.",
          requiredPermission: 'remote:connect'
        });
      }
    }
    const ticket = issueEphemeralWsTicket({ grantId: id });
    return { success: true, ticket, expiresInSeconds: 45 };
  });

  server.get('/api/guest-portal/:id/custom-fields/:deviceId', async (request, reply) => {
    const { id, deviceId } = request.params as { id: string; deviceId: string };
    const authz = authorizeGuestGrant(request, reply, id, { requiredPermissions: ['devices:read'] });
    if (!authz.ok || !authz.grant || !authz.deviceIds) return;
    if (!authz.grant.can_view_custom_fields || !authz.deviceIds.includes(deviceId)) {
      return reply.status(403).send({ error: 'Custom field visibility is not permitted on this vendor pass.' });
    }
    const dev = db.prepare('SELECT tenant_id FROM devices WHERE id = ?').get(deviceId) as
      | { tenant_id?: string }
      | undefined;
    if (!dev) return reply.status(404).send({ error: 'Device not found.' });
    return db
      .prepare(`
        SELECT d.id as field_id, d.key, d.label, d.category, COALESCE(v.value, '') as value
        FROM custom_field_definitions d
        LEFT JOIN custom_field_values v ON d.id = v.field_id AND v.entity_id = ?
        WHERE (d.scope = 'device' OR d.scope = 'all')
          AND d.field_type != 'secret'
          AND (d.tenant_id IS NULL OR d.tenant_id = ?)
        ORDER BY d.category ASC, d.label ASC
      `)
      .all(deviceId, dev.tenant_id || '');
  });

  server.post('/api/guest-portal/:id/remote-session', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      deviceId?: string;
      mode?: 'interactive' | 'view_only' | 'ghost';
      consentRequestId?: string;
    };
    const mode = body.mode === 'ghost' ? 'ghost' : body.mode === 'view_only' ? 'view_only' : 'interactive';
    const requiredPerms = mode === 'ghost' ? ['remote:unattended'] : ['remote:connect'];
    const authz = authorizeGuestGrant(request, reply, id, { requiredPermissions: requiredPerms });
    if (!authz.ok || !authz.grant || !authz.deviceIds) return;
    const deviceId = String(body.deviceId || '');

    if (!authz.deviceIds.includes(deviceId)) {
      return reply.status(403).send({ error: 'Device is outside this vendor grant scope.' });
    }
    if (mode === 'ghost' && !authz.grant.can_ghost_session) {
      return reply.status(403).send({ error: 'Ghost background sessions are disabled on this vendor pass.' });
    }
    if (mode !== 'ghost' && !authz.grant.can_remote_screen) {
      return reply.status(403).send({ error: 'Interactive remote screen access is disabled on this vendor pass.' });
    }

    const dev = db.prepare('SELECT id, hostname, os_type, mesh_node_id FROM devices WHERE id = ?').get(deviceId) as any;
    if (!dev) return reply.status(404).send({ error: 'Device not found.' });

    const actor = authz.authMethod === 'guest_token' ? authz.grant.temp_username : getActorUsername(request);
    const consentMode: 'screen' | 'ghost' = mode === 'ghost' ? 'ghost' : 'screen';
    const consentPolicy = resolveDeviceRemoteConsentPolicy(deviceId, consentMode);
    if (consentPolicy.required) {
      const consentCheck = verifyApprovedConsentForMediaStart(deviceId, consentMode, body.consentRequestId, actor);
      if (!consentCheck.allowed) {
        return reply.status(403).send({
          success: false,
          consentRequired: true,
          timeoutSec: consentPolicy.timeoutSec,
          timeoutAction: consentPolicy.timeoutAction,
          error: consentCheck.error || 'User consent is required before starting this remote session.'
        });
      }
    }

    if (agentSocketHub.isConnected(deviceId)) {
      const sessionId = `gsess-${crypto.randomUUID().slice(0, 8)}`;
      const mediaMode = mode === 'ghost' ? 'ghost' : mode === 'view_only' ? 'view_only' : 'interactive';
      mediaHub.createMediaSession({
        sessionId,
        deviceId,
        mode: mediaMode,
        technician: authz.grant.temp_username,
        ownerUserId: authz.authMethod === 'guest_token' ? null : request.auth?.user?.id || null,
        guestGrantId: authz.grant.id,
        recordingEnabled: true
      });
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Vendor Scoped Remote Session', ?)
      `).run(
        `aud-grem-${crypto.randomUUID()}`,
        actor,
        deviceId,
        `Vendor '${authz.grant.vendor_name}' launched ${mode} native WSS session on ${dev.hostname}`
      );
      return {
        success: true,
        sessionId,
        deviceId,
        hostname: dev.hostname,
        osType: dev.os_type,
        mode,
        transport: 'native_wss',
        nativeWssConnected: true,
        mediaWsPath: `/ws/media/${sessionId}`,
        meshRelayUrl: null,
        shareLinkSource: 'vitrine_native_wss',
        isGuestPortal: true
      };
    }

    const liveSession = await meshBridge.createLiveDeviceSessionUrl({
      deviceId,
      mode: mode === 'ghost' ? 'terminal' : 'desktop',
      viewOnly: mode === 'view_only',
      guestName: `${authz.grant.vendor_name} (${authz.grant.temp_username})`,
      durationMinutes: 60
    });

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Vendor Scoped Remote Session', ?)
    `).run(
      `aud-grem-${crypto.randomUUID()}`,
      actor,
      deviceId,
      `Vendor '${authz.grant.vendor_name}' launched ${mode} session on ${dev.hostname}`
    );

    return {
      success: true,
      sessionId: `gsess-${crypto.randomUUID().slice(0, 8)}`,
      deviceId,
      hostname: dev.hostname,
      osType: dev.os_type,
      mode,
      meshRelayUrl: liveSession.url,
      shareLinkSource: liveSession.live ? 'meshcentral_share_link' : 'unavailable',
      isGuestPortal: true
    };
  });

  server.get('/api/guest-portal/:id/scripts', async (request, reply) => {
    const { id } = request.params as { id: string };
    const authz = authorizeGuestGrant(request, reply, id, { requiredPermissions: ['scripts:run'] });
    if (!authz.ok || !authz.grant || !authz.deviceIds) return;
    if (!authz.grant.can_run_scripts) {
      return reply.status(403).send({ error: 'Script execution is disabled on this vendor pass.' });
    }
    const grantTenants = new Set<string>();
    if (authz.deviceIds.length > 0) {
      const placeholders = authz.deviceIds.map(() => '?').join(',');
      const devs = db
        .prepare(`SELECT DISTINCT tenant_id FROM devices WHERE id IN (${placeholders})`)
        .all(...authz.deviceIds) as Array<{ tenant_id?: string }>;
      for (const d of devs) {
        if (d.tenant_id) grantTenants.add(d.tenant_id);
      }
    }
    const rows = db
      .prepare(
        "SELECT id, name, description, language, category, tenant_id FROM scripts WHERE COALESCE(enabled, 1) = 1 AND COALESCE(required_role, 'technician') NOT IN ('admin', 'super_admin', 'msp_super_admin') ORDER BY name ASC"
      )
      .all() as any[];
    return rows
      .filter((s) => !s.tenant_id || s.tenant_id === 'all' || grantTenants.has(s.tenant_id))
      .map(({ tenant_id: _tid, ...rest }) => rest);
  });

  server.post('/api/guest-portal/:id/scripts/:scriptId/run', async (request, reply) => {
    const { id, scriptId } = request.params as { id: string; scriptId: string };
    const authz = authorizeGuestGrant(request, reply, id, { requiredPermissions: ['scripts:run'] });
    if (!authz.ok || !authz.grant || !authz.deviceIds) return;
    if (!authz.grant.can_run_scripts) {
      return reply.status(403).send({ error: 'Script execution is disabled on this vendor pass.' });
    }
    const body = (request.body || {}) as { deviceId?: string };
    const deviceId = String(body.deviceId || '');
    if (!authz.deviceIds.includes(deviceId)) {
      return reply.status(403).send({ error: 'Device is outside this vendor grant scope.' });
    }
    const targetDev = db.prepare('SELECT id, tenant_id, os_type FROM devices WHERE id = ?').get(deviceId) as
      | { id: string; tenant_id: string; os_type?: string }
      | undefined;
    if (!targetDev) return reply.status(404).send({ error: 'Device not found.' });

    const script = db.prepare('SELECT * FROM scripts WHERE id = ?').get(scriptId) as any;
    if (
      !script ||
      !script.enabled ||
      ['admin', 'super_admin', 'msp_super_admin'].includes(String(script.required_role || '')) ||
      (script.tenant_id && script.tenant_id !== 'all' && script.tenant_id !== targetDev.tenant_id)
    ) {
      return reply.status(403).send({ error: 'Script is restricted or does not exist.' });
    }
    const scriptApprovalMode = String(script.approval_mode || 'inherit').trim().toLowerCase();
    const defaultScriptRule = db
      .prepare("SELECT enabled, approval_mode FROM approval_rules WHERE action_key = 'script_run_default'")
      .get() as { enabled?: number; approval_mode?: string } | undefined;
    const requiresApproval =
      (scriptApprovalMode !== 'none' && scriptApprovalMode !== 'inherit') ||
      (scriptApprovalMode === 'inherit' && Boolean(defaultScriptRule?.enabled) && String(defaultScriptRule?.approval_mode || 'none') !== 'none');
    if (requiresApproval) {
      return reply.status(403).send({ error: 'Script requires Dual-Control approval and cannot be executed from the Guest Vendor Portal.' });
    }

    let guestCmd = String(script.code || '');
    let guestShell: 'powershell' | 'bash' | 'batch' =
      script.language === 'bash' ? 'bash' : script.language === 'batch' || script.language === 'cmd' ? 'batch' : targetDev.os_type === 'windows' ? 'powershell' : 'bash';
    if (script.language === 'python') {
      const b64Py = Buffer.from(guestCmd, 'utf8').toString('base64');
      if (targetDev.os_type === 'windows') {
        guestShell = 'powershell';
        guestCmd = `$pyCode = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${b64Py}')); if (Get-Command py -ErrorAction SilentlyContinue) { $pyCode | py -3 - } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { $pyCode | python3 - } else { $pyCode | python - }`;
      } else {
        guestShell = 'bash';
        guestCmd = `if command -v python3 >/dev/null 2>&1; then printf '%s' '${b64Py}' | (base64 -d 2>/dev/null || base64 -D) | python3 -; else printf '%s' '${b64Py}' | (base64 -d 2>/dev/null || base64 -D) | python -; fi`;
      }
    }

    const execRes = await meshBridge.executeCommandOnNode(deviceId, guestCmd, {
      runAs: 'user',
      shell: guestShell,
      timeoutMs: 12_000
    });
    const dispatched = execRes.live;
    const actor = authz.authMethod === 'guest_token' ? authz.grant.temp_username : getActorUsername(request);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Vendor Script Executed', ?)
    `).run(
      `aud-gscr-${crypto.randomUUID()}`,
      actor,
      deviceId,
      `Vendor '${authz.grant.vendor_name}' executed '${script.name}'`
    );

    if (execRes.live && execRes.exitCode !== 0) {
      return reply.status(502).send({
        success: false,
        dispatched,
        exitCode: execRes.exitCode,
        output: execRes.output,
        error: `Script exited with code ${execRes.exitCode}.`
      });
    }

    return {
      success: true,
      dispatched,
      exitCode: execRes.live ? execRes.exitCode : 0,
      output: execRes.output
    };
  });

  // ============================================================================
  // Agent Installers, Token-Authenticated Deploy/Download, QuickSupport & Elevation
  // ============================================================================
  const parseValidatedMaxUses = (raw: unknown): { ok: true; value: number } | { ok: false } => {
    if (raw === undefined || raw === null || String(raw).trim() === '') {
      return { ok: true, value: 1 };
    }
    if (typeof raw === 'number') {
      if (!Number.isInteger(raw) || raw < 0 || raw > 1_000_000) return { ok: false };
      return { ok: true, value: raw };
    }
    const str = String(raw).trim();
    if (!/^\d+$/.test(str)) return { ok: false };
    const parsed = Number.parseInt(str, 10);
    if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 1_000_000) return { ok: false };
    return { ok: true, value: parsed };
  };

  const resolveValidInstallerToken = (rawToken: string | undefined) => {
    const token = String(rawToken || '').trim();
    if (!token || token.includes('•')) return null;

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const auditToken = db
      .prepare('SELECT * FROM installer_audit_log WHERE token_hash = ? OR (token_hash IS NULL AND token_id = ?) LIMIT 1')
      .get(tokenHash, token) as any;
    if (auditToken) {
      if (auditToken.expires_at && new Date(auditToken.expires_at).getTime() <= Date.now()) {
        return null;
      }
      const maxUses = Number(auditToken.max_uses ?? 0);
      const useCount = Number(auditToken.use_count ?? 0);
      if (maxUses > 0 && useCount >= maxUses) {
        return null;
      }
      return {
        mode: 'permanent' as const,
        isQuickSupportSession: false,
        tenantId: auditToken.tenant_id,
        siteId: auditToken.site_id || undefined,
        deviceRole: auditToken.device_role || undefined,
        os: (auditToken.platform === 'linux' || auditToken.platform === 'darwin'
          ? auditToken.platform
          : 'windows') as 'windows' | 'linux' | 'darwin',
        tokenId: token
      };
    }

    const qsSession = db
      .prepare('SELECT * FROM quicksupport_sessions WHERE session_code = ? OR id = ? LIMIT 1')
      .get(token, token) as any;
    if (qsSession) {
      if (qsSession.expires_at && new Date(qsSession.expires_at).getTime() <= Date.now()) {
        return null;
      }
      const qsPlat = String(qsSession.platform || '').toLowerCase();
      return {
        mode: 'quicksupport' as const,
        isQuickSupportSession: true,
        tenantId: qsSession.tenant_id || ensureQuickSupportSandboxTenant(),
        siteId: undefined,
        deviceRole: undefined,
        os: (qsPlat === 'linux' ? 'linux' : qsPlat === 'darwin' || qsPlat === 'macos' ? 'darwin' : 'windows') as
          | 'windows'
          | 'linux'
          | 'darwin',
        sessionCode: qsSession.session_code,
        meshServerId: qsSession.mesh_server_id || 'ms2-primary'
      };
    }

    return null;
  };

  server.get('/api/agent/installer', async (request, reply) => {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !hasUserPermission(user, 'devices:manage')) {
      return reply.status(403).send({
        error: "Forbidden: missing technician privileges or 'devices:manage' permission to download agent installers."
      });
    }
    if (
      ['super_admin', 'msp_super_admin', 'admin'].includes(String(settings.installer_download_role || '').toLowerCase()) &&
      (!isSuperAdminRole(user?.role) || request.auth?.isApiKey || user?.is_api_key)
    ) {
      return reply.status(403).send({
        error: 'Super Admin human session is required to download permanent agent installers.'
      });
    }

    const query = (request.query || {}) as {
      os?: string;
      mode?: string;
      tenant_id?: string;
      site_id?: string;
      role?: string;
      ticket?: string;
      max_uses?: string;
    };
    const requestedQueryMode = String(query.mode || '').trim().toLowerCase();
    const installerMode: 'permanent' | 'companion_only' =
      requestedQueryMode === 'companion' || requestedQueryMode === 'companion_only' ? 'companion_only' : 'permanent';
    if (settings.installer_require_ticket && !query.ticket?.trim()) {
      return reply.status(400).send({ error: 'A valid PSA ticket reference is required to generate an installer.' });
    }

    const maxUsesParsed = parseValidatedMaxUses(query.max_uses);
    if (!maxUsesParsed.ok) {
      return reply.status(400).send({ error: 'max_uses must be a valid non-negative integer.' });
    }

    const osParam: 'windows' | 'linux' | 'darwin' =
      query.os === 'linux' ? 'linux' : query.os === 'darwin' || query.os === 'macos' ? 'darwin' : 'windows';
    const allowedTenants = getAllowedTenantIds(user);
    const fallbackTenant =
      allowedTenants && allowedTenants.length > 0
        ? allowedTenants[0]
        : ensureDefaultClientTenant();
    const tenantId = query.tenant_id || fallbackTenant;
    if (!canUserAccessTenant(user, tenantId)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const tokenId = `tok-${crypto.randomBytes(16).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(tokenId).digest('hex');
    const tokenPrefix = tokenId.slice(0, 10);
    const redactedTokenId = `${tokenPrefix}••••${tokenId.slice(-4)}`;
    const expiresAt = new Date(Date.now() + 24 * 3600_000).toISOString();
    const maxUses = maxUsesParsed.value;

    db.prepare(`
      INSERT INTO installer_audit_log (
        id, token_id, token_prefix, token_hash, tenant_id, site_id, device_role,
        technician, ticket_number, platform, expires_at, max_uses, use_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    `).run(
      `ia-${crypto.randomUUID().slice(0, 8)}`,
      redactedTokenId,
      tokenPrefix,
      tokenHash,
      tenantId,
      query.site_id || null,
      query.role || 'Auto',
      getActorUsername(request),
      query.ticket || null,
      osParam,
      expiresAt,
      maxUses
    );

    const pkg = await installerGenerator.generateInstaller({
      os: osParam,
      tenantId,
      siteId: query.site_id || undefined,
      deviceRole: query.role || 'Auto',
      tokenId,
      mode: installerMode,
      vitrineServerUrl: resolvePublicBaseUrl(request, settings)
    });

    reply.header('Content-Type', pkg.contentType);
    reply.header('Content-Disposition', buildSafeContentDisposition(pkg.filename));
    reply.header('X-Content-Type-Options', 'nosniff');
    if (osParam === 'windows') {
      reply.header('X-Vitrine-Code-Signed', pkg.signingPipeline?.signed ? 'true' : 'false');
    }
    // Binary/script attachment (not rendered HTML); filename is strictly sanitized by buildSafeContentDisposition.
    // nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write
    return reply.send(pkg.content);
  });

  server.post('/api/installers/generate', async (request, reply) => {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !hasUserPermission(user, 'devices:manage')) {
      return reply.status(403).send({
        error: "Forbidden: missing technician privileges or 'devices:manage' permission to generate deployment tokens."
      });
    }
    if (
      ['super_admin', 'msp_super_admin', 'admin'].includes(String(settings.installer_download_role || '').toLowerCase()) &&
      (!isSuperAdminRole(user?.role) || request.auth?.isApiKey || user?.is_api_key)
    ) {
      return reply.status(403).send({
        error: 'Super Admin human session is required to generate deployment tokens.'
      });
    }

    const body = (request.body || {}) as {
      tenant_id?: string;
      site_id?: string;
      device_role?: string;
      platform?: string;
      os?: string;
      mode?: 'permanent' | 'quicksupport' | 'companion_only';
      format?: 'deb' | 'rpm' | 'pkg' | 'sh';
      variant?: 'desktop' | 'headless';
      arch?: 'amd64' | 'arm64';
      ticket_number?: string;
      mesh_server_id?: string;
      max_uses?: number | string;
    };
    const requestedMode: 'permanent' | 'quicksupport' | 'companion_only' =
      body.mode === 'quicksupport' ? 'quicksupport' : body.mode === 'companion_only' ? 'companion_only' : 'permanent';

    if (requestedMode === 'permanent' && settings.installer_require_ticket && !body.ticket_number?.trim()) {
      return reply.status(400).send({ error: 'A PSA ticket number is required by organization security policy.' });
    }

    const maxUsesParsed = parseValidatedMaxUses(body.max_uses);
    if (!maxUsesParsed.ok) {
      return reply.status(400).send({ error: 'max_uses must be a valid non-negative integer.' });
    }

    const rawOs = body.platform || body.os || 'windows';
    const osParam: 'windows' | 'linux' | 'darwin' =
      rawOs === 'linux' ? 'linux' : rawOs === 'darwin' || rawOs === 'macos' ? 'darwin' : 'windows';
    const allowedTenants = getAllowedTenantIds(user);
    const firstTenant =
      allowedTenants && allowedTenants.length > 0
        ? allowedTenants[0]
        : ensureDefaultClientTenant();
    const tenantId =
      requestedMode === 'quicksupport'
        ? body.tenant_id || ensureQuickSupportSandboxTenant()
        : body.tenant_id || firstTenant;
    if (body.tenant_id && !canUserAccessTenant(user, body.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    if (requestedMode !== 'quicksupport' && tenantId && !canUserAccessTenant(user, tenantId)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    if (requestedMode === 'quicksupport') {
      if (settings.quicksupport_enabled === 0) {
        return reply.status(403).send({
          error: 'Public QuickSupport portal is currently disabled by administrator policy.'
        });
      }
      const sessionCode = `${crypto.randomInt(100, 1000)}-${crypto.randomInt(100, 1000)}-${crypto.randomInt(100, 1000)}`;
      const qsId = `qs-${crypto.randomUUID().slice(0, 8)}`;
      const qsExpiresAt = new Date(Date.now() + 2 * 3600_000).toISOString();
      const pipeline = await installerGenerator.runSigningPipeline({
        os: osParam,
        tenantId,
        mode: 'quicksupport',
        sessionCode,
        meshServerId: body.mesh_server_id
      });
      db.prepare(`
        INSERT INTO quicksupport_sessions (
          id, session_code, client_name, tenant_id, status, privilege_level,
          platform, code_signed, mesh_server_id, expires_at
        ) VALUES (?, ?, ?, ?, 'waiting', 'standard_user', ?, ?, ?, ?)
      `).run(
        qsId,
        sessionCode,
        `QuickSupport (${getActorUsername(request)})`,
        tenantId,
        osParam,
        pipeline.allSigned ? 1 : 0,
        body.mesh_server_id || null,
        qsExpiresAt
      );
      const baseUrl = resolvePublicBaseUrl(request, settings);
      const qsModePin = resolveActiveTlsPinFromSettings(settings);
      return {
        success: true,
        mode: 'quicksupport',
        token: sessionCode,
        sessionCode,
        expiresAt: qsExpiresAt,
        downloadUrl: `/api/agent/download?token=${encodeURIComponent(sessionCode)}&os=${osParam}`,
        deployUrl: `${baseUrl}/api/agent/deploy?token=${encodeURIComponent(sessionCode)}&os=${osParam}`,
        tlsPinnedPubKey: qsModePin.pinnedPubKey,
        tlsAllowSelfSigned: qsModePin.allowSelfSigned,
        signingPipeline: pipeline
      };
    }

    const tokenId = `tok-${crypto.randomBytes(16).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(tokenId).digest('hex');
    const tokenPrefix = tokenId.slice(0, 10);
    const redactedTokenId = `${tokenPrefix}••••${tokenId.slice(-4)}`;
    const expiresAt = new Date(Date.now() + 24 * 3600_000).toISOString();
    const maxUses = maxUsesParsed.value;

    db.prepare(`
      INSERT INTO installer_audit_log (
        id, token_id, token_prefix, token_hash, tenant_id, site_id, device_role,
        technician, ticket_number, platform, expires_at, max_uses, use_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    `).run(
      `ia-${crypto.randomUUID().slice(0, 8)}`,
      redactedTokenId,
      tokenPrefix,
      tokenHash,
      tenantId || firstTenant,
      body.site_id || null,
      body.device_role || 'Auto',
      getActorUsername(request),
      body.ticket_number || null,
      osParam,
      expiresAt,
      maxUses
    );

    const pipeline = await installerGenerator.runSigningPipeline({
      os: osParam,
      tenantId: tenantId || firstTenant,
      siteId: body.site_id || undefined,
      deviceRole: body.device_role || 'Auto',
      tokenId,
      mode: requestedMode,
      meshServerId: body.mesh_server_id
    });

    const baseUrl = resolvePublicBaseUrl(request, settings);
    const linuxFormat =
      osParam === 'linux' && requestedMode === 'permanent' && (body.format === 'deb' || body.format === 'rpm' || body.format === 'sh')
        ? body.format
        : undefined;
    const macFormat =
      osParam === 'darwin' && requestedMode === 'permanent' && (body.format === 'pkg' || body.format === 'sh')
        ? body.format
        : undefined;
    const linuxVariant =
      osParam === 'linux' && requestedMode === 'permanent' && (body.variant === 'headless' || body.variant === 'desktop')
        ? body.variant
        : undefined;
    const pkgArch = body.arch === 'arm64' ? 'arm64' : 'amd64';

    const dlParams = new URLSearchParams({ token: tokenId, os: osParam });
    if (requestedMode === 'companion_only') dlParams.set('mode', 'companion');
    if (linuxFormat) dlParams.set('format', linuxFormat);
    if (macFormat) dlParams.set('format', macFormat);
    if (linuxVariant) dlParams.set('variant', linuxVariant);
    if (osParam === 'linux') dlParams.set('arch', pkgArch);

    const deployParams = new URLSearchParams({ token: tokenId, os: osParam });
    if (requestedMode === 'companion_only') deployParams.set('mode', 'companion');
    if (osParam === 'linux') deployParams.set('format', 'sh');
    if (linuxVariant) deployParams.set('variant', linuxVariant);

    const tlsPin = resolveActiveTlsPinFromSettings(settings);
    return {
      success: true,
      token: tokenId,
      mode: requestedMode,
      packageFormat: macFormat || linuxFormat || (osParam === 'windows' ? 'exe' : 'sh'),
      packageVariant: linuxVariant,
      packageArch: pkgArch,
      expiresAt,
      downloadUrl: `/api/agent/download?${dlParams.toString()}`,
      deployUrl: `${baseUrl}/api/agent/deploy?${deployParams.toString()}`,
      tlsPinnedPubKey: tlsPin.pinnedPubKey,
      tlsAllowSelfSigned: tlsPin.allowSelfSigned,
      signingPipeline: pipeline
    };
  });

  server.get('/api/installers/audit', async (request, reply) => {
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !hasUserPermission(user, 'devices:manage')) {
      return reply.status(403).send({
        error: "Forbidden: 'devices:manage' technician privileges are required to inspect installer deployment tokens."
      });
    }
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }
    const rows = (allowedTenants === null
      ? db
          .prepare(`
            SELECT i.*, t.name as tenant_name
            FROM installer_audit_log i
            LEFT JOIN tenants t ON i.tenant_id = t.id
            ORDER BY i.downloaded_at DESC
            LIMIT 100
          `)
          .all()
      : db
          .prepare(`
            SELECT i.*, t.name as tenant_name
            FROM installer_audit_log i
            LEFT JOIN tenants t ON i.tenant_id = t.id
            WHERE i.tenant_id IN (${allowedTenants.map(() => '?').join(',')})
            ORDER BY i.downloaded_at DESC
            LIMIT 100
          `)
          .all(...allowedTenants)) as any[];
    return rows.map((r) => {
      const copy = { ...r };
      const rawTok = String(copy.token_id || '');
      if (!rawTok.includes('••••')) {
        const prefix = copy.token_prefix || rawTok.slice(0, 10) || 'tok-';
        const suffix = rawTok.length > 10 ? rawTok.slice(-4) : '';
        copy.token_id = suffix ? `${prefix}••••${suffix}` : `${prefix}••••`;
      }
      delete copy.token_hash;
      return copy;
    });
  });

  const serveTokenAuthenticatedInstaller = async (request: FastifyRequest, reply: FastifyReply) => {
    const rate = checkRateLimit(`agent-dl:${request.ip}`, 30, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        error: `Too many installer download requests. Try again in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }
    const query = (request.query || {}) as {
      token?: string;
      os?: string;
      mode?: string;
      deviceId?: string;
      format?: string;
      variant?: string;
      arch?: string;
    };
    const rawToken = String(query.token || request.headers['x-vitrine-enrollment-token'] || '').trim();
    const resolved = resolveValidInstallerToken(rawToken);
    if (!resolved) {
      return reply.status(401).send({
        error: 'Valid, non-expired deployment or QuickSupport token is required.'
      });
    }

    const rawQueryOs = String(query.os || '').trim().toLowerCase();
    const osParam: 'windows' | 'linux' | 'darwin' =
      rawQueryOs === 'windows' || rawQueryOs === 'win'
        ? 'windows'
        : rawQueryOs === 'linux'
          ? 'linux'
          : rawQueryOs === 'darwin' || rawQueryOs === 'macos'
            ? 'darwin'
            : resolved.os;
    if (
      resolved.isQuickSupportSession &&
      'sessionCode' in resolved &&
      resolved.sessionCode &&
      (rawQueryOs === 'windows' || rawQueryOs === 'win' || rawQueryOs === 'linux' || rawQueryOs === 'darwin' || rawQueryOs === 'macos')
    ) {
      const dbPlat = osParam === 'darwin' ? 'macos' : osParam;
      try {
        db.prepare("UPDATE quicksupport_sessions SET platform = ? WHERE session_code = ? AND status = 'waiting'").run(
          dbPlat,
          resolved.sessionCode
        );
      } catch {}
    }

    const requestedMode = String(query.mode || '').trim().toLowerCase();
    const effectiveMode: 'permanent' | 'quicksupport' | 'companion_only' =
      resolved.isQuickSupportSession
        ? 'quicksupport'
        : resolved.mode === 'permanent' && (requestedMode === 'companion' || requestedMode === 'companion_only')
          ? 'companion_only'
          : resolved.mode;

    const targetDeviceId =
      !resolved.isQuickSupportSession && effectiveMode === 'companion_only' && query.deviceId
        ? String(query.deviceId).replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 80) || undefined
        : undefined;

    const dlSettings = (db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() || {}) as { custom_domain?: string };
    const vitrineServerUrl = resolvePublicBaseUrl(request, dlSettings);

    const isDeployRoute = (request.raw.url || '').split('?')[0].endsWith('/deploy');
    const rawFormat = String(query.format || '').trim().toLowerCase();
    const linuxFormat: 'deb' | 'rpm' | 'sh' = isDeployRoute
      ? 'sh'
      : !resolved.isQuickSupportSession && (rawFormat === 'deb' || rawFormat === 'rpm')
        ? rawFormat
        : 'sh';
    const macFormat: 'pkg' | 'sh' = isDeployRoute
      ? 'sh'
      : !resolved.isQuickSupportSession && rawFormat === 'pkg'
        ? 'pkg'
        : 'sh';
    const linuxVariant: 'desktop' | 'headless' =
      String(query.variant || '').trim().toLowerCase() === 'headless' ? 'headless' : 'desktop';
    const pkgArch: 'amd64' | 'arm64' =
      String(query.arch || '').trim().toLowerCase() === 'arm64' ? 'arm64' : 'amd64';

    const pkg = await installerGenerator.generateInstaller({
      os: osParam,
      tenantId: resolved.tenantId,
      siteId: resolved.isQuickSupportSession ? undefined : resolved.siteId,
      deviceRole: resolved.isQuickSupportSession ? undefined : resolved.deviceRole,
      tokenId: 'tokenId' in resolved ? resolved.tokenId : undefined,
      mode: effectiveMode,
      sessionCode: 'sessionCode' in resolved ? resolved.sessionCode : undefined,
      meshServerId: 'meshServerId' in resolved ? resolved.meshServerId : undefined,
      targetDeviceId,
      vitrineServerUrl,
      linuxFormat,
      macFormat,
      linuxVariant,
      arch: pkgArch
    });

    reply.header('Content-Type', pkg.contentType);
    reply.header('Content-Disposition', buildSafeContentDisposition(pkg.filename));
    reply.header('X-Content-Type-Options', 'nosniff');
    if (osParam === 'windows') {
      reply.header('X-Vitrine-Code-Signed', pkg.signingPipeline?.signed ? 'true' : 'false');
    }
    // Binary/script attachment (not rendered HTML); filename is strictly sanitized by buildSafeContentDisposition.
    // nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write
    return reply.send(pkg.content);
  };

  server.get('/api/agent/deploy', serveTokenAuthenticatedInstaller);
  server.get('/api/agent/download', serveTokenAuthenticatedInstaller);

  server.get('/api/agent/mesh-binary', async (request, reply) => {
    const rate = checkRateLimit(`mesh-bin:${request.ip}`, 20, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        error: `Too many MeshAgent binary download requests. Try again in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }

    const query = (request.query || {}) as { arch?: string; token?: string };
    const rawToken = String(query.token || request.headers['x-vitrine-enrollment-token'] || '').trim();
    const verifiedUser = getVerifiedNonMfaUser(request);
    const isTechAuth = Boolean(
      verifiedUser &&
        !request.auth?.isApiKey &&
        isTechnicianOrAbove(verifiedUser.role) &&
        hasUserPermission(verifiedUser, 'devices:manage')
    );

    const resolvedToken = rawToken ? resolveValidInstallerToken(rawToken) : null;
    if (!isTechAuth && resolvedToken?.isQuickSupportSession) {
      return reply.status(403).send({
        error: 'QuickSupport tokens are not permitted to download MeshAgent payloads.'
      });
    }
    const tokenAuthorized = Boolean(resolvedToken && !resolvedToken.isQuickSupportSession);

    if (!tokenAuthorized && !isTechAuth) {
      return reply.status(401).send({
        error: 'Valid, non-expired deployment token or authenticated technician session is required.'
      });
    }

    const rawArch = String(query.arch || 'x64').trim().toLowerCase();
    const arch: 'x64' | 'arm64' | 'x86' =
      rawArch === 'arm64' || rawArch === 'aarch64'
        ? 'arm64'
        : rawArch === 'x86' || rawArch === 'ia32' || rawArch === '32'
          ? 'x86'
          : 'x64';

    const settings = (db.prepare('SELECT meshcentral_allow_self_signed FROM settings WHERE id = 1').get() || {}) as {
      meshcentral_allow_self_signed?: number;
    };

    try {
      const built = await installerGenerator.getOrBuildSignedMeshBinary(
        arch,
        Boolean(settings.meshcentral_allow_self_signed)
      );
      reply.header('Content-Type', 'application/octet-stream');
      reply.header('Content-Disposition', buildSafeContentDisposition(built.filename));
      reply.header('X-Content-SHA256', built.sha256);
      reply.header('X-Vitrine-Code-Signed', built.signed ? 'true' : 'false');
      return reply.send(built.buffer);
    } catch (err: any) {
      return reply.status(502).send({
        error: err?.message || 'Failed to build or fetch MeshCentral agent binary.'
      });
    }
  });

  server.get('/api/agent/binary', async (request, reply) => {
    const rate = checkRateLimit(`agent-bin:${request.ip}`, 40, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        error: `Too many agent component download requests. Try again in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }

    const query = (request.query || {}) as {
      component?: string;
      arch?: string;
      token?: string;
      deviceId?: string;
      tenant_id?: string;
      site_id?: string;
      role?: string;
      mode?: string;
    };
    const rawToken = String(query.token || request.headers['x-vitrine-enrollment-token'] || '').trim();
    const verifiedUser = getVerifiedNonMfaUser(request);
    const isTechAuth = Boolean(
      verifiedUser &&
        !request.auth?.isApiKey &&
        isTechnicianOrAbove(verifiedUser.role) &&
        hasUserPermission(verifiedUser, 'devices:manage')
    );
    const resolvedToken = rawToken ? resolveValidInstallerToken(rawToken) : null;
    const tokenAuthorized = Boolean(resolvedToken);

    if (!tokenAuthorized && !isTechAuth) {
      return reply.status(401).send({
        error: 'Valid, non-expired deployment token or authenticated technician session is required.'
      });
    }

    const rawComp = String(query.component || '').trim().toLowerCase();
    const resolvedComponent = rawComp || 'companion';
    // A QuickSupport session code may download the QuickSupport package for its OS plus
    // the corresponding POSIX/macOS native runtime binaries when matched to that OS.
    if (!isTechAuth && resolvedToken?.isQuickSupportSession) {
      const qsExplicitOs = String((query as any).os || '').trim().toLowerCase();
      if (
        resolvedComponent === 'quicksupport' &&
        'sessionCode' in resolvedToken &&
        resolvedToken.sessionCode &&
        (qsExplicitOs === 'linux' || qsExplicitOs === 'darwin' || qsExplicitOs === 'macos' || qsExplicitOs === 'windows' || qsExplicitOs === 'win')
      ) {
        const nextDbPlat =
          qsExplicitOs === 'linux' ? 'linux' : qsExplicitOs === 'darwin' || qsExplicitOs === 'macos' ? 'macos' : 'windows';
        try {
          db.prepare("UPDATE quicksupport_sessions SET platform = ? WHERE session_code = ? AND status = 'waiting'").run(
            nextDbPlat,
            resolvedToken.sessionCode
          );
          resolvedToken.os = nextDbPlat === 'linux' ? 'linux' : nextDbPlat === 'macos' ? 'darwin' : 'windows';
        } catch {}
      }
      const allowedForQsOs =
        resolvedComponent === 'quicksupport' ||
        (resolvedToken.os === 'linux' && resolvedComponent === 'posix-desktop') ||
        (resolvedToken.os === 'darwin' && (resolvedComponent === 'macos' || resolvedComponent === 'macos-helper'));
      if (!allowedForQsOs) {
        return reply.status(403).send({
          error: 'QuickSupport session codes may only download the QuickSupport program.'
        });
      }
    }

    if (resolvedComponent === 'quicksupport') {
      const dlSettings = (db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() || {}) as { custom_domain?: string };
      const qsSessionPlatform =
        resolvedToken && 'sessionCode' in resolvedToken && resolvedToken.sessionCode
          ? ((db.prepare('SELECT platform FROM quicksupport_sessions WHERE session_code = ?').get(resolvedToken.sessionCode) as
              | { platform?: string }
              | undefined)?.platform || '')
          : '';
      const qsOsRaw = String((query as any).os || qsSessionPlatform || 'windows').toLowerCase();
      const qsOs: 'windows' | 'linux' | 'macos' =
        qsOsRaw === 'linux' ? 'linux' : qsOsRaw === 'macos' || qsOsRaw === 'darwin' ? 'macos' : 'windows';
      const qsPkg = await installerGenerator.generateInstaller({
        os: qsOs,
        tenantId: resolvedToken?.tenantId || ensureQuickSupportSandboxTenant(),
        mode: 'quicksupport',
        sessionCode: resolvedToken && 'sessionCode' in resolvedToken ? resolvedToken.sessionCode : undefined,
        meshServerId: resolvedToken && 'meshServerId' in resolvedToken ? resolvedToken.meshServerId : undefined,
        vitrineServerUrl: resolvePublicBaseUrl(request, dlSettings)
      });
      reply.header('Content-Type', qsPkg.contentType);
      reply.header('Content-Disposition', buildSafeContentDisposition(qsPkg.filename));
      if (qsOs === 'windows') {
        reply.header('X-Vitrine-Code-Signed', qsPkg.signingPipeline?.signed ? 'true' : 'false');
      }
      return reply.send(qsPkg.content);
    }

    if (resolvedComponent === 'macos-helper') {
      const artifacts = await resolveCompiledMacosArtifacts().catch(() => ({ agentBuffer: null, helperBuffer: null }));
      if (!artifacts.helperBuffer) {
        return reply.status(404).send({ error: 'Compiled macOS VitrineHelper universal binary not available yet.' });
      }
      const sha256 = crypto.createHash('sha256').update(artifacts.helperBuffer).digest('hex');
      reply.header('Content-Type', 'application/octet-stream');
      reply.header('Content-Disposition', buildSafeContentDisposition('VitrineHelper'));
      reply.header('X-Content-SHA256', sha256);
      return reply.send(artifacts.helperBuffer);
    }
    if (resolvedComponent === 'posix-desktop' || resolvedComponent === 'posix-headless' || resolvedComponent === 'macos') {
      const target =
        resolvedComponent === 'macos' ? 'macos' : resolvedComponent === 'posix-headless' ? 'linux-headless' : 'linux-desktop';
      const reqArch =
        resolvedComponent === 'macos'
          ? 'universal'
          : String(query.arch || '').toLowerCase() === 'arm64' || String(query.arch || '').toLowerCase() === 'aarch64'
            ? 'arm64'
            : 'amd64';
      let binBuf = resolveCompiledPosixBinary(target, reqArch);
      if (!binBuf && resolvedComponent === 'macos') {
        binBuf = (await resolveCompiledMacosArtifacts().catch(() => ({ agentBuffer: null }))).agentBuffer;
      }
      if (!binBuf) {
        return reply.status(404).send({ error: `Compiled native binary for ${target}/${reqArch} not built.` });
      }
      const sha256 = crypto.createHash('sha256').update(binBuf).digest('hex');
      reply.header('Content-Type', 'application/octet-stream');
      reply.header('Content-Disposition', buildSafeContentDisposition(`vitrine-agent-${target}`));
      reply.header('X-Content-SHA256', sha256);
      return reply.send(binBuf);
    }

    if (resolvedComponent !== 'tray' && resolvedComponent !== 'companion') {
      return reply.status(400).send({ error: `Unsupported agent binary component '${resolvedComponent}'.` });
    }
    const component: 'companion' | 'tray' = resolvedComponent === 'tray' ? 'tray' : 'companion';

    try {
      // Pin branding/policy scope to verified token scope unless an authenticated technician with tenant access requests custom overrides
      let effectiveMode: 'permanent' | 'quicksupport' | 'companion_only' = 'permanent';
      let effectiveTenantId: string | null = null;
      let effectiveSiteId: string | null = null;
      let effectiveRole: string | null = null;
      let effectiveDeviceId: string | null = null;

      if (resolvedToken && !isTechAuth) {
        effectiveMode = resolvedToken.isQuickSupportSession ? 'quicksupport' : resolvedToken.mode;
        effectiveTenantId = resolvedToken.tenantId || null;
        effectiveSiteId = resolvedToken.isQuickSupportSession ? null : resolvedToken.siteId || null;
        effectiveRole = resolvedToken.isQuickSupportSession ? null : resolvedToken.deviceRole || null;
        effectiveDeviceId = null;
      } else {
        if (query.tenant_id && !canUserAccessTenant(request.auth?.user, query.tenant_id)) {
          return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
        }
        effectiveMode =
          resolvedToken?.mode ||
          (query.mode === 'quicksupport' ? 'quicksupport' : query.mode === 'companion_only' ? 'companion_only' : 'permanent');
        effectiveTenantId = query.tenant_id || resolvedToken?.tenantId || null;
        effectiveSiteId = query.site_id || resolvedToken?.siteId || null;
        effectiveRole = query.role || resolvedToken?.deviceRole || null;
        effectiveDeviceId = query.deviceId || null;
      }

      const effPolicy = resolvePolicyForInstallerScope({
        mode: effectiveMode,
        tenantId: effectiveTenantId,
        siteId: effectiveSiteId,
        deviceRole: effectiveRole,
        deviceId: effectiveDeviceId
      });
      const built = await installerGenerator.getOrBuildSignedWindowsComponent(component, {
        brandName: effPolicy.trayBrandName,
        iconUrl: effPolicy.trayIconUrl
      });
      reply.header('Content-Type', 'application/vnd.microsoft.portable-executable');
      reply.header('Content-Disposition', buildSafeContentDisposition(built.filename));
      reply.header('X-Content-SHA256', built.sha256);
      reply.header('X-Vitrine-Code-Signed', built.signed ? 'true' : 'false');
      return reply.send(built.buffer);
    } catch (err: any) {
      return reply.status(502).send({
        error: err?.message || 'Failed to build or sign Windows agent component executable.'
      });
    }
  });

  server.get('/api/quicksupport/sessions', async (request) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }
    const canOperateSessions = Boolean(isTechnicianOrAbove(user?.role) && hasUserPermission(user, 'remote:connect'));
    const rows = (allowedTenants === null
      ? db
          .prepare("SELECT * FROM quicksupport_sessions WHERE julianday(expires_at) > julianday('now') ORDER BY created_at DESC LIMIT 50")
          .all()
      : db
          .prepare(
            `SELECT * FROM quicksupport_sessions WHERE julianday(expires_at) > julianday('now') AND tenant_id IN (${allowedTenants.map(() => '?').join(',')}) ORDER BY created_at DESC LIMIT 50`
          )
          .all(...allowedTenants)) as any[];
    return rows.map((r) => {
      if (canOperateSessions) return r;
      const rawCode = String(r.session_code || '');
      const maskedCode = rawCode.length >= 3 ? `•••-•••-${rawCode.slice(-3)}` : '•••-•••-•••';
      return {
        ...r,
        session_code: maskedCode
      };
    });
  });

  server.post('/api/quicksupport/sessions', async (request, reply) => {
    const rate = checkRateLimit(`qs-create:${request.ip}`, 10, 10 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        error: `Too many QuickSupport requests. Please wait ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }

    if (request.auth?.authSource === 'cookie') {
      const csrfHeader = String(request.headers['x-vitrine-csrf'] || '').trim();
      if (csrfHeader !== '1') {
        return reply.status(403).send({
          error: 'Session security check failed. Please refresh the page and try again.',
          code: 'CSRF_REQUIRED'
        });
      }
    }

    const settings = (db
      .prepare('SELECT quicksupport_enabled, quicksupport_require_tech_code, custom_domain FROM settings WHERE id = 1')
      .get() || {}) as any;
    if (settings.quicksupport_enabled === 0) {
      return reply.status(403).send({ error: 'Public QuickSupport portal is currently disabled by administrator policy.' });
    }

    const verifiedUser = getVerifiedNonMfaUser(request);
    const isTechnicianCaller = Boolean(
      verifiedUser &&
        !request.auth?.isApiKey &&
        !verifiedUser.is_api_key &&
        isTechnicianOrAbove(verifiedUser.role) &&
        hasUserPermission(verifiedUser, 'remote:connect')
    );

    const body = (request.body || {}) as {
      client_name?: string;
      platform?: string;
      os?: string;
      hostname?: string;
      username?: string;
      tenant_id?: string | null;
      session_code?: string;
    };

    const normalizePlatform = (raw?: string): 'windows' | 'linux' | 'darwin' =>
      raw === 'linux' ? 'linux' : raw === 'darwin' || raw === 'macos' ? 'darwin' : 'windows';

    // Client side of a technician-started session: the visitor must enter the code the
    // technician gave them before any download is prepared.
    if (settings.quicksupport_require_tech_code && !isTechnicianCaller) {
      const enteredCode = String(body.session_code || '')
        .replace(/[^0-9]/g, '')
        .replace(/^(\d{3})(\d{3})(\d{3})$/, '$1-$2-$3');
      if (!enteredCode) {
        return reply.status(401).send({
          error: 'Enter the support code your technician gave you.',
          code: 'TECH_CODE_REQUIRED'
        });
      }
      const techSession = db
        .prepare(
          "SELECT * FROM quicksupport_sessions WHERE session_code = ? AND created_by IS NOT NULL AND status = 'waiting' AND julianday(expires_at) > julianday('now')"
        )
        .get(enteredCode) as any;
      if (!techSession) {
        return reply.status(403).send({
          error: "That support code isn't valid or has expired. Ask your technician for a new one.",
          code: 'TECH_CODE_INVALID'
        });
      }
      const redeemPlatform = normalizePlatform(body.platform || body.os);
      const redeemPipeline = await installerGenerator.runSigningPipeline({
        os: redeemPlatform,
        tenantId: techSession.tenant_id,
        mode: 'quicksupport',
        sessionCode: techSession.session_code
      });
      const redeemName = String(body.client_name || '').trim().slice(0, 80);
      db.prepare(
        "UPDATE quicksupport_sessions SET platform = ?, code_signed = ?, client_name = COALESCE(NULLIF(?, ''), client_name) WHERE id = ?"
      ).run(redeemPlatform, redeemPipeline.allSigned ? 1 : 0, redeemName, techSession.id);
      const redeemBaseUrl = resolvePublicBaseUrl(request, settings);
      const redeemPin = resolveActiveTlsPinFromSettings(settings);
      return {
        success: true,
        session: db.prepare('SELECT * FROM quicksupport_sessions WHERE id = ?').get(techSession.id),
        downloadUrl: `/api/agent/download?token=${encodeURIComponent(techSession.session_code)}&os=${redeemPlatform}`,
        deployUrl: `${redeemBaseUrl}/api/agent/deploy?token=${encodeURIComponent(techSession.session_code)}&os=${redeemPlatform}`,
        tlsPinnedPubKey: redeemPin.pinnedPubKey,
        tlsAllowSelfSigned: redeemPin.allowSelfSigned,
        signingPipeline: redeemPipeline
      };
    }

    if (body.tenant_id && (!verifiedUser || !canUserAccessTenant(verifiedUser, body.tenant_id))) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }

    const platform = normalizePlatform(body.platform || body.os || 'windows');
    const clientName = String(body.client_name || 'On-Demand Support Guest').trim().slice(0, 80);
    const sessionCode = `${crypto.randomInt(100, 1000)}-${crypto.randomInt(100, 1000)}-${crypto.randomInt(100, 1000)}`;
    const id = `qs-${crypto.randomUUID().slice(0, 8)}`;
    const expiresAt = new Date(Date.now() + 2 * 3600_000).toISOString();

    const verifiedTenantId =
      body.tenant_id && verifiedUser && canUserAccessTenant(verifiedUser, body.tenant_id)
        ? body.tenant_id
        : ensureQuickSupportSandboxTenant();

    const signingPipeline = await installerGenerator.runSigningPipeline({
      os: platform,
      tenantId: verifiedTenantId,
      mode: 'quicksupport',
      sessionCode
    });

    db.prepare(`
      INSERT INTO quicksupport_sessions (
        id, session_code, client_name, tenant_id, status, privilege_level,
        platform, hostname, username, code_signed, expires_at, created_by
      ) VALUES (?, ?, ?, ?, 'waiting', 'standard_user', ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      sessionCode,
      clientName,
      verifiedTenantId,
      platform,
      body.hostname || null,
      body.username || null,
      signingPipeline.allSigned ? 1 : 0,
      expiresAt,
      isTechnicianCaller && verifiedUser ? verifiedUser.username : null
    );

    const qsBaseUrl = resolvePublicBaseUrl(request, settings);
    const qsPin = resolveActiveTlsPinFromSettings(settings);

    return {
      success: true,
      session: db.prepare('SELECT * FROM quicksupport_sessions WHERE id = ?').get(id),
      downloadUrl: `/api/agent/download?token=${encodeURIComponent(sessionCode)}&os=${platform}`,
      deployUrl: `${qsBaseUrl}/api/agent/deploy?token=${encodeURIComponent(sessionCode)}&os=${platform}`,
      tlsPinnedPubKey: qsPin.pinnedPubKey,
      tlsAllowSelfSigned: qsPin.allowSelfSigned,
      signingPipeline
    };
  });

  const handleElevateRemoteSession = async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      credentialSource?: 'laps' | 'custom_admin' | 'end_user_uac';
      elevationAction?: 'elevate_session' | 'elevate_temp_session' | 'promote_permanent_service';
      adminUsername?: string;
      adminPassword?: string;
    };

    const device = db.prepare('SELECT * FROM devices WHERE id = ?').get(id) as any;
    const qsSession = !device
      ? (db.prepare('SELECT * FROM quicksupport_sessions WHERE id = ? OR session_code = ?').get(id, id) as any)
      : null;

    if (!device && !qsSession) {
      return reply.status(404).send({ error: 'Target endpoint or QuickSupport session not found.' });
    }
    if (device && !canUserAccessTenant(request.auth?.user, device.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    if (
      qsSession &&
      (qsSession.tenant_id
        ? !canUserAccessTenant(request.auth?.user, qsSession.tenant_id)
        : getAllowedTenantIds(request.auth?.user) !== null)
    ) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const credSource = body.credentialSource || 'custom_admin';
    if (
      body.elevationAction !== undefined &&
      body.elevationAction !== 'elevate_session' &&
      body.elevationAction !== 'elevate_temp_session' &&
      body.elevationAction !== 'promote_permanent_service'
    ) {
      return reply.status(400).send({ error: "Invalid elevationAction. Must be 'elevate_session', 'elevate_temp_session', or 'promote_permanent_service'." });
    }
    const elevationAction: 'elevate_session' | 'elevate_temp_session' | 'promote_permanent_service' =
      body.elevationAction || 'elevate_session';
    if (elevationAction === 'promote_permanent_service') {
      // A QuickSupport session that already finished its permanent install must not prompt the
      // user (UAC) or run the installer again; a new QuickSupport session handles a re-install.
      const linkedSession = qsSession
        ? qsSession
        : device
          ? (db
              .prepare('SELECT status FROM quicksupport_sessions WHERE device_id = ? OR promoted_device_id = ? ORDER BY created_at DESC LIMIT 1')
              .get(device.id, device.id) as any)
          : null;
      if (linkedSession && linkedSession.status === 'promoted_permanent') {
        return reply.status(409).send({
          error: 'This QuickSupport session was already installed permanently. Manage the PC from its standard device entry.',
          alreadyPromoted: true
        });
      }
    }
    let resolvedAdminUser = '';
    let resolvedAdminPass = '';

    if (credSource === 'laps') {
      if (!device) {
        return reply.status(400).send({ error: 'LAPS Vault elevation requires an enrolled managed endpoint.' });
      }
      if (!isSuperAdminRole(request.auth?.user.role) && !hasUserPermission(request.auth?.user, 'laps:reveal')) {
        return reply.status(403).send({
          error: "Forbidden: missing required permission 'laps:reveal' to elevate using managed LAPS credentials.",
          requiredPermission: 'laps:reveal'
        });
      }
      if (!requireStepUpMfaIfEnforced(request, reply, device.id)) {
        return reply;
      }
      const lapsCred = getLapsCredential(device.id, true, { actorUsername: getActorUsername(request) });
      if (!lapsCred || !lapsCred.password) {
        return reply.status(404).send({ error: 'No escrowed LAPS password is available for this endpoint.' });
      }
      resolvedAdminUser = lapsCred.accountName || 'LocalAdmin';
      resolvedAdminPass = lapsCred.password;
    } else if (credSource === 'custom_admin') {
      if (!body.adminUsername?.trim() || !body.adminPassword) {
        return reply.status(400).send({ error: 'Administrator username and password are required for custom elevation.' });
      }
      resolvedAdminUser = body.adminUsername.trim();
      resolvedAdminPass = body.adminPassword;
    } else if (credSource !== 'end_user_uac') {
      return reply.status(400).send({ error: 'Invalid elevation credential method selected.' });
    }

    let execOutput = '';
    let dispatchedLive = false;
    let actuallyElevated = false;
    let wssDispatched = false;

    // A QuickSupport device may only re-enroll as a standard device right after a tech asks for it.
    if (elevationAction === 'promote_permanent_service' && device?.device_scope === 'quicksupport') {
      db.prepare(
        "UPDATE quicksupport_sessions SET promote_authorized_until = ? WHERE device_id = ?"
      ).run(new Date(Date.now() + 15 * 60_000).toISOString(), device.id);
    }

    if (device) {
      // Dispatch ephemeral credentials over WSS only; never persist raw adminPassword into SQLite agent_tasks.
      const nativeElevatePayload = {
        credSource,
        elevationAction,
        adminUsername: resolvedAdminUser,
        adminPassword: resolvedAdminPass
      };
      if (agentSocketHub.isConnected(device.id)) {
        const elevTaskId = `task-elev-${crypto.randomUUID().slice(0, 10)}`;
        const redactedTaskJson = JSON.stringify({
          credSource,
          elevationAction,
          adminUsername: resolvedAdminUser,
          secretRedacted: true
        });
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
          VALUES (?, ?, ?, 'elevate_session', ?, 'queued')
        `).run(elevTaskId, device.id, device.tenant_id || null, redactedTaskJson);
        wssDispatched = agentSocketHub.dispatchTaskIfConnected(device.id, {
          id: elevTaskId,
          task_type: 'elevate_session',
          payload_json: JSON.stringify(nativeElevatePayload)
        });
      }

      // QuickSupport agents without a live socket (the Linux/macOS Python agent polls check-in) get the
      // permanent-install task through check-in. The password is stored vault-encrypted, as other task secrets are.
      let queuedForCheckin = false;
      if (!wssDispatched && device.device_scope === 'quicksupport' && elevationAction === 'promote_permanent_service') {
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
          VALUES (?, ?, ?, 'elevate_session', ?, 'queued')
        `).run(
          `task-elev-${crypto.randomUUID().slice(0, 10)}`,
          device.id,
          device.tenant_id || null,
          JSON.stringify({
            credSource,
            elevationAction,
            adminUsername: resolvedAdminUser,
            ...(resolvedAdminPass ? { adminPasswordEncrypted: encryptVaultSecret(resolvedAdminPass) } : {})
          })
        );
        queuedForCheckin = true;
        wssDispatched = true;
        execOutput = 'Permanent install task queued for the next check-in.';
      }

      if (queuedForCheckin) {
        dispatchedLive = false;
      } else if (wssDispatched) {
        dispatchedLive = true;
        execOutput =
          credSource === 'end_user_uac'
            ? 'Interactive UAC / Polkit elevation prompt dispatched over Native WSS.'
            : 'Elevation task dispatched to endpoint over Native WSS.';
      } else {
        const promoteSuffix =
          elevationAction === 'promote_permanent_service'
            ? device.os_type === 'windows'
              ? '; Set-Service -Name "VitrineCompanion" -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name "VitrineCompanion" -ErrorAction SilentlyContinue'
              : device.os_type === 'macos'
                ? '; launchctl kickstart -k system/com.vitrine.companion 2>/dev/null || true'
                : '; systemctl enable --now vitrine-companion 2>/dev/null || true'
            : '';

        let elevCmd = '';
        const envVars: Record<string, string> = {};
        if (credSource === 'end_user_uac') {
          elevCmd =
            device.os_type === 'windows'
              ? `Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile -Command "Write-Output ELEVATED_OK"' -PassThru | Out-Null; Write-Output "UAC_PROMPT_DISPATCHED"${promoteSuffix}`
              : device.os_type === 'macos'
                ? `osascript -e 'do shell script "id -u" with administrator privileges'${promoteSuffix}`
                : `pkexec id -u${promoteSuffix}`;
        } else {
          envVars.VITRINE_ELEV_USER = resolvedAdminUser;
          envVars.VITRINE_ELEV_PASS = resolvedAdminPass;
          elevCmd =
            device.os_type === 'windows'
              ? `$isAdm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); if ($isAdm) { Write-Output ("ELEVATED_CONTEXT_READY:" + $env:VITRINE_ELEV_USER)${promoteSuffix}; exit 0 }; $sec = ConvertTo-SecureString $env:VITRINE_ELEV_PASS -AsPlainText -Force; $cred = New-Object System.Management.Automation.PSCredential($env:VITRINE_ELEV_USER, $sec); $p = Start-Process powershell.exe -Credential $cred -WindowStyle Hidden -PassThru -Wait -ArgumentList '-NoProfile -Command "exit 0"'; if ($p.ExitCode -eq 0) { Write-Output ("ELEVATED_CONTEXT_READY:" + $cred.UserName)${promoteSuffix} } else { Write-Output "ELEVATION_CREDENTIAL_REJECTED"; exit 1 }`
              : `if [ "$(id -u)" = "0" ]; then id -u${promoteSuffix}; else printf '%s\n' "$VITRINE_ELEV_PASS" | su -c "id -u${promoteSuffix}" "$VITRINE_ELEV_USER" 2>/dev/null || printf '%s\n' "$VITRINE_ELEV_PASS" | sudo -S sh -c "id -u${promoteSuffix}"; fi`;
        }

        const execRes = await meshBridge.executeCommandOnNode(device.id, elevCmd, {
          runAs: credSource === 'end_user_uac' ? 'user' : 'system',
          shell: device.os_type === 'windows' ? 'powershell' : 'bash',
          env: envVars,
          timeoutMs: 18_000
        });
        execOutput = execRes.output;
        dispatchedLive = execRes.live;

        if (execRes.live && execRes.exitCode !== 0) {
          return reply.status(502).send({
            success: false,
            elevated: false,
            privilege_level: device.agent_privilege_mode || 'standard_user',
            error: `Remote elevation failed (exit code ${execRes.exitCode}).`,
            output: execRes.output
          });
        }

        if (dispatchedLive && execRes.exitCode === 0) {
          if (credSource === 'end_user_uac') {
            if (device.os_type !== 'windows' && execOutput.trim().split(/\r?\n/)[0]?.trim() === '0') {
              actuallyElevated = true;
            }
          } else if (device.os_type === 'windows') {
            actuallyElevated = execOutput.includes('ELEVATED_CONTEXT_READY:');
          } else {
            actuallyElevated = execOutput.trim().split(/\r?\n/)[0]?.trim() === '0';
          }
        }
        if (actuallyElevated) {
          try {
            db.prepare("UPDATE devices SET agent_privilege_mode = 'admin' WHERE id = ?").run(device.id);
          } catch {}
        }
      }
    }

    const nextPrivLevel = actuallyElevated
      ? 'elevated_admin'
      : credSource === 'end_user_uac'
        ? 'uac_pending'
        : wssDispatched
          ? 'elevation_pending'
          : !device
            ? qsSession?.privilege_level || 'standard_user'
            : !dispatchedLive
              ? 'pending_offline'
              : 'standard_user';

    if (qsSession) {
      db.prepare('UPDATE quicksupport_sessions SET privilege_level = ?, status = ? WHERE id = ?').run(
        nextPrivLevel,
        actuallyElevated && elevationAction === 'promote_permanent_service' ? 'promoted_permanent' : qsSession.status,
        qsSession.id
      );
    }

    const sourceLabel =
      credSource === 'laps'
        ? `Managed LAPS Vault (${resolvedAdminUser})`
        : credSource === 'end_user_uac'
          ? 'End-User UAC / Polkit Prompt'
          : `Tech-supplied admin (${resolvedAdminUser})`;

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote Agent Self-Elevation Triggered', ?)
    `).run(
      `aud-elev-${crypto.randomUUID()}`,
      getActorUsername(request),
      device?.id || null,
      `${elevationAction === 'promote_permanent_service' ? 'Promote/elevate' : 'Elevate'} ${device?.hostname || qsSession?.client_name || id} via ${sourceLabel} (elevated=${actuallyElevated}, status=${nextPrivLevel})`
    );

    const promotedToPermanentService = Boolean(actuallyElevated && elevationAction === 'promote_permanent_service');

    return {
      success: actuallyElevated || wssDispatched,
      elevated: actuallyElevated,
      deviceId: device?.id || qsSession?.device_id || undefined,
      hostname: device?.hostname || qsSession?.hostname || undefined,
      credentialSource: credSource,
      usedAccount: resolvedAdminUser || undefined,
      privilege_level: nextPrivLevel,
      newPrivilegeLevel: nextPrivLevel,
      elevationAction,
      elevatedUsing: credSource,
      promotedToPermanentService,
      dispatchedLive,
      output: execOutput || undefined,
      message: actuallyElevated
        ? elevationAction === 'promote_permanent_service'
          ? 'Remote session elevated and promoted to permanent unattended service.'
          : 'Remote agent helper elevated to SYSTEM / Root context.'
        : wssDispatched
          ? 'Elevation task dispatched over Native WSS; awaiting endpoint confirmation.'
          : !device
            ? 'No enrolled live device linked to QuickSupport session; elevation was not executed.'
            : !dispatchedLive
              ? 'Endpoint is offline; elevation command queued and not yet verified.'
              : credSource === 'end_user_uac'
                ? 'Interactive UAC prompt dispatched; awaiting end-user approval.'
                : 'Remote session remains unverified user-mode context (elevation not confirmed).'
    };
  };
  // Called by the elevated QuickSupport program/script once the end user (or tech credentials)
  // approved a permanent install. Re-enrolls the QuickSupport device in place as a standard managed
  // device: new agent token, the client the tech linked to the session (or Pending Assignment),
  // auto-detected role, and the normal policy tiers (including LAPS) from then on.
  server.post('/api/agent/quicksupport/promote', async (request, reply) => {
    const rate = checkRateLimit(`qs-promote:${request.ip}`, 10, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many requests.', retryAfterSec: rate.retryAfterSec });
    }
    const body = (request.body || {}) as { deviceId?: string };
    const auth = authenticateAgentRequest(request, {
      deviceIdHint: body.deviceId ? String(body.deviceId) : undefined,
      requireDeviceIdMatch: Boolean(body.deviceId)
    });
    if (!auth.valid || !auth.device) {
      return reply.status(401).send({ error: 'Invalid agent token.' });
    }
    const dev = auth.device;
    if (dev.device_scope !== 'quicksupport') {
      return reply.status(409).send({ error: 'This device is already a standard managed device.', code: 'NOT_QUICKSUPPORT' });
    }
    const qs = db
      .prepare('SELECT * FROM quicksupport_sessions WHERE device_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(dev.id) as any;
    if (!qs || !qs.promote_authorized_until || new Date(qs.promote_authorized_until).getTime() < Date.now()) {
      return reply.status(403).send({
        error: 'A technician has not asked to make this session permanent.',
        code: 'PROMOTE_NOT_AUTHORIZED'
      });
    }
    const linkedTenant =
      qs.tenant_id && qs.tenant_id !== QUICKSUPPORT_SANDBOX_TENANT_ID
        ? (db
            .prepare("SELECT id FROM tenants WHERE id = ? AND COALESCE(lifecycle_state, 'active') != 'deleted' AND COALESCE(is_system_sandbox, 0) = 0")
            .get(qs.tenant_id) as { id: string } | undefined)
        : undefined;
    const tenantId = linkedTenant?.id || ensurePendingAssignmentTenant();
    const promoteOs: 'windows' | 'linux' | 'darwin' =
      dev.os_type === 'linux' ? 'linux' : dev.os_type === 'macos' ? 'darwin' : 'windows';
    const tokenId = `tok-${crypto.randomBytes(16).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(tokenId).digest('hex');
    const tokenPrefix = tokenId.slice(0, 10);
    db.transaction(() => {
      // One-time standard enrollment token, so the device re-enrolls through the normal installer
      // (standard device, client tier policies and LAPS apply from then on).
      db.prepare(`
        INSERT INTO installer_audit_log (
          id, token_id, token_prefix, token_hash, tenant_id, site_id, device_role,
          technician, ticket_number, platform, expires_at, max_uses, use_count
        ) VALUES (?, ?, ?, ?, ?, NULL, 'Auto', ?, ?, ?, ?, 1, 0)
      `).run(
        `ia-${crypto.randomUUID().slice(0, 8)}`,
        `${tokenPrefix}••••${tokenId.slice(-4)}`,
        tokenPrefix,
        tokenHash,
        tenantId,
        'quicksupport-promote',
        qs.session_code,
        promoteOs,
        new Date(Date.now() + 30 * 60_000).toISOString()
      );
      // Keep status as connected until the standard installer finishes enrollment. Marking
      // promoted_permanent here made failed installs look successful.
      db.prepare(`
        UPDATE quicksupport_sessions
        SET promote_authorized_until = NULL, promoted_device_id = ?
        WHERE id = ?
      `).run(dev.id, qs.id);
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, 'system', ?, 'QuickSupport Made Permanent', ?)
      `).run(
        `aud-qsprom-${crypto.randomUUID()}`,
        dev.id,
        `QuickSupport session ${qs.session_code} on ${dev.hostname} is re-enrolling as a standard managed device in ${linkedTenant ? 'client ' + tenantId : 'Pending Assignment'}.`
      );
    })();
    return {
      success: true,
      mode: 'standard',
      enrollmentToken: tokenId,
      tenantId,
      pendingAssignment: !linkedTenant,
      installerPath: `/api/agent/download?token=${encodeURIComponent(tokenId)}&os=${promoteOs}`
    };
  });

  // Technician moves the QuickSupport bar on the client's screen (Windows QuickSupport only).
  const QS_BAR_POSITIONS = new Set(['top', 'bottom', 'left', 'right', 'top-left', 'top-right', 'bottom-left', 'bottom-right']);
  server.post('/api/devices/:id/quicksupport-bar', async (request, reply) => {
    const { id } = request.params as { id: string };
    const position = String(((request.body || {}) as { position?: string }).position || '').toLowerCase();
    if (!QS_BAR_POSITIONS.has(position)) {
      return reply.status(400).send({ error: 'Unknown position.' });
    }
    const device = db.prepare('SELECT id, tenant_id, device_scope FROM devices WHERE id = ?').get(id) as
      | { id: string; tenant_id: string | null; device_scope: string | null }
      | undefined;
    if (!device) return reply.status(404).send({ error: 'Device not found.' });
    if (!canUserAccessTenant(request.auth?.user, device.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    if (device.device_scope !== 'quicksupport') {
      return reply.status(409).send({ error: 'Not a QuickSupport session.' });
    }
    const taskId = `task-qsbar-${crypto.randomUUID().slice(0, 10)}`;
    const payload = JSON.stringify({ position });
    db.prepare(`
      INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
      VALUES (?, ?, ?, 'qs_bar_dock', ?, 'queued')
    `).run(taskId, device.id, device.tenant_id || null, payload);
    const dispatched = agentSocketHub.dispatchTaskIfConnected(device.id, {
      id: taskId,
      task_type: 'qs_bar_dock',
      payload_json: payload
    });
    return { success: true, dispatched };
  });

  server.post('/api/devices/:id/elevate-agent', handleElevateRemoteSession);
  server.post('/api/remote-sessions/:id/elevate', handleElevateRemoteSession);
}
