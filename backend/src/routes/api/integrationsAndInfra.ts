import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { nextLocalTicketNumber } from '../../utils/ticketNumbers.js';
import { extractServerSpkiPin } from '../../utils/tlsPin.js';
import crypto from 'crypto';
import { db } from '../../db/index.js';
import { codeSigningService } from '../../services/signing/index.js';
import { installerGenerator } from '../../services/agent/installerGenerator.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { scanSubnetViaRelayOrDirect } from '../../services/network/redfishAndSnmp.js';
import {
  getItflowRuntimeConfig,
  testItflowConnection,
  discoverItflowClientsAndSuggestMappings,
  getTenantRemappingImpact,
  applyItflowMappings,
  syncAllItflowAssets,
  pullItflowTicketUpdates,
  mapItflowStatusToVitrine,
  updateItflowTicket,
  addItflowTicketNote,
  DEFAULT_ITFLOW_CONFIG_OPTIONS
} from '../../services/itflow/index.js';
import {
  syncVirtualizationHost,
  dispatchLiveHypervisorVmAction
} from '../../services/virtualization/index.js';
import { networkDiscoveryService } from '../../services/network/index.js';
import {
  resolveTicketAcrossExternalPsas,
  syncTicketWithExternalPsas
} from '../../services/policy/index.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  isEncryptedVaultSecret,
  maskSecretValue,
  isMaskedSecret,
  validateOutboundHostSafety
} from '../../services/vault/index.js';
import {
  checkRateLimit,
  isTechnicianOrAbove,
  canUserAccessTenant,
  getAllowedTenantIds,
  getActorUsername,
  hasUserPermission
} from '../../services/auth/index.js';
import {
  safeJsonParse,
  constantTimeEquals,
  resolveSafeRequestOriginParts,
  isSameUrlOrigin,
  isValidOutboundHttpUrl,
  extractHostFromAddress,
  ensureDeviceTenantAccess,
  requireStepUpMfaIfEnforced,
  probeNetworkEndpoint,
  validateRelayDeviceTenantAccess
} from './middleware.js';

export function registerIntegrationsAndInfraRoutes(server: FastifyInstance): void {
  const resolveSafeItflowOverrideCreds = async (body: {
    url?: string;
    apiKey?: string;
    allowSelfSigned?: boolean;
  }): Promise<{ ok: true } | { ok: false; status: number; message: string }> => {
    const stored = getItflowRuntimeConfig();
    const candidateUrl = body.url !== undefined ? String(body.url).trim() : stored.rawUrl;
    if (!candidateUrl) {
      return { ok: false, status: 400, message: 'ITFlow URL is required.' };
    }
    if (!isValidOutboundHttpUrl(candidateUrl)) {
      return { ok: false, status: 400, message: 'ITFlow URL must be a valid http:// or https:// URL.' };
    }
    const safety = await validateOutboundHostSafety(candidateUrl, {
      allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
      allowPrivateLan: true
    });
    if (!safety.safe) {
      return { ok: false, status: 400, message: safety.reason || 'ITFlow URL blocked by outbound safety policy.' };
    }

    const explicitPlainKey = body.apiKey !== undefined ? String(body.apiKey).trim() : '';
    const hasExplicitUnmaskedKey = Boolean(
      explicitPlainKey && !explicitPlainKey.includes('•') && !isMaskedSecret(explicitPlainKey)
    );
    const originMatchesStored = Boolean(stored.rawUrl && isSameUrlOrigin(candidateUrl, stored.rawUrl));
    if (!hasExplicitUnmaskedKey && stored.apiKey && !originMatchesStored) {
      return {
        ok: false,
        status: 400,
        message:
          'Stored ITFlow API key cannot be reused against a different URL origin. Enter a new API key or keep the saved ITFlow URL.'
      };
    }
    return { ok: true };
  };

  // ============================================================================
  // PSA Tickets & Webhooks
  // ============================================================================
  server.get('/api/psa/tickets', async (request) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const rows = db
      .prepare(`
        SELECT p.*,
               COALESCE(p.tenant_id, d.tenant_id, t.id) as effective_tenant_id,
               d.tenant_id as device_tenant_id,
               t.id as matched_tenant_id
        FROM psa_tickets p
        LEFT JOIN devices d ON p.device_id = d.id
        LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
        ORDER BY p.created_at DESC
      `)
      .all() as any[];
    return rows.filter((r) => {
      const tid = r.effective_tenant_id || r.tenant_id || r.device_tenant_id || r.matched_tenant_id;
      return !tid ? isGlobalUser : canUserAccessTenant(user, tid);
    });
  });

  server.post('/api/psa/tickets', async (request, reply) => {
    const body = (request.body || {}) as any;
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    if (!body.title?.trim()) return reply.status(400).send({ error: 'Ticket title is required.' });
    let resolvedDeviceId: string | null = null;
    let resolvedDeviceTenant: string | null = null;
    if (body.device_id) {
      const devs = db
        .prepare('SELECT id, tenant_id FROM devices WHERE id = ? OR LOWER(hostname) = LOWER(?)')
        .all(body.device_id, body.device_id) as Array<{ id: string; tenant_id: string }>;
      const directMatch = devs.find((d) => d.id === body.device_id);
      const accessibleMatch = devs.find((d) => canUserAccessTenant(user, d.tenant_id));
      if (directMatch && !canUserAccessTenant(user, directMatch.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: target device is outside your tenant scope.' });
      }
      if (devs.length > 0 && !accessibleMatch) {
        return reply.status(403).send({ error: 'Forbidden: target device is outside your tenant scope.' });
      }
      if (accessibleMatch) {
        resolvedDeviceId = accessibleMatch.id;
        resolvedDeviceTenant = accessibleMatch.tenant_id;
      }
    }
    const clientName = body.client_name || 'Managed Client';
    const matchedTenant = db
      .prepare('SELECT id FROM tenants WHERE LOWER(name) = LOWER(?) LIMIT 1')
      .get(String(clientName).trim()) as { id?: string } | undefined;
    const explicitTenant = body.tenant_id && String(body.tenant_id).trim() && body.tenant_id !== 'all'
      ? String(body.tenant_id).trim()
      : null;
    const effectiveTenant = resolvedDeviceTenant || explicitTenant || matchedTenant?.id || null;
    if (resolvedDeviceTenant && explicitTenant && explicitTenant !== resolvedDeviceTenant) {
      return reply.status(400).send({ error: 'Target device belongs to a different tenant.' });
    }
    if (effectiveTenant ? !canUserAccessTenant(user, effectiveTenant) : !isGlobalUser) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }
    const id = `tkt-${crypto.randomUUID().slice(0, 8)}`;
    const ticketNum = nextLocalTicketNumber('TKT');
    const priority = body.priority || 'Medium';
    const description = String(body.description || '').trim();
    db.prepare(`
      INSERT INTO psa_tickets (id, ticket_number, title, description, client_name, device_id, tenant_id, status, priority, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, CURRENT_TIMESTAMP)
    `).run(id, ticketNum, body.title.trim(), description, clientName, resolvedDeviceId, effectiveTenant, priority);

    await syncTicketWithExternalPsas({
      localTicketId: id,
      ticketNumber: ticketNum,
      title: body.title.trim(),
      details: description || body.title.trim(),
      clientName,
      priority,
      deviceId: resolvedDeviceId,
      tenantId: effectiveTenant
    });

    return { success: true, id, ticketNumber: ticketNum };
  });

  server.put('/api/psa/tickets/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db
      .prepare(`
        SELECT p.*,
               COALESCE(p.tenant_id, d.tenant_id, t.id) as effective_tenant_id,
               d.tenant_id as device_tenant_id,
               t.id as matched_tenant_id
        FROM psa_tickets p
        LEFT JOIN devices d ON p.device_id = d.id
        LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
        WHERE p.id = ?
      `)
      .get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Ticket not found' });
    const tid = existing.effective_tenant_id || existing.tenant_id || existing.device_tenant_id || existing.matched_tenant_id;
    const user = request.auth?.user;
    if (tid ? !canUserAccessTenant(user, tid) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    const body = (request.body || {}) as {
      title?: string;
      description?: string;
      status?: string;
      priority?: string;
      note?: string;
      note_type?: 'Internal' | 'Public';
      time_worked_sec?: number;
    };
    db.prepare(`
      UPDATE psa_tickets SET
        title = COALESCE(NULLIF(TRIM(?), ''), title),
        description = COALESCE(?, description),
        status = COALESCE(?, status),
        priority = COALESCE(?, priority),
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(
      body.title ?? null,
      body.description ?? null,
      body.status ?? null,
      body.priority ?? null,
      id
    );
    const updated = db.prepare('SELECT * FROM psa_tickets WHERE id = ?').get(id) as any;
    const isClosingOrResolving =
      (body.status === 'Resolved' || body.status === 'Closed') &&
      existing.status !== 'Resolved' &&
      existing.status !== 'Closed';
    if (isClosingOrResolving) {
      await resolveTicketAcrossExternalPsas(
        id,
        body.note?.trim() || `Ticket marked ${body.status} by ${getActorUsername(request)}`,
        body.note_type === 'Public' ? 'Public' : 'Internal',
        { skipItflow: true }
      ).catch(() => {});
    }
    if (updated?.external_provider === 'itflow' && updated?.external_ticket_id) {
      const hasNoteFollowUp = Boolean(body.note && body.note.trim()) || isClosingOrResolving;
      await updateItflowTicket(id, {
        subject: updated.title,
        status: updated.status,
        priority: updated.priority,
        deferClose: hasNoteFollowUp && String(updated.status).toLowerCase() === 'closed'
      }).catch(() => {});
      if (body.note && body.note.trim()) {
        await addItflowTicketNote({
          localTicketId: id,
          author: getActorUsername(request),
          body: body.note.trim(),
          noteType: body.note_type === 'Public' ? 'Public' : 'Internal',
          timeWorkedSec: Number(body.time_worked_sec || 0),
          status: updated.status
        }).catch(() => {});
      } else if (isClosingOrResolving) {
        await addItflowTicketNote({
          localTicketId: id,
          author: getActorUsername(request),
          body: `Ticket marked ${body.status} by ${getActorUsername(request)}`,
          noteType: 'Internal',
          status: updated.status
        }).catch(() => {});
      }
    } else if (updated) {
      if (body.note && body.note.trim()) {
        await addItflowTicketNote({
          localTicketId: id,
          author: getActorUsername(request),
          body: body.note.trim(),
          noteType: body.note_type === 'Public' ? 'Public' : 'Internal',
          timeWorkedSec: Number(body.time_worked_sec || 0)
        }).catch(() => {});
      }
      if (isClosingOrResolving && !updated.external_ticket_id) {
        await syncTicketWithExternalPsas({
          localTicketId: id,
          ticketNumber: updated.ticket_number || id,
          title: `[${String(body.status || 'RESOLVED').toUpperCase()}] ${updated.title}`,
          details: body.note?.trim() || `Ticket marked ${body.status} by ${getActorUsername(request)}`,
          clientName: updated.client_name,
          priority: updated.priority,
          deviceId: updated.device_id || null,
          tenantId: tid || null
        });
      }
    }
    return { success: true, ticket: updated };
  });

  server.get('/api/psa/tickets/:id/notes', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db
      .prepare(`
        SELECT p.*,
               COALESCE(p.tenant_id, d.tenant_id, t.id) as effective_tenant_id,
               d.tenant_id as device_tenant_id,
               t.id as matched_tenant_id
        FROM psa_tickets p
        LEFT JOIN devices d ON p.device_id = d.id
        LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
        WHERE p.id = ?
      `)
      .get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Ticket not found' });
    const tid = existing.effective_tenant_id || existing.tenant_id || existing.device_tenant_id || existing.matched_tenant_id;
    const user = request.auth?.user;
    if (tid ? !canUserAccessTenant(user, tid) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    return db.prepare('SELECT * FROM psa_ticket_notes WHERE ticket_id = ? ORDER BY created_at ASC').all(id);
  });

  server.post('/api/psa/tickets/:id/notes', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db
      .prepare(`
        SELECT p.*,
               COALESCE(p.tenant_id, d.tenant_id, t.id) as effective_tenant_id,
               d.tenant_id as device_tenant_id,
               t.id as matched_tenant_id
        FROM psa_tickets p
        LEFT JOIN devices d ON p.device_id = d.id
        LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
        WHERE p.id = ?
      `)
      .get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Ticket not found' });
    const tid = existing.effective_tenant_id || existing.tenant_id || existing.device_tenant_id || existing.matched_tenant_id;
    const user = request.auth?.user;
    if (tid ? !canUserAccessTenant(user, tid) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    const body = (request.body || {}) as {
      body?: string;
      note_type?: 'Internal' | 'Public';
      time_worked_sec?: number;
      status?: string;
    };
    if (!body.body?.trim()) {
      return reply.status(400).send({ error: 'Note text is required.' });
    }
    const normalizedNextStatus =
      body.status !== undefined && String(body.status).trim() !== ''
        ? mapItflowStatusToVitrine(body.status)
        : undefined;
    if (normalizedNextStatus) {
      db.prepare('UPDATE psa_tickets SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(
        normalizedNextStatus,
        id
      );
    }
    const res = await addItflowTicketNote({
      localTicketId: id,
      author: getActorUsername(request),
      body: body.body.trim(),
      noteType: body.note_type === 'Public' ? 'Public' : 'Internal',
      timeWorkedSec: Number(body.time_worked_sec || 0),
      status: normalizedNextStatus
    });
    return {
      success: res.ok,
      note: db.prepare('SELECT * FROM psa_ticket_notes WHERE id = ?').get(res.noteId),
      ticketStatus: normalizedNextStatus || existing.status,
      syncedExternal: res.syncedExternal,
      error: res.error
    };
  });

  // ============================================================================
  // Guided ITFlow PSA & Asset Sync API (Super Admin Only)
  // ============================================================================
  server.get('/api/itflow/status', async () => {
    const settingsRow = (db
      .prepare('SELECT itflow_api_key FROM settings WHERE id = 1')
      .get() || {}) as { itflow_api_key?: string };
    const cfg = getItflowRuntimeConfig();
    const mappings = db
      .prepare(
        `SELECT t.id as tenant_id, t.name as tenant_name, t.contact_email as tenant_contact_email,
                m.itflow_client_id, m.itflow_client_name, m.itflow_default_location_id,
                COALESCE(m.sync_enabled, 0) as sync_enabled, COALESCE(m.auto_created, 0) as auto_created,
                m.last_synced_at,
                (SELECT COUNT(*) FROM devices d WHERE d.tenant_id = t.id AND COALESCE(d.status, 'online') != 'archived') as device_count,
                (SELECT COUNT(*) FROM itflow_asset_links l JOIN devices d ON d.id = l.device_id WHERE d.tenant_id = t.id) as synced_asset_count
         FROM tenants t
         LEFT JOIN itflow_tenant_mappings m ON m.tenant_id = t.id
         ORDER BY t.name ASC`
      )
      .all() as any[];
    const siteMappings = db.prepare('SELECT * FROM itflow_site_mappings').all();
    return {
      enabled: cfg.enabled,
      setupCompleted: cfg.setupCompleted,
      url: cfg.rawUrl,
      apiBase: cfg.apiBase,
      hasApiKey: Boolean(cfg.apiKey),
      maskedApiKey: cfg.apiKey ? maskSecretValue(settingsRow.itflow_api_key || '') : '',
      syncIntervalMin: cfg.syncIntervalMin,
      lastAssetSyncAt: cfg.lastAssetSyncAt,
      lastAssetSyncSummary: cfg.lastAssetSyncSummary,
      allowSelfSigned: cfg.allowSelfSigned,
      options: cfg.options,
      mappings: mappings.map((m) => ({
        ...m,
        sync_enabled: Boolean(m.sync_enabled),
        auto_created: Boolean(m.auto_created)
      })),
      siteMappings
    };
  });

  server.post('/api/itflow/test', async (request, reply) => {
    const body = (request.body || {}) as { url?: string; apiKey?: string; allowSelfSigned?: boolean };
    const safeCheck = await resolveSafeItflowOverrideCreds(body);
    if (!safeCheck.ok) {
      return reply.status(safeCheck.status).send({ ok: false, message: safeCheck.message });
    }
    const cfg = getItflowRuntimeConfig({
      url: body.url,
      apiKey: body.apiKey,
      allowSelfSigned: body.allowSelfSigned
    });
    if (!cfg.apiBase) {
      return reply.status(400).send({ ok: false, message: 'ITFlow URL is required.' });
    }
    return await testItflowConnection({
      url: body.url,
      apiKey: body.apiKey,
      allowSelfSigned: body.allowSelfSigned
    });
  });

  server.post('/api/itflow/discover', async (request, reply) => {
    const body = (request.body || {}) as { url?: string; apiKey?: string; allowSelfSigned?: boolean };
    const safeCheck = await resolveSafeItflowOverrideCreds(body);
    if (!safeCheck.ok) {
      return reply.status(safeCheck.status).send({ success: false, error: safeCheck.message });
    }
    try {
      const result = await discoverItflowClientsAndSuggestMappings({
        url: body.url,
        apiKey: body.apiKey,
        allowSelfSigned: body.allowSelfSigned
      });
      return { success: true, ...result };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Unable to scan ITFlow clients.' });
    }
  });

  server.put('/api/itflow/config', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) return;
    const body = (request.body || {}) as {
      url?: string;
      apiKey?: string;
      enabled?: boolean;
      setupCompleted?: boolean;
      allowSelfSigned?: boolean;
      syncIntervalMin?: number;
      options?: Partial<typeof DEFAULT_ITFLOW_CONFIG_OPTIONS>;
    };
    const current = getItflowRuntimeConfig();
    const nextUrl = body.url !== undefined ? String(body.url).trim() : current.rawUrl;
    if (nextUrl) {
      if (!isValidOutboundHttpUrl(nextUrl)) {
        return reply.status(400).send({ error: 'ITFlow URL must be a valid http:// or https:// URL.' });
      }
      const safety = await validateOutboundHostSafety(nextUrl, {
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
        allowPrivateLan: true
      });
      if (!safety.safe) {
        return reply.status(400).send({ error: safety.reason || 'Unsafe ITFlow URL.' });
      }
    }

    const nextKeyPlain = body.apiKey !== undefined ? String(body.apiKey).trim() : '';
    const shouldUpdateKey = Boolean(nextKeyPlain && !nextKeyPlain.includes('•') && !isMaskedSecret(nextKeyPlain));
    const mergedOptions = {
      ...current.options,
      ...(body.options || {})
    };
    const nextInterval =
      body.syncIntervalMin !== undefined
        ? Math.max(5, Math.min(1440, Number(body.syncIntervalMin || 60)))
        : current.syncIntervalMin;
    const nextAllowSelfSigned =
      body.allowSelfSigned !== undefined ? (body.allowSelfSigned ? 1 : 0) : null;

    db.prepare(
      `UPDATE settings SET
         itflow_url = ?,
         itflow_api_key = CASE WHEN ? = 1 THEN ? ELSE itflow_api_key END,
         itflow_enabled = COALESCE(?, itflow_enabled),
         itflow_setup_completed = COALESCE(?, itflow_setup_completed),
         itflow_allow_self_signed = COALESCE(?, itflow_allow_self_signed),
         itflow_sync_interval_min = ?,
         itflow_config_json = ?
       WHERE id = 1`
    ).run(
      nextUrl,
      shouldUpdateKey ? 1 : 0,
      shouldUpdateKey ? encryptVaultSecret(nextKeyPlain) : '',
      body.enabled !== undefined ? (body.enabled ? 1 : 0) : null,
      body.setupCompleted !== undefined ? (body.setupCompleted ? 1 : 0) : null,
      nextAllowSelfSigned,
      nextInterval,
      JSON.stringify(mergedOptions)
    );

    const updatedSettingsRow = (db
      .prepare('SELECT itflow_api_key FROM settings WHERE id = 1')
      .get() || {}) as { itflow_api_key?: string };
    const updatedCfg = getItflowRuntimeConfig();
    const { apiKey: _strippedApiKey, ...safeConfig } = updatedCfg;
    return {
      success: true,
      config: {
        ...safeConfig,
        hasApiKey: Boolean(updatedCfg.apiKey),
        maskedApiKey: updatedCfg.apiKey ? maskSecretValue(updatedSettingsRow.itflow_api_key || '') : ''
      }
    };
  });

  server.get('/api/itflow/remapping-impact/:tenantId', async (request, reply) => {
    const { tenantId } = request.params as { tenantId: string };
    const t = db.prepare('SELECT id FROM tenants WHERE id = ?').get(tenantId);
    if (!t) return reply.status(404).send({ error: 'Tenant not found.' });
    return getTenantRemappingImpact(tenantId);
  });

  server.put('/api/itflow/mappings', async (request, reply) => {
    const body = (request.body || {}) as {
      assignments?: any[];
      url?: string;
      apiKey?: string;
      allowSelfSigned?: boolean;
      markSetupCompleted?: boolean;
      triggerInitialSync?: boolean;
    };
    if (!Array.isArray(body.assignments)) {
      return reply.status(400).send({ error: 'assignments array is required.' });
    }
    const badAssignment = body.assignments.find(
      (a: any) => !a || typeof a !== 'object' || !['link', 'create_new', 'disable'].includes(String(a.action))
    );
    if (badAssignment) {
      return reply.status(400).send({
        error: `Unknown mapping action '${String(badAssignment?.action ?? '')}'. Use 'link', 'create_new' or 'disable'.`
      });
    }
    if (body.url !== undefined || body.apiKey !== undefined) {
      if (!requireStepUpMfaIfEnforced(request, reply, null)) return;
      const safeCheck = await resolveSafeItflowOverrideCreds(body);
      if (!safeCheck.ok) {
        return reply.status(safeCheck.status).send({ success: false, error: safeCheck.message });
      }
    }
    try {
      const mappingResult = await applyItflowMappings(body.assignments, {
        url: body.url,
        apiKey: body.apiKey,
        allowSelfSigned: body.allowSelfSigned
      });
      if (body.markSetupCompleted) {
        db.prepare('UPDATE settings SET itflow_enabled = 1, itflow_setup_completed = 1 WHERE id = 1').run();
      }
      let syncResult: any = null;
      if (body.triggerInitialSync) {
        syncResult = await syncAllItflowAssets({ force: false });
      }
      return { success: true, mappingResult, syncResult };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Failed to apply ITFlow mappings.' });
    }
  });

  server.post('/api/itflow/sync-assets', async (request, reply) => {
    const body = (request.body || {}) as { force?: boolean; tenantId?: string };
    try {
      const res = await syncAllItflowAssets({ force: Boolean(body.force), tenantId: body.tenantId });
      return { success: true, ...res };
    } catch (err: any) {
      return reply.status(500).send({ success: false, error: err?.message || 'ITFlow asset sync failed.' });
    }
  });

  server.post('/api/itflow/sync-tickets', async (request, reply) => {
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Technician privileges required.' });
    }
    const body = (request.body || {}) as { localTicketId?: string };
    try {
      const res = await pullItflowTicketUpdates({ localTicketId: body.localTicketId });
      return { success: res.ok, ...res };
    } catch (err: any) {
      return reply.status(500).send({ success: false, error: err?.message || 'ITFlow ticket pull failed.' });
    }
  });

  server.post('/api/psa/webhook', async (request, reply) => {
    const rate = checkRateLimit(`psa-wh:${request.ip}`, 60, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many webhook requests', retryAfterSec: rate.retryAfterSec });
    }
    const providedSecret = String(request.headers['x-vitrine-webhook-secret'] || '').trim();
    const settings = (db.prepare('SELECT psa_webhook_secret FROM settings WHERE id = 1').get() || {}) as any;
    const expectedSecret = decryptVaultSecret(settings.psa_webhook_secret);

    // Webhook endpoint refuses cookie auth; requires HMAC/shared webhook secret
    if (!providedSecret || !expectedSecret || !constantTimeEquals(providedSecret, expectedSecret)) {
      return reply.status(401).send({ error: 'Invalid or missing x-vitrine-webhook-secret header' });
    }

    const body = (request.body || {}) as {
      provider?: string;
      ticket_number?: string;
      external_ticket_id?: string | number;
      ticket_id?: string | number;
      status?: string | number;
      ticket_status?: string | number;
      priority?: string;
      ticket_priority?: string;
      title?: string;
      ticket_subject?: string;
      reply?: string;
      ticket_reply?: string;
      body?: string;
      note_type?: string;
      ticket_reply_type?: string;
      author?: string;
      external_reply_id?: string | number;
      ticket_reply_id?: string | number;
    };

    const extTicketId = String(body.external_ticket_id ?? body.ticket_id ?? '').trim();
    let matched: any = null;
    if (body.ticket_number) {
      matched = db.prepare('SELECT * FROM psa_tickets WHERE ticket_number = ?').get(String(body.ticket_number).trim());
    }
    if (!matched && extTicketId) {
      const explicitProvider = String(body.provider || '').trim().toLowerCase();
      matched = explicitProvider
        ? db
            .prepare('SELECT * FROM psa_tickets WHERE LOWER(external_provider) = ? AND external_ticket_id = ? LIMIT 1')
            .get(explicitProvider, extTicketId)
        : db
            .prepare(
              "SELECT * FROM psa_tickets WHERE external_ticket_id = ? ORDER BY CASE WHEN external_provider = 'itflow' THEN 0 ELSE 1 END, updated_at DESC LIMIT 1"
            )
            .get(extTicketId);
    }

    const rawStatus = body.status ?? body.ticket_status;
    const mappedStatus = rawStatus !== undefined && String(rawStatus).trim() !== '' ? mapItflowStatusToVitrine(rawStatus) : null;
    const rawPriority = body.priority ?? body.ticket_priority;
    const nextTitle = String(body.title ?? body.ticket_subject ?? '').trim();

    if (matched) {
      db.prepare(
        `UPDATE psa_tickets
         SET status = COALESCE(?, status),
             priority = COALESCE(?, priority),
             title = COALESCE(NULLIF(?, ''), title),
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      ).run(mappedStatus, rawPriority ? String(rawPriority).trim() : null, nextTitle, matched.id);
    }

    let noteId: string | null = null;
    const rawReply = String(body.reply ?? body.ticket_reply ?? body.body ?? '').trim();
    if (matched && rawReply) {
      const extReplyId = String(body.external_reply_id ?? body.ticket_reply_id ?? '').trim();
      const dup = extReplyId
        ? db.prepare('SELECT id FROM psa_ticket_notes WHERE ticket_id = ? AND external_reply_id = ?').get(matched.id, extReplyId)
        : db
            .prepare("SELECT id FROM psa_ticket_notes WHERE ticket_id = ? AND body = ? AND COALESCE(external_reply_id, '') = '' LIMIT 1")
            .get(matched.id, rawReply);
      if (!dup) {
        noteId = `note-wh-${crypto.randomUUID().slice(0, 8)}`;
        const rawType = String(body.note_type ?? body.ticket_reply_type ?? '').toLowerCase();
        const noteType: 'Internal' | 'Public' = rawType === 'public' || rawType === 'client' ? 'Public' : 'Internal';
        db.prepare(
          `INSERT INTO psa_ticket_notes (id, ticket_id, author, note_type, body, time_worked_sec, synced_external, external_reply_id)
           VALUES (?, ?, ?, ?, ?, 0, 1, ?)`
        ).run(noteId, matched.id, String(body.author || 'ITFlow').trim(), noteType, rawReply, extReplyId || null);
      }
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, 'itflow_webhook', ?, 'PSA Webhook Ingested', ?)
    `).run(
      `aud-wh-${crypto.randomUUID()}`,
      matched?.device_id || null,
      `Ticket ${matched?.ticket_number || extTicketId || body.ticket_number || 'unknown'} updated -> ${mappedStatus || 'ack'}${noteId ? ' (+note)' : ''}`
    );
    return { success: true, received: true, ticketId: matched?.id || null, mappedStatus, noteId };
  });

  // ============================================================================
  // Outbound SMTP Test, Code Signing Verification & Reverse Proxy Probe
  // ============================================================================
  server.post('/api/smtp/test', async (request, reply) => {
    const body = (request.body || {}) as {
      host?: string;
      port?: number | string;
      user?: string;
      pass?: string;
      from?: string;
      to?: string;
      tls?: boolean;
      secure?: boolean;
      verifyOnly?: boolean;
      mode?: string;
    };
    const stored = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const { sendAlertEmail, verifySmtpConnection, validateSmtpTargetHost } = await import(
      '../../services/smtp/index.js'
    );

    const host = body.host !== undefined ? String(body.host).trim() : String(stored.smtp_host || '').trim();
    const port = parseInt(String(body.port ?? stored.smtp_port ?? 587), 10) || 587;
    if (!host) {
      return reply.status(400).send({ success: false, error: 'SMTP host is required.' });
    }
    if (port < 1 || port > 65535) {
      return reply.status(400).send({ success: false, error: 'Invalid SMTP port.' });
    }
    const targetValidation = validateSmtpTargetHost(host);
    if (!targetValidation.valid) {
      return reply.status(400).send({ success: false, error: targetValidation.reason || 'Unsafe SMTP host.' });
    }
    const smtpSafety = await validateOutboundHostSafety(host, {
      allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
      allowPrivateLan: true
    });
    if (!smtpSafety.safe) {
      return reply.status(400).send({ success: false, error: smtpSafety.reason || 'SMTP host blocked by outbound safety policy.' });
    }

    const storedHost = String(stored.smtp_host || '').trim().toLowerCase();
    const hasExplicitPass = body.pass !== undefined && String(body.pass) !== '' && !isMaskedSecret(String(body.pass));
    if (!hasExplicitPass && stored.smtp_pass && storedHost && host.toLowerCase() !== storedHost) {
      return reply.status(400).send({
        success: false,
        error:
          'Stored SMTP password cannot be reused against a different SMTP host. Enter the password explicitly or keep the saved SMTP host.'
      });
    }

    const user = body.user !== undefined ? String(body.user).trim() : String(stored.smtp_user || '').trim();
    const pass = hasExplicitPass ? String(body.pass) : decryptVaultSecret(stored.smtp_pass);
    const from =
      body.from !== undefined && String(body.from).trim()
        ? String(body.from).trim()
        : stored.smtp_from || 'alerts@vitrine.local';
    const tls = body.tls !== undefined ? Boolean(body.tls) : Boolean(stored.smtp_tls ?? 1);
    const secure = body.secure !== undefined ? Boolean(body.secure) : port === 465;

    if (Boolean(body.verifyOnly) || body.mode === 'verify') {
      const verifyRes = await verifySmtpConnection({ host, port, user, pass, from, tls, secure } as any);
      return {
        success: verifyRes.success,
        mode: 'verify',
        latencyMs: verifyRes.latencyMs,
        message: verifyRes.success
          ? `SMTP connection and credentials verified for ${host}:${port}${user ? ` (${user})` : ''} (${verifyRes.latencyMs ?? 0}ms).`
          : `SMTP verification failed: ${verifyRes.error}`,
        error: verifyRes.error,
        timestamp: new Date().toISOString()
      };
    }

    const to = String(body.to || '').trim() || request.auth?.user.email || stored.letsencrypt_email || from;

    const result = await sendAlertEmail(
      { host, port, user, pass, from, tls, secure } as any,
      {
        to,
        subject: `${String(stored.brand_name || '').trim() || 'Vitrine RMM'} test email`,
        headline: 'Email delivery is working',
        bodyContent: `This test message confirms that ${
          String(stored.brand_name || '').trim() || 'Vitrine RMM'
        } can send email alerts through your mail server.`,
        severity: 'Info'
      }
    );

    return {
      success: result.success,
      mode: 'send',
      recipient: to,
      message: result.success
        ? `Test email dispatched to ${to} via ${host}:${port}. MessageID: ${result.messageId}`
        : `SMTP dispatch error: ${result.error}`,
      error: result.error,
      timestamp: new Date().toISOString()
    };
  });

  // Safe Admin Code Signing Test (Never reads arbitrary client-supplied host file paths!)
  server.post('/api/signing/sign', async () => {
    const settings = (db.prepare('SELECT code_signing_enabled, code_signing_url FROM settings WHERE id = 1').get() || {}) as any;
    if (!settings.code_signing_enabled || !String(settings.code_signing_url || '').trim()) {
      return {
        reachable: false,
        endpoint: String(settings.code_signing_url || ''),
        latencyMs: 0,
        error: 'Code signing is disabled or no signing URL is configured.'
      };
    }
    const probe = await codeSigningService.testConnection();
    return probe;
  });

  server.post('/api/code-signing/test', async (request, reply) => {
    const body = (request.body || {}) as {
      url?: string;
      apiKey?: string;
      authMode?: 'none' | 'bearer' | 'x_api_key' | 'custom_header';
      customHeader?: string;
      allowSelfSigned?: boolean;
    };
    const settings = (db.prepare('SELECT code_signing_enabled, code_signing_url FROM settings WHERE id = 1').get() || {}) as any;
    const storedUrl = String(settings.code_signing_url || codeSigningService.getEndpoint() || '').trim();

    let probe: { reachable: boolean; authenticated: boolean; endpoint: string; latencyMs: number; error?: string };

    if (body.url && String(body.url).trim()) {
      const candidateUrl = String(body.url).trim();
      let parsedCandidate: URL;
      try {
        parsedCandidate = new URL(candidateUrl);
        if (parsedCandidate.protocol !== 'http:' && parsedCandidate.protocol !== 'https:') {
          return reply.status(400).send({ success: false, reachable: false, authenticated: false, error: 'Invalid code signing URL protocol.' });
        }
      } catch {
        return reply.status(400).send({ success: false, reachable: false, authenticated: false, error: 'Invalid code signing URL.' });
      }

      // CodeSigningService.testConnection already isolates stored API keys to exact origin matches only
      probe = await codeSigningService.testConnection({
        url: candidateUrl,
        apiKey: body.apiKey,
        authMode: body.authMode,
        customHeader: body.customHeader,
        allowSelfSigned: body.allowSelfSigned
      });
    } else if (!settings.code_signing_enabled || !storedUrl) {
      probe = {
        reachable: false,
        authenticated: false,
        endpoint: storedUrl,
        latencyMs: 0,
        error: 'Code signing is disabled or no signing URL is configured.'
      };
    } else {
      probe = await codeSigningService.testConnection({
        apiKey: body.apiKey,
        authMode: body.authMode,
        customHeader: body.customHeader,
        allowSelfSigned: body.allowSelfSigned
      });
    }

    const pipeline = await installerGenerator.runSigningPipeline({
      os: 'windows',
      mode: 'permanent'
    });
    const ok = Boolean(probe.reachable && probe.authenticated);
    return {
      success: ok,
      reachable: probe.reachable,
      authenticated: probe.authenticated,
      endpoint: probe.endpoint || body.url || codeSigningService.getEndpoint(),
      latencyMs: probe.latencyMs,
      error: probe.error,
      hsmStatus: ok
        ? `Online (${probe.latencyMs}ms RTT)`
        : probe.reachable
          ? `Auth Rejected (${probe.error || 'Authentication failed'})`
          : `Unreachable (${probe.error || 'No signing endpoint configured'})`,
      ms2AutoUpdateProtection: ok
        ? 'Active (Signing server reachable for MS2 binary & wrapper Authenticode stamping)'
        : 'Standby (Unsigned fallback unless strict verification is enforced)',
      pipeline
    };
  });

  server.post('/api/signing/test-sign', async () => {
    return codeSigningService.runLiveTestSign();
  });

  server.post(
    '/api/proxy-tls/upload-probe',
    {
      bodyLimit: 32 * 1024 * 1024,
      onRequest: async (request) => {
        (request as any).__uploadProbeStartedAt = Date.now();
      }
    },
    async (request) => {
      const started = Number((request as any).__uploadProbeStartedAt || Date.now());
      let byteLength = 0;
      if (Buffer.isBuffer(request.body)) {
        byteLength = request.body.length;
      } else if (typeof request.body === 'string') {
        byteLength = Buffer.byteLength(request.body);
      } else if (request.body && typeof request.body === 'object') {
        byteLength = Buffer.byteLength(JSON.stringify(request.body));
      }
      const elapsedMs = Math.max(1, Date.now() - started);
      return {
        success: true,
        bytesReceived: byteLength,
        durationMs: elapsedMs,
        throughputMbps: Number(((byteLength / (1024 * 1024)) / (elapsedMs / 1000)).toFixed(2))
      };
    }
  );

  server.get('/api/proxy-tls/download-probe', async (request, reply) => {
    const query = (request.query || {}) as { sizeMb?: string };
    const sizeMb = Math.max(1, Math.min(20, Number(query.sizeMb) || 5));
    const totalBytes = sizeMb * 1024 * 1024;
    reply.header('Content-Type', 'application/octet-stream');
    reply.header('Content-Length', String(totalBytes));
    reply.header('Cache-Control', 'no-store, no-transform');
    reply.header('X-Accel-Buffering', 'no');
    const chunk = crypto.randomBytes(64 * 1024);
    const buf = Buffer.allocUnsafe(totalBytes);
    for (let offset = 0; offset < totalBytes; offset += chunk.length) {
      chunk.copy(buf, offset, 0, Math.min(chunk.length, totalBytes - offset));
    }
    return reply.send(buf);
  });

  server.get('/api/proxy-tls/timeout-probe', async (request, reply) => {
    const query = (request.query || {}) as { seconds?: string };
    const holdSec = Math.max(1, Math.min(70, Number(query.seconds) || 10));
    reply.hijack();
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    const started = Date.now();
    reply.raw.write(`data: ${JSON.stringify({ tick: 0, elapsedSec: 0, targetSec: holdSec })}\n\n`);
    await new Promise<void>((resolve) => {
      let elapsed = 0;
      const timer = setInterval(() => {
        elapsed += 1;
        try {
          reply.raw.write(`data: ${JSON.stringify({ tick: elapsed, elapsedSec: elapsed, targetSec: holdSec })}\n\n`);
        } catch {
          clearInterval(timer);
          resolve();
          return;
        }
        if (elapsed >= holdSec) {
          clearInterval(timer);
          try {
            reply.raw.write(`data: ${JSON.stringify({ done: true, durationMs: Date.now() - started, targetSec: holdSec })}\n\n`);
            reply.raw.end();
          } catch {}
          resolve();
        }
      }, 1000);
      request.raw.on('close', () => {
        clearInterval(timer);
        resolve();
      });
    });
    return reply;
  });

  server.post('/api/proxy-tls/test', async (request) => {
    const body = (request.body || {}) as {
      tls_mode?: string;
      reverse_proxy_type?: string;
      custom_domain?: string;
      quicksupport_custom_domain?: string;
    };
    const checks: Array<{ name: string; status: 'pass' | 'warn' | 'fail'; detail: string }> = [];

    const { proto: forwardedProto, host: safeHost } = resolveSafeRequestOriginParts(request);
    const trustProxyEnabled = process.env.VITRINE_TRUST_PROXY === 'true';
    const hasForwardedProto = Boolean(request.headers['x-forwarded-proto']);
    const expectedReverseProxy = (body.tls_mode || 'reverse_proxy') === 'reverse_proxy';
    let protoStatus: 'pass' | 'warn' | 'fail' = 'pass';
    let protoDetail = `Active request received via ${forwardedProto.toUpperCase()} (${safeHost})`;
    if (hasForwardedProto && !trustProxyEnabled) {
      protoStatus = 'fail';
      protoDetail = `Proxy sent X-Forwarded-Proto (${String(request.headers['x-forwarded-proto'])}), but VITRINE_TRUST_PROXY=true is not enabled on the server.`;
    } else if (expectedReverseProxy && forwardedProto !== 'https') {
      protoStatus = 'warn';
      protoDetail = `Reverse Proxy TLS mode is selected, but the request arrived as HTTP (${safeHost}). Ensure the proxy terminates TLS and sets X-Forwarded-Proto: https.`;
    }
    checks.push({
      name: 'Control Plane HTTP / X-Forwarded-Proto Inspection',
      status: protoStatus,
      detail: protoDetail
    });

    if (body.custom_domain && !body.custom_domain.includes('localhost')) {
      const domainProbe = await probeNetworkEndpoint({
        ipOrHost: body.custom_domain,
        protocol: 'https_tls_cert'
      });
      checks.push({
        name: `Primary Domain Reachability (${body.custom_domain})`,
        status: domainProbe.reachable ? 'pass' : 'warn',
        detail: domainProbe.detail
      });
    } else {
      checks.push({
        name: 'Local First-Setup Access',
        status: 'pass',
        detail: 'Accessed directly via local socket; configure external domain when deploying reverse proxy.'
      });
    }

    if (body.quicksupport_custom_domain && !body.quicksupport_custom_domain.includes('localhost')) {
      const qsProbe = await probeNetworkEndpoint({
        ipOrHost: body.quicksupport_custom_domain,
        protocol: 'https_tls_cert'
      });
      checks.push({
        name: `QuickSupport Public Domain (${body.quicksupport_custom_domain})`,
        status: qsProbe.reachable ? 'pass' : 'warn',
        detail: qsProbe.detail
      });
    }

    return {
      success: checks.every((c) => c.status !== 'fail'),
      tlsMode: body.tls_mode || 'reverse_proxy',
      proxyType: body.reverse_proxy_type || 'nginx',
      checks
    };
  });

  server.post('/api/proxy-tls/extract-pin', async (request, reply) => {
    const body = (request.body || {}) as { urlOrHost?: string };
    const settings = (db.prepare('SELECT custom_domain FROM settings WHERE id = 1').get() || {}) as {
      custom_domain?: string;
    };
    const { host: reqHost } = resolveSafeRequestOriginParts(request);
    const target = String(body.urlOrHost || settings.custom_domain || reqHost || '').trim();
    if (!target) {
      return reply.status(400).send({ error: 'Provide a domain, hostname, or HTTPS URL to inspect.' });
    }
    try {
      const result = await extractServerSpkiPin(target);
      return { success: true, ...result };
    } catch (err: any) {
      return reply.status(400).send({
        success: false,
        error: err?.message || 'Failed to inspect server TLS certificate.'
      });
    }
  });

  // ============================================================================
  // Network Topology & Specialty Appliances (Encrypted Tokens + Real Probes)
  // ============================================================================
  server.get('/api/discovery/topology', async (request, reply) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    const qTenantRaw = String((request.query as { tenantId?: string } | undefined)?.tenantId || '').trim();
    const filterTenantId = qTenantRaw && qTenantRaw !== 'all' ? qTenantRaw : null;
    if (filterTenantId && !canUserAccessTenant(user, filterTenantId)) {
      return reply.status(403).send({ error: 'Forbidden for requested client scope.' });
    }
    const effectiveAllowed: string[] | null = filterTenantId ? [filterTenantId] : allowedTenants;

    const portRows = effectiveAllowed === null
      ? (db.prepare('SELECT * FROM topology_ports ORDER BY port ASC').all() as any[])
      : effectiveAllowed.length === 0
        ? []
        : (db
            .prepare(
              `SELECT * FROM topology_ports WHERE tenant_id IN (${effectiveAllowed.map(() => '?').join(',')}) ORDER BY port ASC`
            )
            .all(...effectiveAllowed) as any[]);
    const subnetRowsRaw = db.prepare('SELECT * FROM topology_subnets ORDER BY subnet ASC').all() as any[];
    const subnetRows =
      effectiveAllowed === null
        ? subnetRowsRaw
        : effectiveAllowed.length === 0
          ? []
          : (() => {
              const allowedSiteSubnets = new Set(
                (
                  db
                    .prepare(`SELECT subnet FROM sites WHERE tenant_id IN (${effectiveAllowed.map(() => '?').join(',')})`)
                    .all(...effectiveAllowed) as Array<{ subnet?: string }>
                )
                  .map((s) => s.subnet)
                  .filter(Boolean)
              );
              return subnetRowsRaw.filter((s) =>
                s.tenant_id
                  ? effectiveAllowed.includes(s.tenant_id)
                  : Boolean(s.subnet && allowedSiteSubnets.has(s.subnet))
              );
            })();
    const firstSwitch = portRows[0];

    const linkRows = (db.prepare('SELECT * FROM network_topology_links ORDER BY protocol ASC, target_name ASC').all() as any[]).filter((l) =>
      effectiveAllowed === null
        ? true
        : Boolean(l.tenant_id) && effectiveAllowed.includes(l.tenant_id)
    );

    return {
      coreSwitch: {
        name: firstSwitch?.switch_name || 'No Managed Switch Enrolled Yet',
        ip: firstSwitch?.switch_ip || '0.0.0.0',
        ports: portRows.map((p) => ({
          id: p.id,
          port: p.port,
          vlan: p.vlan,
          status: p.status,
          speed: p.speed,
          lldpNeighbor: p.lldp_neighbor
        }))
      },
      discoveredSubnets: subnetRows.map((s) => ({
        id: s.id,
        subnet: s.subnet,
        probeHost: s.probe_host,
        totalDiscovered: s.total_discovered,
        unmanaged: s.unmanaged,
        lastScanned: s.last_scanned
      })),
      topologyLinks: linkRows.map((l) => ({
        id: l.id,
        tenantId: l.tenant_id,
        sourceDeviceId: l.source_device_id,
        sourceName: l.source_name,
        sourceIp: l.source_ip,
        sourcePort: l.source_port,
        targetName: l.target_name,
        targetIp: l.target_ip,
        targetMac: l.target_mac,
        targetPort: l.target_port,
        protocol: l.protocol,
        vlan: l.vlan,
        speedMbps: l.speed_mbps,
        discoveredViaRelayId: l.discovered_via_relay_id,
        discoveredAt: l.discovered_at
      }))
    };
  });

  const handleSubnetScan = async (request: FastifyRequest, reply: FastifyReply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      subnet?: string;
      probeHost?: string;
      snmpCommunity?: string;
      tenantId?: string;
      tenant_id?: string;
      site_id?: string;
      relay_device_id?: string;
      relayDeviceId?: string;
    };
    const allowedTenants = getAllowedTenantIds(user);
    const requestedTenantId = String(body.tenantId || body.tenant_id || '').trim() || null;
    const effectiveRelayId = String(body.relay_device_id || body.relayDeviceId || '').trim() || null;
    let relayTenantId: string | null = null;
    if (effectiveRelayId) {
      const relayRow = db
        .prepare('SELECT tenant_id FROM devices WHERE id = ?')
        .get(effectiveRelayId) as { tenant_id?: string | null } | undefined;
      relayTenantId = relayRow?.tenant_id || null;
    }
    const targetTenantId: string | null =
      requestedTenantId || relayTenantId || (allowedTenants && allowedTenants.length > 0 ? allowedTenants[0] : null);
    if (!canUserAccessTenant(user, targetTenantId)) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }
    const relayAuth = validateRelayDeviceTenantAccess(effectiveRelayId, targetTenantId, user);
    if (!relayAuth.ok) {
      return reply.status(relayAuth.status).send({ error: relayAuth.error });
    }
    const scanTenantId =
      targetTenantId ||
      (db.prepare('SELECT id FROM tenants ORDER BY created_at ASC LIMIT 1').get() as { id?: string } | undefined)?.id ||
      'default';
    const deriveLanSlash24 = (ipRaw: unknown): string | null => {
      const ip = String(ipRaw || '').trim();
      const parts = ip.split('.');
      if (parts.length !== 4) return null;
      const nums = parts.map((p) => Number(p));
      if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
      if (nums[0] === 0 || nums[0] === 127 || nums[0] >= 224) return null;
      if (nums[0] === 169 && nums[1] === 254) return null;
      return `${nums[0]}.${nums[1]}.${nums[2]}.0/24`;
    };

    const upsertTopologySubnet = (
      tId: string | null,
      cleanSubnet: string,
      probeHostLabel: string,
      hosts: any[]
    ) => {
      const existingSubnet = db
        .prepare("SELECT id FROM topology_subnets WHERE subnet = ? AND COALESCE(tenant_id, '') = COALESCE(?, '') LIMIT 1")
        .get(cleanSubnet, tId) as { id: string } | undefined;
      const unmanagedCount = hosts.filter((h: any) => !h.managed && !h.matchedDeviceId).length;
      if (existingSubnet) {
        db.prepare(
          'UPDATE topology_subnets SET tenant_id = COALESCE(tenant_id, ?), probe_host = ?, total_discovered = ?, unmanaged = ?, last_scanned = CURRENT_TIMESTAMP WHERE id = ?'
        ).run(tId, probeHostLabel, hosts.length, unmanagedCount, existingSubnet.id);
      } else {
        db.prepare(
          'INSERT INTO topology_subnets (id, tenant_id, subnet, probe_host, total_discovered, unmanaged, last_scanned) VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)'
        ).run(`ts-${crypto.randomUUID().slice(0, 8)}`, tId, cleanSubnet, probeHostLabel, hosts.length, unmanagedCount);
      }
      return unmanagedCount;
    };

    let discoveredHosts: any[] = [];
    const scannedSubnets: string[] = [];
    let scanMeta: { mode?: string; relayHostname?: string | null; failoverUsed?: boolean } = {};
    let totalUnmanaged = 0;

    if (body.subnet && body.subnet.trim()) {
      const cleanSubnet = body.subnet.trim();
      try {
        const scanRes = await scanSubnetViaRelayOrDirect({
          tenantId: scanTenantId,
          siteId: body.site_id || null,
          relayDeviceId: effectiveRelayId,
          cidr: cleanSubnet,
          community: body.snmpCommunity || 'public',
          autoRegister: true
        });
        discoveredHosts = scanRes.discovered;
        scannedSubnets.push(cleanSubnet);
        scanMeta = {
          mode: scanRes.mode,
          relayHostname: scanRes.relayHostname,
          failoverUsed: scanRes.failoverUsed
        };
        const probeHostLabel = scanMeta.relayHostname || body.probeHost || 'Direct Server';
        totalUnmanaged += upsertTopologySubnet(scanTenantId, cleanSubnet, probeHostLabel, discoveredHosts);
      } catch (err: any) {
        return reply.status(400).send({ error: err?.message || 'Invalid subnet CIDR' });
      }
    } else {
      const scopeTenants: string[] = requestedTenantId
        ? [requestedTenantId]
        : allowedTenants !== null
          ? allowedTenants
          : (db.prepare('SELECT id FROM tenants ORDER BY created_at ASC').all() as Array<{ id: string }>).map((t) => t.id);

      const targets: Array<{ tenantId: string; subnet: string; relayDeviceId: string | null }> = [];
      const seenKeys = new Set<string>();
      const addTarget = (tId: string | null | undefined, cidr: string | null | undefined, rId: string | null) => {
        const cleanT = String(tId || '').trim();
        const cleanC = String(cidr || '').trim();
        if (!cleanT || !cleanC || !/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(cleanC)) return;
        const key = `${cleanT}|${cleanC}`;
        if (seenKeys.has(key) || targets.length >= 6) return;
        seenKeys.add(key);
        targets.push({ tenantId: cleanT, subnet: cleanC, relayDeviceId: rId });
      };

      if (scopeTenants.length > 0) {
        const ph = scopeTenants.map(() => '?').join(',');
        const existingSubnets = db
          .prepare(`SELECT tenant_id, subnet FROM topology_subnets WHERE tenant_id IN (${ph}) ORDER BY last_scanned DESC`)
          .all(...scopeTenants) as Array<{ tenant_id: string; subnet: string }>;
        for (const s of existingSubnets) addTarget(s.tenant_id, s.subnet, effectiveRelayId);

        const siteSubnets = db
          .prepare(`SELECT tenant_id, subnet FROM sites WHERE tenant_id IN (${ph})`)
          .all(...scopeTenants) as Array<{ tenant_id: string; subnet: string }>;
        for (const s of siteSubnets) addTarget(s.tenant_id, s.subnet, effectiveRelayId);

        const onlineDevices = db
          .prepare(
            `SELECT id, tenant_id, hostname, ip_address, status FROM devices
             WHERE tenant_id IN (${ph})
               AND COALESCE(lifecycle_state, 'active') = 'active'
               AND LOWER(COALESCE(device_role, '')) != 'quicksupport'`
          )
          .all(...scopeTenants) as Array<{ id: string; tenant_id: string; hostname: string; ip_address: string; status: string }>;
        for (const d of onlineDevices) {
          if (d.status !== 'online' && !agentSocketHub.isConnected(d.id)) continue;
          const derived = deriveLanSlash24(d.ip_address);
          if (derived) addTarget(d.tenant_id, derived, effectiveRelayId || d.id);
        }
      }

      if (targets.length === 0) {
        return {
          success: true,
          discoveredHosts: [],
          scannedSubnets: [],
          message: 'No online agents or registered subnets found for the selected client. Enter a subnet CIDR or bring an agent online.'
        };
      }

      for (const tgt of targets) {
        try {
          const scanRes = await scanSubnetViaRelayOrDirect({
            tenantId: tgt.tenantId,
            siteId: body.site_id || null,
            relayDeviceId: tgt.relayDeviceId,
            cidr: tgt.subnet,
            community: body.snmpCommunity || 'public',
            autoRegister: true
          });
          scannedSubnets.push(tgt.subnet);
          discoveredHosts.push(...scanRes.discovered);
          scanMeta = {
            mode: scanRes.mode,
            relayHostname: scanRes.relayHostname || scanMeta.relayHostname || null,
            failoverUsed: scanRes.failoverUsed || scanMeta.failoverUsed || false
          };
          const probeHostLabel = scanRes.relayHostname || body.probeHost || 'Direct Server';
          totalUnmanaged += upsertTopologySubnet(tgt.tenantId, tgt.subnet, probeHostLabel, scanRes.discovered);
        } catch {
          // Continue sweeping other subnets if one fails
        }
      }
    }

    const summaryMsg =
      scannedSubnets.length > 0
        ? `Swept ${scannedSubnets.length} subnet${scannedSubnets.length === 1 ? '' : 's'} (${scannedSubnets.join(', ')}) via ${scanMeta.relayHostname || 'direct'}: ${discoveredHosts.length} active host(s), ${totalUnmanaged} unmanaged.`
        : 'Subnet sweep completed with no scannable subnets.';

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Network Subnet Discovery Sweep', ?)
    `).run(
      `aud-net-${crypto.randomUUID()}`,
      getActorUsername(request),
      summaryMsg
    );

    return { success: true, discoveredHosts, scannedSubnets, ...scanMeta, message: summaryMsg };
  };
  server.post('/api/discovery/scan', handleSubnetScan);
  server.post('/api/network-appliances/scan-subnet', handleSubnetScan);

  server.post('/api/discovery/ports', async (request, reply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      switchName?: string;
      switchIp?: string;
      port?: string;
      vlan?: number;
      speed?: string;
      status?: string;
      lldpNeighbor?: string;
      tenantId?: string;
      tenant_id?: string;
    };
    const targetTenantId = String(body.tenantId || body.tenant_id || '').trim() || null;
    if (targetTenantId) {
      if (!isTechnicianOrAbove(user?.role) || !canUserAccessTenant(user, targetTenantId)) {
        return reply.status(403).send({ error: 'Forbidden for target client scope.' });
      }
    } else if (getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden: global switch topology management requires unrestricted access.' });
    }
    if (!body.port) return reply.status(400).send({ error: 'Port identifier is required.' });
    const id = `tp-${crypto.randomUUID().slice(0, 6)}`;
    db.prepare(`
      INSERT INTO topology_ports (id, tenant_id, switch_name, switch_ip, port, vlan, status, speed, lldp_neighbor)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      targetTenantId,
      body.switchName || 'Managed Core Switch',
      body.switchIp || '10.0.0.1',
      body.port,
      Number(body.vlan || 1),
      body.status || 'Up',
      body.speed || '1000 Mbps',
      body.lldpNeighbor || 'Unidentified LLDP Peer'
    );
    return { success: true, id };
  });

  const formatApplianceForResponse = (r: any) => {
    const copy = { ...r };
    copy.vendor_api_token_masked = maskSecretValue(
      copy.vendor_api_token_encrypted || copy.api_token_encrypted || copy.vendor_api_token_masked
    );
    copy.snmp_community_masked = maskSecretValue(copy.snmp_community_encrypted);
    copy.has_redfish_password = Boolean(copy.redfish_password_encrypted);
    copy.redfish_metrics = safeJsonParse<Record<string, unknown>>(copy.redfish_metrics_json, {});
    delete copy.vendor_api_token_encrypted;
    delete copy.api_token_encrypted;
    delete copy.snmp_community_encrypted;
    delete copy.snmp_v3_auth_key_encrypted;
    delete copy.snmp_v3_priv_key_encrypted;
    delete copy.redfish_password_encrypted;
    copy.metrics = safeJsonParse<Record<string, unknown>>(copy.metrics_json, {});
    return copy;
  };

  const validateApplianceNetworkFields = async (fields: {
    ip_address?: string;
    vendor_api_endpoint?: string | null;
    redfish_url?: string | null;
  }): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (fields.ip_address !== undefined) {
      const parsedTargetHost = extractHostFromAddress(fields.ip_address);
      if (!parsedTargetHost) {
        return { ok: false, error: 'Invalid IP address or hostname format.' };
      }
      const hostCheck = await validateOutboundHostSafety(parsedTargetHost, {
        allowLoopback: false,
        allowPrivateLan: true
      });
      if (!hostCheck.safe) {
        return { ok: false, error: hostCheck.reason || 'Blocked unsafe or restricted appliance target.' };
      }
    }

    if (fields.vendor_api_endpoint !== undefined && String(fields.vendor_api_endpoint || '').trim() !== '') {
      const epRaw = String(fields.vendor_api_endpoint).trim();
      if (!isValidOutboundHttpUrl(epRaw)) {
        return { ok: false, error: 'Vendor API endpoint must be a valid http:// or https:// URL.' };
      }
      const epCheck = await validateOutboundHostSafety(new URL(epRaw).hostname, {
        allowLoopback: false,
        allowPrivateLan: true
      });
      if (!epCheck.safe) {
        return { ok: false, error: epCheck.reason || 'Blocked unsafe vendor API endpoint.' };
      }
    }

    if (fields.redfish_url !== undefined && String(fields.redfish_url || '').trim() !== '') {
      const rfRaw = String(fields.redfish_url).trim();
      if (!isValidOutboundHttpUrl(rfRaw)) {
        return { ok: false, error: 'Redfish URL must use http:// or https://.' };
      }
      const rfCheck = await validateOutboundHostSafety(new URL(rfRaw).hostname, {
        allowLoopback: false,
        allowPrivateLan: true
      });
      if (!rfCheck.safe) {
        return { ok: false, error: rfCheck.reason || 'This Redfish URL is not permitted by outbound security policy.' };
      }
    }

    return { ok: true };
  };

  server.get('/api/discovery/appliances', async (request, reply) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const qTenantRaw = String((request.query as { tenantId?: string } | undefined)?.tenantId || '').trim();
    const filterTenantId = qTenantRaw && qTenantRaw !== 'all' ? qTenantRaw : null;
    if (filterTenantId && !canUserAccessTenant(user, filterTenantId)) {
      return reply.status(403).send({ error: 'Forbidden for requested client scope.' });
    }
    const rows = db
      .prepare(`
        SELECT a.*, t.name as tenant_name, s.name as site_name
        FROM network_appliances a
        LEFT JOIN tenants t ON a.tenant_id = t.id
        LEFT JOIN sites s ON a.site_id = s.id
        ORDER BY a.name ASC
      `)
      .all() as any[];

    return rows
      .filter((r) => {
        if (filterTenantId) return r.tenant_id === filterTenantId;
        return r.tenant_id ? canUserAccessTenant(user, r.tenant_id) : isGlobalUser;
      })
      .map(formatApplianceForResponse);
  });

  server.post('/api/discovery/appliances', async (request, reply) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    const body = (request.body || {}) as {
      name?: string;
      appliance_type?: string;
      manufacturer?: string;
      model?: string;
      vendor_model?: string;
      ip_address?: string;
      mac_address?: string;
      snmp_version?: string;
      snmp_port?: number;
      snmp_community?: string;
      snmp_v3_username?: string;
      snmp_v3_user?: string;
      snmp_v3_auth_proto?: string;
      snmp_v3_auth_protocol?: string;
      snmp_v3_auth_key?: string;
      snmp_v3_priv_proto?: string;
      snmp_v3_priv_key?: string;
      integration_protocol?: string;
      vendor_api_endpoint?: string;
      vendor_api_token?: string;
      api_token?: string;
      vendor_api_token_masked?: string;
      tenant_id?: string;
      site_id?: string;
      probe_device_id?: string;
      relay_device_id?: string;
      redfish_enabled?: boolean | number;
      redfish_url?: string;
      redfish_username?: string;
      redfish_password?: string;
      redfish_allow_self_signed?: boolean | number;
    };

    if (!body.name?.trim() || !body.ip_address?.trim()) {
      return reply.status(400).send({ error: 'Appliance name and IP/hostname are required.' });
    }

    const netValidation = await validateApplianceNetworkFields({
      ip_address: body.ip_address.trim(),
      vendor_api_endpoint: body.vendor_api_endpoint,
      redfish_url: body.redfish_url
    });
    if (!netValidation.ok) {
      return reply.status(400).send({ error: netValidation.error });
    }

    const id = `app-${crypto.randomUUID().slice(0, 8)}`;
    const firstTenant = db.prepare('SELECT id FROM tenants ORDER BY created_at ASC LIMIT 1').get() as
      | { id: string }
      | undefined;
    const defaultTenant =
      allowedTenants && allowedTenants.length > 0 ? allowedTenants[0] : firstTenant?.id || 'unassigned';
    const tenantId = body.tenant_id || defaultTenant;
    if (!canUserAccessTenant(user, tenantId)) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }
    const relayCheck = validateRelayDeviceTenantAccess(body.relay_device_id, tenantId, user);
    if (!relayCheck.ok) {
      return reply.status(relayCheck.status).send({ error: relayCheck.error });
    }
    const siteId = body.site_id || null;
    if (siteId) {
      const siteRow = db.prepare('SELECT tenant_id FROM sites WHERE id = ?').get(siteId) as { tenant_id?: string } | undefined;
      if (!siteRow || siteRow.tenant_id !== tenantId) {
        return reply.status(400).send({ error: 'Selected site does not belong to the target tenant.' });
      }
    }

    let probeDevice: any = null;
    if (body.probe_device_id) {
      probeDevice = db.prepare('SELECT id, hostname, tenant_id FROM devices WHERE id = ?').get(body.probe_device_id);
      if (!probeDevice) {
        return reply.status(404).send({ error: 'Selected probe device not found.' });
      }
      if (!canUserAccessTenant(user, probeDevice.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: probe device belongs to another tenant.' });
      }
    }
    if (!probeDevice) {
      probeDevice =
        db
          .prepare("SELECT id, hostname FROM devices WHERE tenant_id = ? AND status = 'online' LIMIT 1")
          .get(tenantId) || { id: 'control-plane', hostname: 'Vitrine Direct Probe' };
    }

    const rawToken =
      body.vendor_api_token ||
      body.api_token ||
      (!isMaskedSecret(body.vendor_api_token_masked) ? body.vendor_api_token_masked : '') ||
      '';
    const encryptedToken = rawToken ? encryptVaultSecret(rawToken) : null;
    const encCommunity = body.snmp_community ? encryptVaultSecret(body.snmp_community.trim()) : null;
    const encV3Auth = body.snmp_v3_auth_key ? encryptVaultSecret(body.snmp_v3_auth_key.trim()) : null;
    const encV3Priv = body.snmp_v3_priv_key ? encryptVaultSecret(body.snmp_v3_priv_key.trim()) : null;
    const manufacturer = String(body.manufacturer || '').trim() || null;
    const model = String(body.model || '').trim() || null;
    const vendorModel =
      String(body.vendor_model || '').trim() ||
      [manufacturer, model].filter(Boolean).join(' ') ||
      'Managed Network Appliance';
    const v3User = body.snmp_v3_username || body.snmp_v3_user || null;
    const v3AuthProto = body.snmp_v3_auth_proto || body.snmp_v3_auth_protocol || 'SHA';
    const encRedfishPw = body.redfish_password ? encryptVaultSecret(String(body.redfish_password).trim()) : null;
    const redfishEnabled = body.redfish_enabled ? 1 : 0;

    db.prepare(`
      INSERT INTO network_appliances (
        id, tenant_id, site_id, relay_device_id, redfish_enabled, redfish_url, redfish_username, redfish_password_encrypted, redfish_allow_self_signed,
        name, appliance_type, manufacturer, model, vendor_model, ip_address, mac_address,
        snmp_version, snmp_port, snmp_community_encrypted, snmp_v3_username, snmp_v3_auth_proto,
        snmp_v3_auth_key_encrypted, snmp_v3_priv_proto, snmp_v3_priv_key_encrypted,
        integration_protocol, vendor_api_endpoint, vendor_api_token_masked, vendor_api_token_encrypted,
        probe_device_id, probe_hostname, status, uptime_days, latency_ms,
        packet_loss_pct, cpu_pct, memory_pct, metrics_json, alert_summary, last_polled
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0.0, 0, 0.0, 0.0, 0.0, '{}', NULL, CURRENT_TIMESTAMP)
    `).run(
      id,
      tenantId,
      siteId,
      body.relay_device_id || null,
      redfishEnabled,
      String(body.redfish_url || '').trim(),
      String(body.redfish_username || '').trim(),
      encRedfishPw,
      body.redfish_allow_self_signed === true || body.redfish_allow_self_signed === 1 ? 1 : 0,
      body.name.trim(),
      body.appliance_type || 'switch',
      manufacturer,
      model,
      vendorModel,
      body.ip_address.trim(),
      body.mac_address || '00:00:00:00:00:00',
      body.snmp_version || (v3User ? '3' : '2c'),
      Number(body.snmp_port || 161),
      encCommunity,
      v3User,
      v3AuthProto,
      encV3Auth,
      body.snmp_v3_priv_proto || 'AES',
      encV3Priv,
      body.integration_protocol || 'generic_snmp_v2c',
      body.vendor_api_endpoint ? String(body.vendor_api_endpoint).trim() : null,
      encryptedToken ? '••••••••••••' : null,
      encryptedToken,
      probeDevice.id,
      probeDevice.hostname
    );

    // Execute live SNMPv2c/v3 / Vendor REST API / TLS / TCP poll immediately
    const pollRes = await networkDiscoveryService.pollAppliance(id);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Network Appliance Monitor Enrolled', ?)
    `).run(
      `aud-app-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Enrolled ${body.name.trim()} (${body.ip_address.trim()}) — Initial poll: ${pollRes.status} (${pollRes.latencyMs}ms)`
    );

    const created = db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(id) as any;
    return {
      success: true,
      appliance: formatApplianceForResponse(created)
    };
  });

  const handleUpdateAppliance = async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Network appliance not found.' });
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const body = (request.body || {}) as Record<string, any>;
    const nextTenantId = body.tenant_id !== undefined ? String(body.tenant_id || '') : existing.tenant_id;
    if (nextTenantId ? !canUserAccessTenant(user, nextTenantId) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }
    if (body.relay_device_id !== undefined && body.relay_device_id) {
      const relayCheck = validateRelayDeviceTenantAccess(String(body.relay_device_id), nextTenantId, user);
      if (!relayCheck.ok) {
        return reply.status(relayCheck.status).send({ error: relayCheck.error });
      }
    }

    if (body.ip_address !== undefined && !String(body.ip_address || '').trim()) {
      return reply.status(400).send({ error: 'IP address / hostname cannot be empty.' });
    }
    const netValidation = await validateApplianceNetworkFields({
      ip_address: body.ip_address !== undefined ? String(body.ip_address).trim() : undefined,
      vendor_api_endpoint: body.vendor_api_endpoint !== undefined ? String(body.vendor_api_endpoint || '') : undefined,
      redfish_url: body.redfish_url !== undefined ? String(body.redfish_url || '') : undefined
    });
    if (!netValidation.ok) {
      return reply.status(400).send({ error: netValidation.error });
    }

    const rawToken =
      body.vendor_api_token !== undefined
        ? String(body.vendor_api_token || '')
        : body.api_token !== undefined
          ? String(body.api_token || '')
          : undefined;
    const nextEncToken =
      rawToken !== undefined && !isMaskedSecret(rawToken)
        ? rawToken.trim()
          ? encryptVaultSecret(rawToken.trim())
          : null
        : existing.vendor_api_token_encrypted;
    const nextEncCommunity =
      body.snmp_community !== undefined && !isMaskedSecret(String(body.snmp_community))
        ? String(body.snmp_community).trim()
          ? encryptVaultSecret(String(body.snmp_community).trim())
          : null
        : existing.snmp_community_encrypted;
    const nextEncV3Auth =
      body.snmp_v3_auth_key !== undefined && !isMaskedSecret(String(body.snmp_v3_auth_key))
        ? String(body.snmp_v3_auth_key).trim()
          ? encryptVaultSecret(String(body.snmp_v3_auth_key).trim())
          : null
        : existing.snmp_v3_auth_key_encrypted;
    const nextEncV3Priv =
      body.snmp_v3_priv_key !== undefined && !isMaskedSecret(String(body.snmp_v3_priv_key))
        ? String(body.snmp_v3_priv_key).trim()
          ? encryptVaultSecret(String(body.snmp_v3_priv_key).trim())
          : null
        : existing.snmp_v3_priv_key_encrypted;

    const nextMfg = body.manufacturer !== undefined ? String(body.manufacturer || '').trim() || null : existing.manufacturer;
    const nextModel = body.model !== undefined ? String(body.model || '').trim() || null : existing.model;
    const nextVendorModel =
      body.vendor_model !== undefined
        ? String(body.vendor_model || '').trim() || existing.vendor_model
        : body.manufacturer !== undefined || body.model !== undefined
          ? [nextMfg, nextModel].filter(Boolean).join(' ') || existing.vendor_model
          : existing.vendor_model;

    const nextRedfishPw =
      body.redfish_password !== undefined && !isMaskedSecret(String(body.redfish_password))
        ? String(body.redfish_password).trim()
          ? encryptVaultSecret(String(body.redfish_password).trim())
          : null
        : existing.redfish_password_encrypted;

    db.prepare(`
      UPDATE network_appliances SET
        tenant_id = ?,
        site_id = ?,
        relay_device_id = ?,
        redfish_enabled = ?,
        redfish_url = COALESCE(?, redfish_url),
        redfish_username = COALESCE(?, redfish_username),
        redfish_password_encrypted = ?,
        redfish_allow_self_signed = COALESCE(?, redfish_allow_self_signed),
        name = COALESCE(?, name),
        appliance_type = COALESCE(?, appliance_type),
        manufacturer = ?,
        model = ?,
        vendor_model = ?,
        ip_address = COALESCE(?, ip_address),
        mac_address = COALESCE(?, mac_address),
        snmp_version = COALESCE(?, snmp_version),
        snmp_port = COALESCE(?, snmp_port),
        snmp_community_encrypted = ?,
        snmp_v3_username = COALESCE(?, snmp_v3_username),
        snmp_v3_auth_proto = COALESCE(?, snmp_v3_auth_proto),
        snmp_v3_auth_key_encrypted = ?,
        snmp_v3_priv_proto = COALESCE(?, snmp_v3_priv_proto),
        snmp_v3_priv_key_encrypted = ?,
        integration_protocol = COALESCE(?, integration_protocol),
        vendor_api_endpoint = COALESCE(?, vendor_api_endpoint),
        vendor_api_token_masked = ?,
        vendor_api_token_encrypted = ?
      WHERE id = ?
    `).run(
      nextTenantId,
      body.site_id !== undefined ? body.site_id || null : existing.site_id,
      body.relay_device_id !== undefined ? body.relay_device_id || null : existing.relay_device_id,
      body.redfish_enabled !== undefined ? (body.redfish_enabled ? 1 : 0) : existing.redfish_enabled,
      body.redfish_url !== undefined ? String(body.redfish_url || '').trim() : null,
      body.redfish_username !== undefined ? String(body.redfish_username || '').trim() : null,
      nextRedfishPw,
      body.redfish_allow_self_signed !== undefined ? (body.redfish_allow_self_signed ? 1 : 0) : null,
      body.name ? String(body.name).trim() : null,
      body.appliance_type ?? null,
      nextMfg,
      nextModel,
      nextVendorModel,
      body.ip_address ? String(body.ip_address).trim() : null,
      body.mac_address ?? null,
      body.snmp_version ?? null,
      body.snmp_port != null ? Number(body.snmp_port) : null,
      nextEncCommunity,
      body.snmp_v3_username ?? body.snmp_v3_user ?? null,
      body.snmp_v3_auth_proto ?? body.snmp_v3_auth_protocol ?? null,
      nextEncV3Auth,
      body.snmp_v3_priv_proto ?? null,
      nextEncV3Priv,
      body.integration_protocol ?? null,
      body.vendor_api_endpoint !== undefined ? String(body.vendor_api_endpoint || '').trim() || null : null,
      nextEncToken ? '••••••••••••' : null,
      nextEncToken,
      id
    );

    const updated = db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(id);
    return { success: true, appliance: formatApplianceForResponse(updated) };
  };
  server.put('/api/discovery/appliances/:id', handleUpdateAppliance);
  server.put('/api/network-appliances/:id', handleUpdateAppliance);

  const handlePollAppliance = async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = request.params as { id: string };
    const appRow = db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(id) as any;
    if (!appRow) return reply.status(404).send({ success: false, error: 'Network appliance not found' });
    if (
      appRow.tenant_id
        ? !canUserAccessTenant(request.auth?.user, appRow.tenant_id)
        : getAllowedTenantIds(request.auth?.user) !== null
    ) {
      return reply.status(403).send({ success: false, error: 'Forbidden' });
    }

    const pollRes = await networkDiscoveryService.pollAppliance(id);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Appliance Probe Poll Executed', ?)
    `).run(
      `aud-poll-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Polled ${appRow.name} (${appRow.ip_address}): ${pollRes.status.toUpperCase()} (${pollRes.latencyMs}ms)`
    );

    const updated = db
      .prepare(`
        SELECT a.*, t.name as tenant_name, s.name as site_name
        FROM network_appliances a
        LEFT JOIN tenants t ON a.tenant_id = t.id
        LEFT JOIN sites s ON a.site_id = s.id
        WHERE a.id = ?
      `)
      .get(id) as any;

    return {
      success: true,
      appliance: formatApplianceForResponse(updated)
    };
  };
  server.post('/api/discovery/appliances/:id/poll', handlePollAppliance);
  server.post('/api/network-appliances/:id/poll', handlePollAppliance);

  server.delete('/api/discovery/appliances/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const appRow = db.prepare('SELECT tenant_id FROM network_appliances WHERE id = ?').get(id) as any;
    if (!appRow) return reply.status(404).send({ error: 'Network appliance not found.' });
    if (
      appRow.tenant_id
        ? !canUserAccessTenant(request.auth?.user, appRow.tenant_id)
        : getAllowedTenantIds(request.auth?.user) !== null
    ) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    db.prepare('DELETE FROM network_appliances WHERE id = ?').run(id);
    return { success: true };
  });

  // ============================================================================
  // Virtualization / Hypervisor Monitoring
  // ============================================================================
  server.get('/api/virtualization/hosts', async (request) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const hosts = (db.prepare('SELECT * FROM virtualization_hosts ORDER BY name ASC').all() as any[]).filter((h) =>
      h.tenant_id ? canUserAccessTenant(user, h.tenant_id) : isGlobalUser
    );
    const allowedHostIds = new Set(hosts.map((h) => h.id));
    const vms = (db.prepare('SELECT * FROM virtualization_vms ORDER BY vmid ASC').all() as any[]).filter((v) =>
      allowedHostIds.has(v.host_id)
    );

    return hosts.map((h) => ({
      id: h.id,
      tenantId: h.tenant_id || null,
      relayDeviceId: h.relay_device_id || null,
      linkedDeviceId: h.linked_device_id || null,
      name: h.name,
      hostType: h.host_type,
      ipAddress: h.ip_address,
      apiPort: h.api_port || 8006,
      apiUsername: h.api_username || '',
      hasApiToken: Boolean(h.api_token_encrypted),
      status: h.status,
      cpuUsagePct: h.cpu_usage_pct,
      ramUsageGb: h.ram_usage_gb,
      ramTotalGb: h.ram_total_gb,
      storageFreeTb: h.storage_free_tb,
      storageTotalTb: h.storage_total_tb,
      vms: vms
        .filter((v) => v.host_id === h.id)
        .map((v) => ({
          id: v.id,
          vmid: v.vmid,
          name: v.name,
          status: v.status,
          os: v.os,
          cpu: v.cpu,
          ramGb: v.ram_gb,
          lastSnapshot: v.last_snapshot
        }))
    }));
  });

  server.post('/api/virtualization/hosts', async (request, reply) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const body = (request.body || {}) as {
      name?: string;
      hostType?: string;
      ipAddress?: string;
      apiPort?: number;
      apiUsername?: string;
      apiToken?: string;
      allowSelfSigned?: boolean;
      tlsFingerprintSha256?: string;
      linkedDeviceId?: string;
      linked_device_id?: string;
      relayDeviceId?: string | null;
      relay_device_id?: string | null;
      tenantId?: string | null;
      tenant_id?: string | null;
      ramTotalGb?: number;
      storageTotalTb?: number;
    };
    if (!body.name?.trim() || !body.ipAddress?.trim()) {
      return reply.status(400).send({ error: 'Hypervisor hostname and IP address are required.' });
    }

    const linkedDeviceId = body.linkedDeviceId || body.linked_device_id || null;
    const relayDeviceId = body.relayDeviceId ?? body.relay_device_id ?? null;
    let resolvedTenantId = (body.tenantId ?? body.tenant_id ?? null) || null;

    if (linkedDeviceId) {
      const linkedDev = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(linkedDeviceId) as
        | { id: string; tenant_id: string }
        | undefined;
      if (!linkedDev) {
        return reply.status(404).send({ error: 'Linked endpoint device not found.' });
      }
      if (!canUserAccessTenant(user, linkedDev.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: linked device belongs to another tenant.' });
      }
      if (resolvedTenantId && resolvedTenantId !== linkedDev.tenant_id) {
        return reply.status(400).send({ error: 'The linked device must belong to the same client.' });
      }
      resolvedTenantId = resolvedTenantId || linkedDev.tenant_id;
    }

    if (resolvedTenantId) {
      if (!canUserAccessTenant(user, resolvedTenantId)) {
        return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
      }
    } else if (!isGlobalUser) {
      return reply.status(403).send({ error: 'Select a client for this hypervisor host.' });
    }
    const relayCheck = validateRelayDeviceTenantAccess(relayDeviceId, resolvedTenantId, user);
    if (!relayCheck.ok) {
      return reply.status(relayCheck.status).send({ error: relayCheck.error });
    }

    const rawHostTarget = body.ipAddress.trim();
    const parsedHost = extractHostFromAddress(rawHostTarget);
    if (!parsedHost) {
      return reply.status(400).send({ error: 'Invalid hypervisor host address.' });
    }
    const hostSafety = await validateOutboundHostSafety(parsedHost, { allowLoopback: false, allowPrivateLan: true });
    if (!hostSafety.safe) {
      return reply.status(400).send({ error: hostSafety.reason || 'This hypervisor address is not permitted by outbound security policy.' });
    }

    const id = `vh-${crypto.randomUUID().slice(0, 6)}`;
    const ramTotal = Math.max(4, Number(body.ramTotalGb || 64));
    const storageTotal = Math.max(0.5, Number(body.storageTotalTb || 2.0));
    const apiPort = Number(body.apiPort || 8006);
    const encToken = body.apiToken ? encryptVaultSecret(body.apiToken) : null;
    const hostForUrl = parsedHost.includes(':') && !parsedHost.startsWith('[') ? `[${parsedHost}]` : parsedHost;

    const probe = await probeNetworkEndpoint({
      ipOrHost: rawHostTarget,
      apiEndpoint: `https://${hostForUrl}:${apiPort}`,
      allowSelfSigned: body.allowSelfSigned === true
    });

    db.prepare(`
      INSERT INTO virtualization_hosts (
        id, tenant_id, name, host_type, ip_address, api_port, api_username, api_token_encrypted,
        allow_self_signed, tls_fingerprint_sha256, linked_device_id, relay_device_id,
        status, cpu_usage_pct, ram_usage_gb, ram_total_gb, storage_free_tb, storage_total_tb
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0.0, 0.0, ?, ?, ?)
    `).run(
      id,
      resolvedTenantId,
      body.name.trim(),
      body.hostType || 'Proxmox VE',
      rawHostTarget,
      apiPort,
      body.apiUsername || null,
      encToken,
      body.allowSelfSigned === true ? 1 : 0,
      body.tlsFingerprintSha256 || null,
      linkedDeviceId,
      relayDeviceId,
      probe.reachable ? 'Online' : 'Unreachable',
      ramTotal,
      storageTotal,
      storageTotal
    );

    const syncReport = await syncVirtualizationHost(id);
    return {
      success: true,
      id,
      tenantId: resolvedTenantId,
      reachable: syncReport.synced || probe.reachable,
      sync: syncReport
    };
  });

  server.post('/api/virtualization/hosts/:id/sync', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT id, name, tenant_id FROM virtualization_hosts WHERE id = ?').get(id) as any;
    if (!existing) {
      return reply.status(404).send({ success: false, error: 'Virtualization host not found.' });
    }
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ success: false, error: 'Forbidden' });
    }
    const syncReport = await syncVirtualizationHost(id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Hypervisor Host Synchronized', ?)
    `).run(
      `aud-vsync-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Polled hypervisor '${existing.name}': ${syncReport.message}`
    );
    return { success: true, ...syncReport };
  });

  server.delete('/api/virtualization/hosts/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT id, tenant_id FROM virtualization_hosts WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Virtualization host not found.' });
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    db.prepare('DELETE FROM virtualization_vms WHERE host_id = ?').run(id);
    db.prepare('DELETE FROM virtualization_hosts WHERE id = ?').run(id);
    return { success: true };
  });

  server.post('/api/virtualization/hosts/:hostId/vms/:vmid/action', async (request, reply) => {
    const { hostId, vmid } = request.params as { hostId: string; vmid: string };
    const host = db.prepare('SELECT id, tenant_id FROM virtualization_hosts WHERE id = ?').get(hostId) as any;
    if (!host) {
      return reply.status(404).send({ success: false, error: 'Virtualization host not found.' });
    }
    const user = request.auth?.user;
    if (host.tenant_id ? !canUserAccessTenant(user, host.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ success: false, error: 'Forbidden' });
    }
    const body = (request.body || {}) as { action?: 'start' | 'stop' | 'reboot' | 'snapshot' };
    const vmKey = String(vmid || '').trim();
    if (!vmKey) {
      return reply.status(400).send({ success: false, error: 'VM identifier is required.' });
    }
    const vmTarget: any = /^\d+$/.test(vmKey) ? Number(vmKey) : vmKey;
    const act = body.action || 'start';

    let liveResult: { dispatchedLive: boolean; detail: string } = {
      dispatchedLive: false,
      detail: 'Local VM state updated.'
    };
    try {
      liveResult = await dispatchLiveHypervisorVmAction(hostId, vmTarget, act);
    } catch (err: any) {
      return reply.status(502).send({
        success: false,
        dispatchedLive: false,
        error: err?.message || 'Hypervisor API rejected the VM action.'
      });
    }
    if (!liveResult.dispatchedLive) {
      return reply.status(502).send({
        success: false,
        dispatchedLive: false,
        error: liveResult.detail || 'Hypervisor control request could not be dispatched live.'
      });
    }

    if (act === 'start' || act === 'reboot') {
      db.prepare(
        "UPDATE virtualization_vms SET status = 'Running', cpu = CASE WHEN cpu = 0 THEN 4 ELSE cpu END WHERE host_id = ? AND (CAST(vmid AS TEXT) = ? OR id = ? OR moref_id = ?)"
      ).run(hostId, vmKey, vmKey, vmKey);
    } else if (act === 'stop') {
      db.prepare(
        "UPDATE virtualization_vms SET status = 'Stopped', cpu = 0 WHERE host_id = ? AND (CAST(vmid AS TEXT) = ? OR id = ? OR moref_id = ?)"
      ).run(hostId, vmKey, vmKey, vmKey);
    } else if (act === 'snapshot') {
      const snapStr = new Date().toLocaleString('en-US', {
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit'
      });
      db.prepare(
        'UPDATE virtualization_vms SET last_snapshot = ? WHERE host_id = ? AND (CAST(vmid AS TEXT) = ? OR id = ? OR moref_id = ?)'
      ).run(snapStr, hostId, vmKey, vmKey, vmKey);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Hypervisor VM Power Action', ?)
    `).run(
      `aud-vm-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Executed '${act}' on VM #${vmKey} (Host: ${hostId}) — ${liveResult.detail}`
    );

    return {
      success: true,
      dispatchedLive: liveResult.dispatchedLive,
      detail: liveResult.detail
    };
  });

  // ============================================================================
  // Audit Logs & 100% Real-Data Executive QBR Report Generator
  // ============================================================================
  server.get('/api/audit', async (request) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null) {
      if (allowedTenants.length === 0) return [];
      const rows = db
        .prepare(`
          SELECT a.*, d.tenant_id as device_tenant_id
          FROM audit_logs a
          LEFT JOIN devices d ON a.device_id = d.id
          WHERE d.tenant_id IN (${allowedTenants.map(() => '?').join(',')})
          ORDER BY a.timestamp DESC
          LIMIT 250
        `)
        .all(...allowedTenants) as any[];
      return rows.filter((r) => r.device_tenant_id && canUserAccessTenant(user, r.device_tenant_id));
    }
    return db.prepare('SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 200').all();
  });

  server.get('/api/reports/qbr', async (request, reply) => {
    const query = (request.query || {}) as { tenant_id?: string };
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return reply.status(403).send({ error: 'Forbidden for requested tenant' });
    }

    let scopedIds: string[] | null = null;
    if (query.tenant_id && query.tenant_id !== 'all') {
      if (!canUserAccessTenant(user, query.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden for requested tenant' });
      }
      scopedIds = [query.tenant_id];
    } else if (allowedTenants !== null) {
      scopedIds = allowedTenants;
    }

    const activeWhere =
      scopedIds && scopedIds.length > 0
        ? `WHERE COALESCE(lifecycle_state, 'active') = 'active' AND tenant_id IN (${scopedIds.map(() => '?').join(',')})`
        : "WHERE COALESCE(lifecycle_state, 'active') = 'active'";
    const params = scopedIds && scopedIds.length > 0 ? scopedIds : [];

    const totalDevices = (db.prepare(`SELECT COUNT(*) as c FROM devices ${activeWhere}`).get(...params) as any).c || 0;
    const onlineDevices =
      (
        db
          .prepare(`SELECT COUNT(*) as c FROM devices ${activeWhere} AND status = 'online'`)
          .get(...params) as any
      ).c || 0;
    const bitlockerProtected =
      (
        db
          .prepare(
            `SELECT COUNT(*) as c FROM devices ${activeWhere} AND (bitlocker_status LIKE 'Encrypted%' OR bitlocker_status LIKE 'LUKS%' OR bitlocker_status LIKE 'FileVault%')`
          )
          .get(...params) as any
      ).c || 0;
    const edrProtected =
      (
        db
          .prepare(
            `SELECT COUNT(*) as c FROM devices ${activeWhere} AND (LOWER(edr_status) LIKE 'active%' OR LOWER(edr_status) IN ('healthy', 'protected', 'running'))`
          )
          .get(...params) as any
      ).c || 0;
    const quarantinedEndpoints =
      (db.prepare(`SELECT COUNT(*) as c FROM devices ${activeWhere} AND quarantined = 1`).get(...params) as any).c || 0;

    const patchJoinWhere =
      scopedIds && scopedIds.length > 0 ? `WHERE d.tenant_id IN (${scopedIds.map(() => '?').join(',')})` : '';
    const approvedPatches =
      (
        db
          .prepare(
            `SELECT COUNT(*) as c FROM patches p JOIN devices d ON p.device_id = d.id ${patchJoinWhere}${patchJoinWhere ? ' AND' : 'WHERE'} (p.status = 'Approved' OR p.status = 'Installed')`
          )
          .get(...params) as any
      ).c || 0;
    const totalPatches =
      (
        db
          .prepare(`SELECT COUNT(*) as c FROM patches p JOIN devices d ON p.device_id = d.id ${patchJoinWhere}`)
          .get(...params) as any
      ).c || 0;

    const remCount =
      scopedIds && scopedIds.length > 0
        ? (
            db
              .prepare(
                `SELECT COUNT(*) as c FROM remediation_logs r JOIN devices d ON r.device_id = d.id WHERE d.tenant_id IN (${scopedIds.map(() => '?').join(',')})`
              )
              .get(...scopedIds) as any
          ).c || 0
        : (db.prepare('SELECT COUNT(*) as c FROM remediation_logs').get() as any).c || 0;

    let tenantName = 'All Managed Clients';
    if (scopedIds && scopedIds.length === 1) {
      const tRow = db.prepare('SELECT name FROM tenants WHERE id = ?').get(scopedIds[0]) as
        | { name?: string }
        | undefined;
      tenantName = tRow?.name || scopedIds[0];
    } else if (scopedIds && scopedIds.length > 1) {
      tenantName = 'Scoped Managed Clients';
    }

    const ticketCount =
      scopedIds && scopedIds.length > 0
        ? (
            db
              .prepare(
                `SELECT COUNT(DISTINCT p.id) as c
                 FROM psa_tickets p
                 LEFT JOIN devices d ON p.device_id = d.id
                 LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
                 WHERE COALESCE(p.tenant_id, d.tenant_id, t.id) IN (${scopedIds.map(() => '?').join(',')})`
              )
              .get(...scopedIds) as any
          ).c || 0
        : (db.prepare('SELECT COUNT(*) as c FROM psa_tickets').get() as any).c || 0;

    const availPct = totalDevices > 0 ? (onlineDevices / totalDevices) * 100 : 100;
    const patchPct = totalPatches > 0 ? (approvedPatches / totalPatches) * 100 : 100;
    const encPct = totalDevices > 0 ? (bitlockerProtected / totalDevices) * 100 : 100;
    const edrPct = totalDevices > 0 ? (edrProtected / totalDevices) * 100 : 100;
    const compositeScore =
      totalDevices > 0
        ? Number(((availPct * 0.3 + patchPct * 0.25 + encPct * 0.25 + edrPct * 0.2)).toFixed(1))
        : 100.0;

    const now = new Date();
    const currentQuarter = Math.floor(now.getMonth() / 3) + 1;

    const cisRows = db
      .prepare(`SELECT cis_score_pct FROM devices ${activeWhere} AND cis_score_pct IS NOT NULL`)
      .all(...params) as Array<{ cis_score_pct: number }>;
    const cisScannedDevices = cisRows.length;
    const cisCompliancePct =
      cisScannedDevices > 0
        ? Number((cisRows.reduce((acc, r) => acc + Number(r.cis_score_pct || 0), 0) / cisScannedDevices).toFixed(1))
        : null;

    return {
      tenantName,
      reportDate: now.toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' }),
      quarter: `Q${currentQuarter} ${now.getFullYear()} Executive Review`,
      fleetHealthScore: compositeScore,
      cisCompliancePct,
      cisScannedDevices,
      totalManagedEndpoints: totalDevices,
      endpointAvailability: `${availPct.toFixed(1)}%`,
      patchCompliance: `${patchPct.toFixed(1)}%`,
      encryptionCompliance: `${encPct.toFixed(1)}%`,
      edrProtectionRate: `${edrPct.toFixed(1)}%`,
      quarantinedEndpoints,
      remediationsAutomated: remCount,
      ticketsSynchronized: ticketCount
    };
  });

  // ============================================================================
  // Custom Asset Fields & Entity Values
  // ============================================================================
  server.get('/api/custom-fields', async (request) => {
    const user = request.auth?.user;
    const rows = db
      .prepare('SELECT * FROM custom_field_definitions ORDER BY category ASC, label ASC')
      .all() as any[];
    return rows.filter((r) => !r.tenant_id || canUserAccessTenant(user, r.tenant_id));
  });

  server.post('/api/custom-fields', async (request, reply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      key?: string;
      label?: string;
      name?: string;
      category?: string;
      field_type?: string;
      scope?: string;
      options?: string;
      description?: string;
      tenant_id?: string | null;
    };
    const targetTenantId = body.tenant_id && body.tenant_id !== 'all' ? String(body.tenant_id) : null;
    if (targetTenantId ? !canUserAccessTenant(user, targetTenantId) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden for target custom field scope.' });
    }
    const label = String(body.label || body.name || '').trim();
    if (!label) {
      return reply.status(400).send({ error: 'Custom field label is required.' });
    }
    const rawKey = String(body.key || label)
      .toLowerCase()
      .replace(/[^a-z0-9_]/g, '_')
      .replace(/_+/g, '_')
      .replace(/^_|_$/g, '');
    const key = rawKey || `cf_${crypto.randomUUID().slice(0, 6)}`;
    const id = `cf-${crypto.randomUUID().slice(0, 8)}`;

    try {
      db.prepare(`
        INSERT INTO custom_field_definitions (id, key, label, category, field_type, scope, options, description, tenant_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        key,
        label,
        body.category || 'Custom',
        body.field_type || 'text',
        body.scope || 'device',
        body.options || null,
        body.description || '',
        targetTenantId
      );
    } catch (err: any) {
      return reply.status(409).send({ error: `Custom field key '${key}' already exists: ${err?.message || ''}` });
    }
    return { success: true, id, key };
  });

  server.put('/api/custom-fields/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM custom_field_definitions WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Custom field not found.' });
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const body = (request.body || {}) as {
      label?: string;
      name?: string;
      category?: string;
      field_type?: string;
      scope?: string;
      options?: string | null;
      description?: string;
      tenant_id?: string | null;
    };
    const nextTenantId =
      body.tenant_id !== undefined
        ? body.tenant_id && body.tenant_id !== 'all'
          ? String(body.tenant_id)
          : null
        : existing.tenant_id ?? null;
    if (nextTenantId ? !canUserAccessTenant(user, nextTenantId) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden for target custom field scope.' });
    }
    const nextLabel = String(body.label || body.name || existing.label).trim();
    if (!nextLabel) return reply.status(400).send({ error: 'Custom field label cannot be empty.' });

    db.prepare(`
      UPDATE custom_field_definitions
      SET label = ?,
          category = ?,
          field_type = ?,
          scope = ?,
          options = ?,
          description = ?,
          tenant_id = ?
      WHERE id = ?
    `).run(
      nextLabel,
      body.category ?? existing.category,
      body.field_type ?? existing.field_type,
      body.scope ?? existing.scope,
      body.options !== undefined ? body.options : existing.options,
      body.description ?? existing.description,
      nextTenantId,
      id
    );

    return { success: true, field: db.prepare('SELECT * FROM custom_field_definitions WHERE id = ?').get(id) };
  });

  server.delete('/api/custom-fields/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT tenant_id FROM custom_field_definitions WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Custom field not found.' });
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    db.prepare('DELETE FROM custom_field_values WHERE field_id = ?').run(id);
    db.prepare('DELETE FROM custom_field_definitions WHERE id = ?').run(id);
    return { success: true };
  });

  server.get('/api/devices/:id/custom-fields', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const isTech = isTechnicianOrAbove(request.auth?.user.role);
    const query = (request.query || {}) as { reveal?: string; fieldId?: string };
    const revealRequested = String(query.reveal || '').trim().toLowerCase() === 'true';
    if (revealRequested && !hasUserPermission(request.auth?.user, 'laps:reveal')) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'laps:reveal' to reveal secret custom fields.",
        requiredPermission: 'laps:reveal'
      });
    }
    const revealSecrets = isTech && revealRequested;

    if (revealSecrets) {
      if (!requireStepUpMfaIfEnforced(request, reply, id)) {
        return reply;
      }
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Secret Custom Field Revealed', ?)
      `).run(
        `aud-cfs-${crypto.randomUUID()}`,
        getActorUsername(request),
        id,
        `Revealed encrypted custom asset secret field(s) on ${access.device.hostname}`
      );
    }

    const rows = db
      .prepare(`
        SELECT d.id as field_id, d.key, d.label, d.category, d.field_type, d.scope, d.options, d.description,
               COALESCE(v.value, '') as value, v.updated_at
        FROM custom_field_definitions d
        LEFT JOIN custom_field_values v ON d.id = v.field_id AND v.entity_id = ?
        WHERE (d.scope = 'device' OR d.scope = 'all') AND (d.tenant_id IS NULL OR d.tenant_id = ?)
        ORDER BY d.category ASC, d.label ASC
      `)
      .all(id, access.device.tenant_id) as any[];

    return rows
      .filter((r) => isTech || r.field_type !== 'secret')
      .map((r) => {
        if (r.field_type !== 'secret') return r;
        const hasVal = Boolean(r.value && String(r.value).trim() !== '');
        if (!hasVal) {
          return { ...r, value: '', has_secret: false };
        }
        const shouldRevealThis = revealSecrets && (!query.fieldId || query.fieldId === r.field_id);
        if (shouldRevealThis) {
          const plain = isEncryptedVaultSecret(r.value) ? decryptVaultSecret(r.value) : String(r.value);
          return { ...r, value: plain, has_secret: true, revealed: true };
        }
        return { ...r, value: '••••••••••••', has_secret: true, revealed: false };
      });
  });

  server.post('/api/devices/:id/custom-fields', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as {
      fieldId?: string;
      field_id?: string;
      value?: string;
      values?: Record<string, string>;
    };

    const entries: Array<[string, unknown]> = [];
    if (body.values && typeof body.values === 'object') {
      for (const [fId, val] of Object.entries(body.values)) {
        entries.push([fId, val]);
      }
    } else {
      const targetFieldId = body.fieldId || body.field_id;
      if (!targetFieldId) {
        return reply.status(400).send({ error: 'fieldId is required.' });
      }
      entries.push([targetFieldId, body.value]);
    }

    const validatedEntries: Array<{ fieldId: string; fieldType: string; value: unknown }> = [];
    const lookupStmt = db.prepare('SELECT id, field_type, tenant_id FROM custom_field_definitions WHERE id = ?');
    for (const [fId, rawVal] of entries) {
      const def = lookupStmt.get(fId) as
        | { id: string; field_type?: string; tenant_id?: string | null }
        | undefined;
      if (!def) {
        return reply.status(404).send({ error: `Custom field definition '${fId}' not found.` });
      }
      if (def.tenant_id && def.tenant_id !== access.device.tenant_id) {
        return reply.status(403).send({ error: 'Forbidden: custom field belongs to another tenant.' });
      }
      validatedEntries.push({
        fieldId: fId,
        fieldType: def.field_type || 'text',
        value: rawVal
      });
    }

    const upsertStmt = db.prepare(`
      INSERT INTO custom_field_values (id, field_id, entity_id, value, updated_at)
      VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(field_id, entity_id) DO UPDATE SET
        value = excluded.value,
        updated_at = CURRENT_TIMESTAMP
    `);

    const applyUpserts = db.transaction(() => {
      for (const item of validatedEntries) {
        const strVal = String(item.value ?? '');
        if (item.fieldType === 'secret') {
          if (isMaskedSecret(strVal)) {
            continue;
          }
          const toStore = strVal ? encryptVaultSecret(strVal) : '';
          upsertStmt.run(`cfv-${crypto.randomUUID().slice(0, 8)}`, item.fieldId, id, toStore);
          continue;
        }
        upsertStmt.run(`cfv-${crypto.randomUUID().slice(0, 8)}`, item.fieldId, id, strVal);
      }
    });
    applyUpserts();

    return { success: true };
  });

  // ============================================================================
  // Maintenance Windows & Emergency Alert Suppression
  // ============================================================================
  server.get('/api/maintenance-windows', async (request) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const rows = db
      .prepare(`
        SELECT m.*, d.hostname as device_hostname, d.tenant_id as device_tenant_id, t.name as tenant_name
        FROM maintenance_windows m
        LEFT JOIN devices d ON m.device_id = d.id
        LEFT JOIN tenants t ON m.tenant_id = t.id
        ORDER BY m.start_time DESC
      `)
      .all() as any[];
    return rows
      .filter((r) => {
        const tid = r.tenant_id || r.device_tenant_id;
        return tid ? canUserAccessTenant(user, tid) : isGlobalUser;
      })
      .map(({ device_tenant_id: _unused, ...rest }) => rest);
  });

  server.post('/api/maintenance-windows', async (request, reply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      device_id?: string | null;
      tenant_id?: string | null;
      title?: string;
      start_time?: string;
      end_time?: string;
      durationMinutes?: number;
      suppress_alerts?: boolean;
    };
    let devTenantId: string | null = null;
    if (body.device_id) {
      const dev = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(body.device_id) as
        | { id: string; tenant_id: string }
        | undefined;
      if (!dev) return reply.status(404).send({ error: 'Target device not found.' });
      if (!canUserAccessTenant(user, dev.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: target device is outside your tenant scope.' });
      }
      devTenantId = dev.tenant_id;
    }
    if (body.tenant_id && body.tenant_id !== 'all') {
      if (!canUserAccessTenant(user, body.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
      }
      if (devTenantId && devTenantId !== body.tenant_id) {
        return reply.status(400).send({ error: 'Target device belongs to a different tenant.' });
      }
    }
    const effectiveTenantId = body.tenant_id && body.tenant_id !== 'all' ? body.tenant_id : devTenantId;
    if (!effectiveTenantId && getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Scoped accounts cannot create global maintenance windows.' });
    }

    const title = String(body.title || 'Scheduled Maintenance Window').trim();
    const startIso = body.start_time ? new Date(body.start_time).toISOString() : new Date().toISOString();
    const endIso = body.end_time
      ? new Date(body.end_time).toISOString()
      : new Date(Date.now() + Math.max(5, Number(body.durationMinutes || 60)) * 60_000).toISOString();

    if (new Date(endIso).getTime() <= new Date(startIso).getTime()) {
      return reply.status(400).send({ error: 'Maintenance end time must be after the start time.' });
    }

    const id = `mw-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(`
      INSERT INTO maintenance_windows (id, device_id, tenant_id, title, start_time, end_time, is_active, suppress_alerts)
      VALUES (?, ?, ?, ?, ?, ?, 1, ?)
    `).run(
      id,
      body.device_id || null,
      effectiveTenantId,
      title,
      startIso,
      endIso,
      body.suppress_alerts !== false ? 1 : 0
    );

    return { success: true, id, start_time: startIso, end_time: endIso };
  });

  server.put('/api/maintenance-windows/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db
      .prepare(`
        SELECT m.*, d.tenant_id as device_tenant_id
        FROM maintenance_windows m
        LEFT JOIN devices d ON m.device_id = d.id
        WHERE m.id = ?
      `)
      .get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Maintenance window not found.' });
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const existingTenant = existing.tenant_id || existing.device_tenant_id;
    if (existingTenant ? !canUserAccessTenant(user, existingTenant) : !isGlobalUser) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const body = (request.body || {}) as {
      title?: string;
      device_id?: string | null;
      tenant_id?: string | null;
      start_time?: string;
      end_time?: string;
      durationMinutes?: number;
      suppress_alerts?: boolean;
      is_active?: boolean;
    };

    const nextDeviceId = body.device_id !== undefined ? body.device_id || null : existing.device_id;
    let nextDevTenant: string | null = existing.device_tenant_id || null;
    if (nextDeviceId) {
      const dev = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(nextDeviceId) as
        | { id: string; tenant_id: string }
        | undefined;
      if (!dev) return reply.status(404).send({ error: 'Target device not found.' });
      if (!canUserAccessTenant(user, dev.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: target device is outside your tenant scope.' });
      }
      nextDevTenant = dev.tenant_id;
    } else {
      nextDevTenant = null;
    }
    const nextTenantId =
      body.tenant_id !== undefined
        ? body.tenant_id && body.tenant_id !== 'all'
          ? body.tenant_id
          : null
        : existing.tenant_id;
    const effectiveNextTenant = nextTenantId || nextDevTenant;
    if (effectiveNextTenant ? !canUserAccessTenant(user, effectiveNextTenant) : !isGlobalUser) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }

    const nextTitle = body.title !== undefined ? String(body.title).trim() : existing.title;
    if (!nextTitle) return reply.status(400).send({ error: 'Maintenance window title cannot be empty.' });

    const startIso = body.start_time ? new Date(body.start_time).toISOString() : existing.start_time;
    const endIso = body.end_time
      ? new Date(body.end_time).toISOString()
      : body.durationMinutes != null
        ? new Date(new Date(startIso).getTime() + Math.max(5, Number(body.durationMinutes)) * 60_000).toISOString()
        : existing.end_time;

    if (new Date(endIso).getTime() <= new Date(startIso).getTime()) {
      return reply.status(400).send({ error: 'Maintenance end time must be after the start time.' });
    }

    db.prepare(`
      UPDATE maintenance_windows
      SET title = ?,
          device_id = ?,
          tenant_id = ?,
          start_time = ?,
          end_time = ?,
          suppress_alerts = ?,
          is_active = ?
      WHERE id = ?
    `).run(
      nextTitle,
      nextDeviceId,
      effectiveNextTenant,
      startIso,
      endIso,
      body.suppress_alerts !== undefined ? (body.suppress_alerts ? 1 : 0) : existing.suppress_alerts,
      body.is_active !== undefined ? (body.is_active ? 1 : 0) : existing.is_active,
      id
    );

    return { success: true, window: db.prepare('SELECT * FROM maintenance_windows WHERE id = ?').get(id) };
  });

  server.delete('/api/maintenance-windows/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db
      .prepare(`
        SELECT m.tenant_id, d.tenant_id as device_tenant_id
        FROM maintenance_windows m
        LEFT JOIN devices d ON m.device_id = d.id
        WHERE m.id = ?
      `)
      .get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Maintenance window not found.' });
    const user = request.auth?.user;
    const tid = existing.tenant_id || existing.device_tenant_id;
    if (tid ? !canUserAccessTenant(user, tid) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    db.prepare('DELETE FROM maintenance_windows WHERE id = ?').run(id);
    return { success: true };
  });
}
