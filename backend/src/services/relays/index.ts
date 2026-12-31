import crypto from 'crypto';
import { db } from '../../db/index.js';
import { agentSocketHub } from '../agent/socketHub.js';

export interface RelayScopeBinding {
  scopeType: 'tenant' | 'site';
  scopeId: string;
  scopeName: string;
  tenantId: string;
  role: 'primary' | 'fallback';
}

export interface RelayAssignmentSummary {
  deviceId: string;
  isAssigned: boolean;
  bindings: RelayScopeBinding[];
  summaryLabel: string;
}

export class RelayAssignedBlockError extends Error {
  public readonly statusCode = 409;
  public readonly code = 'RELAY_ASSIGNED_BLOCK';
  public readonly assignments: RelayAssignmentSummary;

  constructor(assignments: RelayAssignmentSummary) {
    super(
      `Cannot offboard or remove this endpoint because it is currently assigned as an active network relay (${assignments.summaryLabel}). Reassign the primary/fallback relay first.`
    );
    this.name = 'RelayAssignedBlockError';
    this.assignments = assignments;
  }
}

export function getDeviceRelayAssignments(deviceId: string): RelayAssignmentSummary {
  const bindings: RelayScopeBinding[] = [];
  const tenantRows = db
    .prepare(
      'SELECT id, name, primary_relay_device_id, fallback_relay_device_id FROM tenants WHERE primary_relay_device_id = ? OR fallback_relay_device_id = ?'
    )
    .all(deviceId, deviceId) as any[];

  for (const t of tenantRows) {
    if (t.primary_relay_device_id === deviceId) {
      bindings.push({
        scopeType: 'tenant',
        scopeId: t.id,
        scopeName: t.name,
        tenantId: t.id,
        role: 'primary'
      });
    }
    if (t.fallback_relay_device_id === deviceId) {
      bindings.push({
        scopeType: 'tenant',
        scopeId: t.id,
        scopeName: t.name,
        tenantId: t.id,
        role: 'fallback'
      });
    }
  }

  const siteRows = db
    .prepare(
      'SELECT s.id, s.name, s.tenant_id, s.primary_relay_device_id, s.fallback_relay_device_id, t.name as tenant_name FROM sites s LEFT JOIN tenants t ON s.tenant_id = t.id WHERE s.primary_relay_device_id = ? OR s.fallback_relay_device_id = ?'
    )
    .all(deviceId, deviceId) as any[];

  for (const s of siteRows) {
    if (s.primary_relay_device_id === deviceId) {
      bindings.push({
        scopeType: 'site',
        scopeId: s.id,
        scopeName: `${s.tenant_name ? `${s.tenant_name} / ` : ''}${s.name}`,
        tenantId: s.tenant_id,
        role: 'primary'
      });
    }
    if (s.fallback_relay_device_id === deviceId) {
      bindings.push({
        scopeType: 'site',
        scopeId: s.id,
        scopeName: `${s.tenant_name ? `${s.tenant_name} / ` : ''}${s.name}`,
        tenantId: s.tenant_id,
        role: 'fallback'
      });
    }
  }

  const summaryLabel = bindings
    .map((b) => `${b.scopeType === 'tenant' ? 'Client' : 'Site'} "${b.scopeName}" (${b.role})`)
    .join(', ');

  return {
    deviceId,
    isAssigned: bindings.length > 0,
    bindings,
    summaryLabel
  };
}

export function assertDeviceNotActiveRelay(deviceId: string): void {
  const assignments = getDeviceRelayAssignments(deviceId);
  if (assignments.isAssigned) {
    throw new RelayAssignedBlockError(assignments);
  }
}

export interface ResolvedRelayCandidate {
  relayDeviceId: string | null;
  hostname?: string;
  osType?: string;
  ipAddress?: string;
  slot: 'explicit' | 'site_primary' | 'site_fallback' | 'tenant_primary' | 'tenant_fallback' | 'auto_online' | 'none';
  online: boolean;
  wsConnected: boolean;
  failoverUsed: boolean;
  offlineRelays: Array<{ id: string; hostname: string; slot: string }>;
}

/**
 * Resolve the best online relay agent for a site/client/explicit override using
 * deterministic precedence: explicit -> site primary -> site fallback -> tenant primary -> tenant fallback.
 * When `allowAutoFallback` is true and no explicit/configured relay is online, selects the best
 * online non-QuickSupport agent in scope (preferring WSS-connected server/infrastructure roles).
 */
export function resolveActiveRelayForScope(params: {
  tenantId?: string | null;
  siteId?: string | null;
  explicitRelayDeviceId?: string | null;
  allowAutoFallback?: boolean;
}): ResolvedRelayCandidate {
  const candidates: Array<{ id: string; slot: ResolvedRelayCandidate['slot'] }> = [];

  let effectiveTenantId = params.tenantId || null;

  if (params.explicitRelayDeviceId) {
    candidates.push({ id: params.explicitRelayDeviceId, slot: 'explicit' });
  }
  if (params.siteId) {
    const site = db
      .prepare('SELECT primary_relay_device_id, fallback_relay_device_id, tenant_id FROM sites WHERE id = ?')
      .get(params.siteId) as any;
    if (site?.primary_relay_device_id) {
      candidates.push({ id: site.primary_relay_device_id, slot: 'site_primary' });
    }
    if (site?.fallback_relay_device_id) {
      candidates.push({ id: site.fallback_relay_device_id, slot: 'site_fallback' });
    }
    if (!effectiveTenantId && site?.tenant_id) {
      effectiveTenantId = site.tenant_id;
    }
  }
  if (effectiveTenantId) {
    const tenant = db
      .prepare('SELECT primary_relay_device_id, fallback_relay_device_id FROM tenants WHERE id = ?')
      .get(effectiveTenantId) as any;
    if (tenant?.primary_relay_device_id) {
      candidates.push({ id: tenant.primary_relay_device_id, slot: 'tenant_primary' });
    }
    if (tenant?.fallback_relay_device_id) {
      candidates.push({ id: tenant.fallback_relay_device_id, slot: 'tenant_fallback' });
    }
  }

  const seen = new Set<string>();
  const offlineRelays: Array<{ id: string; hostname: string; slot: string }> = [];

  for (const cand of candidates) {
    if (!cand.id || seen.has(cand.id)) continue;
    seen.add(cand.id);
    const dev = db
      .prepare('SELECT id, tenant_id, hostname, os_type, ip_address, status, lifecycle_state FROM devices WHERE id = ?')
      .get(cand.id) as any;
    if (!dev || (dev.lifecycle_state && dev.lifecycle_state !== 'active')) {
      offlineRelays.push({ id: cand.id, hostname: dev?.hostname || cand.id, slot: cand.slot });
      continue;
    }
    if (effectiveTenantId && dev.tenant_id !== effectiveTenantId) {
      continue; // Enforce tenant isolation across explicit/site/tenant relay bindings (C5)
    }
    const wsConnected = agentSocketHub.isConnected(dev.id);
    const isOnline = wsConnected || dev.status === 'online';
    if (isOnline) {
      return {
        relayDeviceId: dev.id,
        hostname: dev.hostname,
        osType: dev.os_type,
        ipAddress: dev.ip_address,
        slot: cand.slot,
        online: true,
        wsConnected,
        failoverUsed: offlineRelays.length > 0 || cand.slot.endsWith('fallback'),
        offlineRelays
      };
    }
    offlineRelays.push({ id: dev.id, hostname: dev.hostname || cand.id, slot: cand.slot });
  }

  if (params.allowAutoFallback && !params.explicitRelayDeviceId) {
    const autoRows = db
      .prepare(
        `SELECT id, tenant_id, hostname, os_type, ip_address, status, device_role, lifecycle_state
         FROM devices
         WHERE COALESCE(lifecycle_state, 'active') = 'active'
           AND LOWER(COALESCE(device_role, '')) != 'quicksupport'
           AND (? IS NULL OR tenant_id = ?)`
      )
      .all(effectiveTenantId, effectiveTenantId) as any[];
    const onlineAuto = autoRows
      .map((d) => ({ d, ws: agentSocketHub.isConnected(d.id) }))
      .filter(({ d, ws }) => ws || d.status === 'online');
    if (onlineAuto.length > 0) {
      const roleRank = (roleRaw: unknown): number => {
        const r = String(roleRaw || '').toLowerCase();
        if (r === 'domain controller') return 0;
        if (r === 'hypervisor') return 1;
        if (r === 'server' || r === 'virtual server') return 2;
        return 3;
      };
      onlineAuto.sort((a, b) => {
        if (a.ws !== b.ws) return a.ws ? -1 : 1;
        const rr = roleRank(a.d.device_role) - roleRank(b.d.device_role);
        if (rr !== 0) return rr;
        return String(a.d.hostname || '').localeCompare(String(b.d.hostname || ''));
      });
      const best = onlineAuto[0];
      return {
        relayDeviceId: best.d.id,
        hostname: best.d.hostname,
        osType: best.d.os_type,
        ipAddress: best.d.ip_address,
        slot: 'auto_online',
        online: true,
        wsConnected: best.ws,
        failoverUsed: offlineRelays.length > 0,
        offlineRelays
      };
    }
  }

  return {
    relayDeviceId: null,
    slot: 'none',
    online: false,
    wsConnected: false,
    failoverUsed: false,
    offlineRelays
  };
}

function validateRelayDeviceCandidate(deviceId: string | null | undefined, expectedTenantId: string): string | null {
  const cleanId = deviceId ? String(deviceId).trim() : '';
  if (!cleanId) return null;
  const dev = db
    .prepare('SELECT id, tenant_id, hostname, lifecycle_state FROM devices WHERE id = ?')
    .get(cleanId) as any;
  if (!dev) {
    throw new Error(`Selected relay device '${cleanId}' was not found.`);
  }
  if (dev.lifecycle_state && dev.lifecycle_state !== 'active') {
    throw new Error(`Endpoint '${dev.hostname || cleanId}' is archived/offboarding and cannot be assigned as a relay.`);
  }
  if (expectedTenantId && dev.tenant_id !== expectedTenantId) {
    throw new Error(`Relay endpoint '${dev.hostname || cleanId}' belongs to a different client organization.`);
  }
  return cleanId;
}

export function setTenantRelays(
  tenantId: string,
  params: { primaryRelayDeviceId?: string | null; fallbackRelayDeviceId?: string | null },
  actorUsername = 'admin'
) {
  const tenant = db.prepare('SELECT id, name FROM tenants WHERE id = ?').get(tenantId) as any;
  if (!tenant) {
    throw new Error('Client organization not found.');
  }
  const primaryId = validateRelayDeviceCandidate(params.primaryRelayDeviceId, tenantId);
  const fallbackId = validateRelayDeviceCandidate(params.fallbackRelayDeviceId, tenantId);
  if (primaryId && fallbackId && primaryId === fallbackId) {
    throw new Error('Primary and fallback relay endpoints must be distinct devices.');
  }
  db.prepare('UPDATE tenants SET primary_relay_device_id = ?, fallback_relay_device_id = ? WHERE id = ?').run(
    primaryId,
    fallbackId,
    tenantId
  );
  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, NULL, 'Client Relay Configuration Updated', ?)
  `).run(
    `aud-relay-${crypto.randomUUID()}`,
    actorUsername,
    `Updated relay agents for client "${tenant.name}": primary=${primaryId || 'none'}, fallback=${fallbackId || 'none'}`
  );
  return {
    tenantId,
    primaryRelayDeviceId: primaryId,
    fallbackRelayDeviceId: fallbackId,
    resolved: resolveActiveRelayForScope({ tenantId })
  };
}

export function setSiteRelays(
  siteId: string,
  params: { primaryRelayDeviceId?: string | null; fallbackRelayDeviceId?: string | null },
  actorUsername = 'admin'
) {
  const site = db.prepare('SELECT id, name, tenant_id FROM sites WHERE id = ?').get(siteId) as any;
  if (!site) {
    throw new Error('Branch site not found.');
  }
  const primaryId = validateRelayDeviceCandidate(params.primaryRelayDeviceId, site.tenant_id);
  const fallbackId = validateRelayDeviceCandidate(params.fallbackRelayDeviceId, site.tenant_id);
  if (primaryId && fallbackId && primaryId === fallbackId) {
    throw new Error('Primary and fallback relay endpoints must be distinct devices.');
  }
  db.prepare('UPDATE sites SET primary_relay_device_id = ?, fallback_relay_device_id = ? WHERE id = ?').run(
    primaryId,
    fallbackId,
    siteId
  );
  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, NULL, 'Site Relay Configuration Updated', ?)
  `).run(
    `aud-relay-${crypto.randomUUID()}`,
    actorUsername,
    `Updated relay agents for site "${site.name}": primary=${primaryId || 'none'}, fallback=${fallbackId || 'none'}`
  );
  return {
    siteId,
    tenantId: site.tenant_id,
    primaryRelayDeviceId: primaryId,
    fallbackRelayDeviceId: fallbackId,
    resolved: resolveActiveRelayForScope({ tenantId: site.tenant_id, siteId })
  };
}

export function listRelayConfiguration(allowedTenants: string[] | null, filterTenantId?: string | null) {
  const cleanFilter = filterTenantId && filterTenantId.trim() && filterTenantId.trim() !== 'all' ? filterTenantId.trim() : null;
  const effectiveAllowed: string[] | null = cleanFilter
    ? allowedTenants === null
      ? [cleanFilter]
      : allowedTenants.includes(cleanFilter)
        ? [cleanFilter]
        : []
    : allowedTenants;

  const tenants = (db.prepare('SELECT * FROM tenants ORDER BY name ASC').all() as any[]).filter(
    (t) => effectiveAllowed === null || effectiveAllowed.includes(t.id)
  );
  const sites = (db.prepare('SELECT * FROM sites ORDER BY name ASC').all() as any[]).filter(
    (s) => effectiveAllowed === null || effectiveAllowed.includes(s.tenant_id)
  );
  const devices = (
    db
      .prepare(
        "SELECT id, tenant_id, site_id, hostname, os_type, ip_address, status, lifecycle_state FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' ORDER BY status DESC, hostname ASC"
      )
      .all() as any[]
  ).filter((d) => effectiveAllowed === null || effectiveAllowed.includes(d.tenant_id));

  const devMap = new Map<string, any>();
  for (const d of devices) {
    devMap.set(d.id, {
      id: d.id,
      tenantId: d.tenant_id,
      siteId: d.site_id || null,
      hostname: d.hostname,
      osType: d.os_type,
      ipAddress: d.ip_address || '',
      status: d.status,
      wsConnected: agentSocketHub.isConnected(d.id)
    });
  }

  const resolveInMem = (ids: Array<{ id: string | null | undefined; slot: ResolvedRelayCandidate['slot'] }>): ResolvedRelayCandidate => {
    const offlineRelays: Array<{ id: string; hostname: string; slot: string }> = [];
    const seen = new Set<string>();
    for (const c of ids) {
      if (!c.id || seen.has(c.id)) continue;
      seen.add(c.id);
      const d = devMap.get(c.id);
      if (!d) {
        offlineRelays.push({ id: c.id, hostname: c.id, slot: c.slot });
        continue;
      }
      if (d.wsConnected || d.status === 'online') {
        return {
          relayDeviceId: d.id,
          hostname: d.hostname,
          osType: d.osType,
          ipAddress: d.ipAddress,
          slot: c.slot,
          online: true,
          wsConnected: Boolean(d.wsConnected),
          failoverUsed: offlineRelays.length > 0 || c.slot.endsWith('fallback'),
          offlineRelays
        };
      }
      offlineRelays.push({ id: d.id, hostname: d.hostname || c.id, slot: c.slot });
    }
    return {
      relayDeviceId: null,
      hostname: undefined,
      osType: undefined,
      ipAddress: undefined,
      slot: 'none',
      online: false,
      wsConnected: false,
      failoverUsed: false,
      offlineRelays
    };
  };

  const tenantMap = new Map(tenants.map((t) => [t.id, t]));

  return {
    tenants: tenants.map((t) => ({
      id: t.id,
      name: t.name,
      primaryRelayDeviceId: t.primary_relay_device_id || null,
      fallbackRelayDeviceId: t.fallback_relay_device_id || null,
      primaryRelay: t.primary_relay_device_id ? devMap.get(t.primary_relay_device_id) || null : null,
      fallbackRelay: t.fallback_relay_device_id ? devMap.get(t.fallback_relay_device_id) || null : null,
      resolved: resolveInMem([
        { id: t.primary_relay_device_id, slot: 'tenant_primary' },
        { id: t.fallback_relay_device_id, slot: 'tenant_fallback' }
      ])
    })),
    sites: sites.map((s) => {
      const pt = tenantMap.get(s.tenant_id);
      return {
        id: s.id,
        tenantId: s.tenant_id,
        name: s.name,
        subnet: s.subnet,
        primaryRelayDeviceId: s.primary_relay_device_id || null,
        fallbackRelayDeviceId: s.fallback_relay_device_id || null,
        primaryRelay: s.primary_relay_device_id ? devMap.get(s.primary_relay_device_id) || null : null,
        fallbackRelay: s.fallback_relay_device_id ? devMap.get(s.fallback_relay_device_id) || null : null,
        resolved: resolveInMem([
          { id: s.primary_relay_device_id, slot: 'site_primary' },
          { id: s.fallback_relay_device_id, slot: 'site_fallback' },
          { id: pt?.primary_relay_device_id, slot: 'tenant_primary' },
          { id: pt?.fallback_relay_device_id, slot: 'tenant_fallback' }
        ])
      };
    }),
    candidates: devices.map((d) => devMap.get(d.id))
  };
}
