import { db, isDevicesFtsAvailable } from '../../db/index.js';
import { isModuleEnabled } from '../modules/index.js';

export type SearchMatchType = 'exact' | 'prefix' | 'contains' | 'fuzzy';

export interface GlobalSearchHit {
  kind: 'device' | 'tenant' | 'site' | 'appliance' | 'vm' | 'ticket' | 'doc';
  id: string;
  title: string;
  subtitle: string;
  status?: string;
  os_type?: string;
  ip_address?: string;
  tenant_id?: string;
  tenant_name?: string;
  site_name?: string;
  matchedField: string;
  matchedValue: string;
  matchType: SearchMatchType;
  score: number;
}

export interface GlobalSearchResult {
  query: string;
  exactMatches: GlobalSearchHit[];
  similarMatches: GlobalSearchHit[];
  totalDevicesMatched: number;
  totalEntitiesMatched: number;
}

function boundedLevenshtein(a: string, b: string, maxDist = 2): number {
  const al = a.length;
  const bl = b.length;
  if (Math.abs(al - bl) > maxDist) return maxDist + 1;
  if (al === 0) return bl;
  if (bl === 0) return al;
  let prev = Array.from({ length: bl + 1 }, (_, i) => i);
  for (let i = 1; i <= al; i++) {
    const curr = [i];
    let rowMin = i;
    const ca = a.charCodeAt(i - 1);
    for (let j = 1; j <= bl; j++) {
      const cost = ca === b.charCodeAt(j - 1) ? 0 : 1;
      const val = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
      curr.push(val);
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDist) return maxDist + 1;
    prev = curr;
  }
  return prev[bl];
}

function scoreFieldMatch(
  rawValue: string | null | undefined,
  qLower: string,
  fieldWeight = 10
): { matchType: SearchMatchType; score: number; preview: string } | null {
  if (!rawValue) return null;
  const valStr = String(rawValue).trim();
  if (!valStr) return null;
  const lower = valStr.toLowerCase();

  if (lower === qLower) {
    return { matchType: 'exact', score: 1000 + fieldWeight, preview: valStr };
  }

  const tokens = lower.split(/[\s,;\\/|]+/).filter(Boolean);
  if (tokens.includes(qLower)) {
    return { matchType: 'exact', score: 950 + fieldWeight, preview: valStr };
  }

  if (lower.startsWith(qLower)) {
    return { matchType: 'prefix', score: 700 + fieldWeight, preview: valStr };
  }

  if (tokens.some((t) => t.startsWith(qLower))) {
    return { matchType: 'prefix', score: 650 + fieldWeight, preview: valStr };
  }

  if (lower.includes(qLower)) {
    return { matchType: 'contains', score: 500 + fieldWeight, preview: valStr };
  }

  if (qLower.length >= 4) {
    const maxDist = qLower.length >= 7 ? 2 : 1;
    if (boundedLevenshtein(lower.slice(0, 64), qLower, maxDist) <= maxDist) {
      return { matchType: 'fuzzy', score: 250 + fieldWeight, preview: valStr };
    }
    for (const tok of tokens) {
      if (tok.length >= 3 && boundedLevenshtein(tok.slice(0, 64), qLower, maxDist) <= maxDist) {
        return { matchType: 'fuzzy', score: 220 + fieldWeight, preview: valStr };
      }
    }
  }

  return null;
}

function escapeLikePattern(val: string): string {
  return val.replace(/[\\%_]/g, '\\$&');
}

function buildSearchLikePatterns(qLower: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const add = (tok: string) => {
    const clean = tok.trim();
    if (!clean) return;
    const pat = `%${escapeLikePattern(clean)}%`;
    if (!seen.has(pat)) {
      seen.add(pat);
      out.push(pat);
    }
  };

  add(qLower);
  if (qLower.length >= 4 && qLower.length < 7) {
    // Any single edit (dist <= 1) leaves at least one half contiguous
    add(qLower.slice(0, 2));
    add(qLower.slice(2, 4));
  } else if (qLower.length >= 7) {
    // Any two edits (dist <= 2) leave at least one of three disjoint slices contiguous
    const step = Math.floor(qLower.length / 3);
    add(qLower.slice(0, 2));
    add(qLower.slice(step, step + 2));
    add(qLower.slice(step * 2, step * 2 + 2));
  }
  return out;
}

function trimFtsToken(tok: string): string {
  const isAlnum = (c: string) => /[a-zA-Z0-9]/.test(c);
  const isTail = (c: string) => /[a-zA-Z0-9._:/-]/.test(c);
  let start = 0;
  while (start < tok.length && !isAlnum(tok[start])) start++;
  let end = tok.length;
  while (end > start && !isTail(tok[end - 1])) end--;
  return tok.slice(start, end);
}

function buildDevicesFtsMatchQuery(qRaw: string): string | null {
  const parts = String(qRaw || '')
    .trim()
    .split(/\s+/)
    .map((tok) => trimFtsToken(tok))
    .filter((tok) => tok.length >= 2 && /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{1,63}$/.test(tok));
  if (parts.length === 0) return null;
  return parts.map((t) => `"${t}"*`).join(' ');
}

function buildLikeOrClause(expr: string, patterns: string[]): { sql: string; params: string[] } {
  const parts = patterns.map(() => `LOWER(${expr}) LIKE ? ESCAPE '\\'`);
  return { sql: `(${parts.join(' OR ')})`, params: [...patterns] };
}

function pickBestFieldMatch(
  candidates: Array<{ field: string; val: string | null | undefined; weight: number }>,
  qLower: string
): { matchType: SearchMatchType; score: number; field: string; preview: string } | null {
  let best: { matchType: SearchMatchType; score: number; field: string; preview: string } | null = null;
  for (const c of candidates) {
    const m = scoreFieldMatch(c.val, qLower, c.weight);
    if (m && (!best || m.score > best.score)) {
      const preview = m.preview.length > 80 ? `${m.preview.slice(0, 77)}...` : m.preview;
      best = { matchType: m.matchType, score: m.score, field: c.field, preview };
    }
  }
  return best;
}

export function executeGlobalSearch(params: {
  query: string;
  tenantId?: string | null;
  allowedTenants: string[] | null;
  isClientAdmin?: boolean;
  limit?: number;
}): GlobalSearchResult {
  const qRaw = String(params.query || '').trim();
  const emptyResult: GlobalSearchResult = {
    query: qRaw,
    exactMatches: [],
    similarMatches: [],
    totalDevicesMatched: 0,
    totalEntitiesMatched: 0
  };
  if (!qRaw) {
    return emptyResult;
  }

  let scopedTenantIds: string[] | null = null;
  if (params.allowedTenants !== null) {
    if (params.allowedTenants.length === 0) {
      return emptyResult;
    }
    if (params.tenantId && params.tenantId !== 'all') {
      if (!params.allowedTenants.includes(params.tenantId)) {
        return emptyResult;
      }
      scopedTenantIds = [params.tenantId];
    } else {
      scopedTenantIds = params.allowedTenants;
    }
  } else if (params.tenantId && params.tenantId !== 'all') {
    scopedTenantIds = [params.tenantId];
  }

  const SQL_IN_CHUNK_SIZE = 400;

  const chunkValues = <T>(items: T[], chunkSize = SQL_IN_CHUNK_SIZE): T[][] => {
    if (items.length <= chunkSize) return items.length > 0 ? [items] : [];
    const out: T[][] = [];
    for (let i = 0; i < items.length; i += chunkSize) {
      out.push(items.slice(i, i + chunkSize));
    }
    return out;
  };

  const runTenantScopedQuery = <T>(
    col: string,
    queryFn: (scope: { sql: string; params: any[] }) => T[]
  ): T[] => {
    if (!scopedTenantIds) return queryFn({ sql: '1=1', params: [] });
    if (scopedTenantIds.length === 0) return [];
    const results: T[] = [];
    for (const chunk of chunkValues(scopedTenantIds)) {
      results.push(
        ...queryFn({
          sql: `${col} IN (${chunk.map(() => '?').join(',')})`,
          params: chunk
        })
      );
    }
    return results;
  };

  const qLower = qRaw.toLowerCase();
  const limit = Math.max(10, Math.min(100, Number(params.limit) || 50));
  const likePatterns = buildSearchLikePatterns(qLower);

  const tenantList = runTenantScopedQuery('id', (scope) =>
    db.prepare(`SELECT id, name, contact_email FROM tenants WHERE ${scope.sql}`).all(...scope.params) as Array<{
      id: string;
      name: string;
      contact_email?: string;
    }>
  );
  const tenantMap = new Map(tenantList.map((t) => [t.id, t]));

  const siteList = runTenantScopedQuery('tenant_id', (scope) =>
    db.prepare(`SELECT id, tenant_id, name, subnet FROM sites WHERE ${scope.sql}`).all(...scope.params) as Array<{
      id: string;
      tenant_id: string;
      name: string;
      subnet?: string;
    }>
  );
  const siteMap = new Map(siteList.map((s) => [s.id, s]));

  const matchedTenantIds = tenantList
    .filter((t) => scoreFieldMatch(t.name, qLower, 14) || scoreFieldMatch(t.contact_email, qLower, 10))
    .map((t) => t.id);
  const matchedSiteIds = siteList
    .filter((s) => scoreFieldMatch(s.name, qLower, 14) || scoreFieldMatch(s.subnet, qLower, 10))
    .map((s) => s.id);

  // Preload matching non-secret custom fields scoped to authorized non-archived devices
  const cfByDevice = new Map<string, Array<{ label: string; value: string }>>();
  try {
    const cfLike = buildLikeOrClause("COALESCE(v.value, '')", likePatterns);
    const cfRows = runTenantScopedQuery('dev.tenant_id', (scope) =>
      db
        .prepare(`
          SELECT v.entity_id as device_id, d.label, v.value as value_text
          FROM custom_field_values v
          JOIN custom_field_definitions d ON d.id = v.field_id
          JOIN devices dev ON dev.id = v.entity_id
          WHERE d.scope = 'device'
            AND COALESCE(d.field_type, 'text') != 'secret'
            AND COALESCE(v.value, '') != ''
            AND COALESCE(dev.lifecycle_state, 'active') != 'archived'
            AND ${scope.sql}
            AND ${cfLike.sql}
        `)
        .all(...scope.params, ...cfLike.params) as Array<{
        device_id: string;
        label: string;
        value_text: string;
      }>
    );
    for (const row of cfRows) {
      let arr = cfByDevice.get(row.device_id);
      if (!arr) {
        arr = [];
        cfByDevice.set(row.device_id, arr);
      }
      arr.push({ label: row.label, value: row.value_text });
    }
  } catch {}

  // Preload matching device notes scoped to authorized non-archived devices
  const notesByDevice = new Map<string, string[]>();
  try {
    const noteLike = buildLikeOrClause("COALESCE(n.content, '')", likePatterns);
    const noteRows = runTenantScopedQuery('dev.tenant_id', (scope) =>
      db
        .prepare(`
          SELECT n.device_id, n.content
          FROM device_notes n
          JOIN devices dev ON dev.id = n.device_id
          WHERE COALESCE(n.content, '') != ''
            AND COALESCE(dev.lifecycle_state, 'active') != 'archived'
            AND ${scope.sql}
            AND ${noteLike.sql}
        `)
        .all(...scope.params, ...noteLike.params) as Array<{ device_id: string; content: string }>
    );
    for (const nr of noteRows) {
      let arr = notesByDevice.get(nr.device_id);
      if (!arr) {
        arr = [];
        notesByDevice.set(nr.device_id, arr);
      }
      arr.push(nr.content);
    }
  } catch {}

  // Preload matching installed software scoped to authorized devices (without global LIMIT starvation)
  const swByDevice = new Map<string, Array<{ name: string; version: string }>>();
  try {
    const swLike = `%${escapeLikePattern(qLower)}%`;
    const swRows = runTenantScopedQuery('dev.tenant_id', (scope) =>
      db
        .prepare(`
          SELECT DISTINCT sw.device_id, sw.name, sw.version
          FROM software_inventory sw
          JOIN devices dev ON dev.id = sw.device_id
          WHERE COALESCE(dev.lifecycle_state, 'active') != 'archived'
            AND ${scope.sql}
            AND LOWER(sw.name) LIKE ? ESCAPE '\\'
        `)
        .all(...scope.params, swLike) as Array<{ device_id: string; name: string; version?: string }>
    );
    for (const row of swRows) {
      let arr = swByDevice.get(row.device_id);
      if (!arr) {
        arr = [];
        swByDevice.set(row.device_id, arr);
      }
      arr.push({ name: row.name, version: row.version || '' });
    }
  } catch {}

  const exactMatches: GlobalSearchHit[] = [];
  const similarMatches: GlobalSearchHit[] = [];

  const recordHit = (hit: GlobalSearchHit) => {
    if (hit.matchType === 'exact') exactMatches.push(hit);
    else similarMatches.push(hit);
  };

  const preMatchedDevIds = Array.from(
    new Set([...cfByDevice.keys(), ...notesByDevice.keys(), ...swByDevice.keys()])
  );
  const devBlobExpr = [
    'd.id',
    'd.hostname',
    'd.serial_number',
    'd.logged_in_user',
    'd.ip_address',
    'd.public_ip',
    'd.mac_address',
    'd.tags_json',
    'd.model',
    'd.manufacturer',
    'd.os_type',
    'd.os_version',
    'd.os_build',
    'd.cpu_model',
    'd.bios_version',
    'd.device_role',
    'd.edr_name',
    'd.av_products_json',
    'd.mdm_provider',
    'd.mdm_compliance_status'
  ]
    .map((c) => `COALESCE(${c}, '')`)
    .join(" || ' ' || ");
  const devLike = buildLikeOrClause(devBlobExpr, likePatterns);
  const deviceSelectCols = `
    SELECT d.id, d.tenant_id, d.site_id, d.hostname, d.serial_number, d.logged_in_user, d.ip_address, d.public_ip, d.mac_address,
           d.tags_json, d.model, d.manufacturer, d.os_type, d.os_version, d.os_build, d.cpu_model, d.bios_version, d.device_role,
           d.status, d.edr_name, d.av_products_json, d.mdm_provider, d.mdm_compliance_status
    FROM devices d
  `;
  const deviceMap = new Map<string, any>();
  const collectDevices = (predicateSql: string, predicateParams: any[]) => {
    const rows = runTenantScopedQuery('d.tenant_id', (scope) =>
      db
        .prepare(
          `${deviceSelectCols}
           WHERE COALESCE(d.lifecycle_state, 'active') != 'archived'
             AND ${scope.sql}
             AND (${predicateSql})`
        )
        .all(...scope.params, ...predicateParams) as any[]
    );
    for (const row of rows) {
      if (!deviceMap.has(row.id)) deviceMap.set(row.id, row);
    }
  };

  let ftsMatchedIds: string[] = [];
  if (isDevicesFtsAvailable()) {
    const ftsExpr = buildDevicesFtsMatchQuery(qRaw);
    if (ftsExpr) {
      try {
        ftsMatchedIds = runTenantScopedQuery('d.tenant_id', (scope) =>
          db
            .prepare(
              `SELECT f.device_id
               FROM devices_fts f
               JOIN devices d ON d.id = f.device_id
               WHERE COALESCE(d.lifecycle_state, 'active') != 'archived'
                 AND ${scope.sql}
                 AND devices_fts MATCH ?`
            )
            .all(...scope.params, ftsExpr) as Array<{ device_id: string }>
        ).map((r) => r.device_id);
      } catch {
        ftsMatchedIds = [];
      }
    }
  }

  if (ftsMatchedIds.length > 0) {
    for (const chunk of chunkValues(ftsMatchedIds)) {
      collectDevices(`d.id IN (${chunk.map(() => '?').join(',')})`, chunk);
    }
  } else {
    collectDevices(devLike.sql, devLike.params);
  }
  for (const chunk of chunkValues(preMatchedDevIds)) {
    collectDevices(`d.id IN (${chunk.map(() => '?').join(',')})`, chunk);
  }
  for (const chunk of chunkValues(matchedTenantIds)) {
    collectDevices(`d.tenant_id IN (${chunk.map(() => '?').join(',')})`, chunk);
  }
  for (const chunk of chunkValues(matchedSiteIds)) {
    collectDevices(`d.site_id IN (${chunk.map(() => '?').join(',')})`, chunk);
  }
  const devices = Array.from(deviceMap.values());

  let deviceMatchCount = 0;

  for (const d of devices) {
    const tenantName = tenantMap.get(d.tenant_id)?.name || 'Unassigned';
    const siteName = d.site_id ? siteMap.get(d.site_id)?.name || '' : '';

    const fieldCandidates: Array<{ field: string; val: string | null | undefined; weight: number }> = [
      { field: 'Hostname', val: d.hostname, weight: 50 },
      { field: 'Serial Number', val: d.serial_number, weight: 48 },
      { field: 'Logged-In User', val: d.logged_in_user, weight: 46 },
      { field: 'Private IP', val: d.ip_address, weight: 44 },
      { field: 'Public IP', val: d.public_ip, weight: 42 },
      { field: 'MAC Address', val: d.mac_address, weight: 40 },
      { field: 'Tags', val: d.tags_json, weight: 32 },
      { field: 'Model', val: d.model, weight: 28 },
      { field: 'Manufacturer', val: d.manufacturer, weight: 25 },
      { field: 'OS Version', val: d.os_version, weight: 24 },
      { field: 'OS Build', val: d.os_build, weight: 20 },
      { field: 'CPU', val: d.cpu_model, weight: 18 },
      { field: 'BIOS', val: d.bios_version, weight: 16 },
      { field: 'Role', val: d.device_role, weight: 16 },
      { field: 'Client', val: tenantName, weight: 14 },
      { field: 'Site', val: siteName, weight: 14 },
      { field: 'Security / EDR', val: d.edr_name, weight: 14 },
      { field: 'Antivirus / Security Products', val: d.av_products_json, weight: 13 },
      { field: 'MDM Provider', val: d.mdm_provider, weight: 12 },
      { field: 'MDM Compliance', val: d.mdm_compliance_status, weight: 11 },
      { field: 'Device ID', val: d.id, weight: 10 }
    ];

    let best = pickBestFieldMatch(fieldCandidates, qLower);

    for (const cf of cfByDevice.get(d.id) || []) {
      const m = scoreFieldMatch(cf.value, qLower, 34);
      if (m && (!best || m.score > best.score)) {
        best = {
          matchType: m.matchType,
          score: m.score,
          field: `Custom Field: ${cf.label}`,
          preview: m.preview.slice(0, 80)
        };
      }
    }

    for (const noteContent of notesByDevice.get(d.id) || []) {
      const m = scoreFieldMatch(noteContent, qLower, 12);
      if (m && (!best || m.score > best.score)) {
        best = {
          matchType: m.matchType,
          score: m.score,
          field: 'Device Note',
          preview: m.preview.slice(0, 80)
        };
      }
    }

    for (const sw of swByDevice.get(d.id) || []) {
      const m = scoreFieldMatch(sw.name, qLower, 30);
      if (m && (!best || m.score > best.score)) {
        best = {
          matchType: m.matchType,
          score: m.score,
          field: 'Installed Software',
          preview: sw.version ? `${sw.name} (${sw.version})` : sw.name
        };
      }
    }

    if (best) {
      deviceMatchCount++;
      recordHit({
        kind: 'device',
        id: d.id,
        title: d.hostname || d.id,
        subtitle: `${tenantName}${siteName ? ` / ${siteName}` : ''} • ${d.ip_address || 'No IP'}${d.logged_in_user ? ` • ${d.logged_in_user}` : ''}`,
        status: d.status,
        os_type: d.os_type,
        ip_address: d.ip_address,
        tenant_id: d.tenant_id,
        tenant_name: tenantName,
        site_name: siteName,
        matchedField: best.field,
        matchedValue: best.preview,
        matchType: best.matchType,
        score: best.score
      });
    }
  }

  if (!params.isClientAdmin) {
    for (const t of tenantList) {
      const best = pickBestFieldMatch(
        [
          { field: 'Client Name', val: t.name, weight: 35 },
          { field: 'Client Email', val: t.contact_email, weight: 20 }
        ],
        qLower
      );
      if (best) {
        recordHit({
          kind: 'tenant',
          id: t.id,
          title: t.name,
          subtitle: t.contact_email || 'Client Organization',
          tenant_id: t.id,
          tenant_name: t.name,
          matchedField: best.field,
          matchedValue: best.preview,
          matchType: best.matchType,
          score: best.score
        });
      }
    }

    if (isModuleEnabled('network_topology')) {
      try {
        const appLike = buildLikeOrClause(
          "COALESCE(name,'') || ' ' || COALESCE(ip_address,'') || ' ' || COALESCE(mac_address,'') || ' ' || COALESCE(vendor,'') || ' ' || COALESCE(vendor_model,'')",
          likePatterns
        );
        const appliances = runTenantScopedQuery('tenant_id', (scope) =>
          db
            .prepare(`SELECT * FROM network_appliances WHERE ${scope.sql} AND ${appLike.sql}`)
            .all(...scope.params, ...appLike.params) as any[]
        );
        for (const a of appliances) {
          const best = pickBestFieldMatch(
            [
              { field: 'Network / OOB Appliance', val: a.name, weight: 32 },
              { field: 'Network / OOB Appliance', val: a.ip_address, weight: 36 },
              { field: 'Network / OOB Appliance', val: a.mac_address, weight: 34 },
              { field: 'Network / OOB Appliance', val: a.vendor, weight: 20 },
              { field: 'Network / OOB Appliance', val: a.vendor_model, weight: 20 }
            ],
            qLower
          );
          if (best) {
            recordHit({
              kind: 'appliance',
              id: a.id,
              title: a.name,
              subtitle: `${a.vendor || a.vendor_model || 'Network'} • ${a.ip_address || ''}`,
              status: a.status,
              ip_address: a.ip_address,
              tenant_id: a.tenant_id,
              tenant_name: tenantMap.get(a.tenant_id)?.name,
              matchedField: best.field,
              matchedValue: best.preview,
              matchType: best.matchType,
              score: best.score
            });
          }
        }
      } catch {}
    }

    if (isModuleEnabled('virtualization')) {
      try {
        const vmLike = buildLikeOrClause("COALESCE(v.name,'') || ' ' || COALESCE(v.os,'')", likePatterns);
        const vms = runTenantScopedQuery('h.tenant_id', (scope) =>
          db
            .prepare(`
              SELECT v.id, v.host_id, v.vmid, v.name, v.status, v.os, h.name as host_name, h.tenant_id
              FROM virtualization_vms v
              LEFT JOIN virtualization_hosts h ON h.id = v.host_id
              WHERE ${scope.sql} AND ${vmLike.sql}
            `)
            .all(...scope.params, ...vmLike.params) as any[]
        );
        for (const v of vms) {
          const best = pickBestFieldMatch(
            [
              { field: 'Virtual Machine', val: v.name, weight: 28 },
              { field: 'Virtual Machine OS', val: v.os, weight: 18 }
            ],
            qLower
          );
          if (best) {
            recordHit({
              kind: 'vm',
              id: v.id,
              title: v.name,
              subtitle: `VM (${v.host_name || 'Hypervisor'}) • ${v.status || 'Unknown'}`,
              status: v.status,
              tenant_id: v.tenant_id || undefined,
              matchedField: best.field,
              matchedValue: best.preview,
              matchType: best.matchType,
              score: best.score
            });
          }
        }
      } catch {}
    }

    if (isModuleEnabled('psa_ticketing')) {
      try {
        const tktLike = buildLikeOrClause(
          "COALESCE(p.ticket_number,'') || ' ' || COALESCE(p.title,'') || ' ' || COALESCE(p.client_name,'')",
          likePatterns
        );
        const ticketMap = new Map<string, any>();
        for (const tk of runTenantScopedQuery('COALESCE(p.tenant_id, d.tenant_id, t.id)', (scope) =>
          db
            .prepare(`
              SELECT p.id, p.ticket_number, p.title, p.client_name, p.device_id, p.status, p.priority,
                     COALESCE(p.tenant_id, d.tenant_id, t.id) as resolved_tenant_id
              FROM psa_tickets p
              LEFT JOIN devices d ON p.device_id = d.id
              LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
              WHERE ${scope.sql} AND ${tktLike.sql}
            `)
            .all(...scope.params, ...tktLike.params) as any[]
        )) {
          if (!ticketMap.has(tk.id)) ticketMap.set(tk.id, tk);
        }
        const tickets = Array.from(ticketMap.values());
        for (const tk of tickets) {
          const best = pickBestFieldMatch(
            [
              { field: 'Ticket', val: tk.ticket_number, weight: 34 },
              { field: 'Ticket', val: tk.title, weight: 26 },
              { field: 'Ticket', val: tk.client_name, weight: 18 }
            ],
            qLower
          );
          if (best) {
            recordHit({
              kind: 'ticket',
              id: tk.id,
              title: tk.ticket_number ? `${tk.ticket_number}: ${tk.title}` : tk.title,
              subtitle: `Ticket (${tk.priority}) • ${tk.status}`,
              status: tk.status,
              tenant_id: tk.resolved_tenant_id || undefined,
              matchedField: best.field,
              matchedValue: best.preview,
              matchType: best.matchType,
              score: best.score
            });
          }
        }
      } catch {}
    }

    if (isModuleEnabled('documentation')) {
      try {
        // Global docs (tenant_id IS NULL / '') are visible only to MSP-global operators, never tenant-scoped users
        const docLike = buildLikeOrClause("COALESCE(title,'') || ' ' || COALESCE(category,'')", likePatterns);
        const docMap = new Map<string, any>();
        const collectDocs = (whereSql: string, whereParams: any[]) => {
          const rows = db
            .prepare(`SELECT id, tenant_id, title, category FROM documentation_articles WHERE ${whereSql} AND ${docLike.sql}`)
            .all(...whereParams, ...docLike.params) as any[];
          for (const r of rows) {
            if (!docMap.has(r.id)) docMap.set(r.id, r);
          }
        };
        if (params.allowedTenants === null) {
          if (scopedTenantIds) {
            // MSP global admin filtering by a specific client: show that client's docs (+ global docs if not client admin)
            collectDocs("COALESCE(tenant_id, '') = ''", []);
            for (const chunk of chunkValues(scopedTenantIds)) {
              collectDocs(`tenant_id IN (${chunk.map(() => '?').join(',')})`, chunk);
            }
          } else {
            collectDocs('1=1', []);
          }
        } else {
          for (const chunk of chunkValues(scopedTenantIds || [])) {
            collectDocs(`COALESCE(tenant_id, '') != '' AND tenant_id IN (${chunk.map(() => '?').join(',')})`, chunk);
          }
        }
        const docs = Array.from(docMap.values());
        for (const doc of docs) {
          const best = pickBestFieldMatch(
            [
              { field: 'Documentation', val: doc.title, weight: 24 },
              { field: 'Documentation Category', val: doc.category, weight: 16 }
            ],
            qLower
          );
          if (best) {
            recordHit({
              kind: 'doc',
              id: doc.id,
              title: doc.title,
              subtitle: `Runbook • ${doc.category}`,
              tenant_id: doc.tenant_id,
              matchedField: best.field,
              matchedValue: best.preview,
              matchType: best.matchType,
              score: best.score
            });
          }
        }
      } catch {}
    }
  }

  exactMatches.sort((a, b) => b.score - a.score);
  similarMatches.sort((a, b) => b.score - a.score);

  return {
    query: qRaw,
    exactMatches: exactMatches.slice(0, limit),
    similarMatches: similarMatches.slice(0, limit),
    totalDevicesMatched: deviceMatchCount,
    totalEntitiesMatched: exactMatches.length + similarMatches.length
  };
}
