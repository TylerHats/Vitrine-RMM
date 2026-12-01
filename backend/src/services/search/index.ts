import { db } from '../../db/index.js';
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

export function executeGlobalSearch(params: {
  query: string;
  tenantId?: string | null;
  allowedTenants: string[] | null;
  isClientAdmin?: boolean;
  limit?: number;
}): GlobalSearchResult {
  const qRaw = String(params.query || '').trim();
  if (!qRaw) {
    return {
      query: '',
      exactMatches: [],
      similarMatches: [],
      totalDevicesMatched: 0,
      totalEntitiesMatched: 0
    };
  }
  const qLower = qRaw.toLowerCase();
  const limit = Math.max(10, Math.min(100, Number(params.limit) || 50));

  const tenantList = db.prepare('SELECT id, name, contact_email FROM tenants').all() as Array<{
    id: string;
    name: string;
    contact_email?: string;
  }>;
  const tenantMap = new Map(tenantList.map((t) => [t.id, t]));
  const siteList = db.prepare('SELECT id, tenant_id, name, subnet FROM sites').all() as Array<{
    id: string;
    tenant_id: string;
    name: string;
    subnet?: string;
  }>;
  const siteMap = new Map(siteList.map((s) => [s.id, s]));

  const isTenantVisible = (tid?: string | null): boolean => {
    if (params.tenantId && params.tenantId !== 'all' && tid !== params.tenantId) return false;
    if (params.allowedTenants === null) return true;
    return Boolean(tid && params.allowedTenants.includes(tid));
  };

  // Preload non-secret custom fields per device
  const cfByDevice = new Map<string, Array<{ label: string; value: string }>>();
  try {
    const cfRows = db
      .prepare(`
        SELECT v.entity_id as device_id, d.label, d.field_type, v.value as value_text
        FROM custom_field_values v
        JOIN custom_field_definitions d ON d.id = v.field_id
        WHERE d.scope = 'device' AND d.field_type != 'secret' AND COALESCE(v.value, '') != ''
      `)
      .all() as Array<{ device_id: string; label: string; field_type: string; value_text: string }>;
    for (const row of cfRows) {
      let arr = cfByDevice.get(row.device_id);
      if (!arr) {
        arr = [];
        cfByDevice.set(row.device_id, arr);
      }
      arr.push({ label: row.label, value: row.value_text });
    }
  } catch {}

  // Preload device notes
  const notesByDevice = new Map<string, string[]>();
  try {
    const noteRows = db
      .prepare("SELECT device_id, content FROM device_notes WHERE COALESCE(content, '') != ''")
      .all() as Array<{ device_id: string; content: string }>;
    for (const nr of noteRows) {
      let arr = notesByDevice.get(nr.device_id);
      if (!arr) {
        arr = [];
        notesByDevice.set(nr.device_id, arr);
      }
      arr.push(nr.content);
    }
  } catch {}

  // Preload installed software matching the query via SQL pushdown instead of full-table V8 scan
  const swByDevice = new Map<string, Array<{ name: string; version: string }>>();
  try {
    const swLike = `%${qLower.replace(/[\\%_]/g, '\\$&')}%`;
    const swRows = db
      .prepare(
        "SELECT device_id, name, version FROM software_inventory WHERE LOWER(name) LIKE ? ESCAPE '\\' LIMIT 150"
      )
      .all(swLike) as Array<{ device_id: string; name: string; version?: string }>;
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

  const devices = db
    .prepare(
      `SELECT id, tenant_id, site_id, hostname, serial_number, logged_in_user, ip_address, public_ip, mac_address,
              tags_json, model, manufacturer, os_type, os_version, os_build, cpu_model, bios_version, device_role,
              status, edr_name, av_products_json, mdm_provider, mdm_compliance_status
       FROM devices
       WHERE COALESCE(lifecycle_state, 'active') != 'archived'`
    )
    .all() as any[];

  const deviceTenantById = new Map<string, string>();
  for (const d of devices) {
    if (d.tenant_id) deviceTenantById.set(d.id, d.tenant_id);
  }

  let deviceMatchCount = 0;

  for (const d of devices) {
    if (!isTenantVisible(d.tenant_id)) continue;
    const tenantName = tenantMap.get(d.tenant_id)?.name || 'Unassigned';
    const siteName = d.site_id ? siteMap.get(d.site_id)?.name || '' : '';

    const fieldCandidates: Array<{ label: string; val: string | null | undefined; weight: number }> = [
      { label: 'Hostname', val: d.hostname, weight: 50 },
      { label: 'Serial Number', val: d.serial_number, weight: 48 },
      { label: 'Logged-In User', val: d.logged_in_user, weight: 46 },
      { label: 'Private IP', val: d.ip_address, weight: 44 },
      { label: 'Public IP', val: d.public_ip, weight: 42 },
      { label: 'MAC Address', val: d.mac_address, weight: 40 },
      { label: 'Tags', val: d.tags_json, weight: 32 },
      { label: 'Model', val: d.model, weight: 28 },
      { label: 'Manufacturer', val: d.manufacturer, weight: 25 },
      { label: 'OS Version', val: d.os_version, weight: 24 },
      { label: 'OS Build', val: d.os_build, weight: 20 },
      { label: 'CPU', val: d.cpu_model, weight: 18 },
      { label: 'BIOS', val: d.bios_version, weight: 16 },
      { label: 'Role', val: d.device_role, weight: 16 },
      { label: 'Client', val: tenantName, weight: 14 },
      { label: 'Site', val: siteName, weight: 14 },
      { label: 'Security / EDR', val: d.edr_name || d.av_products_json, weight: 14 },
      { label: 'MDM Status', val: d.mdm_provider || d.mdm_compliance_status, weight: 12 },
      { label: 'Device ID', val: d.id, weight: 10 }
    ];

    let best: { matchType: SearchMatchType; score: number; field: string; preview: string } | null = null;

    for (const fc of fieldCandidates) {
      const m = scoreFieldMatch(fc.val, qLower, fc.weight);
      if (m && (!best || m.score > best.score)) {
        const preview = m.preview.length > 80 ? `${m.preview.slice(0, 77)}...` : m.preview;
        best = { matchType: m.matchType, score: m.score, field: fc.label, preview };
      }
    }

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
      if (!isTenantVisible(t.id)) continue;
      const m = scoreFieldMatch(t.name, qLower, 35) || scoreFieldMatch(t.contact_email, qLower, 20);
      if (m) {
        recordHit({
          kind: 'tenant',
          id: t.id,
          title: t.name,
          subtitle: t.contact_email || 'Client Organization',
          tenant_id: t.id,
          tenant_name: t.name,
          matchedField: 'Client Name',
          matchedValue: m.preview.slice(0, 80),
          matchType: m.matchType,
          score: m.score
        });
      }
    }

    if (isModuleEnabled('network_topology')) {
      try {
        const appliances = db.prepare('SELECT * FROM network_appliances').all() as any[];
        for (const a of appliances) {
          if (!isTenantVisible(a.tenant_id)) continue;
          const m =
            scoreFieldMatch(a.name, qLower, 32) ||
            scoreFieldMatch(a.ip_address, qLower, 36) ||
            scoreFieldMatch(a.mac_address, qLower, 34) ||
            scoreFieldMatch(a.vendor, qLower, 20) ||
            scoreFieldMatch(a.vendor_model, qLower, 20);
          if (m) {
            recordHit({
              kind: 'appliance',
              id: a.id,
              title: a.name,
              subtitle: `${a.vendor || a.vendor_model || 'Network'} • ${a.ip_address || ''}`,
              status: a.status,
              ip_address: a.ip_address,
              tenant_id: a.tenant_id,
              tenant_name: tenantMap.get(a.tenant_id)?.name,
              matchedField: 'Network / OOB Appliance',
              matchedValue: m.preview.slice(0, 80),
              matchType: m.matchType,
              score: m.score
            });
          }
        }
      } catch {}
    }

    if (isModuleEnabled('virtualization')) {
      try {
        const vms = db
          .prepare(`
            SELECT v.id, v.host_id, v.vmid, v.name, v.status, v.os, h.name as host_name, h.tenant_id
            FROM virtualization_vms v
            LEFT JOIN virtualization_hosts h ON h.id = v.host_id
          `)
          .all() as any[];
        for (const v of vms) {
          if (!isTenantVisible(v.tenant_id)) continue;
          const m = scoreFieldMatch(v.name, qLower, 28) || scoreFieldMatch(v.os, qLower, 18);
          if (m) {
            recordHit({
              kind: 'vm',
              id: v.id,
              title: v.name,
              subtitle: `VM (${v.host_name || 'Hypervisor'}) • ${v.status || 'Unknown'}`,
              status: v.status,
              tenant_id: v.tenant_id || undefined,
              matchedField: 'Virtual Machine',
              matchedValue: m.preview.slice(0, 80),
              matchType: m.matchType,
              score: m.score
            });
          }
        }
      } catch {}
    }

    if (isModuleEnabled('psa_ticketing')) {
      try {
        const tickets = db
          .prepare(`
            SELECT p.id, p.ticket_number, p.title, p.client_name, p.device_id, p.tenant_id as ticket_tenant_id, p.status, p.priority,
                   t.id as resolved_client_tenant_id
            FROM psa_tickets p
            LEFT JOIN tenants t ON LOWER(p.client_name) = LOWER(t.name)
          `)
          .all() as any[];
        for (const tk of tickets) {
          const ticketTenant =
            tk.ticket_tenant_id ||
            (tk.device_id ? deviceTenantById.get(tk.device_id) || null : null) ||
            tk.resolved_client_tenant_id ||
            null;
          if (!isTenantVisible(ticketTenant)) continue;
          const m =
            scoreFieldMatch(tk.ticket_number, qLower, 34) ||
            scoreFieldMatch(tk.title, qLower, 26) ||
            scoreFieldMatch(tk.client_name, qLower, 18);
          if (m) {
            recordHit({
              kind: 'ticket',
              id: tk.id,
              title: tk.ticket_number ? `${tk.ticket_number}: ${tk.title}` : tk.title,
              subtitle: `Ticket (${tk.priority}) • ${tk.status}`,
              status: tk.status,
              tenant_id: ticketTenant || undefined,
              matchedField: 'Ticket',
              matchedValue: m.preview.slice(0, 80),
              matchType: m.matchType,
              score: m.score
            });
          }
        }
      } catch {}
    }

    if (isModuleEnabled('documentation')) {
      try {
        const docs = db.prepare('SELECT id, tenant_id, title, category FROM documentation_articles').all() as any[];
        for (const doc of docs) {
          if (doc.tenant_id && !isTenantVisible(doc.tenant_id)) continue;
          const m = scoreFieldMatch(doc.title, qLower, 24) || scoreFieldMatch(doc.category, qLower, 16);
          if (m) {
            recordHit({
              kind: 'doc',
              id: doc.id,
              title: doc.title,
              subtitle: `Runbook • ${doc.category}`,
              tenant_id: doc.tenant_id,
              matchedField: 'Documentation',
              matchedValue: m.preview.slice(0, 80),
              matchType: m.matchType,
              score: m.score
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
