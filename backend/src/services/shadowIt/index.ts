import crypto from 'crypto';
import { db } from '../../db/index.js';
import { uninstallDeviceSoftwarePackage } from '../tools/telemetryDeepScan.js';

/**
 * Lightweight Rogue Tool / Shadow IT Detector (strictly NO license-hours or usage metering).
 * Flags unapproved remote access tools, unauthorized VPNs, and P2P utilities in software inventory & processes.
 */

export interface RogueSignature {
  pattern: RegExp;
  label: string;
  category: 'remote_access' | 'p2p_file_sharing' | 'unauthorized_tunnel' | 'unapproved_browser';
  riskLevel: 'high' | 'medium' | 'low';
}

const ROGUE_SIGNATURES: RogueSignature[] = [
  { pattern: /\banydesk\b/i, label: 'AnyDesk', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bteamviewer\b/i, label: 'TeamViewer', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\brustdesk\b/i, label: 'RustDesk', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bultraviewer\b/i, label: 'UltraViewer', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bchrome remote desktop\b/i, label: 'Chrome Remote Desktop', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bammyy\b/i, label: 'Ammyy Admin', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bsupremo\b/i, label: 'Supremo Remote', category: 'remote_access', riskLevel: 'medium' },
  { pattern: /\bqbittorrent\b|\butorrent\b|\bbittorrent\b|\btransmission\b/i, label: 'P2P Torrent Client', category: 'p2p_file_sharing', riskLevel: 'high' },
  { pattern: /\bhamachi\b|\bpsiphon\b|\bultrasurf\b|\bproton\s*vpn\b/i, label: 'Unauthorized Tunnel / VPN', category: 'unauthorized_tunnel', riskLevel: 'medium' },
  { pattern: /\btor browser\b/i, label: 'Tor Browser', category: 'unapproved_browser', riskLevel: 'high' }
];

function buildTenantScopeSql(
  allowedTenants: string[] | null,
  tenantId?: string | null,
  column = 'tenant_id'
): { sql: string; params: any[] } {
  if (allowedTenants !== null) {
    if (allowedTenants.length === 0) {
      return { sql: '1=0', params: [] };
    }
    if (tenantId && tenantId !== 'all') {
      if (!allowedTenants.includes(tenantId)) return { sql: '1=0', params: [] };
      return { sql: `${column} = ?`, params: [tenantId] };
    }
    return {
      sql: `${column} IN (${allowedTenants.map(() => '?').join(',')})`,
      params: [...allowedTenants]
    };
  }
  if (tenantId && tenantId !== 'all') {
    return { sql: `${column} = ?`, params: [tenantId] };
  }
  return { sql: '1=1', params: [] };
}

export function listShadowItDetections(allowedTenants: string[] | null, tenantId?: string | null) {
  const scope = buildTenantScopeSql(allowedTenants, tenantId, 's.tenant_id');
  return db
    .prepare(`
      SELECT s.*, d.hostname, d.os_type, d.ip_address, t.name as tenant_name
      FROM shadow_it_detections s
      LEFT JOIN devices d ON s.device_id = d.id
      LEFT JOIN tenants t ON s.tenant_id = t.id
      WHERE ${scope.sql}
      ORDER BY CASE s.risk_level WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC, s.last_seen DESC
    `)
    .all(...scope.params) as any[];
}

export function scanShadowItFromInventory(allowedTenants: string[] | null, tenantId?: string | null): {
  scannedDevices: number;
  flaggedCount: number;
  detections: any[];
} {
  const devScope = buildTenantScopeSql(allowedTenants, tenantId, 'tenant_id');
  const devices = db
    .prepare(
      `SELECT id, tenant_id, hostname FROM devices
       WHERE COALESCE(lifecycle_state, 'active') = 'active' AND ${devScope.sql}`
    )
    .all(...devScope.params) as Array<{ id: string; tenant_id: string | null; hostname: string }>;

  if (devices.length === 0) {
    return {
      scannedDevices: 0,
      flaggedCount: 0,
      detections: listShadowItDetections(allowedTenants, tenantId)
    };
  }

  const devMap = new Map(devices.map((d) => [d.id, d]));

  const existingRows = db
    .prepare(
      `SELECT id, device_id, app_name, status
       FROM shadow_it_detections
       WHERE ${buildTenantScopeSql(allowedTenants, tenantId, 'tenant_id').sql}`
    )
    .all(...devScope.params) as Array<{
    id: string;
    device_id: string;
    app_name: string;
    status: string;
  }>;
  const existingMap = new Map<string, { id: string; status: string }>();
  for (const er of existingRows) {
    existingMap.set(`${er.device_id}::${String(er.app_name || '').toLowerCase()}`, {
      id: er.id,
      status: er.status || 'detected'
    });
  }

  const swScope = buildTenantScopeSql(allowedTenants, tenantId, 'd.tenant_id');
  const allSw = db
    .prepare(
      `SELECT sw.device_id, sw.name, sw.version, sw.publisher
       FROM software_inventory sw
       JOIN devices d ON d.id = sw.device_id
       WHERE COALESCE(d.lifecycle_state, 'active') = 'active' AND ${swScope.sql}`
    )
    .all(...swScope.params) as Array<{
    device_id: string;
    name: string;
    version?: string;
    publisher?: string;
  }>;

  let flaggedCount = 0;
  const touchStmt = db.prepare('UPDATE shadow_it_detections SET last_seen = CURRENT_TIMESTAMP WHERE id = ?');
  const reopenStmt = db.prepare(
    "UPDATE shadow_it_detections SET status = 'detected', detected_path = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?"
  );
  const insertStmt = db.prepare(`
    INSERT INTO shadow_it_detections (
      id, tenant_id, device_id, app_name, category, source, risk_level, detected_path, status
    ) VALUES (?, ?, ?, ?, ?, 'software_inventory', ?, ?, 'detected')
  `);

  const scanTx = db.transaction(() => {
    for (const sw of allSw) {
      const dev = devMap.get(sw.device_id);
      if (!dev) continue;
      for (const sig of ROGUE_SIGNATURES) {
        if (sig.pattern.test(sw.name || '')) {
          const k = `${dev.id}::${String(sw.name || '').toLowerCase()}`;
          const existing = existingMap.get(k);
          const detectedPath = `${sw.publisher || sig.label} (${sw.version || 'installed'})`;
          if (existing) {
            if (existing.status === 'remediated') {
              // Re-flag if previously remediated software reappears in fresh inventory
              reopenStmt.run(detectedPath, existing.id);
              existing.status = 'detected';
              flaggedCount++;
            } else {
              touchStmt.run(existing.id);
            }
          } else {
            const newId = `shd-${crypto.randomUUID().slice(0, 8)}`;
            insertStmt.run(
              newId,
              dev.tenant_id || null,
              dev.id,
              sw.name,
              sig.category,
              sig.riskLevel,
              detectedPath
            );
            existingMap.set(k, { id: newId, status: 'detected' });
            flaggedCount++;
          }
          break;
        }
      }
    }
  });
  scanTx();

  return {
    scannedDevices: devices.length,
    flaggedCount,
    detections: listShadowItDetections(allowedTenants, tenantId)
  };
}

export function updateShadowItStatus(
  id: string,
  status: 'detected' | 'acknowledged' | 'approved' | 'remediated',
  allowedTenants: string[] | null = null
) {
  const row = db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id) as any;
  if (!row) throw new Error('Shadow IT detection not found.');
  if (allowedTenants !== null && (!row.tenant_id || !allowedTenants.includes(row.tenant_id))) {
    throw new Error('Forbidden: Shadow IT detection is outside your tenant scope.');
  }
  db.prepare('UPDATE shadow_it_detections SET status = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(status, id);
  return db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id);
}

export async function remediateShadowItDetection(
  id: string,
  actorUsername = 'admin',
  allowedTenants: string[] | null = null
) {
  const row = db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id) as any;
  if (!row) throw new Error('Shadow IT detection not found.');
  if (allowedTenants !== null && (!row.tenant_id || !allowedTenants.includes(row.tenant_id))) {
    throw new Error('Forbidden: Shadow IT detection is outside your tenant scope.');
  }
  const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(row.device_id) as any;
  if (!dev) throw new Error('Target device not found.');
  if (allowedTenants !== null && (!dev.tenant_id || !allowedTenants.includes(dev.tenant_id))) {
    throw new Error('Forbidden: Target device is outside your tenant scope.');
  }
  const soft = db
    .prepare('SELECT * FROM software_inventory WHERE device_id = ? AND LOWER(name) = LOWER(?) LIMIT 1')
    .get(dev.id, row.app_name) as any;

  const execRes = await uninstallDeviceSoftwarePackage(
    dev,
    soft || { name: row.app_name, package_manager: '', uninstall_command: '' },
    actorUsername
  );

  if (execRes.dispatchedLive && execRes.exitCode === 0) {
    db.prepare("UPDATE shadow_it_detections SET status = 'remediated', last_seen = CURRENT_TIMESTAMP WHERE id = ?").run(id);
  }
  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, ?, 'Shadow IT Remediation Dispatched', ?)
  `).run(
    `aud-${crypto.randomUUID()}`,
    actorUsername,
    dev.id,
    `Dispatched removal for unapproved tool '${row.app_name}' on ${dev.hostname} (exit=${execRes.exitCode})`
  );
  return {
    success: execRes.success,
    output: execRes.output,
    queued: !execRes.dispatchedLive && execRes.success,
    detection: db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id)
  };
}
