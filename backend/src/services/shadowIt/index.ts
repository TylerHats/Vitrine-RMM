import crypto from 'crypto';
import { db } from '../../db/index.js';
import { executeOnDevice } from '../meshcentral/index.js';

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

export function listShadowItDetections(allowedTenants: string[] | null, tenantId?: string | null) {
  const rows = db
    .prepare(`
      SELECT s.*, d.hostname, d.os_type, d.ip_address, t.name as tenant_name
      FROM shadow_it_detections s
      LEFT JOIN devices d ON s.device_id = d.id
      LEFT JOIN tenants t ON s.tenant_id = t.id
      ORDER BY CASE s.risk_level WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC, s.last_seen DESC
    `)
    .all() as any[];

  return rows.filter((r) => {
    if (allowedTenants !== null && (!r.tenant_id || !allowedTenants.includes(r.tenant_id))) return false;
    if (tenantId && tenantId !== 'all' && r.tenant_id !== tenantId) return false;
    return true;
  });
}

export function scanShadowItFromInventory(allowedTenants: string[] | null, tenantId?: string | null): {
  scannedDevices: number;
  flaggedCount: number;
  detections: any[];
} {
  const devices = (
    db
      .prepare("SELECT id, tenant_id, hostname FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active'")
      .all() as Array<{ id: string; tenant_id: string | null; hostname: string }>
  ).filter((d) => {
    if (allowedTenants !== null && (!d.tenant_id || !allowedTenants.includes(d.tenant_id))) return false;
    if (tenantId && tenantId !== 'all' && d.tenant_id !== tenantId) return false;
    return true;
  });

  let flaggedCount = 0;
  for (const dev of devices) {
    const swRows = db
      .prepare('SELECT name, version, publisher FROM software_inventory WHERE device_id = ?')
      .all(dev.id) as Array<{ name: string; version?: string; publisher?: string }>;

    for (const sw of swRows) {
      for (const sig of ROGUE_SIGNATURES) {
        if (sig.pattern.test(sw.name || '')) {
          const existing = db
            .prepare('SELECT id, status FROM shadow_it_detections WHERE device_id = ? AND app_name = ? LIMIT 1')
            .get(dev.id, sw.name) as { id: string; status: string } | undefined;
          if (existing) {
            db.prepare('UPDATE shadow_it_detections SET last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(existing.id);
          } else {
            db.prepare(`
              INSERT INTO shadow_it_detections (
                id, tenant_id, device_id, app_name, category, source, risk_level, detected_path, status
              ) VALUES (?, ?, ?, ?, ?, 'software_inventory', ?, ?, 'detected')
            `).run(
              `shd-${crypto.randomUUID().slice(0, 8)}`,
              dev.tenant_id || null,
              dev.id,
              sw.name,
              sig.category,
              sig.riskLevel,
              `${sw.publisher || sig.label} (${sw.version || 'installed'})`
            );
            flaggedCount++;
          }
          break;
        }
      }
    }
  }

  return {
    scannedDevices: devices.length,
    flaggedCount,
    detections: listShadowItDetections(allowedTenants, tenantId)
  };
}

export function updateShadowItStatus(id: string, status: 'detected' | 'acknowledged' | 'approved' | 'remediated') {
  const row = db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id) as any;
  if (!row) throw new Error('Shadow IT detection not found.');
  db.prepare('UPDATE shadow_it_detections SET status = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(status, id);
  return db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id);
}

export async function remediateShadowItDetection(id: string, actorUsername = 'admin') {
  const row = db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id) as any;
  if (!row) throw new Error('Shadow IT detection not found.');
  const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(row.device_id) as any;
  if (!dev) throw new Error('Target device not found.');
  const soft = db
    .prepare('SELECT * FROM software_inventory WHERE device_id = ? AND LOWER(name) = LOWER(?) LIMIT 1')
    .get(dev.id, row.app_name) as any;

  const cleanName = String(row.app_name || '').replace(/[^a-zA-Z0-9 ._-]/g, '');
  const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
  const uninstallCmd = soft?.uninstall_command
    ? String(soft.uninstall_command)
    : isWin
      ? `winget uninstall --name '${cleanName.replace(/'/g, "''")}' --silent --accept-source-agreements`
      : `apt-get remove -y '${cleanName.toLowerCase()}' 2>/dev/null || dnf remove -y '${cleanName.toLowerCase()}'`;

  const execRes = await executeOnDevice(dev.id, uninstallCmd, { runAs: 'system', timeoutMs: 25000 });
  if (execRes.live && execRes.exitCode === 0) {
    db.prepare("UPDATE shadow_it_detections SET status = 'remediated', last_seen = CURRENT_TIMESTAMP WHERE id = ?").run(id);
    if (soft?.id) {
      db.prepare('DELETE FROM software_inventory WHERE id = ?').run(soft.id);
    }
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
    success: execRes.live ? execRes.exitCode === 0 : true,
    output: execRes.output,
    queued: execRes.queued,
    detection: db.prepare('SELECT * FROM shadow_it_detections WHERE id = ?').get(id)
  };
}
