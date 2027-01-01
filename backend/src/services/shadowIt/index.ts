import crypto from 'crypto';
import { db } from '../../db/index.js';
import { deviceExecutor } from '../agent/deviceExecutor.js';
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
  { pattern: /\bmesh\s*agent\b|\bmeshcentral\b/i, label: 'MeshCentral / Mesh Agent', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bscreenconnect\b|\bconnectwise\s*control\b/i, label: 'ConnectWise ScreenConnect', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bsplashtop\b/i, label: 'Splashtop Remote', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\blogmein\b/i, label: 'LogMeIn', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\btightvnc\b|\brealvnc\b|\bultravnc\b/i, label: 'VNC Remote Access', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\batera\s*agent\b|\batera\b/i, label: 'Atera Agent', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bsyncro\b/i, label: 'Syncro RMM', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\btactical\s*rmm\b/i, label: 'Tactical RMM', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\banydesk\b/i, label: 'AnyDesk', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bteamviewer\b/i, label: 'TeamViewer', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\brustdesk\b/i, label: 'RustDesk', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bultraviewer\b/i, label: 'UltraViewer', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bchrome remote desktop\b/i, label: 'Chrome Remote Desktop', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bammyy\b/i, label: 'Ammyy Admin', category: 'remote_access', riskLevel: 'high' },
  { pattern: /\bsupremo\b/i, label: 'Supremo Remote', category: 'remote_access', riskLevel: 'medium' },
  { pattern: /\bqbittorrent\b|\butorrent\b|\bbittorrent\b|\btransmission\b/i, label: 'P2P Torrent Client', category: 'p2p_file_sharing', riskLevel: 'high' },
  { pattern: /\bhamachi\b|\bpsiphon\b|\bultrasurf\b|\bproton\s*vpn\b|\bngrok\b|\bcloudflared\b/i, label: 'Unauthorized Tunnel / VPN', category: 'unauthorized_tunnel', riskLevel: 'medium' },
  { pattern: /\btor browser\b/i, label: 'Tor Browser', category: 'unapproved_browser', riskLevel: 'high' }
];

export function buildShadowItProbeCommand(osType: string): { cmd: string; shell: 'powershell' | 'bash' } {
  const os = String(osType || '').toLowerCase();
  if (os === 'windows') {
    return {
      shell: 'powershell',
      cmd: `$ErrorActionPreference='SilentlyContinue'
Get-Service | Where-Object { $_.Status -eq 'Running' -or $_.Name -match 'mesh|anydesk|teamviewer|rustdesk|screenconnect|splashtop|vnc|logmein|atera|syncro|tactical|ngrok|cloudflared|hamachi' } | ForEach-Object { Write-Output "SVC|$($_.Name)|$($_.DisplayName)" }
Get-Process | ForEach-Object { if ($_.ProcessName) { Write-Output "PROC|$($_.ProcessName)|$($_.Path)" } }
Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Where-Object { $_.DisplayName } | ForEach-Object { Write-Output "APP|$($_.DisplayName)|$($_.DisplayVersion)|$($_.Publisher)" }`
    };
  }
  if (os === 'macos') {
    return {
      shell: 'bash',
      cmd: `ps -eo comm,args 2>/dev/null | head -n 250 | awk '{print "PROC|" $0}'; launchctl list 2>/dev/null | awk 'NR>1{print "SVC|" $3}'`
    };
  }
  return {
    shell: 'bash',
    cmd: `ps -eo comm,args 2>/dev/null | head -n 250 | awk '{print "PROC|" $0}'; command -v systemctl >/dev/null 2>&1 && systemctl list-units --type=service --no-legend 2>/dev/null | awk '{print "SVC|" $1 "|" $5}'`
  };
}

export function ingestShadowItLiveProbeOutput(
  device: { id: string; tenant_id?: string | null },
  output: string
): number {
  const existingRows = db
    .prepare('SELECT id, app_name, status FROM shadow_it_detections WHERE device_id = ?')
    .all(device.id) as Array<{ id: string; app_name: string; status: string }>;
  const existingMap = new Map<string, { id: string; status: string }>();
  for (const er of existingRows) {
    existingMap.set(String(er.app_name || '').toLowerCase(), { id: er.id, status: er.status || 'detected' });
  }
  const touchStmt = db.prepare('UPDATE shadow_it_detections SET last_seen = CURRENT_TIMESTAMP WHERE id = ?');
  const reopenStmt = db.prepare(
    "UPDATE shadow_it_detections SET status = 'detected', detected_path = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?"
  );
  const insertStmt = db.prepare(`
    INSERT INTO shadow_it_detections (
      id, tenant_id, device_id, app_name, category, source, risk_level, detected_path, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'detected')
  `);

  let flagged = 0;
  const seenLabels = new Set<string>();
  const lines = String(output || '').split(/\r?\n/);
  const tx = db.transaction(() => {
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      const parts = line.split('|');
      const kind = parts[0];
      const primary = (parts[1] || '').trim();
      const extra = parts.slice(2).join(' ').trim();
      const hay = `${primary} ${extra}`;
      if (!primary) continue;
      for (const sig of ROGUE_SIGNATURES) {
        if (!sig.pattern.test(hay)) continue;
        const appName = sig.label;
        const k = appName.toLowerCase();
        if (seenLabels.has(k)) break;
        seenLabels.add(k);
        const source = kind === 'SVC' ? 'service_probe' : kind === 'PROC' ? 'process_probe' : 'software_inventory';
        const detectedPath = kind === 'SVC'
          ? `Service: ${primary}${extra ? ` (${extra})` : ''}`
          : kind === 'PROC'
            ? `Process: ${primary}${extra ? ` (${extra.slice(0, 120)})` : ''}`
            : `${primary}${extra ? ` (${extra.slice(0, 120)})` : ''}`;
        const existing = existingMap.get(k);
        if (existing) {
          if (existing.status === 'remediated') {
            reopenStmt.run(detectedPath, existing.id);
            existing.status = 'detected';
            flagged++;
          } else {
            touchStmt.run(existing.id);
          }
        } else {
          const newId = `shd-${crypto.randomUUID().slice(0, 8)}`;
          insertStmt.run(
            newId,
            device.tenant_id || null,
            device.id,
            appName,
            sig.category,
            source,
            sig.riskLevel,
            detectedPath
          );
          existingMap.set(k, { id: newId, status: 'detected' });
          flagged++;
        }
        break;
      }
    }
  });
  tx();
  return flagged;
}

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

export async function scanShadowItFleet(
  allowedTenants: string[] | null,
  tenantId?: string | null,
  actorUsername = 'admin'
): Promise<{
  success: boolean;
  scannedDevices: number;
  inventoryScannedCount: number;
  queuedOfflineCount: number;
  flaggedCount: number;
  detections: any[];
}> {
  const devScope = buildTenantScopeSql(allowedTenants, tenantId, 'tenant_id');
  const devices = db
    .prepare(
      `SELECT id, tenant_id, hostname, os_type, status
       FROM devices
       WHERE COALESCE(lifecycle_state, 'active') = 'active'
         AND COALESCE(companion_installed, 0) = 1
         AND ${devScope.sql}`
    )
    .all(...devScope.params) as Array<{
    id: string;
    tenant_id: string | null;
    hostname: string;
    os_type: string;
    status: string;
  }>;

  if (devices.length === 0) {
    return {
      success: true,
      scannedDevices: 0,
      inventoryScannedCount: 0,
      queuedOfflineCount: 0,
      flaggedCount: 0,
      detections: listShadowItDetections(allowedTenants, tenantId)
    };
  }

  let flaggedCount = scanShadowItFromInventory(allowedTenants, tenantId).flaggedCount;
  const onlineDevices = devices.filter((d) => String(d.status || '').toLowerCase() === 'online');
  const offlineDevices = devices.filter((d) => String(d.status || '').toLowerCase() !== 'online');

  let onlineScannedCount = 0;
  const CONCURRENCY = 4;
  for (let i = 0; i < onlineDevices.length; i += CONCURRENCY) {
    const batch = onlineDevices.slice(i, i + CONCURRENCY);
    await Promise.all(
      batch.map(async (dev) => {
        const probe = buildShadowItProbeCommand(dev.os_type);
        try {
          const res = await deviceExecutor.executeCommandOnNode(dev.id, probe.cmd, {
            runAs: 'system',
            shell: probe.shell,
            timeoutMs: 12_000
          });
          if (res.live) {
            onlineScannedCount++;
            flaggedCount += ingestShadowItLiveProbeOutput(dev, res.output || '');
          }
        } catch {
          // Ignore transient probe failures on individual endpoints
        }
      })
    );
  }

  let queuedOfflineCount = 0;
  for (const dev of offlineDevices) {
    const existingQueued = db
      .prepare("SELECT id FROM agent_tasks WHERE device_id = ? AND task_type = 'shadow_it_scan' AND status IN ('queued', 'dispatched') LIMIT 1")
      .get(dev.id);
    if (existingQueued) continue;
    const probe = buildShadowItProbeCommand(dev.os_type);
    db.prepare(`
      INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, created_by, status)
      VALUES (?, ?, ?, 'shadow_it_scan', ?, ?, 'queued')
    `).run(
      `task-${crypto.randomUUID().slice(0, 8)}`,
      dev.id,
      dev.tenant_id || null,
      JSON.stringify({ name: 'Shadow IT & Rogue Tool Scan', cmd: probe.cmd, shell: probe.shell }),
      actorUsername
    );
    queuedOfflineCount++;
  }

  return {
    success: true,
    scannedDevices: onlineScannedCount,
    inventoryScannedCount: devices.length,
    queuedOfflineCount,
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
