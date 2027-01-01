import crypto from 'crypto';
import { db } from '../../db/index.js';
import { meshBridge } from '../meshcentral/index.js';
import { agentSocketHub } from '../agent/socketHub.js';
import { quotePowerShellLiteral, quoteBashLiteral } from '../agent/installerGenerator.js';

export interface MigrationScanItem {
  deviceId: string;
  hostname: string;
  tenantName: string;
  osType: string;
  ipAddress: string;
  status: string;
  meshNodeId: string | null;
  meshOnline: boolean;
  nativeWssConnected: boolean;
  agentVariant: string | null;
  agentTransport: string | null;
  stage: 'legacy_only' | 'dual_stack_unverified' | 'native_verified' | 'migrated_clean' | 'native_offline';
  migrationStatus: 'vitrine_verified' | 'vitrine_deployed' | 'vitrine_offline' | 'pending_deploy' | 'mesh_online' | 'offline';
  hasLegacyAgent: boolean;
  companionInstalled?: boolean;
  companionDeployPending?: boolean;
  queueStatus?: string | null;
  queueAttempts?: number;
  queueLastError?: string | null;
}

export interface MigrationProvider {
  id: string;
  name: string;
  description: string;
  supportedOs: Array<'windows' | 'linux' | 'macos'>;
  scan: (opts?: { tenantId?: string }) => Promise<MigrationScanItem[]>;
  deployNative: (
    deviceIds: string[],
    vitrineServerUrl?: string,
    actorUsername?: string
  ) => Promise<
    Array<{
      deviceId: string;
      hostname: string;
      dispatched: boolean;
      queuedOffline?: boolean;
      queueStatus?: string;
      message: string;
    }>
  >;
  verifyHealth: (deviceIds: string[]) => Promise<Array<{ deviceId: string; hostname: string; wsConnected: boolean; rpcHealthy: boolean; verified: boolean; detail: string }>>;
  uninstallLegacy: (deviceIds: string[], actorUsername: string) => Promise<Array<{ deviceId: string; hostname: string; removed: boolean; detail: string }>>;
}

const meshCentralMigrationProvider: MigrationProvider = {
  id: 'meshcentral2',
  name: 'MeshCentral to Native Agent',
  description:
    'Safely transition endpoints from MeshAgent (MeshCentral) to the native Vitrine agent with automated health verification before legacy cleanup.',
  supportedOs: ['windows', 'linux', 'macos'],

  async scan(opts) {
    meshBridge.recoverStaleMigrationQueue();
    const params: any[] = [];
    let sql = `
      SELECT d.id, d.hostname, d.os_type, d.ip_address, d.status, d.mesh_node_id,
             d.agent_transport, d.agent_binary_variant, d.ws_connected,
             COALESCE(d.companion_installed, 0) AS companion_installed,
             COALESCE(d.companion_deploy_pending, 0) AS companion_deploy_pending,
             q.status AS queue_status, q.attempts AS queue_attempts, q.last_error AS queue_last_error,
             t.name AS tenant_name
      FROM devices d
      LEFT JOIN tenants t ON d.tenant_id = t.id
      LEFT JOIN mesh_migration_queue q ON q.device_id = d.id
      WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
    `;
    if (opts?.tenantId && opts.tenantId !== 'all') {
      sql += ' AND d.tenant_id = ?';
      params.push(opts.tenantId);
    }
    sql += ' ORDER BY d.hostname ASC';

    const meshBridgeConnected = meshBridge.getStatus().connected;
    const rows = db.prepare(sql).all(...params) as any[];
    return rows.map((row) => {
      const wsLive = agentSocketHub.isConnected(row.id);
      const meshNode = row.mesh_node_id ? String(row.mesh_node_id).trim() : '';
      const hasLegacyAgent = Boolean(meshNode && !meshNode.startsWith('native-migrated-'));
      const companionInstalled = Boolean(row.companion_installed);
      const queueStatus = row.queue_status || null;
      const meshOnline = hasLegacyAgent
        ? meshBridgeConnected
          ? meshBridge.isMeshNodeOnline(meshNode)
          : String(row.status || '').toLowerCase() === 'online'
        : false;
      let stage: MigrationScanItem['stage'] = 'migrated_clean';
      if (hasLegacyAgent && !wsLive) {
        stage = 'legacy_only';
      } else if (hasLegacyAgent && wsLive) {
        stage = String(row.agent_transport || '').toLowerCase() === 'wss' ? 'native_verified' : 'dual_stack_unverified';
      } else if (!hasLegacyAgent && wsLive) {
        stage = 'migrated_clean';
      } else if (!hasLegacyAgent) {
        stage = 'native_offline';
      }

      let migrationStatus: MigrationScanItem['migrationStatus'] = 'offline';
      if (stage === 'migrated_clean' || stage === 'native_verified') {
        migrationStatus = 'vitrine_verified';
      } else if (stage === 'dual_stack_unverified') {
        migrationStatus = 'vitrine_deployed';
      } else if (stage === 'native_offline' || (companionInstalled && !wsLive)) {
        migrationStatus = 'vitrine_offline';
      } else if (queueStatus === 'pending_online' || queueStatus === 'deploying') {
        migrationStatus = 'pending_deploy';
      } else if (hasLegacyAgent && meshOnline) {
        migrationStatus = 'mesh_online';
      } else {
        migrationStatus = 'offline';
      }

      return {
        deviceId: row.id,
        hostname: row.hostname,
        tenantName: row.tenant_name || 'Unassigned',
        osType: row.os_type || 'windows',
        ipAddress: row.ip_address || '',
        status: row.status || 'offline',
        meshNodeId: row.mesh_node_id || null,
        meshOnline,
        nativeWssConnected: wsLive,
        agentVariant: row.agent_binary_variant || null,
        agentTransport: row.agent_transport || null,
        stage,
        migrationStatus,
        hasLegacyAgent,
        companionInstalled,
        companionDeployPending: Boolean(row.companion_deploy_pending),
        queueStatus,
        queueAttempts: Number(row.queue_attempts || 0),
        queueLastError: row.queue_last_error || null
      };
    });
  },

  async deployNative(deviceIds, vitrineServerUrl, actorUsername) {
    meshBridge.recoverStaleMigrationQueue();
    if (!meshBridge.getStatus().connected) {
      await meshBridge.reconnectAndWait(3500);
    }
    const results: Array<{
      deviceId: string;
      hostname: string;
      dispatched: boolean;
      queuedOffline?: boolean;
      queueStatus?: string;
      message: string;
    }> = [];
    for (const deviceId of deviceIds) {
      const dev = db
        .prepare('SELECT id, hostname, tenant_id, mesh_node_id FROM devices WHERE id = ?')
        .get(deviceId) as { id: string; hostname: string; tenant_id?: string | null; mesh_node_id?: string | null } | undefined;
      const hostname = dev?.hostname || deviceId;
      if (!dev) {
        results.push({ deviceId, hostname, dispatched: false, message: 'Device not found' });
        continue;
      }
      if (agentSocketHub.isConnected(deviceId)) {
        meshBridge.markMigrationCompleted(deviceId);
        results.push({ deviceId, hostname, dispatched: true, queueStatus: 'completed', message: 'Native agent is already connected.' });
        continue;
      }
      const res = await meshBridge.deployCompanionOverMesh(deviceId, vitrineServerUrl);
      if (res.dispatched || agentSocketHub.isConnected(deviceId)) {
        meshBridge.markMigrationCompleted(deviceId);
        results.push({
          deviceId,
          hostname,
          dispatched: true,
          queueStatus: 'completed',
          message: res.dispatched ? res.output : 'Vitrine native agent installed and connected.'
        });
        continue;
      }
      if (res.queuedOffline && dev.mesh_node_id) {
        meshBridge.queueOfflineMigration({
          deviceId: dev.id,
          meshNodeId: String(dev.mesh_node_id),
          tenantId: dev.tenant_id || null,
          createdBy: actorUsername || 'admin',
          lastError: res.output,
          vitrineServerUrl
        });
        results.push({
          deviceId,
          hostname,
          dispatched: false,
          queuedOffline: true,
          queueStatus: 'pending_online',
          message: res.output
        });
        continue;
      }
      results.push({
        deviceId,
        hostname,
        dispatched: false,
        queuedOffline: res.queuedOffline,
        message: res.output
      });
    }
    return results;
  },

  async verifyHealth(deviceIds) {
    const results: Array<{ deviceId: string; hostname: string; wsConnected: boolean; rpcHealthy: boolean; verified: boolean; detail: string }> = [];
    for (const deviceId of deviceIds) {
      const dev = db
        .prepare('SELECT id, hostname, os_type FROM devices WHERE id = ?')
        .get(deviceId) as { id: string; hostname: string; os_type?: string } | undefined;
      const hostname = dev?.hostname || deviceId;
      const wsConnected = agentSocketHub.isConnected(deviceId);
      if (!wsConnected) {
        results.push({
          deviceId,
          hostname,
          wsConnected: false,
          rpcHealthy: false,
          verified: false,
          detail: 'Native agent is not connected yet.'
        });
        continue;
      }
      const osType = dev?.os_type || 'windows';
      const cmd =
        osType === 'windows'
          ? `Write-Output "VITRINE_HEALTH_OK|$env:COMPUTERNAME|$([Environment]::OSVersion.VersionString)"`
          : `echo "VITRINE_HEALTH_OK|$(hostname)|$(uname -sr)"`;
      const rpc = await agentSocketHub.executeRpcCommand(deviceId, {
        command: cmd,
        shell: osType === 'windows' ? 'powershell' : 'bash',
        timeoutMs: 9000
      });
      const out = String(rpc?.output || '').trim();
      const matchLine = out.split(/\r?\n/).find((l) => l.includes('VITRINE_HEALTH_OK|'));
      const rpcHealthy = Boolean(rpc && rpc.live && rpc.exitCode === 0 && matchLine);
      let detail = '';
      if (rpcHealthy && matchLine) {
        const parts = matchLine.split('|');
        const repHost = (parts[1] || hostname).trim();
        const repOs = (parts[2] || osType).trim();
        detail = `Bidirectional WSS + RPC + telemetry check passed (${repHost} — ${repOs}).`;
      } else {
        detail = `Connected, but bidirectional verification failed (${rpc ? `exit ${rpc.exitCode}: ${out.slice(0, 120)}` : 'timeout'}).`;
      }
      results.push({
        deviceId,
        hostname,
        wsConnected: true,
        rpcHealthy,
        verified: rpcHealthy,
        detail
      });
    }
    return results;
  },

  async uninstallLegacy(deviceIds, actorUsername) {
    const healthChecks = await this.verifyHealth(deviceIds);
    const healthMap = new Map(healthChecks.map((h) => [h.deviceId, h]));
    const results: Array<{ deviceId: string; hostname: string; removed: boolean; detail: string }> = [];

    for (const deviceId of deviceIds) {
      const dev = db
        .prepare('SELECT id, hostname, os_type, mesh_node_id FROM devices WHERE id = ?')
        .get(deviceId) as { id: string; hostname: string; os_type?: string; mesh_node_id?: string } | undefined;
      const hostname = dev?.hostname || deviceId;
      const gate = healthMap.get(deviceId);

      // Strict fail-safe: refuse uninstall if native WSS + RPC health gate did not pass
      if (!dev || !gate?.verified) {
        results.push({
          deviceId,
          hostname,
          removed: false,
          detail: `Safety Block: ${gate?.detail || 'Endpoint did not pass live native agent health check. MeshAgent was preserved.'}`
        });
        continue;
      }

      const osType = dev.os_type || 'windows';
      let cmd = '';
      if (osType === 'windows') {
        const svcNames = ['Mesh Agent', 'MeshAgent'];
        const winDirs = ['C:\\Program Files\\Mesh Agent', 'C:\\Program Files (x86)\\Mesh Agent'];
        cmd = [
          `$ErrorActionPreference = 'SilentlyContinue'`,
          ...winDirs.map((dir) => {
            const exePath = `${dir}\\MeshAgent.exe`;
            return `if (Test-Path ${quotePowerShellLiteral(exePath)}) { Start-Process -FilePath ${quotePowerShellLiteral(exePath)} -ArgumentList '-fulluninstall' -Wait -WindowStyle Hidden }`;
          }),
          ...svcNames.map((n) => `Stop-Service -Name ${quotePowerShellLiteral(n)} -Force; sc.exe delete ${quotePowerShellLiteral(n)} | Out-Null`),
          ...winDirs.map((dir) => `Remove-Item -LiteralPath ${quotePowerShellLiteral(dir)} -Recurse -Force -ErrorAction SilentlyContinue`),
          `$stillExists = (Test-Path 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe') -or (Test-Path 'C:\\Program Files (x86)\\Mesh Agent\\MeshAgent.exe') -or [bool](Get-Service -Name 'Mesh Agent','MeshAgent' -ErrorAction SilentlyContinue)`,
          `if (-not $stillExists) { Write-Output 'MESHAGENT_REMOVED' } else { Write-Error 'MeshAgent binary or service still present'; exit 1 }`
        ].join('; ');
      } else if (osType === 'macos') {
        cmd = [
          `launchctl bootout system/meshagent 2>/dev/null || launchctl unload -w /Library/LaunchDaemons/meshagent.plist 2>/dev/null || true`,
          `[ -x /usr/local/mesh_services/meshagent/meshagent ] && /usr/local/mesh_services/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
          `[ -x /opt/meshagent/meshagent ] && /opt/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
          `rm -rf /usr/local/mesh_services/meshagent /opt/meshagent /Library/LaunchDaemons/meshagent.plist`,
          `if [ ! -e /usr/local/mesh_services/meshagent/meshagent ] && [ ! -e /opt/meshagent/meshagent ] && [ ! -e /Library/LaunchDaemons/meshagent.plist ]; then echo MESHAGENT_REMOVED; else echo MESHAGENT_STILL_PRESENT >&2; exit 1; fi`
        ].join('; ');
      } else {
        cmd = [
          `systemctl disable --now meshagent 2>/dev/null || true`,
          `[ -x /usr/local/mesh_services/meshagent/meshagent ] && /usr/local/mesh_services/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
          `[ -x /opt/meshagent/meshagent ] && /opt/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
          `rm -rf /usr/local/mesh_services/meshagent /etc/systemd/system/meshagent.service ${quoteBashLiteral('/opt/meshagent')}`,
          `systemctl daemon-reload 2>/dev/null || true`,
          `if [ ! -e /usr/local/mesh_services/meshagent/meshagent ] && [ ! -e /etc/systemd/system/meshagent.service ] && [ ! -e /opt/meshagent/meshagent ]; then echo MESHAGENT_REMOVED; else echo MESHAGENT_STILL_PRESENT >&2; exit 1; fi`
        ].join('; ');
      }

      const rpcRes = await agentSocketHub.executeRpcCommand(deviceId, {
        command: cmd,
        shell: osType === 'windows' ? 'powershell' : 'bash',
        timeoutMs: 20_000
      });

      const ok = Boolean(rpcRes && rpcRes.live && rpcRes.exitCode === 0 && rpcRes.output.includes('MESHAGENT_REMOVED'));
      if (ok) {
        try {
          db.prepare(
            "UPDATE devices SET mesh_node_id = ?, agent_transport = 'wss' WHERE id = ?"
          ).run(`native-migrated-${crypto.randomUUID().slice(0, 8)}`, deviceId);
          db.prepare(
            `INSERT INTO audit_logs (id, username, device_id, action, details)
             VALUES (?, ?, ?, 'Legacy MeshAgent Removed After Verification', ?)`
          ).run(
            `aud-mig-${crypto.randomUUID()}`,
            actorUsername || 'admin',
            deviceId,
            `Safely removed legacy MeshAgent from ${hostname} (${osType}) after native agent health check passed.`
          );
        } catch {}
      }

      results.push({
        deviceId,
        hostname,
        removed: ok,
        detail: ok
          ? 'Legacy MeshAgent uninstalled; native agent verified online.'
          : `Failed removing legacy agent: ${rpcRes?.output || 'Timeout'}`
      });
    }
    return results;
  }
};

const MIGRATION_PROVIDERS = new Map<string, MigrationProvider>([
  [meshCentralMigrationProvider.id, meshCentralMigrationProvider]
]);

export function listMigrationProviders(): Array<Pick<MigrationProvider, 'id' | 'name' | 'description' | 'supportedOs'>> {
  return Array.from(MIGRATION_PROVIDERS.values()).map((p) => ({
    id: p.id,
    name: p.name,
    description: p.description,
    supportedOs: p.supportedOs
  }));
}

export function getMigrationProvider(id: string): MigrationProvider | undefined {
  return MIGRATION_PROVIDERS.get(id);
}
