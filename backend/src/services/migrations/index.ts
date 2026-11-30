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
  nativeWssConnected: boolean;
  agentVariant: string | null;
  agentTransport: string | null;
  stage: 'legacy_only' | 'dual_stack_unverified' | 'native_verified' | 'migrated_clean';
  hasLegacyAgent: boolean;
}

export interface MigrationProvider {
  id: string;
  name: string;
  description: string;
  supportedOs: Array<'windows' | 'linux' | 'macos'>;
  scan: (opts?: { tenantId?: string }) => Promise<MigrationScanItem[]>;
  deployNative: (deviceIds: string[], vitrineServerUrl?: string) => Promise<Array<{ deviceId: string; hostname: string; dispatched: boolean; queuedOffline?: boolean; message: string }>>;
  verifyHealth: (deviceIds: string[]) => Promise<Array<{ deviceId: string; hostname: string; wsConnected: boolean; rpcHealthy: boolean; verified: boolean; detail: string }>>;
  uninstallLegacy: (deviceIds: string[], actorUsername: string) => Promise<Array<{ deviceId: string; hostname: string; removed: boolean; detail: string }>>;
}

const meshCentralMigrationProvider: MigrationProvider = {
  id: 'meshcentral2',
  name: 'MeshCentral 2 Bridge -> Vitrine Native WSS',
  description:
    'Safely migrate endpoints from MeshAgent (MeshCentral 2) to the dependency-free native Vitrine WSS agent with strict health verification before legacy removal.',
  supportedOs: ['windows', 'linux', 'macos'],

  async scan(opts) {
    const params: any[] = [];
    let sql = `
      SELECT d.id, d.hostname, d.os_type, d.ip_address, d.status, d.mesh_node_id,
             d.agent_transport, d.agent_binary_variant, d.ws_connected, t.name AS tenant_name
      FROM devices d
      LEFT JOIN tenants t ON d.tenant_id = t.id
      WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
    `;
    if (opts?.tenantId && opts.tenantId !== 'all') {
      sql += ' AND d.tenant_id = ?';
      params.push(opts.tenantId);
    }
    sql += ' ORDER BY d.hostname ASC';

    const rows = db.prepare(sql).all(...params) as any[];
    return rows.map((row) => {
      const wsLive = agentSocketHub.isConnected(row.id) || Boolean(row.ws_connected);
      const meshNode = row.mesh_node_id ? String(row.mesh_node_id).trim() : '';
      const hasLegacyAgent = Boolean(meshNode && !meshNode.startsWith('native-migrated-'));
      let stage: MigrationScanItem['stage'] = 'migrated_clean';
      if (hasLegacyAgent && !wsLive) {
        stage = 'legacy_only';
      } else if (hasLegacyAgent && wsLive) {
        stage = String(row.agent_transport || '').toLowerCase() === 'wss' ? 'native_verified' : 'dual_stack_unverified';
      } else if (!hasLegacyAgent && wsLive) {
        stage = 'migrated_clean';
      } else if (!hasLegacyAgent) {
        stage = 'legacy_only';
      }

      return {
        deviceId: row.id,
        hostname: row.hostname,
        tenantName: row.tenant_name || 'Unassigned',
        osType: row.os_type || 'windows',
        ipAddress: row.ip_address || '',
        status: row.status || 'offline',
        meshNodeId: row.mesh_node_id || null,
        nativeWssConnected: wsLive,
        agentVariant: row.agent_binary_variant || null,
        agentTransport: row.agent_transport || null,
        stage,
        hasLegacyAgent
      };
    });
  },

  async deployNative(deviceIds, vitrineServerUrl) {
    const results: Array<{ deviceId: string; hostname: string; dispatched: boolean; queuedOffline?: boolean; message: string }> = [];
    for (const deviceId of deviceIds) {
      const dev = db.prepare('SELECT id, hostname FROM devices WHERE id = ?').get(deviceId) as { id: string; hostname: string } | undefined;
      const hostname = dev?.hostname || deviceId;
      if (!dev) {
        results.push({ deviceId, hostname, dispatched: false, message: 'Device not found' });
        continue;
      }
      if (agentSocketHub.isConnected(deviceId)) {
        results.push({ deviceId, hostname, dispatched: true, message: 'Native WSS agent already connected.' });
        continue;
      }
      const res = await meshBridge.deployCompanionOverMesh(deviceId, vitrineServerUrl);
      results.push({
        deviceId,
        hostname,
        dispatched: res.dispatched,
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
          detail: 'Native WSS WebSocket session is not connected yet.'
        });
        continue;
      }
      const osType = dev?.os_type || 'windows';
      const rpc = await agentSocketHub.executeRpcCommand(deviceId, {
        command: osType === 'windows' ? 'Write-Output VITRINE_HEALTH_OK' : 'echo VITRINE_HEALTH_OK',
        shell: osType === 'windows' ? 'powershell' : 'bash',
        timeoutMs: 9000
      });
      const rpcHealthy = Boolean(rpc && rpc.live && rpc.exitCode === 0 && rpc.output.includes('VITRINE_HEALTH_OK'));
      results.push({
        deviceId,
        hostname,
        wsConnected: true,
        rpcHealthy,
        verified: rpcHealthy,
        detail: rpcHealthy
          ? 'WSS connected & live RPC echo check (VITRINE_HEALTH_OK) succeeded.'
          : `WSS connected, but live RPC verification failed (${rpc ? `exit ${rpc.exitCode}: ${rpc.output.slice(0, 120)}` : 'timeout'}).`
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
          detail: `Safety Block: ${gate?.detail || 'Endpoint failed live native WSS health gate. MeshAgent was preserved.'}`
        });
        continue;
      }

      const osType = dev.os_type || 'windows';
      let cmd = '';
      if (osType === 'windows') {
        const svcNames = ['Mesh Agent', 'MeshAgent'];
        cmd = [
          `$ErrorActionPreference = 'SilentlyContinue'`,
          `if (Test-Path 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe') { Start-Process -FilePath 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe' -ArgumentList '-fulluninstall' -Wait -WindowStyle Hidden }`,
          ...svcNames.map((n) => `Stop-Service -Name ${quotePowerShellLiteral(n)} -Force; sc.exe delete ${quotePowerShellLiteral(n)} | Out-Null`),
          `Remove-Item -LiteralPath 'C:\\Program Files\\Mesh Agent' -Recurse -Force -ErrorAction SilentlyContinue`,
          `Write-Output 'MESHAGENT_REMOVED'`
        ].join('; ');
      } else if (osType === 'macos') {
        cmd = [
          `launchctl bootout system/meshagent 2>/dev/null || launchctl unload -w /Library/LaunchDaemons/meshagent.plist 2>/dev/null || true`,
          `/usr/local/mesh_services/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
          `rm -rf /usr/local/mesh_services/meshagent /Library/LaunchDaemons/meshagent.plist`,
          `echo MESHAGENT_REMOVED`
        ].join('; ');
      } else {
        cmd = [
          `systemctl disable --now meshagent 2>/dev/null || true`,
          `/usr/local/mesh_services/meshagent/meshagent -fulluninstall 2>/dev/null || true`,
          `rm -rf /usr/local/mesh_services/meshagent /etc/systemd/system/meshagent.service ${quoteBashLiteral('/opt/meshagent')}`,
          `systemctl daemon-reload 2>/dev/null || true`,
          `echo MESHAGENT_REMOVED`
        ].join('; ');
      }

      const rpcRes = await agentSocketHub.executeRpcCommand(deviceId, {
        command: cmd,
        shell: osType === 'windows' ? 'powershell' : 'bash',
        timeoutMs: 20_000
      });

      const ok = Boolean(rpcRes && rpcRes.live && rpcRes.output.includes('MESHAGENT_REMOVED'));
      if (ok) {
        try {
          db.prepare(
            "UPDATE devices SET mesh_node_id = ?, agent_transport = 'wss' WHERE id = ?"
          ).run(`native-migrated-${crypto.randomUUID().slice(0, 8)}`, deviceId);
          db.prepare(
            `INSERT INTO audit_logs (id, username, device_id, action, details)
             VALUES (?, ?, ?, 'Legacy MeshAgent Removed After WSS Verification', ?)`
          ).run(
            `aud-mig-${crypto.randomUUID()}`,
            actorUsername || 'admin',
            deviceId,
            `Safely removed legacy MeshAgent from ${hostname} (${osType}) after live WSS RPC health gate passed.`
          );
        } catch {}
      }

      results.push({
        deviceId,
        hostname,
        removed: ok,
        detail: ok
          ? 'Legacy MeshAgent uninstalled via native WSS; Vitrine native agent verified online.'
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
