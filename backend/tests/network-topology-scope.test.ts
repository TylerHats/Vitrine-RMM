import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import Fastify from 'fastify';

test('Network topology client scoping, auto-relay fallback, and empty subnet sweep messaging', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-topo-scope-'));
  process.env.DATA_DIR = tmpDir;
  process.env.VITRINE_MASTER_KEY = 'test-master-key-for-vitrine-32-chars-minimum-ok!!';

  const { db, initDatabase, closeDatabase } = await import('../src/db/index.js');
  initDatabase();
  const authMod = await import('../src/services/auth/index.js');
  const { registerApiRoutes } = await import('../src/routes/api.js');
  const { resolveActiveRelayForScope } = await import('../src/services/relays/index.js');

  const app = Fastify({ bodyLimit: 4 * 1024 * 1024 });
  await registerApiRoutes(app);
  await app.ready();

  try {
    // Tenants & sites
    db.prepare("INSERT INTO tenants (id, name, slug, contact_email) VALUES ('t-topo-a', 'Alpha Corp', 'alpha-topo', 'a@topo.test')").run();
    db.prepare("INSERT INTO tenants (id, name, slug, contact_email) VALUES ('t-topo-b', 'Beta Corp', 'beta-topo', 'b@topo.test')").run();
    db.prepare("INSERT INTO sites (id, tenant_id, name, subnet) VALUES ('s-topo-a', 't-topo-a', 'Alpha HQ', '10.10.0.0/24')").run();
    db.prepare("INSERT INTO sites (id, tenant_id, name, subnet) VALUES ('s-topo-b', 't-topo-b', 'Beta HQ', '10.20.0.0/24')").run();

    // Devices: Alpha has an online Server (no relay configured) + an online QuickSupport session; Beta has nothing online
    db.prepare(
      "INSERT INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, device_role, ip_address) VALUES ('d-topo-a-qs', 'node//a-qs', 't-topo-a', 's-topo-a', 'QS-Guest', 'windows', 'online', 'QuickSupport', '10.10.0.99')"
    ).run();
    db.prepare(
      "INSERT INTO devices (id, mesh_node_id, tenant_id, site_id, hostname, os_type, status, device_role, ip_address) VALUES ('d-topo-a-srv', 'node//a-srv', 't-topo-a', 's-topo-a', 'Alpha-SRV', 'windows', 'online', 'Server', '10.10.0.5')"
    ).run();

    // Topology ports, subnets, appliances, links per tenant
    db.prepare(
      "INSERT INTO topology_ports (id, tenant_id, switch_name, switch_ip, port, vlan, status, speed, lldp_neighbor) VALUES ('tp-a1', 't-topo-a', 'Alpha-SW1', '10.10.0.1', 'Gi1/0/1', 10, 'Up', '1 Gbps', 'Alpha-SRV')"
    ).run();
    db.prepare(
      "INSERT INTO topology_ports (id, tenant_id, switch_name, switch_ip, port, vlan, status, speed, lldp_neighbor) VALUES ('tp-b1', 't-topo-b', 'Beta-SW1', '10.20.0.1', 'Gi1/0/2', 20, 'Up', '1 Gbps', 'Beta-AP')"
    ).run();
    db.prepare(
      "INSERT INTO topology_subnets (id, tenant_id, subnet, probe_host, total_discovered, unmanaged) VALUES ('ts-a1', 't-topo-a', '10.10.0.0/24', 'Alpha-SRV', 5, 2)"
    ).run();
    db.prepare(
      "INSERT INTO topology_subnets (id, tenant_id, subnet, probe_host, total_discovered, unmanaged) VALUES ('ts-b1', 't-topo-b', '10.20.0.0/24', 'Beta-Probe', 3, 1)"
    ).run();
    db.prepare(
      "INSERT INTO network_appliances (id, tenant_id, name, appliance_type, vendor_model, ip_address, mac_address, snmp_version, probe_device_id, probe_hostname, status) VALUES ('na-a1', 't-topo-a', 'Alpha-FW', 'firewall', 'FortiGate', '10.10.0.1', '00:11:22:33:44:01', 'SNMPv3', 'd-topo-a-srv', 'Alpha-SRV', 'Healthy')"
    ).run();
    db.prepare(
      "INSERT INTO network_appliances (id, tenant_id, name, appliance_type, vendor_model, ip_address, mac_address, snmp_version, probe_device_id, probe_hostname, status) VALUES ('na-b1', 't-topo-b', 'Beta-FW', 'firewall', 'UniFi', '10.20.0.1', '00:11:22:33:44:02', 'SNMPv3', 'd-topo-a-srv', 'Beta-Probe', 'Healthy')"
    ).run();

    // Users: global super admin + Alpha-only technician
    db.prepare(
      "INSERT INTO users (id, username, email, role, password_hash, totp_enabled, active) VALUES ('u-topo-super', 'toposuper', 'super@topo.test', 'msp_super_admin', 'scrypt:test-placeholder', 0, 1)"
    ).run();
    db.prepare(
      "INSERT INTO users (id, username, email, role, tenant_id, password_hash, totp_enabled, active) VALUES ('u-topo-tech-a', 'topotecha', 'techa@topo.test', 'technician', 't-topo-a', 'scrypt:test-placeholder', 0, 1)"
    ).run();

    const superSess = authMod.createUserSession('u-topo-super');
    const techASess = authMod.createUserSession('u-topo-tech-a');
    const superHeaders = { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(superSess.rawToken)}`, 'x-vitrine-csrf': '1' };
    const techAHeaders = { cookie: `${authMod.SESSION_COOKIE_NAME}=${encodeURIComponent(techASess.rawToken)}`, 'x-vitrine-csrf': '1' };

    // 1. Auto-relay fallback selects online Server (skipping QuickSupport) only when allowAutoFallback: true
    const noFallback = resolveActiveRelayForScope({ tenantId: 't-topo-a', allowAutoFallback: false });
    assert.equal(noFallback.online, false);
    assert.equal(noFallback.slot, 'none');

    const withFallback = resolveActiveRelayForScope({ tenantId: 't-topo-a', allowAutoFallback: true });
    assert.equal(withFallback.online, true);
    assert.equal(withFallback.slot, 'auto_online');
    assert.equal(withFallback.relayDeviceId, 'd-topo-a-srv');

    // 2. Super admin filtering by tenantId returns strictly that tenant's topology, appliances, and relays
    const topoA = await app.inject({ method: 'GET', url: '/api/discovery/topology?tenantId=t-topo-a', headers: superHeaders });
    assert.equal(topoA.statusCode, 200);
    assert.equal(topoA.json().coreSwitch.name, 'Alpha-SW1');
    assert.equal(topoA.json().coreSwitch.ports.length, 1);
    assert.equal(topoA.json().discoveredSubnets.length, 1);
    assert.equal(topoA.json().discoveredSubnets[0].subnet, '10.10.0.0/24');

    const appB = await app.inject({ method: 'GET', url: '/api/discovery/appliances?tenantId=t-topo-b', headers: superHeaders });
    assert.equal(appB.statusCode, 200);
    assert.equal(appB.json().length, 1);
    assert.equal(appB.json()[0].id, 'na-b1');

    const relaysA = await app.inject({ method: 'GET', url: '/api/relays?tenantId=t-topo-a', headers: superHeaders });
    assert.equal(relaysA.statusCode, 200);
    assert.equal(relaysA.json().tenants.length, 1);
    assert.equal(relaysA.json().tenants[0].id, 't-topo-a');
    assert.ok(relaysA.json().candidates.every((c: any) => c.tenantId === 't-topo-a'));

    // 3. Tenant A technician is blocked from querying Tenant B
    assert.equal((await app.inject({ method: 'GET', url: '/api/discovery/topology?tenantId=t-topo-b', headers: techAHeaders })).statusCode, 403);
    assert.equal((await app.inject({ method: 'GET', url: '/api/discovery/appliances?tenantId=t-topo-b', headers: techAHeaders })).statusCode, 403);
    assert.equal((await app.inject({ method: 'GET', url: '/api/relays?tenantId=t-topo-b', headers: techAHeaders })).statusCode, 403);

    // 4. Empty tenant scan (no online agents or subnets) returns a helpful message
    db.prepare("INSERT INTO tenants (id, name, slug, contact_email) VALUES ('t-topo-empty', 'Empty Corp', 'empty-topo', 'e@topo.test')").run();
    const emptyScan = await app.inject({
      method: 'POST',
      url: '/api/discovery/scan',
      headers: superHeaders,
      payload: { tenantId: 't-topo-empty' }
    });
    assert.equal(emptyScan.statusCode, 200);
    assert.equal(emptyScan.json().success, true);
    assert.equal(emptyScan.json().scannedSubnets.length, 0);
    assert.match(emptyScan.json().message, /No online agents or registered subnets/i);
  } finally {
    await app.close();
    try { closeDatabase(); } catch {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
