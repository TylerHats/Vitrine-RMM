import { trimEndChars } from '../../utils/safeTrim.js';
import crypto from 'crypto';
import net from 'net';
import os from 'os';
import { db } from '../../db/index.js';
import { resolveActiveRelayForScope } from '../relays/index.js';
import {
  executeRelayScriptNoQueue,
  formatUrlHost,
  parseIpv4CidrHosts,
  snmpWalk,
  networkDiscoveryService
} from './index.js';
import { decryptVaultSecret, encryptVaultSecret, safeOutboundFetch, validateOutboundHostSafety } from '../vault/index.js';

export interface TopologyLinkRecord {
  id: string;
  tenant_id: string;
  source_device_id: string | null;
  source_name: string;
  source_ip: string;
  source_port: string;
  target_name: string;
  target_ip: string;
  target_mac: string;
  target_port: string;
  protocol: string;
  vlan: number | null;
  speed_mbps: number | null;
  discovered_via_relay_id: string | null;
  discovered_at: string;
}

function normalizeMac(raw?: string | number | null): string {
  if (raw === null || raw === undefined) return '';
  const hex = String(raw).replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  if (hex.length !== 12) return String(raw).trim().toLowerCase();
  return hex.match(/.{2}/g)!.join(':');
}

const RELAY_PYTHON_SSRF_GUARD = `
import ipaddress as _ipaddr, socket as _sock
def _vitrine_is_blocked_ip(raw_ip):
  ip_clean = str(raw_ip or "").split("%")[0].strip("[]")
  addr = _ipaddr.ip_address(ip_clean)
  if isinstance(addr, _ipaddr.IPv6Address) and addr.ipv4_mapped:
    addr = addr.ipv4_mapped
  if addr.is_loopback or addr.is_unspecified or addr.is_link_local:
    return True
  if isinstance(addr, _ipaddr.IPv4Address) and (addr in _ipaddr.ip_network("0.0.0.0/8") or addr == _ipaddr.ip_address("100.100.100.200")):
    return True
  return False
def _vitrine_resolve_and_verify_host(host, port):
  h = str(host or "").strip("[]").rstrip(".")
  hl = h.lower()
  if not h or hl in ("localhost", "metadata.google.internal", "metadata") or hl.endswith(".localhost"):
    raise ValueError(f"Relay SSRF guard blocked hostname '{h}'")
  infos = _sock.getaddrinfo(h, port, type=_sock.SOCK_STREAM)
  if not infos:
    raise ValueError(f"Relay DNS resolution returned no addresses for '{h}'")
  for item in infos:
    ip_cand = item[4][0]
    if _vitrine_is_blocked_ip(ip_cand):
      raise ValueError(f"Relay SSRF guard blocked resolved IP '{ip_cand}' for '{h}'")
  return h, infos
`.trim();

const RELAY_POWERSHELL_SSRF_GUARD = `
function Test-BlockedRelayIp([System.Net.IPAddress]$ip) {
  if ($null -eq $ip) { return $true }
  if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
  if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
    $b = $ip.GetAddressBytes()
    if ($b[0] -eq 127 -or $b[0] -eq 0) { return $true }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $true }
    if ($b[0] -eq 100 -and $b[1] -eq 100 -and $b[2] -eq 100 -and $b[3] -eq 200) { return $true }
    return $false
  }
  if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
    $b = $ip.GetAddressBytes()
    $allZero = ($b | Where-Object { $_ -ne 0 }).Count -eq 0
    if ([System.Net.IPAddress]::IsLoopback($ip) -or $ip.Equals([System.Net.IPAddress]::IPv6Any) -or $allZero) { return $true }
    if ($ip.IsIPv6LinkLocal -or ($b[0] -eq 0xfe -and ($b[1] -band 0xc0) -eq 0x80)) { return $true }
    return $false
  }
  return $true
}
function Assert-SafeRelayTargetHost([string]$targetHost) {
  $h = ([string]$targetHost).Trim('[', ']').TrimEnd('.')
  if (-not $h -or $h -ieq 'localhost' -or $h -like '*.localhost' -or $h -ieq 'metadata.google.internal' -or $h -ieq 'metadata') {
    throw "Relay SSRF guard blocked hostname '$h'"
  }
  $parsedIp = $null
  $resolvedIps = if ([System.Net.IPAddress]::TryParse($h, [ref]$parsedIp)) { @($parsedIp) } else { [System.Net.Dns]::GetHostAddresses($h) }
  if (-not $resolvedIps -or $resolvedIps.Count -eq 0) {
    throw "Relay DNS resolution returned no addresses for '$h'"
  }
  foreach ($rip in $resolvedIps) {
    if (Test-BlockedRelayIp $rip) {
      throw "Relay SSRF guard blocked resolved IP '$($rip.IPAddressToString)' for '$h'"
    }
  }
}
`.trim();

function extractFirstJsonObjectOrArray(rawText: string): any {
  const txt = String(rawText || '').trim();
  if (!txt) return null;
  try {
    return JSON.parse(txt);
  } catch {}
  const lines = txt.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    if ((line.startsWith('{') && line.endsWith('}')) || (line.startsWith('[') && line.endsWith(']'))) {
      try {
        return JSON.parse(line);
      } catch {}
    }
  }
  const objIdx = txt.indexOf('{');
  const objEnd = txt.lastIndexOf('}');
  if (objIdx >= 0 && objEnd > objIdx) {
    try {
      return JSON.parse(txt.slice(objIdx, objEnd + 1));
    } catch {}
  }
  const arrIdx = txt.indexOf('[');
  const arrEnd = txt.lastIndexOf(']');
  if (arrIdx >= 0 && arrEnd > arrIdx) {
    try {
      return JSON.parse(txt.slice(arrIdx, arrEnd + 1));
    } catch {}
  }
  return null;
}

function createTenantEndpointMatcher(
  tenantId: string
): (mac?: string, ip?: string) => { deviceId: string | null; hostname: string | null } {
  const devs = db
    .prepare("SELECT id, hostname, ip_address, mac_address FROM devices WHERE tenant_id = ? AND COALESCE(lifecycle_state, 'active') = 'active'")
    .all(tenantId) as Array<{ id: string; hostname: string; ip_address?: string; mac_address?: string }>;
  const byMac = new Map<string, { deviceId: string; hostname: string }>();
  const byIp = new Map<string, { deviceId: string; hostname: string }>();
  for (const d of devs) {
    const nm = normalizeMac(d.mac_address);
    if (nm && !byMac.has(nm)) byMac.set(nm, { deviceId: d.id, hostname: d.hostname });
    const cip = String(d.ip_address || '').trim();
    if (cip && !byIp.has(cip)) byIp.set(cip, { deviceId: d.id, hostname: d.hostname });
  }
  return (mac?: string, ip?: string) => {
    const normMac = normalizeMac(mac);
    if (normMac && byMac.has(normMac)) return byMac.get(normMac)!;
    const cleanIp = String(ip || '').trim();
    if (cleanIp && byIp.has(cleanIp)) return byIp.get(cleanIp)!;
    return { deviceId: null, hostname: null };
  };
}

/**
 * Relay-dispatched subnet scan (with direct server-local fallback when no online relay exists).
 */
export async function scanSubnetViaRelayOrDirect(params: {
  tenantId: string;
  siteId?: string | null;
  relayDeviceId?: string | null;
  cidr: string;
  community?: string;
  autoRegister?: boolean;
}) {
  const relay = resolveActiveRelayForScope({
    tenantId: params.tenantId,
    siteId: params.siteId,
    explicitRelayDeviceId: params.relayDeviceId,
    allowAutoFallback: !params.relayDeviceId
  });

  if (relay.online && relay.relayDeviceId) {
    const candidateIps = parseIpv4CidrHosts(params.cidr, { maxHosts: 254, minPrefix: 24, defaultPrefix: 24 });
    if (candidateIps.length > 0) {
      const ipsB64 = Buffer.from(JSON.stringify(candidateIps), 'utf8').toString('base64');
      const posixSh = `python3 - <<'PY'
import base64, concurrent.futures, json, socket, subprocess, re, time
ips = json.loads(base64.b64decode("${ipsB64}").decode())
arp = {}
try:
  out = subprocess.check_output(["ip","neigh"], stderr=subprocess.DEVNULL, text=True)
  for line in out.splitlines():
    m = re.match(r'^(\\S+)\\s+.*lladdr\\s+([0-9a-fA-F:]+)', line)
    if m: arp[m.group(1)] = m.group(2)
except Exception:
  pass
ports = [22, 80, 443, 5001, 8443, 9100]
def probe(ip):
  open_p = []
  best = None
  for p in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.25)
    t0 = time.monotonic()
    try:
      if s.connect_ex((ip, p)) == 0:
        lat_ms = max(1, int(round((time.monotonic() - t0) * 1000)))
        open_p.append(p)
        if best is None or lat_ms < best:
          best = lat_ms
    except Exception: pass
    finally: s.close()
  if not open_p and ip not in arp:
    return None
  itype = 'printer' if 9100 in open_p else 'nas' if 5001 in open_p else 'firewall' if 8443 in open_p else 'switch'
  return {'ipAddress': ip, 'macAddress': arp.get(ip, ''), 'openPorts': open_p, 'inferredType': itype, 'latencyMs': best}
with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
  found = [r for r in ex.map(probe, ips) if r]
print(json.dumps({'discovered': found}))
PY`;
      const windowsPs = `
$ips = @([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${ipsB64}')) | ConvertFrom-Json)
$ports = @(22, 80, 443, 5001, 8443, 9100)
$arp = @{}
arp -a | ForEach-Object {
  if ($_ -match '^\\s*(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+([0-9a-fA-F-]+)') {
    $ip = $matches[1]; $mac = $matches[2].Replace('-', ':').ToLower()
    if ($mac -ne 'ff:ff:ff:ff:ff:ff' -and $ip -notmatch '^(224|239|255)\\.' -and $ip -ne '255.255.255.255') {
      $arp[$ip] = $mac
    }
  }
}
$openByIp = @{}
$latByIp = @{}
for ($b = 0; $b -lt $ips.Count; $b += 24) {
  $end = [Math]::Min($ips.Count - 1, $b + 23)
  $batch = $ips[$b..$end]
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $pending = New-Object System.Collections.Generic.List[object]
  foreach ($ip in $batch) {
    foreach ($p in $ports) {
      $c = New-Object System.Net.Sockets.TcpClient
      try {
        $iar = $c.BeginConnect($ip, $p, $null, $null)
        $pending.Add([PSCustomObject]@{ ip = $ip; port = $p; client = $c; ar = $iar })
      } catch { try { $c.Close() } catch {} }
    }
  }
  while ($sw.ElapsedMilliseconds -lt 320) {
    $anyPending = $false
    foreach ($it in $pending) { if (-not $it.ar.IsCompleted) { $anyPending = $true; break } }
    if (-not $anyPending) { break }
    Start-Sleep -Milliseconds 20
  }
  $latMs = [Math]::Max(1, [int][Math]::Round($sw.Elapsed.TotalMilliseconds))
  foreach ($it in $pending) {
    try {
      if ($it.ar.IsCompleted -and $it.client.Connected) {
        $it.client.EndConnect($it.ar)
        if (-not $openByIp.ContainsKey($it.ip)) { $openByIp[$it.ip] = @(); $latByIp[$it.ip] = $latMs }
        $openByIp[$it.ip] += $it.port
      }
    } catch {} finally { try { $it.client.Close() } catch {} }
  }
}
$found = @()
foreach ($ip in $ips) {
  $open = if ($openByIp.ContainsKey($ip)) { @($openByIp[$ip]) } else { @() }
  if ($open.Count -gt 0 -or $arp.ContainsKey($ip)) {
    $itype = if ($open -contains 9100) { 'printer' } elseif ($open -contains 5001) { 'nas' } elseif ($open -contains 8443) { 'firewall' } else { 'switch' }
    $found += @{ ipAddress = $ip; macAddress = $arp[$ip]; openPorts = $open; inferredType = $itype; latencyMs = $latByIp[$ip] }
  }
}
@{ discovered = $found } | ConvertTo-Json -Depth 4 -Compress
`;
      const execRes = await executeRelayScriptNoQueue(relay.relayDeviceId, { windowsPs, posixSh }, 25000);
      const parsed = execRes.ok ? extractFirstJsonObjectOrArray(execRes.output) : null;
      if (parsed && Array.isArray(parsed.discovered)) {
        const matchEndpoint = createTenantEndpointMatcher(params.tenantId);
        const discovered = parsed.discovered
          .filter((d: any) => {
            const ip = String(d?.ipAddress || '').trim();
            const mac = String(d?.macAddress || '').trim().toLowerCase();
            if (!ip) return false;
            if (ip === '255.255.255.255' || ip.startsWith('224.') || ip.startsWith('239.')) return false;
            if (mac === 'ff:ff:ff:ff:ff:ff' || mac === 'ff-ff-ff-ff-ff-ff') return false;
            return true;
          })
          .map((d: any) => {
            const match = matchEndpoint(d.macAddress, d.ipAddress);
            return {
              ...d,
              matchedDeviceId: match.deviceId,
              managed: Boolean(match.deviceId),
              hostname: match.hostname || d.sysName || undefined
            };
          });
        if (params.autoRegister) {
          const validCols = new Set(
            (db.prepare('PRAGMA table_info(network_appliances)').all() as Array<{ name: string }>).map((c) => c.name)
          );
          const nowIso = new Date().toISOString();
          for (const d of discovered) {
            if (d.managed) continue;
            const existing = db
              .prepare('SELECT id FROM network_appliances WHERE tenant_id = ? AND ip_address = ?')
              .get(params.tenantId, d.ipAddress) as { id: string } | undefined;
            if (!existing) {
              const row: Record<string, unknown> = {
                id: `net-${crypto.randomUUID().slice(0, 8)}`,
                tenant_id: params.tenantId,
                site_id: params.siteId || null,
                relay_device_id: relay.relayDeviceId,
                name: d.sysName || `Discovered-${d.ipAddress}`,
                appliance_type: d.inferredType || 'switch',
                vendor: 'Discovered',
                manufacturer: 'Discovered',
                model: String(d.inferredType || 'switch').toUpperCase(),
                vendor_model: `Relay Discovered ${String(d.inferredType || 'host').toUpperCase()}`,
                ip_address: d.ipAddress,
                mac_address: normalizeMac(d.macAddress) || '00:00:00:00:00:00',
                snmp_version: '2c',
                probe_device_id: relay.relayDeviceId,
                probe_hostname: relay.hostname || os.hostname(),
                status: 'Healthy',
                latency_ms: d.latencyMs != null ? Number(d.latencyMs) : null,
                firmware_version: `Relay Sweep (${relay.hostname})`,
                snmp_community_encrypted: encryptVaultSecret(params.community || 'public'),
                metrics_json: JSON.stringify({ openTcpPorts: d.openPorts || [], latencyMs: d.latencyMs ?? null, viaRelay: relay.hostname }),
                last_polled: nowIso
              };
              const cols = Object.keys(row).filter((c) => validCols.has(c));
              db.prepare(`INSERT INTO network_appliances (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`).run(
                ...cols.map((c) => row[c])
              );
            }
          }
        }
        return {
          scannedCount: candidateIps.length,
          discovered,
          mode: 'relay' as const,
          relayDeviceId: relay.relayDeviceId,
          relayHostname: relay.hostname,
          failoverUsed: relay.failoverUsed
        };
      }
    }
  }

  const direct = await networkDiscoveryService.scanSubnet({
    tenantId: params.tenantId,
    cidr: params.cidr,
    community: params.community,
    autoRegister: params.autoRegister
  });
  return {
    ...direct,
    mode: 'direct' as const,
    relayDeviceId: null,
    relayHostname: null,
    failoverUsed: false
  };
}

interface ParsedSnmpWalkItem {
  ifIndex: string;
  ifName?: string;
  ifStatus?: number;
  speedMbps?: number;
  vlan?: number;
  remoteSysName?: string;
  remotePort?: string;
  remoteIp?: string;
  remoteMac?: string;
  protocol?: string;
}

/**
 * Walk SNMP LLDP / CDP / Bridge-FDB / ARP / IF-MIB via assigned Relay Agent (or direct LAN SNMP fallback).
 */
export async function walkL2Topology(params: {
  tenantId: string;
  siteId?: string | null;
  relayDeviceId?: string | null;
  switchIp?: string | null;
  switchName?: string | null;
  snmpCommunity?: string;
  snmpVersion?: '1' | '2c' | '3';
  v3Username?: string;
  v3AuthProtocol?: 'none' | 'MD5' | 'SHA' | 'SHA-256';
  v3AuthKey?: string;
  v3PrivProtocol?: 'none' | 'DES' | 'AES' | 'AES-128';
  v3PrivKey?: string;
}): Promise<{
  success: boolean;
  mode: 'relay' | 'direct';
  relayDeviceId: string | null;
  relayHostname: string | null;
  failoverUsed: boolean;
  discoveredPorts: number;
  discoveredLinks: number;
  links: TopologyLinkRecord[];
  message: string;
}> {
  const community = (params.snmpCommunity || 'public').trim();
  const snmpVersion = params.snmpVersion || '2c';
  const cleanSwitchIp = (params.switchIp || '').trim();
  const cleanSwitchName = (params.switchName || cleanSwitchIp || 'LAN Gateway / Switch').trim();

  let switchSafetySafe = true;
  if (cleanSwitchIp) {
    const isIpHost = net.isIP(cleanSwitchIp) !== 0;
    const isRfc1123Host = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(cleanSwitchIp);
    if (!isIpHost && !isRfc1123Host) {
      throw new Error('Invalid switch IP address or hostname.');
    }
    const switchSafety = await validateOutboundHostSafety(cleanSwitchIp, { allowLoopback: false, allowPrivateLan: true });
    if (!switchSafety.safe) {
      throw new Error(switchSafety.reason || 'Switch target blocked by outbound SSRF policy.');
    }
    switchSafetySafe = switchSafety.safe;
  }

  const matchEndpoint = createTenantEndpointMatcher(params.tenantId);

  const relay = resolveActiveRelayForScope({
    tenantId: params.tenantId,
    siteId: params.siteId,
    explicitRelayDeviceId: params.relayDeviceId,
    allowAutoFallback: !params.relayDeviceId
  });

  if (!relay.online && !cleanSwitchIp) {
    return {
      success: true,
      mode: 'direct',
      relayDeviceId: null,
      relayHostname: null,
      failoverUsed: false,
      discoveredPorts: 0,
      discoveredLinks: 0,
      links: [],
      message: 'No online agent relay found in this client scope and no Switch IP was provided. Ensure an agent is online or enter a managed Switch IP.'
    };
  }

  let relayMode = false;
  const collectedLinks: Array<{
    sourceName: string;
    sourceIp: string;
    sourcePort: string;
    targetName: string;
    targetIp: string;
    targetMac: string;
    targetPort: string;
    protocol: string;
    vlan: number | null;
    speedMbps: number | null;
  }> = [];
  const collectedPorts: Array<{
    port: string;
    vlan: number;
    status: string;
    speed: string;
    lldpNeighbor: string;
  }> = [];

  if (relay.online && relay.relayDeviceId) {
    const cleanComm = community.replace(/[\r\n\0]/g, '').trim() || 'public';
    const snmpSpecB64 = Buffer.from(
      JSON.stringify({
        sw: cleanSwitchIp,
        comm: cleanComm,
        ver: snmpVersion === '1' ? '-v1' : '-v2c'
      }),
      'utf8'
    ).toString('base64');
    const posixSh = `python3 - <<'PY'
import base64, json, re, shutil, subprocess
${RELAY_PYTHON_SSRF_GUARD}
spec = json.loads(base64.b64decode("${snmpSpecB64}").decode())
links = []
# 1. ARP neighbors from relay host
try:
  out = subprocess.check_output(["ip", "neigh"], stderr=subprocess.DEVNULL, text=True)
  for line in out.splitlines():
    m = re.match(r'^(\\S+)\\s+dev\\s+(\\S+)\\s+lladdr\\s+([0-9a-fA-F:]+)\\s*(\\S*)', line)
    if m:
      links.append({"srcPort": m.group(2), "targetIp": m.group(1), "targetMac": m.group(3), "targetName": m.group(1), "targetPort": "host", "proto": "arp", "status": m.group(4) or "REACHABLE"})
except Exception:
  pass
sw = str(spec.get("sw") or "").strip()
comm = str(spec.get("comm") or "public").strip() or "public"
ver_flag = "-v1" if spec.get("ver") == "-v1" else "-v2c"
snmpwalk_bin = shutil.which("snmpwalk")
sw_safe = False
if sw and not sw.startswith("-"):
  try:
    _vitrine_resolve_and_verify_host(sw, 161)
    sw_safe = True
  except Exception:
    sw_safe = False
if sw_safe and not comm.startswith("-") and snmpwalk_bin:
  def walk(oid):
    try:
      out = subprocess.check_output([snmpwalk_bin, ver_flag, "-c", comm, "-On", "-t", "2", "-r", "1", "--", sw, oid], stderr=subprocess.DEVNULL, text=True)
      rows = []
      for l in out.splitlines():
        m = re.match(r'^\\.?(1\\.[0-9.]+)\\s*=\\s*[^:]+:\\s*(.+)$', l.strip())
        if m: rows.append((m.group(1), m.group(2).strip().strip('"')))
      return rows
    except Exception:
      return []
  if_names = {oid.split('.')[-1]: val for oid, val in walk("1.3.6.1.2.1.31.1.1.1.1")}
  lldp_sys = walk("1.0.8802.1.1.2.1.4.1.1.9")
  lldp_port = {'.'.join(o.split('.')[-3:]): v for o, v in walk("1.0.8802.1.1.2.1.4.1.1.7")}
  for o, v in lldp_sys:
    parts = o.split('.')
    if len(parts) >= 3:
      key = '.'.join(parts[-3:])
      loc_idx = parts[-2]
      links.append({"srcPort": if_names.get(loc_idx, f"Port {loc_idx}"), "targetIp": "", "targetMac": "", "targetName": v, "targetPort": lldp_port.get(key, ""), "proto": "lldp", "status": "Up"})
  cdp_dev = walk("1.3.6.1.4.1.9.9.23.1.2.1.1.6")
  cdp_port = {'.'.join(o.split('.')[-2:]): v for o, v in walk("1.3.6.1.4.1.9.9.23.1.2.1.1.7")}
  for o, v in cdp_dev:
    parts = o.split('.')
    if len(parts) >= 2:
      key = '.'.join(parts[-2:])
      loc_idx = parts[-2]
      links.append({"srcPort": if_names.get(loc_idx, f"Port {loc_idx}"), "targetIp": "", "targetMac": "", "targetName": v, "targetPort": cdp_port.get(key, ""), "proto": "cdp", "status": "Up"})
print(json.dumps({"links": links}))
PY`;
    const windowsPs = `
$links = @()
Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
  $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and $_.LinkLayerAddress.ToLower() -ne 'ff-ff-ff-ff-ff-ff' -and
  $_.State -notin @('Unreachable', 'Incomplete') -and $_.IPAddress -notmatch '^(224|239|255)\\.' -and $_.IPAddress -ne '255.255.255.255'
} | ForEach-Object {
  $links += @{ srcPort = $_.InterfaceAlias; targetIp = $_.IPAddress; targetMac = ($_.LinkLayerAddress -replace '-',':').ToLower(); targetName = $_.IPAddress; targetPort = 'host'; proto = 'arp'; status = $_.State.ToString() }
}
if ($links.Count -eq 0) {
  arp -a | ForEach-Object {
    if ($_ -match '^\\s*(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+([0-9a-fA-F-]+)\\s+(\\S+)') {
      $ip = $matches[1]; $mac = $matches[2].Replace('-', ':').ToLower()
      if ($mac -ne '00:00:00:00:00:00' -and $mac -ne 'ff:ff:ff:ff:ff:ff' -and $ip -notmatch '^(224|239|255)\\.' -and $ip -ne '255.255.255.255') {
        $links += @{ srcPort = 'lan'; targetIp = $ip; targetMac = $mac; targetName = $ip; targetPort = 'host'; proto = 'arp'; status = $matches[3] }
      }
    }
  }
}
@{ links = $links } | ConvertTo-Json -Depth 4 -Compress
`;
    const res = await executeRelayScriptNoQueue(relay.relayDeviceId, { windowsPs, posixSh }, 20000);
    const parsed = res.ok ? extractFirstJsonObjectOrArray(res.output) : null;
    if (parsed && Array.isArray(parsed.links)) {
      relayMode = true;
      for (const l of parsed.links) {
        const match = matchEndpoint(l.targetMac, l.targetIp);
        collectedLinks.push({
          sourceName: l.proto === 'arp' ? relay.hostname || cleanSwitchName : cleanSwitchName,
          sourceIp: l.proto === 'arp' ? relay.ipAddress || '' : cleanSwitchIp,
          sourcePort: String(l.srcPort || 'eth0'),
          targetName: match.hostname || String(l.targetName || l.targetIp || 'Neighbor'),
          targetIp: String(l.targetIp || ''),
          targetMac: normalizeMac(l.targetMac),
          targetPort: String(l.targetPort || ''),
          protocol: String(l.proto || 'arp'),
          vlan: null,
          speedMbps: null
        });
      }
    }
  }

  // Direct SNMP walk against managed switch IP ONLY when no relay is configured/used
  const relayConfiguredOrUsed = Boolean(relayMode || params.relayDeviceId || (relay.online && relay.relayDeviceId));
  if (cleanSwitchIp && switchSafetySafe && !relayConfiguredOrUsed) {
    const opts = {
      host: cleanSwitchIp,
      community,
      version: snmpVersion,
      v3Username: params.v3Username,
      v3AuthProtocol: params.v3AuthProtocol,
      v3AuthKey: params.v3AuthKey,
      v3PrivProtocol: params.v3PrivProtocol,
      v3PrivKey: params.v3PrivKey,
      timeoutMs: 1200
    };
    const [ifNameRows, ifOperRows, ifSpeedRows, pvidRows, lldpSysRows, lldpPortRows, cdpSysRows, cdpPortRows, arpRows] =
      await Promise.all([
        snmpWalk(opts, '1.3.6.1.2.1.31.1.1.1.1', 64), // ifName
        snmpWalk(opts, '1.3.6.1.2.1.2.2.1.8', 64), // ifOperStatus
        snmpWalk(opts, '1.3.6.1.2.1.2.2.1.5', 64), // ifSpeed (bps)
        snmpWalk(opts, '1.3.6.1.2.1.17.7.1.4.5.1.1', 64), // dot1qPvid (Q-BRIDGE-MIB)
        snmpWalk(opts, '1.0.8802.1.1.2.1.4.1.1.9', 64), // lldpRemSysName
        snmpWalk(opts, '1.0.8802.1.1.2.1.4.1.1.7', 64), // lldpRemPortId
        snmpWalk(opts, '1.3.6.1.4.1.9.9.23.1.2.1.1.6', 64), // cdpCacheDeviceId
        snmpWalk(opts, '1.3.6.1.4.1.9.9.23.1.2.1.1.7', 64), // cdpCacheDevicePort
        snmpWalk(opts, '1.3.6.1.2.1.4.22.1.2', 64) // ipNetToMediaPhysAddress (ARP)
      ]);

    const portMap = new Map<string, ParsedSnmpWalkItem>();
    const pvidByIfIndex = new Map<string, number>();
    for (const r of pvidRows) {
      const idx = r.oid.split('.').pop() || '';
      const v = Number(r.value);
      if (idx && Number.isFinite(v) && v > 0) pvidByIfIndex.set(idx, v);
    }
    const ensurePort = (idx: string): ParsedSnmpWalkItem => {
      if (!portMap.has(idx)) portMap.set(idx, { ifIndex: idx, vlan: pvidByIfIndex.get(idx) ?? 1 });
      return portMap.get(idx)!;
    };

    for (const r of ifNameRows) ensurePort(r.oid.split('.').pop() || '').ifName = String(r.value || '');
    for (const r of ifOperRows) ensurePort(r.oid.split('.').pop() || '').ifStatus = Number(r.value || 2);
    for (const r of ifSpeedRows) ensurePort(r.oid.split('.').pop() || '').speedMbps = Math.round(Number(r.value || 0) / 1_000_000);

    const lldpPortsByKey = new Map<string, string>();
    for (const r of lldpPortRows) {
      const parts = r.oid.split('.');
      if (parts.length >= 3) lldpPortsByKey.set(parts.slice(-3).join('.'), String(r.value || ''));
    }
    for (const r of lldpSysRows) {
      const parts = r.oid.split('.');
      if (parts.length >= 3) {
        const key = parts.slice(-3).join('.');
        const locIdx = parts[parts.length - 2];
        const p = ensurePort(locIdx);
        p.remoteSysName = String(r.value || 'LLDP Neighbor');
        p.remotePort = lldpPortsByKey.get(key) || '';
        p.protocol = 'lldp';
        collectedLinks.push({
          sourceName: cleanSwitchName,
          sourceIp: cleanSwitchIp,
          sourcePort: p.ifName || `Port ${locIdx}`,
          targetName: p.remoteSysName,
          targetIp: '',
          targetMac: '',
          targetPort: p.remotePort,
          protocol: 'lldp',
          vlan: pvidByIfIndex.get(locIdx) ?? null,
          speedMbps: p.speedMbps || null
        });
      }
    }

    const cdpPortsByKey = new Map<string, string>();
    for (const r of cdpPortRows) {
      const parts = r.oid.split('.');
      if (parts.length >= 2) cdpPortsByKey.set(parts.slice(-2).join('.'), String(r.value || ''));
    }
    for (const r of cdpSysRows) {
      const parts = r.oid.split('.');
      if (parts.length >= 2) {
        const key = parts.slice(-2).join('.');
        const locIdx = parts[parts.length - 2];
        const p = ensurePort(locIdx);
        const remName = String(r.value || 'CDP Neighbor');
        const remPort = cdpPortsByKey.get(key) || '';
        p.remoteSysName = p.remoteSysName || remName;
        p.remotePort = p.remotePort || remPort;
        collectedLinks.push({
          sourceName: cleanSwitchName,
          sourceIp: cleanSwitchIp,
          sourcePort: p.ifName || `Port ${locIdx}`,
          targetName: remName,
          targetIp: '',
          targetMac: '',
          targetPort: remPort,
          protocol: 'cdp',
          vlan: pvidByIfIndex.get(locIdx) ?? null,
          speedMbps: p.speedMbps || null
        });
      }
    }

    for (const r of arpRows) {
      const parts = r.oid.split('.');
      if (parts.length >= 5) {
        const ip = parts.slice(-4).join('.');
        const ifIdx = parts[parts.length - 5];
        const mac = normalizeMac(r.value);
        const match = matchEndpoint(mac, ip);
        collectedLinks.push({
          sourceName: cleanSwitchName,
          sourceIp: cleanSwitchIp,
          sourcePort: portMap.get(ifIdx)?.ifName || `ifIndex ${ifIdx}`,
          targetName: match.hostname || ip,
          targetIp: ip,
          targetMac: mac,
          targetPort: 'host',
          protocol: 'arp',
          vlan: pvidByIfIndex.get(ifIdx) ?? null,
          speedMbps: null
        });
      }
    }

    for (const item of portMap.values()) {
      if (!item.ifName) continue;
      const spd = item.speedMbps && item.speedMbps >= 1000 ? `${Math.round(item.speedMbps / 1000)} Gbps` : item.speedMbps ? `${item.speedMbps} Mbps` : 'Unknown';
      collectedPorts.push({
        port: item.ifName,
        vlan: pvidByIfIndex.get(item.ifIndex) ?? 1,
        status: item.ifStatus === 1 ? 'Up' : 'Down',
        speed: spd,
        lldpNeighbor: item.remoteSysName ? `${item.remoteSysName}${item.remotePort ? ` (${item.remotePort})` : ''}` : '—'
      });
    }
  }

  // Persist ports + deduped links into SQLite
  const tx = db.transaction(() => {
    if (collectedPorts.length > 0 && cleanSwitchIp) {
      db.prepare('DELETE FROM topology_ports WHERE tenant_id = ? AND switch_ip = ?').run(params.tenantId, cleanSwitchIp);
      const insPort = db.prepare(`
        INSERT INTO topology_ports (id, tenant_id, switch_name, switch_ip, port, vlan, status, speed, lldp_neighbor)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const cp of collectedPorts) {
        insPort.run(
          `tp-${crypto.randomUUID().slice(0, 8)}`,
          params.tenantId,
          cleanSwitchName,
          cleanSwitchIp,
          cp.port,
          cp.vlan,
          cp.status,
          cp.speed,
          cp.lldpNeighbor
        );
      }
    }

    if (collectedLinks.length > 0) {
      const walkedSourceIps = Array.from(new Set(collectedLinks.map((l) => l.sourceIp)));
      if (cleanSwitchIp && !walkedSourceIps.includes(cleanSwitchIp)) {
        walkedSourceIps.push(cleanSwitchIp);
      }
      const delLinkStmt = db.prepare('DELETE FROM network_topology_links WHERE tenant_id = ? AND source_ip = ?');
      for (const srcIp of walkedSourceIps) {
        delLinkStmt.run(params.tenantId, srcIp);
      }
      const insLink = db.prepare(`
        INSERT INTO network_topology_links (
          id, tenant_id, source_device_id, source_name, source_ip, source_port,
          target_name, target_ip, target_mac, target_port, protocol, vlan, speed_mbps, discovered_via_relay_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      const seenKey = new Set<string>();
      for (const l of collectedLinks) {
        const key = `${l.sourceIp}|${l.sourcePort}|${l.targetIp}|${l.targetMac}|${l.targetName}|${l.protocol}`;
        if (seenKey.has(key)) continue;
        seenKey.add(key);
        const srcMatch = matchEndpoint('', l.sourceIp);
        insLink.run(
          `nlink-${crypto.randomUUID().slice(0, 8)}`,
          params.tenantId,
          srcMatch.deviceId,
          l.sourceName,
          l.sourceIp,
          l.sourcePort,
          l.targetName,
          l.targetIp,
          l.targetMac,
          l.targetPort,
          l.protocol,
          l.vlan,
          l.speedMbps,
          relayMode ? relay.relayDeviceId : null
        );
      }
    }
  });
  tx();

  const savedLinks = db
    .prepare('SELECT * FROM network_topology_links WHERE tenant_id = ? ORDER BY protocol ASC, target_name ASC')
    .all(params.tenantId) as TopologyLinkRecord[];

  const mode = relayMode ? 'relay' : 'direct';
  return {
    success: true,
    mode,
    relayDeviceId: relayMode ? relay.relayDeviceId : null,
    relayHostname: relayMode ? relay.hostname || null : null,
    failoverUsed: relayMode ? relay.failoverUsed : false,
    discoveredPorts: collectedPorts.length,
    discoveredLinks: savedLinks.length,
    links: savedLinks,
    message:
      savedLinks.length > 0 || collectedPorts.length > 0
        ? `Topology walk complete (${mode}${relay.failoverUsed ? ' failover' : ''}): indexed ${collectedPorts.length} switch port(s) and ${savedLinks.length} L2/ARP link(s).`
        : `Completed ${mode} probe on ${cleanSwitchIp || 'LAN'} with no SNMP/LLDP/ARP neighbors responding.`
  };
}

// ============================================================================
// Native Redfish Out-of-Band (iDRAC / HPE iLO / Supermicro BMC) via Relay or Direct HTTPS
// ============================================================================

function validateRedfishOdataPath(baseUrl: string, candidatePath: string, label = 'Redfish @odata.id'): string {
  const p = String(candidatePath || '').trim();
  if (!p || p.includes('..') || p.includes('@') || !/^\/redfish\/v1\/[a-zA-Z0-9._~/-]+$/.test(p)) {
    throw new Error(`Invalid ${label}: '${p.slice(0, 80)}'`);
  }
  const baseOrigin = new URL(baseUrl).origin;
  const full = new URL(`${baseUrl}${p}`);
  if (full.origin !== baseOrigin) {
    throw new Error(`Cross-origin ${label} rejected.`);
  }
  return full.toString();
}

async function redfishRequest(params: {
  url: string;
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  username?: string;
  password?: string;
  body?: unknown;
  allowInsecureTls?: boolean;
  relayDeviceId?: string | null;
  timeoutMs?: number;
}): Promise<{ ok: boolean; status: number; json: any; text: string; transport: 'relay' | 'direct' }> {
  const safety = await validateOutboundHostSafety(params.url, { allowLoopback: false, allowPrivateLan: true });
  if (!safety.safe) {
    throw new Error(safety.reason || 'Redfish URL blocked by outbound SSRF policy.');
  }
  const method = params.method || 'GET';
  const authHeader =
    params.username && params.password
      ? `Basic ${Buffer.from(`${params.username}:${params.password}`, 'utf8').toString('base64')}`
      : params.password
        ? params.password.includes(':')
          ? `Basic ${Buffer.from(params.password, 'utf8').toString('base64')}`
          : `Bearer ${params.password}`
        : '';

  const payloadJson = params.body !== undefined ? JSON.stringify(params.body) : '';

  if (params.relayDeviceId) {
    const reqSpecB64 = Buffer.from(
      JSON.stringify({ url: params.url, method, body: payloadJson, allowInsecure: Boolean(params.allowInsecureTls) }),
      'utf8'
    ).toString('base64');
    const posixSh = `python3 - <<'PY'
import base64, json, os, socket, ssl, urllib.parse, urllib.request, urllib.error
${RELAY_PYTHON_SSRF_GUARD}
spec = json.loads(base64.b64decode("${reqSpecB64}").decode())
class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self, req, fp, code, msg, headers, newurl):
    raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)
try:
  parsed_url = urllib.parse.urlparse(spec["url"])
  target_port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
  target_host, resolved_infos = _vitrine_resolve_and_verify_host(parsed_url.hostname or "", target_port)
  orig_getaddrinfo = socket.getaddrinfo
  def pinned_getaddrinfo(host, port, *args, **kwargs):
    if str(host or "").strip("[]").rstrip(".").lower() == target_host.lower() and int(port or target_port) == int(target_port):
      return resolved_infos
    return orig_getaddrinfo(host, port, *args, **kwargs)
  socket.getaddrinfo = pinned_getaddrinfo
  ctx = ssl._create_unverified_context() if spec.get("allowInsecure") else ssl.create_default_context()
  opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect())
  headers = {"Accept": "application/json", "Content-Type": "application/json"}
  auth_hdr = os.environ.get("VITRINE_PARAM_RF_AUTH", "")
  if auth_hdr: headers["Authorization"] = auth_hdr
  data = spec["body"].encode("utf-8") if spec.get("body") else None
  req = urllib.request.Request(spec["url"], data=data, headers=headers, method=spec["method"])
  with opener.open(req, timeout=8) as r:
    print(json.dumps({"status": r.status, "text": r.read().decode("utf-8", "replace")}))
except urllib.error.HTTPError as e:
  print(json.dumps({"status": e.code, "text": e.read().decode("utf-8", "replace")}))
except Exception as ex:
  print(json.dumps({"status": 0, "text": str(ex)}))
PY`;
    const windowsPs = `
$spec = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${reqSpecB64}')) | ConvertFrom-Json
if ($spec.allowInsecure) { [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
${RELAY_POWERSHELL_SSRF_GUARD}
$h = @{ 'Accept' = 'application/json'; 'Content-Type' = 'application/json' }
if ($env:VITRINE_PARAM_RF_AUTH) { $h['Authorization'] = $env:VITRINE_PARAM_RF_AUTH }
try {
  $targetUri = [Uri]$spec.url
  Assert-SafeRelayTargetHost $targetUri.DnsSafeHost
  $params = @{ Uri = $spec.url; Method = $spec.method; Headers = $h; TimeoutSec = 8; UseBasicParsing = $true; MaximumRedirection = 0 }
  if ($spec.body) { $params['Body'] = $spec.body }
  $resp = Invoke-WebRequest @params
  @{ status = [int]$resp.StatusCode; text = $resp.Content } | ConvertTo-Json -Compress
} catch {
  $sc = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
  @{ status = $sc; text = $_.Exception.Message } | ConvertTo-Json -Compress
}
`;
    const relayRes = await executeRelayScriptNoQueue(
      params.relayDeviceId,
      { windowsPs, posixSh },
      params.timeoutMs || 12000,
      authHeader ? { VITRINE_PARAM_RF_AUTH: authHeader } : undefined
    );
    const parsed = relayRes.ok ? extractFirstJsonObjectOrArray(relayRes.output) : null;
    if (parsed && typeof parsed.status === 'number' && parsed.status > 0) {
      let jsonBody: any = null;
      try {
        jsonBody = parsed.text ? JSON.parse(parsed.text) : null;
      } catch {}
      return {
        ok: parsed.status >= 200 && parsed.status < 300,
        status: parsed.status,
        json: jsonBody,
        text: String(parsed.text || ''),
        transport: 'relay'
      };
    }
    return {
      ok: false,
      status: typeof parsed?.status === 'number' ? parsed.status : 0,
      json: null,
      text: String(parsed?.text || relayRes.output || 'Redfish relay request failed'),
      transport: 'relay'
    };
  }

  const headers: Record<string, string> = { Accept: 'application/json', 'Content-Type': 'application/json' };
  if (authHeader) headers.Authorization = authHeader;
  const directRes = await safeOutboundFetch(params.url, {
    method,
    headers,
    body: payloadJson || undefined,
    timeoutMs: params.timeoutMs || 5000,
    allowInsecureTls: Boolean(params.allowInsecureTls),
    safety: { allowLoopback: false, allowPrivateLan: true }
  });
  const rawText = directRes.text();
  let parsedJson: any = null;
  try {
    parsedJson = rawText ? JSON.parse(rawText) : null;
  } catch {}
  return {
    ok: directRes.status >= 200 && directRes.status < 300,
    status: directRes.status,
    json: parsedJson,
    text: rawText,
    transport: 'direct'
  };
}

function getRedfishConfigForAppliance(row: any): {
  baseUrl: string;
  username: string;
  password: string;
  allowSelfSigned: boolean;
  relayDeviceId: string | null;
  relayHostname: string | null;
} {
  let rawBase = String(row.redfish_url || row.vendor_api_endpoint || '').trim();
  if (!rawBase) {
    rawBase = `https://${formatUrlHost(String(row.ip_address || ''))}`;
  } else if (!/^https?:\/\//i.test(rawBase)) {
    const hostPortMatch = rawBase.match(/^([^/]+):(\d+)$/);
    if (hostPortMatch && net.isIPv6(hostPortMatch[1])) {
      rawBase = `https://${formatUrlHost(hostPortMatch[1])}:${hostPortMatch[2]}`;
    } else if (net.isIPv6(rawBase)) {
      rawBase = `https://${formatUrlHost(rawBase)}`;
    } else {
      rawBase = `https://${rawBase}`;
    }
  }
  rawBase = rawBase.replace(/\/+$/, '');
  const password =
    decryptVaultSecret(row.redfish_password_encrypted) ||
    decryptVaultSecret(row.vendor_api_token_encrypted) ||
    decryptVaultSecret(row.api_token_encrypted) ||
    '';
  const username = String(row.redfish_username || '').trim();
  const relay = resolveActiveRelayForScope({
    tenantId: row.tenant_id,
    siteId: row.site_id,
    explicitRelayDeviceId: row.relay_device_id || row.probe_device_id
  });
  return {
    baseUrl: rawBase,
    username,
    password,
    allowSelfSigned: Boolean(row.redfish_allow_self_signed || row.allow_self_signed),
    relayDeviceId: relay.online ? relay.relayDeviceId : null,
    relayHostname: relay.online ? relay.hostname || null : null
  };
}

export async function inspectRedfishAppliance(applianceId: string) {
  const row = db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(applianceId) as any;
  if (!row) throw new Error('Network appliance not found.');
  const cfg = getRedfishConfigForAppliance(row);
  const safety = await validateOutboundHostSafety(cfg.baseUrl, { allowLoopback: false, allowPrivateLan: true });
  if (!safety.safe) {
    throw new Error(safety.reason || 'Redfish URL blocked by SSRF policy.');
  }

  const sysCol = await redfishRequest({
    url: `${cfg.baseUrl}/redfish/v1/Systems`,
    username: cfg.username,
    password: cfg.password,
    allowInsecureTls: cfg.allowSelfSigned,
    relayDeviceId: cfg.relayDeviceId
  });
  if (!sysCol.ok && sysCol.status === 0) {
    throw new Error(`Unable to reach Redfish endpoint ${cfg.baseUrl}: ${sysCol.text}`);
  }
  if (!sysCol.ok) {
    throw new Error(`Redfish /Systems returned HTTP ${sysCol.status}`);
  }

  const rawSystemPath = sysCol.json?.Members?.[0]?.['@odata.id'] || '/redfish/v1/Systems/System.Embedded.1';
  const systemUrl = validateRedfishOdataPath(cfg.baseUrl, String(rawSystemPath), 'Redfish system @odata.id');
  const [sysDetail, chassisCol, fwCol, mgrCol] = await Promise.all([
    redfishRequest({ url: systemUrl, username: cfg.username, password: cfg.password, allowInsecureTls: cfg.allowSelfSigned, relayDeviceId: cfg.relayDeviceId }),
    redfishRequest({ url: `${cfg.baseUrl}/redfish/v1/Chassis`, username: cfg.username, password: cfg.password, allowInsecureTls: cfg.allowSelfSigned, relayDeviceId: cfg.relayDeviceId }).catch(() => null),
    redfishRequest({ url: `${cfg.baseUrl}/redfish/v1/UpdateService/FirmwareInventory`, username: cfg.username, password: cfg.password, allowInsecureTls: cfg.allowSelfSigned, relayDeviceId: cfg.relayDeviceId }).catch(() => null),
    redfishRequest({ url: `${cfg.baseUrl}/redfish/v1/Managers`, username: cfg.username, password: cfg.password, allowInsecureTls: cfg.allowSelfSigned, relayDeviceId: cfg.relayDeviceId }).catch(() => null)
  ]);

  const sysJson = sysDetail?.json || {};
  const rawChassisPath = chassisCol?.json?.Members?.[0]?.['@odata.id'];
  const rawMgrPath = mgrCol?.json?.Members?.[0]?.['@odata.id'];
  const chassisThermalUrl = rawChassisPath
    ? validateRedfishOdataPath(cfg.baseUrl, `${String(rawChassisPath).replace(/\/+$/, '')}/Thermal`, 'Redfish chassis Thermal')
    : null;
  const chassisPowerUrl = rawChassisPath
    ? validateRedfishOdataPath(cfg.baseUrl, `${String(rawChassisPath).replace(/\/+$/, '')}/Power`, 'Redfish chassis Power')
    : null;
  const mgrVirtualMediaUrl = rawMgrPath
    ? validateRedfishOdataPath(cfg.baseUrl, `${String(rawMgrPath).replace(/\/+$/, '')}/VirtualMedia`, 'Redfish manager VirtualMedia')
    : null;

  const [thermalRes, powerRes, vmRes] = await Promise.all([
    chassisThermalUrl
      ? redfishRequest({ url: chassisThermalUrl, username: cfg.username, password: cfg.password, allowInsecureTls: cfg.allowSelfSigned, relayDeviceId: cfg.relayDeviceId }).catch(() => null)
      : Promise.resolve(null),
    chassisPowerUrl
      ? redfishRequest({ url: chassisPowerUrl, username: cfg.username, password: cfg.password, allowInsecureTls: cfg.allowSelfSigned, relayDeviceId: cfg.relayDeviceId }).catch(() => null)
      : Promise.resolve(null),
    mgrVirtualMediaUrl
      ? redfishRequest({ url: mgrVirtualMediaUrl, username: cfg.username, password: cfg.password, allowInsecureTls: cfg.allowSelfSigned, relayDeviceId: cfg.relayDeviceId }).catch(() => null)
      : Promise.resolve(null)
  ]);

  const temps = Array.isArray(thermalRes?.json?.Temperatures)
    ? thermalRes!.json.Temperatures.filter((t: any) => t.ReadingCelsius != null).map((t: any) => ({
        name: t.Name,
        readingC: Number(t.ReadingCelsius),
        health: t.Status?.Health || 'OK'
      }))
    : [];
  const fans = Array.isArray(thermalRes?.json?.Fans)
    ? thermalRes!.json.Fans.slice(0, 12).map((f: any) => ({
        name: f.Name || f.FanName,
        reading: f.Reading,
        units: f.ReadingUnits || 'RPM',
        health: f.Status?.Health || 'OK'
      }))
    : [];
  const psus = Array.isArray(powerRes?.json?.PowerSupplies)
    ? powerRes!.json.PowerSupplies.map((p: any) => ({
        name: p.Name,
        model: p.Model,
        capacityWatts: p.PowerCapacityWatts,
        health: p.Status?.Health || 'OK',
        state: p.Status?.State || 'Enabled'
      }))
    : [];
  const consumedWatts = Number(powerRes?.json?.PowerControl?.[0]?.PowerConsumedWatts || 0) || null;
  const maxTempC = temps.reduce((m: number, t: any) => Math.max(m, Number(t.readingC || 0)), 0);

  let virtualMediaInfo: any = null;
  const vmMember = vmRes?.json?.Members?.find((m: any) => /cd|dvd|virtual|1/i.test(String(m['@odata.id'] || ''))) || vmRes?.json?.Members?.[0];
  if (vmMember?.['@odata.id']) {
    const vmUrl = validateRedfishOdataPath(cfg.baseUrl, String(vmMember['@odata.id']), 'Redfish VirtualMedia @odata.id');
    const vmDetail = await redfishRequest({
      url: vmUrl,
      username: cfg.username,
      password: cfg.password,
      allowInsecureTls: cfg.allowSelfSigned,
      relayDeviceId: cfg.relayDeviceId
    }).catch(() => null);
    if (vmDetail?.ok && vmDetail.json) {
      let safeVmOdataId = String(vmMember['@odata.id']);
      if (vmDetail.json['@odata.id']) {
        try {
          validateRedfishOdataPath(cfg.baseUrl, String(vmDetail.json['@odata.id']), 'Redfish VirtualMedia @odata.id');
          safeVmOdataId = String(vmDetail.json['@odata.id']);
        } catch {}
      }
      virtualMediaInfo = {
        odataId: safeVmOdataId,
        image: vmDetail.json.Image || '',
        inserted: Boolean(vmDetail.json.Inserted)
      };
    }
  }

  let safeSystemId = String(rawSystemPath);
  if (sysDetail?.json?.['@odata.id']) {
    try {
      validateRedfishOdataPath(cfg.baseUrl, String(sysDetail.json['@odata.id']), 'Redfish system @odata.id');
      safeSystemId = String(sysDetail.json['@odata.id']);
    } catch {}
  }

  const snapshot = {
    inspectedAt: new Date().toISOString(),
    transport: sysCol.transport,
    relayHostname: cfg.relayHostname,
    systemId: safeSystemId,
    manufacturer: sysJson.Manufacturer || row.manufacturer || '',
    model: sysJson.Model || row.model || '',
    serialNumber: sysJson.SerialNumber || '',
    biosVersion: sysJson.BiosVersion || '',
    powerState: sysJson.PowerState || 'Unknown',
    healthRollup: sysJson.Status?.HealthRollup || sysJson.Status?.Health || 'OK',
    cpuCount: sysJson.ProcessorSummary?.Count || null,
    cpuModel: sysJson.ProcessorSummary?.Model || '',
    memoryGib: sysJson.MemorySummary?.TotalSystemMemoryGiB || null,
    bootOverrideTarget: sysJson.Boot?.BootSourceOverrideTarget || 'None',
    consumedWatts,
    temperatures: temps.slice(0, 10),
    fans,
    psus,
    firmwareCount: Array.isArray(fwCol?.json?.Members) ? fwCol!.json.Members.length : 0,
    virtualMedia: virtualMediaInfo
  };

  const nextStatus = snapshot.healthRollup === 'Critical' ? 'Critical' : snapshot.healthRollup === 'Warning' ? 'Degraded' : 'Healthy';
  db.prepare(`
    UPDATE network_appliances
    SET redfish_enabled = 1,
        redfish_metrics_json = ?,
        firmware_version = COALESCE(NULLIF(?, ''), firmware_version),
        temperature_c = CASE WHEN ? > 0 THEN ? ELSE temperature_c END,
        status = ?,
        last_polled = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(JSON.stringify(snapshot), snapshot.biosVersion, maxTempC, maxTempC, nextStatus, applianceId);

  return { success: true, snapshot };
}

export async function dispatchRedfishAction(
  applianceId: string,
  action: 'power' | 'boot' | 'insert_iso' | 'eject_iso',
  params: { powerOp?: string; bootTarget?: string; imageUrl?: string; systemPath?: string }
) {
  const row = db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(applianceId) as any;
  if (!row) throw new Error('Network appliance not found.');
  const cfg = getRedfishConfigForAppliance(row);
  const safety = await validateOutboundHostSafety(cfg.baseUrl, { allowLoopback: false, allowPrivateLan: true });
  if (!safety.safe) {
    throw new Error(safety.reason || 'Redfish URL blocked by SSRF policy.');
  }
  let storedSnapshot: any = {};
  try {
    storedSnapshot = JSON.parse(row.redfish_metrics_json || '{}');
  } catch {}
  const sysPath = trimEndChars(String(params.systemPath || storedSnapshot.systemId || '/redfish/v1/Systems/System.Embedded.1'), '/');
  const sysUrl = validateRedfishOdataPath(cfg.baseUrl, sysPath, 'Redfish systemPath');

  if (action === 'power') {
    const map: Record<string, string> = {
      on: 'On',
      off: 'ForceOff',
      graceful_off: 'GracefulShutdown',
      reset: 'ForceRestart',
      power_cycle: 'PowerCycle',
      nmi: 'PushPowerButton'
    };
    const resetType = map[String(params.powerOp || 'reset').toLowerCase()] || String(params.powerOp || 'ForceRestart');
    const resetUrl = validateRedfishOdataPath(cfg.baseUrl, `${sysPath}/Actions/ComputerSystem.Reset`, 'Redfish ComputerSystem.Reset');
    const res = await redfishRequest({
      url: resetUrl,
      method: 'POST',
      username: cfg.username,
      password: cfg.password,
      allowInsecureTls: cfg.allowSelfSigned,
      body: { ResetType: resetType },
      relayDeviceId: cfg.relayDeviceId
    });
    if (!res.ok) throw new Error(`Redfish ComputerSystem.Reset (${resetType}) returned HTTP ${res.status}: ${res.text.slice(0, 180)}`);
    return { success: true, transport: res.transport, detail: `Dispatched Redfish ResetType=${resetType}` };
  }

  if (action === 'boot') {
    const targetMap: Record<string, string> = {
      pxe: 'Pxe',
      cd: 'Cd',
      bios: 'BiosSetup',
      hdd: 'Hdd',
      none: 'None'
    };
    const target = targetMap[String(params.bootTarget || 'pxe').toLowerCase()] || 'Pxe';
    const enabled = target === 'None' ? 'Disabled' : 'Once';
    const res = await redfishRequest({
      url: sysUrl,
      method: 'PATCH',
      username: cfg.username,
      password: cfg.password,
      allowInsecureTls: cfg.allowSelfSigned,
      body: { Boot: { BootSourceOverrideTarget: target, BootSourceOverrideEnabled: enabled } },
      relayDeviceId: cfg.relayDeviceId
    });
    if (!res.ok) throw new Error(`Redfish Boot Override PATCH returned HTTP ${res.status}: ${res.text.slice(0, 180)}`);
    return { success: true, transport: res.transport, detail: `Configured one-time Redfish boot target: ${target}` };
  }

  const vmOdataId = String(storedSnapshot?.virtualMedia?.odataId || '/redfish/v1/Managers/iDRAC.Embedded.1/VirtualMedia/CD').replace(/\/+$/, '');
  if (action === 'insert_iso') {
    const imageUrl = String(params.imageUrl || '').trim();
    if (!/^https?:\/\//i.test(imageUrl)) {
      throw new Error('ISO imageUrl must start with http:// or https://');
    }
    const insertUrl = validateRedfishOdataPath(cfg.baseUrl, `${vmOdataId}/Actions/VirtualMedia.InsertMedia`, 'Redfish VirtualMedia.InsertMedia');
    const res = await redfishRequest({
      url: insertUrl,
      method: 'POST',
      username: cfg.username,
      password: cfg.password,
      allowInsecureTls: cfg.allowSelfSigned,
      body: { Image: imageUrl, Inserted: true, WriteProtected: true },
      relayDeviceId: cfg.relayDeviceId
    });
    if (!res.ok) throw new Error(`Redfish InsertMedia returned HTTP ${res.status}: ${res.text.slice(0, 180)}`);
    return { success: true, transport: res.transport, detail: `Mounted Virtual Media ISO (${imageUrl})` };
  }

  const ejectUrl = validateRedfishOdataPath(cfg.baseUrl, `${vmOdataId}/Actions/VirtualMedia.EjectMedia`, 'Redfish VirtualMedia.EjectMedia');
  const ejectRes = await redfishRequest({
    url: ejectUrl,
    method: 'POST',
    username: cfg.username,
    password: cfg.password,
    allowInsecureTls: cfg.allowSelfSigned,
    body: {},
    relayDeviceId: cfg.relayDeviceId
  });
  if (!ejectRes.ok) throw new Error(`Redfish EjectMedia returned HTTP ${ejectRes.status}: ${ejectRes.text.slice(0, 180)}`);
  return { success: true, transport: ejectRes.transport, detail: 'Ejected Virtual Media ISO' };
}
