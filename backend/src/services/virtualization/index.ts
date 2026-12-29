import { db } from '../../db/index.js';
import { decryptVaultSecret, safeOutboundFetch, validateOutboundHostSafety } from '../vault/index.js';
import { deviceExecutor } from '../agent/deviceExecutor.js';
import { quotePowerShellLiteral } from '../agent/installerGenerator.js';
import { resolveActiveRelayForScope } from '../relays/index.js';
import { executeRelayScriptNoQueue, formatUrlHost, probeTcpPort as networkProbeTcpPort } from '../network/index.js';
import { extractJsonBetweenMarkers } from '../tools/deviceTools.js';

interface RawJsonResponse {
  status: number;
  body: any;
  rawText?: string;
  viaRelayHostname?: string | null;
}

function parseJsonLoose(raw: string): any {
  const txt = String(raw || '').trim();
  if (!txt) return null;
  try {
    return JSON.parse(txt);
  } catch {}
  const idx = txt.indexOf('{');
  const end = txt.lastIndexOf('}');
  if (idx >= 0 && end > idx) {
    try {
      return JSON.parse(txt.slice(idx, end + 1));
    } catch {}
  }
  return null;
}

async function requestHypervisorViaRelay(
  relayDeviceId: string,
  urlStr: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
    allowSelfSigned?: boolean;
    pinnedFingerprintSha256?: string | null;
  } = {}
): Promise<RawJsonResponse & { setCookie?: string }> {
  const cleanPin = String(options.pinnedFingerprintSha256 || '')
    .replace(/[^0-9a-fA-F]/g, '')
    .toLowerCase();
  const specB64 = Buffer.from(
    JSON.stringify({
      url: urlStr,
      method: options.method || 'GET',
      allowSelfSigned: Boolean(options.allowSelfSigned),
      pinnedSha256: cleanPin
    }),
    'utf8'
  ).toString('base64');

  const relayEnv: Record<string, string> = {
    VITRINE_PARAM_HV_HEADERS: JSON.stringify({ Accept: 'application/json', ...(options.headers || {}) }),
    ...(options.body ? { VITRINE_PARAM_HV_BODY: options.body } : {})
  };

  const posixSh = `python3 - <<'PY'
import base64, hashlib, http.client, ipaddress as _ipaddr, json, os, re, socket as _sock, ssl, urllib.parse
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
def _vitrine_verify_relay_host(host, port):
  h = str(host or "").strip("[]").rstrip(".")
  hl = h.lower()
  if not h or hl in ("localhost", "metadata.google.internal", "metadata") or hl.endswith(".localhost"):
    raise ValueError(f"Relay SSRF guard blocked hostname '{h}'")
  infos = _sock.getaddrinfo(h, port, type=_sock.SOCK_STREAM)
  if not infos:
    raise ValueError(f"Relay DNS resolution returned no addresses for '{h}'")
  for item in infos:
    if _vitrine_is_blocked_ip(item[4][0]):
      raise ValueError(f"Relay SSRF guard blocked resolved IP '{item[4][0]}' for '{h}'")
  return h
spec = json.loads(base64.b64decode("${specB64}").decode())
parsed = urllib.parse.urlparse(spec["url"])
allow_self = bool(spec.get("allowSelfSigned"))
pinned = re.sub(r"[^0-9a-f]", "", str(spec.get("pinnedSha256") or "").lower())
ctx = ssl._create_unverified_context() if allow_self else ssl.create_default_context()
host = parsed.hostname
port = parsed.port or (443 if parsed.scheme == "https" else 80)
path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
req_headers = json.loads(os.environ.get("VITRINE_PARAM_HV_HEADERS") or "{}")
raw_body = os.environ.get("VITRINE_PARAM_HV_BODY") or ""
body_bytes = raw_body.encode("utf-8") if raw_body else None
conn = None
try:
  _vitrine_verify_relay_host(host, port)
  if parsed.scheme == "https":
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=9)
  else:
    conn = http.client.HTTPConnection(host, port, timeout=9)
  conn.connect()
  if conn.sock:
    try:
      peer_ip = conn.sock.getpeername()[0]
      if _vitrine_is_blocked_ip(peer_ip):
        raise ValueError(f"Relay SSRF guard blocked connected peer IP '{peer_ip}'")
    except ValueError:
      raise
    except Exception:
      pass
  if parsed.scheme == "https" and pinned:
    der = conn.sock.getpeercert(binary_form=True)
    actual = hashlib.sha256(der).hexdigest().lower() if der else ""
    if actual != pinned:
      raise Exception(f"TLS certificate SHA-256 pinning mismatch (expected {pinned}, got {actual})")
  conn.request(spec.get("method", "GET"), path, body=body_bytes, headers=req_headers)
  resp = conn.getresponse()
  raw = resp.read().decode("utf-8", "replace")
  cookies = []
  for k, v in resp.getheaders():
    if k.lower() == "set-cookie":
      cookies.append(v)
  print(json.dumps({"status": resp.status, "text": raw, "cookie": "; ".join(cookies)}))
except Exception as ex:
  print(json.dumps({"status": 0, "text": str(ex), "cookie": ""}))
finally:
  if conn:
    try: conn.close()
    except Exception: pass
PY`;
  const windowsPs = `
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
$spec = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${specB64}')) | ConvertFrom-Json
$parsedUri = [System.Uri]$spec.url
Assert-SafeRelayTargetHost $parsedUri.DnsSafeHost
$allowSelf = [bool]$spec.allowSelfSigned
$pinned = ([string]($spec.pinnedSha256) -replace '[^0-9a-fA-F]', '').ToLowerInvariant()
if ($pinned -or $allowSelf) {
  [System.Net.ServicePointManager]::ServerCertificateValidationCallback = {
    param($sender, $cert, $chain, $sslPolicyErrors)
    if ($pinned) {
      if ($null -eq $cert) { return $false }
      $sha = [System.Security.Cryptography.SHA256]::Create()
      try {
        $hashBytes = $sha.ComputeHash($cert.GetRawCertData())
        $actual = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
        if ($actual -ne $pinned) { return $false }
      } finally { $sha.Dispose() }
    }
    if (-not $allowSelf -and $sslPolicyErrors -ne [System.Net.Security.SslPolicyErrors]::None) {
      return $false
    }
    return $true
  }
}
$h = @{}
if ($env:VITRINE_PARAM_HV_HEADERS) {
  ($env:VITRINE_PARAM_HV_HEADERS | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name] = [string]$_.Value }
}
try {
  $p = @{ Uri = $spec.url; Method = $spec.method; Headers = $h; TimeoutSec = 9; UseBasicParsing = $true; MaximumRedirection = 0 }
  if ($env:VITRINE_PARAM_HV_BODY) { $p['Body'] = $env:VITRINE_PARAM_HV_BODY }
  $r = Invoke-WebRequest @p
  $ck = ($r.Headers['Set-Cookie'] -join '; ')
  @{ status = [int]$r.StatusCode; text = $r.Content; cookie = $ck } | ConvertTo-Json -Compress
} catch {
  $sc = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
  @{ status = $sc; text = $_.Exception.Message; cookie = '' } | ConvertTo-Json -Compress
}
`;

  const relayExec = await executeRelayScriptNoQueue(relayDeviceId, { windowsPs, posixSh }, options.timeoutMs || 14000, relayEnv);
  const parsed = relayExec.ok ? parseJsonLoose(relayExec.output) : null;
  if (!parsed || typeof parsed.status !== 'number' || parsed.status === 0) {
    throw new Error(parsed?.text || relayExec.output || 'Relay hypervisor request failed');
  }
  let bodyJson: any = null;
  try {
    bodyJson = parsed.text ? JSON.parse(parsed.text) : null;
  } catch {
    bodyJson = { raw: String(parsed.text || '').slice(0, 600) };
  }
  return {
    status: parsed.status,
    body: bodyJson,
    rawText: String(parsed.text || ''),
    setCookie: String(parsed.cookie || ''),
    viaRelayHostname: relayExec.relayHostname
  };
}

async function requestHypervisorJson(
  urlStr: string,
  options: {
    method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
    allowSelfSigned?: boolean;
    pinnedFingerprintSha256?: string | null;
    hostRow?: any;
  } = {}
): Promise<RawJsonResponse & { setCookie?: string }> {
  const safety = await validateOutboundHostSafety(urlStr, { allowLoopback: false, allowPrivateLan: true });
  if (!safety.safe) {
    throw new Error(safety.reason || 'Hypervisor URL blocked by outbound SSRF policy.');
  }

  const hostRow = options.hostRow;
  const relay = hostRow
    ? resolveActiveRelayForScope({ tenantId: hostRow.tenant_id, explicitRelayDeviceId: hostRow.relay_device_id })
    : null;

  if (hostRow?.relay_device_id && relay?.online && relay.relayDeviceId) {
    return await requestHypervisorViaRelay(relay.relayDeviceId, urlStr, options);
  }

  try {
    const res = await safeOutboundFetch(urlStr, {
      method: options.method || 'GET',
      headers: {
        Accept: 'application/json',
        ...(options.headers || {})
      },
      body: options.body,
      timeoutMs: options.timeoutMs || 7000,
      allowInsecureTls: Boolean(options.allowSelfSigned),
      expectedCertSha256: options.pinnedFingerprintSha256 || undefined,
      safety: { allowLoopback: false, allowPrivateLan: true }
    });

    const text = res.body.toString('utf8');
    let json: any = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text.slice(0, 600) };
    }
    const rawSc = res.headers?.['set-cookie'];
    const setCookie = Array.isArray(rawSc) ? rawSc.join('; ') : String(rawSc || '');
    return { status: res.status, body: json, rawText: text, setCookie, viaRelayHostname: null };
  } catch (err: any) {
    const errMsg = String(err?.message || err || '');
    const isTlsOrSecurityError =
      /cert|tls|ssl|pin|fingerprint|self[- ]signed|unauthorized|security policy|ssrf|not permitted/i.test(errMsg);
    if (!isTlsOrSecurityError && relay?.online && relay.relayDeviceId) {
      return await requestHypervisorViaRelay(relay.relayDeviceId, urlStr, options);
    }
    throw err;
  }
}

function resolveHypervisorPort(host: any): number {
  const explicit = Number(host?.api_port);
  if (Number.isInteger(explicit) && explicit > 0 && explicit <= 65535) {
    return explicit;
  }
  const t = String(host?.host_type || '').toLowerCase();
  if (t.includes('vmware') || t.includes('vsphere') || t.includes('esxi')) return 443;
  if (t.includes('hyper-v') || t.includes('hyperv')) return 5986;
  return 8006;
}

function pruneStaleVmsForHost(hostId: string, activeVmRowIds: Set<string>): void {
  const existing = db
    .prepare('SELECT id FROM virtualization_vms WHERE host_id = ?')
    .all(hostId) as Array<{ id: string }>;
  const delStmt = db.prepare('DELETE FROM virtualization_vms WHERE id = ?');
  for (const row of existing) {
    if (!activeVmRowIds.has(row.id)) {
      delStmt.run(row.id);
    }
  }
}

function isTlsOrAuthFailureMessage(msg: string): boolean {
  return /cert|tls|ssl|pin|fingerprint|self[- ]signed|unauthorized|forbidden|401|403|auth|credential|ssrf|security policy/i.test(
    msg
  );
}

function formatProxmoxTokenHeader(apiUsername?: string | null, rawToken?: string): string {
  const token = (rawToken || '').trim();
  if (!token) return '';
  if (token.toLowerCase().startsWith('pveapitoken=')) {
    return token;
  }
  if (token.includes('!') && token.includes('=')) {
    return `PVEAPIToken=${token}`;
  }
  const userPart = (apiUsername || 'root@pam!vitrine').trim();
  if (userPart.includes('!')) {
    return `PVEAPIToken=${userPart}=${token}`;
  }
  return `PVEAPIToken=${userPart}!vitrine=${token}`;
}

export async function syncVirtualizationHost(
  hostId: string,
  tenantId?: string | null
): Promise<{
  synced: boolean;
  liveApiConnected: boolean;
  discoveredVms: number;
  status: string;
  message: string;
}> {
  const host = db.prepare('SELECT * FROM virtualization_hosts WHERE id = ?').get(hostId) as any;
  if (!host || (tenantId && tenantId !== 'all' && host.tenant_id && host.tenant_id !== tenantId)) {
    return { synced: false, liveApiConnected: false, discoveredVms: 0, status: 'Unknown', message: 'Host not found.' };
  }

  const ipOrHost = String(host.ip_address || '').trim();
  const port = resolveHypervisorPort(host);
  const hostTypeLower = String(host.host_type || '').toLowerCase();
  const allowSelfSigned = Boolean(host.allow_self_signed ?? 0);
  const pinnedFp = host.tls_fingerprint_sha256 || null;

  // 0. Microsoft Hyper-V via explicitly bound Windows Agent (`linked_device_id` or `relay_device_id`)
  if (hostTypeLower.includes('hyper-v') || hostTypeLower.includes('hyperv')) {
    const scopeRelay = host.relay_device_id
      ? resolveActiveRelayForScope({ tenantId: host.tenant_id, explicitRelayDeviceId: host.relay_device_id })
      : null;
    const relayWindowsId =
      host.relay_device_id && scopeRelay?.online && scopeRelay.osType === 'windows' ? scopeRelay.relayDeviceId : null;
    const linkedId: string | null = host.linked_device_id || relayWindowsId || null;

    if (!linkedId) {
      db.prepare("UPDATE virtualization_hosts SET status = 'Unreachable' WHERE id = ?").run(host.id);
      return {
        synced: false,
        liveApiConnected: false,
        discoveredVms: 0,
        status: 'Unreachable',
        message: 'Hyper-V host requires an explicit linked Windows host or bound Windows relay device.'
      };
    }

    const ps = `Write-Output '__VITRINE_JSON__'; $vms = @(Get-VM | Select-Object @{N='Id';E={$_.VMId.ToString()}}, Name, @{N='StateStr';E={$_.State.ToString()}}, ProcessorCount, @{N='RamGb';E={[math]::Max(1,[math]::Round($_.MemoryAssigned/1GB,0))}}); ConvertTo-Json -InputObject $vms -Compress; Write-Output '__VITRINE_END__'`;
    const execRes = await deviceExecutor.executeCommandOnNode(linkedId, ps, { runAs: 'system', timeoutMs: 9000, noQueue: true });
    if (execRes.live && execRes.exitCode === 0 && execRes.output) {
      const parsed = extractJsonBetweenMarkers(execRes.output);
      if (parsed !== null) {
        const arr = Array.isArray(parsed) ? parsed : [parsed];
        const syncedIds = new Set<string>();
        let idx = 200;
        for (const vm of arr) {
          if (!vm?.Name) continue;
          idx++;
          const vmGuid = String(vm.Id || '').trim();
          const safeVmSlug = (vmGuid || String(idx)).replace(/[^a-zA-Z0-9_-]/g, '');
          const vmRowId = `vm-${host.id}-${safeVmSlug}`;
          syncedIds.add(vmRowId);
          const storedVmid = vmGuid || String(idx);
          const statusStr = String(vm.StateStr || '').toLowerCase() === 'running' ? 'Running' : 'Stopped';
          db.prepare(`
            INSERT INTO virtualization_vms (id, host_id, vmid, name, status, os, cpu, ram_gb, last_snapshot, moref_id)
            VALUES (?, ?, ?, ?, ?, 'Hyper-V Guest', ?, ?, NULL, ?)
            ON CONFLICT(id) DO UPDATE SET name = excluded.name, status = excluded.status, cpu = excluded.cpu, ram_gb = excluded.ram_gb, moref_id = excluded.moref_id
          `).run(
            vmRowId,
            host.id,
            storedVmid,
            String(vm.Name),
            statusStr,
            Number(vm.ProcessorCount || 2),
            Number(vm.RamGb || 4),
            String(vm.Id || vm.Name)
          );
        }
        pruneStaleVmsForHost(host.id, syncedIds);
        db.prepare("UPDATE virtualization_hosts SET status = 'Online', linked_device_id = ? WHERE id = ?").run(
          linkedId,
          host.id
        );
        return {
          synced: true,
          liveApiConnected: true,
          discoveredVms: syncedIds.size,
          status: 'Online',
          message: `Synchronized ${syncedIds.size} Hyper-V guest(s) via live PowerShell agent tunnel.`
        };
      }
    }
    db.prepare("UPDATE virtualization_hosts SET status = 'Unreachable' WHERE id = ?").run(host.id);
    return {
      synced: false,
      liveApiConnected: false,
      discoveredVms: 0,
      status: 'Unreachable',
      message: execRes.output || 'Bound Hyper-V Windows host did not return valid VM inventory.'
    };
  }

  if (!ipOrHost) {
    return {
      synced: false,
      liveApiConnected: false,
      discoveredVms: 0,
      status: host.status || 'Online',
      message: 'No IP/hostname configured on virtualization host.'
    };
  }

  const bracketedHost = formatUrlHost(ipOrHost);
  const safety = await validateOutboundHostSafety(`https://${bracketedHost}:${port}`, {
    allowLoopback: false,
    allowPrivateLan: true
  });
  if (!safety.safe) {
    return {
      synced: false,
      liveApiConnected: false,
      discoveredVms: 0,
      status: 'Unreachable',
      message: safety.reason || 'Blocked by outbound SSRF guard.'
    };
  }

  const decryptedSecret = decryptVaultSecret(host.api_token_encrypted);

  // 1. Proxmox VE REST API (/api2/json/nodes)
  if (hostTypeLower.includes('proxmox') && decryptedSecret) {
    try {
      const baseUrl = `https://${bracketedHost}:${port}/api2/json`;
      const authHeader = formatProxmoxTokenHeader(host.api_username, decryptedSecret);
      const nodesRes = await requestHypervisorJson(`${baseUrl}/nodes`, {
        headers: { Authorization: authHeader },
        allowSelfSigned,
        pinnedFingerprintSha256: pinnedFp,
        hostRow: host
      });

      if (nodesRes.status >= 200 && nodesRes.status < 300 && Array.isArray(nodesRes.body?.data)) {
        const nodes = nodesRes.body.data as any[];
        let totalCpuRatio = 0;
        let activeNodes = 0;
        let memUsedBytes = 0;
        let memTotalBytes = 0;
        let diskUsedBytes = 0;
        let diskTotalBytes = 0;
        let discoveredCount = 0;
        const syncedVmRowIds = new Set<string>();
        let allNodeListsOk = true;

        for (const node of nodes) {
          const nodeName = String(node.node || '');
          if (!nodeName) continue;
          if (node.status === 'online') activeNodes++;
          totalCpuRatio += Number(node.cpu || 0);
          memUsedBytes += Number(node.mem || 0);
          memTotalBytes += Number(node.maxmem || 0);
          diskUsedBytes += Number(node.disk || 0);
          diskTotalBytes += Number(node.maxdisk || 0);

          for (const kind of ['qemu', 'lxc'] as const) {
            const vmRes = await requestHypervisorJson(`${baseUrl}/nodes/${encodeURIComponent(nodeName)}/${kind}`, {
              headers: { Authorization: authHeader },
              allowSelfSigned,
              pinnedFingerprintSha256: pinnedFp,
              hostRow: host
            }).catch(() => ({ status: 0, body: null }));

            if (vmRes.status >= 200 && vmRes.status < 300 && Array.isArray(vmRes.body?.data)) {
              for (const vm of vmRes.body.data) {
                const vmid = Number(vm.vmid);
                if (!Number.isFinite(vmid)) continue;
                discoveredCount++;
                const vmRowId = `vm-${host.id}-${vmid}`;
                syncedVmRowIds.add(vmRowId);
                const statusStr = String(vm.status || '').toLowerCase() === 'running' ? 'Running' : 'Stopped';
                const ramGb = Math.max(1, Math.round(Number(vm.maxmem || 0) / 1024 ** 3));
                const cpus = Math.max(1, Number(vm.cpus || vm.maxcpu || 2));
                const vmName = String(vm.name || `${kind.toUpperCase()}-${vmid}`);
                const osLabel = kind === 'lxc' ? 'Linux LXC Container' : 'Proxmox QEMU Guest';

                db.prepare(`
                  INSERT INTO virtualization_vms (id, host_id, vmid, name, status, os, cpu, ram_gb, last_snapshot, node_name)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, (SELECT last_snapshot FROM virtualization_vms WHERE id = ?), ?)
                  ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    status = excluded.status,
                    cpu = excluded.cpu,
                    ram_gb = excluded.ram_gb,
                    node_name = excluded.node_name
                `).run(vmRowId, host.id, vmid, vmName, statusStr, osLabel, cpus, ramGb, vmRowId, nodeName);
              }
            } else {
              allNodeListsOk = false;
            }
          }
        }

        if (allNodeListsOk) {
          pruneStaleVmsForHost(host.id, syncedVmRowIds);
        }

        const avgCpuPct = nodes.length > 0 ? Number(((totalCpuRatio / nodes.length) * 100).toFixed(1)) : 0;
        const ramUsedGb = Number((memUsedBytes / 1024 ** 3).toFixed(1));
        const ramTotalGb = Math.max(1, Number((memTotalBytes / 1024 ** 3).toFixed(1)));
        const storageTotalTb = Math.max(0.1, Number((diskTotalBytes / 1024 ** 4).toFixed(2)));
        const storageFreeTb = Math.max(0, Number(((diskTotalBytes - diskUsedBytes) / 1024 ** 4).toFixed(2)));
        const hostStatus = activeNodes > 0 ? 'Online' : 'Degraded';

        db.prepare(`
          UPDATE virtualization_hosts
          SET status = ?, cpu_usage_pct = ?, ram_usage_gb = ?, ram_total_gb = ?, storage_free_tb = ?, storage_total_tb = ?
          WHERE id = ?
        `).run(hostStatus, avgCpuPct, ramUsedGb, ramTotalGb, storageFreeTb, storageTotalTb, host.id);

        return {
          synced: true,
          liveApiConnected: true,
          discoveredVms: discoveredCount,
          status: hostStatus,
          message: `Polled Proxmox VE API (${nodes.length} node(s), ${discoveredCount} guests synchronized).`
        };
      }
      const errStatus = nodesRes.status === 401 || nodesRes.status === 403 ? 'Degraded' : 'Unreachable';
      db.prepare('UPDATE virtualization_hosts SET status = ? WHERE id = ?').run(errStatus, host.id);
      return {
        synced: false,
        liveApiConnected: false,
        discoveredVms: 0,
        status: errStatus,
        message: `Proxmox VE API returned HTTP ${nodesRes.status || 0}; verify API token permissions.`
      };
    } catch (err: any) {
      const msg = String(err?.message || 'Unreachable');
      const errStatus = isTlsOrAuthFailureMessage(msg) ? 'Degraded' : 'Unreachable';
      db.prepare('UPDATE virtualization_hosts SET status = ? WHERE id = ?').run(errStatus, host.id);
      return {
        synced: false,
        liveApiConnected: false,
        discoveredVms: 0,
        status: errStatus,
        message: `Proxmox VE API connection failed: ${msg}`
      };
    }
  }

  // 2. VMware vSphere REST API (/api/vcenter/vm & /api/vcenter/host)
  if ((hostTypeLower.includes('vmware') || hostTypeLower.includes('vsphere') || hostTypeLower.includes('esxi')) && decryptedSecret) {
    const baseUrl = `https://${bracketedHost}:${port}`;
    let createdSessionToken: string | null = null;
    try {
      let sessionToken = decryptedSecret;
      if (host.api_username) {
        const basic = Buffer.from(`${host.api_username}:${decryptedSecret}`, 'utf8').toString('base64');
        const sesRes = await requestHypervisorJson(`${baseUrl}/api/session`, {
          method: 'POST',
          headers: { Authorization: `Basic ${basic}` },
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        });
        if (sesRes.status === 401 || sesRes.status === 403) {
          db.prepare("UPDATE virtualization_hosts SET status = 'Degraded' WHERE id = ?").run(host.id);
          return {
            synced: false,
            liveApiConnected: false,
            discoveredVms: 0,
            status: 'Degraded',
            message: `vSphere REST authentication failed (HTTP ${sesRes.status}).`
          };
        }
        if (sesRes.status >= 200 && sesRes.status < 300 && typeof sesRes.body === 'string') {
          sessionToken = sesRes.body;
          createdSessionToken = sesRes.body;
        }
      }
      const [vmRes, esxHostRes, dsRes] = await Promise.all([
        requestHypervisorJson(`${baseUrl}/api/vcenter/vm`, {
          headers: { 'vmware-api-session-id': sessionToken },
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }),
        requestHypervisorJson(`${baseUrl}/api/vcenter/host`, {
          headers: { 'vmware-api-session-id': sessionToken },
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }).catch(() => ({ status: 0, body: null })),
        requestHypervisorJson(`${baseUrl}/api/vcenter/datastore`, {
          headers: { 'vmware-api-session-id': sessionToken },
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }).catch(() => ({ status: 0, body: null }))
      ]);

      if (vmRes.status >= 200 && vmRes.status < 300 && Array.isArray(vmRes.body)) {
        const syncedVmRowIds = new Set<string>();
        let runningVmRamGb = 0;
        let idx = 100;
        for (const vm of vmRes.body) {
          idx++;
          const moref = String(vm.vm || `vm-${idx}`);
          const parsedDigits = parseInt(moref.replace(/\D/g, ''), 10);
          const vmid: string | number = Number.isFinite(parsedDigits) && parsedDigits > 0 ? parsedDigits : moref;
          const safeSlug = moref.replace(/[^a-zA-Z0-9_-]/g, '') || String(idx);
          const vmRowId = `vm-${host.id}-${safeSlug}`;
          syncedVmRowIds.add(vmRowId);
          const statusStr = String(vm.power_state || '').toUpperCase() === 'POWERED_ON' ? 'Running' : 'Stopped';
          const ramGb = Math.max(1, Math.round(Number(vm.memory_size_MiB || 4096) / 1024));
          if (statusStr === 'Running') runningVmRamGb += ramGb;
          const cpus = Math.max(1, Number(vm.cpu_count || 2));
          db.prepare(`
            INSERT INTO virtualization_vms (id, host_id, vmid, name, status, os, cpu, ram_gb, last_snapshot, moref_id)
            VALUES (?, ?, ?, ?, ?, 'vSphere Guest', ?, ?, NULL, ?)
            ON CONFLICT(id) DO UPDATE SET name = excluded.name, status = excluded.status, cpu = excluded.cpu, ram_gb = excluded.ram_gb, moref_id = excluded.moref_id
          `).run(vmRowId, host.id, vmid, String(vm.name || `VM-${vmid}`), statusStr, cpus, ramGb, moref);
        }
        pruneStaleVmsForHost(host.id, syncedVmRowIds);

        let hostStatus: 'Online' | 'Degraded' = 'Online';
        let cpuUsagePct: number | null = null;
        let ramUsageGb: number | null = runningVmRamGb > 0 ? runningVmRamGb : null;
        let ramTotalGb: number | null = null;
        let storageTotalTb: number | null = null;
        let storageFreeTb: number | null = null;

        if (esxHostRes.status >= 200 && esxHostRes.status < 300 && Array.isArray(esxHostRes.body) && esxHostRes.body.length > 0) {
          const connectedHosts = esxHostRes.body.filter((h: any) => String(h.connection_state || '').toUpperCase() === 'CONNECTED');
          hostStatus = connectedHosts.length > 0 ? 'Online' : 'Degraded';
          const cpuSamples = esxHostRes.body
            .map((h: any) => Number(h.cpu_usage_pct))
            .filter((v: number) => Number.isFinite(v));
          if (cpuSamples.length > 0) {
            cpuUsagePct = Number((cpuSamples.reduce((a: number, b: number) => a + b, 0) / cpuSamples.length).toFixed(1));
          }
          const totalMemMib = esxHostRes.body.reduce((acc: number, h: any) => acc + (Number(h.memory_size_MiB) || 0), 0);
          if (totalMemMib > 0) {
            ramTotalGb = Number((totalMemMib / 1024).toFixed(1));
          }
          const usedMemMib = esxHostRes.body.reduce((acc: number, h: any) => acc + (Number(h.memory_used_MiB) || 0), 0);
          if (usedMemMib > 0) {
            ramUsageGb = Number((usedMemMib / 1024).toFixed(1));
          }
        }

        if (dsRes.status >= 200 && dsRes.status < 300 && Array.isArray(dsRes.body) && dsRes.body.length > 0) {
          const totalCapBytes = dsRes.body.reduce((acc: number, d: any) => acc + (Number(d.capacity) || 0), 0);
          const freeCapBytes = dsRes.body.reduce((acc: number, d: any) => acc + (Number(d.free_space) || 0), 0);
          if (totalCapBytes > 0) {
            storageTotalTb = Number((totalCapBytes / 1024 ** 4).toFixed(2));
            storageFreeTb = Number((freeCapBytes / 1024 ** 4).toFixed(2));
          }
        }

        db.prepare(`
          UPDATE virtualization_hosts
          SET status = ?,
              cpu_usage_pct = COALESCE(?, cpu_usage_pct),
              ram_usage_gb = COALESCE(?, ram_usage_gb),
              ram_total_gb = COALESCE(?, ram_total_gb),
              storage_free_tb = COALESCE(?, storage_free_tb),
              storage_total_tb = COALESCE(?, storage_total_tb)
          WHERE id = ?
        `).run(hostStatus, cpuUsagePct, ramUsageGb, ramTotalGb, storageFreeTb, storageTotalTb, host.id);

        return {
          synced: true,
          liveApiConnected: true,
          discoveredVms: vmRes.body.length,
          status: hostStatus,
          message: `Polled vSphere REST API (${vmRes.body.length} VMs synchronized).`
        };
      }

      const vsErrStatus = vmRes.status === 401 || vmRes.status === 403 ? 'Degraded' : 'Unreachable';
      db.prepare('UPDATE virtualization_hosts SET status = ? WHERE id = ?').run(vsErrStatus, host.id);
      return {
        synced: false,
        liveApiConnected: false,
        discoveredVms: 0,
        status: vsErrStatus,
        message: `vSphere REST API returned HTTP ${vmRes.status || 0}; verify API credentials.`
      };
    } catch (err: any) {
      const msg = String(err?.message || 'Unreachable');
      const errStatus = isTlsOrAuthFailureMessage(msg) ? 'Degraded' : 'Unreachable';
      db.prepare('UPDATE virtualization_hosts SET status = ? WHERE id = ?').run(errStatus, host.id);
      return {
        synced: false,
        liveApiConnected: false,
        discoveredVms: 0,
        status: errStatus,
        message: `vSphere REST API connection failed: ${msg}`
      };
    } finally {
      if (createdSessionToken) {
        await requestHypervisorJson(`${baseUrl}/api/session`, {
          method: 'DELETE',
          headers: { 'vmware-api-session-id': createdSessionToken },
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }).catch(() => {});
      }
    }
  }

  // 3. Generic TCP Reachability Fallback
  const probe = safety.safe ? await networkProbeTcpPort(ipOrHost, port, 3000) : { open: false, latencyMs: 0 };
  const reachable = probe.open;
  const nextStatus = reachable ? 'Online' : 'Unreachable';
  db.prepare('UPDATE virtualization_hosts SET status = ? WHERE id = ?').run(nextStatus, host.id);
  const existingCount = (
    db.prepare('SELECT COUNT(*) as c FROM virtualization_vms WHERE host_id = ?').get(host.id) as { c: number }
  ).c;

  return {
    synced: reachable,
    liveApiConnected: false,
    discoveredVms: existingCount,
    status: nextStatus,
    message: reachable
      ? `TCP port ${port} is reachable on ${ipOrHost} (${decryptedSecret ? 'API credentials did not match REST schema' : 'configure API token for live guest discovery'}).`
      : `Host ${ipOrHost}:${port} did not respond to TCP probe.`
  };
}

export async function dispatchLiveHypervisorVmAction(
  hostId: string,
  vmid: number | string,
  action: 'start' | 'stop' | 'reboot' | 'snapshot',
  tenantId?: string | null
): Promise<{ dispatchedLive: boolean; detail: string }> {
  const host = db.prepare('SELECT * FROM virtualization_hosts WHERE id = ?').get(hostId) as any;
  if (!host || (tenantId && tenantId !== 'all' && host.tenant_id && host.tenant_id !== tenantId)) {
    return { dispatchedLive: false, detail: 'Hypervisor host not found.' };
  }

  const vmidStr = String(vmid ?? '').trim();
  if (!vmidStr || vmidStr === 'NaN') {
    throw new Error('Invalid VM identifier.');
  }
  const vmidNum = /^\d+$/.test(vmidStr) ? Number(vmidStr) : null;

  const hostTypeLower = String(host.host_type || '').toLowerCase();
  const vmRow = db
    .prepare(
      `SELECT * FROM virtualization_vms
       WHERE host_id = ?
         AND (CAST(vmid AS TEXT) = ? OR id = ? OR moref_id = ? OR (? IS NOT NULL AND vmid = ?))
       LIMIT 1`
    )
    .get(hostId, vmidStr, vmidStr, vmidStr, vmidNum, vmidNum) as any;

  // 1. Hyper-V Live PowerShell Action via explicitly bound Windows Agent or Relay (`noQueue: true`)
  const hvScopeRelay = host.relay_device_id
    ? resolveActiveRelayForScope({ tenantId: host.tenant_id, explicitRelayDeviceId: host.relay_device_id })
    : null;
  const hvTargetDevice =
    host.linked_device_id || (host.relay_device_id && hvScopeRelay?.online && hvScopeRelay.osType === 'windows' ? hvScopeRelay.relayDeviceId : null);
  if ((hostTypeLower.includes('hyper-v') || hostTypeLower.includes('hyperv')) && hvTargetDevice && vmRow?.name) {
    const vmLit = quotePowerShellLiteral(vmRow.name);
    const hvCmd =
      action === 'start'
        ? `Start-VM -Name ${vmLit}`
        : action === 'stop'
          ? `Stop-VM -Name ${vmLit} -Force`
          : action === 'reboot'
            ? `Restart-VM -Name ${vmLit} -Force`
            : `Checkpoint-VM -Name ${vmLit} -SnapshotName ('Vitrine-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))`;
    const res = await deviceExecutor.executeCommandOnNode(hvTargetDevice, hvCmd, {
      runAs: 'system',
      timeoutMs: 12000,
      noQueue: true
    });
    if (res.live && res.exitCode === 0) {
      return { dispatchedLive: true, detail: `Executed Hyper-V '${action}' on '${vmRow.name}' via Windows agent.` };
    }
    throw new Error(`Hyper-V command failed: ${res.output}`);
  }

  if (!host.ip_address || !host.api_token_encrypted) {
    return { dispatchedLive: false, detail: 'Hypervisor API token is not configured — cannot execute live VM action.' };
  }

  const decryptedSecret = decryptVaultSecret(host.api_token_encrypted);
  if (!decryptedSecret) {
    return { dispatchedLive: false, detail: 'Unable to decrypt hypervisor API token — cannot execute live VM action.' };
  }

  const bracketedHost = formatUrlHost(host.ip_address);
  const port = resolveHypervisorPort(host);
  const allowSelfSigned = Boolean(host.allow_self_signed ?? 0);
  const pinnedFp = host.tls_fingerprint_sha256 || null;

  const safety = await validateOutboundHostSafety(`https://${bracketedHost}:${port}`, {
    allowLoopback: false,
    allowPrivateLan: true
  });
  if (!safety.safe) {
    throw new Error(safety.reason || 'Hypervisor target blocked by SSRF guard.');
  }

  // 2. Proxmox VE Multi-Node-Aware VM Action (uses stored vmRow.node_name!)
  if (hostTypeLower.includes('proxmox')) {
    const baseUrl = `https://${bracketedHost}:${port}/api2/json`;
    const authHeader = formatProxmoxTokenHeader(host.api_username, decryptedSecret);
    let targetNode: string | null = vmRow?.node_name || null;

    if (!targetNode) {
      const nodesRes = await requestHypervisorJson(`${baseUrl}/nodes`, {
        headers: { Authorization: authHeader },
        allowSelfSigned,
        pinnedFingerprintSha256: pinnedFp,
        hostRow: host
      });
      targetNode = Array.isArray(nodesRes.body?.data) ? nodesRes.body.data[0]?.node : null;
    }

    if (!targetNode) {
      throw new Error('Could not resolve target Proxmox node via /api2/json/nodes.');
    }

    const kind = vmRow?.os?.toLowerCase().includes('lxc') ? 'lxc' : 'qemu';
    const pveVmid = String(vmRow?.vmid ?? vmidStr).trim();
    if (!/^\d+$/.test(pveVmid)) {
      throw new Error(`Invalid numeric Proxmox VMID '${pveVmid}'.`);
    }

    if (action === 'snapshot') {
      const snapName = `vitrine_${new Date().toISOString().replace(/[^0-9]/g, '').slice(0, 12)}`;
      const form = new URLSearchParams({ snapname: snapName, description: 'Created by Vitrine RMM' }).toString();
      const snapRes = await requestHypervisorJson(
        `${baseUrl}/nodes/${encodeURIComponent(targetNode)}/${kind}/${pveVmid}/snapshot`,
        {
          method: 'POST',
          headers: { Authorization: authHeader, 'Content-Type': 'application/x-www-form-urlencoded' },
          body: form,
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }
      );
      if (snapRes.status < 200 || snapRes.status >= 300) {
        throw new Error(`Proxmox snapshot API returned HTTP ${snapRes.status}`);
      }
      return { dispatchedLive: true, detail: `Proxmox VE snapshot '${snapName}' created on node '${targetNode}'${snapRes.viaRelayHostname ? ` via relay '${snapRes.viaRelayHostname}'` : ''}.` };
    }

    const pveEndpoint = `${baseUrl}/nodes/${encodeURIComponent(targetNode)}/${kind}/${pveVmid}/status/${action}`;
    const actRes = await requestHypervisorJson(pveEndpoint, {
      method: 'POST',
      headers: { Authorization: authHeader },
      allowSelfSigned,
      pinnedFingerprintSha256: pinnedFp,
      hostRow: host
    });
    if (actRes.status < 200 || actRes.status >= 300) {
      throw new Error(`Proxmox ${action} API returned HTTP ${actRes.status}`);
    }
    return { dispatchedLive: true, detail: `Dispatched Proxmox VE '${action}' task to ${kind}/${pveVmid} on '${targetNode}'${actRes.viaRelayHostname ? ` via relay '${actRes.viaRelayHostname}'` : ''}.` };
  }

  // 3. VMware vSphere Live Power Actions & SOAP CreateSnapshot_Task
  if (hostTypeLower.includes('vmware') || hostTypeLower.includes('vsphere') || hostTypeLower.includes('esxi')) {
    const baseUrl = `https://${bracketedHost}:${port}`;
    const moref = vmRow?.moref_id || (vmidStr.startsWith('vm-') ? vmidStr : `vm-${vmidStr}`);
    if (action === 'snapshot') {
      const snapName = `vitrine_${new Date().toISOString().replace(/[^0-9]/g, '').slice(0, 12)}`;
      const escXml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      const loginXml = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:vim25"><soapenv:Body><urn:Login><urn:_this type="SessionManager">SessionManager</urn:_this><urn:userName>${escXml(host.api_username || 'root')}</urn:userName><urn:password>${escXml(decryptedSecret)}</urn:password></urn:Login></soapenv:Body></soapenv:Envelope>`;
      const soapLogin = await requestHypervisorJson(`${baseUrl}/sdk`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/xml; charset=utf-8', SOAPAction: '"urn:vim25/7.0"' },
        body: loginXml,
        allowSelfSigned,
        pinnedFingerprintSha256: pinnedFp,
        hostRow: host
      });
      if (soapLogin.status < 200 || soapLogin.status >= 300 || !soapLogin.setCookie) {
        throw new Error(`vSphere SOAP Login returned HTTP ${soapLogin.status}`);
      }
      const soapCookieMatch = soapLogin.setCookie.match(/(?:^|[;,\s])(vmware_soap_session=[^;,\r\n]+)/i);
      const cookieHeader = soapCookieMatch ? soapCookieMatch[1] : soapLogin.setCookie.split(';')[0].trim();
      try {
        const snapXml = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:vim25"><soapenv:Body><urn:CreateSnapshot_Task><urn:_this type="VirtualMachine">${escXml(moref)}</urn:_this><urn:name>${escXml(snapName)}</urn:name><urn:description>Created by Vitrine RMM</urn:description><urn:memory>false</urn:memory><urn:quiesce>true</urn:quiesce></urn:CreateSnapshot_Task></soapenv:Body></soapenv:Envelope>`;
        const snapSoap = await requestHypervisorJson(`${baseUrl}/sdk`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/xml; charset=utf-8', Cookie: cookieHeader, SOAPAction: '"urn:vim25/7.0"' },
          body: snapXml,
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        });
        if (snapSoap.status < 200 || snapSoap.status >= 300) {
          throw new Error(`vSphere SOAP CreateSnapshot_Task returned HTTP ${snapSoap.status}`);
        }
        return {
          dispatchedLive: true,
          detail: `Dispatched vSphere SOAP CreateSnapshot_Task '${snapName}' for '${moref}'${snapSoap.viaRelayHostname ? ` via relay '${snapSoap.viaRelayHostname}'` : ''}.`
        };
      } finally {
        const logoutXml = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:vim25"><soapenv:Body><urn:Logout><urn:_this type="SessionManager">SessionManager</urn:_this></urn:Logout></soapenv:Body></soapenv:Envelope>`;
        await requestHypervisorJson(`${baseUrl}/sdk`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/xml; charset=utf-8', Cookie: cookieHeader, SOAPAction: '"urn:vim25/7.0"' },
          body: logoutXml,
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }).catch(() => {});
      }
    }

    let sessionToken = decryptedSecret;
    let createdSessionToken: string | null = null;
    if (host.api_username) {
      const basic = Buffer.from(`${host.api_username}:${decryptedSecret}`, 'utf8').toString('base64');
      const sesRes = await requestHypervisorJson(`${baseUrl}/api/session`, {
        method: 'POST',
        headers: { Authorization: `Basic ${basic}` },
        allowSelfSigned,
        pinnedFingerprintSha256: pinnedFp,
        hostRow: host
      });
      if (sesRes.status === 401 || sesRes.status === 403) {
        throw new Error(`vSphere REST authentication failed (HTTP ${sesRes.status})`);
      }
      if (sesRes.status >= 200 && sesRes.status < 300 && typeof sesRes.body === 'string') {
        sessionToken = sesRes.body;
        createdSessionToken = sesRes.body;
      }
    }
    try {
      const powerOp = action === 'reboot' ? 'reset' : action;
      const vsRes = await requestHypervisorJson(
        `${baseUrl}/api/vcenter/vm/${encodeURIComponent(moref)}/power?action=${powerOp}`,
        {
          method: 'POST',
          headers: { 'vmware-api-session-id': sessionToken },
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }
      );
      if (vsRes.status < 200 || vsRes.status >= 300) {
        throw new Error(`vSphere power API returned HTTP ${vsRes.status}`);
      }
      return { dispatchedLive: true, detail: `Dispatched vSphere '${powerOp}' on VM '${moref}'${vsRes.viaRelayHostname ? ` via relay '${vsRes.viaRelayHostname}'` : ''}.` };
    } finally {
      if (createdSessionToken) {
        await requestHypervisorJson(`${baseUrl}/api/session`, {
          method: 'DELETE',
          headers: { 'vmware-api-session-id': createdSessionToken },
          allowSelfSigned,
          pinnedFingerprintSha256: pinnedFp,
          hostRow: host
        }).catch(() => {});
      }
    }
  }

  return { dispatchedLive: false, detail: `Hypervisor platform '${host.host_type}' does not have an active control connector.` };
}
