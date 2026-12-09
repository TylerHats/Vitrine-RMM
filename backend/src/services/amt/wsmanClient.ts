import crypto from 'crypto';
import net from 'net';
import { db } from '../../db/index.js';
import { decryptVaultSecret } from '../vault/index.js';
import { amtMpsServer, connectAmtPort } from './mpsServer.js';

export type AmtPowerAction = 'power_on' | 'hard_off' | 'graceful_off' | 'hard_reset' | 'power_cycle' | 'boot_bios' | 'boot_sol';

const MAX_WSMAN_RESPONSE_BYTES = 256 * 1024;
const RFC1123_HOST_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$/;

const POWER_STATE_MAP: Record<AmtPowerAction, number> = {
  power_on: 2,
  power_cycle: 5,
  hard_off: 8,
  hard_reset: 10,
  graceful_off: 12,
  boot_bios: 10,
  boot_sol: 10
};

function md5Hex(s: string): string {
  return crypto.createHash('md5').update(s, 'utf8').digest('hex');
}

function xmlEscape(val: string): string {
  return val
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sanitizeAmtHost(rawHost?: string | null): string | null {
  const trimmed = String(rawHost || '').trim();
  if (!trimmed) return null;
  if (/[\r\n\0\s<>&"'/?#\\]/.test(trimmed)) return null;
  const unwrapped = trimmed.replace(/^\[|\]$/g, '');
  if (!unwrapped) return null;
  if (net.isIP(unwrapped) !== 0) return unwrapped;
  if (RFC1123_HOST_RE.test(unwrapped)) return unwrapped;
  return null;
}

function sanitizeHttpQuotedValue(val: string): string | null {
  if (/[\r\n\0]/.test(val)) return null;
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function buildDigestHeader(
  challengeHdr: string,
  method: string,
  uri: string,
  username: string,
  password: string
): string | null {
  const getParam = (k: string): string => {
    const m = challengeHdr.match(new RegExp(`${k}="([^"\\r\\n]*)"`, 'i')) || challengeHdr.match(new RegExp(`${k}=([^,\\s\\r\\n]+)`, 'i'));
    return m ? m[1] : '';
  };
  const realm = getParam('realm');
  const nonce = getParam('nonce');
  const qopRaw = getParam('qop').split(',')[0].trim();
  const opaque = getParam('opaque');
  if (!realm || !nonce) return null;

  const safeRealm = sanitizeHttpQuotedValue(realm);
  const safeNonce = sanitizeHttpQuotedValue(nonce);
  const safeUsername = sanitizeHttpQuotedValue(username);
  const safeOpaque = opaque ? sanitizeHttpQuotedValue(opaque) : '';
  if (safeRealm === null || safeNonce === null || safeUsername === null || safeOpaque === null) return null;
  if (qopRaw && !RFC7230_TOKEN_RE.test(qopRaw)) return null;

  const qop = qopRaw;
  const nc = '00000001';
  const cnonce = crypto.randomBytes(8).toString('hex');
  const ha1 = md5Hex(`${username}:${realm}:${password}`);
  const ha2 = md5Hex(`${method}:${uri}`);
  const response = qop
    ? md5Hex(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    : md5Hex(`${ha1}:${nonce}:${ha2}`);

  const parts = [
    `username="${safeUsername}"`,
    `realm="${safeRealm}"`,
    `nonce="${safeNonce}"`,
    `uri="${uri}"`,
    `response="${response}"`
  ];
  if (qop) parts.push(`qop=${qop}`, `nc=${nc}`, `cnonce="${cnonce}"`);
  if (opaque) parts.push(`opaque="${safeOpaque}"`);
  return `Digest ${parts.join(', ')}`;
}

function decodeChunkedHttpBody(buf: Buffer): Buffer | null {
  const parts: Buffer[] = [];
  let off = 0;
  while (off < buf.length) {
    const crlf = buf.indexOf('\r\n', off);
    if (crlf < 0) return null;
    const sizeLine = buf.subarray(off, crlf).toString('ascii').split(';')[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeLine)) return null;
    const chunkSize = parseInt(sizeLine, 16);
    off = crlf + 2;
    if (chunkSize === 0) {
      return Buffer.concat(parts);
    }
    if (off + chunkSize + 2 > buf.length) return null;
    parts.push(buf.subarray(off, off + chunkSize));
    off += chunkSize + 2;
  }
  return null;
}

function extractWsmanSoapError(soapXml: string): string | null {
  if (!soapXml) return null;
  if (/<(?:[a-zA-Z0-9_-]+:)?Fault\b/i.test(soapXml)) {
    const reasonMatch =
      soapXml.match(/<(?:[a-zA-Z0-9_-]+:)?Text[^>]*>([^<]+)<\/(?:[a-zA-Z0-9_-]+:)?Text>/i) ||
      soapXml.match(/<faultstring[^>]*>([^<]+)<\/faultstring>/i);
    return reasonMatch ? `WS-MAN SOAP Fault: ${reasonMatch[1].trim()}` : 'WS-MAN SOAP Fault';
  }
  const rvMatch = soapXml.match(/<(?:[a-zA-Z0-9_-]+:)?ReturnValue[^>]*>\s*(\d+)\s*<\/(?:[a-zA-Z0-9_-]+:)?ReturnValue>/i);
  if (rvMatch && rvMatch[1] !== '0') {
    return `WS-MAN operation failed (ReturnValue=${rvMatch[1]})`;
  }
  return null;
}

async function sendWsmanHttpOnPort(
  deviceId: string,
  ipAddress: string,
  port: number,
  useTls: boolean,
  username: string,
  password: string,
  soapXml: string
): Promise<{ status: number; body: string; transport: 'cira' | 'tcp' } | null> {
  const cleanHost = sanitizeAmtHost(ipAddress) || (amtMpsServer.isDeviceConnected(deviceId) ? '127.0.0.1' : null);
  if (!cleanHost) return null;
  const hostHdrHost = net.isIP(cleanHost) === 6 ? `[${cleanHost}]` : cleanHost;

  const sendOnce = async (authHeader?: string): Promise<{ status: number; headers: string; body: string; transport: 'cira' | 'tcp' } | null> => {
    const conn = await connectAmtPort(deviceId, ipAddress, port, { useTls });
    if (!conn) return null;

    const reqLines = [
      'POST /wsman HTTP/1.1',
      `Host: ${hostHdrHost}:${port}`,
      'Content-Type: application/soap+xml;charset=UTF-8',
      `Content-Length: ${Buffer.byteLength(soapXml, 'utf8')}`,
      'Connection: close'
    ];
    if (authHeader) reqLines.push(`Authorization: ${authHeader}`);
    reqLines.push('', soapXml);

    return new Promise((resolve) => {
      let settled = false;
      let totalBytes = 0;
      const chunks: Buffer[] = [];
      const finish = (val: { status: number; headers: string; body: string; transport: 'cira' | 'tcp' } | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(val);
      };

      const timer = setTimeout(() => {
        conn.close();
        finish(null);
      }, 6000);
      if (typeof timer.unref === 'function') timer.unref();

      const tryCompleteFromBuffer = (isClosed: boolean) => {
        const rawBuf = Buffer.concat(chunks);
        const hdrSepIdx = rawBuf.indexOf('\r\n\r\n');
        if (hdrSepIdx < 0) {
          if (isClosed) finish(null);
          return;
        }
        const hdrs = rawBuf.subarray(0, hdrSepIdx).toString('utf8');
        const bodyBuf = rawBuf.subarray(hdrSepIdx + 4);
        const statusMatch = hdrs.match(/HTTP\/1\.[01]\s+(\d{3})/);
        const status = statusMatch ? parseInt(statusMatch[1], 10) : 0;
        const clMatch = hdrs.match(/^content-length:\s*(\d+)/im);
        const isChunked = /^transfer-encoding:\s*[^\r\n]*chunked/im.test(hdrs);

        if (clMatch) {
          const expectedLen = parseInt(clMatch[1], 10);
          if (bodyBuf.length < expectedLen) {
            if (isClosed) finish(null);
            return;
          }
          const exactBody = bodyBuf.subarray(0, expectedLen).toString('utf8');
          conn.close();
          finish({ status, headers: hdrs, body: exactBody, transport: conn.kind });
          return;
        }

        if (isChunked) {
          const decoded = decodeChunkedHttpBody(bodyBuf);
          if (decoded !== null) {
            conn.close();
            finish({ status, headers: hdrs, body: decoded.toString('utf8'), transport: conn.kind });
            return;
          }
          if (isClosed) finish(null);
          return;
        }

        if (isClosed) {
          finish({ status, headers: hdrs, body: bodyBuf.toString('utf8'), transport: conn.kind });
        }
      };

      conn.onData((c) => {
        if (settled) return;
        totalBytes += c.length;
        if (totalBytes > MAX_WSMAN_RESPONSE_BYTES) {
          conn.close();
          finish(null);
          return;
        }
        chunks.push(c);
        tryCompleteFromBuffer(false);
      });
      conn.onClose(() => {
        if (settled) return;
        tryCompleteFromBuffer(true);
      });
      conn.write(Buffer.from(reqLines.join('\r\n'), 'utf8'));
    });
  };

  const first = await sendOnce();
  if (!first) return null;
  if (first.status !== 401) {
    return { status: first.status, body: first.body, transport: first.transport };
  }

  const wwwMatch = first.headers.match(/WWW-Authenticate:\s*(Digest[^\r\n]+)/i);
  if (!wwwMatch) {
    return { status: 401, body: first.body, transport: first.transport };
  }
  const digestHdr = buildDigestHeader(wwwMatch[1], 'POST', '/wsman', username, password);
  if (!digestHdr) return { status: 401, body: first.body, transport: first.transport };

  const second = await sendOnce(digestHdr);
  return second ? { status: second.status, body: second.body, transport: second.transport } : null;
}

async function sendWsmanHttp(
  deviceId: string,
  ipAddress: string,
  username: string,
  password: string,
  buildSoapXml: (scheme: 'http' | 'https', port: number) => string,
  preferredPort?: number
): Promise<{ status: number; body: string; transport: 'cira' | 'tcp'; port: number } | null> {
  const preferTls = process.env.VITRINE_AMT_TLS === 'true';
  const ports = preferredPort
    ? [preferredPort]
    : preferTls
      ? [16993, 16992]
      : [16992, 16993];

  for (const port of ports) {
    const useTls = port === 16993;
    const scheme = useTls ? 'https' : 'http';
    const res = await sendWsmanHttpOnPort(
      deviceId,
      ipAddress,
      port,
      useTls,
      username,
      password,
      buildSoapXml(scheme, port)
    );
    if (res) {
      return { ...res, port };
    }
  }
  return null;
}

export async function dispatchAmtPowerAction(
  deviceId: string,
  action: AmtPowerAction
): Promise<{ success: boolean; status?: number; transport?: string; detail: string }> {
  const dev = db.prepare('SELECT id, hostname, ip_address, amt_mebx_password_encrypted FROM devices WHERE id = ?').get(deviceId) as any;
  if (!dev) return { success: false, detail: 'Device not found' };

  const mebxPassword = dev.amt_mebx_password_encrypted ? decryptVaultSecret(dev.amt_mebx_password_encrypted) || '' : '';
  if (!mebxPassword) {
    return {
      success: false,
      detail: 'No Intel vPro hardware password has been provisioned for this device yet.'
    };
  }

  const rawIp = String(dev.ip_address || '').trim();
  const validHost = sanitizeAmtHost(rawIp);
  if (rawIp && !validHost && !amtMpsServer.isDeviceConnected(dev.id)) {
    return {
      success: false,
      detail: 'Invalid device IP address or hostname for Intel AMT WS-MAN.'
    };
  }
  const targetHostRaw = validHost || '127.0.0.1';
  const targetHostFormatted = xmlEscape(net.isIP(targetHostRaw) === 6 ? `[${targetHostRaw}]` : targetHostRaw);

  const powerState = POWER_STATE_MAP[action];
  const msgId = `uuid:${crypto.randomUUID()}`;
  let pinnedPort: number | undefined;

  if (action === 'boot_bios' || action === 'boot_sol') {
    const useSolXml = action === 'boot_sol' ? 'true' : 'false';
    const biosSetupXml = action === 'boot_bios' ? 'true' : 'false';
    const bootRes = await sendWsmanHttp(dev.id, validHost || '', 'admin', mebxPassword, (scheme, port) => `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <wsa:To>${scheme}://${targetHostFormatted}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">http://intel.com/wbem/wscim/1/amt-schema/1/AMT_BootSettingData</wsman:ResourceURI>
    <wsa:MessageID>${msgId}</wsa:MessageID>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Put</wsa:Action>
    <wsman:SelectorSet>
      <wsman:Selector Name="InstanceID">Intel(r) AMT:BootSettingData 0</wsman:Selector>
    </wsman:SelectorSet>
  </s:Header>
  <s:Body>
    <AMT_BootSettingData xmlns="http://intel.com/wbem/wscim/1/amt-schema/1/AMT_BootSettingData">
      <BIOSPause>${biosSetupXml}</BIOSPause>
      <BIOSSetup>${biosSetupXml}</BIOSSetup>
      <UseSOL>${useSolXml}</UseSOL>
    </AMT_BootSettingData>
  </s:Body>
</s:Envelope>`);

    const bootSoapErr = bootRes && bootRes.status >= 200 && bootRes.status < 300 ? extractWsmanSoapError(bootRes.body) : null;
    if (!bootRes || bootRes.status < 200 || bootRes.status >= 300 || bootSoapErr) {
      return {
        success: false,
        status: bootRes?.status,
        transport: bootRes?.transport,
        detail: bootSoapErr
          ? `Intel AMT rejected boot setting data (${bootSoapErr}); aborted hard reset.`
          : bootRes
            ? `Intel AMT failed configuring boot setting data (HTTP ${bootRes.status}); aborted hard reset.`
            : `Intel AMT controller unreachable when configuring ${action}; aborted hard reset.`
      };
    }
    pinnedPort = bootRes.port;

    const roleRes = await sendWsmanHttp(dev.id, validHost || '', 'admin', mebxPassword, (scheme, port) => `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:b="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_BootService">
  <s:Header>
    <wsa:To>${scheme}://${targetHostFormatted}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_BootService</wsman:ResourceURI>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:Action s:mustUnderstand="true">http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_BootService/SetBootConfigRole</wsa:Action>
    <wsman:SelectorSet>
      <wsman:Selector Name="Name">Intel(r) AMT Boot Service</wsman:Selector>
    </wsman:SelectorSet>
  </s:Header>
  <s:Body>
    <b:SetBootConfigRole_INPUT>
      <b:BootConfigSetting>
        <wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address>
        <wsa:ReferenceParameters>
          <wsman:ResourceURI>http://intel.com/wbem/wscim/1/amt-schema/1/AMT_BootSettingData</wsman:ResourceURI>
          <wsman:SelectorSet>
            <wsman:Selector Name="InstanceID">Intel(r) AMT:BootSettingData 0</wsman:Selector>
          </wsman:SelectorSet>
        </wsa:ReferenceParameters>
      </b:BootConfigSetting>
      <b:Role>1</b:Role>
    </b:SetBootConfigRole_INPUT>
  </s:Body>
</s:Envelope>`, pinnedPort);

    const roleSoapErr = roleRes && roleRes.status >= 200 && roleRes.status < 300 ? extractWsmanSoapError(roleRes.body) : null;
    if (!roleRes || roleRes.status < 200 || roleRes.status >= 300 || roleSoapErr) {
      return {
        success: false,
        status: roleRes?.status,
        transport: roleRes?.transport,
        detail: roleSoapErr
          ? `Intel AMT rejected boot config role (${roleSoapErr}); aborted hard reset.`
          : roleRes
            ? `Intel AMT failed activating boot config role (HTTP ${roleRes.status}); aborted hard reset.`
            : `Intel AMT controller unreachable when activating ${action} boot role; aborted hard reset.`
      };
    }
  }

  const res = await sendWsmanHttp(dev.id, validHost || '', 'admin', mebxPassword, (scheme, port) => `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
  <s:Header>
    <wsa:To>${scheme}://${targetHostFormatted}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService</wsman:ResourceURI>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:Action s:mustUnderstand="true">http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService/RequestPowerStateChange</wsa:Action>
    <wsman:SelectorSet>
      <wsman:Selector Name="Name">Intel(r) AMT Power Management Service</wsman:Selector>
    </wsman:SelectorSet>
  </s:Header>
  <s:Body>
    <p:RequestPowerStateChange_INPUT>
      <p:PowerState>${powerState}</p:PowerState>
      <p:ManagedElement>
        <wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address>
        <wsa:ReferenceParameters>
          <wsman:ResourceURI>http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ComputerSystem</wsman:ResourceURI>
          <wsman:SelectorSet>
            <wsman:Selector Name="Name">ManagedSystem</wsman:Selector>
          </wsman:SelectorSet>
        </wsa:ReferenceParameters>
      </p:ManagedElement>
    </p:RequestPowerStateChange_INPUT>
  </s:Body>
</s:Envelope>`, pinnedPort);

  if (!res) {
    return {
      success: false,
      detail: `Intel AMT controller unreachable on CIRA MPS or ${validHost || 'LAN'}:16992/16993`
    };
  }
  const soapErr = res.status >= 200 && res.status < 300 ? extractWsmanSoapError(res.body) : null;
  const ok = res.status >= 200 && res.status < 300 && !soapErr;
  return {
    success: ok,
    status: res.status,
    transport: res.transport,
    detail: ok
      ? `WS-MAN RequestPowerStateChange (${action}, PowerState=${powerState}) succeeded via ${res.transport.toUpperCase()}`
      : soapErr
        ? `Intel AMT rejected RequestPowerStateChange (${soapErr})`
        : `Intel AMT returned HTTP ${res.status} (verify MEBx password and AMT provisioning)`
  };
}
