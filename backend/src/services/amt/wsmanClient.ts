import crypto from 'crypto';
import { db } from '../../db/index.js';
import { decryptVaultSecret } from '../vault/index.js';
import { connectAmtPort } from './mpsServer.js';

export type AmtPowerAction = 'power_on' | 'hard_off' | 'graceful_off' | 'hard_reset' | 'power_cycle' | 'boot_bios' | 'boot_sol';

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

function buildDigestHeader(
  challengeHdr: string,
  method: string,
  uri: string,
  username: string,
  password: string
): string | null {
  const getParam = (k: string): string => {
    const m = challengeHdr.match(new RegExp(`${k}="([^"]+)"`, 'i')) || challengeHdr.match(new RegExp(`${k}=([^,\\s]+)`, 'i'));
    return m ? m[1] : '';
  };
  const realm = getParam('realm');
  const nonce = getParam('nonce');
  const qop = getParam('qop').split(',')[0].trim();
  const opaque = getParam('opaque');
  if (!realm || !nonce) return null;

  const nc = '00000001';
  const cnonce = crypto.randomBytes(8).toString('hex');
  const ha1 = md5Hex(`${username}:${realm}:${password}`);
  const ha2 = md5Hex(`${method}:${uri}`);
  const response = qop
    ? md5Hex(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    : md5Hex(`${ha1}:${nonce}:${ha2}`);

  const parts = [
    `username="${username}"`,
    `realm="${realm}"`,
    `nonce="${nonce}"`,
    `uri="${uri}"`,
    `response="${response}"`
  ];
  if (qop) parts.push(`qop=${qop}`, `nc=${nc}`, `cnonce="${cnonce}"`);
  if (opaque) parts.push(`opaque="${opaque}"`);
  return `Digest ${parts.join(', ')}`;
}

async function sendWsmanHttp(
  deviceId: string,
  ipAddress: string,
  username: string,
  password: string,
  soapXml: string
): Promise<{ status: number; body: string; transport: 'cira' | 'tcp' } | null> {
  const sendOnce = async (authHeader?: string): Promise<{ status: number; headers: string; body: string; transport: 'cira' | 'tcp' } | null> => {
    const conn = await connectAmtPort(deviceId, ipAddress, 16992);
    if (!conn) return null;

    const reqLines = [
      'POST /wsman HTTP/1.1',
      `Host: ${ipAddress || '127.0.0.1'}:16992`,
      'Content-Type: application/soap+xml;charset=UTF-8',
      `Content-Length: ${Buffer.byteLength(soapXml, 'utf8')}`,
      'Connection: close'
    ];
    if (authHeader) reqLines.push(`Authorization: ${authHeader}`);
    reqLines.push('', soapXml);

    return new Promise((resolve) => {
      const chunks: Buffer[] = [];
      const timer = setTimeout(() => {
        conn.close();
        resolve(null);
      }, 6000);

      conn.onData((c) => chunks.push(c));
      conn.onClose(() => {
        clearTimeout(timer);
        const raw = Buffer.concat(chunks).toString('utf8');
        const idx = raw.indexOf('\r\n\r\n');
        const hdrs = idx >= 0 ? raw.slice(0, idx) : raw;
        const body = idx >= 0 ? raw.slice(idx + 4) : '';
        const statusMatch = hdrs.match(/HTTP\/1\.[01]\s+(\d{3})/);
        resolve({
          status: statusMatch ? parseInt(statusMatch[1], 10) : 0,
          headers: hdrs,
          body,
          transport: conn.kind
        });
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

  const powerState = POWER_STATE_MAP[action];
  const msgId = `uuid:${crypto.randomUUID()}`;

  if (action === 'boot_bios' || action === 'boot_sol') {
    const useSolXml = action === 'boot_sol' ? 'true' : 'false';
    const biosSetupXml = action === 'boot_bios' ? 'true' : 'false';
    const targetHost = dev.ip_address || '127.0.0.1';
    const bootSoap = `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <wsa:To>http://${targetHost}:16992/wsman</wsa:To>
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
</s:Envelope>`;
    await sendWsmanHttp(dev.id, dev.ip_address || '', 'admin', mebxPassword, bootSoap);

    const roleSoap = `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:b="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_BootService">
  <s:Header>
    <wsa:To>http://${targetHost}:16992/wsman</wsa:To>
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
</s:Envelope>`;
    await sendWsmanHttp(dev.id, dev.ip_address || '', 'admin', mebxPassword, roleSoap);
  }

  const soap = `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
  <s:Header>
    <wsa:To>http://${dev.ip_address || '127.0.0.1'}:16992/wsman</wsa:To>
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
</s:Envelope>`;

  const res = await sendWsmanHttp(dev.id, dev.ip_address || '', 'admin', mebxPassword, soap);
  if (!res) {
    return {
      success: false,
      detail: `Intel AMT controller unreachable on CIRA MPS or ${dev.ip_address || 'LAN'}:16992`
    };
  }
  const ok = res.status >= 200 && res.status < 300;
  return {
    success: ok,
    status: res.status,
    transport: res.transport,
    detail: ok
      ? `WS-MAN RequestPowerStateChange (${action}, PowerState=${powerState}) succeeded via ${res.transport.toUpperCase()}`
      : `Intel AMT returned HTTP ${res.status} (verify MEBx password and AMT provisioning)`
  };
}
