import dgram from 'dgram';
import net from 'net';
import os from 'os';
import crypto from 'crypto';
import { db } from '../../db/index.js';
import { executeOnDevice } from '../meshcentral/index.js';
import { quotePowerShellLiteral } from '../agent/installerGenerator.js';
import { agentSocketHub } from '../agent/socketHub.js';
import { resolveActiveRelayForScope } from '../relays/index.js';
import {
  decryptVaultSecret,
  encryptVaultSecret,
  isBlockedOutboundIp,
  isMaskedSecret,
  safeOutboundFetch,
  validateOutboundHostSafety
} from '../vault/index.js';

export function formatUrlHost(host: string): string {
  const clean = String(host || '').trim().replace(/^\[|\]$/g, '');
  return net.isIPv6(clean) ? `[${clean}]` : clean;
}

export function parseIpv4CidrHosts(
  cidr: string,
  opts: { maxHosts?: number; minPrefix?: number; defaultPrefix?: number } = {}
): string[] {
  const maxHosts = opts.maxHosts ?? 254;
  const minPrefix = opts.minPrefix ?? 24;
  const defaultPrefix = opts.defaultPrefix ?? 24;
  const [ipPart, maskStr] = String(cidr || '').trim().split('/');
  if (!net.isIPv4(ipPart)) return [];
  const rawMask = maskStr !== undefined && maskStr !== '' ? Number(maskStr) : defaultPrefix;
  if (!Number.isInteger(rawMask) || rawMask < minPrefix || rawMask > 32) return [];
  const octets = ipPart.split('.').map(Number);
  const ipNum = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const hostBits = 32 - rawMask;
  const totalAddrs = 1 << hostBits;
  const netBase = hostBits === 0 ? ipNum : (ipNum & (~((1 << hostBits) - 1) >>> 0)) >>> 0;
  const ips: string[] = [];
  for (let i = 0; i < totalAddrs && ips.length < maxHosts; i++) {
    if (totalAddrs > 2 && (i === 0 || i === totalAddrs - 1)) continue;
    const n = (netBase + i) >>> 0;
    const ip = `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
    if (!isBlockedOutboundIp(ip, { allowLoopback: false, allowPrivateLan: true })) {
      ips.push(ip);
    }
  }
  return ips;
}

export async function executeRelayScriptNoQueue(
  relayDeviceId: string,
  commands: { windowsPs: string; posixSh: string },
  timeoutMs = 20000,
  env?: Record<string, string>
): Promise<{
  ok: boolean;
  output: string;
  exitCode: number | null;
  transport: string;
  relayHostname: string;
}> {
  const dev = db.prepare('SELECT id, hostname, os_type, status FROM devices WHERE id = ?').get(relayDeviceId) as any;
  if (!dev) {
    return { ok: false, output: 'Relay device not found.', exitCode: -1, transport: 'none', relayHostname: relayDeviceId };
  }
  const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
  const script = isWin ? commands.windowsPs : commands.posixSh;
  const res = await executeOnDevice(relayDeviceId, script, { runAs: 'system', timeoutMs, noQueue: true, env });
  return {
    ok: Boolean(res.live && (res.exitCode === 0 || res.exitCode === undefined)),
    output: String(res.output || ''),
    exitCode: typeof res.exitCode === 'number' ? res.exitCode : null,
    transport: agentSocketHub.isConnected(relayDeviceId) ? 'wss' : 'meshcentral',
    relayHostname: dev.hostname || relayDeviceId
  };
}

// ============================================================================
// Pure-TypeScript BER / ASN.1 SNMPv1 / SNMPv2c / SNMPv3 UDP Client
// ============================================================================

function encodeBerLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeBerTlv(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeBerLength(value.length), value]);
}

function encodeBerInt(val: number | bigint): Buffer {
  const n = typeof val === 'bigint' ? val : BigInt(Math.trunc(val));
  if (n === 0n) return encodeBerTlv(0x02, Buffer.from([0x00]));
  const bytes: number[] = [];
  let temp = n;
  while (temp !== 0n && temp !== -1n) {
    bytes.unshift(Number(temp & 0xffn));
    temp >>= 8n;
  }
  if (bytes.length === 0) {
    bytes.push(n < 0n ? 0xff : 0x00);
  } else if (n > 0n && (bytes[0] & 0x80) !== 0) {
    bytes.unshift(0x00);
  } else if (n < 0n && (bytes[0] & 0x80) === 0) {
    bytes.unshift(0xff);
  }
  return encodeBerTlv(0x02, Buffer.from(bytes));
}

function encodeBerOctetString(val: string | Buffer): Buffer {
  const buf = Buffer.isBuffer(val) ? val : Buffer.from(val, 'utf8');
  return encodeBerTlv(0x04, buf);
}

function encodeBerNull(): Buffer {
  return Buffer.from([0x05, 0x00]);
}

function encodeBase128Vlq(subVal: bigint): number[] {
  if (subVal < 128n) {
    return [Number(subVal)];
  }
  const stack: number[] = [Number(subVal & 0x7fn)];
  let cur = subVal >> 7n;
  while (cur > 0n) {
    stack.unshift(Number(cur & 0x7fn) | 0x80);
    cur >>= 7n;
  }
  return stack;
}

export function encodeBerOid(oid: string): Buffer {
  const rawParts = oid
    .trim()
    .replace(/^\./, '')
    .split('.');
  if (rawParts.length < 2 || rawParts.some((p) => !/^\d+$/.test(p))) {
    throw new Error(`Invalid SNMP OID: ${oid}`);
  }
  const parts = rawParts.map((p) => BigInt(p));
  if (parts[0] > 2n || (parts[0] < 2n && parts[1] >= 40n)) {
    throw new Error(`Invalid SNMP OID root arc: ${oid}`);
  }
  const firstSub = parts[0] * 40n + parts[1];
  const out: number[] = [...encodeBase128Vlq(firstSub)];
  for (let i = 2; i < parts.length; i++) {
    out.push(...encodeBase128Vlq(parts[i]));
  }
  return encodeBerTlv(0x06, Buffer.from(out));
}

interface BerElement {
  tag: number;
  value: Buffer;
  valueOffset: number;
  nextOffset: number;
}

function readBerElement(buf: Buffer, offset = 0): BerElement {
  if (offset < 0 || offset >= buf.length) throw new Error('Unexpected EOF reading BER tag');
  const tag = buf[offset++];
  if (offset >= buf.length) throw new Error('Unexpected EOF reading BER length');
  let len = buf[offset++];
  if ((len & 0x80) !== 0) {
    const numOctets = len & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + numOctets > buf.length) {
      throw new Error('Invalid BER multi-byte length');
    }
    len = 0;
    for (let i = 0; i < numOctets; i++) {
      len = len * 256 + buf[offset++];
    }
  }
  if (len < 0 || len > buf.length - offset) throw new Error('Truncated BER value');
  const valueOffset = offset;
  const value = buf.subarray(offset, offset + len);
  return { tag, value, valueOffset, nextOffset: offset + len };
}

function decodeBerChildren(buf: Buffer, baseOffset = 0): BerElement[] {
  const items: BerElement[] = [];
  let off = 0;
  while (off < buf.length) {
    const el = readBerElement(buf, off);
    if (el.nextOffset <= off) throw new Error('BER element did not advance offset');
    items.push({
      tag: el.tag,
      value: el.value,
      valueOffset: baseOffset + el.valueOffset,
      nextOffset: el.nextOffset
    });
    off = el.nextOffset;
  }
  return items;
}

function decodeBerInt(buf: Buffer): number {
  if (buf.length === 0) return 0;
  let val = (buf[0] & 0x80) !== 0 ? -1n : 0n;
  for (let i = 0; i < buf.length; i++) {
    val = (val << 8n) | BigInt(buf[i]);
  }
  return Number(val);
}

function decodeBerUint(buf: Buffer): number {
  if (buf.length === 0) return 0;
  let val = 0n;
  for (let i = 0; i < buf.length; i++) {
    val = (val << 8n) | BigInt(buf[i]);
  }
  return Number(val);
}

export function decodeBerOid(buf: Buffer): string {
  if (buf.length === 0) return '';
  let idx = 0;
  let firstSub = 0n;
  while (idx < buf.length) {
    const b = buf[idx++];
    firstSub = (firstSub << 7n) | BigInt(b & 0x7f);
    if ((b & 0x80) === 0) break;
  }

  const parts: string[] = [];
  if (firstSub < 40n) {
    parts.push('0', firstSub.toString());
  } else if (firstSub < 80n) {
    parts.push('1', (firstSub - 40n).toString());
  } else {
    parts.push('2', (firstSub - 80n).toString());
  }

  let cur = 0n;
  for (let i = idx; i < buf.length; i++) {
    cur = (cur << 7n) | BigInt(buf[i] & 0x7f);
    if ((buf[i] & 0x80) === 0) {
      parts.push(cur.toString());
      cur = 0n;
    }
  }
  return parts.join('.');
}

function decodeSnmpValue(el: BerElement): string | number | null {
  switch (el.tag) {
    case 0x02: // INTEGER
      return decodeBerInt(el.value);
    case 0x41: // Counter32
    case 0x42: // Gauge32
    case 0x43: // TimeTicks (1/100th sec)
    case 0x46: // Counter64
      return decodeBerUint(el.value);
    case 0x04: { // OCTET STRING
      const str = el.value.toString('utf8');
      // If printable ASCII/UTF-8 return text, otherwise hex
      if (/^[\x09\x0a\x0d\x20-\x7e]*$/.test(str)) {
        return str.trim();
      }
      return el.value.toString('hex');
    }
    case 0x06: // OID
      return decodeBerOid(el.value);
    case 0x40: // IpAddress
      return Array.from(el.value).join('.');
    case 0x05: // NULL
    case 0x80: // noSuchObject
    case 0x81: // noSuchInstance
    case 0x82: // endOfMibView
      return null;
    default:
      return el.value.toString('utf8');
  }
}

export function buildSnmpV2cGetPacket(community: string, oids: string[], requestId?: number, version: 0 | 1 = 1): Buffer {
  const reqId = requestId ?? crypto.randomInt(10000, 0x7fffffff);
  const varbinds = oids.map((oid) => encodeBerTlv(0x30, Buffer.concat([encodeBerOid(oid), encodeBerNull()])));
  const varbindList = encodeBerTlv(0x30, Buffer.concat(varbinds));
  const pdu = encodeBerTlv(
    0xa0, // GetRequest-PDU
    Buffer.concat([encodeBerInt(reqId), encodeBerInt(0), encodeBerInt(0), varbindList])
  );
  return encodeBerTlv(0x30, Buffer.concat([encodeBerInt(version), encodeBerOctetString(community), pdu]));
}

export function buildSnmpGetNextPacket(community: string, oid: string, requestId?: number, version: 0 | 1 = 1): Buffer {
  const reqId = requestId ?? crypto.randomInt(10000, 0x7fffffff);
  const varbindList = encodeBerTlv(0x30, encodeBerTlv(0x30, Buffer.concat([encodeBerOid(oid), encodeBerNull()])));
  const pdu = encodeBerTlv(
    0xa1, // GetNextRequest-PDU
    Buffer.concat([encodeBerInt(reqId), encodeBerInt(0), encodeBerInt(0), varbindList])
  );
  return encodeBerTlv(0x30, Buffer.concat([encodeBerInt(version), encodeBerOctetString(community), pdu]));
}

export async function snmpWalk(
  options: SnmpQueryOptions,
  baseOid: string,
  maxEntries = 128
): Promise<Array<{ oid: string; value: string | number | null }>> {
  const cleanBase = baseOid.replace(/^\./, '');
  const port = options.port || 161;
  const timeoutMs = options.timeoutMs || 2000;
  const results: Array<{ oid: string; value: string | number | null }> = [];
  let cursor = cleanBase;
  const visited = new Set<string>();

  if (options.version === '3') {
    let discoveryState: SnmpV3DiscoveryState | undefined;
    try {
      discoveryState = await discoverSnmpV3Engine(options);
    } catch {
      return results;
    }
    for (let i = 0; i < maxEntries; i++) {
      let resp: Record<string, string | number | null> = {};
      try {
        resp = await sendSnmpV3Request(options, 0xa1, [cursor], discoveryState);
      } catch {
        break;
      }
      const nextOids = Object.keys(resp);
      if (nextOids.length === 0) break;
      const nextOid = nextOids[0].replace(/^\./, '');
      const val = resp[nextOids[0]];
      if (nextOid !== cleanBase && !nextOid.startsWith(`${cleanBase}.`)) break;
      if (visited.has(nextOid) || val === null) break;
      visited.add(nextOid);
      results.push({ oid: nextOid, value: val });
      cursor = nextOid;
    }
    return results;
  }

  const ver: 0 | 1 = options.version === '1' ? 0 : 1;
  const community = options.community || 'public';

  for (let i = 0; i < maxEntries; i++) {
    const reqId = crypto.randomInt(10000, 0x7fffffff);
    const pkt = buildSnmpGetNextPacket(community, cursor, reqId, ver);
    let resp: Record<string, string | number | null> = {};
    try {
      const raw = await sendUdpDatagram(options.host, port, pkt, timeoutMs);
      resp = parseSnmpGetResponse(raw, { expectedRequestId: reqId });
    } catch {
      break;
    }
    const nextOids = Object.keys(resp);
    if (nextOids.length === 0) break;
    const nextOid = nextOids[0].replace(/^\./, '');
    const val = resp[nextOids[0]];
    if (nextOid !== cleanBase && !nextOid.startsWith(`${cleanBase}.`)) break;
    if (visited.has(nextOid) || val === null) break;
    visited.add(nextOid);
    results.push({ oid: nextOid, value: val });
    cursor = nextOid;
  }

  return results;
}

export interface SnmpV3DecryptContext {
  privProtocol?: 'none' | 'DES' | 'AES' | 'AES-128';
  privKey?: string;
  authAlgo?: 'md5' | 'sha' | 'sha256';
  authKey?: string;
  expectedMsgId?: number;
  expectedRequestId?: number;
}

export function parseSnmpGetResponse(packet: Buffer, v3Ctx?: SnmpV3DecryptContext): Record<string, string | number | null> {
  const root = readBerElement(packet, 0);
  if (root.tag !== 0x30) throw new Error('Invalid SNMP outer SEQUENCE');
  const top = decodeBerChildren(root.value, root.valueOffset);
  if (top.length < 3) throw new Error('Malformed SNMP message structure');
  const version = decodeBerInt(top[0].value);

  let pduEl: BerElement | undefined;
  if (version === 0 || version === 1) {
    pduEl = top[2];
  } else if (version === 3 && top.length >= 4) {
    const globalParts = decodeBerChildren(top[1].value, top[1].valueOffset);
    if (globalParts.length < 3) throw new Error('Malformed SNMPv3 global data');
    const respMsgId = decodeBerInt(globalParts[0].value);
    if (v3Ctx?.expectedMsgId !== undefined && respMsgId !== v3Ctx.expectedMsgId) {
      throw new Error(`SNMPv3 msgID mismatch (expected ${v3Ctx.expectedMsgId}, got ${respMsgId})`);
    }
    const respMsgFlags = globalParts[2].value[0] ?? 0;
    if (v3Ctx?.authKey && (respMsgFlags & 0x01) === 0) {
      throw new Error('SNMPv3 response missing required authFlag in msgFlags');
    }
    if (v3Ctx?.privKey && v3Ctx.privProtocol && v3Ctx.privProtocol !== 'none') {
      if ((respMsgFlags & 0x02) === 0) {
        throw new Error('SNMPv3 response missing required privFlag in msgFlags');
      }
      if (top[3].tag !== 0x04) {
        throw new Error('SNMPv3 response scopedPDU is not encrypted despite authPriv configuration');
      }
    }

    const usmInner = readBerElement(top[2].value, 0);
    if (usmInner.tag !== 0x30) throw new Error('Malformed SNMPv3 USM security parameters');
    const usmParts = decodeBerChildren(usmInner.value, top[2].valueOffset + usmInner.valueOffset);
    if (usmParts.length < 6) throw new Error('Incomplete SNMPv3 USM security parameters');

    const engId = usmParts[0].value || Buffer.alloc(0);
    const engBoots = decodeBerInt(usmParts[1].value || Buffer.alloc(0));
    const engTime = decodeBerInt(usmParts[2].value || Buffer.alloc(0));
    const rxMacEl = usmParts[4];
    const privParams = usmParts[5].value || Buffer.alloc(0);

    if (v3Ctx?.authKey) {
      const algo = v3Ctx.authAlgo || 'sha';
      const macLen = algo === 'sha256' ? 24 : 12;
      if (rxMacEl.value.length !== macLen) {
        throw new Error(`SNMPv3 authentication parameter length mismatch (expected ${macLen}, got ${rxMacEl.value.length})`);
      }
      const zeroedPacket = Buffer.from(packet);
      zeroedPacket.fill(0, rxMacEl.valueOffset, rxMacEl.valueOffset + rxMacEl.value.length);
      const kul = localizeSnmpV3AuthKey(v3Ctx.authKey, engId, algo);
      const hmacAlgo = algo === 'md5' ? 'md5' : algo === 'sha256' ? 'sha256' : 'sha1';
      const expectedMac = crypto.createHmac(hmacAlgo, kul).update(zeroedPacket).digest().subarray(0, macLen);
      if (!crypto.timingSafeEqual(rxMacEl.value, expectedMac)) {
        throw new Error('SNMPv3 USM authentication MAC verification failed');
      }
    }

    if (top[3].tag === 0x30) {
      const scoped = decodeBerChildren(top[3].value, top[3].valueOffset);
      pduEl = scoped[2];
    } else if (top[3].tag === 0x04) {
      if (!v3Ctx?.privKey || !v3Ctx.privProtocol || v3Ctx.privProtocol === 'none') {
        throw new Error('SNMPv3 response is encrypted but no privacy key/protocol was configured');
      }
      const kulPriv = localizeSnmpV3AuthKey(v3Ctx.privKey, engId, v3Ctx.authAlgo || 'sha');
      let plainScoped: Buffer;
      if (v3Ctx.privProtocol === 'DES') {
        if (privParams.length < 8) {
          throw new Error('SNMPv3 DES privacy parameters too short');
        }
        const iv = Buffer.allocUnsafe(8);
        for (let i = 0; i < 8; i++) iv[i] = kulPriv[8 + i] ^ privParams[i];
        try {
          const decipher = crypto.createDecipheriv('des-cbc', kulPriv.subarray(0, 8), iv);
          decipher.setAutoPadding(false);
          plainScoped = Buffer.concat([decipher.update(top[3].value), decipher.final()]);
        } catch (err: any) {
          throw new Error(`SNMPv3 DES decryption failed: ${err?.message || 'OpenSSL DES unavailable; configure AES-128'}`);
        }
      } else {
        if (privParams.length < 8) {
          throw new Error('SNMPv3 AES privacy parameters too short');
        }
        const iv = Buffer.allocUnsafe(16);
        iv.writeUInt32BE(engBoots >>> 0, 0);
        iv.writeUInt32BE(engTime >>> 0, 4);
        privParams.subarray(0, 8).copy(iv, 8);
        const decipher = crypto.createDecipheriv('aes-128-cfb', kulPriv.subarray(0, 16), iv);
        plainScoped = Buffer.concat([decipher.update(top[3].value), decipher.final()]);
      }
      const scopedEl = readBerElement(plainScoped, 0);
      if (scopedEl.tag !== 0x30) {
        throw new Error('SNMPv3 decrypted scopedPDU is not a valid BER SEQUENCE');
      }
      const scoped = decodeBerChildren(scopedEl.value, scopedEl.valueOffset);
      pduEl = scoped[2];
    }
  }

  if (!pduEl || (pduEl.tag !== 0xa2 && pduEl.tag !== 0xa8)) {
    throw new Error('Missing or unexpected SNMP response PDU');
  }

  const pduItems = decodeBerChildren(pduEl.value, pduEl.valueOffset);
  if (pduItems.length < 4) throw new Error('Malformed SNMP PDU items');
  const respReqId = decodeBerInt(pduItems[0].value);
  if (v3Ctx?.expectedRequestId !== undefined && respReqId !== v3Ctx.expectedRequestId) {
    throw new Error(`SNMP response request-id mismatch (expected ${v3Ctx.expectedRequestId}, got ${respReqId})`);
  }
  const errorStatus = decodeBerInt(pduItems[1].value);
  if (errorStatus !== 0) {
    const errorIndex = decodeBerInt(pduItems[2].value);
    throw new Error(`SNMP PDU returned error-status=${errorStatus} (error-index=${errorIndex})`);
  }
  const varbindList = decodeBerChildren(pduItems[3].value, pduItems[3].valueOffset);
  const results: Record<string, string | number | null> = {};
  for (const vb of varbindList) {
    if (vb.tag !== 0x30) continue;
    const pair = decodeBerChildren(vb.value, vb.valueOffset);
    if (pair.length >= 2 && pair[0].tag === 0x06) {
      const oid = decodeBerOid(pair[0].value);
      results[oid] = decodeSnmpValue(pair[1]);
    }
  }
  return results;
}

const snmpV3KeyCache = new Map<string, Buffer>();

// RFC 3414 Password-to-Key localization for SNMPv3 USM (cached per engineId/password/algo)
function localizeSnmpV3AuthKey(password: string, engineId: Buffer, algo: 'md5' | 'sha' | 'sha256'): Buffer {
  const pwBuf = Buffer.from(password, 'utf8');
  if (pwBuf.length === 0) throw new Error('SNMPv3 auth passphrase required');
  const pwDigest = crypto.createHash('sha256').update(pwBuf).digest('hex');
  const cacheKey = `${algo}:${engineId.toString('hex')}:${pwDigest}`;
  const cached = snmpV3KeyCache.get(cacheKey);
  if (cached) return cached;

  const hashAlgo = algo === 'md5' ? 'md5' : algo === 'sha256' ? 'sha256' : 'sha1';
  const h1 = crypto.createHash(hashAlgo);
  let count = 0;
  const target = 1048576; // 1 MiB per RFC 3414 A.2
  while (count < target) {
    const chunk = Buffer.allocUnsafe(64);
    for (let i = 0; i < 64; i++) {
      chunk[i] = pwBuf[(count + i) % pwBuf.length];
    }
    h1.update(chunk);
    count += 64;
  }
  const ku = h1.digest();
  const localized = crypto.createHash(hashAlgo).update(Buffer.concat([ku, engineId, ku])).digest();
  if (snmpV3KeyCache.size >= 512) {
    const firstKey = snmpV3KeyCache.keys().next().value;
    if (firstKey !== undefined) snmpV3KeyCache.delete(firstKey);
  }
  snmpV3KeyCache.set(cacheKey, localized);
  return localized;
}

function normalizeUdpIp(addr: string): string {
  const s = String(addr || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  return s.startsWith('::ffff:') && net.isIPv4(s.slice(7)) ? s.slice(7) : s;
}

async function sendUdpDatagram(host: string, port: number, payload: Buffer, timeoutMs = 2500): Promise<Buffer> {
  const safety = await validateOutboundHostSafety(String(host || '').trim(), {
    allowLoopback: false,
    allowPrivateLan: true
  });
  if (!safety.safe || !safety.resolvedAddresses || safety.resolvedAddresses.length === 0) {
    throw new Error(safety.reason || `SNMP target '${host}' blocked by outbound SSRF policy`);
  }
  const targetIp = safety.resolvedAddresses[0];
  const expectedIp = normalizeUdpIp(targetIp);

  return new Promise((resolve, reject) => {
    const socketType = net.isIPv6(targetIp) ? 'udp6' : 'udp4';
    const sock = dgram.createSocket(socketType);
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          sock.close();
        } catch {}
        reject(new Error(`SNMP UDP timeout after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    sock.once('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        try {
          sock.close();
        } catch {}
        reject(err);
      }
    });

    sock.on('message', (msg, rinfo) => {
      if (settled) return;
      if (normalizeUdpIp(rinfo.address) !== expectedIp) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {}
      resolve(msg);
    });

    sock.send(payload, port, targetIp, (err) => {
      if (err && !settled) {
        settled = true;
        clearTimeout(timer);
        try {
          sock.close();
        } catch {}
        reject(err);
      }
    });
  });
}

export interface SnmpQueryOptions {
  host: string;
  port?: number;
  version?: '1' | '2c' | '3';
  community?: string;
  v3Username?: string;
  v3AuthProtocol?: 'none' | 'MD5' | 'SHA' | 'SHA-256';
  v3AuthKey?: string;
  v3PrivProtocol?: 'none' | 'DES' | 'AES' | 'AES-128';
  v3PrivKey?: string;
  timeoutMs?: number;
}

interface SnmpV3DiscoveryState {
  engineId: Buffer;
  engineBoots: number;
  engineTime: number;
  nextMsgId: number;
}

async function discoverSnmpV3Engine(options: SnmpQueryOptions): Promise<SnmpV3DiscoveryState> {
  const port = options.port || 161;
  const timeoutMs = options.timeoutMs || 2500;
  const msgId1 = crypto.randomInt(1000, 0x3fffffff);
  const emptyUsm = encodeBerTlv(
    0x30,
    Buffer.concat([
      encodeBerOctetString(Buffer.alloc(0)),
      encodeBerInt(0),
      encodeBerInt(0),
      encodeBerOctetString(''),
      encodeBerOctetString(Buffer.alloc(0)),
      encodeBerOctetString(Buffer.alloc(0))
    ])
  );
  const discoveryGlobal = encodeBerTlv(
    0x30,
    Buffer.concat([
      encodeBerInt(msgId1),
      encodeBerInt(65507),
      encodeBerOctetString(Buffer.from([0x04])),
      encodeBerInt(3)
    ])
  );
  const emptyScoped = encodeBerTlv(
    0x30,
    Buffer.concat([
      encodeBerOctetString(Buffer.alloc(0)),
      encodeBerOctetString(Buffer.alloc(0)),
      encodeBerTlv(0xa0, Buffer.concat([encodeBerInt(msgId1), encodeBerInt(0), encodeBerInt(0), encodeBerTlv(0x30, Buffer.alloc(0))]))
    ])
  );
  const discoveryPkt = encodeBerTlv(
    0x30,
    Buffer.concat([encodeBerInt(3), discoveryGlobal, encodeBerOctetString(emptyUsm), emptyScoped])
  );

  const discResp = await sendUdpDatagram(options.host, port, discoveryPkt, timeoutMs);
  const outerEl = readBerElement(discResp, 0);
  if (outerEl.tag !== 0x30) {
    throw new Error('Malformed SNMPv3 discovery packet outer envelope');
  }
  const discRoot = decodeBerChildren(outerEl.value, outerEl.valueOffset);
  if (discRoot.length < 3) {
    throw new Error('Malformed SNMPv3 discovery response: missing USM security parameters');
  }
  const usmInner = readBerElement(discRoot[2].value, 0);
  if (usmInner.tag !== 0x30) {
    throw new Error('Malformed SNMPv3 USM security parameter sequence');
  }
  const usmReport = decodeBerChildren(usmInner.value);
  if (usmReport.length < 3) {
    throw new Error('Malformed SNMPv3 USM discovery report: missing engineId/boots/time');
  }
  return {
    engineId: usmReport[0].value || Buffer.alloc(0),
    engineBoots: decodeBerInt(usmReport[1].value || Buffer.alloc(0)),
    engineTime: decodeBerInt(usmReport[2].value || Buffer.alloc(0)),
    nextMsgId: msgId1 + 1
  };
}

async function sendSnmpV3Request(
  options: SnmpQueryOptions,
  pduTag: number,
  oids: string[],
  discoveryState?: SnmpV3DiscoveryState
): Promise<Record<string, string | number | null>> {
  const port = options.port || 161;
  const timeoutMs = options.timeoutMs || 2500;
  const disc = discoveryState ?? (await discoverSnmpV3Engine(options));
  const { engineId, engineBoots, engineTime } = disc;
  const msgId2 = disc.nextMsgId++;
  const username = options.v3Username || 'snmpuser';
  const hasAuth = Boolean(options.v3AuthKey && options.v3AuthProtocol && options.v3AuthProtocol !== 'none');
  const hasPriv = Boolean(hasAuth && options.v3PrivKey && options.v3PrivProtocol && options.v3PrivProtocol !== 'none');
  const flagsByte = 0x04 | (hasAuth ? 0x01 : 0x00) | (hasPriv ? 0x02 : 0x00);

  const varbinds = oids.map((oid) => encodeBerTlv(0x30, Buffer.concat([encodeBerOid(oid), encodeBerNull()])));
  const getPdu = encodeBerTlv(
    pduTag,
    Buffer.concat([encodeBerInt(msgId2), encodeBerInt(0), encodeBerInt(0), encodeBerTlv(0x30, Buffer.concat(varbinds))])
  );
  const scopedPdu = encodeBerTlv(
    0x30,
    Buffer.concat([encodeBerOctetString(engineId), encodeBerOctetString(Buffer.alloc(0)), getPdu])
  );
  const globalData = encodeBerTlv(
    0x30,
    Buffer.concat([encodeBerInt(msgId2), encodeBerInt(65507), encodeBerOctetString(Buffer.from([flagsByte])), encodeBerInt(3)])
  );

  const algo: 'md5' | 'sha' | 'sha256' =
    options.v3AuthProtocol === 'MD5' ? 'md5' : options.v3AuthProtocol === 'SHA-256' ? 'sha256' : 'sha';

  let pduSection: Buffer = scopedPdu;
  let privParams: Buffer = Buffer.alloc(0);
  if (hasPriv && options.v3PrivKey) {
    const kulPriv = localizeSnmpV3AuthKey(options.v3PrivKey, engineId, algo);
    const salt = crypto.randomBytes(8);
    privParams = salt;
    if (options.v3PrivProtocol === 'DES') {
      const iv = Buffer.allocUnsafe(8);
      for (let i = 0; i < 8; i++) iv[i] = kulPriv[8 + i] ^ salt[i];
      const cipher = crypto.createCipheriv('des-cbc', kulPriv.subarray(0, 8), iv);
      pduSection = encodeBerOctetString(Buffer.concat([cipher.update(scopedPdu), cipher.final()]));
    } else {
      const iv = Buffer.allocUnsafe(16);
      iv.writeUInt32BE(engineBoots >>> 0, 0);
      iv.writeUInt32BE(engineTime >>> 0, 4);
      salt.copy(iv, 8);
      const cipher = crypto.createCipheriv('aes-128-cfb', kulPriv.subarray(0, 16), iv);
      pduSection = encodeBerOctetString(Buffer.concat([cipher.update(scopedPdu), cipher.final()]));
    }
  }

  const macLen = options.v3AuthProtocol === 'SHA-256' ? 24 : 12;
  const zeroAuthPlaceholder = hasAuth ? Buffer.alloc(macLen, 0) : Buffer.alloc(0);
  const usmPlaceholder = encodeBerTlv(
    0x30,
    Buffer.concat([
      encodeBerOctetString(engineId),
      encodeBerInt(engineBoots),
      encodeBerInt(engineTime),
      encodeBerOctetString(username),
      encodeBerOctetString(zeroAuthPlaceholder),
      encodeBerOctetString(privParams)
    ])
  );

  let wholeMsg = encodeBerTlv(
    0x30,
    Buffer.concat([encodeBerInt(3), globalData, encodeBerOctetString(usmPlaceholder), pduSection])
  );

  if (hasAuth && options.v3AuthKey) {
    const kul = localizeSnmpV3AuthKey(options.v3AuthKey, engineId, algo);
    const hmacAlgo = algo === 'md5' ? 'md5' : algo === 'sha256' ? 'sha256' : 'sha1';
    const mac = crypto.createHmac(hmacAlgo, kul).update(wholeMsg).digest().subarray(0, macLen);
    const usmSigned = encodeBerTlv(
      0x30,
      Buffer.concat([
        encodeBerOctetString(engineId),
        encodeBerInt(engineBoots),
        encodeBerInt(engineTime),
        encodeBerOctetString(username),
        encodeBerOctetString(mac),
        encodeBerOctetString(privParams)
      ])
    );
    wholeMsg = encodeBerTlv(
      0x30,
      Buffer.concat([encodeBerInt(3), globalData, encodeBerOctetString(usmSigned), pduSection])
    );
  }

  const finalResp = await sendUdpDatagram(options.host, port, wholeMsg, timeoutMs);
  return parseSnmpGetResponse(finalResp, {
    authAlgo: algo,
    authKey: hasAuth ? options.v3AuthKey : undefined,
    privProtocol: hasPriv ? options.v3PrivProtocol : undefined,
    privKey: hasPriv ? options.v3PrivKey : undefined,
    expectedMsgId: msgId2,
    expectedRequestId: msgId2
  });
}

export async function snmpGet(options: SnmpQueryOptions, oids: string[]): Promise<Record<string, string | number | null>> {
  const port = options.port || 161;
  const timeoutMs = options.timeoutMs || 2500;
  const ver = options.version || '2c';

  if (ver === '1' || ver === '2c') {
    const reqId = crypto.randomInt(10000, 0x7fffffff);
    const pkt = buildSnmpV2cGetPacket(options.community || 'public', oids, reqId, ver === '1' ? 0 : 1);
    const resp = await sendUdpDatagram(options.host, port, pkt, timeoutMs);
    return parseSnmpGetResponse(resp, { expectedRequestId: reqId });
  }

  return sendSnmpV3Request(options, 0xa0, oids);
}

// ============================================================================
// Wake-on-LAN (IEEE 802.3 Magic Packet UDP Broadcaster + Site Probe Relay)
// ============================================================================

export function buildMagicPacket(macAddress: string): Buffer {
  const cleanHex = String(macAddress || '')
    .replace(/[^0-9a-fA-F]/g, '')
    .toUpperCase();
  if (cleanHex.length !== 12) {
    throw new Error(`Invalid 48-bit MAC address for Wake-on-LAN: "${macAddress}"`);
  }
  const macBytes = Buffer.from(cleanHex, 'hex');
  const packet = Buffer.allocUnsafe(6 + 16 * 6);
  packet.fill(0xff, 0, 6);
  for (let i = 0; i < 16; i++) {
    macBytes.copy(packet, 6 + i * 6);
  }
  return packet;
}

function computeBroadcastAddresses(targetIp?: string | null): string[] {
  const targets = new Set<string>(['255.255.255.255']);
  if (targetIp && net.isIPv4(targetIp)) {
    const octets = targetIp.split('.');
    if (octets.length === 4 && octets[0] !== '127') {
      targets.add(`${octets[0]}.${octets[1]}.${octets[2]}.255`);
    }
  }
  const nics = os.networkInterfaces();
  for (const list of Object.values(nics)) {
    for (const nic of list || []) {
      if (nic.family === 'IPv4' && !nic.internal && nic.address && nic.netmask) {
        const ipParts = nic.address.split('.').map(Number);
        const maskParts = nic.netmask.split('.').map(Number);
        const bcast = ipParts.map((b, idx) => (b | (~maskParts[idx] & 0xff)) >>> 0).join('.');
        targets.add(bcast);
      }
    }
  }
  return Array.from(targets);
}

export async function sendWakeOnLanMagicPacket(params: {
  macAddress: string;
  ipAddress?: string | null;
  tenantId?: string | null;
  deviceId?: string | null;
}): Promise<{
  sent: boolean;
  broadcastTargets: string[];
  relayedViaProbeDeviceId: string | null;
  packetHexPreview: string;
}> {
  const magicPacket = buildMagicPacket(params.macAddress);
  const broadcastTargets = computeBroadcastAddresses(params.ipAddress);

  await new Promise<void>((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    sock.once('error', (err) => {
      try {
        sock.close();
      } catch {}
      reject(err);
    });
    sock.bind(0, () => {
      try {
        sock.setBroadcast(true);
      } catch {}
      let pending = broadcastTargets.length * 2;
      if (pending === 0) {
        try {
          sock.close();
        } catch {}
        resolve();
        return;
      }
      for (const bcast of broadcastTargets) {
        for (const port of [9, 7]) {
          sock.send(magicPacket, 0, magicPacket.length, port, bcast, () => {
            pending--;
            if (pending <= 0) {
              try {
                sock.close();
              } catch {}
              resolve();
            }
          });
        }
      }
    });
  });

  // Also queue an agent-relayed WoL magic packet via an online companion-capable peer endpoint in the same tenant/subnet!
  let relayedViaProbeDeviceId: string | null = null;
  if (params.tenantId) {
    const onlinePeers = db
      .prepare(
        "SELECT id, ip_address FROM devices WHERE tenant_id = ? AND status = 'online' AND companion_installed = 1 AND agent_auth_token IS NOT NULL AND agent_auth_token != '' AND id != ? ORDER BY last_seen DESC LIMIT 10"
      )
      .all(params.tenantId, params.deviceId || '') as Array<{ id: string; ip_address?: string }>;

    const targetPrefix =
      params.ipAddress && net.isIPv4(params.ipAddress) ? params.ipAddress.split('.').slice(0, 3).join('.') : '';
    const chosenPeer =
      onlinePeers.find((p) => targetPrefix && p.ip_address?.startsWith(targetPrefix + '.')) || onlinePeers[0];

    if (chosenPeer) {
      const taskId = `task-wol-${crypto.randomUUID()}`;
      const bcastIp = targetPrefix ? `${targetPrefix}.255` : '255.255.255.255';
      const payloadStr = JSON.stringify({ mac: params.macAddress, broadcastIp: bcastIp, port: 9 });
      try {
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status)
          VALUES (?, ?, ?, 'wol_relay', ?, 'queued')
        `).run(taskId, chosenPeer.id, params.tenantId, payloadStr);
      } catch {
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status)
          VALUES (?, ?, 'wol_relay', ?, 'queued')
        `).run(taskId, chosenPeer.id, payloadStr);
      }
      agentSocketHub.dispatchTaskIfConnected(chosenPeer.id, {
        id: taskId,
        task_type: 'wol_relay',
        payload_json: payloadStr
      });
      relayedViaProbeDeviceId = chosenPeer.id;
    }
  }

  return {
    sent: true,
    broadcastTargets,
    relayedViaProbeDeviceId,
    packetHexPreview: magicPacket.subarray(0, 18).toString('hex')
  };
}

// ============================================================================
// Live TCP Port Probe & Vendor Network Appliance Polling Engine
// ============================================================================

export async function probeTcpPort(host: string, port: number, timeoutMs = 1500): Promise<{ open: boolean; latencyMs: number }> {
  const cleanHost = String(host || '').trim().replace(/^\[|\]$/g, '');
  let pinnedIp = cleanHost;
  if (net.isIP(cleanHost) !== 0) {
    if (isBlockedOutboundIp(cleanHost, { allowLoopback: false, allowPrivateLan: true })) {
      return { open: false, latencyMs: 1 };
    }
  } else {
    const safety = await validateOutboundHostSafety(cleanHost, { allowLoopback: false, allowPrivateLan: true });
    if (!safety.safe || !safety.resolvedAddresses || safety.resolvedAddresses.length === 0) {
      return { open: false, latencyMs: 1 };
    }
    pinnedIp = safety.resolvedAddresses[0];
  }
  return new Promise((resolve) => {
    const start = Date.now();
    const sock = new net.Socket();
    let done = false;
    const finish = (open: boolean) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve({ open, latencyMs: Math.max(1, Date.now() - start) });
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    sock.connect(port, pinnedIp);
  });
}

export class NetworkDiscoveryService {
  private formatApplianceRow(row: Record<string, any>): Record<string, any> {
    const clean = { ...row };
    const hasApiToken = Boolean(clean.vendor_api_token_encrypted || clean.api_token_encrypted);
    const hasSnmpCommunity = Boolean(clean.snmp_community_encrypted);
    const hasSnmpV3AuthKey = Boolean(clean.snmp_v3_auth_key_encrypted);
    const hasSnmpV3PrivKey = Boolean(clean.snmp_v3_priv_key_encrypted);
    const hasRedfishPassword = Boolean(clean.redfish_password_encrypted);
    delete clean.vendor_api_token_encrypted;
    delete clean.api_token_encrypted;
    delete clean.snmp_community_encrypted;
    delete clean.snmp_v3_auth_key_encrypted;
    delete clean.snmp_v3_priv_key_encrypted;
    delete clean.redfish_password_encrypted;
    return {
      ...clean,
      hasApiToken,
      hasSnmpCommunity,
      hasSnmpV3AuthKey,
      hasSnmpV3PrivKey,
      hasRedfishPassword
    };
  }

  public async pollAppliance(applianceId: string) {
    const row = db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(applianceId) as any;
    if (!row) {
      throw new Error('Network appliance not found.');
    }

    const host = String(row.ip_address || '').trim();
    const isIpHost = net.isIP(host) !== 0;
    const isRfc1123Host = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(host);
    if (!host || (!isIpHost && !isRfc1123Host)) {
      throw new Error('Appliance IP/hostname is invalid.');
    }

    const hostSafety = await validateOutboundHostSafety(host, {
      allowLoopback: false,
      allowPrivateLan: true
    });
    if (!hostSafety.safe) {
      throw new Error(hostSafety.reason || `Target appliance host '${host}' is blocked by outbound SSRF policy.`);
    }
    const scopeRelay = resolveActiveRelayForScope({
      tenantId: row.tenant_id,
      siteId: row.site_id,
      explicitRelayDeviceId: row.relay_device_id || row.probe_device_id
    });

    let existingMetrics: Record<string, any> = {};
    try {
      existingMetrics = row.metrics_json ? JSON.parse(row.metrics_json) : {};
    } catch {}

    let reachable = false;
    let latencyMs: number | null = null;
    let sysDescr: string | null = null;
    let sysName: string | null = null;
    let uptimeHours: number | null = row.uptime_hours != null ? Number(row.uptime_hours) : null;
    let cpuUsage: number | null = row.cpu_usage != null ? Number(row.cpu_usage) : null;
    let temperatureC: number | null = row.temperature_c != null ? Number(row.temperature_c) : null;
    let firmwareVersion: string | null = row.firmware_version || null;
    const vendorTelemetry: Record<string, any> = { ...existingMetrics };

    // 1. Live SNMPv1/v2c/v3 Poll
    const snmpVersion = (row.snmp_version || '2c') as '1' | '2c' | '3';
    const snmpPort = Number(row.snmp_port || 161);
    const community = decryptVaultSecret(row.snmp_community_encrypted) || 'public';
    const v3AuthKey = decryptVaultSecret(row.snmp_v3_auth_key_encrypted) || '';
    const v3PrivKey = decryptVaultSecret(row.snmp_v3_priv_key_encrypted) || '';

    const standardOids = [
      '1.3.6.1.2.1.1.1.0', // sysDescr.0
      '1.3.6.1.2.1.1.5.0', // sysName.0
      '1.3.6.1.2.1.1.3.0', // sysUpTime.0 (hundredths of a second)
      '1.3.6.1.2.1.25.3.3.1.2.1', // hrProcessorLoad
      '1.3.6.1.4.1.318.1.1.1.2.2.1.0', // APC Battery Capacity %
      '1.3.6.1.4.1.318.1.1.1.4.2.3.0', // APC Output Load %
      '1.3.6.1.4.1.6574.1.2.0' // Synology System Temperature C
    ];

    if (scopeRelay.online && scopeRelay.relayDeviceId) {
      try {
        const specB64 = Buffer.from(JSON.stringify({ host, port: snmpPort, version: snmpVersion, community }), 'utf8').toString('base64');
        const posixSh = `python3 - <<'PY'
import base64, ipaddress, json, socket, time, shutil, subprocess
spec = json.loads(base64.b64decode("${specB64}").decode())
h = spec["host"]
def _unwrap_ip(raw_ip):
  try:
    clean = str(raw_ip).split("%", 1)[0].strip()
    ip = ipaddress.ip_address(clean)
    return ip.ipv4_mapped or ip
  except Exception:
    return None
def _is_blocked_ip(raw_ip):
  ip = _unwrap_ip(raw_ip)
  if ip is None:
    return True
  return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or str(ip) in ("169.254.169.254", "100.100.100.200")
try:
  addrs = {str(_unwrap_ip(ai[4][0])) for ai in socket.getaddrinfo(h, None) if _unwrap_ip(ai[4][0]) is not None}
except Exception:
  addrs = set()
if not addrs or any(_is_blocked_ip(a) for a in addrs):
  print(json.dumps({"reachable": False, "latencyMs": None, "openPorts": [], "blocked": True}))
  raise SystemExit(0)
h_safe = next(iter(addrs))
ports = [443, 80, 22, 8443, 5001, 9100]
open_ports = []
lat = None
for p in ports:
  af = socket.AF_INET6 if ":" in h_safe else socket.AF_INET
  s = socket.socket(af, socket.SOCK_STREAM)
  s.settimeout(0.8)
  t0 = time.monotonic()
  try:
    if s.connect_ex((h_safe, p)) == 0:
      open_ports.append(p)
      if lat is None: lat = max(1, int((time.monotonic() - t0) * 1000))
  except Exception: pass
  finally: s.close()
sys_descr = None
sys_name = None
if shutil.which("snmpget") and spec.get("version") in ("1", "2c"):
  ver = "-v1" if spec.get("version") == "1" else "-v2c"
  target_addr = f"[{h_safe}]" if ":" in h_safe else h_safe
  try:
    out = subprocess.check_output(["snmpget", ver, "-c", spec.get("community","public"), "-Oqv", "-t", "2", "-r", "1", "--", f"{target_addr}:{spec.get('port',161)}", "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"], stderr=subprocess.DEVNULL, text=True).splitlines()
    if len(out) >= 1: sys_descr = out[0].strip().strip('"')
    if len(out) >= 2: sys_name = out[1].strip().strip('"')
  except Exception: pass
print(json.dumps({"reachable": bool(open_ports or sys_descr), "latencyMs": lat, "openPorts": open_ports, "sysDescr": sys_descr, "sysName": sys_name}))
PY`;
        const windowsPs = `
$h = ${quotePowerShellLiteral(host)}
$ips = @()
try {
  $parsed = $null
  if ([System.Net.IPAddress]::TryParse($h, [ref]$parsed)) { $ips = @($parsed) }
  else { $ips = [System.Net.Dns]::GetHostAddresses($h) }
} catch {}
$blocked = ($ips.Count -eq 0)
$unwrapped = @()
foreach ($ip in $ips) {
  $chk = if ($ip.IsIPv4MappedToIPv6) { $ip.MapToIPv4() } else { $ip }
  $unwrapped += $chk
  $s = $chk.ToString().Split('%')[0]
  if ([System.Net.IPAddress]::IsLoopback($chk) -or $s -eq '0.0.0.0' -or $s -eq '::' -or $s -eq '169.254.169.254' -or $s -eq '100.100.100.200' -or $s -match '^169\\.254\\.' -or $s -match '^fe80:') {
    $blocked = $true
  }
}
if ($blocked) {
  @{ reachable = $false; latencyMs = $null; openPorts = @(); blocked = $true } | ConvertTo-Json -Compress
  exit 0
}
$targetIp = $unwrapped[0].ToString().Split('%')[0]
$open = @()
$lat = $null
foreach ($p in @(443, 80, 22, 8443, 5001, 9100)) {
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $ar = $c.BeginConnect($targetIp, $p, $null, $null)
    if ($ar.AsyncWaitHandle.WaitOne(800, $false) -and $c.Connected) {
      $open += $p
      if ($null -eq $lat) { $lat = [Math]::Max(1, [int][Math]::Round($sw.Elapsed.TotalMilliseconds)) }
    }
  } catch {} finally { $c.Close() }
}
@{ reachable = ($open.Count -gt 0); latencyMs = $lat; openPorts = $open } | ConvertTo-Json -Compress
`;
        const relayPoll = await executeRelayScriptNoQueue(scopeRelay.relayDeviceId, { windowsPs, posixSh }, 15000);
        if (relayPoll.ok && relayPoll.output) {
          const line = relayPoll.output.trim().split(/\r?\n/).reverse().find((l) => l.startsWith('{'));
          if (line) {
            const parsed = JSON.parse(line);
            if (parsed.reachable) {
              reachable = true;
              latencyMs = typeof parsed.latencyMs === 'number' ? parsed.latencyMs : latencyMs;
              if (parsed.sysDescr) sysDescr = String(parsed.sysDescr);
              if (parsed.sysName) sysName = String(parsed.sysName);
              if (Array.isArray(parsed.openPorts)) vendorTelemetry.openTcpPorts = parsed.openPorts;
              vendorTelemetry.polledViaRelay = scopeRelay.hostname || scopeRelay.relayDeviceId;
            }
          }
        }
      } catch {}
    }

    if (!reachable && hostSafety.safe && !row.relay_device_id && !(scopeRelay.online && scopeRelay.relayDeviceId)) {
      try {
        const snmpStart = Date.now();
        const snmpRes = await snmpGet(
          {
            host,
            port: snmpPort,
            version: snmpVersion,
            community,
            v3Username: row.snmp_v3_username || undefined,
            v3AuthProtocol: row.snmp_v3_auth_proto || row.snmp_v3_auth_protocol || 'SHA',
            v3AuthKey: v3AuthKey || undefined,
            v3PrivProtocol: row.snmp_v3_priv_proto || row.snmp_v3_priv_protocol || 'AES',
            v3PrivKey: v3PrivKey || undefined,
            timeoutMs: 2200
          },
          standardOids
        );
      reachable = Object.keys(snmpRes).length > 0;
      if (reachable) {
        latencyMs = Math.max(1, Date.now() - snmpStart);
        if (typeof snmpRes['1.3.6.1.2.1.1.1.0'] === 'string' && snmpRes['1.3.6.1.2.1.1.1.0']) {
          sysDescr = snmpRes['1.3.6.1.2.1.1.1.0'];
          firmwareVersion = sysDescr.slice(0, 96);
        }
        if (typeof snmpRes['1.3.6.1.2.1.1.5.0'] === 'string' && snmpRes['1.3.6.1.2.1.1.5.0']) {
          sysName = snmpRes['1.3.6.1.2.1.1.5.0'];
        }
        if (typeof snmpRes['1.3.6.1.2.1.1.3.0'] === 'number') {
          uptimeHours = Math.max(0, Math.round(snmpRes['1.3.6.1.2.1.1.3.0'] / 360000));
        }
        if (typeof snmpRes['1.3.6.1.2.1.25.3.3.1.2.1'] === 'number') {
          cpuUsage = Math.min(100, Math.max(0, Math.round(snmpRes['1.3.6.1.2.1.25.3.3.1.2.1'])));
        }
        if (typeof snmpRes['1.3.6.1.4.1.318.1.1.1.2.2.1.0'] === 'number') {
          vendorTelemetry.upsBatteryPct = snmpRes['1.3.6.1.4.1.318.1.1.1.2.2.1.0'];
        }
        if (typeof snmpRes['1.3.6.1.4.1.318.1.1.1.4.2.3.0'] === 'number') {
          vendorTelemetry.upsLoadPct = snmpRes['1.3.6.1.4.1.318.1.1.1.4.2.3.0'];
        }
        if (typeof snmpRes['1.3.6.1.4.1.6574.1.2.0'] === 'number') {
          temperatureC = snmpRes['1.3.6.1.4.1.6574.1.2.0'];
        }
        vendorTelemetry.snmpResponded = true;
      }
      } catch (err: any) {
        vendorTelemetry.snmpResponded = false;
        vendorTelemetry.snmpLastError = err?.message || 'SNMP unreachable';
      }
    }

    // 2. Vendor-specific HTTPS REST API Pollers (Redfish iDRAC/iLO, FortiOS, Synology DSM, UniFi)
    const vendorLower = `${row.manufacturer || row.vendor || ''} ${row.vendor_model || ''} ${row.appliance_type || ''} ${row.model || ''}`.toLowerCase();
    const apiSecret = decryptVaultSecret(row.vendor_api_token_encrypted || row.api_token_encrypted) || '';
    const allowInsecureTls = Boolean(row.redfish_allow_self_signed || row.allow_self_signed);
    const urlHost = formatUrlHost(host);

    if (vendorLower.includes('idrac') || vendorLower.includes('ilo') || vendorLower.includes('redfish') || vendorLower.includes('bmc')) {
      try {
        const headers: Record<string, string> = { Accept: 'application/json' };
        if (apiSecret) {
          headers.Authorization = apiSecret.includes(':')
            ? `Basic ${Buffer.from(apiSecret, 'utf8').toString('base64')}`
            : `Bearer ${apiSecret}`;
        }
        const rf = await safeOutboundFetch(`https://${urlHost}/redfish/v1/Systems`, {
          headers,
          timeoutMs: 4000,
          allowInsecureTls,
          safety: { allowLoopback: false, allowPrivateLan: true }
        });
        if (rf.status >= 200 && rf.status < 400) {
          reachable = true;
          const body = JSON.parse(rf.body.toString('utf8'));
          const firstMember = body?.Members?.[0]?.['@odata.id'];
          if (
            firstMember &&
            typeof firstMember === 'string' &&
            !firstMember.includes('..') &&
            !firstMember.includes('@') &&
            /^\/redfish\/v1\/[a-zA-Z0-9._~/-]+$/.test(firstMember)
          ) {
            const sysDetail = await safeOutboundFetch(`https://${urlHost}${firstMember}`, {
              headers,
              timeoutMs: 4000,
              allowInsecureTls,
              safety: { allowLoopback: false, allowPrivateLan: true }
            });
            if (sysDetail.status >= 200 && sysDetail.status < 300) {
              const sd = JSON.parse(sysDetail.body.toString('utf8'));
              firmwareVersion = sd.BiosVersion || firmwareVersion;
              vendorTelemetry.redfishPowerState = sd.PowerState;
              vendorTelemetry.redfishHealth = sd.Status?.HealthRollup || sd.Status?.Health;
              vendorTelemetry.serialNumber = sd.SerialNumber;
            }
          }
        }
      } catch {}
    } else if (vendorLower.includes('forti')) {
      try {
        const headers: Record<string, string> = { Accept: 'application/json' };
        if (apiSecret) headers.Authorization = `Bearer ${apiSecret}`;
        const fg = await safeOutboundFetch(`https://${urlHost}/api/v2/monitor/system/status`, {
          headers,
          timeoutMs: 4000,
          allowInsecureTls,
          safety: { allowLoopback: false, allowPrivateLan: true }
        });
        if (fg.status >= 200 && fg.status < 300) {
          reachable = true;
          const body = JSON.parse(fg.body.toString('utf8'));
          if (body?.version) firmwareVersion = `FortiOS ${body.version}`;
          if (body?.results?.hostname) sysName = body.results.hostname;
        }
      } catch {}
    } else if (vendorLower.includes('synology')) {
      try {
        const dsm = await safeOutboundFetch(
          `https://${urlHost}:5001/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth,SYNO.Core.System`,
          {
            timeoutMs: 3500,
            allowInsecureTls,
            safety: { allowLoopback: false, allowPrivateLan: true }
          }
        );
        if (dsm.status >= 200 && dsm.status < 300) {
          reachable = true;
          vendorTelemetry.dsmApiOnline = true;
        }
      } catch {}
    } else if (vendorLower.includes('unifi') || vendorLower.includes('ubiquiti')) {
      try {
        const uf = await safeOutboundFetch(`https://${urlHost}:8443/status`, {
          timeoutMs: 3500,
          allowInsecureTls,
          safety: { allowLoopback: false, allowPrivateLan: true }
        });
        if (uf.status >= 200 && uf.status < 400) {
          reachable = true;
          const body = JSON.parse(uf.body.toString('utf8'));
          if (body?.meta?.server_version) firmwareVersion = `UniFi ${body.meta.server_version}`;
        }
      } catch {}
    }

    // 3. Fallback TCP reachability probe on common management ports (443, 80, 22, 9100, 8443)
    if (!reachable && hostSafety.safe && !row.relay_device_id && !(scopeRelay.online && scopeRelay.relayDeviceId)) {
      const commonPorts = [443, 80, 22, 8443, 5001, 9100];
      const probes = await Promise.all(commonPorts.map((p) => probeTcpPort(host, p, 1200)));
      const openIdx = probes.findIndex((p) => p.open);
      if (openIdx !== -1) {
        reachable = true;
        latencyMs = probes[openIdx].latencyMs;
        vendorTelemetry.openTcpPorts = commonPorts.filter((_, idx) => probes[idx].open);
      }
    }

    vendorTelemetry.latencyMs = latencyMs;
    if (sysDescr) vendorTelemetry.sysDescr = sysDescr;
    if (sysName) vendorTelemetry.sysName = sysName;
    vendorTelemetry.lastProbeIso = new Date().toISOString();

    const newStatus = reachable ? 'Healthy' : 'Offline';
    const nowIso = new Date().toISOString();

    db.prepare(`
      UPDATE network_appliances
      SET status = ?,
          firmware_version = COALESCE(?, firmware_version),
          uptime_hours = ?,
          uptime_days = ?,
          latency_ms = ?,
          cpu_usage = ?,
          cpu_pct = ?,
          temperature_c = ?,
          metrics_json = ?,
          last_polled = ?
      WHERE id = ?
    `).run(
      newStatus,
      firmwareVersion,
      uptimeHours ?? row.uptime_hours ?? null,
      uptimeHours != null ? Number((uptimeHours / 24).toFixed(2)) : row.uptime_days ?? null,
      reachable ? latencyMs : row.latency_ms ?? null,
      cpuUsage ?? row.cpu_usage ?? null,
      cpuUsage ?? row.cpu_pct ?? null,
      temperatureC ?? row.temperature_c ?? null,
      JSON.stringify(vendorTelemetry),
      nowIso,
      applianceId
    );

    const updated = (db.prepare('SELECT * FROM network_appliances WHERE id = ?').get(applianceId) || {}) as Record<string, any>;
    return {
      ...this.formatApplianceRow(updated),
      status: newStatus,
      latencyMs: reachable ? latencyMs : null
    };
  }

  public saveApplianceCredentials(
    applianceId: string,
    creds: {
      snmpVersion?: '1' | '2c' | '3';
      snmpPort?: number;
      snmpCommunity?: string;
      snmpV3Username?: string;
      snmpV3AuthProtocol?: 'none' | 'MD5' | 'SHA' | 'SHA-256';
      snmpV3AuthKey?: string;
      snmpV3PrivProtocol?: 'none' | 'DES' | 'AES' | 'AES-128';
      snmpV3PrivKey?: string;
      apiToken?: string;
    }
  ) {
    const tableCols = new Set(
      (db.prepare('PRAGMA table_info(network_appliances)').all() as Array<{ name: string }>).map((c) => c.name)
    );
    const sets: string[] = [];
    const vals: any[] = [];
    if (creds.snmpVersion) {
      sets.push('snmp_version = ?');
      vals.push(creds.snmpVersion);
    }
    if (creds.snmpPort) {
      sets.push('snmp_port = ?');
      vals.push(Math.max(1, Math.min(65535, Number(creds.snmpPort))));
    }
    if (creds.snmpCommunity !== undefined && creds.snmpCommunity !== '••••••••' && !isMaskedSecret(creds.snmpCommunity)) {
      sets.push('snmp_community_encrypted = ?');
      vals.push(creds.snmpCommunity ? encryptVaultSecret(creds.snmpCommunity) : null);
    }
    if (creds.snmpV3Username !== undefined) {
      sets.push('snmp_v3_username = ?');
      vals.push(creds.snmpV3Username || null);
    }
    if (creds.snmpV3AuthProtocol !== undefined) {
      const authProtoCol = tableCols.has('snmp_v3_auth_proto') ? 'snmp_v3_auth_proto' : 'snmp_v3_auth_protocol';
      sets.push(`${authProtoCol} = ?`);
      vals.push(creds.snmpV3AuthProtocol);
    }
    if (creds.snmpV3AuthKey !== undefined && creds.snmpV3AuthKey !== '••••••••' && !isMaskedSecret(creds.snmpV3AuthKey)) {
      sets.push('snmp_v3_auth_key_encrypted = ?');
      vals.push(creds.snmpV3AuthKey ? encryptVaultSecret(creds.snmpV3AuthKey) : null);
    }
    if (creds.snmpV3PrivProtocol !== undefined) {
      const privProtoCol = tableCols.has('snmp_v3_priv_proto')
        ? 'snmp_v3_priv_proto'
        : tableCols.has('snmp_v3_priv_protocol')
          ? 'snmp_v3_priv_protocol'
          : null;
      if (privProtoCol) {
        sets.push(`${privProtoCol} = ?`);
        vals.push(creds.snmpV3PrivProtocol);
      }
    }
    if (
      creds.snmpV3PrivKey !== undefined &&
      creds.snmpV3PrivKey !== '••••••••' &&
      !isMaskedSecret(creds.snmpV3PrivKey) &&
      tableCols.has('snmp_v3_priv_key_encrypted')
    ) {
      sets.push('snmp_v3_priv_key_encrypted = ?');
      vals.push(creds.snmpV3PrivKey ? encryptVaultSecret(creds.snmpV3PrivKey) : null);
    }
    if (creds.apiToken !== undefined && creds.apiToken !== '••••••••' && !isMaskedSecret(creds.apiToken)) {
      const tokenCol = tableCols.has('vendor_api_token_encrypted') ? 'vendor_api_token_encrypted' : 'api_token_encrypted';
      sets.push(`${tokenCol} = ?`);
      vals.push(creds.apiToken ? encryptVaultSecret(creds.apiToken) : null);
    }
    if (sets.length > 0) {
      vals.push(applianceId);
      db.prepare(`UPDATE network_appliances SET ${sets.join(', ')} WHERE id = ?`).run(...vals);
    }
  }

  /**
   * Live Subnet Discovery: Probes up to 254 IPv4 hosts in a /24 CIDR (or explicit host list)
   * using concurrent TCP port + SNMPv2c sysDescr/sysName discovery, AND optionally queues
   * an ARP scan on an online site-probe agent in that tenant!
   */
  public async scanSubnet(params: {
    tenantId: string;
    cidr: string;
    community?: string;
    autoRegister?: boolean;
  }): Promise<{
    scannedCount: number;
    discovered: Array<{
      ipAddress: string;
      openPorts: number[];
      sysName?: string;
      sysDescr?: string;
      inferredType: string;
      latencyMs: number;
    }>;
  }> {
    const cidrClean = String(params.cidr || '').trim();
    const [baseIp, prefixStr] = cidrClean.split('/');
    if (!net.isIPv4(baseIp)) {
      throw new Error('Please provide a valid IPv4 subnet CIDR (e.g. 192.168.1.0/24 or 10.0.1.10/32).');
    }
    const prefix = prefixStr ? parseInt(prefixStr, 10) : 32;
    if (Number.isNaN(prefix) || prefix < 24 || prefix > 32) {
      throw new Error('Subnet discovery supports /24 through /32 IPv4 ranges.');
    }

    const candidateIps = parseIpv4CidrHosts(cidrClean, { maxHosts: 256, minPrefix: 24, defaultPrefix: 32 });

    if (candidateIps.length === 0) {
      throw new Error('Target subnet contains only loopback, link-local, or reserved addresses blocked by SSRF policy.');
    }

    const community = params.community || 'public';
    const discovered: Array<{
      ipAddress: string;
      openPorts: number[];
      sysName?: string;
      sysDescr?: string;
      inferredType: string;
      latencyMs: number;
    }> = [];

    const concurrency = 32;
    for (let idx = 0; idx < candidateIps.length; idx += concurrency) {
      const batch = candidateIps.slice(idx, idx + concurrency);
      const batchRes = await Promise.all(
        batch.map(async (ip) => {
          const portsToCheck = [22, 80, 443, 5001, 8443, 9100];
          const portChecks = await Promise.all(portsToCheck.map((p) => probeTcpPort(ip, p, 450)));
          const openPorts = portsToCheck.filter((_, pIdx) => portChecks[pIdx].open);
          let snmpInfo: Record<string, string | number | null> = {};
          try {
            snmpInfo = await snmpGet(
              { host: ip, community, timeoutMs: 500 },
              ['1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.5.0']
            );
          } catch {}
          const hasSnmp = Object.keys(snmpInfo).length > 0;
          if (openPorts.length === 0 && !hasSnmp) return null;

          const sysDescr = typeof snmpInfo['1.3.6.1.2.1.1.1.0'] === 'string' ? snmpInfo['1.3.6.1.2.1.1.1.0'] : undefined;
          const sysName = typeof snmpInfo['1.3.6.1.2.1.1.5.0'] === 'string' ? snmpInfo['1.3.6.1.2.1.1.5.0'] : undefined;
          const descrLower = (sysDescr || '').toLowerCase();
          let inferredType = 'switch';
          if (openPorts.includes(9100) || descrLower.includes('laserjet') || descrLower.includes('printer')) {
            inferredType = 'printer';
          } else if (openPorts.includes(5001) || descrLower.includes('synology') || descrLower.includes('nas')) {
            inferredType = 'nas';
          } else if (descrLower.includes('apc') || descrLower.includes('ups')) {
            inferredType = 'ups';
          } else if (openPorts.includes(8443) || descrLower.includes('unifi') || descrLower.includes('forti')) {
            inferredType = 'firewall';
          }

          const bestLatency =
            portChecks.filter((c) => c.open).sort((a, b) => a.latencyMs - b.latencyMs)[0]?.latencyMs || 5;

          return {
            ipAddress: ip,
            openPorts,
            sysName,
            sysDescr,
            inferredType,
            latencyMs: bestLatency
          };
        })
      );

      for (const item of batchRes) {
        if (item) discovered.push(item);
      }
    }

    if (params.autoRegister) {
      const serverHostname = os.hostname() || 'vitrine-control-plane';
      const validCols = new Set(
        (db.prepare('PRAGMA table_info(network_appliances)').all() as Array<{ name: string }>).map((c) => c.name)
      );
      const nowIso = new Date().toISOString();
      for (const d of discovered) {
        const existing = db
          .prepare('SELECT id FROM network_appliances WHERE tenant_id = ? AND ip_address = ?')
          .get(params.tenantId, d.ipAddress) as { id: string } | undefined;
        if (!existing) {
          const mfg = d.sysDescr ? d.sysDescr.split(' ')[0].slice(0, 32) : 'Generic';
          const modelStr = d.inferredType.toUpperCase();
          const vendorModel = `${mfg} ${modelStr}`.trim();
          const candidateRow: Record<string, unknown> = {
            id: `net-${crypto.randomUUID().slice(0, 8)}`,
            tenant_id: params.tenantId,
            name: d.sysName || `Discovered-${d.ipAddress}`,
            appliance_type: d.inferredType,
            vendor: mfg,
            manufacturer: mfg,
            model: modelStr,
            vendor_model: vendorModel,
            ip_address: d.ipAddress,
            mac_address: '00:00:00:00:00:00',
            snmp_version: '2c',
            probe_device_id: 'control-plane',
            probe_hostname: serverHostname,
            status: 'Healthy',
            latency_ms: d.latencyMs,
            firmware_version: d.sysDescr ? d.sysDescr.slice(0, 64) : 'SNMP/TCP Discovered',
            snmp_community_encrypted: encryptVaultSecret(community),
            metrics_json: JSON.stringify({ openTcpPorts: d.openPorts, latencyMs: d.latencyMs, sysDescr: d.sysDescr }),
            last_polled: nowIso
          };
          const cols = Object.keys(candidateRow).filter((c) => validCols.has(c));
          if (cols.length > 0) {
            const placeholders = cols.map(() => '?').join(', ');
            db.prepare(`INSERT INTO network_appliances (${cols.join(', ')}) VALUES (${placeholders})`).run(
              ...cols.map((c) => candidateRow[c])
            );
          }
        }
      }
    }

    return {
      scannedCount: candidateIps.length,
      discovered
    };
  }
}

export const networkDiscoveryService = new NetworkDiscoveryService();
