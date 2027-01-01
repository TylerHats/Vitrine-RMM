import crypto from 'crypto';
import dns from 'dns';
import fs from 'fs';
import http from 'http';
import https from 'https';
import net from 'net';
import path from 'path';
import { Transform } from 'stream';
import { pipeline } from 'stream/promises';
import { promisify } from 'util';
import { fileURLToPath } from 'url';

const scryptAsync = promisify(crypto.scrypt);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const MASKED_SECRET = '••••••••••••';

function resolveDataDirForVault(): string {
  if (process.env.DATA_DIR && process.env.DATA_DIR.trim()) {
    const dir = path.resolve(process.env.DATA_DIR.trim());
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    return dir;
  }
  const candidates = [
    path.resolve(process.cwd(), 'data'),
    path.resolve(process.cwd(), '../data'),
    path.resolve(__dirname, '../../../../data'),
    path.resolve(__dirname, '../../../data')
  ];
  const found = candidates.find((p) => fs.existsSync(p)) || candidates[0];
  if (!fs.existsSync(found)) {
    fs.mkdirSync(found, { recursive: true, mode: 0o700 });
  }
  return found;
}

interface PersistedVaultKeyMaterial {
  masterSecretHex: string;
  kdfSaltHex: string;
  createdAt: string;
}

let cachedMasterKey: Buffer | null = null;
let cachedEnvLegacySaltKey: Buffer | null = null;
const DETERMINISTIC_ENV_SALT = crypto
  .createHash('sha256')
  .update('vitrine-rmm-env-master-key-salt-v2')
  .digest()
  .subarray(0, 16);
const LEGACY_SEED_KEY = crypto.scryptSync(
  'vitrine-rmm-laps-master-key-production-seed-9812',
  'salt',
  32
);

function readConfiguredEnvMasterKey(): string {
  const filePath = process.env.VITRINE_MASTER_KEY_FILE?.trim();
  if (filePath) {
    if (!fs.existsSync(filePath)) {
      throw new Error(`VITRINE_MASTER_KEY_FILE points to missing file: ${filePath}`);
    }
    const fileVal = fs.readFileSync(filePath, 'utf8').trim();
    if (fileVal.length > 0 && fileVal.length < 16) {
      throw new Error('VITRINE_MASTER_KEY_FILE secret must be at least 16 characters.');
    }
    if (fileVal.length >= 16) return fileVal;
  }
  const direct =
    (process.env.VITRINE_MASTER_KEY && process.env.VITRINE_MASTER_KEY.trim()) ||
    (process.env.LAPS_MASTER_SECRET && process.env.LAPS_MASTER_SECRET.trim()) ||
    '';
  if (direct.length > 0 && direct.length < 16) {
    throw new Error('VITRINE_MASTER_KEY / LAPS_MASTER_SECRET must be at least 16 characters.');
  }
  return direct;
}

export function getVaultMasterKey(): Buffer {
  if (cachedMasterKey) return cachedMasterKey;

  const dataDir = resolveDataDirForVault();
  const keyFilePath = path.join(dataDir, '.vault-key.json');
  let material: PersistedVaultKeyMaterial | null = null;

  const envMaster = readConfiguredEnvMasterKey();

  if (fs.existsSync(keyFilePath)) {
    try {
      material = JSON.parse(fs.readFileSync(keyFilePath, 'utf8')) as PersistedVaultKeyMaterial;
    } catch {
      material = null;
    }
  }

  if (!material || !material.kdfSaltHex || !material.masterSecretHex) {
    // Use deterministic salt when VITRINE_MASTER_KEY is configured so disaster recovery
    // with VITRINE_MASTER_KEY alone succeeds even if .vault-key.json is lost.
    const saltHex =
      envMaster.length >= 16
        ? DETERMINISTIC_ENV_SALT.toString('hex')
        : crypto.randomBytes(16).toString('hex');
    material = {
      masterSecretHex: crypto.randomBytes(32).toString('hex'),
      kdfSaltHex: saltHex,
      createdAt: new Date().toISOString()
    };
    fs.writeFileSync(keyFilePath, JSON.stringify(material, null, 2), { encoding: 'utf8', mode: 0o600 });
    try {
      fs.chmodSync(keyFilePath, 0o600);
    } catch {
      // Ignore chmod error on non-POSIX FS
    }
  }

  if (envMaster.length >= 16) {
    // Primary key is always deterministic from VITRINE_MASTER_KEY so DR does not depend on .vault-key.json.
    cachedMasterKey = crypto.scryptSync(envMaster, DETERMINISTIC_ENV_SALT, 32);
    const fileSalt = Buffer.from(material.kdfSaltHex, 'hex');
    if (fileSalt.length > 0 && !fileSalt.equals(DETERMINISTIC_ENV_SALT)) {
      cachedEnvLegacySaltKey = crypto.scryptSync(envMaster, fileSalt, 32);
    } else {
      cachedEnvLegacySaltKey = null;
    }
    return cachedMasterKey;
  }

  const saltBuf = Buffer.from(material.kdfSaltHex, 'hex');
  cachedEnvLegacySaltKey = null;
  cachedMasterKey = crypto.scryptSync(material.masterSecretHex, saltBuf, 32);
  return cachedMasterKey;
}

let cachedSubkeysMasterHex = '';
const cachedSubkeys = new Map<string, Buffer>();

export function reloadVaultMasterKey(): Buffer {
  cachedMasterKey = null;
  cachedEnvLegacySaltKey = null;
  cachedSubkeysMasterHex = '';
  cachedSubkeys.clear();
  return getVaultMasterKey();
}

export function deriveVaultSubkey(info: string, length = 32): Buffer {
  const master = getVaultMasterKey();
  const masterHex = master.toString('hex');
  if (cachedSubkeysMasterHex !== masterHex) {
    cachedSubkeys.clear();
    cachedSubkeysMasterHex = masterHex;
  }
  const cacheKey = `${length}:${info}`;
  const hit = cachedSubkeys.get(cacheKey);
  if (hit) return Buffer.from(hit);
  const derived = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      master,
      Buffer.from('vitrine-vault-hkdf-v1', 'utf8'),
      Buffer.from(info, 'utf8'),
      length
    )
  );
  if (cachedSubkeys.size < 128) cachedSubkeys.set(cacheKey, derived);
  return Buffer.from(derived);
}

function parseIpv6ToWords(ip: string): number[] | null {
  let addr = ip.trim().toLowerCase();
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);
  if (net.isIP(addr) !== 6) return null;

  // Handle dotted-quad tail (e.g. ::ffff:127.0.0.1)
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const v4Part = addr.slice(lastColon + 1);
    const octets = v4Part.split('.').map((p) => parseInt(p, 10));
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;

  const full = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
  if (full.length !== 8) return null;
  const words = full.map((h) => parseInt(h || '0', 16));
  if (words.some((w) => Number.isNaN(w) || w < 0 || w > 0xffff)) return null;
  return words;
}

export interface OutboundSafetyOptions {
  allowLoopback?: boolean;
  allowPrivateLan?: boolean;
  /**
   * Allow 198.18.0.0/15. Some egress proxies and resolvers answer with "fake IPs" from this benchmarking
   * range. Only for operator-fixed endpoints (never a user-supplied URL), and only when the operator sets
   * VITRINE_OUTBOUND_ALLOW_FAKE_IP_RANGE=true.
   */
  allowFakeIpRange?: boolean;
}

export function isFakeIpRangeAllowedByOperator(): boolean {
  return String(process.env.VITRINE_OUTBOUND_ALLOW_FAKE_IP_RANGE || '').trim().toLowerCase() === 'true';
}

export function isBlockedOutboundIp(
  ipRaw: string,
  allowLoopbackOrOptions: boolean | OutboundSafetyOptions = false
): boolean {
  const opts: OutboundSafetyOptions =
    typeof allowLoopbackOrOptions === 'boolean'
      ? { allowLoopback: allowLoopbackOrOptions, allowPrivateLan: false }
      : allowLoopbackOrOptions;
  const allowLoopback = Boolean(opts.allowLoopback);
  const allowPrivateLan = Boolean(opts.allowPrivateLan);
  const allowFakeIpRange = Boolean(opts.allowFakeIpRange);

  const ip = (ipRaw || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  const checkIpv4Octets = (parts: number[]): boolean => {
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b, c] = parts;
    // Unspecified 0.0.0.0/8
    if (a === 0) return true;
    // Loopback 127.0.0.0/8
    if (a === 127) return !allowLoopback;
    // Link-local / AWS & Azure & GCP cloud metadata 169.254.0.0/16
    if (a === 169 && b === 254) return true;
    // Carrier-Grade NAT 100.64.0.0/10 (includes Alibaba Cloud IMDS 100.100.100.200)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // RFC1918 Private LAN ranges (10/8, 172.16/12, 192.168/16)
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return !allowPrivateLan;
    }
    // Special-purpose IETF / TEST-NET / Benchmarking ranges
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return !allowFakeIpRange;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    // Multicast / broadcast 224.0.0.0+
    if (a >= 224) return true;
    return false;
  };

  const version = net.isIP(ip);
  if (version === 4) {
    return checkIpv4Octets(ip.split('.').map((p) => parseInt(p, 10)));
  }

  if (version === 6) {
    const words = parseIpv6ToWords(ip);
    if (!words) return true;

    const allZeroPrefix5 = words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0;
    // Unspecified ::
    if (allZeroPrefix5 && words[5] === 0 && words[6] === 0 && words[7] === 0) return true;
    // Loopback ::1
    if (allZeroPrefix5 && words[5] === 0 && words[6] === 0 && words[7] === 1) return !allowLoopback;

    // IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::/96)
    if (allZeroPrefix5 && (words[5] === 0xffff || words[5] === 0)) {
      const octets = [(words[6] >> 8) & 0xff, words[6] & 0xff, (words[7] >> 8) & 0xff, words[7] & 0xff];
      return checkIpv4Octets(octets);
    }

    // IPv4-translated (::ffff:0:0:0/96)
    if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0xffff && words[5] === 0) {
      const octets = [(words[6] >> 8) & 0xff, words[6] & 0xff, (words[7] >> 8) & 0xff, words[7] & 0xff];
      return checkIpv4Octets(octets);
    }

    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (words[0] === 0x0064 && words[1] === 0xff9b) {
      const octets = [(words[6] >> 8) & 0xff, words[6] & 0xff, (words[7] >> 8) & 0xff, words[7] & 0xff];
      return checkIpv4Octets(octets);
    }

    // 6to4 2002::/16 embeds IPv4 in words[1..2]
    if (words[0] === 0x2002) {
      const octets = [(words[1] >> 8) & 0xff, words[1] & 0xff, (words[2] >> 8) & 0xff, words[2] & 0xff];
      return checkIpv4Octets(octets);
    }

    // Teredo tunneling 2001::/32 & Documentation 2001:db8::/32
    if (words[0] === 0x2001 && (words[1] === 0x0000 || words[1] === 0x0db8)) {
      return true;
    }

    // Discard-only 100::/64
    if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) {
      return true;
    }

    // Link-local fe80::/10, deprecated site-local fec0::/10, or multicast ff00::/8
    if ((words[0] & 0xffc0) === 0xfe80 || (words[0] & 0xffc0) === 0xfec0 || (words[0] & 0xff00) === 0xff00) return true;

    // AWS EC2 IPv6 IMDS fd00:ec2::254
    if (words[0] === 0xfd00 && words[1] === 0x0ec2) return true;

    // IPv6 Unique Local Addresses fc00::/7
    if ((words[0] & 0xfe00) === 0xfc00) {
      return !allowPrivateLan;
    }

    return false;
  }

  return true;
}

export async function validateOutboundHostSafety(
  rawUrlOrHost: string,
  options?: OutboundSafetyOptions
): Promise<{ safe: boolean; reason?: string; resolvedAddresses?: string[]; hostname?: string }> {
  const allowLoopback = Boolean(options?.allowLoopback);
  const allowPrivateLan = Boolean(options?.allowPrivateLan);
  const safetyOpts: OutboundSafetyOptions = { allowLoopback, allowPrivateLan, allowFakeIpRange: Boolean(options?.allowFakeIpRange) };

  const trimmed = (rawUrlOrHost || '').trim();
  if (!trimmed) {
    return { safe: false, reason: 'Target host or URL is empty.' };
  }

  let hostname = trimmed;
  if (trimmed.includes('://')) {
    try {
      const parsed = new URL(trimmed);
      if (
        parsed.protocol !== 'http:' &&
        parsed.protocol !== 'https:' &&
        parsed.protocol !== 'ws:' &&
        parsed.protocol !== 'wss:'
      ) {
        return { safe: false, reason: `Unsupported outbound protocol '${parsed.protocol}'.` };
      }
      hostname = parsed.hostname;
    } catch {
      return { safe: false, reason: 'Invalid URL format.' };
    }
  } else {
    hostname = trimmed.replace(/^\[|\]$/g, '').split('/')[0];
    if (hostname.includes(':') && net.isIP(hostname) === 0) {
      hostname = hostname.split(':')[0];
    }
  }

  hostname = hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').trim().toLowerCase();
  if (!hostname) {
    return { safe: false, reason: 'Target hostname is empty.' };
  }

  if (
    hostname === 'metadata.google.internal' ||
    hostname === 'metadata' ||
    hostname.endsWith('.metadata.google.internal') ||
    hostname === 'instance-data' ||
    hostname.endsWith('.internal.cloudapp.net')
  ) {
    return { safe: false, reason: 'This address is not permitted by outbound security policy.' };
  }

  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    return allowLoopback
      ? { safe: true, resolvedAddresses: ['127.0.0.1'], hostname }
      : { safe: false, reason: 'This address is not permitted by outbound security policy.' };
  }

  if (net.isIP(hostname) !== 0) {
    if (isBlockedOutboundIp(hostname, safetyOpts)) {
      return {
        safe: false,
        reason: `This address is not permitted by outbound security policy.`
      };
    }
    return { safe: true, resolvedAddresses: [hostname], hostname };
  }

  try {
    const records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      return { safe: false, reason: `Hostname '${hostname}' did not resolve to any IP address.` };
    }
    const addrs = records.map((r) => r.address);
    for (const addr of addrs) {
      if (isBlockedOutboundIp(addr, safetyOpts)) {
        return {
          safe: false,
          reason: `This address is not permitted by outbound security policy.`
        };
      }
    }
    return { safe: true, resolvedAddresses: addrs, hostname };
  } catch (err: any) {
    return {
      safe: false,
      reason: `DNS lookup failed for '${hostname}': ${err?.code || err?.message || 'ENOTFOUND'}`
    };
  }
}

export interface SafeOutboundResponse {
  ok: boolean;
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
  bodyBuffer: Buffer;
  text: () => string;
  json: <T = any>() => T;
}

export interface SafeOutboundFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  returnRedirect?: boolean;
  rejectUnauthorized?: boolean;
  allowSelfSigned?: boolean;
  allowInsecureTls?: boolean;
  expectedCertSha256?: string;
  allowLoopback?: boolean;
  allowPrivateLan?: boolean;
  allowFakeIpRange?: boolean;
  safety?: OutboundSafetyOptions;
  onProgress?: (downloadedBytes: number, totalBytes: number | null) => void;
}

function stripCrossOriginAuthHeaders(headers: Record<string, string>): Record<string, string> {
  const cleaned: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (lower === 'authorization' || lower === 'cookie' || lower === 'proxy-authorization') {
      continue;
    }
    cleaned[k] = v;
  }
  return cleaned;
}

function stripBodyHeaders(headers: Record<string, string>): Record<string, string> {
  const cleaned: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (lower === 'content-length' || lower === 'content-type') {
      continue;
    }
    cleaned[k] = v;
  }
  return cleaned;
}

async function performSingleSafeOutboundRequest(
  urlStr: string,
  options?: SafeOutboundFetchOptions
): Promise<{
  response?: SafeOutboundResponse;
  redirect?: { status: number; location?: string; headers?: SafeOutboundResponse['headers'] };
}> {
  const parsed = new URL(urlStr);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported HTTP protocol: ${parsed.protocol}`);
  }

  const safety = await validateOutboundHostSafety(urlStr, {
    allowLoopback: options?.allowLoopback ?? options?.safety?.allowLoopback,
    allowPrivateLan: options?.allowPrivateLan ?? options?.safety?.allowPrivateLan,
    allowFakeIpRange: options?.allowFakeIpRange ?? options?.safety?.allowFakeIpRange
  });
  if (!safety.safe || !safety.resolvedAddresses?.length) {
    throw new Error(safety.reason || 'This address is not permitted by outbound security policy.');
  }

  const pinnedIp = safety.resolvedAddresses[0];
  const pinnedFamily = net.isIP(pinnedIp) === 6 ? 6 : 4;
  const timeoutMs = options?.timeoutMs ?? 8000;
  const maxBytes = options?.maxBytes ?? 10 * 1024 * 1024;
  const isHttps = parsed.protocol === 'https:';
  const transport = isHttps ? https : http;

  const pinnedLookup = (
    _host: string,
    lookupOpts: dns.LookupOptions,
    cb: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
  ) => {
    if (lookupOpts && lookupOpts.all) {
      cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
    } else {
      cb(null, pinnedIp, pinnedFamily);
    }
  };

  return new Promise<{ response?: SafeOutboundResponse; redirect?: { status: number; location?: string } }>((resolve, reject) => {
    let settled = false;
    let activeRes: http.IncomingMessage | null = null;
    const finishResolve = (val: {
      response?: SafeOutboundResponse;
      redirect?: { status: number; location?: string; headers?: SafeOutboundResponse['headers'] };
    }) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      resolve(val);
    };
    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      try {
        activeRes?.destroy();
      } catch {}
      try {
        req.destroy();
      } catch {}
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const hardTimer = setTimeout(() => {
      finishReject(new Error(`Outbound HTTP request timed out after ${timeoutMs}ms`));
    }, timeoutMs + 2000);

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname.replace(/^\[|\]$/g, ''),
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: options?.method || 'GET',
        headers: options?.headers || {},
        lookup: pinnedLookup as any,
        timeout: timeoutMs,
        ...(isHttps
          ? {
              agent: options?.expectedCertSha256 ? false : undefined,
              servername: net.isIP(parsed.hostname.replace(/^\[|\]$/g, '')) === 0 ? parsed.hostname : undefined,
              rejectUnauthorized:
                options?.rejectUnauthorized ??
                (options?.allowSelfSigned || options?.allowInsecureTls ? false : true)
            }
          : {})
      },
      (res) => {
        activeRes = res;
        const status = res.statusCode || 0;
        if (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) {
          const rawLoc = res.headers.location;
          const locStr = Array.isArray(rawLoc) ? rawLoc[0] : rawLoc;
          res.resume();
          finishResolve({ redirect: { status, location: locStr, headers: res.headers } });
          return;
        }

        const chunks: Buffer[] = [];
        let received = 0;
        let lastProgressAt = 0;
        const rawContentLen = res.headers['content-length'];
        const parsedContentLen = Number(Array.isArray(rawContentLen) ? rawContentLen[0] : rawContentLen);
        const totalBytes = Number.isFinite(parsedContentLen) && parsedContentLen > 0 ? parsedContentLen : null;
        if (options?.onProgress) {
          try {
            options.onProgress(0, totalBytes);
          } catch {}
        }
        res.on('data', (chunk: Buffer) => {
          received += chunk.length;
          if (received > maxBytes) {
            finishReject(new Error(`Outbound response exceeded ${maxBytes} bytes limit`));
            return;
          }
          chunks.push(Buffer.from(chunk));
          if (options?.onProgress && received - lastProgressAt >= 64 * 1024) {
            lastProgressAt = received;
            try {
              options.onProgress(received, totalBytes);
            } catch {}
          }
        });
        res.on('error', finishReject);
        res.on('close', () => {
          if (!settled && !res.complete) {
            finishReject(new Error('Outbound HTTP response closed prematurely'));
          }
        });
        res.on('end', () => {
          if (options?.onProgress) {
            try {
              options.onProgress(received, totalBytes ?? received);
            } catch {}
          }
          const bodyBuffer = Buffer.concat(chunks);
          finishResolve({
            response: {
              ok: status >= 200 && status < 300,
              status,
              headers: res.headers,
              body: bodyBuffer,
              bodyBuffer,
              text: () => bodyBuffer.toString('utf8'),
              json: <T = any>() => JSON.parse(bodyBuffer.toString('utf8')) as T
            }
          });
        });
      }
    );

    req.on('timeout', () => {
      finishReject(new Error(`Outbound HTTP request timed out after ${timeoutMs}ms`));
    });
    req.on('error', finishReject);

    const transmitRequest = () => {
      if (settled) return;
      if (options?.body !== undefined) {
        req.write(options.body);
      }
      req.end();
    };

    if (isHttps && options?.expectedCertSha256) {
      const expectedFp = options.expectedCertSha256.replace(/:/g, '').toLowerCase();
      req.on('socket', (sock: any) => {
        const verifyPinAndSend = () => {
          if (settled) return;
          try {
            const cert = sock?.getPeerCertificate?.();
            const actualFp = String(cert?.fingerprint256 || '')
              .replace(/:/g, '')
              .toLowerCase();
            if (!actualFp || actualFp !== expectedFp) {
              finishReject(new Error('TLS certificate SHA-256 fingerprint mismatch'));
              return;
            }
          } catch (err) {
            finishReject(err);
            return;
          }
          transmitRequest();
        };
        if (sock && sock.connecting === false && sock.encrypted) {
          verifyPinAndSend();
        } else {
          sock.once('secureConnect', verifyPinAndSend);
        }
      });
    } else {
      transmitRequest();
    }
  });
}

/**
 * DNS-pinned HTTP/HTTPS client that eliminates DNS-rebinding TOCTOU, defaults to zero
 * redirects (fail-closed), and validates every hop through SSRF safety when `maxRedirects > 0`.
 */
export async function safeOutboundFetch(
  urlStr: string,
  options?: SafeOutboundFetchOptions
): Promise<SafeOutboundResponse> {
  const maxRedirects = Math.min(10, Math.max(0, Math.floor(Number(options?.maxRedirects ?? 0) || 0)));
  let currentUrl = urlStr;
  let currentMethod = (options?.method || 'GET').toUpperCase();
  let currentHeaders: Record<string, string> = { ...(options?.headers || {}) };
  let currentBody = options?.body;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const hopOpts: SafeOutboundFetchOptions = {
      ...options,
      method: currentMethod,
      headers: currentHeaders,
      body: currentBody
    };
    const outcome = await performSingleSafeOutboundRequest(currentUrl, hopOpts);
    if (outcome.response) {
      return outcome.response;
    }

    const redir = outcome.redirect;
    if (!redir) {
      throw new Error('Unexpected empty outbound HTTP outcome.');
    }
    if (maxRedirects === 0) {
      if (options?.returnRedirect === true) {
        return {
          ok: false,
          status: redir.status,
          headers: redir.headers || (redir.location ? { location: redir.location } : {}),
          body: Buffer.alloc(0),
          bodyBuffer: Buffer.alloc(0),
          text: () => '',
          json: () => {
            throw new Error(`HTTP ${redir.status} redirect response has no JSON body`);
          }
        };
      }
      throw new Error(`Outbound HTTP redirects (${redir.status}) are not permitted by security policy.`);
    }
    if (hop >= maxRedirects) {
      throw new Error(`Outbound HTTP redirects exceeded maxRedirects (${maxRedirects}).`);
    }
    if (!redir.location || ![301, 302, 303, 307, 308].includes(redir.status)) {
      throw new Error(`Outbound HTTP redirects (${redir.status}) are not permitted by security policy.`);
    }

    let nextParsed: URL;
    try {
      nextParsed = new URL(redir.location, currentUrl);
    } catch {
      throw new Error('Outbound HTTP redirect Location header is invalid.');
    }
    if (nextParsed.protocol !== 'http:' && nextParsed.protocol !== 'https:') {
      throw new Error(`Unsupported redirect HTTP protocol: ${nextParsed.protocol}`);
    }

    const nextSafety = await validateOutboundHostSafety(nextParsed.toString(), {
      allowLoopback: options?.allowLoopback ?? options?.safety?.allowLoopback,
      allowPrivateLan: options?.allowPrivateLan ?? options?.safety?.allowPrivateLan,
      allowFakeIpRange: options?.allowFakeIpRange ?? options?.safety?.allowFakeIpRange
    });
    if (!nextSafety.safe || !nextSafety.resolvedAddresses?.length) {
      throw new Error(nextSafety.reason || 'Redirect target is not permitted by outbound security policy.');
    }

    const prevOrigin = new URL(currentUrl).origin;
    if (nextParsed.origin !== prevOrigin) {
      currentHeaders = stripCrossOriginAuthHeaders(currentHeaders);
    }

    if (redir.status === 303 || ((redir.status === 301 || redir.status === 302) && currentMethod !== 'GET' && currentMethod !== 'HEAD')) {
      currentMethod = 'GET';
      currentBody = undefined;
      currentHeaders = stripBodyHeaders(currentHeaders);
    }

    currentUrl = nextParsed.toString();
  }

  throw new Error(`Outbound HTTP redirects exceeded maxRedirects (${maxRedirects}).`);
}

export function isEncryptedVaultSecret(val?: string | null): boolean {
  return Boolean(val && val.startsWith('enc:v1:'));
}

export function isMaskedSecret(val?: string | null): boolean {
  if (!val) return false;
  return val === MASKED_SECRET || /^•+$/.test(val.trim()) || /^\*{6,}$/.test(val.trim());
}

export function encryptVaultSecret(plaintext: string): string {
  if (!plaintext) return '';
  if (isEncryptedVaultSecret(plaintext)) return plaintext;
  const key = getVaultMasterKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptVaultSecret(stored?: string | null): string {
  if (!stored) return '';

  // Modern format: enc:v1:<ivHex>:<tagHex>:<cipherHex>
  if (stored.startsWith('enc:v1:')) {
    const parts = stored.split(':');
    if (parts.length !== 5) return '';
    const [, , ivHex, tagHex, cipherHex] = parts;
    const primaryKey = getVaultMasterKey();
    const candidateKeys = cachedEnvLegacySaltKey ? [primaryKey, cachedEnvLegacySaltKey] : [primaryKey];
    for (const key of candidateKeys) {
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'), { authTagLength: 16 });
        decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
        return Buffer.concat([decipher.update(Buffer.from(cipherHex, 'hex')), decipher.final()]).toString('utf8');
      } catch {
        // Try legacy .vault-key.json salt fallback if VITRINE_MASTER_KEY migrated salt
      }
    }
    return '';
  }

  // Legacy LAPS format: <24hexIv>:<32hexTag>:<hexCipher> (master key only; LEGACY_SEED_KEY removed)
  const colonParts = stored.split(':');
  if (
    colonParts.length === 3 &&
    /^[0-9a-fA-F]{24}$/.test(colonParts[0]) &&
    /^[0-9a-fA-F]{32}$/.test(colonParts[1]) &&
    /^[0-9a-fA-F]+$/.test(colonParts[2])
  ) {
    const [ivHex, tagHex, cipherHex] = colonParts;
    const primaryKey = getVaultMasterKey();
    const candidateKeys = cachedEnvLegacySaltKey ? [primaryKey, cachedEnvLegacySaltKey] : [primaryKey];
    for (const key of candidateKeys) {
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'), { authTagLength: 16 });
        decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
        return Buffer.concat([decipher.update(Buffer.from(cipherHex, 'hex')), decipher.final()]).toString('utf8');
      } catch {
        // Try next key
      }
    }
    return '';
  }

  // Legacy unencrypted value prior to vault migration
  return stored;
}

/**
 * One-time startup helper used only by db/index.ts to re-encrypt rows sealed under the
 * removed hardcoded legacy seed key into enc:v1: under the installation's master key.
 */
export function decryptLegacySeedSecretForMigration(stored?: string | null): string | null {
  if (!stored) return null;
  const colonParts = stored.split(':');
  if (
    colonParts.length === 3 &&
    /^[0-9a-fA-F]{24}$/.test(colonParts[0]) &&
    /^[0-9a-fA-F]{32}$/.test(colonParts[1]) &&
    /^[0-9a-fA-F]+$/.test(colonParts[2])
  ) {
    const [ivHex, tagHex, cipherHex] = colonParts;
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', LEGACY_SEED_KEY, Buffer.from(ivHex, 'hex'), { authTagLength: 16 });
      decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
      return Buffer.concat([decipher.update(Buffer.from(cipherHex, 'hex')), decipher.final()]).toString('utf8');
    } catch {
      return null;
    }
  }
  return null;
}

export function maskSecretValue(stored?: string | null): string {
  if (!stored) return '';
  const plain = decryptVaultSecret(stored);
  return plain ? MASKED_SECRET : '';
}

// ============================================================================
// Binary Archive Encryption (AES-256-GCM with Scrypt KDF)
// Header format: "VRMMENC1" (8B) | salt (16B) | iv (12B) | authTag (16B) | ciphertext
// ============================================================================
const ARCHIVE_MAGIC = Buffer.from('VRMMENC1', 'ascii');

export function isEncryptedArchiveBuffer(buf: Buffer): boolean {
  return buf.length > 52 && buf.subarray(0, 8).equals(ARCHIVE_MAGIC);
}

export function encryptBufferAesGcm(plainBuf: Buffer, passphrase: string): Buffer {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ARCHIVE_MAGIC, salt, iv, tag, ciphertext]);
}

export async function encryptBufferAesGcmAsync(plainBuf: Buffer, passphrase: string): Promise<Buffer> {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = (await scryptAsync(passphrase, salt, 32)) as Buffer;
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ARCHIVE_MAGIC, salt, iv, tag, ciphertext]);
}

export function decryptBufferAesGcm(encBuf: Buffer, passphrase: string): Buffer {
  if (!isEncryptedArchiveBuffer(encBuf)) {
    if (passphrase) {
      throw new Error('Archive is not VRMMENC1 encrypted.');
    }
    return encBuf;
  }
  const salt = encBuf.subarray(8, 24);
  const iv = encBuf.subarray(24, 36);
  const tag = encBuf.subarray(36, 52);
  const ciphertext = encBuf.subarray(52);
  const key = crypto.scryptSync(passphrase, salt, 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export async function decryptBufferAesGcmAsync(encBuf: Buffer, passphrase: string): Promise<Buffer> {
  if (!isEncryptedArchiveBuffer(encBuf)) {
    if (passphrase) {
      throw new Error('Archive is not VRMMENC1 encrypted.');
    }
    return encBuf;
  }
  const salt = encBuf.subarray(8, 24);
  const iv = encBuf.subarray(24, 36);
  const tag = encBuf.subarray(36, 52);
  const ciphertext = encBuf.subarray(52);
  const key = (await scryptAsync(passphrase, salt, 32)) as Buffer;
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// ============================================================================
// Streaming Chunked Archive Encryption (VRMMENC2 — AES-256-GCM + Scrypt KDF)
// Header (41B): "VRMMENC2" (8B) | salt (16B) | baseNonce (12B) | flags=0x01 (1B) | chunkSizeBE (4B)
// Frame: chunkIndexBE (4B) | isFinal (1B) | ciphertextLenBE (4B) | authTag (16B) | ciphertext
// ============================================================================
export const VRMMENC2_MAGIC = Buffer.from('VRMMENC2', 'ascii');
export const VRMMENC2_HEADER_BYTES = 41;
export const VRMMENC2_DEFAULT_CHUNK_SIZE = 65536;
const VRMMENC2_VERSION_FLAG = 0x01;
const VRMMENC2_MAX_CHUNK_SIZE = 4 * 1024 * 1024;
const VRMMENC2_FRAME_HEADER_BYTES = 25;

export function isStreamingEncryptedArchiveBuffer(buf: Buffer): boolean {
  return Buffer.isBuffer(buf) && buf.length >= 8 && buf.subarray(0, 8).equals(VRMMENC2_MAGIC);
}

function deriveVrmmenc2ChunkNonce(baseNonce: Buffer, chunkIndex: number): Buffer {
  const nonce = Buffer.from(baseNonce);
  const idxBuf = Buffer.allocUnsafe(8);
  idxBuf.writeBigUInt64BE(BigInt(chunkIndex), 0);
  for (let j = 0; j < 8; j++) {
    nonce[4 + j] ^= idxBuf[j];
  }
  return nonce;
}

function buildVrmmenc2ChunkAad(chunkIndex: number, isFinal: boolean): Buffer {
  const aad = Buffer.allocUnsafe(17);
  VRMMENC2_MAGIC.copy(aad, 0);
  aad.writeBigUInt64BE(BigInt(chunkIndex), 8);
  aad[16] = isFinal ? 1 : 0;
  return aad;
}

function parseVrmmenc2Header(headerBuf: Buffer): { salt: Buffer; baseNonce: Buffer; chunkSize: number } {
  if (headerBuf.length < VRMMENC2_HEADER_BYTES || !headerBuf.subarray(0, 8).equals(VRMMENC2_MAGIC)) {
    throw new Error('Archive is not VRMMENC2 encrypted.');
  }
  const salt = Buffer.from(headerBuf.subarray(8, 24));
  const baseNonce = Buffer.from(headerBuf.subarray(24, 36));
  const flags = headerBuf[36];
  if (flags !== VRMMENC2_VERSION_FLAG) {
    throw new Error(`Unsupported VRMMENC2 version/flags byte: 0x${flags.toString(16)}`);
  }
  const chunkSize = headerBuf.readUInt32BE(37);
  if (chunkSize < 1 || chunkSize > VRMMENC2_MAX_CHUNK_SIZE) {
    throw new Error(`Invalid VRMMENC2 chunk size: ${chunkSize}`);
  }
  return { salt, baseNonce, chunkSize };
}

function encryptVrmmenc2Frame(
  key: Buffer,
  baseNonce: Buffer,
  chunkIndex: number,
  isFinal: boolean,
  plaintext: Buffer
): Buffer {
  if (chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error('VRMMENC2 chunk index overflow.');
  }
  const nonce = deriveVrmmenc2ChunkNonce(baseNonce, chunkIndex);
  const aad = buildVrmmenc2ChunkAad(chunkIndex, isFinal);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const frameHeader = Buffer.allocUnsafe(VRMMENC2_FRAME_HEADER_BYTES);
  frameHeader.writeUInt32BE(chunkIndex, 0);
  frameHeader[4] = isFinal ? 1 : 0;
  frameHeader.writeUInt32BE(ciphertext.length, 5);
  tag.copy(frameHeader, 9);
  return Buffer.concat([frameHeader, ciphertext]);
}

function decryptVrmmenc2Frame(
  key: Buffer,
  baseNonce: Buffer,
  expectedChunkIndex: number,
  chunkIndex: number,
  isFinalByte: number,
  authTag: Buffer,
  ciphertext: Buffer
): { plaintext: Buffer; isFinal: boolean } {
  if (chunkIndex !== expectedChunkIndex) {
    throw new Error(`VRMMENC2 chunk index mismatch: expected ${expectedChunkIndex}, got ${chunkIndex}.`);
  }
  if (isFinalByte !== 0 && isFinalByte !== 1) {
    throw new Error(`VRMMENC2 invalid frame terminator flag: ${isFinalByte}.`);
  }
  const isFinal = isFinalByte === 1;
  const nonce = deriveVrmmenc2ChunkNonce(baseNonce, chunkIndex);
  const aad = buildVrmmenc2ChunkAad(chunkIndex, isFinal);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return { plaintext, isFinal };
}

/**
 * Creates a streaming Transform that encrypts plaintext into VRMMENC2 chunked AEAD frames.
 */
export function createStreamingEncryptStream(
  passphrase: string,
  chunkSize = VRMMENC2_DEFAULT_CHUNK_SIZE
): Transform {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('Passphrase is required for VRMMENC2 encryption.');
  }
  if (!Number.isInteger(chunkSize) || chunkSize < 1024 || chunkSize > VRMMENC2_MAX_CHUNK_SIZE) {
    throw new Error(`Invalid VRMMENC2 chunkSize: ${chunkSize}`);
  }

  const salt = crypto.randomBytes(16);
  const baseNonce = crypto.randomBytes(12);
  const headerBuf = Buffer.allocUnsafe(VRMMENC2_HEADER_BYTES);
  VRMMENC2_MAGIC.copy(headerBuf, 0);
  salt.copy(headerBuf, 8);
  baseNonce.copy(headerBuf, 24);
  headerBuf[36] = VRMMENC2_VERSION_FLAG;
  headerBuf.writeUInt32BE(chunkSize, 37);

  let keyPromise: Promise<Buffer> | null = null;
  const getKey = (): Promise<Buffer> => {
    if (!keyPromise) {
      keyPromise = scryptAsync(passphrase, salt, 32) as Promise<Buffer>;
    }
    return keyPromise;
  };

  let headerPushed = false;
  let pending = Buffer.alloc(0);
  let chunkIndex = 0;

  return new Transform({
    async transform(chunk, _encoding, callback) {
      try {
        const chunkBuf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (chunkBuf.length === 0) {
          callback();
          return;
        }
        pending = pending.length === 0 ? chunkBuf : Buffer.concat([pending, chunkBuf]);
        const key = await getKey();
        if (!headerPushed) {
          this.push(headerBuf);
          headerPushed = true;
        }
        while (pending.length > chunkSize) {
          const slice = pending.subarray(0, chunkSize);
          this.push(encryptVrmmenc2Frame(key, baseNonce, chunkIndex++, false, slice));
          pending = pending.subarray(chunkSize);
        }
        pending = pending.length > 0 ? Buffer.from(pending) : Buffer.alloc(0);
        callback();
      } catch (err: any) {
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    },
    async flush(callback) {
      try {
        const key = await getKey();
        if (!headerPushed) {
          this.push(headerBuf);
          headerPushed = true;
        }
        while (pending.length > chunkSize) {
          const slice = pending.subarray(0, chunkSize);
          this.push(encryptVrmmenc2Frame(key, baseNonce, chunkIndex++, false, slice));
          pending = pending.subarray(chunkSize);
        }
        this.push(encryptVrmmenc2Frame(key, baseNonce, chunkIndex++, true, pending));
        pending = Buffer.alloc(0);
        callback();
      } catch (err: any) {
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    }
  });
}

/**
 * Creates a fail-closed streaming Transform that decrypts VRMMENC2 chunked AEAD frames.
 */
export function createStreamingDecryptStream(passphrase: string): Transform {
  let pending: Buffer = Buffer.alloc(0);
  let headerParsed = false;
  let derivedKey: Buffer | null = null;
  let baseNonce: Buffer = Buffer.alloc(12);
  let headerChunkSize = VRMMENC2_DEFAULT_CHUNK_SIZE;
  let expectedChunkIndex = 0;
  let seenFinalFrame = false;

  const processAvailable = async (stream: Transform) => {
    if (!passphrase || typeof passphrase !== 'string') {
      throw new Error('Passphrase is required for VRMMENC2 decryption.');
    }

    if (!headerParsed) {
      if (pending.length < VRMMENC2_HEADER_BYTES) {
        return;
      }
      const parsedHeader = parseVrmmenc2Header(pending);
      baseNonce = parsedHeader.baseNonce;
      headerChunkSize = parsedHeader.chunkSize;
      pending = pending.subarray(VRMMENC2_HEADER_BYTES);
      headerParsed = true;
      derivedKey = (await scryptAsync(passphrase, parsedHeader.salt, 32)) as Buffer;
    }

    while (true) {
      if (seenFinalFrame) {
        if (pending.length > 0) {
          throw new Error('VRMMENC2 stream contains unexpected trailing bytes after final frame.');
        }
        break;
      }
      if (pending.length < VRMMENC2_FRAME_HEADER_BYTES) {
        break;
      }
      const chunkIndex = pending.readUInt32BE(0);
      const isFinalByte = pending[4];
      const ciphertextLen = pending.readUInt32BE(5);
      if (chunkIndex !== expectedChunkIndex) {
        throw new Error(`VRMMENC2 chunk index mismatch: expected ${expectedChunkIndex}, got ${chunkIndex}.`);
      }
      if (isFinalByte !== 0 && isFinalByte !== 1) {
        throw new Error(`VRMMENC2 invalid frame terminator flag: ${isFinalByte}.`);
      }
      if (ciphertextLen > headerChunkSize) {
        throw new Error(`VRMMENC2 frame size (${ciphertextLen}) exceeds header chunkSize (${headerChunkSize}).`);
      }
      const totalFrameBytes = VRMMENC2_FRAME_HEADER_BYTES + ciphertextLen;
      if (pending.length < totalFrameBytes) {
        break;
      }

      const authTag = pending.subarray(9, 25);
      const ciphertext = pending.subarray(25, totalFrameBytes);
      const { plaintext, isFinal } = decryptVrmmenc2Frame(
        derivedKey!,
        baseNonce,
        expectedChunkIndex,
        chunkIndex,
        isFinalByte,
        authTag,
        ciphertext
      );
      if (plaintext.length > 0) {
        stream.push(plaintext);
      }
      expectedChunkIndex++;
      if (isFinal) {
        seenFinalFrame = true;
      }
      pending = pending.subarray(totalFrameBytes);
    }

    pending = pending.length > 0 ? Buffer.from(pending) : Buffer.alloc(0);
  };

  return new Transform({
    async transform(chunk, _encoding, callback) {
      try {
        const chunkBuf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (chunkBuf.length === 0) {
          callback();
          return;
        }
        pending = pending.length === 0 ? chunkBuf : Buffer.concat([pending, chunkBuf]);
        await processAvailable(this);
        callback();
      } catch (err: any) {
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    },
    async flush(callback) {
      try {
        await processAvailable(this);
        if (!headerParsed) {
          throw new Error('Truncated VRMMENC2 stream: missing archive header.');
        }
        if (pending.length > 0) {
          throw new Error('Truncated VRMMENC2 stream: incomplete frame at end of stream.');
        }
        if (!seenFinalFrame) {
          throw new Error('Truncated VRMMENC2 stream: missing final end-of-stream frame.');
        }
        callback();
      } catch (err: any) {
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    }
  });
}

/**
 * Synchronous buffer decryptor for VRMMENC2 archives, enforcing chunk sequence & final frame checks.
 */
export function decryptBufferVrmmenc2(encBuf: Buffer, passphrase: string): Buffer {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('Passphrase is required for VRMMENC2 decryption.');
  }
  const { salt, baseNonce, chunkSize } = parseVrmmenc2Header(encBuf);
  const key = crypto.scryptSync(passphrase, salt, 32);

  let offset = VRMMENC2_HEADER_BYTES;
  let expectedChunkIndex = 0;
  let seenFinalFrame = false;
  const parts: Buffer[] = [];

  while (offset < encBuf.length) {
    if (seenFinalFrame) {
      throw new Error('VRMMENC2 archive contains unexpected trailing bytes after final frame.');
    }
    if (encBuf.length - offset < VRMMENC2_FRAME_HEADER_BYTES) {
      throw new Error('Truncated VRMMENC2 archive frame header.');
    }
    const chunkIndex = encBuf.readUInt32BE(offset);
    const isFinalByte = encBuf[offset + 4];
    const ciphertextLen = encBuf.readUInt32BE(offset + 5);
    if (ciphertextLen > chunkSize) {
      throw new Error(`VRMMENC2 frame size (${ciphertextLen}) exceeds header chunkSize (${chunkSize}).`);
    }
    const totalFrameBytes = VRMMENC2_FRAME_HEADER_BYTES + ciphertextLen;
    if (encBuf.length - offset < totalFrameBytes) {
      throw new Error('Truncated VRMMENC2 archive frame payload.');
    }
    const authTag = encBuf.subarray(offset + 9, offset + 25);
    const ciphertext = encBuf.subarray(offset + 25, offset + totalFrameBytes);
    const { plaintext, isFinal } = decryptVrmmenc2Frame(
      key,
      baseNonce,
      expectedChunkIndex,
      chunkIndex,
      isFinalByte,
      authTag,
      ciphertext
    );
    if (plaintext.length > 0) {
      parts.push(plaintext);
    }
    expectedChunkIndex++;
    if (isFinal) {
      seenFinalFrame = true;
    }
    offset += totalFrameBytes;
  }

  if (!seenFinalFrame) {
    throw new Error('Truncated VRMMENC2 archive: missing final end-of-stream frame.');
  }
  return Buffer.concat(parts);
}

/**
 * Returns true when loopback integrations are explicitly permitted via env var.
 */
export function isLoopbackIntegrationAllowed(): boolean {
  return process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true';
}

/**
 * Constant-time string comparison using SHA-256 digests so lengths never leak.
 */
export function constantTimeEquals(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(String(a), 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(String(b), 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

// ============================================================================
// Password Hashing (Scrypt + Constant-Time Verification)
// ============================================================================
const SCRYPT_V2_OPTIONS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64, SCRYPT_V2_OPTIONS);
  return `scrypt:v2:${salt.toString('hex')}:${derived.toString('hex')}`;
}

export async function hashPasswordScryptAsync(password: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  const derived = (await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(password, salt, 64, SCRYPT_V2_OPTIONS, (err, key) => {
      if (err) reject(err);
      else resolve(key);
    });
  })) as Buffer;
  return `scrypt:v2:${salt.toString('hex')}:${derived.toString('hex')}`;
}

export function verifyPasswordScrypt(password: string, storedHash?: string | null): boolean {
  if (!password || !storedHash) return false;
  if (storedHash.startsWith('scrypt:v2:') || storedHash.startsWith('scrypt:v1:')) {
    const parts = storedHash.split(':');
    if (parts.length !== 4) return false;
    const salt = Buffer.from(parts[2], 'hex');
    const expected = Buffer.from(parts[3], 'hex');
    const opts = parts[1] === 'v2' ? SCRYPT_V2_OPTIONS : undefined;
    const actual = opts
      ? crypto.scryptSync(password, salt, expected.length, opts)
      : crypto.scryptSync(password, salt, expected.length);
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  }
  return false;
}

export async function verifyPasswordScryptAsync(password: string, storedHash?: string | null): Promise<boolean> {
  if (!password || !storedHash) return false;
  if (storedHash.startsWith('scrypt:v2:') || storedHash.startsWith('scrypt:v1:')) {
    const parts = storedHash.split(':');
    if (parts.length !== 4) return false;
    const salt = Buffer.from(parts[2], 'hex');
    const expected = Buffer.from(parts[3], 'hex');
    const actual =
      parts[1] === 'v2'
        ? await new Promise<Buffer>((resolve, reject) => {
            crypto.scrypt(password, salt, expected.length, SCRYPT_V2_OPTIONS, (err, key) => {
              if (err) reject(err);
              else resolve(key);
            });
          })
        : ((await scryptAsync(password, salt, expected.length)) as Buffer);
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  }
  return false;
}

/**
 * Deterministic domain-separated HMAC-SHA256 digest of a raw agent auth token for O(1) indexed DB lookup.
 */
export function computeAgentTokenHash(rawToken?: string | null): string {
  const token = String(rawToken || '').trim();
  if (!token) return '';
  return crypto.createHmac('sha256', deriveVaultSubkey('agent-token-hash-v1')).update(token, 'utf8').digest('hex');
}

/**
 * Legacy un-subkeyed HMAC-SHA256 digest retained solely for backward-compatible verification & lazy upgrade.
 */
export function computeLegacyAgentTokenHash(rawToken?: string | null): string {
  const token = String(rawToken || '').trim();
  if (!token) return '';
  return crypto.createHmac('sha256', getVaultMasterKey()).update(token, 'utf8').digest('hex');
}

// ============================================================================
// RFC 6238 TOTP Generator & Constant-Time Verifier
// ============================================================================
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateRandomBase32(byteLength = 20): string {
  const bytes = crypto.randomBytes(byteLength);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function decodeBase32(secret: string): Buffer {
  const cleaned = secret.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpForStep(secretBase32: string, stepCounter: number): string {
  const key = decodeBase32(secretBase32);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(stepCounter));
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

export function verifyTotp(
  secretBase32: string,
  codeInput: string,
  lastUsedStep?: number | null,
  windowSteps = 1
): { valid: boolean; matchedStep?: number; replayDetected?: boolean } {
  const normalized = (codeInput || '').replace(/\s|-/g, '');
  if (!/^\d{6}$/.test(normalized) || !secretBase32) {
    return { valid: false };
  }
  const currentStep = Math.floor(Date.now() / 30000);
  const inputBuf = Buffer.from(normalized, 'utf8');

  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const step = currentStep + delta;
    const candidate = Buffer.from(generateTotpForStep(secretBase32, step), 'utf8');
    if (candidate.length === inputBuf.length && crypto.timingSafeEqual(candidate, inputBuf)) {
      if (lastUsedStep != null && step <= lastUsedStep) {
        return { valid: false, replayDetected: true };
      }
      return { valid: true, matchedStep: step };
    }
  }
  return { valid: false };
}

export function buildOtpAuthUri(accountName: string, issuer: string, secretBase32: string): string {
  const safeIssuer = encodeURIComponent(issuer || 'Vitrine RMM');
  const safeAccount = encodeURIComponent(accountName || 'admin');
  return `otpauth://totp/${safeIssuer}:${safeAccount}?secret=${encodeURIComponent(secretBase32)}&issuer=${safeIssuer}&algorithm=SHA1&digits=6&period=30`;
}

// ============================================================================
// Signed Scoped Tokens (Guest Portal / Agent Callback / Short-Lived Grants)
// ============================================================================
export function hmacSignToken(payloadObj: Record<string, unknown>, subkeyPurpose = 'hmac-token-v1'): string {
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', deriveVaultSubkey(subkeyPurpose)).update(payloadB64).digest('base64url');
  return `${payloadB64}.${sig}`;
}

export function hmacVerifyToken<T = Record<string, any>>(
  token?: string | null,
  subkeyPurpose = 'hmac-token-v1'
): T | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  const sigBuf = Buffer.from(sigB64, 'utf8');
  const primarySig = crypto.createHmac('sha256', deriveVaultSubkey(subkeyPurpose)).update(payloadB64).digest('base64url');
  const primaryBuf = Buffer.from(primarySig, 'utf8');
  let verified = sigBuf.length === primaryBuf.length && crypto.timingSafeEqual(sigBuf, primaryBuf);

  if (!verified) {
    const legacySig = crypto.createHmac('sha256', getVaultMasterKey()).update(payloadB64).digest('base64url');
    const legacyBuf = Buffer.from(legacySig, 'utf8');
    verified = sigBuf.length === legacyBuf.length && crypto.timingSafeEqual(sigBuf, legacyBuf);
  }
  if (!verified) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (typeof parsed.exp === 'number' && Date.now() >= parsed.exp) {
      return null;
    }
    return parsed as T;
  } catch {
    return null;
  }
}

