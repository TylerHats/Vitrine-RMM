import crypto from 'crypto';
import net from 'net';
import tls from 'tls';
import { validateOutboundHostSafety } from '../services/vault/index.js';

const PIN_PREFIX = 'sha256//';
const STRICT_BASE64_SHA256_RE = /^[A-Za-z0-9+/]{43}=$/;

export interface ExtractedTlsPinResult {
  pin: string;
  subject: string;
  issuer: string;
  validTo: string;
  daysRemaining: number | null;
  authorized: boolean;
  host: string;
  port: number;
}

/**
 * Normalize and validate an RFC 7469 / curl SPKI SHA-256 pin ("sha256//<base64>").
 * Accepts an optional case-insensitive "sha256//" prefix and strictly rejects
 * malformed lengths or shell/delimiter characters.
 */
export function normalizeSpkiSha256Pin(raw?: string | null): string | null {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  if (/[\s'"`;\\|&$<>()!\r\n\0]/.test(trimmed)) return null;

  const body = trimmed.toLowerCase().startsWith(PIN_PREFIX)
    ? trimmed.slice(PIN_PREFIX.length)
    : trimmed;

  if (!STRICT_BASE64_SHA256_RE.test(body)) {
    return null;
  }

  let decoded: Buffer;
  try {
    decoded = Buffer.from(body, 'base64');
  } catch {
    return null;
  }
  if (decoded.length !== 32) {
    return null;
  }

  const canonicalB64 = decoded.toString('base64');
  if (!STRICT_BASE64_SHA256_RE.test(canonicalB64)) {
    return null;
  }
  return `${PIN_PREFIX}${canonicalB64}`;
}

/**
 * Build curl's "--pinnedpubkey" value ("sha256//PRIMARY" or "sha256//PRIMARY;sha256//BACKUP").
 */
export function buildCurlPinnedPubKeyValue(primary?: string | null, backup?: string | null): string {
  const normPrimary = normalizeSpkiSha256Pin(primary);
  if (!normPrimary) return '';
  const normBackup = normalizeSpkiSha256Pin(backup);
  if (normBackup && normBackup !== normPrimary) {
    return `${normPrimary};${normBackup}`;
  }
  return normPrimary;
}

/**
 * Resolve active installer TLS pinning configuration from the settings row.
 */
export function resolveActiveTlsPinFromSettings(settings: Record<string, any> | undefined | null): {
  enabled: boolean;
  allowSelfSigned: boolean;
  pinnedPubKey: string;
  primaryPin: string;
  backupPin: string;
} {
  const enabled = Number(settings?.tls_cert_pin_enabled || 0) === 1 || settings?.tls_cert_pin_enabled === true;
  const allowSelfSigned =
    String(settings?.tls_mode || '').toLowerCase() === 'self_signed' ||
    Boolean(settings?.meshcentral_allow_self_signed);
  const primaryPin = normalizeSpkiSha256Pin(settings?.tls_cert_pin_sha256) || '';
  const backupPin = normalizeSpkiSha256Pin(settings?.tls_cert_pin_backup_sha256) || '';
  const pinnedPubKey = enabled ? buildCurlPinnedPubKeyValue(primaryPin, backupPin) : '';
  return {
    enabled,
    allowSelfSigned,
    pinnedPubKey,
    primaryPin,
    backupPin
  };
}

function parseTlsTarget(rawTarget: string): { host: string; port: number } | null {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed || /[\r\n\0\s]/.test(trimmed)) return null;

  try {
    const candidateUrl = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
    const parsed = new URL(candidateUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    if (!host) return null;
    const portNum = parsed.port ? Number.parseInt(parsed.port, 10) : 443;
    if (!Number.isFinite(portNum) || portNum < 1 || portNum > 65535) return null;
    return { host, port: portNum };
  } catch {
    return null;
  }
}

/**
 * Connect to an HTTPS endpoint, inspect the leaf certificate without mutating system trust,
 * and compute its curl-compatible "sha256//<base64>" SPKI fingerprint.
 */
export async function extractServerSpkiPin(targetUrlOrHost: string): Promise<ExtractedTlsPinResult> {
  const parsed = parseTlsTarget(targetUrlOrHost);
  if (!parsed) {
    throw new Error('Enter a valid HTTPS domain, hostname, or IP (e.g. rmm.example.com or 10.0.0.5:443).');
  }

  const safety = await validateOutboundHostSafety(parsed.host, {
    allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
    allowPrivateLan: true
  });
  if (!safety.safe) {
    throw new Error(safety.reason || 'Target host is blocked by outbound network policy.');
  }

  const pinnedIp = safety.resolvedAddresses?.[0] || parsed.host;
  const sniHost = net.isIP(parsed.host) === 0 ? parsed.host : undefined;

  return await new Promise<ExtractedTlsPinResult>((resolve, reject) => {
    let settled = false;
    let sock: tls.TLSSocket | null = null;
    const finishOk = (val: ExtractedTlsPinResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      try {
        sock?.destroy();
      } catch {}
      resolve(val);
    };
    const finishErr = (msg: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      try {
        sock?.destroy();
      } catch {}
      reject(new Error(msg));
    };

    const hardTimer = setTimeout(() => finishErr(`TLS handshake timed out reaching ${parsed.host}:${parsed.port}`), 6000);

    // Intentionally disable CA chain verification solely to read and fingerprint the leaf certificate's SPKI.
    // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification
    sock = tls.connect(
      {
        host: pinnedIp,
        port: parsed.port,
        ...(sniHost ? { servername: sniHost } : {}),
        rejectUnauthorized: false,
        timeout: 5000
      },
      () => {
        try {
          const peerCert = sock?.getPeerCertificate(false);
          if (!peerCert?.raw || !Buffer.isBuffer(peerCert.raw) || peerCert.raw.length === 0) {
            finishErr('Server did not present an X.509 certificate.');
            return;
          }
          const x509 = new crypto.X509Certificate(peerCert.raw);
          const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
          const digestB64 = crypto.createHash('sha256').update(spkiDer).digest('base64');
          const pin = `${PIN_PREFIX}${digestB64}`;
          const validToMs = Date.parse(x509.validTo);
          const daysRemaining = Number.isFinite(validToMs)
            ? Math.floor((validToMs - Date.now()) / 86_400_000)
            : null;
          finishOk({
            pin,
            subject: x509.subject.replace(/\r?\n/g, ', '),
            issuer: x509.issuer.replace(/\r?\n/g, ', '),
            validTo: x509.validTo,
            daysRemaining,
            authorized: Boolean(sock?.authorized),
            host: parsed.host,
            port: parsed.port
          });
        } catch (err: any) {
          finishErr(`Failed to parse peer certificate SPKI: ${err?.message || 'Unknown error'}`);
        }
      }
    );
    sock.on('error', (err) => finishErr(`TLS connection failed: ${err?.message || 'Connection error'}`));
    sock.on('timeout', () => finishErr(`TLS connection timed out for ${parsed.host}:${parsed.port}`));
  });
}
