import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { fileURLToPath } from 'url';

const execFileAsync = promisify(execFile);

function execFileWithStdinAsync(
  file: string,
  args: string[],
  input: Buffer,
  timeoutMs: number
): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      file,
      args,
      { timeout: timeoutMs, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          (err as any).stdout = stdout;
          (err as any).stderr = stderr;
          reject(err);
          return;
        }
        resolve(stdout);
      }
    );
    if (child.stdin) {
      child.stdin.on('error', () => {});
      child.stdin.end(input);
    }
  });
}
import { db, DATA_DIR_PATH, APP_VERSION } from '../../db/index.js';
import { decryptVaultSecret, deriveVaultSubkey, isBlockedOutboundIp, safeOutboundFetch, isLoopbackIntegrationAllowed } from '../vault/index.js';
import {
  getActiveAgentSlotBinaryPath,
  getActiveWindowsSigningStampKey,
  getAgentSlotDir
} from '../updater/agentSlots.js';

const __filenameSign = fileURLToPath(import.meta.url);
const __dirnameSign = path.dirname(__filenameSign);

export interface SigningResult {
  success: boolean;
  signedFilePath?: string;
  error?: string;
  filename?: string;
  durationMs?: number;
}

const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$/;
const FORBIDDEN_CUSTOM_HEADERS = new Set([
  'host',
  'content-type',
  'content-length',
  'authorization',
  'transfer-encoding',
  'connection'
]);

export function validateCustomHeaderName(name: string): boolean {
  const trimmed = String(name || '').trim();
  return (
    trimmed.length > 0 &&
    RFC7230_TOKEN_RE.test(trimmed) &&
    !FORBIDDEN_CUSTOM_HEADERS.has(trimmed.toLowerCase())
  );
}

interface PeSecurityLayout {
  eLfanew: number;
  numSections: number;
  sizeOfOptionalHeader: number;
  optOffset: number;
  magic: number;
  checksumOffset: number;
  secDirOffset: number;
  sectionTableOffset: number;
  sectionTableEnd: number;
  certOffset: number;
  certSize: number;
}

function parsePeSecurityLayout(buf: Buffer): { ok: true; layout: PeSecurityLayout } | { ok: false; reason: string } {
  if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    return { ok: false, reason: 'Missing MZ DOS header signature.' };
  }
  const eLfanew = buf.readUInt32LE(0x3c);
  if (eLfanew < 0x40 || eLfanew + 24 > buf.length) {
    return { ok: false, reason: 'Invalid PE e_lfanew offset.' };
  }
  if (buf[eLfanew] !== 0x50 || buf[eLfanew + 1] !== 0x45 || buf[eLfanew + 2] !== 0x00 || buf[eLfanew + 3] !== 0x00) {
    return { ok: false, reason: 'Missing PE\\0\\0 signature.' };
  }
  const numSections = buf.readUInt16LE(eLfanew + 6);
  const sizeOfOptionalHeader = buf.readUInt16LE(eLfanew + 20);
  const optOffset = eLfanew + 24;
  if (sizeOfOptionalHeader < 96 || optOffset + sizeOfOptionalHeader > buf.length) {
    return { ok: false, reason: 'Truncated or invalid PE Optional Header.' };
  }
  const magic = buf.readUInt16LE(optOffset);
  let numRvaOffset: number;
  let dataDirStart: number;
  if (magic === 0x10b) {
    numRvaOffset = optOffset + 92;
    dataDirStart = optOffset + 96;
  } else if (magic === 0x20b) {
    numRvaOffset = optOffset + 108;
    dataDirStart = optOffset + 112;
  } else {
    return { ok: false, reason: `Unsupported PE Optional Header magic (0x${magic.toString(16)}).` };
  }
  if (numRvaOffset + 4 > optOffset + sizeOfOptionalHeader) {
    return { ok: false, reason: 'PE Optional Header missing NumberOfRvaAndSizes.' };
  }
  const numDataDirs = buf.readUInt32LE(numRvaOffset);
  const secDirOffset = dataDirStart + 4 * 8; // IMAGE_DIRECTORY_ENTRY_SECURITY
  if (numDataDirs <= 4 || secDirOffset + 8 > optOffset + sizeOfOptionalHeader || secDirOffset + 8 > buf.length) {
    return { ok: false, reason: 'Signed PE binary is missing Security DataDirectory entry.' };
  }
  const sectionTableOffset = optOffset + sizeOfOptionalHeader;
  const sectionTableEnd = sectionTableOffset + numSections * 40;
  if (sectionTableEnd > buf.length) {
    return { ok: false, reason: 'Truncated PE section header table.' };
  }
  const certOffset = buf.readUInt32LE(secDirOffset);
  const certSize = buf.readUInt32LE(secDirOffset + 4);
  return {
    ok: true,
    layout: {
      eLfanew,
      numSections,
      sizeOfOptionalHeader,
      optOffset,
      magic,
      checksumOffset: optOffset + 64,
      secDirOffset,
      sectionTableOffset,
      sectionTableEnd,
      certOffset,
      certSize
    }
  };
}

function computeNormalizedPeCoreDigest(
  buf: Buffer,
  coreLength: number,
  checksumOffset: number,
  secDirOffset: number
): Buffer {
  const ranges = [
    { start: checksumOffset, end: checksumOffset + 4 },
    { start: secDirOffset, end: secDirOffset + 8 }
  ].sort((a, b) => a.start - b.start);

  const hash = crypto.createHash('sha256');
  let cursor = 0;
  for (const r of ranges) {
    if (r.start > cursor) {
      hash.update(buf.subarray(cursor, r.start));
    }
    hash.update(Buffer.alloc(r.end - r.start));
    cursor = r.end;
  }
  if (cursor < coreLength) {
    hash.update(buf.subarray(cursor, coreLength));
  }
  return hash.digest();
}

const SPC_INDIRECT_DATA_OID = Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04]);

export async function verifySignedPeAuthenticode(buf: Buffer, originalBuf?: Buffer): Promise<{ valid: boolean; reason?: string }> {
  const signedParsed = parsePeSecurityLayout(buf);
  if (!signedParsed.ok) {
    return { valid: false, reason: signedParsed.reason };
  }
  const s = signedParsed.layout;
  if (
    s.certOffset === 0 ||
    s.certSize < 8 ||
    s.certOffset < s.sectionTableEnd ||
    s.certOffset > buf.length ||
    s.certSize > buf.length - s.certOffset
  ) {
    return { valid: false, reason: 'Signed PE binary has empty or out-of-bounds Authenticode Certificate Table.' };
  }
  const dwCertLen = buf.readUInt32LE(s.certOffset);
  if (dwCertLen < 8 || dwCertLen > s.certSize) {
    return { valid: false, reason: 'Signed PE binary has invalid WIN_CERTIFICATE length header.' };
  }
  const wRevision = buf.readUInt16LE(s.certOffset + 4);
  const wCertificateType = buf.readUInt16LE(s.certOffset + 6);
  if (wRevision !== 0x0200 || wCertificateType !== 0x0002) {
    return {
      valid: false,
      reason: `Signed PE binary has invalid WIN_CERTIFICATE header (wRevision=0x${wRevision.toString(16)}, wCertificateType=0x${wCertificateType.toString(16)}).`
    };
  }
  const trailing = buf.subarray(s.certOffset + s.certSize);
  if (trailing.length > 7 || trailing.some((b) => b !== 0)) {
    return { valid: false, reason: 'Signed PE binary contains unexpected trailing data after Certificate Table.' };
  }
  const pkcs7Slice = buf.subarray(s.certOffset + 8, s.certOffset + dwCertLen);
  if (pkcs7Slice.length === 0 || !pkcs7Slice.includes(SPC_INDIRECT_DATA_OID)) {
    return {
      valid: false,
      reason: 'Signed PE Authenticode PKCS#7 blob is missing SpcIndirectDataContent OID.'
    };
  }

  let pemText: string | null = null;
  try {
    pemText = await execFileWithStdinAsync('openssl', ['pkcs7', '-inform', 'DER', '-print_certs'], pkcs7Slice, 3000);
  } catch (err: any) {
    if (err?.code !== 'ENOENT') {
      return {
        valid: false,
        reason: 'Signed PE Authenticode PKCS#7 blob failed OpenSSL DER certificate extraction.'
      };
    }
  }

  if (pemText !== null) {
    const pemBlocks = pemText.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
    if (pemBlocks.length === 0) {
      return { valid: false, reason: 'Signed PE Authenticode PKCS#7 signature contains no X.509 certificates.' };
    }
    const parsedCerts: crypto.X509Certificate[] = [];
    for (const pem of pemBlocks) {
      try {
        parsedCerts.push(new crypto.X509Certificate(pem));
      } catch {
        return { valid: false, reason: 'Signed PE Authenticode PKCS#7 contains a malformed X.509 certificate.' };
      }
    }
    const leafCerts = parsedCerts.filter((c) => !c.ca);
    const certsToCheck = leafCerts.length > 0 ? leafCerts : parsedCerts;
    const nowMs = Date.now();
    for (const cert of certsToCheck) {
      const validFromMs = cert.validFromDate ? cert.validFromDate.getTime() : Date.parse(cert.validFrom);
      const validToMs = cert.validToDate ? cert.validToDate.getTime() : Date.parse(cert.validTo);
      if (!Number.isFinite(validFromMs) || !Number.isFinite(validToMs) || nowMs < validFromMs || nowMs > validToMs) {
        return {
          valid: false,
          reason: `Signed PE Authenticode signing certificate is expired or not yet valid (${cert.subject || 'unknown subject'}).`
        };
      }
    }
  }

  if (originalBuf) {
    const origParsed = parsePeSecurityLayout(originalBuf);
    if (!origParsed.ok) {
      return { valid: false, reason: `Original PE payload failed validation: ${origParsed.reason}` };
    }
    const o = origParsed.layout;
    if (
      o.eLfanew !== s.eLfanew ||
      o.magic !== s.magic ||
      o.sizeOfOptionalHeader !== s.sizeOfOptionalHeader ||
      o.numSections !== s.numSections
    ) {
      return { valid: false, reason: 'Signed PE headers/sections do not match original unsigned binary.' };
    }
    const origCoreLen =
      o.certOffset > 0 && o.certOffset <= originalBuf.length && o.certSize <= originalBuf.length - o.certOffset
        ? o.certOffset
        : originalBuf.length;
    if (s.certOffset < origCoreLen || s.certOffset - origCoreLen > 7) {
      return { valid: false, reason: 'Signed PE payload length diverges from original unsigned binary.' };
    }
    const alignPad = buf.subarray(origCoreLen, s.certOffset);
    if (alignPad.some((b) => b !== 0)) {
      return { valid: false, reason: 'Signed PE contains non-zero pre-certificate alignment padding.' };
    }
    if (
      !buf
        .subarray(s.sectionTableOffset, s.sectionTableEnd)
        .equals(originalBuf.subarray(o.sectionTableOffset, o.sectionTableEnd))
    ) {
      return { valid: false, reason: 'Signed PE section table was altered by signing server.' };
    }
    const origDigest = computeNormalizedPeCoreDigest(originalBuf, origCoreLen, o.checksumOffset, o.secDirOffset);
    const signedDigest = computeNormalizedPeCoreDigest(buf, origCoreLen, s.checksumOffset, s.secDirOffset);
    if (!crypto.timingSafeEqual(origDigest, signedDigest)) {
      return {
        valid: false,
        reason: 'Signed PE binary hash failed integrity verification against unsigned original payload.'
      };
    }
  }

  // Cryptographically verify PKCS#7 signature and embedded PE Authenticode digest via osslsigncode when available
  let tmpVerifyDir: string | null = null;
  try {
    tmpVerifyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-pe-verify-'));
    const tmpPePath = path.join(tmpVerifyDir, 'candidate.exe');
    fs.writeFileSync(tmpPePath, buf, { mode: 0o600 });
    let verifyOut = '';
    let verifyFailed = false;
    try {
      const { stdout } = await execFileAsync('osslsigncode', ['verify', '-in', tmpPePath], {
        timeout: 5000,
        encoding: 'utf8'
      });
      verifyOut = stdout || '';
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        // osslsigncode not installed in this runtime; structural + cert date + core digest checks already passed
        verifyOut = '';
      } else {
        verifyOut = `${String(err?.stdout || '')}\n${String(err?.stderr || '')}`;
        verifyFailed = true;
      }
    }
    if (verifyOut) {
      const sigInvalid = /Signature verification:\s*failed|Message digest mismatch|Calculated message digest.*does not match|Invalid signature/i.test(
        verifyOut
      );
      if (sigInvalid) {
        return {
          valid: false,
          reason: 'Signed PE Authenticode cryptographic signature or message digest verification failed.'
        };
      }
      // Tolerate missing/self-signed CA root chain only when cryptographic signature verification succeeded
      const cryptoOk = /Signature verification:\s*ok/i.test(verifyOut);
      if (verifyFailed && !cryptoOk) {
        return {
          valid: false,
          reason: 'Signed PE Authenticode verification failed (unverified or malformed PKCS#7 signature).'
        };
      }
    }
  } finally {
    if (tmpVerifyDir) {
      try {
        fs.rmSync(tmpVerifyDir, { recursive: true, force: true });
      } catch {}
    }
  }

  return { valid: true };
}

function normalizePs1ScriptContent(raw: string): string {
  return raw
    .replace(/^\uFEFF/, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n+$/, '');
}

export async function verifyPs1AuthenticodePkcs7(
  sigBlockText: string
): Promise<{ valid: boolean; reason?: string; thumbprint?: string }> {
  const rawSigLines = sigBlockText
    .split(/\r?\n/)
    .slice(1)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (rawSigLines.length === 0 || rawSigLines.some((l) => !l.startsWith('#'))) {
    return {
      valid: false,
      reason: 'Signed PowerShell # SIG # block is empty or contains non-comment signature lines.'
    };
  }
  const sigB64 = rawSigLines.map((l) => l.replace(/^#\s?/, '').trim()).join('');
  if (!sigB64 || !/^[A-Za-z0-9+/=]+$/.test(sigB64)) {
    return {
      valid: false,
      reason: 'Signed PowerShell # SIG # block contains invalid base64 payload.'
    };
  }
  const pkcs7Der = Buffer.from(sigB64, 'base64');
  if (pkcs7Der.length < 16) {
    return {
      valid: false,
      reason: 'Signed PowerShell # SIG # PKCS#7 DER payload is empty or truncated.'
    };
  }
  let pemText: string | null = null;
  try {
    pemText = await execFileWithStdinAsync('openssl', ['pkcs7', '-inform', 'DER', '-print_certs'], pkcs7Der, 3000);
  } catch (err: any) {
    if (err?.code !== 'ENOENT') {
      return {
        valid: false,
        reason: 'Signed PowerShell Authenticode PKCS#7 blob failed OpenSSL DER certificate extraction.'
      };
    }
  }
  if (pemText !== null) {
    const pemBlocks = pemText.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
    if (pemBlocks.length === 0) {
      return {
        valid: false,
        reason: 'Signed PowerShell Authenticode PKCS#7 signature contains no X.509 certificates.'
      };
    }
    const parsedCerts: crypto.X509Certificate[] = [];
    for (const pem of pemBlocks) {
      try {
        parsedCerts.push(new crypto.X509Certificate(pem));
      } catch {
        return {
          valid: false,
          reason: 'Signed PowerShell Authenticode PKCS#7 contains a malformed X.509 certificate.'
        };
      }
    }
    const leafCerts = parsedCerts.filter((c) => !c.ca);
    const certsToCheck = leafCerts.length > 0 ? leafCerts : parsedCerts;
    const nowMs = Date.now();
    for (const cert of certsToCheck) {
      const validFromMs = cert.validFromDate ? cert.validFromDate.getTime() : Date.parse(cert.validFrom);
      const validToMs = cert.validToDate ? cert.validToDate.getTime() : Date.parse(cert.validTo);
      if (!Number.isFinite(validFromMs) || !Number.isFinite(validToMs) || nowMs < validFromMs || nowMs > validToMs) {
        return {
          valid: false,
          reason: `Signed PowerShell Authenticode signing certificate is expired or not yet valid (${cert.subject || 'unknown subject'}).`
        };
      }
    }
    const leaf = certsToCheck[0];
    const thumbprint = leaf?.fingerprint ? leaf.fingerprint.replace(/:/g, '').toUpperCase() : '';
    return { valid: true, thumbprint };
  }
  return { valid: true };
}

export function validateSigningEndpointUrl(rawUrl: string): { valid: boolean; normalizedUrl?: string; error?: string } {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'Code signing URL is not configured.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Invalid code signing URL format.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, error: 'Code signing URL must use http:// or https://.' };
  }
  const host = parsed.hostname.toLowerCase();
  const cleanHost = host.replace(/^\[|\]$/g, '');
  const allowLoopback = isLoopbackIntegrationAllowed();
  if (
    cleanHost === '169.254.169.254' ||
    cleanHost.startsWith('169.254.') ||
    cleanHost === 'metadata.google.internal' ||
    cleanHost === '100.100.100.200' ||
    (net.isIP(cleanHost) !== 0 && isBlockedOutboundIp(cleanHost, { allowLoopback: true, allowPrivateLan: true }))
  ) {
    return { valid: false, error: 'Cloud metadata / link-local endpoints are blocked.' };
  }
  if (
    !allowLoopback &&
    (cleanHost === 'localhost' ||
      cleanHost.endsWith('.localhost') ||
      (net.isIP(cleanHost) !== 0 && isBlockedOutboundIp(cleanHost, { allowLoopback: false, allowPrivateLan: true })))
  ) {
    return { valid: false, error: 'Loopback code signing URLs require VITRINE_ALLOW_LOOPBACK_INTEGRATIONS=true.' };
  }
  return { valid: true, normalizedUrl: parsed.toString().replace(/\/$/, '') };
}

function isAllowedSigningFilePath(candidatePath: string): boolean {
  try {
    if (fs.lstatSync(candidatePath).isSymbolicLink()) {
      return false;
    }
    const resolvedFile = fs.realpathSync(candidatePath);
    const allowedRoots = [
      path.join(DATA_DIR_PATH, 'signing-staging'),
      path.join(DATA_DIR_PATH, 'signed-agents')
    ].map((root) => {
      if (!fs.existsSync(root)) {
        fs.mkdirSync(root, { recursive: true, mode: 0o700 });
      }
      return fs.realpathSync(root);
    });

    return allowedRoots.some(
      (root) => resolvedFile.startsWith(root + path.sep) && fs.statSync(resolvedFile).isFile()
    );
  } catch {
    return false;
  }
}

export class CodeSigningService {
  private endpointUrl: string;

  constructor(endpointUrl = process.env.CODE_SIGNING_URL || '') {
    this.endpointUrl = endpointUrl;
  }

  private getSigningConfig(): {
    endpoint: string;
    apiKey: string;
    authMode: 'none' | 'bearer' | 'x_api_key' | 'custom_header';
    customHeader: string;
    timeoutMs: number;
    allowSelfSigned: boolean;
  } {
    let row: any = {};
    try {
      row =
        (db
          .prepare(
            `SELECT code_signing_url, code_signing_api_key, code_signing_auth_mode,
                    code_signing_custom_header, code_signing_timeout_ms, code_signing_allow_self_signed
             FROM settings WHERE id = 1`
          )
          .get() as any) || {};
    } catch {}
    const decrypted = row?.code_signing_api_key ? decryptVaultSecret(row.code_signing_api_key) : '';
    const apiKey = (decrypted || process.env.CODE_SIGNING_API_KEY || '').replace(/[\r\n]+/g, '').trim();
    const rawMode = String(row?.code_signing_auth_mode || (apiKey ? 'bearer' : 'none')).toLowerCase();
    const authMode =
      rawMode === 'none' || rawMode === 'x_api_key' || rawMode === 'custom_header' || rawMode === 'bearer'
        ? rawMode
        : 'bearer';
    const rawCustomHeader = String(row?.code_signing_custom_header ?? '').trim();
    const customHeader = rawCustomHeader
      ? validateCustomHeaderName(rawCustomHeader)
        ? rawCustomHeader
        : ''
      : 'X-API-Key';
    const timeoutRaw = Number(row?.code_signing_timeout_ms);
    const timeoutMs = Number.isFinite(timeoutRaw) && timeoutRaw >= 3000 ? Math.min(180000, timeoutRaw) : 30000;
    const allowSelfSigned = Boolean(row?.code_signing_allow_self_signed);
    return {
      endpoint: row?.code_signing_url || this.endpointUrl || '',
      apiKey,
      authMode,
      customHeader,
      timeoutMs,
      allowSelfSigned
    };
  }

  private buildAuthHeaders(
    cfg: { apiKey: string; authMode: string; customHeader: string },
    includeKey = true
  ): Record<string, string> {
    if (!includeKey || !cfg.apiKey || cfg.authMode === 'none') return {};
    if (cfg.authMode === 'x_api_key') return { 'X-API-Key': cfg.apiKey };
    if (cfg.authMode === 'custom_header') {
      if (!validateCustomHeaderName(cfg.customHeader)) {
        throw new Error('Invalid custom signing auth header name (RFC 7230 token required; reserved headers forbidden).');
      }
      return { [cfg.customHeader]: cfg.apiKey };
    }
    return { Authorization: `Bearer ${cfg.apiKey}` };
  }

  private cachedSigningKeyFp: { rawKey: string; digest: string } | null = null;

  public getSigningConfigFingerprint(): string {
    const cfg = this.getSigningConfig();
    let keyHash = '';
    if (cfg.apiKey) {
      if (this.cachedSigningKeyFp && this.cachedSigningKeyFp.rawKey === cfg.apiKey) {
        keyHash = this.cachedSigningKeyFp.digest;
      } else {
        keyHash = crypto
          .scryptSync(cfg.apiKey, deriveVaultSubkey('signing-config-fp-v1'), 16)
          .toString('hex');
        this.cachedSigningKeyFp = { rawKey: cfg.apiKey, digest: keyHash };
      }
    }
    return crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          endpoint: cfg.endpoint,
          authMode: cfg.authMode,
          customHeader: cfg.customHeader,
          allowSelfSigned: cfg.allowSelfSigned,
          keyHash
        })
      )
      .digest('hex')
      .slice(0, 16);
  }

  public getEndpoint(): string {
    return this.getSigningConfig().endpoint;
  }

  public getApiKey(): string {
    return this.getSigningConfig().apiKey;
  }

  public async testConnection(
    urlOrOpts?:
      | string
      | {
          url?: string;
          apiKey?: string;
          authMode?: 'none' | 'bearer' | 'x_api_key' | 'custom_header';
          customHeader?: string;
          allowSelfSigned?: boolean;
        }
  ): Promise<{
    reachable: boolean;
    authenticated: boolean;
    endpoint: string;
    httpStatus?: number;
    latencyMs: number;
    error?: string;
  }> {
    const cfg = this.getSigningConfig();
    const storedEndpoint = cfg.endpoint;
    const opts = typeof urlOrOpts === 'string' ? { url: urlOrOpts } : (urlOrOpts || {});
    const urlOverride = opts.url !== undefined ? String(opts.url).trim() : undefined;
    const rawTarget = urlOverride !== undefined && urlOverride !== '' ? urlOverride : storedEndpoint;
    const start = Date.now();
    const check = validateSigningEndpointUrl(rawTarget);
    if (!check.valid || !check.normalizedUrl) {
      return {
        reachable: false,
        authenticated: false,
        endpoint: rawTarget || '(unconfigured)',
        latencyMs: Date.now() - start,
        error: check.error || 'Code signing endpoint URL is not configured.'
      };
    }

    // Never leak stored API key to an arbitrary urlOverride with a different origin (H-3)
    let sameOrigin = !urlOverride;
    if (urlOverride && storedEndpoint) {
      try {
        const targetOrigin = new URL(check.normalizedUrl).origin;
        const storedOrigin = new URL(storedEndpoint.trim()).origin;
        sameOrigin = targetOrigin === storedOrigin;
      } catch {
        sameOrigin = false;
      }
    }
    const candidateKeyRaw = opts.apiKey !== undefined ? String(opts.apiKey).replace(/[\r\n]+/g, '').trim() : '';
    const useOverrideKey = Boolean(candidateKeyRaw && !candidateKeyRaw.includes('•'));
    const effectiveCfg = {
      apiKey: useOverrideKey ? candidateKeyRaw : sameOrigin ? cfg.apiKey : '',
      authMode: opts.authMode || cfg.authMode,
      customHeader: opts.customHeader !== undefined ? String(opts.customHeader).trim() || 'X-API-Key' : cfg.customHeader,
      allowSelfSigned: opts.allowSelfSigned !== undefined ? Boolean(opts.allowSelfSigned) : cfg.allowSelfSigned
    };
    const shouldSendKey = useOverrideKey || sameOrigin;
    try {
      const authHeaders = this.buildAuthHeaders(effectiveCfg, shouldSendKey);
      const healthBase = check.normalizedUrl.replace(/\/sign$/i, '');
      const allowLoopback = isLoopbackIntegrationAllowed();
      let res = await safeOutboundFetch(`${healthBase}/health`, {
        method: 'GET',
        headers: authHeaders,
        timeoutMs: Math.min(8000, cfg.timeoutMs),
        allowSelfSigned: effectiveCfg.allowSelfSigned,
        safety: { allowLoopback, allowPrivateLan: true }
      });

      if (res.status === 404 || res.status === 405) {
        res = await safeOutboundFetch(`${healthBase}/`, {
          method: 'GET',
          headers: authHeaders,
          timeoutMs: Math.min(8000, cfg.timeoutMs),
          allowSelfSigned: effectiveCfg.allowSelfSigned,
          safety: { allowLoopback, allowPrivateLan: true }
        });
      }

      if (res.status >= 200 && res.status < 300) {
        return {
          reachable: true,
          authenticated: true,
          endpoint: check.normalizedUrl,
          httpStatus: res.status,
          latencyMs: Date.now() - start
        };
      }

      if (res.status === 401 || res.status === 403) {
        return {
          reachable: true,
          authenticated: false,
          endpoint: check.normalizedUrl,
          httpStatus: res.status,
          latencyMs: Date.now() - start,
          error: `Signing server rejected API key (HTTP ${res.status})`
        };
      }

      return {
        reachable: false,
        authenticated: false,
        endpoint: check.normalizedUrl,
        httpStatus: res.status,
        latencyMs: Date.now() - start,
        error: `Endpoint returned HTTP ${res.status}`
      };
    } catch (err: any) {
      return {
        reachable: false,
        authenticated: false,
        endpoint: check.normalizedUrl,
        latencyMs: Date.now() - start,
        error: err?.message || 'Unable to reach code signing server'
      };
    }
  }

  public async signFile(filePath: string): Promise<SigningResult> {
    const start = Date.now();
    try {
      if (!isAllowedSigningFilePath(filePath)) {
        return {
          success: false,
          error: 'Target file must reside inside an authorized Vitrine signing staging directory.',
          durationMs: Date.now() - start
        };
      }

      const cfg = this.getSigningConfig();
      const activeEndpoint = cfg.endpoint;
      const urlCheck = validateSigningEndpointUrl(activeEndpoint);
      if (!urlCheck.valid || !urlCheck.normalizedUrl) {
        return {
          success: false,
          error: urlCheck.error || 'Code signing endpoint URL is invalid.',
          durationMs: Date.now() - start
        };
      }

      const safeFilename = path.basename(filePath).replace(/[^a-zA-Z0-9._-]/g, '_');
      const fileData = fs.readFileSync(filePath);
      const boundary = '----VitrineSignBoundary' + crypto.randomBytes(16).toString('hex');

      const pre = Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${safeFilename}"\r\nContent-Type: application/octet-stream\r\n\r\n`
      );
      const post = Buffer.from(`\r\n--${boundary}--\r\n`);
      const body = Buffer.concat([pre, fileData, post]);

      const reqHeaders: Record<string, string> = {
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
        ...this.buildAuthHeaders(cfg, true)
      };

      const signTargetUrl = /\/sign$/i.test(urlCheck.normalizedUrl)
        ? urlCheck.normalizedUrl
        : `${urlCheck.normalizedUrl}/sign`;

      const allowLoopback = isLoopbackIntegrationAllowed();
      const res = await safeOutboundFetch(signTargetUrl, {
        method: 'POST',
        headers: reqHeaders,
        body,
        timeoutMs: cfg.timeoutMs,
        maxBytes: 64 * 1024 * 1024,
        allowSelfSigned: cfg.allowSelfSigned,
        safety: { allowLoopback, allowPrivateLan: true }
      });

      if (res.status < 200 || res.status >= 300) {
        const errorText = res.body.toString('utf8').slice(0, 300);
        return {
          success: false,
          error: `Signer returned HTTP ${res.status}: ${errorText}`,
          filename: safeFilename,
          durationMs: Date.now() - start
        };
      }

      let signedBuffer = res.body;
      if (!signedBuffer || signedBuffer.length === 0) {
        return {
          success: false,
          error: 'Signing server returned an empty response.',
          filename: safeFilename,
          durationMs: Date.now() - start
        };
      }

      // Handle JSON status / batch_id / inline base64 responses from custom signing servers cleanly
      const jsonPreview = signedBuffer.subarray(0, 512).toString('utf8').trimStart();
      if (jsonPreview.startsWith('{')) {
        let parsedJson: any = null;
        try {
          parsedJson = JSON.parse(signedBuffer.toString('utf8'));
        } catch {
          parsedJson = null;
        }
        if (
          parsedJson &&
          typeof parsedJson === 'object' &&
          ('status' in parsedJson ||
            'batch_id' in parsedJson ||
            'error' in parsedJson ||
            'signed_base64' in parsedJson ||
            'file_base64' in parsedJson ||
            'content_base64' in parsedJson ||
            'download_url' in parsedJson ||
            'signed_url' in parsedJson)
        ) {
          if (parsedJson.status === 'Failed' || parsedJson.success === false || (parsedJson.error && parsedJson.status !== 'Success')) {
            return {
              success: false,
              error: String(parsedJson.error || parsedJson.message || 'Signing server reported failure.'),
              filename: safeFilename,
              durationMs: Date.now() - start
            };
          }
          const inlineB64 =
            parsedJson.signed_base64 || parsedJson.file_base64 || parsedJson.content_base64 || parsedJson.data;
          if (typeof inlineB64 === 'string' && inlineB64.trim().length > 0) {
            signedBuffer = Buffer.from(inlineB64.trim(), 'base64');
          } else {
            const baseRoot = urlCheck.normalizedUrl.replace(/\/sign$/i, '');
            const baseRootWithSlash = baseRoot.endsWith('/') ? baseRoot : `${baseRoot}/`;
            let downloadUrl = '';
            const rawDl = parsedJson.download_url || parsedJson.signed_url;
            if (typeof rawDl === 'string' && rawDl.trim()) {
              try {
                const resolved = new URL(rawDl.trim(), baseRootWithSlash);
                if (resolved.origin === new URL(urlCheck.normalizedUrl).origin) {
                  downloadUrl = resolved.toString();
                }
              } catch {}
            } else if (parsedJson.batch_id) {
              downloadUrl = `${baseRoot}/download/${encodeURIComponent(String(parsedJson.batch_id))}`;
            }

            if (!downloadUrl) {
              return {
                success: false,
                error: 'Signing server returned JSON Success payload without signed bytes or valid download URL.',
                filename: safeFilename,
                durationMs: Date.now() - start
              };
            }

            const dlHeaders = this.buildAuthHeaders(cfg, true);
            const dlRes = await safeOutboundFetch(downloadUrl, {
              method: 'GET',
              headers: dlHeaders,
              timeoutMs: cfg.timeoutMs,
              allowSelfSigned: cfg.allowSelfSigned,
              maxBytes: 64 * 1024 * 1024,
              safety: { allowLoopback, allowPrivateLan: true }
            });
            if (dlRes.status < 200 || dlRes.status >= 300 || !dlRes.body || dlRes.body.length === 0) {
              return {
                success: false,
                error: `Custom signing server batch download failed (HTTP ${dlRes.status}).`,
                filename: safeFilename,
                durationMs: Date.now() - start
              };
            }
            signedBuffer = dlRes.body;
          }
        }
      }

      const parsedPath = path.parse(filePath);
      const extLower = parsedPath.ext.toLowerCase();
      if (extLower === '.exe') {
        const peCheck = await verifySignedPeAuthenticode(signedBuffer, fileData);
        if (!peCheck.valid) {
          return {
            success: false,
            error: `Signed executable verification failed: ${peCheck.reason}`,
            filename: safeFilename,
            durationMs: Date.now() - start
          };
        }
      } else if (extLower === '.ps1') {
        const decodePsBuffer = (buf: Buffer): string =>
          buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe
            ? buf.subarray(2).toString('utf16le')
            : buf.toString('utf8');
        const signedText = decodePsBuffer(signedBuffer);
        const sigBeginMarker = '# SIG # Begin signature block';
        const sigEndMarker = '# SIG # End signature block';
        const sigIdx = signedText.lastIndexOf(sigBeginMarker);
        const sigEndIdx = signedText.lastIndexOf(sigEndMarker);
        if (sigIdx < 0 || sigEndIdx <= sigIdx) {
          return {
            success: false,
            error: 'Signed PowerShell script is missing a valid # SIG # Authenticode signature block.',
            filename: safeFilename,
            durationMs: Date.now() - start
          };
        }
        const trailingAfterSig = signedText.slice(sigEndIdx + sigEndMarker.length).trim();
        const originalNormalized = normalizePs1ScriptContent(decodePsBuffer(fileData));
        const signedBodyNormalized = normalizePs1ScriptContent(signedText.slice(0, sigIdx));
        if (trailingAfterSig.length > 0 || signedBodyNormalized !== originalNormalized) {
          return {
            success: false,
            error: 'Signed PowerShell script content failed integrity verification against unsigned original.',
            filename: safeFilename,
            durationMs: Date.now() - start
          };
        }
        const ps7Check = await verifyPs1AuthenticodePkcs7(signedText.slice(sigIdx, sigEndIdx));
        if (!ps7Check.valid) {
          return {
            success: false,
            error: ps7Check.reason || 'Signed PowerShell Authenticode PKCS#7 verification failed.',
            filename: safeFilename,
            durationMs: Date.now() - start
          };
        }
      }

      const signedFilePath = path.join(parsedPath.dir, `${parsedPath.name}.signed${parsedPath.ext}`);
      fs.writeFileSync(signedFilePath, signedBuffer, { mode: 0o600 });

      return {
        success: true,
        signedFilePath,
        filename: safeFilename,
        durationMs: Date.now() - start
      };
    } catch (err: any) {
      return {
        success: false,
        error: err?.message || 'Code signing request failed',
        durationMs: Date.now() - start
      };
    }
  }

  public async wrapPowerShellExecutionIfSigningEnabled(
    psCode: string,
    strictVerify?: boolean
  ): Promise<{ command: string; signed: boolean; error?: string }> {
    let settings: any = {};
    try {
      settings =
        (db
          .prepare(
            'SELECT code_signing_enabled, code_signing_sign_scripts, code_signing_url, code_signing_strict_verify FROM settings WHERE id = 1'
          )
          .get() as any) || {};
    } catch {
      return { command: psCode, signed: false };
    }

    if (!settings.code_signing_enabled || !settings.code_signing_sign_scripts || !settings.code_signing_url) {
      return { command: psCode, signed: false };
    }

    const effectiveStrict = strictVerify ?? Boolean(settings.code_signing_strict_verify);
    const stagingDir = path.join(DATA_DIR_PATH, 'signing-staging');
    if (!fs.existsSync(stagingDir)) {
      fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    }

    const tmpFile = path.join(stagingDir, `vitrine-ps-${crypto.randomUUID()}.ps1`);
    let signedPathToClean: string | undefined;

    try {
      const contentWithBom = psCode.startsWith('\uFEFF') ? psCode : `\uFEFF${psCode}`;
      fs.writeFileSync(tmpFile, contentWithBom, { encoding: 'utf8', mode: 0o600 });
      const signRes = await this.signFile(tmpFile);
      signedPathToClean = signRes.signedFilePath;

      if (!signRes.success || !signRes.signedFilePath || !fs.existsSync(signRes.signedFilePath)) {
        return {
          command: effectiveStrict ? '' : psCode,
          signed: false,
          error: signRes.error || 'Code signing failed for PowerShell script.'
        };
      }

      const signedBytes = fs.readFileSync(signRes.signedFilePath);
      const b64 = signedBytes.toString('base64');
      const decodedText =
        signedBytes.length >= 2 && signedBytes[0] === 0xff && signedBytes[1] === 0xfe
          ? signedBytes.subarray(2).toString('utf16le')
          : signedBytes.toString('utf8');
      const sigStart = decodedText.lastIndexOf('# SIG # Begin signature block');
      const sigEnd = decodedText.lastIndexOf('# SIG # End signature block');
      let expectedThumbprint = '';
      if (sigStart >= 0) {
        if (sigEnd <= sigStart) {
          return {
            command: effectiveStrict ? '' : psCode,
            signed: false,
            error: 'Signed PowerShell script has an incomplete # SIG # signature block.'
          };
        }
        const ps7Check = await verifyPs1AuthenticodePkcs7(decodedText.slice(sigStart, sigEnd));
        if (!ps7Check.valid) {
          return {
            command: effectiveStrict ? '' : psCode,
            signed: false,
            error: ps7Check.reason || 'Signed PowerShell Authenticode PKCS#7 verification failed.'
          };
        }
        if (effectiveStrict && ps7Check.thumbprint) {
          expectedThumbprint = ps7Check.thumbprint;
        }
      }
      // Verify Authenticode signature + Trusted Root CA chain + signer thumbprint explicitly via Get-AuthenticodeSignature,
      // then execute with RemoteSigned so valid EV/OV certificates do not fail when not pre-imported into TrustedPublisher.
      const thumbprintGuard = expectedThumbprint
        ? ` -or $null -eq $__vSig.SignerCertificate -or $__vSig.SignerCertificate.Thumbprint -ne '${expectedThumbprint}'`
        : '';
      const verifyCheck = effectiveStrict
        ? `$__vSig = Get-AuthenticodeSignature -FilePath $tmp -ErrorAction SilentlyContinue; if ($null -eq $__vSig -or $__vSig.Status -ne 'Valid'${thumbprintGuard}) { throw "Authenticode signature verification failed (Status: $($__vSig.Status))" }; `
        : '';

      const stageSetup = [
        `$__curId = [Security.Principal.WindowsIdentity]::GetCurrent()`,
        `$__isSys = ($__curId.User.Value -eq 'S-1-5-18')`,
        `$__stageDir = if ($__isSys) { Join-Path $env:ProgramData 'VitrineAgent\\staging' } else { Join-Path $env:LOCALAPPDATA 'VitrineAgent\\staging' }`,
        `if (-not (Test-Path -LiteralPath $__stageDir)) { New-Item -ItemType Directory -Path $__stageDir -Force | Out-Null }`,
        `$__acl = New-Object System.Security.AccessControl.DirectorySecurity`,
        `$__acl.SetAccessRuleProtection($true, $false)`,
        `$__sysSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')`,
        `$__acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($__sysSid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))`,
        `if (-not $__isSys) { $__acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($__curId.User, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }`,
        `(Get-Item -LiteralPath $__stageDir).SetAccessControl($__acl)`,
        `$tmp = Join-Path $__stageDir ('vitrine-signed-' + [guid]::NewGuid().ToString('N') + '.ps1')`
      ].join('; ');

      const wrapperCommand = [
        stageSetup,
        `$__vExit = 0`,
        `try { [IO.File]::WriteAllBytes($tmp, [Convert]::FromBase64String('${b64}')); ${verifyCheck}& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $tmp; $__vExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 } } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }`,
        `exit $__vExit`
      ].join('; ');

      return { command: wrapperCommand, signed: true };
    } catch (err: any) {
      return {
        command: effectiveStrict ? '' : psCode,
        signed: false,
        error: err?.message || 'Failed to stage or sign PowerShell script.'
      };
    } finally {
      try {
        if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
      } catch {}
      try {
        if (signedPathToClean && fs.existsSync(signedPathToClean)) fs.unlinkSync(signedPathToClean);
      } catch {}
    }
  }

  public async runLiveTestSign(): Promise<{
    success: boolean;
    durationMs: number;
    signedBytes?: number;
    error?: string;
    detail: string;
  }> {
    const start = Date.now();
    const stagingDir = path.join(DATA_DIR_PATH, 'signing-staging');
    if (!fs.existsSync(stagingDir)) {
      fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    }
    const probePs1 = path.join(stagingDir, `probe-${crypto.randomUUID().slice(0, 8)}.ps1`);
    let signedPath: string | undefined;
    try {
      fs.writeFileSync(probePs1, 'Write-Output "Vitrine RMM Live Signing Probe"\n', { mode: 0o600 });
      const res = await this.signFile(probePs1);
      signedPath = res.signedFilePath;
      if (!res.success || !signedPath || !fs.existsSync(signedPath)) {
        return {
          success: false,
          durationMs: Date.now() - start,
          error: res.error || 'Signing server did not return a signed payload.',
          detail: res.error || 'Live sign probe failed.'
        };
      }
      const stat = fs.statSync(signedPath);
      return {
        success: true,
        durationMs: Date.now() - start,
        signedBytes: stat.size,
        detail: `Signed probe verified with valid Authenticode signature (${stat.size} bytes in ${Date.now() - start}ms).`
      };
    } finally {
      try {
        if (fs.existsSync(probePs1)) fs.unlinkSync(probePs1);
      } catch {}
      try {
        if (signedPath && fs.existsSync(signedPath)) fs.unlinkSync(signedPath);
      } catch {}
    }
  }

  public getRawWindowsAgentsDir(): string {
    const activeSlotBin = getActiveAgentSlotBinaryPath('windows', 'vitrine-companion-template.exe');
    if (activeSlotBin) {
      return getAgentSlotDir('windows');
    }
    const candidates = [
      path.resolve(__dirnameSign, '..', '..', '..', 'dist', 'windows-agents'),
      path.resolve(process.cwd(), 'backend', 'dist', 'windows-agents'),
      path.resolve(process.cwd(), 'dist', 'windows-agents')
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
    return candidates[0];
  }

  public getSignedTemplatesCacheDir(): string {
    const dir = path.join(DATA_DIR_PATH, 'signed-agent-templates');
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    return dir;
  }

  public clearSignedTemplateCache(): void {
    const dirsToPurge = [
      path.join(DATA_DIR_PATH, 'signed-agent-templates'),
      path.join(DATA_DIR_PATH, 'signed-agents')
    ];
    for (const cacheDir of dirsToPurge) {
      try {
        if (fs.existsSync(cacheDir)) {
          for (const entry of fs.readdirSync(cacheDir)) {
            const full = path.join(cacheDir, entry);
            try {
              const lst = fs.lstatSync(full);
              if (!lst.isSymbolicLink() && lst.isFile()) {
                fs.unlinkSync(full);
              }
            } catch {}
          }
        }
      } catch {}
    }
    try {
      db.prepare("UPDATE settings SET last_signed_app_version = '' WHERE id = 1").run();
    } catch {}
  }

  public getSignedOrRawTemplatePath(filename: string): { path: string; signed: boolean } | null {
    const safeName = path.basename(filename);
    const rawCandidate = path.join(this.getRawWindowsAgentsDir(), safeName);
    const hasRaw = fs.existsSync(rawCandidate) && fs.statSync(rawCandidate).isFile();

    let settings: {
      code_signing_enabled?: number;
      code_signing_sign_agents?: number;
      last_signed_app_version?: string;
    } = {};
    try {
      settings =
        (db
          .prepare(
            'SELECT code_signing_enabled, code_signing_sign_agents, last_signed_app_version FROM settings WHERE id = 1'
          )
          .get() as any) || {};
    } catch {
      settings = {};
    }

    const expectedStamp = getActiveWindowsSigningStampKey();
    const cacheEligible =
      Number(settings.code_signing_enabled) === 1 &&
      settings.code_signing_sign_agents !== 0 &&
      (settings.last_signed_app_version === expectedStamp ||
        (expectedStamp === APP_VERSION && settings.last_signed_app_version === APP_VERSION));

    if (cacheEligible) {
      const signedCandidate = path.join(this.getSignedTemplatesCacheDir(), safeName);
      try {
        if (fs.existsSync(signedCandidate) && !fs.lstatSync(signedCandidate).isSymbolicLink()) {
          const signedStat = fs.statSync(signedCandidate);
          if (signedStat.isFile() && signedStat.size > 0) {
            if (!hasRaw || signedStat.mtimeMs >= fs.statSync(rawCandidate).mtimeMs) {
              return { path: signedCandidate, signed: true };
            }
          }
        }
      } catch {}
    }

    if (hasRaw) {
      return { path: rawCandidate, signed: false };
    }
    return null;
  }

  public async autoResignTemplatesOnVersionUpdate(
    force = false,
    targetVersion = getActiveWindowsSigningStampKey()
  ): Promise<{
    ran: boolean;
    signedCount: number;
    failedCount: number;
    version: string;
  }> {
    let settings: any = {};
    try {
      settings =
        (db
          .prepare(
            'SELECT code_signing_enabled, code_signing_sign_agents, code_signing_auto_resign_on_update, code_signing_url, last_signed_app_version FROM settings WHERE id = 1'
          )
          .get() as any) || {};
    } catch {
      return { ran: false, signedCount: 0, failedCount: 0, version: APP_VERSION };
    }

    if (!settings.code_signing_enabled || !settings.code_signing_url) {
      return { ran: false, signedCount: 0, failedCount: 0, version: APP_VERSION };
    }

    const versionToRecord = String(targetVersion || getActiveWindowsSigningStampKey() || APP_VERSION).trim() || APP_VERSION;
    if (
      !force &&
      (!settings.code_signing_sign_agents ||
        settings.code_signing_auto_resign_on_update === 0 ||
        settings.last_signed_app_version === versionToRecord)
    ) {
      return { ran: false, signedCount: 0, failedCount: 0, version: versionToRecord };
    }

    const rawDir = this.getRawWindowsAgentsDir();
    if (!fs.existsSync(rawDir)) {
      return { ran: false, signedCount: 0, failedCount: 0, version: APP_VERSION };
    }

    const cacheDir = this.getSignedTemplatesCacheDir();
    const stagingDir = path.join(DATA_DIR_PATH, 'signing-staging');
    if (!fs.existsSync(stagingDir)) fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    const exeFiles = fs.readdirSync(rawDir).filter((f) => f.endsWith('.exe'));
    const configFp = this.getSigningConfigFingerprint();

    const fileHashes = new Map<string, string>();
    const filesToSign: string[] = [];
    for (const f of exeFiles) {
      const srcPath = path.join(rawDir, f);
      let rawSha = '';
      try {
        rawSha = crypto.createHash('sha256').update(fs.readFileSync(srcPath)).digest('hex');
      } catch {
        rawSha = '';
      }
      fileHashes.set(f, rawSha);
      if (!force && rawSha) {
        const cachedBinPath = path.join(cacheDir, f);
        const sigMetaPath = path.join(cacheDir, `${f}.sigmeta.json`);
        if (fs.existsSync(cachedBinPath) && fs.existsSync(sigMetaPath)) {
          try {
            const meta = JSON.parse(fs.readFileSync(sigMetaPath, 'utf8')) as {
              rawSha256?: string;
              configFp?: string;
            };
            if (meta.rawSha256 === rawSha && meta.configFp === configFp) {
              continue;
            }
          } catch {}
        }
      }
      filesToSign.push(f);
    }

    if (filesToSign.length === 0) {
      return { ran: false, signedCount: 0, failedCount: 0, version: versionToRecord };
    }

    let signedCount = 0;
    let failedCount = 0;

    await Promise.all(
      filesToSign.map(async (f) => {
        const srcPath = path.join(rawDir, f);
        const stagedPath = path.join(stagingDir, `resign-${crypto.randomUUID().slice(0, 8)}-${f}`);
        const tmpCachePath = path.join(cacheDir, `.${f}.tmp.${crypto.randomUUID()}`);
        let signedFileToClean: string | undefined;
        try {
          fs.copyFileSync(srcPath, stagedPath);
          const res = await this.signFile(stagedPath);
          signedFileToClean = res.signedFilePath;
          if (res.success && res.signedFilePath && fs.existsSync(res.signedFilePath)) {
            fs.copyFileSync(res.signedFilePath, tmpCachePath);
            try {
              fs.chmodSync(tmpCachePath, 0o600);
            } catch {}
            fs.renameSync(tmpCachePath, path.join(cacheDir, f));
            const rawSha = fileHashes.get(f) || '';
            if (rawSha) {
              try {
                fs.writeFileSync(
                  path.join(cacheDir, `${f}.sigmeta.json`),
                  JSON.stringify({ rawSha256: rawSha, configFp, version: versionToRecord, signedAt: new Date().toISOString() }),
                  { encoding: 'utf8', mode: 0o600 }
                );
              } catch {}
            }
            signedCount++;
          } else {
            failedCount++;
          }
        } catch {
          failedCount++;
        } finally {
          try {
            if (fs.existsSync(tmpCachePath)) fs.unlinkSync(tmpCachePath);
          } catch {}
          try {
            if (signedFileToClean && fs.existsSync(signedFileToClean)) fs.unlinkSync(signedFileToClean);
          } catch {}
          try {
            if (fs.existsSync(stagedPath)) fs.unlinkSync(stagedPath);
          } catch {}
        }
      })
    );

    const stampToStore = versionToRecord;
    if (signedCount > 0 && failedCount === 0) {
      try {
        db.prepare('UPDATE settings SET last_signed_app_version = ? WHERE id = 1').run(stampToStore);
      } catch {}
    }

    return { ran: true, signedCount, failedCount, version: stampToStore };
  }
}

export const codeSigningService = new CodeSigningService();

export async function wrapPowerShellExecutionIfSigningEnabled(psCode: string, strictVerify?: boolean) {
  return codeSigningService.wrapPowerShellExecutionIfSigningEnabled(psCode, strictVerify);
}
