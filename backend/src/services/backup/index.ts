import fs from 'fs';
import path from 'path';
import util from 'util';
import zlib from 'zlib';
import crypto from 'crypto';
import { invalidateUpdateSigningKeyCache } from '../agent/updateSigning.js';
import { bumpAuthEpoch } from '../auth/index.js';

const UPDATE_SIGNING_KEY_FILENAME = 'agent-update-signing.key';
import { PassThrough, Readable, Transform, Writable } from 'stream';
import { pipeline } from 'stream/promises';
import {
  db,
  getRawDatabaseHandle,
  DATA_DIR_PATH,
  TMP_DIR_PATH,
  BRANDING_DIR_PATH,
  DB_FILE_PATH,
  APP_VERSION,
  APP_SCHEMA_VERSION,
  APP_INSTALLED_COMMIT,
  closeDatabase,
  reopenDatabase,
  runDatabaseMigrations,
  syncDeviceFtsIndex
} from '../../db/index.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  encryptBufferAesGcm,
  encryptBufferAesGcmAsync,
  decryptBufferAesGcm,
  decryptBufferAesGcmAsync,
  isEncryptedArchiveBuffer,
  isStreamingEncryptedArchiveBuffer,
  createStreamingEncryptStream,
  createStreamingDecryptStream,
  decryptBufferVrmmenc2,
  reloadVaultMasterKey,
  safeOutboundFetch
} from '../vault/index.js';

const MAX_GUNZIP_BYTES = 256 * 1024 * 1024; // 256 MiB anti-gzip-bomb limit
const ALLOWED_BRANDING_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.ico']);
const gzipAsync = util.promisify(zlib.gzip);
const gunzipAsync = util.promisify(zlib.gunzip);

function isLoopbackIntegrationAllowed(): boolean {
  return process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true';
}

function readConfiguredEnvMasterKeyForArchive(): string {
  const keyFilePath = process.env.VITRINE_MASTER_KEY_FILE?.trim();
  if (keyFilePath) {
    try {
      if (fs.existsSync(keyFilePath)) {
        const fileVal = fs.readFileSync(keyFilePath, 'utf8').trim();
        if (fileVal.length >= 16) return fileVal;
      }
    } catch {}
  }
  return (
    (process.env.VITRINE_MASTER_KEY && process.env.VITRINE_MASTER_KEY.trim()) ||
    (process.env.LAPS_MASTER_SECRET && process.env.LAPS_MASTER_SECRET.trim()) ||
    ''
  );
}

function deriveArchiveVaultKeys(vaultKeyJson: string): Buffer[] {
  const keys: Buffer[] = [];
  try {
    const parsedVk = JSON.parse(vaultKeyJson);
    const masterHex = parsedVk?.masterSecretHex || parsedVk?.masterKeyHex;
    if (typeof masterHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(masterHex)) {
      return keys;
    }
    if (typeof parsedVk?.kdfSaltHex === 'string' && /^[0-9a-fA-F]+$/.test(parsedVk.kdfSaltHex) && parsedVk.kdfSaltHex.length % 2 === 0) {
      keys.push(crypto.scryptSync(masterHex, Buffer.from(parsedVk.kdfSaltHex, 'hex'), 32));
    }
    const envMaster = readConfiguredEnvMasterKeyForArchive();
    if (envMaster.length >= 16) {
      const detSalt = crypto.createHash('sha256').update('vitrine-rmm-env-master-key-salt-v2').digest().subarray(0, 16);
      keys.push(crypto.scryptSync(envMaster, detSalt, 32));
      if (typeof parsedVk?.kdfSaltHex === 'string' && /^[0-9a-fA-F]+$/.test(parsedVk.kdfSaltHex) && parsedVk.kdfSaltHex.length % 2 === 0) {
        keys.push(crypto.scryptSync(envMaster, Buffer.from(parsedVk.kdfSaltHex, 'hex'), 32));
      }
    }
    keys.push(Buffer.from(masterHex, 'hex'));
  } catch {}
  return keys;
}

function decryptVaultValueInMemory(stored: string, candidateKeys: Buffer[]): string | null {
  if (!stored) return null;
  let ivHex = '';
  let tagHex = '';
  let cipherHex = '';
  if (stored.startsWith('enc:v1:')) {
    const parts = stored.split(':');
    if (parts.length !== 5) return null;
    [, , ivHex, tagHex, cipherHex] = parts;
  } else {
    const parts = stored.split(':');
    if (
      parts.length === 3 &&
      /^[0-9a-fA-F]{24}$/.test(parts[0]) &&
      /^[0-9a-fA-F]{32}$/.test(parts[1]) &&
      /^[0-9a-fA-F]+$/.test(parts[2])
    ) {
      [ivHex, tagHex, cipherHex] = parts;
    } else {
      return null;
    }
  }
  for (const key of candidateKeys) {
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'), { authTagLength: 16 });
      decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
      return Buffer.concat([decipher.update(Buffer.from(cipherHex, 'hex')), decipher.final()]).toString('utf8');
    } catch {}
  }
  return null;
}

function writeFileAtomicallySync(targetPath: string, content: string | Buffer, mode = 0o600): void {
  const tmpPath = `${targetPath}.tmp.${crypto.randomUUID()}`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: typeof content === 'string' ? 'utf8' : undefined, mode });
    try {
      fs.chmodSync(tmpPath, mode);
    } catch {}
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

async function writeFileAtomicallyAsync(targetPath: string, content: string | Buffer, mode = 0o600): Promise<void> {
  const tmpPath = `${targetPath}.tmp.${crypto.randomUUID()}`;
  try {
    await fs.promises.writeFile(tmpPath, content, { encoding: typeof content === 'string' ? 'utf8' : undefined, mode });
    try {
      await fs.promises.chmod(tmpPath, mode);
    } catch {}
    await fs.promises.rename(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) await fs.promises.unlink(tmpPath);
    } catch {}
    throw err;
  }
}

function resolveOffsiteRegion(configuredRegion?: string | null, endpointUrl?: string | null): string {
  const explicit = (configuredRegion || '').trim();
  if (explicit && /^[a-z0-9-]+$/i.test(explicit)) {
    return explicit;
  }
  if (endpointUrl) {
    try {
      const host = new URL(endpointUrl.trim()).hostname.toLowerCase();
      const s3Match =
        host.match(/(?:^|\.)s3[.-]([a-z0-9-]+)\.amazonaws\.com$/i) ||
        host.match(/^([a-z0-9-]+)\.digitaloceanspaces\.com$/i) ||
        host.match(/^s3\.([a-z0-9-]+)\.backblazeb2\.com$/i);
      if (s3Match && s3Match[1] && s3Match[1] !== 'accelerate' && s3Match[1] !== 'dualstack') {
        return s3Match[1];
      }
    } catch {}
  }
  return 'us-east-1';
}

function decodeXmlEntities(raw: string): string {
  if (!raw) return '';
  return raw
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
}

let beforeDbCloseHook: (() => void | Promise<void>) | null = null;
let afterDbReopenHook: (() => void | Promise<void>) | null = null;

export function registerDatabaseSwapHooks(
  onBeforeClose: () => void | Promise<void>,
  onAfterReopen: () => void | Promise<void>
): void {
  beforeDbCloseHook = onBeforeClose;
  afterDbReopenHook = onAfterReopen;
}

export function isSafeRasterMagicBytes(buf: Buffer, ext: string): boolean {
  if (!buf || buf.length < 4) return false;
  const normalizedExt = ext.toLowerCase();
  if (normalizedExt === '.png') {
    return (
      buf.length >= 8 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a
    );
  }
  if (normalizedExt === '.jpg' || normalizedExt === '.jpeg') {
    return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  }
  if (normalizedExt === '.webp') {
    return (
      buf.length >= 12 &&
      buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buf.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }
  if (normalizedExt === '.ico') {
    return buf[0] === 0x00 && buf[1] === 0x00 && (buf[2] === 0x01 || buf[2] === 0x02) && buf[3] === 0x00;
  }
  return false;
}

function isAllowedMeshConfigPath(candidatePath?: string | null): boolean {
  if (!candidatePath) return false;
  try {
    const resolved = fs.realpathSync(candidatePath);
    if (path.basename(resolved) !== 'config.json') return false;
    const allowedRoots = [
      '/opt/meshcentral',
      '/var/lib/meshcentral',
      path.resolve(process.cwd(), 'dev-meshcentral'),
      path.resolve(process.cwd(), '../dev-meshcentral')
    ];
    return allowedRoots.some((root) => {
      try {
        const realRoot = fs.existsSync(root) ? fs.realpathSync(root) : path.resolve(root);
        return resolved.startsWith(realRoot + path.sep);
      } catch {
        return false;
      }
    });
  } catch {
    return false;
  }
}

export interface BackupManifest {
  format?: string;
  formatVersion?: number;
  backupId: string;
  filename: string;
  createdAt: string;
  triggerType: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore' | 'uploaded';
  appVersion: string;
  gitCommit: string;
  schemaVersion?: number;
  dbSchemaVersion: number;
  includesBranding: boolean;
  includesMeshConfig: boolean;
  encrypted: boolean;
  notes?: string;
  deviceCount?: number;
  tables?: Record<string, number>;
  tableCounts: {
    tenants: number;
    devices: number;
    policies: number;
    lapsVault: number;
    meshServers: number;
  };
  sha256Hash: string;
}

// ============================================================================
// Dependency-Free Streaming USTAR/PAX Tar Writer & Hardened Extractor
// ============================================================================
const TAR_BLOCK_SIZE = 512;
const MAX_TAR_ENTRIES = 10_000;
const MAX_TAR_METADATA_ENTRY_BYTES = 16 * 1024 * 1024;
const MAX_TAR_PAX_BYTES = 64 * 1024;
const TAR_ZERO_TRAILER = Buffer.alloc(TAR_BLOCK_SIZE * 2);

function isGzipMagicBuffer(buf: Buffer): boolean {
  return Buffer.isBuffer(buf) && buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b;
}

function validateSafeTarEntryPath(rawName: string): string {
  if (typeof rawName !== 'string' || !rawName) {
    throw new Error('Tar archive contains an empty entry path.');
  }
  if (/[\x00-\x1f\x7f\\]/.test(rawName)) {
    throw new Error(`Tar entry path contains unsafe control or backslash characters: ${rawName}`);
  }
  if (rawName.startsWith('/') || /^[a-zA-Z]:/.test(rawName)) {
    throw new Error(`Tar entry path must be relative: ${rawName}`);
  }
  let clean = rawName.replace(/\/+$/, '');
  if (clean.startsWith('./')) {
    clean = clean.slice(2);
  }
  if (!clean || clean === '.' || clean === '..') {
    throw new Error(`Tar entry path is invalid: ${rawName}`);
  }
  const parts = clean.split('/');
  for (const seg of parts) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`Tar entry path traversal rejected: ${rawName}`);
    }
  }
  return parts.join('/');
}

function computeUstarHeaderChecksum(block: Buffer): number {
  let sum = 0;
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
    sum += i >= 148 && i < 156 ? 0x20 : block[i];
  }
  return sum;
}

function writeOctalField(block: Buffer, offset: number, length: number, value: number): void {
  const digits = length - 1;
  const octal = Math.max(0, Math.floor(value)).toString(8).padStart(digits, '0');
  if (octal.length > digits) {
    throw new Error(`Tar numeric field overflow (${value}) for ${length}-byte octal slot.`);
  }
  block.write(octal, offset, digits, 'ascii');
  block[offset + digits] = 0;
}

function formatPaxRecord(key: string, value: string): Buffer {
  const body = ` ${key}=${value}\n`;
  const bodyBytes = Buffer.byteLength(body, 'utf8');
  let totalLen = bodyBytes + 1;
  while (true) {
    const nextLen = String(totalLen).length + bodyBytes;
    if (nextLen === totalLen) break;
    totalLen = nextLen;
  }
  return Buffer.from(`${totalLen}${body}`, 'utf8');
}

function buildSingleUstarBlock(params: {
  name: string;
  prefix?: string;
  size: number;
  mode: number;
  typeflag: '0' | '5' | 'x';
  mtimeSec: number;
}): Buffer {
  const block = Buffer.alloc(TAR_BLOCK_SIZE, 0);
  const nameBuf = Buffer.from(params.name, 'utf8');
  if (nameBuf.length > 100) {
    throw new Error(`USTAR name exceeds 100 bytes: ${params.name}`);
  }
  nameBuf.copy(block, 0);

  if (params.prefix) {
    const prefixBuf = Buffer.from(params.prefix, 'utf8');
    if (prefixBuf.length > 155) {
      throw new Error(`USTAR prefix exceeds 155 bytes: ${params.prefix}`);
    }
    prefixBuf.copy(block, 345);
  }

  writeOctalField(block, 100, 8, params.mode);
  writeOctalField(block, 108, 8, 0);
  writeOctalField(block, 116, 8, 0);
  writeOctalField(block, 124, 12, params.size);
  writeOctalField(block, 136, 12, params.mtimeSec);
  block.fill(0x20, 148, 156);
  block[156] = params.typeflag.charCodeAt(0);
  block.write('ustar\0', 257, 6, 'ascii');
  block.write('00', 263, 2, 'ascii');
  writeOctalField(block, 329, 8, 0);
  writeOctalField(block, 337, 8, 0);

  const checksum = computeUstarHeaderChecksum(block);
  const chkStr = checksum.toString(8).padStart(6, '0');
  block.write(chkStr, 148, 6, 'ascii');
  block[154] = 0;
  block[155] = 0x20;
  return block;
}

function splitUstarPath(entryPath: string): { prefix: string; name: string } | null {
  const fullBytes = Buffer.byteLength(entryPath, 'utf8');
  if (fullBytes <= 100) {
    return { prefix: '', name: entryPath };
  }
  if (fullBytes > 256) return null;
  let idx = entryPath.indexOf('/');
  while (idx !== -1) {
    const prefix = entryPath.slice(0, idx);
    const name = entryPath.slice(idx + 1);
    if (prefix && name && Buffer.byteLength(prefix, 'utf8') <= 155 && Buffer.byteLength(name, 'utf8') <= 100) {
      return { prefix, name };
    }
    idx = entryPath.indexOf('/', idx + 1);
  }
  return null;
}

function encodeUstarEntryBlocks(entryPath: string, size: number, mode: number, mtimeSec: number): Buffer[] {
  const safePath = validateSafeTarEntryPath(entryPath);
  const blocks: Buffer[] = [];
  const split = splitUstarPath(safePath);
  const needsPaxForSize = size > 0o77777777777;
  const needsPaxForPath = !split;

  if (needsPaxForPath || needsPaxForSize) {
    const paxParts: Buffer[] = [];
    if (needsPaxForPath) paxParts.push(formatPaxRecord('path', safePath));
    if (needsPaxForSize) paxParts.push(formatPaxRecord('size', String(size)));
    const paxData = Buffer.concat(paxParts);
    const paxPlaceholder = `PaxHeader/${path.posix.basename(safePath).slice(0, 60)}`;
    blocks.push(
      buildSingleUstarBlock({
        name: paxPlaceholder,
        size: paxData.length,
        mode: 0o644,
        typeflag: 'x',
        mtimeSec
      })
    );
    blocks.push(paxData);
    const paxPad = (TAR_BLOCK_SIZE - (paxData.length % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE;
    if (paxPad > 0) blocks.push(Buffer.alloc(paxPad, 0));
  }

  const headerName = split ? split.name : safePath.slice(-100);
  const headerPrefix = split ? split.prefix : '';
  blocks.push(
    buildSingleUstarBlock({
      name: headerName,
      prefix: headerPrefix,
      size: needsPaxForSize ? 0 : size,
      mode,
      typeflag: '0',
      mtimeSec
    })
  );
  return blocks;
}

function parseTarNumber(buf: Buffer): number {
  if (buf.length > 0 && (buf[0] & 0x80) !== 0) {
    let val = buf[0] & 0x7f;
    for (let i = 1; i < buf.length; i++) {
      val = val * 256 + buf[i];
    }
    return val;
  }
  const raw = buf.toString('ascii').replace(/\0.*$/, '').trim();
  if (!raw) return 0;
  if (!/^[0-7]+$/.test(raw)) {
    throw new Error(`Invalid octal field in tar header: '${raw}'`);
  }
  return parseInt(raw, 8);
}

function parsePaxRecords(paxBuf: Buffer): { path?: string; size?: number } {
  const txt = paxBuf.toString('utf8');
  let offset = 0;
  const result: { path?: string; size?: number } = {};
  while (offset < paxBuf.length) {
    const lineEnd = paxBuf.indexOf(0x0a, offset);
    if (lineEnd === -1) {
      throw new Error('Malformed PAX extended header record.');
    }
    const lineBuf = paxBuf.subarray(offset, lineEnd + 1);
    const spaceIdx = lineBuf.indexOf(0x20);
    if (spaceIdx <= 0) {
      throw new Error('Malformed PAX extended header length prefix.');
    }
    const declaredLen = parseInt(lineBuf.subarray(0, spaceIdx).toString('ascii'), 10);
    if (!Number.isFinite(declaredLen) || declaredLen !== lineBuf.length) {
      // Allow multi-byte length check against paxBuf directly
      if (!Number.isFinite(declaredLen) || declaredLen <= spaceIdx + 2 || offset + declaredLen > paxBuf.length) {
        throw new Error(`Invalid PAX record length in tar header (${txt.slice(0, 64)}).`);
      }
      const recordStr = paxBuf.subarray(offset + spaceIdx + 1, offset + declaredLen - 1).toString('utf8');
      const eqIdx = recordStr.indexOf('=');
      if (eqIdx > 0) {
        const k = recordStr.slice(0, eqIdx);
        const v = recordStr.slice(eqIdx + 1);
        if (k === 'linkpath') {
          throw new Error('Tar archive PAX linkpath override is prohibited.');
        }
        if (k === 'path') result.path = validateSafeTarEntryPath(v);
        if (k === 'size') {
          const parsedSize = Number(v);
          if (!Number.isSafeInteger(parsedSize) || parsedSize < 0) {
            throw new Error(`Invalid PAX entry size: ${v}`);
          }
          result.size = parsedSize;
        }
      }
      offset += declaredLen;
      continue;
    }
    const recordStr = lineBuf.subarray(spaceIdx + 1, lineBuf.length - 1).toString('utf8');
    const eqIdx = recordStr.indexOf('=');
    if (eqIdx > 0) {
      const k = recordStr.slice(0, eqIdx);
      const v = recordStr.slice(eqIdx + 1);
      if (k === 'linkpath') {
        throw new Error('Tar archive PAX linkpath override is prohibited.');
      }
      if (k === 'path') result.path = validateSafeTarEntryPath(v);
      if (k === 'size') {
        const parsedSize = Number(v);
        if (!Number.isSafeInteger(parsedSize) || parsedSize < 0) {
          throw new Error(`Invalid PAX entry size: ${v}`);
        }
        result.size = parsedSize;
      }
    }
    offset += lineBuf.length;
  }
  return result;
}

interface ParsedUstarHeader {
  isZero: boolean;
  typeflag: string;
  entryPath: string;
  size: number;
}

function parseUstarHeader(block: Buffer, paxOverride: { path?: string; size?: number } | null): ParsedUstarHeader {
  let allZero = true;
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
    if (block[i] !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero) {
    return { isZero: true, typeflag: '', entryPath: '', size: 0 };
  }

  const expectedChk = parseTarNumber(block.subarray(148, 156));
  const actualChk = computeUstarHeaderChecksum(block);
  if (expectedChk !== actualChk) {
    throw new Error('Invalid USTAR tar header checksum.');
  }

  const rawType = block[156] === 0 ? '0' : String.fromCharCode(block[156]);
  if (rawType === '1' || rawType === '2') {
    throw new Error(`Tar entry type '${rawType}' (symlink/hardlink) is prohibited.`);
  }
  if (rawType !== '0' && rawType !== '5' && rawType !== 'x' && rawType !== 'g') {
    throw new Error(`Unsupported tar entry type '${rawType}'.`);
  }

  const size = paxOverride?.size !== undefined ? paxOverride.size : parseTarNumber(block.subarray(124, 136));
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new Error('Invalid tar entry size.');
  }

  if (rawType === 'x' || rawType === 'g') {
    if (size > MAX_TAR_PAX_BYTES) {
      throw new Error('PAX extended header exceeds allowed size.');
    }
    return { isZero: false, typeflag: rawType, entryPath: '', size };
  }

  const nameRaw = block.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
  const prefixRaw = block.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
  const combinedRaw = prefixRaw ? `${prefixRaw}/${nameRaw}` : nameRaw;
  const entryPath = paxOverride?.path ? validateSafeTarEntryPath(paxOverride.path) : validateSafeTarEntryPath(combinedRaw);

  return { isZero: false, typeflag: rawType, entryPath, size };
}

async function writeStreamWithBackpressure(writable: NodeJS.WritableStream, chunk: Buffer): Promise<void> {
  if (chunk.length === 0) return;
  if (!writable.write(chunk)) {
    await new Promise<void>((resolve, reject) => {
      const onDrain = () => {
        cleanup();
        resolve();
      };
      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };
      const onClose = () => {
        cleanup();
        reject(new Error('Target tar stream closed prematurely.'));
      };
      const cleanup = () => {
        writable.off('drain', onDrain);
        writable.off('error', onError);
        writable.off('close', onClose);
      };
      writable.once('drain', onDrain);
      writable.once('error', onError);
      writable.once('close', onClose);
    });
  }
}

interface TarStreamEntryInput {
  entryPath: string;
  mode?: number;
  buffer?: Buffer;
  filePath?: string;
  size?: number;
}

async function writeTarArchiveToStream(targetStream: PassThrough, entries: TarStreamEntryInput[]): Promise<void> {
  const mtimeSec = Math.floor(Date.now() / 1000);
  try {
    for (const entry of entries) {
      const mode = entry.mode ?? 0o600;
      if (entry.buffer !== undefined) {
        const headerBlocks = encodeUstarEntryBlocks(entry.entryPath, entry.buffer.length, mode, mtimeSec);
        for (const hb of headerBlocks) {
          await writeStreamWithBackpressure(targetStream, hb);
        }
        await writeStreamWithBackpressure(targetStream, entry.buffer);
        const pad = (TAR_BLOCK_SIZE - (entry.buffer.length % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE;
        if (pad > 0) {
          await writeStreamWithBackpressure(targetStream, Buffer.alloc(pad, 0));
        }
      } else if (entry.filePath) {
        const st = await fs.promises.stat(entry.filePath);
        const expectedSize = entry.size ?? st.size;
        const headerBlocks = encodeUstarEntryBlocks(entry.entryPath, expectedSize, mode, mtimeSec);
        for (const hb of headerBlocks) {
          await writeStreamWithBackpressure(targetStream, hb);
        }
        let written = 0;
        const rs = fs.createReadStream(entry.filePath, { highWaterMark: 65536 });
        for await (const chunk of rs) {
          const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          written += bufChunk.length;
          if (written > expectedSize) {
            throw new Error(`Tar entry '${entry.entryPath}' grew while streaming.`);
          }
          await writeStreamWithBackpressure(targetStream, bufChunk);
        }
        if (written !== expectedSize) {
          throw new Error(`Tar entry '${entry.entryPath}' size mismatch (${written} !== ${expectedSize}).`);
        }
        const pad = (TAR_BLOCK_SIZE - (expectedSize % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE;
        if (pad > 0) {
          await writeStreamWithBackpressure(targetStream, Buffer.alloc(pad, 0));
        }
      }
    }
    await writeStreamWithBackpressure(targetStream, TAR_ZERO_TRAILER);
    targetStream.end();
  } catch (err) {
    targetStream.destroy(err instanceof Error ? err : new Error(String(err)));
    throw err;
  }
}

function assertNoSymlinkInRelativeChain(realRoot: string, relPath: string): string {
  const parts = relPath.split('/');
  let cur = realRoot;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    if (fs.existsSync(cur)) {
      if (fs.lstatSync(cur).isSymbolicLink()) {
        throw new Error(`Refusing symlinked restore path: ${relPath}`);
      }
    }
  }
  const resolved = path.resolve(realRoot, relPath);
  if (!resolved.startsWith(realRoot + path.sep)) {
    throw new Error(`Resolved tar path escapes restore sandbox: ${relPath}`);
  }
  return resolved;
}

function createTarDirectoryExtractStream(
  destDir: string,
  options?: { inspectOnly?: boolean; collectManifest?: boolean }
): {
  stream: Writable;
  getResult: () => { entries: string[]; manifestJsonText: string | null };
} {
  const inspectOnly = Boolean(options?.inspectOnly);
  const collectManifest = options?.collectManifest !== false;
  const realDestDir = inspectOnly ? '' : fs.realpathSync(destDir);
  const entries: string[] = [];
  let manifestChunks: Buffer[] = [];
  let manifestSize = 0;
  let manifestJsonText: string | null = null;
  let capturingManifest = false;

  let mode: 'header' | 'pax' | 'file' | 'padding' | 'eof' = 'header';
  let headerBuf: Buffer = Buffer.alloc(0);
  let paxOverride: { path?: string; size?: number } | null = null;
  let paxChunks: Buffer[] = [];
  let paxRemaining = 0;
  let paxType: 'x' | 'g' = 'x';
  let fileRemaining = 0;
  let paddingRemaining = 0;
  let currentFileHandle: fs.promises.FileHandle | null = null;
  let entryCount = 0;
  let totalExtractedBytes = 0;
  const maxTotalExtractedBytes = (() => {
    const raw = Number(process.env.VITRINE_MAX_BACKUP_EXTRACT_BYTES);
    return Number.isFinite(raw) && raw >= 64 * 1024 * 1024 ? Math.floor(raw) : 1024 * 1024 * 1024;
  })();

  const closeCurrentHandle = async () => {
    if (currentFileHandle) {
      const fh = currentFileHandle;
      currentFileHandle = null;
      await fh.close();
    }
  };

  const processChunk = async (chunkBuf: Buffer) => {
    let pos = 0;
    while (pos < chunkBuf.length) {
      if (mode === 'eof') {
        pos = chunkBuf.length;
        break;
      }

      if (mode === 'header') {
        const needed = TAR_BLOCK_SIZE - headerBuf.length;
        const take = Math.min(needed, chunkBuf.length - pos);
        const slice = chunkBuf.subarray(pos, pos + take);
        headerBuf = headerBuf.length === 0 ? slice : Buffer.concat([headerBuf, slice]);
        pos += take;
        if (headerBuf.length < TAR_BLOCK_SIZE) {
          continue;
        }
        const block = headerBuf;
        headerBuf = Buffer.alloc(0);

        const parsed = parseUstarHeader(block, paxOverride);
        paxOverride = null;

        if (parsed.isZero) {
          mode = 'eof';
          continue;
        }

        entryCount++;
        if (entryCount > MAX_TAR_ENTRIES) {
          throw new Error(`Tar archive exceeds maximum entry limit (${MAX_TAR_ENTRIES}).`);
        }

        if (parsed.typeflag === 'x' || parsed.typeflag === 'g') {
          paxType = parsed.typeflag as 'x' | 'g';
          paxChunks = [];
          paxRemaining = parsed.size;
          paddingRemaining = (TAR_BLOCK_SIZE - (parsed.size % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE;
          mode = paxRemaining > 0 ? 'pax' : paddingRemaining > 0 ? 'padding' : 'header';
          continue;
        }

        if (parsed.typeflag === '5') {
          if (!inspectOnly) {
            const targetDir = assertNoSymlinkInRelativeChain(realDestDir, parsed.entryPath);
            await fs.promises.mkdir(targetDir, { recursive: true, mode: 0o700 });
          }
          entries.push(parsed.entryPath);
          mode = 'header';
          continue;
        }

        // Regular file
        entries.push(parsed.entryPath);
        capturingManifest = collectManifest && parsed.entryPath === 'manifest.json';
        if (capturingManifest && parsed.size > MAX_TAR_METADATA_ENTRY_BYTES) {
          throw new Error('Tar manifest.json exceeds allowed metadata size.');
        }

        if (!inspectOnly) {
          const targetPath = assertNoSymlinkInRelativeChain(realDestDir, parsed.entryPath);
          await fs.promises.mkdir(path.dirname(targetPath), { recursive: true, mode: 0o700 });
          currentFileHandle = await fs.promises.open(targetPath, 'w', 0o600);
        }

        fileRemaining = parsed.size;
        paddingRemaining = (TAR_BLOCK_SIZE - (parsed.size % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE;
        if (fileRemaining === 0) {
          if (capturingManifest) {
            manifestJsonText = Buffer.concat(manifestChunks).toString('utf8');
            manifestChunks = [];
            capturingManifest = false;
          }
          await closeCurrentHandle();
          mode = paddingRemaining > 0 ? 'padding' : 'header';
        } else {
          mode = 'file';
        }
        continue;
      }

      if (mode === 'pax') {
        const take = Math.min(paxRemaining, chunkBuf.length - pos);
        paxChunks.push(Buffer.from(chunkBuf.subarray(pos, pos + take)));
        pos += take;
        paxRemaining -= take;
        if (paxRemaining === 0) {
          const paxBuf = Buffer.concat(paxChunks);
          paxChunks = [];
          const parsedPax = parsePaxRecords(paxBuf);
          if (paxType === 'x') {
            paxOverride = parsedPax;
          }
          mode = paddingRemaining > 0 ? 'padding' : 'header';
        }
        continue;
      }

      if (mode === 'file') {
        const take = Math.min(fileRemaining, chunkBuf.length - pos);
        const slice = chunkBuf.subarray(pos, pos + take);
        pos += take;
        fileRemaining -= take;
        if (capturingManifest) {
          manifestSize += slice.length;
          if (manifestSize > MAX_TAR_METADATA_ENTRY_BYTES) {
            throw new Error('Tar manifest.json exceeds allowed metadata size.');
          }
          manifestChunks.push(Buffer.from(slice));
        }
        if (currentFileHandle && slice.length > 0) {
          totalExtractedBytes += slice.length;
          if (totalExtractedBytes > maxTotalExtractedBytes) {
            throw new Error(`Tar archive exceeds maximum uncompressed extraction limit (${maxTotalExtractedBytes} bytes).`);
          }
          await currentFileHandle.write(slice);
        }
        if (fileRemaining === 0) {
          if (capturingManifest) {
            manifestJsonText = Buffer.concat(manifestChunks).toString('utf8');
            manifestChunks = [];
            capturingManifest = false;
          }
          await closeCurrentHandle();
          mode = paddingRemaining > 0 ? 'padding' : 'header';
        }
        continue;
      }

      if (mode === 'padding') {
        const take = Math.min(paddingRemaining, chunkBuf.length - pos);
        pos += take;
        paddingRemaining -= take;
        if (paddingRemaining === 0) {
          mode = 'header';
        }
      }
    }
    if (headerBuf.length > 0 && headerBuf.length < TAR_BLOCK_SIZE) {
      headerBuf = Buffer.from(headerBuf);
    }
  };

  const stream = new Writable({
    async write(chunk, _encoding, callback) {
      try {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        await processChunk(buf);
        callback();
      } catch (err: any) {
        try {
          await closeCurrentHandle();
        } catch {}
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    },
    async final(callback) {
      try {
        await closeCurrentHandle();
        if (mode === 'file' || mode === 'pax' || mode === 'padding' || (mode === 'header' && headerBuf.length > 0)) {
          throw new Error('Truncated V3 tar backup archive.');
        }
        callback();
      } catch (err: any) {
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    },
    destroy(err, callback) {
      void closeCurrentHandle()
        .catch(() => {})
        .finally(() => callback(err));
    }
  });

  return {
    stream,
    getResult: () => ({ entries, manifestJsonText })
  };
}

function extractTarBufferSync(
  tarBuf: Buffer,
  destDir: string | null,
  options?: { inspectOnly?: boolean; collectManifest?: boolean }
): { entries: string[]; manifestJsonText: string | null } {
  const inspectOnly = Boolean(options?.inspectOnly) || !destDir;
  const collectManifest = options?.collectManifest !== false;
  const realDestDir = inspectOnly ? '' : fs.realpathSync(destDir!);
  const entries: string[] = [];
  let manifestJsonText: string | null = null;
  let offset = 0;
  let paxOverride: { path?: string; size?: number } | null = null;
  let entryCount = 0;

  while (offset < tarBuf.length) {
    if (tarBuf.length - offset < TAR_BLOCK_SIZE) {
      throw new Error('Truncated V3 tar archive header.');
    }
    const block = tarBuf.subarray(offset, offset + TAR_BLOCK_SIZE);
    offset += TAR_BLOCK_SIZE;

    const parsed = parseUstarHeader(block, paxOverride);
    paxOverride = null;

    if (parsed.isZero) {
      break;
    }

    entryCount++;
    if (entryCount > MAX_TAR_ENTRIES) {
      throw new Error(`Tar archive exceeds maximum entry limit (${MAX_TAR_ENTRIES}).`);
    }

    const pad = (TAR_BLOCK_SIZE - (parsed.size % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE;
    if (tarBuf.length - offset < parsed.size + pad) {
      throw new Error(`Truncated V3 tar entry payload (${parsed.entryPath || parsed.typeflag}).`);
    }

    if (parsed.typeflag === 'x' || parsed.typeflag === 'g') {
      const paxSlice = tarBuf.subarray(offset, offset + parsed.size);
      const parsedPax = parsePaxRecords(paxSlice);
      if (parsed.typeflag === 'x') paxOverride = parsedPax;
      offset += parsed.size + pad;
      continue;
    }

    if (parsed.typeflag === '5') {
      if (!inspectOnly) {
        const targetDir = assertNoSymlinkInRelativeChain(realDestDir, parsed.entryPath);
        fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
      }
      entries.push(parsed.entryPath);
      continue;
    }

    const payload = tarBuf.subarray(offset, offset + parsed.size);
    offset += parsed.size + pad;
    entries.push(parsed.entryPath);

    if (collectManifest && parsed.entryPath === 'manifest.json') {
      if (payload.length > MAX_TAR_METADATA_ENTRY_BYTES) {
        throw new Error('Tar manifest.json exceeds allowed metadata size.');
      }
      manifestJsonText = payload.toString('utf8');
    }

    if (!inspectOnly) {
      const targetPath = assertNoSymlinkInRelativeChain(realDestDir, parsed.entryPath);
      fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
      fs.writeFileSync(targetPath, payload, { mode: 0o600 });
    }
  }

  return { entries, manifestJsonText };
}

export interface BackupCompatibilityReport {
  status: 'exact_match' | 'older_db_auto_migratable' | 'newer_db_warning';
  backupSchemaVersion: number;
  targetSoftwareSchemaVersion: number;
  backupAppVersion: string;
  targetAppVersion: string;
  backupGitCommit: string;
  canRestoreCleanly: boolean;
  requiresAdminResolution: boolean;
  message: string;
  resolutionOptions: Array<{
    id: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import' | 'cancel';
    label: string;
    description: string;
    recommended?: boolean;
  }>;
}

export function sanitizeBackupFilename(rawName?: string | null): string {
  const base = path.basename(String(rawName || '')).replace(/[^a-zA-Z0-9._-]/g, '_');
  if (!base || base === '.' || base === '..') {
    return `vitrine-backup-${Date.now()}.vrmm-backup.gz`;
  }
  if (base.endsWith('.vrmm-backup.gz') || base.endsWith('.gz')) {
    return base;
  }
  return `${base}.vrmm-backup.gz`;
}

// Strict RFC 3986 URI component encoder required by AWS Signature V4
function awsUriEncode(input: string, encodeSlash = true): string {
  if (!encodeSlash) {
    return input
      .split('/')
      .map((seg) => awsUriEncode(seg, true))
      .join('/');
  }
  return encodeURIComponent(input).replace(/[!'()*]/g, (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase());
}

function signS3Request(params: {
  method: 'GET' | 'PUT';
  endpointUrl: string;
  bucket: string;
  objectKey?: string;
  queryParams?: Record<string, string>;
  accessKeyId: string;
  secretAccessKey: string;
  body?: Buffer;
  region?: string;
}): { targetUrl: string; headers: Record<string, string>; cleanBucket: string; cleanKey: string } {
  const endpoint = new URL(params.endpointUrl.trim());
  if (endpoint.protocol !== 'https:' && endpoint.protocol !== 'http:') {
    throw new Error('Offsite endpoint must use http or https.');
  }

  const region = params.region || 'us-east-1';
  const service = 's3';
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);

  const cleanBucket = params.bucket.replace(/^\/+|\/+$/g, '');
  const cleanKey = (params.objectKey || '').replace(/^\/+/, '');
  const basePrefix = endpoint.pathname.replace(/\/$/, '');
  const encodedBucket = awsUriEncode(cleanBucket, true);
  const encodedKey = cleanKey ? awsUriEncode(cleanKey, false) : '';
  const canonicalUri = encodedKey ? `${basePrefix}/${encodedBucket}/${encodedKey}` : `${basePrefix}/${encodedBucket}`;

  let canonicalQueryString = '';
  if (params.queryParams && Object.keys(params.queryParams).length > 0) {
    canonicalQueryString = Object.keys(params.queryParams)
      .sort()
      .map((k) => `${awsUriEncode(k, true)}=${awsUriEncode(params.queryParams![k], true)}`)
      .join('&');
  }

  const targetUrl = `${endpoint.origin}${canonicalUri}${canonicalQueryString ? `?${canonicalQueryString}` : ''}`;
  const urlObj = new URL(targetUrl);

  const payloadHash = crypto
    .createHash('sha256')
    .update(params.body || Buffer.alloc(0))
    .digest('hex');

  const canonicalHeaders =
    `host:${urlObj.host}\n` + `x-amz-content-sha256:${payloadHash}\n` + `x-amz-date:${amzDate}\n`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
  const canonicalRequest = [
    params.method,
    canonicalUri || '/',
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    crypto.createHash('sha256').update(canonicalRequest).digest('hex')
  ].join('\n');

  const hmac = (key: Buffer | string, data: string) =>
    crypto.createHmac('sha256', key).update(data, 'utf8').digest();
  const kDate = hmac(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  const kSigning = hmac(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const headers: Record<string, string> = {
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
    Authorization: authorization
  };
  if (params.method === 'PUT') {
    headers['Content-Type'] = 'application/octet-stream';
  }

  return { targetUrl, headers, cleanBucket, cleanKey };
}

// AWS Signature V4 helper for S3 / Backblaze B2 / Cloudflare R2 / MinIO offsite PUT
async function uploadBufferToS3Compatible(params: {
  endpointUrl: string;
  bucket: string;
  objectKey: string;
  accessKeyId: string;
  secretAccessKey: string;
  body: Buffer;
  region?: string;
}): Promise<{ ok: boolean; location?: string; error?: string }> {
  try {
    const signed = signS3Request({
      method: 'PUT',
      endpointUrl: params.endpointUrl,
      bucket: params.bucket,
      objectKey: params.objectKey,
      accessKeyId: params.accessKeyId,
      secretAccessKey: params.secretAccessKey,
      body: params.body,
      region: params.region
    });

    const res = await safeOutboundFetch(signed.targetUrl, {
      method: 'PUT',
      headers: signed.headers,
      body: params.body,
      timeoutMs: 180000,
      maxBytes: 1024 * 1024,
      safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
    });

    if (res.status < 200 || res.status >= 300) {
      const txt = res.body.toString('utf8').slice(0, 200);
      return { ok: false, error: `Offsite S3 HTTP ${res.status}: ${txt}` };
    }

    return { ok: true, location: `s3://${signed.cleanBucket}/${signed.cleanKey}` };
  } catch (err: any) {
    return { ok: false, error: err?.message || 'Offsite upload failed' };
  }
}

export class BackupService {
  public getBackupsDir(): string {
    const backupsDir = path.join(DATA_DIR_PATH, 'backups');
    if (!fs.existsSync(backupsDir)) {
      fs.mkdirSync(backupsDir, { recursive: true, mode: 0o700 });
    }
    return backupsDir;
  }

  public resolveVerifiedBackupFilePath(filename: string): string {
    const backupsDir = fs.realpathSync(this.getBackupsDir());
    const safeName = sanitizeBackupFilename(filename);
    const candidate = path.resolve(backupsDir, safeName);
    if (!candidate.startsWith(backupsDir + path.sep)) {
      throw new Error('Invalid backup filename path.');
    }
    return candidate;
  }

  public isPathInsideBackupsDir(candidatePath?: string | null): boolean {
    if (!candidatePath) return false;
    try {
      const backupsDir = fs.realpathSync(this.getBackupsDir());
      const resolvedParent = fs.realpathSync(path.dirname(candidatePath));
      const finalPath = path.join(resolvedParent, path.basename(candidatePath));
      if (!finalPath.startsWith(backupsDir + path.sep)) {
        return false;
      }
      let existsOrSymlink = false;
      try {
        fs.lstatSync(candidatePath);
        existsOrSymlink = true;
      } catch {
        existsOrSymlink = false;
      }
      if (existsOrSymlink) {
        const lst = fs.lstatSync(candidatePath);
        if (lst.isSymbolicLink()) return false;
        const resolvedFile = fs.realpathSync(candidatePath);
        if (!resolvedFile.startsWith(backupsDir + path.sep)) return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  private getBackupEncryptionPassphrase(): string {
    try {
      const settings = (db.prepare('SELECT backup_encryption_passphrase FROM settings WHERE id = 1').get() || {}) as any;
      return decryptVaultSecret(settings.backup_encryption_passphrase) || '';
    } catch {
      return '';
    }
  }

  public getOrGenerateRecoveryPassphrase(markAcknowledged = true): {
    passphrase: string;
    encryptionEnabled: boolean;
    acknowledged: boolean;
  } {
    const settings = (
      db
        .prepare(
          'SELECT backup_encryption_passphrase, backup_encryption_enabled, backup_key_acknowledged FROM settings WHERE id = 1'
        )
        .get() || {}
    ) as any;

    let pass = decryptVaultSecret(settings.backup_encryption_passphrase) || '';
    if (!pass) {
      pass = crypto.randomBytes(24).toString('base64url');
      db.prepare('UPDATE settings SET backup_encryption_passphrase = ? WHERE id = 1').run(encryptVaultSecret(pass));
    }
    if (markAcknowledged) {
      db.prepare('UPDATE settings SET backup_key_acknowledged = 1 WHERE id = 1').run();
    }
    return {
      passphrase: pass,
      encryptionEnabled: Boolean(settings.backup_encryption_enabled ?? 1),
      acknowledged: markAcknowledged ? true : Boolean(settings.backup_key_acknowledged)
    };
  }

  private resolveRequiredArchivePassphrase(explicitPassphrase?: string): string {
    const pass = explicitPassphrase || this.getBackupEncryptionPassphrase();
    if (!pass) {
      throw new Error('Backup archive is AES-256-GCM encrypted, and no decryption passphrase is available.');
    }
    return pass;
  }

  private unpackArchiveBuffer(rawBuf: Buffer, explicitPassphrase?: string): any {
    const afterEnc = isStreamingEncryptedArchiveBuffer(rawBuf)
      ? decryptBufferVrmmenc2(rawBuf, this.resolveRequiredArchivePassphrase(explicitPassphrase))
      : isEncryptedArchiveBuffer(rawBuf)
      ? decryptBufferAesGcm(rawBuf, this.resolveRequiredArchivePassphrase(explicitPassphrase))
      : rawBuf;
    const jsonBuf = zlib.gunzipSync(afterEnc, { maxOutputLength: MAX_GUNZIP_BYTES });
    return JSON.parse(jsonBuf.toString('utf8'));
  }

  private async unpackArchiveBufferAsync(rawBuf: Buffer, explicitPassphrase?: string): Promise<any> {
    const extracted = await this.inspectOrExtractArchiveAsync(
      { buffer: rawBuf },
      { passphrase: explicitPassphrase, inspectOnly: true }
    );
    if (extracted.kind === 'v2_json') {
      return extracted.parsed;
    }
    return {
      format: 'VITRINE_RMM_UNIFIED_BACKUP_V3',
      formatVersion: 3,
      manifest: extracted.manifest
    };
  }

  private async computeFileSha256HexAsync(filePath: string): Promise<string> {
    const hash = crypto.createHash('sha256');
    const rs = fs.createReadStream(filePath, { highWaterMark: 65536 });
    for await (const chunk of rs) {
      hash.update(chunk);
    }
    return hash.digest('hex');
  }

  private async readFilePrefixAsync(filePath: string, byteCount: number): Promise<Buffer> {
    const fh = await fs.promises.open(filePath, 'r');
    try {
      const buf = Buffer.alloc(byteCount);
      const { bytesRead } = await fh.read(buf, 0, byteCount, 0);
      return buf.subarray(0, bytesRead);
    } finally {
      await fh.close();
    }
  }

  private parseAndValidateV3Manifest(manifestJsonText: string | null): BackupManifest {
    if (!manifestJsonText) {
      throw new Error('V3 backup archive is missing manifest.json.');
    }
    let parsed: any;
    try {
      parsed = JSON.parse(manifestJsonText);
    } catch {
      throw new Error('V3 backup archive contains malformed manifest.json.');
    }
    if (!parsed || typeof parsed !== 'object') {
      throw new Error('V3 backup archive manifest.json is invalid.');
    }
    const formatVer = Number(parsed.formatVersion ?? (parsed.format === 'VITRINE_RMM_UNIFIED_BACKUP_V3' ? 3 : 0));
    if (formatVer !== 3 && parsed.format !== 'VITRINE_RMM_UNIFIED_BACKUP_V3') {
      throw new Error('Unrecognized V3 backup manifest formatVersion.');
    }
    const schemaVer = Number(parsed.dbSchemaVersion ?? parsed.schemaVersion ?? APP_SCHEMA_VERSION);
    return {
      ...parsed,
      format: 'VITRINE_RMM_UNIFIED_BACKUP_V3',
      formatVersion: 3,
      schemaVersion: schemaVer,
      dbSchemaVersion: schemaVer,
      appVersion: String(parsed.appVersion || APP_VERSION),
      gitCommit: String(parsed.gitCommit || APP_INSTALLED_COMMIT)
    } as BackupManifest;
  }

  private async inspectOrExtractArchiveAsync(
    source: { filePath?: string; buffer?: Buffer },
    options?: { passphrase?: string; inspectOnly?: boolean }
  ): Promise<
    | {
        kind: 'v2_json';
        parsed: any;
        cleanup: () => Promise<void>;
      }
    | {
        kind: 'v3_tar';
        manifest: BackupManifest;
        entries: string[];
        restoreWorkDir: string | null;
        extractedDbPath: string | null;
        vaultKeyJson: string | null;
        updateSigningKeyPem: string | null;
        meshConfigJson: string | null;
        brandingDirPath: string | null;
        cleanup: () => Promise<void>;
      }
  > {
    const inspectOnly = Boolean(options?.inspectOnly);
    const headerPrefix = source.filePath
      ? await this.readFilePrefixAsync(source.filePath, 64)
      : source.buffer!.subarray(0, 64);

    if (
      isEncryptedArchiveBuffer(headerPrefix) ||
      (headerPrefix.length >= 8 && headerPrefix.subarray(0, 8).toString('ascii') === 'VRMMENC1')
    ) {
      const rawBuf = source.filePath ? await fs.promises.readFile(source.filePath) : source.buffer!;
      const gzBuf = await decryptBufferAesGcmAsync(rawBuf, this.resolveRequiredArchivePassphrase(options?.passphrase));
      const jsonBuf = (await gunzipAsync(gzBuf, { maxOutputLength: MAX_GUNZIP_BYTES })) as Buffer;
      return {
        kind: 'v2_json',
        parsed: JSON.parse(jsonBuf.toString('utf8')),
        cleanup: async () => {}
      };
    }

    const isVrmmenc2 = isStreamingEncryptedArchiveBuffer(headerPrefix);
    if (!isVrmmenc2 && !isGzipMagicBuffer(headerPrefix)) {
      throw new Error('Unrecognized Vitrine backup archive header magic.');
    }

    const passphrase = isVrmmenc2 ? this.resolveRequiredArchivePassphrase(options?.passphrase) : '';
    let restoreWorkDir: string | null = null;
    if (!inspectOnly) {
      await fs.promises.mkdir(TMP_DIR_PATH, { recursive: true, mode: 0o700 });
      restoreWorkDir = await fs.promises.mkdtemp(path.join(TMP_DIR_PATH, 'vitrine-restore-'));
      try {
        await fs.promises.chmod(restoreWorkDir, 0o700);
      } catch {}
    }

    const cleanup = async () => {
      if (restoreWorkDir) {
        const dirToRemove = restoreWorkDir;
        restoreWorkDir = null;
        try {
          await fs.promises.rm(dirToRemove, { recursive: true, force: true });
        } catch {}
      }
    };

    try {
      const sourceStream: Readable = source.filePath
        ? fs.createReadStream(source.filePath, { highWaterMark: 65536 })
        : Readable.from(source.buffer!);

      const decryptLayer: Transform = isVrmmenc2
        ? createStreamingDecryptStream(passphrase)
        : new PassThrough();
      const gunzipLayer = zlib.createGunzip({ chunkSize: 65536 });

      let detectedKind: 'json' | 'tar' | null = null;
      let peekBuf: Buffer = Buffer.alloc(0);
      let jsonChunks: Buffer[] = [];
      let jsonSize = 0;
      let tarExtractor: ReturnType<typeof createTarDirectoryExtractStream> | null = null;
      let tarStreamError: Error | null = null;

      const routeToTar = async (initialBytes: Buffer) => {
        tarExtractor = createTarDirectoryExtractStream(restoreWorkDir || '', {
          inspectOnly,
          collectManifest: true
        });
        tarExtractor.stream.on('error', (err) => {
          if (!tarStreamError) tarStreamError = err instanceof Error ? err : new Error(String(err));
        });
        await writeStreamWithBackpressure(tarExtractor.stream, initialBytes);
        if (tarStreamError) throw tarStreamError;
      };

      const finishTar = async () => {
        if (!tarExtractor) return;
        if (tarStreamError) throw tarStreamError;
        await new Promise<void>((resolve, reject) => {
          if (tarStreamError) {
            reject(tarStreamError);
            return;
          }
          const s = tarExtractor!.stream;
          const onErr = (err: Error) => {
            cleanupListeners();
            reject(err);
          };
          const onFinish = () => {
            cleanupListeners();
            if (tarStreamError) reject(tarStreamError);
            else resolve();
          };
          const cleanupListeners = () => {
            s.off('error', onErr);
            s.off('finish', onFinish);
          };
          s.once('error', onErr);
          s.once('finish', onFinish);
          s.end();
        });
      };

      const routerWritable = new Writable({
        async write(chunk, _encoding, callback) {
          try {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            if (!detectedKind) {
              peekBuf = peekBuf.length === 0 ? buf : Buffer.concat([peekBuf, buf]);
              const trimmedLeading = peekBuf.toString('utf8', 0, Math.min(peekBuf.length, 64)).trimStart();
              if (trimmedLeading.startsWith('{')) {
                detectedKind = 'json';
                jsonSize += peekBuf.length;
                if (jsonSize > MAX_GUNZIP_BYTES) {
                  throw new Error('Backup JSON payload exceeds maximum permitted size.');
                }
                jsonChunks.push(Buffer.from(peekBuf));
                peekBuf = Buffer.alloc(0);
              } else if (peekBuf.length >= TAR_BLOCK_SIZE) {
                detectedKind = 'tar';
                const initBuf = peekBuf;
                peekBuf = Buffer.alloc(0);
                await routeToTar(initBuf);
              }
              callback();
              return;
            }

            if (detectedKind === 'json') {
              jsonSize += buf.length;
              if (jsonSize > MAX_GUNZIP_BYTES) {
                throw new Error('Backup JSON payload exceeds maximum permitted size.');
              }
              jsonChunks.push(Buffer.from(buf));
            } else if (tarExtractor) {
              if (tarStreamError) throw tarStreamError;
              await writeStreamWithBackpressure(tarExtractor.stream, buf);
              if (tarStreamError) throw tarStreamError;
            }
            callback();
          } catch (err: any) {
            callback(err instanceof Error ? err : new Error(String(err)));
          }
        },
        async final(callback) {
          try {
            if (!detectedKind && peekBuf.length > 0) {
              const trimmedLeading = peekBuf.toString('utf8').trimStart();
              if (trimmedLeading.startsWith('{')) {
                detectedKind = 'json';
                jsonChunks.push(peekBuf);
                peekBuf = Buffer.alloc(0);
              } else {
                throw new Error('Unrecognized or truncated Vitrine backup archive.');
              }
            }
            if (detectedKind === 'tar') {
              await finishTar();
            }
            callback();
          } catch (err: any) {
            callback(err instanceof Error ? err : new Error(String(err)));
          }
        },
        destroy(err, callback) {
          if (tarExtractor) {
            tarExtractor.stream.destroy();
          }
          callback(err);
        }
      });

      await pipeline(sourceStream, decryptLayer, gunzipLayer, routerWritable);
      if (tarStreamError) throw tarStreamError;

      if (detectedKind === 'json') {
        const parsed = JSON.parse(Buffer.concat(jsonChunks).toString('utf8'));
        await cleanup();
        return { kind: 'v2_json', parsed, cleanup: async () => {} };
      }

      if (detectedKind !== 'tar' || !tarExtractor) {
        throw new Error('Empty or unrecognized backup archive.');
      }

      const tarResult = (tarExtractor as ReturnType<typeof createTarDirectoryExtractStream>).getResult();
      const manifest = this.parseAndValidateV3Manifest(tarResult.manifestJsonText);

      if (inspectOnly) {
        return {
          kind: 'v3_tar',
          manifest,
          entries: tarResult.entries,
          restoreWorkDir: null,
          extractedDbPath: null,
          vaultKeyJson: null,
          updateSigningKeyPem: null,
          meshConfigJson: null,
          brandingDirPath: null,
          cleanup: async () => {}
        };
      }

      const extractedDbPath = path.join(restoreWorkDir!, 'vitrine.db');
      const vaultKeyFile = path.join(restoreWorkDir!, '.vault-key.json');
      const updateSigningKeyFile = path.join(restoreWorkDir!, UPDATE_SIGNING_KEY_FILENAME);
      const meshConfigFile = path.join(restoreWorkDir!, 'mesh-config.json');
      const brandingDirExtracted = path.join(restoreWorkDir!, 'branding');

      const vaultKeyJson =
        fs.existsSync(vaultKeyFile) && !fs.lstatSync(vaultKeyFile).isSymbolicLink()
          ? await fs.promises.readFile(vaultKeyFile, 'utf8')
          : null;
      const updateSigningKeyPem =
        fs.existsSync(updateSigningKeyFile) && !fs.lstatSync(updateSigningKeyFile).isSymbolicLink()
          ? await fs.promises.readFile(updateSigningKeyFile, 'utf8')
          : null;
      const meshConfigJson =
        fs.existsSync(meshConfigFile) && !fs.lstatSync(meshConfigFile).isSymbolicLink()
          ? await fs.promises.readFile(meshConfigFile, 'utf8')
          : null;

      return {
        kind: 'v3_tar',
        manifest,
        entries: tarResult.entries,
        restoreWorkDir,
        extractedDbPath: fs.existsSync(extractedDbPath) ? extractedDbPath : null,
        vaultKeyJson,
        updateSigningKeyPem,
        meshConfigJson,
        brandingDirPath: fs.existsSync(brandingDirExtracted) ? brandingDirExtracted : null,
        cleanup
      };
    } catch (err) {
      await cleanup();
      throw err;
    }
  }

  private unpackOrExtractArchiveSync(
    rawBuf: Buffer,
    explicitPassphrase?: string,
    options?: { inspectOnly?: boolean }
  ):
    | { kind: 'v2_json'; parsed: any; cleanup: () => void }
    | {
        kind: 'v3_tar';
        manifest: BackupManifest;
        entries: string[];
        restoreWorkDir: string | null;
        extractedDbPath: string | null;
        vaultKeyJson: string | null;
        updateSigningKeyPem: string | null;
        meshConfigJson: string | null;
        brandingDirPath: string | null;
        cleanup: () => void;
      } {
    const inspectOnly = Boolean(options?.inspectOnly);
    const afterEnc = isStreamingEncryptedArchiveBuffer(rawBuf)
      ? decryptBufferVrmmenc2(rawBuf, this.resolveRequiredArchivePassphrase(explicitPassphrase))
      : isEncryptedArchiveBuffer(rawBuf)
      ? decryptBufferAesGcm(rawBuf, this.resolveRequiredArchivePassphrase(explicitPassphrase))
      : rawBuf;

    if (!isGzipMagicBuffer(afterEnc)) {
      throw new Error('Backup archive is not a valid gzip stream.');
    }

    const decompressed = zlib.gunzipSync(afterEnc, {
      maxOutputLength: inspectOnly ? MAX_GUNZIP_BYTES : 2 * 1024 * 1024 * 1024
    });

    const trimmedHead = decompressed.toString('utf8', 0, Math.min(decompressed.length, 64)).trimStart();
    if (trimmedHead.startsWith('{')) {
      return {
        kind: 'v2_json',
        parsed: JSON.parse(decompressed.toString('utf8')),
        cleanup: () => {}
      };
    }

    let restoreWorkDir: string | null = null;
    if (!inspectOnly) {
      fs.mkdirSync(TMP_DIR_PATH, { recursive: true, mode: 0o700 });
      restoreWorkDir = fs.mkdtempSync(path.join(TMP_DIR_PATH, 'vitrine-restore-'));
      try {
        fs.chmodSync(restoreWorkDir, 0o700);
      } catch {}
    }
    const cleanup = () => {
      if (restoreWorkDir) {
        const dirToRemove = restoreWorkDir;
        restoreWorkDir = null;
        try {
          fs.rmSync(dirToRemove, { recursive: true, force: true });
        } catch {}
      }
    };

    try {
      const tarRes = extractTarBufferSync(decompressed, restoreWorkDir, {
        inspectOnly,
        collectManifest: true
      });
      const manifest = this.parseAndValidateV3Manifest(tarRes.manifestJsonText);
      if (inspectOnly) {
        return {
          kind: 'v3_tar',
          manifest,
          entries: tarRes.entries,
          restoreWorkDir: null,
          extractedDbPath: null,
          vaultKeyJson: null,
          updateSigningKeyPem: null,
          meshConfigJson: null,
          brandingDirPath: null,
          cleanup: () => {}
        };
      }
      const extractedDbPath = path.join(restoreWorkDir!, 'vitrine.db');
      const vaultKeyFile = path.join(restoreWorkDir!, '.vault-key.json');
      const updateSigningKeyFile = path.join(restoreWorkDir!, UPDATE_SIGNING_KEY_FILENAME);
      const meshConfigFile = path.join(restoreWorkDir!, 'mesh-config.json');
      const brandingDirExtracted = path.join(restoreWorkDir!, 'branding');

      return {
        kind: 'v3_tar',
        manifest,
        entries: tarRes.entries,
        restoreWorkDir,
        extractedDbPath: fs.existsSync(extractedDbPath) ? extractedDbPath : null,
        vaultKeyJson:
          fs.existsSync(vaultKeyFile) && !fs.lstatSync(vaultKeyFile).isSymbolicLink()
            ? fs.readFileSync(vaultKeyFile, 'utf8')
            : null,
        updateSigningKeyPem:
          fs.existsSync(updateSigningKeyFile) && !fs.lstatSync(updateSigningKeyFile).isSymbolicLink()
            ? fs.readFileSync(updateSigningKeyFile, 'utf8')
            : null,
        meshConfigJson:
          fs.existsSync(meshConfigFile) && !fs.lstatSync(meshConfigFile).isSymbolicLink()
            ? fs.readFileSync(meshConfigFile, 'utf8')
            : null,
        brandingDirPath: fs.existsSync(brandingDirExtracted) ? brandingDirExtracted : null,
        cleanup
      };
    } catch (err) {
      cleanup();
      throw err;
    }
  }

  private restoreVaultKeyFromArchive(vaultKeyJson?: string | null, forceRestore = true, throwOnError = false): boolean {
    if (!vaultKeyJson || typeof vaultKeyJson !== 'string') return false;
    try {
      const parsedVk = JSON.parse(vaultKeyJson);
      const masterHex = parsedVk?.masterSecretHex || parsedVk?.masterKeyHex;
      if (typeof masterHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(masterHex)) {
        if (throwOnError) {
          throw new Error('Backup archive contains an invalid vault master key format.');
        }
        return false;
      }
      const vkPath = path.join(DATA_DIR_PATH, '.vault-key.json');
      if (!forceRestore && fs.existsSync(vkPath)) {
        return false;
      }
      if (fs.existsSync(vkPath) && fs.lstatSync(vkPath).isSymbolicLink()) {
        if (throwOnError) {
          throw new Error('Refusing to overwrite symlinked .vault-key.json during restore.');
        }
        return false;
      }
      const hasValidSalt =
        typeof parsedVk?.kdfSaltHex === 'string' &&
        /^[0-9a-fA-F]{2,256}$/.test(parsedVk.kdfSaltHex) &&
        parsedVk.kdfSaltHex.length % 2 === 0;
      if (!hasValidSalt && fs.existsSync(vkPath)) {
        // Legacy archive lacks kdfSaltHex; preserve existing .vault-key.json rather than inventing or dropping salt.
        return false;
      }
      const normalizedVk: Record<string, unknown> = {
        ...parsedVk,
        masterSecretHex: masterHex,
        createdAt: parsedVk?.createdAt || new Date().toISOString()
      };
      if (hasValidSalt) {
        normalizedVk.kdfSaltHex = parsedVk.kdfSaltHex;
      } else {
        delete normalizedVk.kdfSaltHex;
      }
      const serializedVk = JSON.stringify(normalizedVk, null, 2);
      if (fs.existsSync(vkPath)) {
        try {
          const existingRaw = fs.readFileSync(vkPath, 'utf8');
          if (existingRaw === serializedVk) {
            return false;
          }
          const existingParsed = JSON.parse(existingRaw);
          if (
            (existingParsed?.masterSecretHex || existingParsed?.masterKeyHex) === masterHex &&
            (existingParsed?.kdfSaltHex || undefined) === (normalizedVk.kdfSaltHex || undefined)
          ) {
            return false;
          }
        } catch {}
      }
      writeFileAtomicallySync(vkPath, serializedVk, 0o600);
      reloadVaultMasterKey();
      return true;
    } catch (err) {
      if (throwOnError) throw err;
      return false;
    }
  }

  public inspectCompatibility(
    backupSchemaVersion: number,
    backupAppVersion: string,
    backupCommit: string
  ): BackupCompatibilityReport {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const currentAppVersion = settings.installed_version || APP_VERSION;

    if (backupSchemaVersion === APP_SCHEMA_VERSION) {
      return {
        status: 'exact_match',
        backupSchemaVersion,
        targetSoftwareSchemaVersion: APP_SCHEMA_VERSION,
        backupAppVersion,
        targetAppVersion: currentAppVersion,
        backupGitCommit: backupCommit,
        canRestoreCleanly: true,
        requiresAdminResolution: false,
        message: `Backup database format (v${backupSchemaVersion}) matches installed version v${currentAppVersion}.`,
        resolutionOptions: [
          {
            id: 'auto_migrate',
            label: 'Standard Restore',
            description: 'Atomically restore the database, credential vault keys, branding assets, and integration settings.',
            recommended: true
          }
        ]
      };
    }

    if (backupSchemaVersion < APP_SCHEMA_VERSION) {
      return {
        status: 'older_db_auto_migratable',
        backupSchemaVersion,
        targetSoftwareSchemaVersion: APP_SCHEMA_VERSION,
        backupAppVersion,
        targetAppVersion: currentAppVersion,
        backupGitCommit: backupCommit,
        canRestoreCleanly: true,
        requiresAdminResolution: false,
        message: `This backup was created by an older version (${backupAppVersion}). Vitrine will automatically upgrade the restored database for v${currentAppVersion}.`,
        resolutionOptions: [
          {
            id: 'auto_migrate',
            label: `Restore & Upgrade Automatically (v${backupSchemaVersion} to v${APP_SCHEMA_VERSION})`,
            description: 'Restores all data from the older backup and automatically applies forward database upgrades.',
            recommended: true
          }
        ]
      };
    }

    return {
      status: 'newer_db_warning',
      backupSchemaVersion,
      targetSoftwareSchemaVersion: APP_SCHEMA_VERSION,
      backupAppVersion,
      targetAppVersion: currentAppVersion,
      backupGitCommit: backupCommit,
      canRestoreCleanly: false,
      requiresAdminResolution: true,
      message: `This backup was created by a newer version of the platform (v${backupAppVersion}). Update the server first before restoring, or use Safe Compatibility Import.`,
      resolutionOptions: [
        {
          id: 'upgrade_software_to_match',
          label: `Update Vitrine Software First, Then Restore`,
          description: 'Upgrade the server before restoring this newer backup archive.',
          recommended: true
        },
        {
          id: 'compatibility_safe_import',
          label: `Safe Compatibility Import (v${APP_SCHEMA_VERSION})`,
          description: 'Creates a pre-restore safety backup and safely imports compatible records.',
          recommended: false
        },
        {
          id: 'cancel',
          label: 'Abort Restore',
          description: 'Keep the current database untouched and cancel restoration.'
        }
      ]
    };
  }

  private beginConsistentSqliteSnapshot(): string {
    const tmpSnapshot = path.join(TMP_DIR_PATH, `vitrine-snap-${crypto.randomUUID()}.db`);
    const escapedPath = tmpSnapshot.replace(/'/g, "''");
    db.exec(`VACUUM INTO '${escapedPath}'`);
    return tmpSnapshot;
  }

  private createConsistentSqliteSnapshotBuffer(): Buffer {
    fs.mkdirSync(TMP_DIR_PATH, { recursive: true, mode: 0o700 });
    let tmpSnapshot: string | null = null;
    try {
      tmpSnapshot = this.beginConsistentSqliteSnapshot();
      try {
        fs.chmodSync(tmpSnapshot, 0o600);
      } catch {}
      return fs.readFileSync(tmpSnapshot);
    } catch {
      try {
        db.pragma('wal_checkpoint(TRUNCATE)');
      } catch {}
      return fs.existsSync(DB_FILE_PATH) ? fs.readFileSync(DB_FILE_PATH) : Buffer.alloc(0);
    } finally {
      if (tmpSnapshot) {
        try {
          if (fs.existsSync(tmpSnapshot)) fs.unlinkSync(tmpSnapshot);
        } catch {}
      }
    }
  }

  private async createConsistentSqliteSnapshotBufferAsync(): Promise<Buffer> {
    await fs.promises.mkdir(TMP_DIR_PATH, { recursive: true, mode: 0o700 });
    let tmpSnapshot: string | null = null;
    try {
      tmpSnapshot = this.beginConsistentSqliteSnapshot();
      try {
        await fs.promises.chmod(tmpSnapshot, 0o600);
      } catch {}
      return await fs.promises.readFile(tmpSnapshot);
    } catch {
      try {
        db.pragma('wal_checkpoint(TRUNCATE)');
      } catch {}
      return fs.existsSync(DB_FILE_PATH) ? await fs.promises.readFile(DB_FILE_PATH) : Buffer.alloc(0);
    } finally {
      if (tmpSnapshot) {
        try {
          if (fs.existsSync(tmpSnapshot)) await fs.promises.unlink(tmpSnapshot);
        } catch {}
      }
    }
  }

  private snapshotAllTables(): Record<string, any[]> {
    // High-volume ephemeral history tables live intact inside rawDbBase64; skip redundant double-serialization in JSON.
    const tableRows = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'devices_fts%' AND COALESCE(sql, '') NOT LIKE 'CREATE VIRTUAL TABLE%' AND name NOT IN ('system_backups', 'auth_sessions', 'device_telemetry_history', 'network_history', 'agent_tasks', 'script_executions', 'software_inventory')"
      )
      .all() as Array<{ name: string }>;

    const snapshot: Record<string, any[]> = {};
    for (const { name } of tableRows) {
      if (/^[a-zA-Z0-9_]+$/.test(name)) {
        snapshot[name] = db.prepare(`SELECT * FROM "${name}"`).all();
      }
    }
    return snapshot;
  }

  private prepareBackupAssemblyMetadata(options?: {
    triggerType?: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore';
    notes?: string;
    actorUsername?: string;
    skipTablesSnapshot?: boolean;
  }) {
    const triggerType = options?.triggerType || 'manual';
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;

    const appVersion = APP_VERSION;
    const gitCommit = APP_INSTALLED_COMMIT;
    const dbSchemaVersion = APP_SCHEMA_VERSION;
    const includesBranding = Boolean(settings.backup_include_branding ?? 1);
    const includesMeshConfig = Boolean(settings.backup_include_mesh_config ?? 1);

    const backupId = `bak-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const timestampSlug = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const safeCommit = String(gitCommit).replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 12) || 'head';
    const filename = sanitizeBackupFilename(
      `vitrine-backup-${triggerType}-${timestampSlug}-v${appVersion}-${safeCommit}.vrmm-backup.gz`
    );
    const filePath = this.resolveVerifiedBackupFilePath(filename);

    const tenantsCount = (db.prepare('SELECT COUNT(*) as c FROM tenants').get() as any)?.c || 0;
    const devicesCount = (db.prepare('SELECT COUNT(*) as c FROM devices').get() as any)?.c || 0;
    const policiesCount = (db.prepare('SELECT COUNT(*) as c FROM policies').get() as any)?.c || 0;
    const lapsCount = (db.prepare('SELECT COUNT(*) as c FROM laps_vault').get() as any)?.c || 0;
    const meshServersCount = (db.prepare('SELECT COUNT(*) as c FROM mesh_servers').get() as any)?.c || 0;

    const primaryServer = includesMeshConfig
      ? (db.prepare('SELECT local_config_path FROM mesh_servers WHERE local_config_path IS NOT NULL LIMIT 1').get() as
          | { local_config_path?: string }
          | undefined)
      : undefined;

    const encryptionRequested = Boolean(settings.backup_encryption_enabled ?? 1);
    let encryptionPassphrase = this.getBackupEncryptionPassphrase();
    if (encryptionRequested && !encryptionPassphrase) {
      encryptionPassphrase = this.getOrGenerateRecoveryPassphrase(false).passphrase;
    }
    const actuallyEncrypted = Boolean(encryptionRequested && encryptionPassphrase);
    const tablesSnapshot = options?.skipTablesSnapshot ? {} : this.snapshotAllTables();

    return {
      triggerType,
      appVersion,
      gitCommit,
      dbSchemaVersion,
      includesBranding,
      includesMeshConfig,
      primaryServerLocalConfigPath: primaryServer?.local_config_path,
      backupId,
      filename,
      filePath,
      actuallyEncrypted,
      encryptionPassphrase,
      tablesSnapshot,
      tableCounts: {
        tenants: tenantsCount,
        devices: devicesCount,
        policies: policiesCount,
        lapsVault: lapsCount,
        meshServers: meshServersCount
      }
    };
  }

  private getMeshConfigCandidates(primaryLocalConfigPath?: string): string[] {
    return [
      primaryLocalConfigPath && isAllowedMeshConfigPath(primaryLocalConfigPath) ? primaryLocalConfigPath : undefined,
      '/opt/meshcentral/meshcentral-data/config.json',
      path.resolve(process.cwd(), 'dev-meshcentral/meshcentral-data/config.json'),
      path.resolve(process.cwd(), '../dev-meshcentral/meshcentral-data/config.json')
    ].filter(Boolean) as string[];
  }

  private extractSafeMeshConfigIfValid(rawConfig: string): string | null {
    try {
      const parsedMc = JSON.parse(rawConfig);
      if (parsedMc && typeof parsedMc === 'object' && ('settings' in parsedMc || 'domains' in parsedMc)) {
        return rawConfig;
      }
    } catch {}
    return null;
  }

  private buildArchiveJsonBuffer(
    prep: ReturnType<BackupService['prepareBackupAssembly']>,
    rawDbBuffer: Buffer,
    notes?: string
  ): Buffer {
    const archivePayload = {
      format: 'VITRINE_RMM_UNIFIED_BACKUP_V2',
      manifest: {
        backupId: prep.backupId,
        filename: prep.filename,
        createdAt: new Date().toISOString(),
        triggerType: prep.triggerType,
        appVersion: prep.appVersion,
        gitCommit: prep.gitCommit,
        dbSchemaVersion: prep.dbSchemaVersion,
        includesBranding: prep.includesBranding,
        includesMeshConfig: prep.includesMeshConfig,
        encrypted: prep.actuallyEncrypted,
        notes: notes || `Automated ${prep.triggerType} system snapshot`,
        tableCounts: prep.tableCounts
      },
      brandingLogoBase64: prep.brandingLogoBase64,
      brandingFiles: prep.brandingFiles,
      meshConfigJson: prep.meshConfigJson,
      vaultKeyJson: prep.vaultKeyJson,
      updateSigningKeyPem: prep.updateSigningKeyPem,
      tablesSnapshot: prep.tablesSnapshot,
      rawDbBase64: rawDbBuffer.toString('base64')
    };
    return Buffer.from(JSON.stringify(archivePayload), 'utf8');
  }

  private prepareBackupAssembly(options?: {
    triggerType?: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore';
    notes?: string;
    actorUsername?: string;
  }) {
    const meta = this.prepareBackupAssemblyMetadata(options);
    let brandingLogoBase64: string | null = null;
    const brandingFiles: Record<string, string> = {};
    if (meta.includesBranding && fs.existsSync(BRANDING_DIR_PATH)) {
      for (const entry of fs.readdirSync(BRANDING_DIR_PATH)) {
        const ext = path.extname(entry).toLowerCase();
        if (!ALLOWED_BRANDING_EXTENSIONS.has(ext)) continue;
        const full = path.join(BRANDING_DIR_PATH, entry);
        try {
          const st = fs.statSync(full);
          if (st.isFile() && st.size <= 15 * 1024 * 1024) {
            const rawBytes = fs.readFileSync(full);
            if (!isSafeRasterMagicBytes(rawBytes, ext)) continue;
            const b64 = rawBytes.toString('base64');
            brandingFiles[entry] = b64;
            if (entry === 'logo.png') brandingLogoBase64 = b64;
          }
        } catch {}
      }
    }

    let meshConfigJson: string | null = null;
    if (meta.includesMeshConfig) {
      const mcPath = this.getMeshConfigCandidates(meta.primaryServerLocalConfigPath).find((p) => {
        try {
          return isAllowedMeshConfigPath(p) && fs.existsSync(p) && fs.statSync(p).isFile();
        } catch {
          return false;
        }
      });
      if (mcPath) {
        try {
          meshConfigJson = this.extractSafeMeshConfigIfValid(fs.readFileSync(mcPath, 'utf8'));
        } catch {}
      }
    }

    let vaultKeyJson: string | null = null;
    const vaultKeyPath = path.join(DATA_DIR_PATH, '.vault-key.json');
    if (meta.actuallyEncrypted && fs.existsSync(vaultKeyPath)) {
      try {
        vaultKeyJson = fs.readFileSync(vaultKeyPath, 'utf8');
      } catch {}
    }

    let updateSigningKeyPem: string | null = null;
    const updateSigningKeyPath = path.join(DATA_DIR_PATH, UPDATE_SIGNING_KEY_FILENAME);
    if (meta.actuallyEncrypted && fs.existsSync(updateSigningKeyPath) && !fs.lstatSync(updateSigningKeyPath).isSymbolicLink()) {
      try {
        updateSigningKeyPem = fs.readFileSync(updateSigningKeyPath, 'utf8');
      } catch {}
    }

    return {
      ...meta,
      brandingLogoBase64,
      brandingFiles,
      meshConfigJson,
      vaultKeyJson,
      updateSigningKeyPem
    };
  }

  private async prepareBackupAssemblyAsync(options?: {
    triggerType?: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore';
    notes?: string;
    actorUsername?: string;
  }) {
    const meta = this.prepareBackupAssemblyMetadata(options);
    let brandingLogoBase64: string | null = null;
    const brandingFiles: Record<string, string> = {};
    if (meta.includesBranding && fs.existsSync(BRANDING_DIR_PATH)) {
      for (const entry of await fs.promises.readdir(BRANDING_DIR_PATH)) {
        const ext = path.extname(entry).toLowerCase();
        if (!ALLOWED_BRANDING_EXTENSIONS.has(ext)) continue;
        const full = path.join(BRANDING_DIR_PATH, entry);
        try {
          const st = await fs.promises.stat(full);
          if (st.isFile() && st.size <= 15 * 1024 * 1024) {
            const rawBytes = await fs.promises.readFile(full);
            if (!isSafeRasterMagicBytes(rawBytes, ext)) continue;
            const b64 = rawBytes.toString('base64');
            brandingFiles[entry] = b64;
            if (entry === 'logo.png') brandingLogoBase64 = b64;
          }
        } catch {}
      }
    }

    let meshConfigJson: string | null = null;
    if (meta.includesMeshConfig) {
      for (const p of this.getMeshConfigCandidates(meta.primaryServerLocalConfigPath)) {
        try {
          if (isAllowedMeshConfigPath(p) && fs.existsSync(p) && (await fs.promises.stat(p)).isFile()) {
            const extracted = this.extractSafeMeshConfigIfValid(await fs.promises.readFile(p, 'utf8'));
            if (extracted) {
              meshConfigJson = extracted;
              break;
            }
          }
        } catch {}
      }
    }

    let vaultKeyJson: string | null = null;
    const vaultKeyPath = path.join(DATA_DIR_PATH, '.vault-key.json');
    if (meta.actuallyEncrypted && fs.existsSync(vaultKeyPath)) {
      try {
        vaultKeyJson = await fs.promises.readFile(vaultKeyPath, 'utf8');
      } catch {}
    }

    let updateSigningKeyPem: string | null = null;
    const updateSigningKeyPath = path.join(DATA_DIR_PATH, UPDATE_SIGNING_KEY_FILENAME);
    if (meta.actuallyEncrypted && fs.existsSync(updateSigningKeyPath) && !fs.lstatSync(updateSigningKeyPath).isSymbolicLink()) {
      try {
        updateSigningKeyPem = await fs.promises.readFile(updateSigningKeyPath, 'utf8');
      } catch {}
    }

    return {
      ...meta,
      brandingLogoBase64,
      brandingFiles,
      meshConfigJson,
      vaultKeyJson,
      updateSigningKeyPem
    };
  }

  private finalizeBackupRecordFromDigest(
    prep: ReturnType<BackupService['prepareBackupAssemblyMetadata']>,
    sizeBytes: number,
    sha256Hash: string,
    options?: { notes?: string; formatVersion?: number }
  ) {
    db.prepare(`
      INSERT INTO system_backups (
        id, filename, file_path, size_bytes, trigger_type, app_version, git_commit,
        db_schema_version, sha256_hash, includes_branding, includes_mesh_config, notes,
        encrypted, offsite_synced, offsite_location
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'local-only')
    `).run(
      prep.backupId,
      prep.filename,
      prep.filePath,
      sizeBytes,
      prep.triggerType,
      prep.appVersion,
      prep.gitCommit,
      prep.dbSchemaVersion,
      sha256Hash,
      prep.includesBranding ? 1 : 0,
      prep.includesMeshConfig ? 1 : 0,
      options?.notes || `System backup (${prep.triggerType})`,
      prep.actuallyEncrypted ? 1 : 0
    );

    this.enforceRetentionPolicy();

    const createdAtIso = new Date().toISOString();
    return {
      id: prep.backupId,
      filename: prep.filename,
      filePath: prep.filePath,
      file_path: prep.filePath,
      sizeBytes,
      size_bytes: sizeBytes,
      triggerType: prep.triggerType,
      trigger_type: prep.triggerType,
      appVersion: prep.appVersion,
      app_version: prep.appVersion,
      gitCommit: prep.gitCommit,
      git_commit: prep.gitCommit,
      dbSchemaVersion: prep.dbSchemaVersion,
      db_schema_version: prep.dbSchemaVersion,
      formatVersion: options?.formatVersion ?? 2,
      sha256Hash,
      sha256_hash: sha256Hash,
      includesBranding: prep.includesBranding,
      includesMeshConfig: prep.includesMeshConfig,
      encrypted: prep.actuallyEncrypted,
      offsiteSynced: false,
      offsiteLocation: 'local-only',
      notes: options?.notes || `System backup (${prep.triggerType})`,
      createdAt: createdAtIso,
      created_at: createdAtIso
    };
  }

  private finalizeBackupRecord(
    prep: ReturnType<BackupService['prepareBackupAssembly']>,
    finalDiskBuffer: Buffer,
    options?: { notes?: string }
  ) {
    const sha256Hash = crypto.createHash('sha256').update(finalDiskBuffer).digest('hex');
    const sizeBytes = finalDiskBuffer.length;
    return this.finalizeBackupRecordFromDigest(prep, sizeBytes, sha256Hash, {
      notes: options?.notes,
      formatVersion: 2
    });
  }

  public createBackup(options?: {
    triggerType?: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore';
    notes?: string;
    actorUsername?: string;
  }) {
    const prep = this.prepareBackupAssembly(options);
    const rawDbBuffer = this.createConsistentSqliteSnapshotBuffer();
    const jsonBuffer = this.buildArchiveJsonBuffer(prep, rawDbBuffer, options?.notes);
    const compressed = zlib.gzipSync(jsonBuffer, { level: 6 });
    const finalDiskBuffer = prep.actuallyEncrypted
      ? encryptBufferAesGcm(compressed, prep.encryptionPassphrase)
      : compressed;

    writeFileAtomicallySync(prep.filePath, finalDiskBuffer, 0o600);
    return this.finalizeBackupRecord(prep, finalDiskBuffer, options);
  }

  /**
   * Creates a streaming V3 backup archive (USTAR tar -> gzip -> VRMMENC2 AEAD) without
   * loading the SQLite database or backup archive into JS memory.
   */
  public async createBackupStreamed(options?: {
    triggerType?: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore';
    notes?: string;
    actorUsername?: string;
  }) {
    const prep = this.prepareBackupAssemblyMetadata({
      ...options,
      skipTablesSnapshot: true
    });
    await fs.promises.mkdir(TMP_DIR_PATH, { recursive: true, mode: 0o700 });
    const tempDbPath = path.join(TMP_DIR_PATH, `vitrine-v3-snap-${crypto.randomUUID()}.db`);
    const tmpArchivePath = `${prep.filePath}.tmp.${crypto.randomUUID()}`;

    try {
      const rawDb = getRawDatabaseHandle();
      if (typeof (db as any).backup === 'function') {
        await (db as any).backup(tempDbPath);
      } else if (rawDb && typeof rawDb.backup === 'function') {
        await rawDb.backup(tempDbPath);
      } else {
        const escapedPath = tempDbPath.replace(/'/g, "''");
        db.exec(`VACUUM INTO '${escapedPath}'`);
      }
      try {
        await fs.promises.chmod(tempDbPath, 0o600);
      } catch {}

      const createdAt = new Date().toISOString();
      const manifestPayload = {
        format: 'VITRINE_RMM_UNIFIED_BACKUP_V3',
        formatVersion: 3,
        backupId: prep.backupId,
        filename: prep.filename,
        createdAt,
        triggerType: prep.triggerType,
        appVersion: prep.appVersion,
        gitCommit: prep.gitCommit,
        schemaVersion: prep.dbSchemaVersion,
        dbSchemaVersion: prep.dbSchemaVersion,
        includesBranding: prep.includesBranding,
        includesMeshConfig: prep.includesMeshConfig,
        encrypted: prep.actuallyEncrypted,
        notes: options?.notes || `Automated ${prep.triggerType} system snapshot`,
        deviceCount: prep.tableCounts.devices,
        tables: prep.tableCounts,
        tableCounts: prep.tableCounts
      };

      const tarEntries: TarStreamEntryInput[] = [
        {
          entryPath: 'manifest.json',
          mode: 0o600,
          buffer: Buffer.from(JSON.stringify(manifestPayload, null, 2), 'utf8')
        },
        {
          entryPath: 'vitrine.db',
          mode: 0o600,
          filePath: tempDbPath
        }
      ];

      const vaultKeyPath = path.join(DATA_DIR_PATH, '.vault-key.json');
      if (prep.actuallyEncrypted && fs.existsSync(vaultKeyPath) && !fs.lstatSync(vaultKeyPath).isSymbolicLink()) {
        tarEntries.push({
          entryPath: '.vault-key.json',
          mode: 0o600,
          filePath: vaultKeyPath
        });
      }

      const updateSigningKeyPath = path.join(DATA_DIR_PATH, UPDATE_SIGNING_KEY_FILENAME);
      if (
        prep.actuallyEncrypted &&
        fs.existsSync(updateSigningKeyPath) &&
        !fs.lstatSync(updateSigningKeyPath).isSymbolicLink()
      ) {
        tarEntries.push({
          entryPath: UPDATE_SIGNING_KEY_FILENAME,
          mode: 0o600,
          filePath: updateSigningKeyPath
        });
      }

      if (prep.includesMeshConfig) {
        for (const p of this.getMeshConfigCandidates(prep.primaryServerLocalConfigPath)) {
          try {
            if (isAllowedMeshConfigPath(p) && fs.existsSync(p) && (await fs.promises.stat(p)).isFile()) {
              const extracted = this.extractSafeMeshConfigIfValid(await fs.promises.readFile(p, 'utf8'));
              if (extracted) {
                tarEntries.push({
                  entryPath: 'mesh-config.json',
                  mode: 0o600,
                  buffer: Buffer.from(extracted, 'utf8')
                });
                break;
              }
            }
          } catch {}
        }
      }

      if (prep.includesBranding && fs.existsSync(BRANDING_DIR_PATH)) {
        for (const entry of await fs.promises.readdir(BRANDING_DIR_PATH)) {
          const ext = path.extname(entry).toLowerCase();
          if (!ALLOWED_BRANDING_EXTENSIONS.has(ext)) continue;
          const safeAsset = path.basename(entry).replace(/[^a-zA-Z0-9._-]/g, '_');
          if (!safeAsset) continue;
          const full = path.join(BRANDING_DIR_PATH, entry);
          try {
            const lst = await fs.promises.lstat(full);
            if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 15 * 1024 * 1024) continue;
            const headBuf = await this.readFilePrefixAsync(full, 12);
            if (!isSafeRasterMagicBytes(headBuf, ext)) continue;
            tarEntries.push({
              entryPath: `branding/${safeAsset}`,
              mode: 0o644,
              filePath: full,
              size: lst.size
            });
          } catch {}
        }
        // Also include uploaded Screen Hold Theme video clips (MP4 / WebM) stored under BRANDING_DIR/hold-themes/
        const holdThemesBackupDir = path.join(BRANDING_DIR_PATH, 'hold-themes');
        if (fs.existsSync(holdThemesBackupDir)) {
          for (const entry of await fs.promises.readdir(holdThemesBackupDir)) {
            if (!/^ht-[a-zA-Z0-9._-]+\.(mp4|webm)$/.test(entry)) continue;
            const full = path.join(holdThemesBackupDir, entry);
            try {
              const lst = await fs.promises.lstat(full);
              if (lst.isSymbolicLink() || !lst.isFile() || lst.size < 16 || lst.size > 25 * 1024 * 1024) continue;
              const headBuf = await this.readFilePrefixAsync(full, 12);
              const isMp4 = headBuf.length >= 8 && headBuf.subarray(4, 8).toString('ascii') === 'ftyp';
              const isWebm =
                headBuf.length >= 4 && headBuf[0] === 0x1a && headBuf[1] === 0x45 && headBuf[2] === 0xdf && headBuf[3] === 0xa3;
              if (!isMp4 && !isWebm) continue;
              tarEntries.push({
                entryPath: `branding/hold-themes/${entry}`,
                mode: 0o644,
                filePath: full,
                size: lst.size
              });
            } catch {}
          }
        }
      }

      const tarStream = new PassThrough({ highWaterMark: 65536 });
      const gzipStream = zlib.createGzip({ level: 6, chunkSize: 65536 });
      const encryptLayer: Transform = prep.actuallyEncrypted
        ? createStreamingEncryptStream(prep.encryptionPassphrase)
        : new PassThrough();

      const hasher = crypto.createHash('sha256');
      let sizeBytes = 0;
      const digestTransform = new Transform({
        transform(chunk, _encoding, callback) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          sizeBytes += buf.length;
          hasher.update(buf);
          callback(null, buf);
        }
      });

      const writeStream = fs.createWriteStream(tmpArchivePath, { mode: 0o600 });

      await Promise.all([
        writeTarArchiveToStream(tarStream, tarEntries),
        pipeline(tarStream, gzipStream, encryptLayer, digestTransform, writeStream)
      ]);

      try {
        await fs.promises.chmod(tmpArchivePath, 0o600);
      } catch {}
      await fs.promises.rename(tmpArchivePath, prep.filePath);

      const sha256Hash = hasher.digest('hex');
      return this.finalizeBackupRecordFromDigest(prep, sizeBytes, sha256Hash, {
        notes: options?.notes,
        formatVersion: 3
      });
    } catch (err) {
      try {
        if (fs.existsSync(tmpArchivePath)) await fs.promises.unlink(tmpArchivePath);
      } catch {}
      throw err;
    } finally {
      try {
        if (fs.existsSync(tempDbPath)) await fs.promises.unlink(tempDbPath);
      } catch {}
    }
  }

  public async createBackupAsync(options?: {
    triggerType?: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore';
    notes?: string;
    actorUsername?: string;
  }) {
    return await this.createBackupStreamed(options);
  }

  public async syncAllToOffsiteVault(forceAll = false): Promise<{
    success: boolean;
    provider: string;
    bucket: string;
    syncedCount: number;
    failedCount: number;
    errors: string[];
    encryptionCipher: string;
    message: string;
  }> {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const provider = settings.backup_offsite_provider || 's3';
    const endpoint = (settings.backup_offsite_endpoint || '').trim();
    const bucket = (settings.backup_offsite_bucket || '').trim();
    const region = resolveOffsiteRegion(settings.backup_offsite_region, endpoint);
    const accessKey = decryptVaultSecret(settings.backup_offsite_access_key);
    const secretKey = decryptVaultSecret(settings.backup_offsite_secret_key);
    const encryptionEnabled = Boolean(settings.backup_encryption_enabled ?? 1);
    const cipherLabel = encryptionEnabled ? 'AES-256-GCM (Scrypt KDF)' : 'Unencrypted Gzip (Vault Key Redacted)';

    if (!endpoint || !bucket || !accessKey || !secretKey) {
      return {
        success: false,
        provider,
        bucket: bucket || '(unconfigured)',
        syncedCount: 0,
        failedCount: 0,
        errors: ['Offsite S3 vault credentials are incomplete.'],
        encryptionCipher: cipherLabel,
        message:
          'Offsite S3 vault credentials (Endpoint URL, Bucket Name, Access Key, and Secret Key) must be configured in Settings before syncing.'
      };
    }

    const pending = (
      forceAll
        ? db.prepare('SELECT * FROM system_backups ORDER BY created_at DESC').all()
        : db.prepare('SELECT * FROM system_backups WHERE offsite_synced = 0 ORDER BY created_at DESC').all()
    ) as any[];

    if (pending.length === 0) {
      return {
        success: true,
        provider,
        bucket,
        syncedCount: 0,
        failedCount: 0,
        errors: [],
        encryptionCipher: cipherLabel,
        message: `All local backups are already synchronized with offsite ${provider.toUpperCase()} bucket (${bucket}).`
      };
    }

    let syncedCount = 0;
    const errors: string[] = [];

    for (const b of pending) {
      if (!this.isPathInsideBackupsDir(b.file_path) || !fs.existsSync(b.file_path)) {
        errors.push(`${b.filename}: Local archive missing or outside managed backups directory.`);
        continue;
      }
      const diskPrefix = await this.readFilePrefixAsync(b.file_path, 64);
      const isEncryptedFile = isEncryptedArchiveBuffer(diskPrefix) || isStreamingEncryptedArchiveBuffer(diskPrefix);
      const diskBody = await fs.promises.readFile(b.file_path);
      let bodyToUpload: Buffer = diskBody;

      // Never upload plaintext .vault-key.json or agent-update-signing.key to offsite S3 when archive is unencrypted
      if (!isEncryptedFile) {
        try {
          const inspected = await this.inspectOrExtractArchiveAsync({ buffer: diskBody }, { inspectOnly: true });
          if (inspected.kind === 'v2_json') {
            if (inspected.parsed && (inspected.parsed.vaultKeyJson || inspected.parsed.updateSigningKeyPem)) {
              inspected.parsed.vaultKeyJson = null;
              delete inspected.parsed.vaultKeyJson;
              inspected.parsed.updateSigningKeyPem = null;
              delete inspected.parsed.updateSigningKeyPem;
              bodyToUpload = (await gzipAsync(Buffer.from(JSON.stringify(inspected.parsed), 'utf8'))) as Buffer;
            }
          } else if (
            inspected.entries.includes('.vault-key.json') ||
            inspected.entries.includes(UPDATE_SIGNING_KEY_FILENAME)
          ) {
            errors.push(
              `${b.filename}: Refused to upload unencrypted V3 archive containing sensitive key material.`
            );
            continue;
          }
        } catch (stripErr: any) {
          errors.push(
            `${b.filename}: Refused to upload unencrypted archive because vault key redaction failed (${stripErr?.message || 'corrupt gzip'}).`
          );
          continue;
        }
      }

      const up = await uploadBufferToS3Compatible({
        endpointUrl: endpoint,
        bucket,
        objectKey: b.filename,
        accessKeyId: accessKey,
        secretAccessKey: secretKey,
        body: bodyToUpload,
        region
      });
      if (up.ok && up.location) {
        db.prepare('UPDATE system_backups SET offsite_synced = 1, offsite_location = ? WHERE id = ?').run(
          up.location,
          b.id
        );
        syncedCount++;
      } else if (up.error) {
        errors.push(`${b.filename}: ${up.error}`);
      }
    }

    if (errors.length > 0) {
      return {
        success: false,
        provider,
        bucket,
        syncedCount,
        failedCount: errors.length,
        errors,
        encryptionCipher: cipherLabel,
        message:
          syncedCount > 0
            ? `Uploaded ${syncedCount} backup(s), but ${errors.length} failed: ${errors.slice(0, 3).join('; ')}`
            : `Offsite sync failed: ${errors[0]}`
      };
    }

    return {
      success: true,
      provider,
      bucket,
      syncedCount,
      failedCount: 0,
      errors: [],
      encryptionCipher: cipherLabel,
      message: `Uploaded ${syncedCount} backup archive(s) to offsite ${provider.toUpperCase()} bucket (${bucket}).`
    };
  }

  public async listOffsiteBackups(): Promise<{
    success: boolean;
    bucket: string;
    objects: Array<{ key: string; sizeBytes: number; lastModified: string; etag: string }>;
    error?: string;
  }> {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const endpoint = (settings.backup_offsite_endpoint || '').trim();
    const bucket = (settings.backup_offsite_bucket || '').trim();
    const region = resolveOffsiteRegion(settings.backup_offsite_region, endpoint);
    const accessKey = decryptVaultSecret(settings.backup_offsite_access_key);
    const secretKey = decryptVaultSecret(settings.backup_offsite_secret_key);

    if (!endpoint || !bucket || !accessKey || !secretKey) {
      return { success: false, bucket: bucket || '', objects: [], error: 'Offsite S3 vault is not configured.' };
    }

    try {
      const objects: Array<{ key: string; sizeBytes: number; lastModified: string; etag: string }> = [];
      let continuationToken: string | null = null;
      for (let page = 0; page < 50; page++) {
        const queryParams: Record<string, string> = { 'list-type': '2', 'max-keys': '100' };
        if (continuationToken) {
          queryParams['continuation-token'] = continuationToken;
        }
        const signed = signS3Request({
          method: 'GET',
          endpointUrl: endpoint,
          bucket,
          queryParams,
          accessKeyId: accessKey,
          secretAccessKey: secretKey,
          region
        });

        const res = await safeOutboundFetch(signed.targetUrl, {
          method: 'GET',
          headers: signed.headers,
          timeoutMs: 20000,
          maxBytes: 4 * 1024 * 1024,
          safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
        });

        if (res.status < 200 || res.status >= 300) {
          return {
            success: false,
            bucket,
            objects: [],
            error: `Offsite S3 HTTP ${res.status}: ${res.body.toString('utf8').slice(0, 200)}`
          };
        }

        const xml = res.body.toString('utf8');
        const contentRegex = /<Contents>([\s\S]*?)<\/Contents>/g;
        let match: RegExpExecArray | null;
        while ((match = contentRegex.exec(xml)) !== null) {
          const block = match[1];
          const key = decodeXmlEntities(block.match(/<Key>([^<]+)<\/Key>/)?.[1] || '');
          const sizeBytes = Number(block.match(/<Size>(\d+)<\/Size>/)?.[1] || 0);
          const lastModified = decodeXmlEntities(block.match(/<LastModified>([^<]+)<\/LastModified>/)?.[1] || '');
          const etag = decodeXmlEntities(block.match(/<ETag>([^<]+)<\/ETag>/)?.[1] || '').replace(/"/g, '');
          if (key) {
            objects.push({ key, sizeBytes, lastModified, etag });
          }
        }

        const isTruncated = /<IsTruncated>\s*true\s*<\/IsTruncated>/i.test(xml);
        const nextToken = decodeXmlEntities(xml.match(/<NextContinuationToken>([^<]+)<\/NextContinuationToken>/)?.[1] || '');
        if (!isTruncated || !nextToken) break;
        continuationToken = nextToken;
      }
      return { success: true, bucket, objects };
    } catch (err: any) {
      return { success: false, bucket, objects: [], error: err?.message || 'Failed to list offsite objects' };
    }
  }

  public async pullBackupFromOffsite(objectKey: string, passphrase?: string) {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const endpoint = (settings.backup_offsite_endpoint || '').trim();
    const bucket = (settings.backup_offsite_bucket || '').trim();
    const region = resolveOffsiteRegion(settings.backup_offsite_region, endpoint);
    const accessKey = decryptVaultSecret(settings.backup_offsite_access_key);
    const secretKey = decryptVaultSecret(settings.backup_offsite_secret_key);

    if (!endpoint || !bucket || !accessKey || !secretKey) {
      throw new Error('Offsite S3 vault is not configured.');
    }

    const signed = signS3Request({
      method: 'GET',
      endpointUrl: endpoint,
      bucket,
      objectKey,
      accessKeyId: accessKey,
      secretAccessKey: secretKey,
      region
    });

    const res = await safeOutboundFetch(signed.targetUrl, {
      method: 'GET',
      headers: signed.headers,
      timeoutMs: 180000,
      maxBytes: MAX_GUNZIP_BYTES,
      safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
    });

    if (res.status < 200 || res.status >= 300) {
      throw new Error(`Offsite S3 download failed (${res.status}): ${res.body.toString('utf8').slice(0, 200)}`);
    }

    // Validate archive asynchronously before persisting to local catalog
    let preParsedManifest: any = null;
    const encrypted = isEncryptedArchiveBuffer(res.body) || isStreamingEncryptedArchiveBuffer(res.body);
    try {
      const parsed = await this.unpackArchiveBufferAsync(res.body, passphrase);
      const isV2 = parsed?.format === 'VITRINE_RMM_UNIFIED_BACKUP_V2';
      const isV3 = parsed?.format === 'VITRINE_RMM_UNIFIED_BACKUP_V3' || Number(parsed?.formatVersion) === 3;
      if ((!isV2 && !isV3) || !parsed?.manifest) {
        throw new Error('Unrecognized Vitrine backup manifest format.');
      }
      preParsedManifest = parsed.manifest;
    } catch (err: any) {
      if (!(encrypted && !passphrase && !this.getBackupEncryptionPassphrase())) {
        throw new Error(`Invalid or corrupted offsite backup archive: ${err?.message || 'Unable to parse manifest'}`);
      }
    }

    return await this.importUploadedBackupAsync({
      filename: path.basename(objectKey),
      rawBuffer: res.body,
      passphrase,
      notes: `Pulled from offsite vault s3://${bucket}/${objectKey}`,
      preParsedManifest
    });
  }

  public enforceRetentionPolicy() {
    try {
      const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
      const maxCount = Math.max(2, Number(settings.backup_retention_count || 14));
      const maxStorageBytes = Math.max(64, Number(settings.backup_max_storage_mb || 2048)) * 1024 * 1024;

      const allBackups = db
        .prepare('SELECT * FROM system_backups ORDER BY created_at DESC, rowid DESC')
        .all() as Array<any>;

      let runningBytes = 0;
      for (let idx = 0; idx < allBackups.length; idx++) {
        const b = allBackups[idx];
        runningBytes += Number(b.size_bytes || 0);
        // Always retain at least the 2 newest snapshots regardless of storage cap
        const exceedsCount = idx >= maxCount;
        const exceedsStorage = idx >= 2 && runningBytes > maxStorageBytes;

        if (exceedsCount || exceedsStorage) {
          if (this.isPathInsideBackupsDir(b.file_path) && fs.existsSync(b.file_path)) {
            try {
              fs.unlinkSync(b.file_path);
            } catch {}
          }
          db.prepare('DELETE FROM system_backups WHERE id = ?').run(b.id);
        }
      }
    } catch {
      // Ignore retention errors
    }
  }

  public listBackups() {
    const rows = db.prepare('SELECT * FROM system_backups ORDER BY created_at DESC').all() as Array<any>;
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const maxStorageMb = Number(settings.backup_max_storage_mb || 2048);
    const retentionCount = Number(settings.backup_retention_count || 14);

    let totalBytes = 0;
    const items = rows.map((r) => {
      totalBytes += Number(r.size_bytes || 0);
      const compat = this.inspectCompatibility(
        Number(r.db_schema_version || APP_SCHEMA_VERSION),
        r.app_version || APP_VERSION,
        r.git_commit || APP_INSTALLED_COMMIT
      );
      return {
        ...r,
        compatibility: compat
      };
    });

    return {
      backups: items,
      storage: {
        usedBytes: totalBytes,
        usedMb: Number((totalBytes / (1024 * 1024)).toFixed(2)),
        maxStorageMb,
        retentionCount,
        currentSoftwareVersion: APP_VERSION,
        currentGitCommit: APP_INSTALLED_COMMIT,
        currentDbSchemaVersion: Number(settings.db_schema_version || APP_SCHEMA_VERSION),
        targetSoftwareSchemaVersion: APP_SCHEMA_VERSION
      }
    };
  }

  private moveFileSyncWithExdevFallback(srcPath: string, dstPath: string): void {
    try {
      fs.renameSync(srcPath, dstPath);
    } catch (err: any) {
      if (err?.code !== 'EXDEV') throw err;
      const tmpInTargetDir = `${dstPath}.move-${crypto.randomUUID()}`;
      try {
        fs.copyFileSync(srcPath, tmpInTargetDir);
        try {
          fs.chmodSync(tmpInTargetDir, 0o600);
        } catch {}
        fs.renameSync(tmpInTargetDir, dstPath);
        try {
          fs.unlinkSync(srcPath);
        } catch {}
      } catch (copyErr) {
        try {
          if (fs.existsSync(tmpInTargetDir)) fs.unlinkSync(tmpInTargetDir);
        } catch {}
        throw copyErr;
      }
    }
  }

  private verifySqliteFileIntegrity(
    dbPath: string,
    mode: 'quick_check' | 'integrity_check' = 'quick_check'
  ): { ok: true } | { ok: false; error: string } {
    try {
      const fd = fs.openSync(dbPath, 'r');
      const header = Buffer.alloc(16);
      try {
        const bytesRead = fs.readSync(fd, header, 0, 16, 0);
        if (bytesRead < 16 || !header.subarray(0, 16).toString('ascii').startsWith('SQLite format 3')) {
          return { ok: false, error: 'Backup archive contains an invalid database image.' };
        }
      } finally {
        fs.closeSync(fd);
      }

      const SqliteCtor = db.constructor as new (filePath: string, opts?: Record<string, unknown>) => any;
      const stagedDb = new SqliteCtor(dbPath, { readonly: true, fileMustExist: true });
      let integrityResult = '';
      try {
        const checkRow = stagedDb.prepare(`PRAGMA ${mode}`).get() as Record<string, unknown> | undefined;
        integrityResult = checkRow ? String(Object.values(checkRow)[0] || '').toLowerCase() : '';
      } finally {
        stagedDb.close();
      }
      if (integrityResult !== 'ok') {
        return {
          ok: false,
          error: `Backup database failed integrity check (${integrityResult || 'unknown'}); live database left untouched.`
        };
      }
      return { ok: true };
    } catch (integErr: any) {
      return {
        ok: false,
        error: `Backup database failed integrity verification: ${integErr?.message || 'corrupt database'}`
      };
    }
  }

  private stageAndVerifyRestoreDbFile(rawDbBase64: string): { ok: true; tempPath: string } | { ok: false; error: string } {
    const decodedDb = Buffer.from(rawDbBase64, 'base64');
    const sqliteHeader = decodedDb.subarray(0, 16).toString('ascii');
    if (!sqliteHeader.startsWith('SQLite format 3')) {
      return { ok: false, error: 'Backup archive contains an invalid database image.' };
    }

    const tempReplacePath = `${DB_FILE_PATH}.restore-${Date.now()}-${crypto.randomBytes(3).toString('hex')}.tmp`;
    fs.writeFileSync(tempReplacePath, decodedDb, { mode: 0o600 });

    const verified = this.verifySqliteFileIntegrity(tempReplacePath, 'integrity_check');
    if (!verified.ok) {
      try {
        if (fs.existsSync(tempReplacePath)) fs.unlinkSync(tempReplacePath);
      } catch {}
      return verified;
    }
    return { ok: true, tempPath: tempReplacePath };
  }

  private cleanupWalSidecars(): void {
    for (const suffix of ['-wal', '-shm', '-journal']) {
      const walFile = `${DB_FILE_PATH}${suffix}`;
      if (fs.existsSync(walFile)) {
        try {
          fs.unlinkSync(walFile);
        } catch {}
      }
    }
  }

  private restoreUpdateSigningKeyFromArchive(
    updateSigningKeyPem?: string | null,
    forceRestore = true,
    throwOnError = false
  ): boolean {
    if (!updateSigningKeyPem || typeof updateSigningKeyPem !== 'string') return false;
    try {
      const keyObj = crypto.createPrivateKey({ key: updateSigningKeyPem, format: 'pem' });
      if (keyObj.type !== 'private' || keyObj.asymmetricKeyType !== 'ed25519') {
        throw new Error('Backup archive update signing key is not a valid Ed25519 private key.');
      }
      const uskPath = path.join(DATA_DIR_PATH, UPDATE_SIGNING_KEY_FILENAME);
      if (fs.existsSync(uskPath)) {
        if (fs.lstatSync(uskPath).isSymbolicLink()) {
          throw new Error('Refusing to overwrite symlinked agent-update-signing.key during restore.');
        }
        if (!forceRestore) return false;
      }
      writeFileAtomicallySync(uskPath, updateSigningKeyPem, 0o600);
      invalidateUpdateSigningKeyCache();
      return true;
    } catch (err) {
      if (throwOnError) throw err;
      return false;
    }
  }

  private performBinaryDatabaseSwapAndRestoreVault(
    tempReplacePath: string,
    vaultKeyJson?: string | null,
    updateSigningKeyPem?: string | null
  ): void {
    const preRestoreDbBak = `${DB_FILE_PATH}.pre-restore.bak`;
    const vkPath = path.join(DATA_DIR_PATH, '.vault-key.json');
    const prevVkRaw =
      fs.existsSync(vkPath) && !fs.lstatSync(vkPath).isSymbolicLink() ? fs.readFileSync(vkPath, 'utf8') : null;
    const uskPath = path.join(DATA_DIR_PATH, UPDATE_SIGNING_KEY_FILENAME);
    const prevUskRaw =
      fs.existsSync(uskPath) && !fs.lstatSync(uskPath).isSymbolicLink() ? fs.readFileSync(uskPath, 'utf8') : null;

    let movedPrevDb = false;
    try {
      try {
        closeDatabase();
      } catch {}
      this.cleanupWalSidecars();
      if (fs.existsSync(DB_FILE_PATH)) {
        if (fs.existsSync(preRestoreDbBak)) {
          try {
            fs.unlinkSync(preRestoreDbBak);
          } catch {}
        }
        fs.renameSync(DB_FILE_PATH, preRestoreDbBak);
        movedPrevDb = true;
      }
      this.moveFileSyncWithExdevFallback(tempReplacePath, DB_FILE_PATH);

      if (vaultKeyJson) {
        this.restoreVaultKeyFromArchive(vaultKeyJson, true, true);
      }
      reloadVaultMasterKey();

      if (updateSigningKeyPem) {
        this.restoreUpdateSigningKeyFromArchive(updateSigningKeyPem, true, true);
      } else {
        invalidateUpdateSigningKeyCache();
      }

      reopenDatabase();
      runDatabaseMigrations();

      if (movedPrevDb && fs.existsSync(preRestoreDbBak)) {
        try {
          fs.unlinkSync(preRestoreDbBak);
        } catch {}
      }
    } catch (swapErr) {
      if (prevVkRaw !== null) {
        try {
          writeFileAtomicallySync(vkPath, prevVkRaw, 0o600);
          reloadVaultMasterKey();
        } catch {}
      }
      if (prevUskRaw !== null) {
        try {
          writeFileAtomicallySync(uskPath, prevUskRaw, 0o600);
          invalidateUpdateSigningKeyCache();
        } catch {}
      } else if (updateSigningKeyPem) {
        try {
          if (fs.existsSync(uskPath) && !fs.lstatSync(uskPath).isSymbolicLink()) {
            fs.unlinkSync(uskPath);
          }
          invalidateUpdateSigningKeyCache();
        } catch {}
      }
      try {
        closeDatabase();
        this.cleanupWalSidecars();
        if (movedPrevDb && fs.existsSync(preRestoreDbBak)) {
          if (fs.existsSync(DB_FILE_PATH)) {
            try {
              fs.unlinkSync(DB_FILE_PATH);
            } catch {}
          }
          fs.renameSync(preRestoreDbBak, DB_FILE_PATH);
        }
        reopenDatabase();
      } catch {}
      throw swapErr;
    } finally {
      try {
        if (fs.existsSync(tempReplacePath)) {
          fs.unlinkSync(tempReplacePath);
        }
      } catch {}
    }
  }

  private readTablesSnapshotFromSqliteFile(dbPath: string): Record<string, any[]> {
    const SqliteCtor = db.constructor as new (filePath: string, opts?: Record<string, unknown>) => any;
    const srcDb = new SqliteCtor(dbPath, { readonly: true, fileMustExist: true });
    try {
      const tableRows = srcDb
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'devices_fts%' AND COALESCE(sql, '') NOT LIKE 'CREATE VIRTUAL TABLE%' AND name NOT IN ('system_backups', 'auth_sessions', 'device_telemetry_history', 'network_history', 'agent_tasks', 'script_executions', 'software_inventory')"
        )
        .all() as Array<{ name: string }>;
      const snapshot: Record<string, any[]> = {};
      for (const { name } of tableRows) {
        if (/^[a-zA-Z0-9_]+$/.test(name)) {
          snapshot[name] = srcDb.prepare(`SELECT * FROM "${name}"`).all();
        }
      }
      return snapshot;
    } finally {
      srcDb.close();
    }
  }

  private executeCompatibilitySafeImport(parsed: {
    tablesSnapshot?: Record<string, any[]>;
    extractedDbPath?: string | null;
    vaultKeyJson?: string | null;
    updateSigningKeyPem?: string | null;
  }): void {
    const existingDevicesCount = (db.prepare('SELECT COUNT(*) as c FROM devices').get() as any)?.c || 0;
    const existingLapsCount = (db.prepare('SELECT COUNT(*) as c FROM laps_vault').get() as any)?.c || 0;
    const vkPath = path.join(DATA_DIR_PATH, '.vault-key.json');
    const uskPath = path.join(DATA_DIR_PATH, UPDATE_SIGNING_KEY_FILENAME);
    const isEmptySystem = existingDevicesCount === 0 && existingLapsCount === 0;

    let tablesToImport = (
      parsed.tablesSnapshot && typeof parsed.tablesSnapshot === 'object'
        ? parsed.tablesSnapshot
        : parsed.extractedDbPath
        ? this.readTablesSnapshotFromSqliteFile(parsed.extractedDbPath)
        : {}
    ) as Record<string, any[]>;

    if (!fs.existsSync(vkPath) || isEmptySystem) {
      this.restoreVaultKeyFromArchive(parsed.vaultKeyJson, true);
    } else if (parsed.vaultKeyJson && typeof parsed.vaultKeyJson === 'string') {
      const archiveKeys = deriveArchiveVaultKeys(parsed.vaultKeyJson);
      if (archiveKeys.length > 0) {
        const cloned: Record<string, any[]> = {};
        for (const [tbl, rows] of Object.entries(tablesToImport)) {
          if (!Array.isArray(rows)) continue;
          cloned[tbl] = rows.map((rowItem) => {
            if (!rowItem || typeof rowItem !== 'object') return rowItem;
            const copy = { ...rowItem };
            for (const [col, val] of Object.entries(copy)) {
              if (typeof val === 'string' && (val.startsWith('enc:') || /^[0-9a-fA-F]{24}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$/.test(val))) {
                const plain = decryptVaultValueInMemory(val, archiveKeys);
                if (plain !== null && !plain.startsWith('enc:')) {
                  copy[col] = encryptVaultSecret(plain);
                }
              }
            }
            return copy;
          });
        }
        tablesToImport = cloned;
      }
    }
    if (parsed.updateSigningKeyPem && (!fs.existsSync(uskPath) || isEmptySystem)) {
      this.restoreUpdateSigningKeyFromArchive(parsed.updateSigningKeyPem, true, false);
    }

    db.pragma('foreign_keys = OFF');
    try {
      const importTx = db.transaction(() => {
        for (const [tableName, rows] of Object.entries(tablesToImport)) {
          if (!/^[a-zA-Z0-9_]+$/.test(tableName) || !Array.isArray(rows)) continue;
          if (
            tableName === 'system_backups' ||
            tableName === 'auth_sessions' ||
            tableName === 'devices_fts' ||
            tableName.startsWith('devices_fts_')
          ) {
            continue;
          }

          const targetColsInfo = db.prepare(`PRAGMA table_info("${tableName}")`).all() as Array<{ name: string }>;
          if (targetColsInfo.length === 0) continue;
          const validCols = new Set(targetColsInfo.map((c) => c.name));

          db.prepare(`DELETE FROM "${tableName}"`).run();
          for (const item of rows) {
            const cols = Object.keys(item).filter((k) => validCols.has(k));
            if (cols.length === 0) continue;
            const colList = cols.map((c) => `"${c}"`).join(', ');
            const placeholders = cols.map(() => '?').join(', ');
            db.prepare(`INSERT OR REPLACE INTO "${tableName}" (${colList}) VALUES (${placeholders})`).run(
              ...cols.map((c) => item[c])
            );
          }
        }
      });
      importTx();
      syncDeviceFtsIndex();
    } finally {
      db.pragma('foreign_keys = ON');
    }
  }

  private finalizeRestoredStateAndAssets(params: {
    row: any;
    parsed: any;
    actualSchemaVersion: number;
    compat: BackupCompatibilityReport;
    resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import';
    safetyBackupId: string | null;
    actorUsername: string;
    preservedBackups: any[];
    actorSessionRow: any;
    options?: { restoreMeshConfig?: boolean };
  }) {
    const {
      row,
      parsed,
      actualSchemaVersion,
      compat,
      resolutionMode,
      safetyBackupId,
      actorUsername,
      preservedBackups,
      actorSessionRow,
      options
    } = params;
    let migrationsApplied = false;

    if (resolutionMode !== 'compatibility_safe_import') {
      migrationsApplied = compat.status === 'older_db_auto_migratable';

      const insBak = db.prepare(`
        INSERT OR REPLACE INTO system_backups (
          id, filename, file_path, size_bytes, trigger_type, app_version, git_commit,
          db_schema_version, sha256_hash, includes_branding, includes_mesh_config, notes,
          encrypted, offsite_synced, offsite_location, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const b of preservedBackups) {
        insBak.run(
          b.id,
          b.filename,
          b.file_path,
          b.size_bytes,
          b.trigger_type,
          b.app_version,
          b.git_commit,
          b.db_schema_version,
          b.sha256_hash,
          b.includes_branding,
          b.includes_mesh_config,
          b.notes,
          b.encrypted ?? 0,
          b.offsite_synced ?? 0,
          b.offsite_location ?? 'local-only',
          b.created_at
        );
      }

      // Purge sessions captured in the backup archive so revoked/logged-out tokens cannot resurrect
      try {
        db.prepare('DELETE FROM auth_sessions').run();
      } catch {}

      if (actorSessionRow) {
        const userStillExists = db.prepare('SELECT id FROM users WHERE id = ?').get(actorSessionRow.user_id);
        if (userStillExists) {
          db.prepare(`
            INSERT OR IGNORE INTO auth_sessions (
              token_hash, user_id, expires_at, mfa_verified_until, ip_address, user_agent, created_at, auth_method, oidc_id_token
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(
            actorSessionRow.token_hash,
            actorSessionRow.user_id,
            actorSessionRow.expires_at,
            actorSessionRow.mfa_verified_until,
            actorSessionRow.ip_address,
            actorSessionRow.user_agent,
            actorSessionRow.created_at,
            actorSessionRow.auth_method || 'password',
            actorSessionRow.oidc_id_token ?? null
          );
        }
      }
      bumpAuthEpoch();
    }

    const isUploadedArchive = String(row.trigger_type || '').toLowerCase() === 'uploaded';
    const allowMeshConfigRestore = !isUploadedArchive || Boolean(options?.restoreMeshConfig === true);
    if (allowMeshConfigRestore && parsed.meshConfigJson && typeof parsed.meshConfigJson === 'string') {
      try {
        const validMc = this.extractSafeMeshConfigIfValid(parsed.meshConfigJson);
        if (validMc) {
          let targetConfigPath: string | undefined;
          try {
            const srvRow = db
              .prepare('SELECT local_config_path FROM mesh_servers WHERE local_config_path IS NOT NULL LIMIT 1')
              .get() as { local_config_path?: string } | undefined;
            if (srvRow?.local_config_path && isAllowedMeshConfigPath(srvRow.local_config_path)) {
              targetConfigPath = srvRow.local_config_path;
            }
          } catch {}
          if (!targetConfigPath) {
            targetConfigPath = [
              '/opt/meshcentral/meshcentral-data/config.json',
              path.resolve(process.cwd(), 'dev-meshcentral/meshcentral-data/config.json'),
              path.resolve(process.cwd(), '../dev-meshcentral/meshcentral-data/config.json')
            ].find((p) => isAllowedMeshConfigPath(p));
          }
          if (targetConfigPath && fs.existsSync(targetConfigPath) && !fs.lstatSync(targetConfigPath).isSymbolicLink()) {
            writeFileAtomicallySync(targetConfigPath, parsed.meshConfigJson, 0o600);
          }
        }
      } catch {
        // Non-fatal if MeshCentral config directory is unavailable or read-only
      }
    }

    try {
      if (!fs.existsSync(BRANDING_DIR_PATH)) {
        fs.mkdirSync(BRANDING_DIR_PATH, { recursive: true });
      }
      const realBrandingDir = fs.realpathSync(BRANDING_DIR_PATH);
      const writeSafeBrandingAsset = (safeAsset: string, rawBytes: Buffer) => {
        const resolvedTarget = path.resolve(realBrandingDir, safeAsset);
        if (!resolvedTarget.startsWith(realBrandingDir + path.sep)) return;
        if (!fs.existsSync(resolvedTarget) || !fs.lstatSync(resolvedTarget).isSymbolicLink()) {
          writeFileAtomicallySync(resolvedTarget, rawBytes, 0o644);
        }
      };

      if (parsed.brandingDirPath && fs.existsSync(parsed.brandingDirPath)) {
        for (const entry of fs.readdirSync(parsed.brandingDirPath)) {
          const safeAsset = path.basename(entry).replace(/[^a-zA-Z0-9._-]/g, '_');
          const ext = path.extname(safeAsset).toLowerCase();
          if (!safeAsset || !ALLOWED_BRANDING_EXTENSIONS.has(ext)) continue;
          const srcAsset = path.join(parsed.brandingDirPath, entry);
          const lst = fs.lstatSync(srcAsset);
          if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 15 * 1024 * 1024) continue;
          const rawImg = fs.readFileSync(srcAsset);
          if (isSafeRasterMagicBytes(rawImg, ext)) {
            writeSafeBrandingAsset(safeAsset, rawImg);
          }
        }
        const extractedHoldThemesDir = path.join(parsed.brandingDirPath, 'hold-themes');
        if (fs.existsSync(extractedHoldThemesDir)) {
          const targetHoldThemesDir = path.resolve(BRANDING_DIR_PATH, 'hold-themes');
          fs.mkdirSync(targetHoldThemesDir, { recursive: true, mode: 0o755 });
          for (const entry of fs.readdirSync(extractedHoldThemesDir)) {
            if (!/^ht-[a-zA-Z0-9._-]+\.(mp4|webm)$/.test(entry)) continue;
            const srcVideo = path.join(extractedHoldThemesDir, entry);
            const lst = fs.lstatSync(srcVideo);
            if (lst.isSymbolicLink() || !lst.isFile() || lst.size < 16 || lst.size > 25 * 1024 * 1024) continue;
            const rawVid = fs.readFileSync(srcVideo);
            const isMp4 = rawVid.length >= 8 && rawVid.subarray(4, 8).toString('ascii') === 'ftyp';
            const isWebm =
              rawVid.length >= 4 && rawVid[0] === 0x1a && rawVid[1] === 0x45 && rawVid[2] === 0xdf && rawVid[3] === 0xa3;
            if (!isMp4 && !isWebm) continue;
            const destVideo = path.resolve(targetHoldThemesDir, entry);
            if (!destVideo.startsWith(targetHoldThemesDir + path.sep)) continue;
            if (!fs.existsSync(destVideo) || !fs.lstatSync(destVideo).isSymbolicLink()) {
              writeFileAtomicallySync(destVideo, rawVid, 0o644);
            }
          }
        }
      } else if (parsed.brandingFiles && typeof parsed.brandingFiles === 'object') {
        for (const [name, b64] of Object.entries(parsed.brandingFiles as Record<string, string>)) {
          const safeAsset = path.basename(name).replace(/[^a-zA-Z0-9._-]/g, '_');
          const ext = path.extname(safeAsset).toLowerCase();
          if (safeAsset && ALLOWED_BRANDING_EXTENSIONS.has(ext) && typeof b64 === 'string') {
            const rawImg = Buffer.from(b64, 'base64');
            if (rawImg.length <= 15 * 1024 * 1024 && isSafeRasterMagicBytes(rawImg, ext)) {
              writeSafeBrandingAsset(safeAsset, rawImg);
            }
          }
        }
      } else if (parsed.brandingLogoBase64 && typeof parsed.brandingLogoBase64 === 'string') {
        const rawLogo = Buffer.from(parsed.brandingLogoBase64, 'base64');
        if (rawLogo.length <= 15 * 1024 * 1024 && isSafeRasterMagicBytes(rawLogo, '.png')) {
          writeSafeBrandingAsset('logo.png', rawLogo);
        }
      }
    } catch {
      // Non-fatal if branding dir is read-only
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'System Backup Restored', ?)
    `).run(
      `aud-restore-${crypto.randomUUID()}`,
      actorUsername,
      `Restored ${row.filename} atomically (Backup Schema v${actualSchemaVersion} -> Target Schema v${APP_SCHEMA_VERSION}, Mode: ${resolutionMode || 'atomic_sqlite_replace'}).`
    );

    return {
      success: true,
      restoredBackup: row,
      preRestoreSafetyBackupId: safetyBackupId,
      migrationsApplied,
      compatibility: compat,
      message: migrationsApplied
        ? `Restored ${row.filename} and automatically upgraded the database.`
        : resolutionMode === 'compatibility_safe_import'
        ? `Completed compatibility import of ${row.filename}.`
        : `Successfully restored ${row.filename} (database, credential vault, and branding assets).`
    };
  }

  private capturePreRestoreMetadata(actorSessionId?: string) {
    let preservedBackups: any[] = [];
    let actorSessionRow: any = null;
    try {
      preservedBackups = db.prepare('SELECT * FROM system_backups').all() as any[];
      if (actorSessionId) {
        const hashedActor = crypto.createHash('sha256').update(actorSessionId, 'utf8').digest('hex');
        actorSessionRow = db
          .prepare('SELECT * FROM auth_sessions WHERE token_hash = ? OR token_hash = ? LIMIT 1')
          .get(actorSessionId, hashedActor);
      }
    } catch {
      preservedBackups = [];
      actorSessionRow = null;
    }
    return { preservedBackups, actorSessionRow };
  }

  private evaluateRestoreArchiveCompatibility(params: {
    manifest: any;
    row: any;
    resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import';
    hasDatabasePayload: boolean;
    hasCompatibilityImportPayload: boolean;
  }):
    | { ok: false; response: any }
    | { ok: true; actualSchemaVersion: number; actualAppVersion: string; actualGitCommit: string; compat: BackupCompatibilityReport } {
    const actualSchemaVersion = Number(
      params.manifest?.dbSchemaVersion ?? params.manifest?.schemaVersion ?? params.row?.db_schema_version ?? APP_SCHEMA_VERSION
    );
    const actualAppVersion = String(params.manifest?.appVersion || params.row?.app_version || APP_VERSION);
    const actualGitCommit = String(params.manifest?.gitCommit || params.row?.git_commit || APP_INSTALLED_COMMIT);

    if (params.row?.id && actualSchemaVersion !== Number(params.row.db_schema_version)) {
      try {
        db.prepare('UPDATE system_backups SET db_schema_version = ?, app_version = ?, git_commit = ? WHERE id = ?').run(
          actualSchemaVersion,
          actualAppVersion,
          actualGitCommit,
          params.row.id
        );
      } catch {}
    }

    const compat = this.inspectCompatibility(actualSchemaVersion, actualAppVersion, actualGitCommit);

    if (compat.requiresAdminResolution && !params.resolutionMode) {
      return {
        ok: false,
        response: {
          success: false,
          requiresResolution: true,
          compatibility: compat,
          message: compat.message
        }
      };
    }

    if (params.resolutionMode === 'upgrade_software_to_match') {
      return {
        ok: false,
        response: {
          success: false,
          requiresSoftwareUpgrade: true,
          compatibility: compat,
          message: `Please upgrade Vitrine RMM software to ${actualAppVersion} (Schema v${actualSchemaVersion}) via the Self-Updater or container pull first, then run Restore again.`
        }
      };
    }

    if (params.resolutionMode === 'compatibility_safe_import') {
      if (!params.hasCompatibilityImportPayload) {
        return {
          ok: false,
          response: {
            success: false,
            error: 'Backup archive does not include a tablesSnapshot or SQLite image required for Compatibility Safe Import.'
          }
        };
      }
    } else if (!params.hasDatabasePayload) {
      return {
        ok: false,
        response: {
          success: false,
          error: 'Backup archive does not contain a restorable database image.'
        }
      };
    }

    return { ok: true, actualSchemaVersion, actualAppVersion, actualGitCommit, compat };
  }

  public restoreFromBackup(
    backupId: string,
    resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import',
    passphraseOverride?: string,
    actorUsername = 'admin',
    actorSessionId?: string,
    options?: { restoreMeshConfig?: boolean }
  ) {
    const row = db.prepare('SELECT * FROM system_backups WHERE id = ?').get(backupId) as any;
    if (!row) {
      return { success: false, error: 'Backup record not found.' };
    }
    if (!this.isPathInsideBackupsDir(row.file_path) || !fs.existsSync(row.file_path)) {
      return {
        success: false,
        error: 'Backup archive file is missing or outside the managed backups directory.'
      };
    }

    const diskBytes = fs.readFileSync(row.file_path);
    if (row.sha256_hash) {
      const actualHash = crypto.createHash('sha256').update(diskBytes).digest('hex');
      if (actualHash !== row.sha256_hash) {
        return {
          success: false,
          error: 'Backup archive SHA-256 integrity check failed; file on disk does not match catalog digest.'
        };
      }
    }

    let extracted: ReturnType<BackupService['unpackOrExtractArchiveSync']>;
    try {
      extracted = this.unpackOrExtractArchiveSync(diskBytes, passphraseOverride);
    } catch (err: any) {
      return {
        success: false,
        error: `Failed to decrypt or unpack backup archive: ${err?.message || 'Corrupted archive'}`
      };
    }

    try {
      if (extracted.kind === 'v2_json') {
        const parsed = extracted.parsed;
        const evalRes = this.evaluateRestoreArchiveCompatibility({
          manifest: parsed?.manifest,
          row,
          resolutionMode,
          hasDatabasePayload: Boolean(parsed?.rawDbBase64),
          hasCompatibilityImportPayload: Boolean(parsed?.tablesSnapshot && typeof parsed.tablesSnapshot === 'object')
        });
        if (!evalRes.ok) return evalRes.response;

        const safetyBackup = this.createBackup({
          triggerType: 'pre-restore',
          notes: `Automatic safety snapshot before restoring ${row.filename}`,
          actorUsername
        });
        const { preservedBackups, actorSessionRow } = this.capturePreRestoreMetadata(actorSessionId);

        if (resolutionMode === 'compatibility_safe_import') {
          this.executeCompatibilitySafeImport(parsed);
        } else {
          const staged = this.stageAndVerifyRestoreDbFile(parsed.rawDbBase64);
          if (!staged.ok) {
            return { success: false, error: staged.error };
          }
          try {
            void beforeDbCloseHook?.();
          } catch {}
          try {
            this.performBinaryDatabaseSwapAndRestoreVault(
              staged.tempPath,
              parsed.vaultKeyJson,
              parsed.updateSigningKeyPem
            );
          } finally {
            try {
              void afterDbReopenHook?.();
            } catch {}
          }
        }

        return this.finalizeRestoredStateAndAssets({
          row,
          parsed,
          actualSchemaVersion: evalRes.actualSchemaVersion,
          compat: evalRes.compat,
          resolutionMode,
          safetyBackupId: safetyBackup.id,
          actorUsername,
          preservedBackups,
          actorSessionRow,
          options
        });
      }

      // V3 Tar Archive Restore (Sync)
      const evalRes = this.evaluateRestoreArchiveCompatibility({
        manifest: extracted.manifest,
        row,
        resolutionMode,
        hasDatabasePayload: Boolean(extracted.extractedDbPath),
        hasCompatibilityImportPayload: Boolean(extracted.extractedDbPath)
      });
      if (!evalRes.ok) return evalRes.response;

      const dbCheck = this.verifySqliteFileIntegrity(extracted.extractedDbPath!, 'quick_check');
      if (!dbCheck.ok) {
        return { success: false, error: dbCheck.error };
      }

      const safetyBackup = this.createBackup({
        triggerType: 'pre-restore',
        notes: `Automatic safety snapshot before restoring ${row.filename}`,
        actorUsername
      });
      const { preservedBackups, actorSessionRow } = this.capturePreRestoreMetadata(actorSessionId);

      if (resolutionMode === 'compatibility_safe_import') {
        this.executeCompatibilitySafeImport({
          extractedDbPath: extracted.extractedDbPath,
          vaultKeyJson: extracted.vaultKeyJson,
          updateSigningKeyPem: extracted.updateSigningKeyPem
        });
      } else {
        try {
          void beforeDbCloseHook?.();
        } catch {}
        try {
          this.performBinaryDatabaseSwapAndRestoreVault(
            extracted.extractedDbPath!,
            extracted.vaultKeyJson,
            extracted.updateSigningKeyPem
          );
        } finally {
          try {
            void afterDbReopenHook?.();
          } catch {}
        }
      }

      return this.finalizeRestoredStateAndAssets({
        row,
        parsed: {
          meshConfigJson: extracted.meshConfigJson,
          brandingDirPath: extracted.brandingDirPath
        },
        actualSchemaVersion: evalRes.actualSchemaVersion,
        compat: evalRes.compat,
        resolutionMode,
        safetyBackupId: safetyBackup.id,
        actorUsername,
        preservedBackups,
        actorSessionRow,
        options
      });
    } finally {
      extracted.cleanup();
    }
  }

  private async executeRestoreFromSourceAsync(
    source: { filePath?: string; buffer?: Buffer },
    row: any,
    options?: {
      resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import';
      passphrase?: string;
      actorUsername?: string;
      actorSessionId?: string;
      restoreMeshConfig?: boolean;
      skipPreRestoreSafetyBackup?: boolean;
    }
  ) {
    const resolutionMode = options?.resolutionMode;
    const actorUsername = options?.actorUsername || 'admin';
    let extracted: Awaited<ReturnType<BackupService['inspectOrExtractArchiveAsync']>>;
    try {
      extracted = await this.inspectOrExtractArchiveAsync(source, { passphrase: options?.passphrase });
    } catch (err: any) {
      return {
        success: false,
        error: `Failed to decrypt or unpack backup archive: ${err?.message || 'Corrupted archive'}`
      };
    }

    try {
      if (extracted.kind === 'v2_json') {
        const parsed = extracted.parsed;
        const evalRes = this.evaluateRestoreArchiveCompatibility({
          manifest: parsed?.manifest,
          row,
          resolutionMode,
          hasDatabasePayload: Boolean(parsed?.rawDbBase64),
          hasCompatibilityImportPayload: Boolean(parsed?.tablesSnapshot && typeof parsed.tablesSnapshot === 'object')
        });
        if (!evalRes.ok) return evalRes.response;

        const safetyBackup = options?.skipPreRestoreSafetyBackup
          ? null
          : await this.createBackupAsync({
              triggerType: 'pre-restore',
              notes: `Automatic safety snapshot before restoring ${row.filename}`,
              actorUsername
            });
        const { preservedBackups, actorSessionRow } = this.capturePreRestoreMetadata(options?.actorSessionId);

        if (resolutionMode === 'compatibility_safe_import') {
          this.executeCompatibilitySafeImport(parsed);
        } else {
          const staged = this.stageAndVerifyRestoreDbFile(parsed.rawDbBase64);
          if (!staged.ok) {
            return { success: false, error: staged.error };
          }
          try {
            await beforeDbCloseHook?.();
          } catch {}
          try {
            this.performBinaryDatabaseSwapAndRestoreVault(
              staged.tempPath,
              parsed.vaultKeyJson,
              parsed.updateSigningKeyPem
            );
          } finally {
            try {
              await afterDbReopenHook?.();
            } catch {}
          }
        }

        return this.finalizeRestoredStateAndAssets({
          row,
          parsed,
          actualSchemaVersion: evalRes.actualSchemaVersion,
          compat: evalRes.compat,
          resolutionMode,
          safetyBackupId: safetyBackup?.id || null,
          actorUsername,
          preservedBackups,
          actorSessionRow,
          options: { restoreMeshConfig: options?.restoreMeshConfig }
        });
      }

      // V3 Streaming Tar Archive Restore
      const evalRes = this.evaluateRestoreArchiveCompatibility({
        manifest: extracted.manifest,
        row,
        resolutionMode,
        hasDatabasePayload: Boolean(extracted.extractedDbPath),
        hasCompatibilityImportPayload: Boolean(extracted.extractedDbPath)
      });
      if (!evalRes.ok) return evalRes.response;

      const dbCheck = this.verifySqliteFileIntegrity(extracted.extractedDbPath!, 'quick_check');
      if (!dbCheck.ok) {
        return { success: false, error: dbCheck.error };
      }

      const safetyBackup = options?.skipPreRestoreSafetyBackup
        ? null
        : await this.createBackupAsync({
            triggerType: 'pre-restore',
            notes: `Automatic safety snapshot before restoring ${row.filename}`,
            actorUsername
          });
      const { preservedBackups, actorSessionRow } = this.capturePreRestoreMetadata(options?.actorSessionId);

      if (resolutionMode === 'compatibility_safe_import') {
        this.executeCompatibilitySafeImport({
          extractedDbPath: extracted.extractedDbPath,
          vaultKeyJson: extracted.vaultKeyJson,
          updateSigningKeyPem: extracted.updateSigningKeyPem
        });
      } else {
        try {
          await beforeDbCloseHook?.();
        } catch {}
        try {
          this.performBinaryDatabaseSwapAndRestoreVault(
            extracted.extractedDbPath!,
            extracted.vaultKeyJson,
            extracted.updateSigningKeyPem
          );
        } finally {
          try {
            await afterDbReopenHook?.();
          } catch {}
        }
      }

      return this.finalizeRestoredStateAndAssets({
        row,
        parsed: {
          meshConfigJson: extracted.meshConfigJson,
          brandingDirPath: extracted.brandingDirPath
        },
        actualSchemaVersion: evalRes.actualSchemaVersion,
        compat: evalRes.compat,
        resolutionMode,
        safetyBackupId: safetyBackup?.id || null,
        actorUsername,
        preservedBackups,
        actorSessionRow,
        options: { restoreMeshConfig: options?.restoreMeshConfig }
      });
    } finally {
      await extracted.cleanup();
    }
  }

  public async restoreFromBackupAsync(
    backupId: string,
    resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import',
    passphraseOverride?: string,
    actorUsername = 'admin',
    actorSessionId?: string,
    options?: { restoreMeshConfig?: boolean }
  ) {
    const row = db.prepare('SELECT * FROM system_backups WHERE id = ?').get(backupId) as any;
    if (!row) {
      return { success: false, error: 'Backup record not found.' };
    }
    if (!this.isPathInsideBackupsDir(row.file_path) || !fs.existsSync(row.file_path)) {
      return {
        success: false,
        error: 'Backup archive file is missing or outside the managed backups directory.'
      };
    }

    if (row.sha256_hash) {
      const actualHash = await this.computeFileSha256HexAsync(row.file_path);
      if (actualHash !== row.sha256_hash) {
        return {
          success: false,
          error: 'Backup archive SHA-256 integrity check failed; file on disk does not match catalog digest.'
        };
      }
    }

    return await this.executeRestoreFromSourceAsync({ filePath: row.file_path }, row, {
      resolutionMode,
      passphrase: passphraseOverride,
      actorUsername,
      actorSessionId,
      restoreMeshConfig: options?.restoreMeshConfig
    });
  }

  public async restoreFromBackupFileDirectAsync(
    filePath: string,
    expectedSha256?: string | null,
    passphraseOverride?: string,
    actorUsername = 'watchdog'
  ) {
    if (!filePath || !this.isPathInsideBackupsDir(filePath) || !fs.existsSync(filePath)) {
      return { success: false, error: 'Backup archive file is missing or outside the managed backups directory.' };
    }
    if (fs.lstatSync(filePath).isSymbolicLink()) {
      return { success: false, error: 'Refusing symlinked backup archive file.' };
    }
    if (expectedSha256) {
      const actualHash = await this.computeFileSha256HexAsync(filePath);
      if (actualHash !== expectedSha256) {
        return {
          success: false,
          error: 'Backup archive SHA-256 integrity check failed; file on disk does not match expected digest.'
        };
      }
    }
    const syntheticRow = {
      id: `direct-${Date.now()}`,
      filename: path.basename(filePath),
      file_path: filePath,
      trigger_type: 'pre-update',
      sha256_hash: expectedSha256 || null
    };
    return await this.executeRestoreFromSourceAsync({ filePath }, syntheticRow, {
      resolutionMode: 'auto_migrate',
      passphrase: passphraseOverride,
      actorUsername,
      skipPreRestoreSafetyBackup: true
    });
  }

  public async restoreBackup(
    backupId: string,
    resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import',
    passphraseOverride?: string,
    actorUsername = 'admin',
    actorSessionId?: string,
    options?: { restoreMeshConfig?: boolean }
  ) {
    return await this.restoreFromBackupAsync(
      backupId,
      resolutionMode,
      passphraseOverride,
      actorUsername,
      actorSessionId,
      options
    );
  }

  public async restoreBackupFromFile(
    filePath: string,
    options?: {
      resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import';
      passphrase?: string;
      actorUsername?: string;
      actorSessionId?: string;
      restoreMeshConfig?: boolean;
      skipPreRestoreSafetyBackup?: boolean;
    }
  ) {
    if (!filePath || !fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
      return { success: false, error: 'Backup archive file does not exist.' };
    }
    const row = {
      id: `file-${Date.now()}`,
      filename: path.basename(filePath),
      file_path: filePath,
      trigger_type: 'uploaded'
    };
    return await this.executeRestoreFromSourceAsync({ filePath }, row, options);
  }

  public async restoreBackupFromBuffer(
    rawBuffer: Buffer,
    options?: {
      filename?: string;
      resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import';
      passphrase?: string;
      actorUsername?: string;
      actorSessionId?: string;
      restoreMeshConfig?: boolean;
      skipPreRestoreSafetyBackup?: boolean;
    }
  ) {
    if (!Buffer.isBuffer(rawBuffer) || rawBuffer.length < 32) {
      return { success: false, error: 'Backup archive buffer is empty or truncated.' };
    }
    const row = {
      id: `buf-${Date.now()}`,
      filename: sanitizeBackupFilename(options?.filename || `buffer-restore-${Date.now()}.vrmm-backup.gz`),
      trigger_type: 'uploaded'
    };
    return await this.executeRestoreFromSourceAsync({ buffer: rawBuffer }, row, options);
  }

  private prepareUploadedBackupRecord(payload: {
    filename: string;
    base64Data?: string;
    rawBuffer?: Buffer;
    passphrase?: string;
    notes?: string;
    preParsedManifest?: any;
  }) {
    const bufferToWrite = payload.rawBuffer
      ? payload.rawBuffer
      : payload.base64Data && typeof payload.base64Data === 'string'
      ? Buffer.from(payload.base64Data, 'base64')
      : null;

    if (!bufferToWrite) {
      throw new Error('A valid base64-encoded .vrmm-backup.gz file payload is required.');
    }
    if (bufferToWrite.length < 32) {
      throw new Error('Uploaded backup file is empty or truncated.');
    }

    const backupId = `bak-upload-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
    const safeDisplayFilename = sanitizeBackupFilename(payload.filename);
    // Prefix on-disk filename with unique backupId so uploads can NEVER overwrite existing archives!
    const uniqueDiskFilename = sanitizeBackupFilename(`${backupId}-${safeDisplayFilename}`);
    const filePath = this.resolveVerifiedBackupFilePath(uniqueDiskFilename);
    const encrypted = isEncryptedArchiveBuffer(bufferToWrite) || isStreamingEncryptedArchiveBuffer(bufferToWrite);

    return { bufferToWrite, backupId, safeDisplayFilename, filePath, encrypted };
  }

  private finalizeUploadedBackupRecord(params: {
    bufferToWrite: Buffer;
    backupId: string;
    safeDisplayFilename: string;
    filePath: string;
    encrypted: boolean;
    appVersion: string;
    gitCommit: string;
    dbSchemaVersion: number;
    notes?: string;
  }) {
    const sha256Hash = crypto.createHash('sha256').update(params.bufferToWrite).digest('hex');

    db.prepare(`
      INSERT INTO system_backups (
        id, filename, file_path, size_bytes, trigger_type, app_version, git_commit,
        db_schema_version, sha256_hash, includes_branding, includes_mesh_config, notes,
        encrypted, offsite_synced, offsite_location
      ) VALUES (?, ?, ?, ?, 'uploaded', ?, ?, ?, ?, 1, 1, ?, ?, 0, 'local-only')
    `).run(
      params.backupId,
      params.safeDisplayFilename,
      params.filePath,
      params.bufferToWrite.length,
      params.appVersion,
      params.gitCommit,
      params.dbSchemaVersion,
      sha256Hash,
      params.notes || 'Uploaded external backup archive',
      params.encrypted ? 1 : 0
    );

    this.enforceRetentionPolicy();

    const compat = this.inspectCompatibility(params.dbSchemaVersion, params.appVersion, params.gitCommit);
    return {
      success: true,
      backupId: params.backupId,
      filename: params.safeDisplayFilename,
      encrypted: params.encrypted,
      compatibility: compat
    };
  }

  private extractManifestFieldsFromParsedArchive(
    parsed: any,
    defaults: { appVersion: string; gitCommit: string; dbSchemaVersion: number }
  ) {
    const isV2 = parsed?.format === 'VITRINE_RMM_UNIFIED_BACKUP_V2';
    const isV3 = parsed?.format === 'VITRINE_RMM_UNIFIED_BACKUP_V3' || Number(parsed?.formatVersion) === 3;
    if ((!isV2 && !isV3) || !parsed?.manifest) {
      throw new Error('Unrecognized Vitrine backup manifest format.');
    }
    return {
      appVersion: String(parsed.manifest.appVersion || defaults.appVersion),
      gitCommit: String(parsed.manifest.gitCommit || defaults.gitCommit),
      dbSchemaVersion: Number(parsed.manifest.dbSchemaVersion ?? parsed.manifest.schemaVersion ?? defaults.dbSchemaVersion)
    };
  }

  public async importUploadedBackupAsync(payload: {
    filename: string;
    base64Data?: string;
    rawBuffer?: Buffer;
    passphrase?: string;
    notes?: string;
    preParsedManifest?: any;
  }) {
    const prep = this.prepareUploadedBackupRecord(payload);
    let appVersion = APP_VERSION;
    let gitCommit = APP_INSTALLED_COMMIT;
    let dbSchemaVersion = APP_SCHEMA_VERSION;

    if (payload.preParsedManifest) {
      appVersion = String(payload.preParsedManifest.appVersion || appVersion);
      gitCommit = String(payload.preParsedManifest.gitCommit || gitCommit);
      dbSchemaVersion = Number(
        payload.preParsedManifest.dbSchemaVersion ?? payload.preParsedManifest.schemaVersion ?? dbSchemaVersion
      );
    } else {
      try {
        const parsed = await this.unpackArchiveBufferAsync(prep.bufferToWrite, payload.passphrase);
        const extractedMeta = this.extractManifestFieldsFromParsedArchive(parsed, {
          appVersion,
          gitCommit,
          dbSchemaVersion
        });
        appVersion = extractedMeta.appVersion;
        gitCommit = extractedMeta.gitCommit;
        dbSchemaVersion = extractedMeta.dbSchemaVersion;
      } catch (err: any) {
        if (!(prep.encrypted && !payload.passphrase && !this.getBackupEncryptionPassphrase())) {
          throw new Error(`Invalid or corrupted backup archive: ${err?.message || 'Unable to parse manifest'}`);
        }
      }
    }

    await writeFileAtomicallyAsync(prep.filePath, prep.bufferToWrite, 0o600);
    return this.finalizeUploadedBackupRecord({
      ...prep,
      appVersion,
      gitCommit,
      dbSchemaVersion,
      notes: payload.notes
    });
  }

  public importUploadedBackup(payload: {
    filename: string;
    base64Data?: string;
    rawBuffer?: Buffer;
    passphrase?: string;
    notes?: string;
    preParsedManifest?: any;
  }) {
    const prep = this.prepareUploadedBackupRecord(payload);
    let appVersion = APP_VERSION;
    let gitCommit = APP_INSTALLED_COMMIT;
    let dbSchemaVersion = APP_SCHEMA_VERSION;

    if (payload.preParsedManifest) {
      appVersion = String(payload.preParsedManifest.appVersion || appVersion);
      gitCommit = String(payload.preParsedManifest.gitCommit || gitCommit);
      dbSchemaVersion = Number(
        payload.preParsedManifest.dbSchemaVersion ?? payload.preParsedManifest.schemaVersion ?? dbSchemaVersion
      );
    } else {
      try {
        const inspected = this.unpackOrExtractArchiveSync(prep.bufferToWrite, payload.passphrase, { inspectOnly: true });
        const parsed =
          inspected.kind === 'v2_json'
            ? inspected.parsed
            : { format: 'VITRINE_RMM_UNIFIED_BACKUP_V3', formatVersion: 3, manifest: inspected.manifest };
        const extractedMeta = this.extractManifestFieldsFromParsedArchive(parsed, {
          appVersion,
          gitCommit,
          dbSchemaVersion
        });
        appVersion = extractedMeta.appVersion;
        gitCommit = extractedMeta.gitCommit;
        dbSchemaVersion = extractedMeta.dbSchemaVersion;
      } catch (err: any) {
        if (!(prep.encrypted && !payload.passphrase && !this.getBackupEncryptionPassphrase())) {
          throw new Error(`Invalid or corrupted backup archive: ${err?.message || 'Unable to parse manifest'}`);
        }
      }
    }

    writeFileAtomicallySync(prep.filePath, prep.bufferToWrite, 0o600);
    return this.finalizeUploadedBackupRecord({
      ...prep,
      appVersion,
      gitCommit,
      dbSchemaVersion,
      notes: payload.notes
    });
  }

  public deleteBackup(id: string) {
    const row = db.prepare('SELECT * FROM system_backups WHERE id = ?').get(id) as any;
    if (row?.file_path && this.isPathInsideBackupsDir(row.file_path) && fs.existsSync(row.file_path)) {
      try {
        fs.unlinkSync(row.file_path);
      } catch {}
    }
    db.prepare('DELETE FROM system_backups WHERE id = ?').run(id);
    return { success: true };
  }
}

export const backupService = new BackupService();
