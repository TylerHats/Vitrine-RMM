import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';

const VRMMENC2_MAGIC = Buffer.from('VRMMENC2', 'ascii');
const VRMMENC2_FRAME_HEADER_BYTES = 25;
const DEFAULT_MAX_GUNZIP_BYTES = 256 * 1024 * 1024;
const MAX_VFT1_TID_LEN = 128;

export type NativeVideoCodec = 'h264' | 'vp9' | 'av1';

export interface ParsedVmfFrame {
  version: number;
  sessionId: string;
  codecId?: number;
  codec?: NativeVideoCodec;
  flags?: number;
  isKeyframe?: boolean;
  isHw?: boolean;
  width: number;
  height: number;
  timestampMs?: number;
  payload: Buffer;
}

export interface DecodedVft1Frame {
  transferId: string;
  flags: number;
  seq: number;
  offset: bigint;
  payload: Buffer;
}

interface NativeAddon {
  vrmmenc2EncryptChunk(
    key: Buffer,
    baseNonce: Buffer,
    chunkIndex: number,
    isFinal: boolean,
    plaintext: Buffer
  ): Buffer;
  vrmmenc2DecryptChunk(
    key: Buffer,
    baseNonce: Buffer,
    expectedChunkIndex: number,
    chunkIndex: number,
    isFinalByte: number,
    authTag: Buffer,
    ciphertext: Buffer
  ): Buffer;
  buildVh26Packet(
    width: number,
    height: number,
    isKeyframe: boolean,
    timestampMs: number,
    payload: Buffer,
    isHw?: boolean
  ): Buffer;
  buildVvidPacket(
    codecId: number,
    isKeyframe: boolean,
    isHw: boolean,
    width: number,
    height: number,
    timestampMs: number,
    payload: Buffer
  ): Buffer;
  parseVmfFrame(buf: Buffer): ParsedVmfFrame | null;
  encodeVft1Frame(
    transferId: string,
    flags: number,
    seq: number,
    offset: bigint,
    payload: Buffer
  ): Buffer;
  decodeVft1Frame(buf: Buffer): DecodedVft1Frame | null;
  sha256Hex(data: Buffer): string;
  gzipCompress(data: Buffer, level?: number): Buffer;
  gzipDecompress(data: Buffer, maxOutputBytes?: number): Buffer;
}

function resolveCandidateAddonNames(): string[] {
  const names: string[] = [];
  if (process.platform === 'linux' && process.arch === 'x64') {
    names.push('vitrine-native.linux-x64-gnu.node');
  } else if (process.platform === 'linux' && process.arch === 'arm64') {
    names.push('vitrine-native.linux-arm64-gnu.node');
  } else if (process.platform === 'darwin' && process.arch === 'arm64') {
    names.push('vitrine-native.darwin-arm64.node');
  } else if (process.platform === 'darwin' && process.arch === 'x64') {
    names.push('vitrine-native.darwin-x64.node');
  } else if (process.platform === 'win32' && process.arch === 'x64') {
    names.push('vitrine-native.win32-x64-msvc.node');
  }
  return names;
}

let loadedAddon: NativeAddon | null = null;
let loadedAddonPath: string | null = null;

function tryLoadNativeAddon(): void {
  if (process.env.VITRINE_DISABLE_NATIVE === '1') {
    return;
  }
  const __filename = fileURLToPath(import.meta.url);
  const __dirname = path.dirname(__filename);
  const nativeDir = path.resolve(__dirname, '../../../native/vitrine-native');
  const req = createRequire(import.meta.url);

  for (const filename of resolveCandidateAddonNames()) {
    const candidate = path.join(nativeDir, filename);
    if (!fs.existsSync(candidate)) continue;
    try {
      const mod = req(candidate) as Partial<NativeAddon>;
      if (
        typeof mod.vrmmenc2EncryptChunk === 'function' &&
        typeof mod.vrmmenc2DecryptChunk === 'function' &&
        typeof mod.buildVh26Packet === 'function' &&
        typeof mod.buildVvidPacket === 'function' &&
        typeof mod.parseVmfFrame === 'function' &&
        typeof mod.encodeVft1Frame === 'function' &&
        typeof mod.decodeVft1Frame === 'function' &&
        typeof mod.sha256Hex === 'function' &&
        typeof mod.gzipCompress === 'function' &&
        typeof mod.gzipDecompress === 'function'
      ) {
        loadedAddon = mod as NativeAddon;
        loadedAddonPath = candidate;
        return;
      }
    } catch {
      // Gracefully fall back to pure-JS implementation
    }
  }
}

tryLoadNativeAddon();

export function isNativeAccelLoaded(): boolean {
  return loadedAddon !== null;
}

export function getNativeAccelPath(): string | null {
  return loadedAddonPath;
}

// ============================================================================
// Pure-JS reference / fallback implementations
// ============================================================================

function deriveVrmmenc2ChunkNonceJs(baseNonce: Buffer, chunkIndex: number): Buffer {
  if (baseNonce.length !== 12) {
    throw new Error(`VRMMENC2 baseNonce must be 12 bytes, got ${baseNonce.length}`);
  }
  const nonce = Buffer.from(baseNonce);
  const idxBuf = Buffer.allocUnsafe(8);
  idxBuf.writeBigUInt64BE(BigInt(chunkIndex), 0);
  for (let j = 0; j < 8; j++) {
    nonce[4 + j] ^= idxBuf[j];
  }
  return nonce;
}

function buildVrmmenc2ChunkAadJs(chunkIndex: number, isFinal: boolean): Buffer {
  const aad = Buffer.allocUnsafe(17);
  VRMMENC2_MAGIC.copy(aad, 0);
  aad.writeBigUInt64BE(BigInt(chunkIndex), 8);
  aad[16] = isFinal ? 1 : 0;
  return aad;
}

function vrmmenc2EncryptChunkJs(
  key: Buffer,
  baseNonce: Buffer,
  chunkIndex: number,
  isFinal: boolean,
  plaintext: Buffer
): Buffer {
  if (chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error('VRMMENC2 chunk index overflow.');
  }
  if (key.length !== 32) {
    throw new Error(`VRMMENC2 key must be 32 bytes, got ${key.length}`);
  }
  const nonce = deriveVrmmenc2ChunkNonceJs(baseNonce, chunkIndex);
  const aad = buildVrmmenc2ChunkAadJs(chunkIndex, isFinal);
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

function vrmmenc2DecryptChunkJs(
  key: Buffer,
  baseNonce: Buffer,
  expectedChunkIndex: number,
  chunkIndex: number,
  isFinalByte: number,
  authTag: Buffer,
  ciphertext: Buffer
): Buffer {
  if (chunkIndex !== expectedChunkIndex) {
    throw new Error(`VRMMENC2 chunk index mismatch: expected ${expectedChunkIndex}, got ${chunkIndex}.`);
  }
  if (isFinalByte !== 0 && isFinalByte !== 1) {
    throw new Error(`VRMMENC2 invalid frame terminator flag: ${isFinalByte}.`);
  }
  if (key.length !== 32) {
    throw new Error(`VRMMENC2 key must be 32 bytes, got ${key.length}`);
  }
  if (authTag.length !== 16) {
    throw new Error(`VRMMENC2 authTag must be 16 bytes, got ${authTag.length}`);
  }
  const isFinal = isFinalByte === 1;
  const nonce = deriveVrmmenc2ChunkNonceJs(baseNonce, chunkIndex);
  const aad = buildVrmmenc2ChunkAadJs(chunkIndex, isFinal);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function buildVh26PacketJs(
  width: number,
  height: number,
  isKeyframe: boolean,
  timestampMs: number,
  payload: Buffer,
  isHw = false
): Buffer {
  const header = Buffer.allocUnsafe(13);
  header[0] = 0x56;
  header[1] = 0x48;
  header[2] = 0x32;
  header[3] = 0x36;
  header[4] = (isKeyframe ? 0x01 : 0x00) | (isHw ? 0x02 : 0x00);
  header.writeUInt16BE(Math.max(1, Math.min(65535, width)), 5);
  header.writeUInt16BE(Math.max(1, Math.min(65535, height)), 7);
  header.writeUInt32BE(Number(timestampMs) >>> 0, 9);
  return Buffer.concat([header, payload]);
}

function buildVvidPacketJs(
  codecId: number,
  isKeyframe: boolean,
  isHw: boolean,
  width: number,
  height: number,
  timestampMs: number,
  payload: Buffer
): Buffer {
  if (codecId !== 1 && codecId !== 2 && codecId !== 3) {
    throw new Error(`Unsupported VVID codecId: ${codecId} (only 1=h264, 2=vp9, 3=av1 allowed)`);
  }
  const header = Buffer.allocUnsafe(14);
  header[0] = 0x56;
  header[1] = 0x56;
  header[2] = 0x49;
  header[3] = 0x44;
  header[4] = codecId;
  header[5] = (isKeyframe ? 0x01 : 0x00) | (isHw ? 0x02 : 0x00);
  header.writeUInt16BE(Math.max(1, Math.min(65535, width)), 6);
  header.writeUInt16BE(Math.max(1, Math.min(65535, height)), 8);
  header.writeUInt32BE(Number(timestampMs) >>> 0, 10);
  return Buffer.concat([header, payload]);
}

function parseVmfFrameJs(buf: Buffer): ParsedVmfFrame | null {
  if (!Buffer.isBuffer(buf)) return null;
  if (
    buf.length >= 10 &&
    buf[0] === 0x56 &&
    buf[1] === 0x4d &&
    buf[2] === 0x46 &&
    buf[3] === 0x31
  ) {
    const sidLen = buf[4];
    if (sidLen === 0 || 9 + sidLen >= buf.length) return null;
    const sessionId = buf.subarray(5, 5 + sidLen).toString('utf8');
    const width = buf.readUInt16BE(5 + sidLen);
    const height = buf.readUInt16BE(7 + sidLen);
    const payload = buf.subarray(9 + sidLen);
    return { version: 1, sessionId, width, height, payload };
  }
  if (
    buf.length >= 16 &&
    buf[0] === 0x56 &&
    buf[1] === 0x4d &&
    buf[2] === 0x46 &&
    buf[3] === 0x32
  ) {
    const sidLen = buf[4];
    if (sidLen === 0 || 15 + sidLen >= buf.length) return null;
    const sessionId = buf.subarray(5, 5 + sidLen).toString('utf8');
    const codecId = buf[5 + sidLen];
    let codec: NativeVideoCodec | undefined;
    if (codecId === 1) codec = 'h264';
    else if (codecId === 2) codec = 'vp9';
    else if (codecId === 3) codec = 'av1';
    else return null;
    const flags = buf[6 + sidLen];
    const width = buf.readUInt16BE(7 + sidLen);
    const height = buf.readUInt16BE(9 + sidLen);
    const timestampMs = buf.readUInt32BE(11 + sidLen);
    const payload = buf.subarray(15 + sidLen);
    return {
      version: 2,
      sessionId,
      codecId,
      codec,
      flags,
      isKeyframe: (flags & 0x01) !== 0,
      isHw: (flags & 0x02) !== 0,
      width,
      height,
      timestampMs,
      payload
    };
  }
  return null;
}

function encodeVft1FrameJs(
  transferId: string,
  flags: number,
  seq: number,
  offset: bigint,
  payload: Buffer
): Buffer {
  const tidBuf = Buffer.from(transferId, 'utf8');
  if (tidBuf.length === 0 || tidBuf.length > MAX_VFT1_TID_LEN) {
    throw new Error('Invalid VFT1 transferId length');
  }
  if (offset < 0n || offset > 0xffffffffffffffffn) {
    throw new Error('Invalid VFT1 offset: must be an unsigned 64-bit integer');
  }
  const out = Buffer.allocUnsafe(18 + tidBuf.length + payload.length);
  out[0] = 0x56; // V
  out[1] = 0x46; // F
  out[2] = 0x54; // T
  out[3] = 0x31; // 1
  out[4] = flags & 0xff;
  out[5] = tidBuf.length;
  tidBuf.copy(out, 6);
  out.writeUInt32BE(seq >>> 0, 6 + tidBuf.length);
  out.writeBigUInt64BE(offset, 10 + tidBuf.length);
  if (payload.length > 0) {
    payload.copy(out, 18 + tidBuf.length);
  }
  return out;
}

function decodeVft1FrameJs(buf: Buffer): DecodedVft1Frame | null {
  if (
    !Buffer.isBuffer(buf) ||
    buf.length < 18 ||
    buf[0] !== 0x56 ||
    buf[1] !== 0x46 ||
    buf[2] !== 0x54 ||
    buf[3] !== 0x31
  ) {
    return null;
  }
  const flags = buf[4];
  const tidLen = buf[5];
  if (tidLen === 0 || tidLen > MAX_VFT1_TID_LEN || 18 + tidLen > buf.length) {
    return null;
  }
  const transferId = buf.subarray(6, 6 + tidLen).toString('utf8');
  const seq = buf.readUInt32BE(6 + tidLen);
  const offset = buf.readBigUInt64BE(10 + tidLen);
  const payload = buf.subarray(18 + tidLen);
  return { transferId, flags, seq, offset, payload };
}

function sha256HexJs(data: Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function gzipCompressJs(data: Buffer, level = 6): Buffer {
  return zlib.gzipSync(data, { level: Math.max(0, Math.min(9, level)) });
}

function gzipDecompressJs(data: Buffer, maxOutputBytes = DEFAULT_MAX_GUNZIP_BYTES): Buffer {
  return zlib.gunzipSync(data, { maxOutputLength: maxOutputBytes });
}

export const jsFallback = {
  vrmmenc2EncryptChunk: vrmmenc2EncryptChunkJs,
  vrmmenc2DecryptChunk: vrmmenc2DecryptChunkJs,
  buildVh26Packet: buildVh26PacketJs,
  buildVvidPacket: buildVvidPacketJs,
  parseVmfFrame: parseVmfFrameJs,
  encodeVft1Frame: encodeVft1FrameJs,
  decodeVft1Frame: decodeVft1FrameJs,
  sha256Hex: sha256HexJs,
  gzipCompress: gzipCompressJs,
  gzipDecompress: gzipDecompressJs
};

// ============================================================================
// Accelerated exports (Rust N-API when loaded, pure-JS fallback otherwise)
// ============================================================================

export function vrmmenc2EncryptChunk(
  key: Buffer,
  baseNonce: Buffer,
  chunkIndex: number,
  isFinal: boolean,
  plaintext: Buffer
): Buffer {
  if (loadedAddon) {
    return loadedAddon.vrmmenc2EncryptChunk(key, baseNonce, chunkIndex, isFinal, plaintext);
  }
  return vrmmenc2EncryptChunkJs(key, baseNonce, chunkIndex, isFinal, plaintext);
}

export function vrmmenc2DecryptChunk(
  key: Buffer,
  baseNonce: Buffer,
  expectedChunkIndex: number,
  chunkIndex: number,
  isFinalByte: number,
  authTag: Buffer,
  ciphertext: Buffer
): Buffer {
  if (loadedAddon) {
    return loadedAddon.vrmmenc2DecryptChunk(
      key,
      baseNonce,
      expectedChunkIndex,
      chunkIndex,
      isFinalByte,
      authTag,
      ciphertext
    );
  }
  return vrmmenc2DecryptChunkJs(
    key,
    baseNonce,
    expectedChunkIndex,
    chunkIndex,
    isFinalByte,
    authTag,
    ciphertext
  );
}

export function buildVh26Packet(
  width: number,
  height: number,
  isKeyframe: boolean,
  timestampMs: number,
  payload: Buffer,
  isHw = false
): Buffer {
  if (loadedAddon) {
    return loadedAddon.buildVh26Packet(width, height, isKeyframe, timestampMs, payload, isHw);
  }
  return buildVh26PacketJs(width, height, isKeyframe, timestampMs, payload, isHw);
}

export function buildVvidPacket(
  codecId: 1 | 2 | 3,
  isKeyframe: boolean,
  isHw: boolean,
  width: number,
  height: number,
  timestampMs: number,
  payload: Buffer
): Buffer {
  if (loadedAddon) {
    return loadedAddon.buildVvidPacket(codecId, isKeyframe, isHw, width, height, timestampMs, payload);
  }
  return buildVvidPacketJs(codecId, isKeyframe, isHw, width, height, timestampMs, payload);
}

export function parseVmfFrame(buf: Buffer): ParsedVmfFrame | null {
  if (loadedAddon) {
    return loadedAddon.parseVmfFrame(buf);
  }
  return parseVmfFrameJs(buf);
}

export function encodeVft1Frame(
  transferId: string,
  flags: number,
  seq: number,
  offset: bigint,
  payload: Buffer
): Buffer {
  if (loadedAddon) {
    return loadedAddon.encodeVft1Frame(transferId, flags, seq, offset, payload);
  }
  return encodeVft1FrameJs(transferId, flags, seq, offset, payload);
}

export function decodeVft1Frame(buf: Buffer): DecodedVft1Frame | null {
  if (loadedAddon) {
    return loadedAddon.decodeVft1Frame(buf);
  }
  return decodeVft1FrameJs(buf);
}

export function sha256Hex(data: Buffer): string {
  if (loadedAddon) {
    return loadedAddon.sha256Hex(data);
  }
  return sha256HexJs(data);
}

export function gzipCompress(data: Buffer, level = 6): Buffer {
  if (loadedAddon) {
    return loadedAddon.gzipCompress(data, level);
  }
  return gzipCompressJs(data, level);
}

export function gzipDecompress(data: Buffer, maxOutputBytes = DEFAULT_MAX_GUNZIP_BYTES): Buffer {
  if (loadedAddon) {
    return loadedAddon.gzipDecompress(data, maxOutputBytes);
  }
  return gzipDecompressJs(data, maxOutputBytes);
}
