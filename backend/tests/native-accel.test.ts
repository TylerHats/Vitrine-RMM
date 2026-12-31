import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isNativeAccelLoaded,
  getNativeAccelPath,
  vrmmenc2EncryptChunk,
  vrmmenc2DecryptChunk,
  buildVh26Packet,
  buildVvidPacket,
  parseVmfFrame,
  encodeVft1Frame,
  decodeVft1Frame,
  sha256Hex,
  gzipCompress,
  gzipDecompress,
  jsFallback
} from '../src/services/native/index.js';
import {
  createStreamingEncryptStream,
  decryptBufferVrmmenc2,
  VRMMENC2_HEADER_BYTES
} from '../src/services/vault/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test('native Rust N-API addon loads cleanly on this platform', () => {
  const requireNative = process.env.VITRINE_REQUIRE_NATIVE === '1';
  const disableNative = process.env.VITRINE_DISABLE_NATIVE === '1';
  const nativeDir = path.resolve(__dirname, '../native/vitrine-native');
  const hasCompiledAddon =
    fs.existsSync(nativeDir) && fs.readdirSync(nativeDir).some((f) => f.startsWith('vitrine-native.') && f.endsWith('.node'));

  if (disableNative && !requireNative) {
    assert.equal(isNativeAccelLoaded(), false, 'Expected native addon to be disabled when VITRINE_DISABLE_NATIVE=1');
    return;
  }

  if (requireNative || hasCompiledAddon) {
    assert.equal(isNativeAccelLoaded(), true, 'Expected compiled vitrine-native .node addon to be loaded');
    const addonPath = getNativeAccelPath();
    assert.ok(addonPath && addonPath.endsWith('.node'), `Expected .node path, got ${addonPath}`);
    assert.equal(fs.existsSync(addonPath), true);
  } else {
    assert.equal(isNativeAccelLoaded(), false, 'Expected pure-JS fallback when no .node addon is built');
  }
});

test('VRMMENC2 encrypt/decrypt matches pure-JS fallback byte-for-byte across edge cases', () => {
  const key = crypto.randomBytes(32);
  const baseNonce = crypto.randomBytes(12);
  const cases: Array<{ chunkIndex: number; isFinal: boolean; plaintext: Buffer }> = [
    { chunkIndex: 0, isFinal: true, plaintext: Buffer.alloc(0) },
    { chunkIndex: 0, isFinal: false, plaintext: Buffer.from('hello vitrine vrmmenc2', 'utf8') },
    { chunkIndex: 1, isFinal: false, plaintext: crypto.randomBytes(1024) },
    { chunkIndex: 42, isFinal: true, plaintext: crypto.randomBytes(65536) },
    { chunkIndex: 0xffffffff, isFinal: true, plaintext: Buffer.from([0x01, 0x02, 0x03, 0xff]) }
  ];

  for (const c of cases) {
    const nativeFrame = vrmmenc2EncryptChunk(key, baseNonce, c.chunkIndex, c.isFinal, c.plaintext);
    const jsFrame = jsFallback.vrmmenc2EncryptChunk(key, baseNonce, c.chunkIndex, c.isFinal, c.plaintext);
    assert.deepEqual(nativeFrame, jsFrame, `Frame mismatch for chunkIndex=${c.chunkIndex}, isFinal=${c.isFinal}`);

    const parsedIndex = nativeFrame.readUInt32BE(0);
    const parsedFinal = nativeFrame[4];
    const parsedLen = nativeFrame.readUInt32BE(5);
    const authTag = nativeFrame.subarray(9, 25);
    const ciphertext = nativeFrame.subarray(25);
    assert.equal(parsedIndex, c.chunkIndex);
    assert.equal(parsedFinal, c.isFinal ? 1 : 0);
    assert.equal(parsedLen, ciphertext.length);

    // Native decrypt native frame
    assert.deepEqual(
      vrmmenc2DecryptChunk(key, baseNonce, c.chunkIndex, parsedIndex, parsedFinal, authTag, ciphertext),
      c.plaintext
    );
    // JS decrypt native frame
    assert.deepEqual(
      jsFallback.vrmmenc2DecryptChunk(key, baseNonce, c.chunkIndex, parsedIndex, parsedFinal, authTag, ciphertext),
      c.plaintext
    );
    // Native decrypt JS frame
    assert.deepEqual(
      vrmmenc2DecryptChunk(key, baseNonce, c.chunkIndex, parsedIndex, parsedFinal, jsFrame.subarray(9, 25), jsFrame.subarray(25)),
      c.plaintext
    );
  }
});

test('VRMMENC2 native chunk functions interoperate with vault streaming encrypt/decrypt', async () => {
  const passphrase = 'correct-horse-battery-staple-vrmmenc2';
  const payload = crypto.randomBytes(140_000);
  const encStream = createStreamingEncryptStream(passphrase, 65536);
  const chunks: Buffer[] = [];
  await new Promise<void>((resolve, reject) => {
    encStream.on('data', (c: Buffer) => chunks.push(c));
    encStream.on('end', () => resolve());
    encStream.on('error', reject);
    encStream.end(payload);
  });
  const encBuf = Buffer.concat(chunks);
  assert.equal(encBuf.subarray(0, 8).toString('ascii'), 'VRMMENC2');

  const salt = encBuf.subarray(8, 24);
  const baseNonce = encBuf.subarray(24, 36);
  const key = crypto.scryptSync(passphrase, salt, 32);

  let offset = VRMMENC2_HEADER_BYTES;
  let idx = 0;
  const decryptedParts: Buffer[] = [];
  let sawFinal = false;
  while (offset < encBuf.length) {
    const chunkIndex = encBuf.readUInt32BE(offset);
    const isFinalByte = encBuf[offset + 4];
    const ctLen = encBuf.readUInt32BE(offset + 5);
    const tag = encBuf.subarray(offset + 9, offset + 25);
    const ct = encBuf.subarray(offset + 25, offset + 25 + ctLen);
    const pt = vrmmenc2DecryptChunk(key, baseNonce, idx, chunkIndex, isFinalByte, tag, ct);
    decryptedParts.push(pt);
    if (isFinalByte === 1) sawFinal = true;
    idx++;
    offset += 25 + ctLen;
  }
  assert.equal(sawFinal, true);
  assert.deepEqual(Buffer.concat(decryptedParts), payload);
  // Sanity check vault's own decryptor matches too
  assert.deepEqual(decryptBufferVrmmenc2(encBuf, passphrase), payload);
});

test('VRMMENC2 fails closed on tampering, wrong key, wrong nonce, and bad AAD/index', () => {
  const key = crypto.randomBytes(32);
  const wrongKey = crypto.randomBytes(32);
  const baseNonce = crypto.randomBytes(12);
  const wrongNonce = crypto.randomBytes(12);
  const plaintext = Buffer.from('sensitive backup payload bytes', 'utf8');
  const frame = vrmmenc2EncryptChunk(key, baseNonce, 7, false, plaintext);
  const tag = Buffer.from(frame.subarray(9, 25));
  const ct = Buffer.from(frame.subarray(25));

  const badCt = Buffer.from(ct);
  badCt[0] ^= 0x01;
  assert.throws(() => vrmmenc2DecryptChunk(key, baseNonce, 7, 7, 0, tag, badCt));
  assert.throws(() => jsFallback.vrmmenc2DecryptChunk(key, baseNonce, 7, 7, 0, tag, badCt));

  const badTag = Buffer.from(tag);
  badTag[15] ^= 0x80;
  assert.throws(() => vrmmenc2DecryptChunk(key, baseNonce, 7, 7, 0, badTag, ct));
  assert.throws(() => jsFallback.vrmmenc2DecryptChunk(key, baseNonce, 7, 7, 0, badTag, ct));

  // Wrong key / nonce
  assert.throws(() => vrmmenc2DecryptChunk(wrongKey, baseNonce, 7, 7, 0, tag, ct));
  assert.throws(() => vrmmenc2DecryptChunk(key, wrongNonce, 7, 7, 0, tag, ct));

  // Wrong expectedChunkIndex / wrong chunkIndex (AAD mismatch)
  assert.throws(() => vrmmenc2DecryptChunk(key, baseNonce, 8, 7, 0, tag, ct));
  assert.throws(() => vrmmenc2DecryptChunk(key, baseNonce, 8, 8, 0, tag, ct));

  // Flipped isFinal (AAD mismatch) and invalid flag byte
  assert.throws(() => vrmmenc2DecryptChunk(key, baseNonce, 7, 7, 1, tag, ct));
  assert.throws(() => vrmmenc2DecryptChunk(key, baseNonce, 7, 7, 2, tag, ct));

  // Invalid lengths
  assert.throws(() => vrmmenc2EncryptChunk(Buffer.alloc(16), baseNonce, 0, true, plaintext));
  assert.throws(() => vrmmenc2EncryptChunk(key, Buffer.alloc(11), 0, true, plaintext));
  assert.throws(() => vrmmenc2DecryptChunk(key, baseNonce, 7, 7, 0, Buffer.alloc(12), ct));
});

test('buildVh26Packet and buildVvidPacket match pure-JS fallback byte-for-byte and reject unsupported codecs', () => {
  const payload = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84]);

  for (const [w, h, key, hw, ts] of [
    [1920, 1080, true, false, 42150],
    [1280, 720, false, true, 99999],
    [0, 99999, true, true, 0],
    [3840, 2160, false, false, 0xffffffff]
  ] as const) {
    assert.deepEqual(
      buildVh26Packet(w, h, key, ts, payload, hw),
      jsFallback.buildVh26Packet(w, h, key, ts, payload, hw)
    );
  }

  for (const codecId of [1, 2, 3] as const) {
    const nPkt = buildVvidPacket(codecId, true, true, 1920, 1080, 123456, payload);
    const jPkt = jsFallback.buildVvidPacket(codecId, true, true, 1920, 1080, 123456, payload);
    assert.deepEqual(nPkt, jPkt);
    assert.equal(nPkt.subarray(0, 4).toString('ascii'), 'VVID');
    assert.equal(nPkt[4], codecId);
    assert.equal(nPkt[5], 0x03);
    assert.equal(nPkt.readUInt16BE(6), 1920);
    assert.equal(nPkt.readUInt16BE(8), 1080);
    assert.equal(nPkt.readUInt32BE(10), 123456);
    assert.deepEqual(nPkt.subarray(14), payload);
  }

  // Strictly reject anything other than 1=h264, 2=vp9, 3=av1
  for (const badId of [0, 4, 5, 255]) {
    assert.throws(() => buildVvidPacket(badId as 1, true, false, 640, 480, 0, payload));
    assert.throws(() => jsFallback.buildVvidPacket(badId as 1, true, false, 640, 480, 0, payload));
  }
});

test('parseVmfFrame parses VMF1 and VMF2 identically to pure-JS fallback and rejects invalid frames', () => {
  const sid = Buffer.from('sess-native-01', 'utf8');
  const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
  const vmf1 = Buffer.allocUnsafe(9 + sid.length + jpeg.length);
  vmf1.write('VMF1', 0, 'ascii');
  vmf1[4] = sid.length;
  sid.copy(vmf1, 5);
  vmf1.writeUInt16BE(1280, 5 + sid.length);
  vmf1.writeUInt16BE(720, 7 + sid.length);
  jpeg.copy(vmf1, 9 + sid.length);

  const n1 = parseVmfFrame(vmf1);
  const j1 = jsFallback.parseVmfFrame(vmf1);
  assert.ok(n1 && j1);
  assert.equal(n1.version, 1);
  assert.equal(n1.sessionId, j1.sessionId);
  assert.equal(n1.width, 1280);
  assert.equal(n1.height, 720);
  assert.deepEqual(n1.payload, j1.payload);

  const vPayload = Buffer.from([0x01, 0x02, 0x03, 0x04, 0x05]);
  for (const [codecId, codecName] of [
    [1, 'h264'],
    [2, 'vp9'],
    [3, 'av1']
  ] as const) {
    const vmf2 = Buffer.allocUnsafe(15 + sid.length + vPayload.length);
    vmf2.write('VMF2', 0, 'ascii');
    vmf2[4] = sid.length;
    sid.copy(vmf2, 5);
    vmf2[5 + sid.length] = codecId;
    vmf2[6 + sid.length] = 0x03; // key + hw
    vmf2.writeUInt16BE(1920, 7 + sid.length);
    vmf2.writeUInt16BE(1080, 9 + sid.length);
    vmf2.writeUInt32BE(54321, 11 + sid.length);
    vPayload.copy(vmf2, 15 + sid.length);

    const n2 = parseVmfFrame(vmf2);
    const j2 = jsFallback.parseVmfFrame(vmf2);
    assert.ok(n2 && j2);
    assert.equal(n2.version, 2);
    assert.equal(n2.sessionId, 'sess-native-01');
    assert.equal(n2.codecId, codecId);
    assert.equal(n2.codec, codecName);
    assert.equal(n2.isKeyframe, true);
    assert.equal(n2.isHw, true);
    assert.equal(n2.width, 1920);
    assert.equal(n2.height, 1080);
    assert.equal(n2.timestampMs, 54321);
    assert.deepEqual(n2.payload, j2.payload);
  }

  // Invalid VMF2 codecId (e.g., 4 / 5)
  const badCodec = Buffer.allocUnsafe(15 + sid.length + vPayload.length);
  badCodec.write('VMF2', 0, 'ascii');
  badCodec[4] = sid.length;
  sid.copy(badCodec, 5);
  badCodec[5 + sid.length] = 4;
  badCodec[6 + sid.length] = 0x01;
  badCodec.writeUInt16BE(640, 7 + sid.length);
  badCodec.writeUInt16BE(480, 9 + sid.length);
  badCodec.writeUInt32BE(1, 11 + sid.length);
  vPayload.copy(badCodec, 15 + sid.length);
  assert.equal(parseVmfFrame(badCodec), null);
  assert.equal(jsFallback.parseVmfFrame(badCodec), null);

  // Truncated / zero sidLen / bad magic
  assert.equal(parseVmfFrame(Buffer.from('VMF1\x00\x00\x00\x00\x00\x01')), null);
  assert.equal(parseVmfFrame(Buffer.from('NOPE0123456789abcdef')), null);
  assert.equal(parseVmfFrame(vmf1.subarray(0, 9 + sid.length)), null); // empty payload rejected
});

test('encodeVft1Frame / decodeVft1Frame match pure-JS fallback and enforce bounds', () => {
  const cases = [
    { tid: 'tx-1', flags: 0, seq: 0, offset: 0n, payload: Buffer.from('hello') },
    { tid: 'tx-eof-large', flags: 1, seq: 42, offset: 0x0001_0000_0000_1234n, payload: crypto.randomBytes(1024) },
    { tid: 'a'.repeat(128), flags: 0xff, seq: 0xffffffff, offset: 0xffffffffffffffffn, payload: Buffer.alloc(0) }
  ];

  for (const c of cases) {
    const nEnc = encodeVft1Frame(c.tid, c.flags, c.seq, c.offset, c.payload);
    const jEnc = jsFallback.encodeVft1Frame(c.tid, c.flags, c.seq, c.offset, c.payload);
    assert.deepEqual(nEnc, jEnc);

    const nDec = decodeVft1Frame(nEnc);
    const jDec = jsFallback.decodeVft1Frame(jEnc);
    assert.ok(nDec && jDec);
    assert.equal(nDec.transferId, c.tid);
    assert.equal(nDec.flags, c.flags & 0xff);
    assert.equal(nDec.seq, c.seq >>> 0);
    assert.equal(nDec.offset, c.offset);
    assert.deepEqual(nDec.payload, c.payload);
    assert.deepEqual(nDec, jDec);
  }

  // Invalid transferId length and negative offset
  assert.throws(() => encodeVft1Frame('', 0, 0, 0n, Buffer.alloc(0)));
  assert.throws(() => encodeVft1Frame('x'.repeat(129), 0, 0, 0n, Buffer.alloc(0)));
  assert.throws(() => encodeVft1Frame('tx-neg', 0, 0, -1n, Buffer.alloc(0)));

  // Invalid decode inputs
  assert.equal(decodeVft1Frame(Buffer.from('VFT2\x00\x01a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')), null);
  assert.equal(decodeVft1Frame(Buffer.from('VFT1\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')), null);
  assert.equal(decodeVft1Frame(Buffer.from('VFT1\x00\x10short')), null);
});

test('sha256Hex and gzip helpers match pure-JS fallback and enforce limits', () => {
  for (const buf of [
    Buffer.alloc(0),
    Buffer.from('vitrine-rmm-native-accel', 'utf8'),
    crypto.randomBytes(256 * 1024)
  ]) {
    assert.equal(sha256Hex(buf), jsFallback.sha256Hex(buf));
  }

  const text = Buffer.from('vitrine gzip test payload '.repeat(500), 'utf8');
  const compressed = gzipCompress(text, 6);
  assert.ok(compressed.length < text.length);
  assert.deepEqual(gzipDecompress(compressed), text);
  assert.deepEqual(jsFallback.gzipDecompress(compressed), text);
  assert.throws(() => gzipDecompress(compressed, 64));
});

test('native crate and loader contain strictly zero HEVC/H.265/VP8 support', () => {
  const rustSrc = fs.readFileSync(path.resolve(__dirname, '../native/vitrine-native/src/lib.rs'), 'utf8');
  const tsSrc = fs.readFileSync(path.resolve(__dirname, '../src/services/native/index.ts'), 'utf8');
  const banned = /\b(hevc|h\.?265|vp8|vp80)\b/i;
  assert.equal(banned.test(rustSrc), false, 'Rust native crate must not reference HEVC/H.265/VP8');
  assert.equal(banned.test(tsSrc), false, 'Native TS loader must not reference HEVC/H.265/VP8');
});
