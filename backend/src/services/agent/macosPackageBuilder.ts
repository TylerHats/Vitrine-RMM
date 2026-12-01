import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { fileURLToPath } from 'url';
import { DATA_DIR_PATH } from '../../db/index.js';
import { safeOutboundFetch } from '../vault/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface MacosPackageFile {
  /** Path relative to package install root, e.g. 'Library/Application Support/vitrineagent/vitrine-agent' */
  relativePath: string;
  content: Buffer;
  mode: number;
}

export interface MacosPackageSpec {
  identifier: string;
  version: string;
  installLocation: string;
  files: MacosPackageFile[];
  directories: Array<{ relativePath: string; mode: number }>;
  postinstallScript: string;
}

interface CpioEntry {
  name: string;
  content: Buffer;
  mode: number;
  isDir: boolean;
  ino: number;
}

function oct(val: number, width: number): string {
  const s = Math.max(0, val >>> 0).toString(8);
  if (s.length >= width) return s.slice(-width);
  return '0'.repeat(width - s.length) + s;
}

function buildCpioOdcArchive(entries: CpioEntry[]): Buffer {
  const chunks: Buffer[] = [];
  const mtime = Math.floor(Date.now() / 1000);

  for (const ent of entries) {
    const cleanName = ent.name.startsWith('./') || ent.name === '.' ? ent.name : `./${ent.name.replace(/^\/+/, '')}`;
    const nameBuf = Buffer.from(`${cleanName}\0`, 'utf8');
    const fullMode = ent.isDir ? (0o040000 | (ent.mode & 0o7777)) : (0o100000 | (ent.mode & 0o7777));
    const nlink = ent.isDir ? 2 : 1;
    const fsize = ent.isDir ? 0 : ent.content.length;

    const headerStr =
      '070707' +
      oct(0, 6) + // dev
      oct(ent.ino, 6) +
      oct(fullMode, 6) +
      oct(0, 6) + // uid
      oct(0, 6) + // gid
      oct(nlink, 6) +
      oct(0, 6) + // rdev
      oct(mtime, 11) +
      oct(nameBuf.length, 6) +
      oct(fsize, 11);

    chunks.push(Buffer.from(headerStr, 'ascii'), nameBuf);
    if (!ent.isDir && fsize > 0) {
      chunks.push(ent.content);
    }
  }

  const trailerName = Buffer.from('TRAILER!!!\0', 'ascii');
  const trailerHdr =
    '070707' +
    oct(0, 6) +
    oct(0, 6) +
    oct(0, 6) +
    oct(0, 6) +
    oct(0, 6) +
    oct(1, 6) +
    oct(0, 6) +
    oct(0, 11) +
    oct(trailerName.length, 6) +
    oct(0, 11);
  chunks.push(Buffer.from(trailerHdr, 'ascii'), trailerName);

  const raw = Buffer.concat(chunks);
  const pad = (512 - (raw.length % 512)) % 512;
  return pad > 0 ? Buffer.concat([raw, Buffer.alloc(pad, 0)]) : raw;
}

function sha1Hex(buf: Buffer): string {
  return crypto.createHash('sha1').update(buf).digest('hex');
}

function escapeXml(val: string): string {
  return String(val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function buildMacosComponentPkg(spec: MacosPackageSpec): Buffer {
  const payloadEntries: CpioEntry[] = [{ name: '.', content: Buffer.alloc(0), mode: 0o755, isDir: true, ino: 1 }];
  let nextIno = 2;
  for (const dir of spec.directories) {
    const clean = dir.relativePath.replace(/^\/+|\/+$/g, '');
    if (!clean) continue;
    payloadEntries.push({
      name: clean,
      content: Buffer.alloc(0),
      mode: dir.mode,
      isDir: true,
      ino: nextIno++
    });
  }

  let totalBytes = 0;
  for (const file of spec.files) {
    const clean = file.relativePath.replace(/^\/+/, '');
    totalBytes += file.content.length;
    payloadEntries.push({
      name: clean,
      content: file.content,
      mode: file.mode,
      isDir: false,
      ino: nextIno++
    });
  }

  const payloadCpio = buildCpioOdcArchive(payloadEntries);
  const payloadGzip = zlib.gzipSync(payloadCpio, { level: 9 });

  const postinstallBuf = Buffer.from(spec.postinstallScript, 'utf8');
  const scriptsCpio = buildCpioOdcArchive([
    { name: '.', content: Buffer.alloc(0), mode: 0o755, isDir: true, ino: 1 },
    { name: 'postinstall', content: postinstallBuf, mode: 0o755, isDir: false, ino: 2 }
  ]);
  const scriptsGzip = zlib.gzipSync(scriptsCpio, { level: 9 });

  const installKBytes = Math.max(4, Math.ceil(totalBytes / 1024));
  const pkgInfoXml = [
    `<pkg-info format-version="2" identifier="${escapeXml(spec.identifier)}" version="${escapeXml(spec.version)}" install-location="${escapeXml(spec.installLocation)}" auth="root">`,
    `  <payload installKBytes="${installKBytes}" numberOfFiles="${payloadEntries.length}"/>`,
    '  <scripts>',
    '    <postinstall file="./postinstall"/>',
    '  </scripts>',
    '</pkg-info>',
    ''
  ].join('\n');
  const pkgInfoBuf = Buffer.from(pkgInfoXml, 'utf8');

  // Heap starts with 20-byte SHA-1 checksum of the compressed TOC at offset 0
  let heapCursor = 20;
  const pkgInfoOffset = heapCursor;
  heapCursor += pkgInfoBuf.length;

  const payloadOffset = heapCursor;
  heapCursor += payloadGzip.length;

  const scriptsOffset = heapCursor;
  heapCursor += scriptsGzip.length;

  const nowIso = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  const fileEntryXml = (
    id: number,
    name: string,
    offset: number,
    length: number,
    size: number,
    rawSha1: string,
    archSha1: string,
    encodingMime: string
  ) =>
    [
      `  <file id="${id}">`,
      '   <type>file</type>',
      `   <name>${escapeXml(name)}</name>`,
      '   <mode>0644</mode>',
      '   <uid>0</uid><gid>0</gid>',
      '   <user>root</user><group>wheel</group>',
      `   <ctime>${nowIso}</ctime><mtime>${nowIso}</mtime>`,
      '   <data>',
      `    <length>${length}</length>`,
      `    <offset>${offset}</offset>`,
      `    <size>${size}</size>`,
      `    <encoding style="${encodingMime}"/>`,
      `    <extracted-checksum style="sha1">${rawSha1}</extracted-checksum>`,
      `    <archived-checksum style="sha1">${archSha1}</archived-checksum>`,
      '   </data>',
      '  </file>'
    ].join('\n');

  const tocXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<xar>',
    ' <toc>',
    '  <checksum style="sha1">',
    '   <offset>0</offset>',
    '   <size>20</size>',
    '  </checksum>',
    `  <creation-time>${nowIso}</creation-time>`,
    fileEntryXml(1, 'PackageInfo', pkgInfoOffset, pkgInfoBuf.length, pkgInfoBuf.length, sha1Hex(pkgInfoBuf), sha1Hex(pkgInfoBuf), 'application/octet-stream'),
    fileEntryXml(2, 'Payload', payloadOffset, payloadGzip.length, payloadCpio.length, sha1Hex(payloadCpio), sha1Hex(payloadGzip), 'application/x-gzip'),
    fileEntryXml(3, 'Scripts', scriptsOffset, scriptsGzip.length, scriptsCpio.length, sha1Hex(scriptsCpio), sha1Hex(scriptsGzip), 'application/x-gzip'),
    ' </toc>',
    '</xar>',
    ''
  ].join('\n');

  const tocUncompressed = Buffer.from(tocXml, 'utf8');
  const tocCompressed = zlib.deflateSync(tocUncompressed, { level: 9 });
  const tocSha1Raw = crypto.createHash('sha1').update(tocCompressed).digest(); // 20 bytes

  const xarHeader = Buffer.alloc(28);
  xarHeader.write('xar!', 0, 4, 'ascii');
  xarHeader.writeUInt16BE(28, 4);
  xarHeader.writeUInt16BE(1, 6);
  xarHeader.writeBigUInt64BE(BigInt(tocCompressed.length), 8);
  xarHeader.writeBigUInt64BE(BigInt(tocUncompressed.length), 16);
  xarHeader.writeUInt32BE(1, 24); // XAR_CKSUM_SHA1

  return Buffer.concat([xarHeader, tocCompressed, tocSha1Raw, pkgInfoBuf, payloadGzip, scriptsGzip]);
}

let lastReleaseFetchAttemptMs = 0;

export async function resolveCompiledMacosArtifacts(): Promise<{
  agentBuffer: Buffer | null;
  helperBuffer: Buffer | null;
}> {
  const candidates = [
    path.resolve(__dirname, '../../../dist/posix-agents'),
    path.resolve(__dirname, '../../../../posix-agent/prebuilt'),
    path.join(DATA_DIR_PATH, 'macos-cache')
  ];

  const readPair = (): { agentBuffer: Buffer | null; helperBuffer: Buffer | null } => {
    let agentBuffer: Buffer | null = null;
    let helperBuffer: Buffer | null = null;
    for (const dir of candidates) {
      try {
        const ag = path.join(dir, 'vitrine-agent-macos-universal');
        if (!agentBuffer && fs.existsSync(ag) && fs.statSync(ag).size > 4096) {
          agentBuffer = fs.readFileSync(ag);
        }
        const hp = path.join(dir, 'VitrineHelper');
        if (!helperBuffer && fs.existsSync(hp) && fs.statSync(hp).size > 4096) {
          helperBuffer = fs.readFileSync(hp);
        }
      } catch {}
    }
    return { agentBuffer, helperBuffer };
  };

  const localFound = readPair();
  if (localFound.agentBuffer) {
    return localFound;
  }

  // Throttle network fetch attempts against GitHub Releases (at most once per 6h on miss)
  if (Date.now() - lastReleaseFetchAttemptMs < 6 * 3600_000) {
    return localFound;
  }
  lastReleaseFetchAttemptMs = Date.now();

  try {
    const fetchWithRedirects = async (initialUrl: string, maxBytes: number): Promise<Buffer | null> => {
      let cur = initialUrl;
      for (let hop = 0; hop < 5; hop++) {
        const res = await safeOutboundFetch(cur, { timeoutMs: 25_000, maxBytes, method: 'GET' });
        if ([301, 302, 303, 307, 308].includes(res.status)) {
          const loc = res.headers.location;
          const nextUrl = Array.isArray(loc) ? loc[0] : loc;
          if (!nextUrl || !nextUrl.startsWith('https://')) break;
          cur = nextUrl;
          continue;
        }
        if (res.ok && res.bodyBuffer && res.bodyBuffer.length > 0) {
          return res.bodyBuffer;
        }
        break;
      }
      return null;
    };

    const tarUrl =
      process.env.VITRINE_MACOS_RELEASE_URL ||
      'https://github.com/TylerHats/Vitrine-RMM/releases/latest/download/vitrine-macos-universal.tar.gz';
    const shaUrl = process.env.VITRINE_MACOS_SHA256_URL || `${tarUrl}.sha256`;

    const [tarBuf, shaBuf] = await Promise.all([
      fetchWithRedirects(tarUrl, 25 * 1024 * 1024),
      fetchWithRedirects(shaUrl, 4096)
    ]);
    if (!tarBuf || tarBuf.length < 4096 || !shaBuf) return localFound;

    const expectedSha = shaBuf.toString('utf8').trim().split(/\s+/)[0]?.toLowerCase() || '';
    if (!/^[0-9a-f]{64}$/.test(expectedSha)) return localFound;

    const actualSha = crypto.createHash('sha256').update(tarBuf).digest('hex').toLowerCase();
    if (!crypto.timingSafeEqual(Buffer.from(actualSha, 'ascii'), Buffer.from(expectedSha, 'ascii'))) {
      return localFound;
    }

    const cacheDir = path.join(DATA_DIR_PATH, 'macos-cache');
    fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    const tmpTar = path.join(cacheDir, `vitrine-macos-${crypto.randomUUID()}.tar.gz`);
    try {
      fs.writeFileSync(tmpTar, tarBuf, { mode: 0o600 });
      await execFileAsync('tar', ['-xzf', tmpTar, '-C', cacheDir]);
    } finally {
      try {
        if (fs.existsSync(tmpTar)) fs.unlinkSync(tmpTar);
      } catch {}
    }
    return readPair();
  } catch {
    return localFound;
  }
}
