import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { fileURLToPath } from 'url';
import { DATA_DIR_PATH, APP_VERSION } from '../../db/index.js';
import { safeOutboundFetch } from '../vault/index.js';

const execFileAsync = promisify(execFile);
const gzipAsync = promisify(zlib.gzip);
const deflateAsync = promisify(zlib.deflate);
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

function verifyPackageMetadataAndPayload(pkgInfoXml: string, payloadCpio: Buffer): void {
  if (!pkgInfoXml.includes('<pkg-info ') || !pkgInfoXml.includes('<payload ')) {
    throw new Error('Invalid macOS PackageInfo metadata');
  }
  // Verify CPIO ODC magic ('070707') and TRAILER!!! marker before wrapping in XAR
  if (payloadCpio.length < 76 || payloadCpio.subarray(0, 6).toString('ascii') !== '070707') {
    throw new Error('Invalid macOS Payload CPIO ODC archive header');
  }
  if (!payloadCpio.includes(Buffer.from('TRAILER!!!\0', 'ascii'))) {
    throw new Error('Invalid macOS Payload CPIO archive missing TRAILER!!!');
  }
}

function prepareMacosComponentPkgInputs(spec: MacosPackageSpec): {
  payloadCpio: Buffer;
  scriptsCpio: Buffer;
  hasPostinstall: boolean;
  pkgInfoBuf: Buffer;
} {
  const payloadEntries: CpioEntry[] = [{ name: '.', content: Buffer.alloc(0), mode: 0o755, isDir: true, ino: 1 }];
  let nextIno = 2;
  const seenDirs = new Set<string>(['.']);
  for (const dir of spec.directories) {
    const clean = dir.relativePath.replace(/^\/+|\/+$/g, '');
    if (!clean || seenDirs.has(clean)) continue;
    seenDirs.add(clean);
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
    if (!clean) continue;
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

  const hasPostinstall = Boolean(spec.postinstallScript && spec.postinstallScript.trim().length > 0);
  const postinstallBuf = hasPostinstall ? Buffer.from(spec.postinstallScript, 'utf8') : Buffer.alloc(0);
  const scriptsCpio = hasPostinstall
    ? buildCpioOdcArchive([
        { name: '.', content: Buffer.alloc(0), mode: 0o755, isDir: true, ino: 1 },
        { name: 'postinstall', content: postinstallBuf, mode: 0o755, isDir: false, ino: 2 }
      ])
    : Buffer.alloc(0);

  // Note: Apple PackageKit installs component .pkg archives natively from clean PackageInfo + gzipped
  // ODC CPIO Payload (+ optional Scripts) without requiring a synthetic Bom (which requires Apple's
  // mkbom/BOMTree B-tree layout and causes BOMStorageOpen errors if truncated or malformed).
  const installKBytes = Math.max(4, Math.ceil(totalBytes / 1024));
  const pkgInfoLines = [
    '<?xml version="1.0" encoding="utf-8"?>',
    `<pkg-info format-version="2" identifier="${escapeXml(spec.identifier)}" version="${escapeXml(spec.version)}" install-location="${escapeXml(spec.installLocation)}" auth="root">`,
    `  <payload installKBytes="${installKBytes}" numberOfFiles="${payloadEntries.length}"/>`
  ];
  if (hasPostinstall) {
    pkgInfoLines.push('  <scripts>', '    <postinstall file="./postinstall"/>', '  </scripts>');
  }
  pkgInfoLines.push('</pkg-info>', '');
  const pkgInfoXml = pkgInfoLines.join('\n');
  verifyPackageMetadataAndPayload(pkgInfoXml, payloadCpio);
  const pkgInfoBuf = Buffer.from(pkgInfoXml, 'utf8');

  return { payloadCpio, scriptsCpio, hasPostinstall, pkgInfoBuf };
}

function buildMacosTocUncompressed(
  pkgInfoBuf: Buffer,
  payloadGzip: Buffer,
  scriptsGzip: Buffer,
  hasPostinstall: boolean
): Buffer {
  // Heap starts with 20-byte SHA-1 checksum of the compressed TOC at offset 0
  let heapCursor = 20;
  const pkgInfoOffset = heapCursor;
  heapCursor += pkgInfoBuf.length;

  const payloadOffset = heapCursor;
  heapCursor += payloadGzip.length;

  const scriptsOffset = heapCursor;
  if (hasPostinstall) {
    heapCursor += scriptsGzip.length;
  }

  const nowIso = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  const fileEntryXml = (
    id: number,
    name: string,
    offset: number,
    length: number,
    size: number,
    rawSha1: string,
    archSha1: string,
    encodingMime: string,
    modeStr = '0644'
  ) =>
    [
      `  <file id="${id}">`,
      '   <type>file</type>',
      `   <name>${escapeXml(name)}</name>`,
      `   <mode>${modeStr}</mode>`,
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

  const tocEntries = [
    fileEntryXml(1, 'PackageInfo', pkgInfoOffset, pkgInfoBuf.length, pkgInfoBuf.length, sha1Hex(pkgInfoBuf), sha1Hex(pkgInfoBuf), 'application/octet-stream'),
    fileEntryXml(2, 'Payload', payloadOffset, payloadGzip.length, payloadGzip.length, sha1Hex(payloadGzip), sha1Hex(payloadGzip), 'application/octet-stream')
  ];
  if (hasPostinstall) {
    tocEntries.push(
      fileEntryXml(3, 'Scripts', scriptsOffset, scriptsGzip.length, scriptsGzip.length, sha1Hex(scriptsGzip), sha1Hex(scriptsGzip), 'application/octet-stream')
    );
  }

  const tocXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<xar>',
    ' <toc>',
    '  <checksum style="sha1">',
    '   <offset>0</offset>',
    '   <size>20</size>',
    '  </checksum>',
    `  <creation-time>${nowIso}</creation-time>`,
    ...tocEntries,
    ' </toc>',
    '</xar>',
    ''
  ].join('\n');

  return Buffer.from(tocXml, 'utf8');
}

function assembleMacosXar(
  tocUncompressed: Buffer,
  tocCompressed: Buffer,
  pkgInfoBuf: Buffer,
  payloadGzip: Buffer,
  scriptsGzip: Buffer,
  hasPostinstall: boolean
): Buffer {
  const tocSha1Raw = crypto.createHash('sha1').update(tocCompressed).digest(); // 20 bytes

  const xarHeader = Buffer.alloc(28);
  xarHeader.write('xar!', 0, 4, 'ascii');
  xarHeader.writeUInt16BE(28, 4);
  xarHeader.writeUInt16BE(1, 6);
  xarHeader.writeBigUInt64BE(BigInt(tocCompressed.length), 8);
  xarHeader.writeBigUInt64BE(BigInt(tocUncompressed.length), 16);
  xarHeader.writeUInt32BE(1, 24); // XAR_CKSUM_SHA1

  const parts = [xarHeader, tocCompressed, tocSha1Raw, pkgInfoBuf, payloadGzip];
  if (hasPostinstall) parts.push(scriptsGzip);
  return Buffer.concat(parts);
}

export function buildMacosComponentPkg(spec: MacosPackageSpec): Buffer {
  const { payloadCpio, scriptsCpio, hasPostinstall, pkgInfoBuf } = prepareMacosComponentPkgInputs(spec);
  const payloadGzip = zlib.gzipSync(payloadCpio, { level: 9 });
  const scriptsGzip = hasPostinstall ? zlib.gzipSync(scriptsCpio, { level: 9 }) : Buffer.alloc(0);
  const tocUncompressed = buildMacosTocUncompressed(pkgInfoBuf, payloadGzip, scriptsGzip, hasPostinstall);
  const tocCompressed = zlib.deflateSync(tocUncompressed, { level: 9 });
  return assembleMacosXar(tocUncompressed, tocCompressed, pkgInfoBuf, payloadGzip, scriptsGzip, hasPostinstall);
}

/**
 * Non-blocking async variant of `buildMacosComponentPkg` using `zlib.gzip` / `zlib.deflate` at level 6.
 */
export async function buildMacosComponentPkgAsync(spec: MacosPackageSpec): Promise<Buffer> {
  const { payloadCpio, scriptsCpio, hasPostinstall, pkgInfoBuf } = prepareMacosComponentPkgInputs(spec);
  const [payloadGzip, scriptsGzip] = await Promise.all([
    gzipAsync(payloadCpio, { level: 6 }),
    hasPostinstall ? gzipAsync(scriptsCpio, { level: 6 }) : Promise.resolve(Buffer.alloc(0))
  ]);
  const tocUncompressed = buildMacosTocUncompressed(pkgInfoBuf, payloadGzip, scriptsGzip, hasPostinstall);
  const tocCompressed = await deflateAsync(tocUncompressed, { level: 6 });
  return assembleMacosXar(tocUncompressed, tocCompressed, pkgInfoBuf, payloadGzip, scriptsGzip, hasPostinstall);
}

export const buildMacosPkg = buildMacosComponentPkg;
export const buildMacosPkgAsync = buildMacosComponentPkgAsync;

let lastReleaseFetchAttemptMs = 0;
let lastReleaseFetchVersion = '';

const ALLOWED_MACOS_TAR_ENTRIES = new Set(['vitrine-agent-macos-universal', 'VitrineHelper']);

export function parseMacosSha256Manifest(rawText: string, expectedTarName: string): string {
  const lines = rawText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const escapedTarget = expectedTarName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const lineWithNameRe = new RegExp(`^([0-9a-fA-F]{64})\\s+\\*?\\.?/?(?:.*/)?${escapedTarget}$`);
  for (const line of lines) {
    const m = line.match(lineWithNameRe);
    if (m) {
      return m[1].toLowerCase();
    }
  }
  if (lines.length === 1 && /^[0-9a-fA-F]{64}$/.test(lines[0])) {
    return lines[0].toLowerCase();
  }
  return '';
}

export function validateMacosTarEntries(listingStdout: string): boolean {
  const entries = listingStdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (entries.length === 0) return false;
  for (const entry of entries) {
    if (entry.startsWith('/') || entry.includes('\\') || entry.includes('\0') || entry.endsWith('/')) {
      return false;
    }
    const clean = entry.startsWith('./') ? entry.slice(2) : entry;
    const segments = clean.split('/');
    if (segments.some((s) => !s || s === '.' || s === '..')) {
      return false;
    }
    if (segments.length !== 1 || !ALLOWED_MACOS_TAR_ENTRIES.has(clean)) {
      return false;
    }
  }
  return true;
}

export function validateMacosVerboseTarEntries(verboseStdout: string): boolean {
  const lines = verboseStdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) return false;
  for (const line of lines) {
    if (!line.startsWith('-') || line.includes(' -> ') || line.includes(' link to ')) {
      return false;
    }
    const parts = line.split(/\s+/);
    const rawName = parts[parts.length - 1] || '';
    const clean = rawName.startsWith('./') ? rawName.slice(2) : rawName;
    if (!clean || clean.includes('/') || clean.includes('\\') || clean.includes('\0') || !ALLOWED_MACOS_TAR_ENTRIES.has(clean)) {
      return false;
    }
  }
  return true;
}

export async function resolveCompiledMacosArtifacts(): Promise<{
  agentBuffer: Buffer | null;
  helperBuffer: Buffer | null;
}> {
  const cacheDir = path.join(DATA_DIR_PATH, 'macos-cache');
  const candidates = [
    path.resolve(__dirname, '../../../dist/posix-agents'),
    path.resolve(__dirname, '../../../posix-agent/prebuilt'),
    cacheDir
  ];

  const readPair = (): { agentBuffer: Buffer | null; helperBuffer: Buffer | null } => {
    let agentBuffer: Buffer | null = null;
    let helperBuffer: Buffer | null = null;
    for (const dir of candidates) {
      try {
        if (dir === cacheDir) {
          const verFile = path.join(cacheDir, 'version.txt');
          const cachedVer = fs.existsSync(verFile) ? fs.readFileSync(verFile, 'utf8').trim() : '';
          if (cachedVer !== APP_VERSION) continue;
        }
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

  // Throttle network fetch attempts against GitHub Releases (at most once per 6h per APP_VERSION on miss)
  if (lastReleaseFetchVersion === APP_VERSION && Date.now() - lastReleaseFetchAttemptMs < 6 * 3600_000) {
    return localFound;
  }
  lastReleaseFetchAttemptMs = Date.now();
  lastReleaseFetchVersion = APP_VERSION;

  try {
    const fetchWithRedirects = async (initialUrl: string, maxBytes: number): Promise<Buffer | null> => {
      let cur = initialUrl;
      for (let hop = 0; hop < 5; hop++) {
        const res = await safeOutboundFetch(cur, { timeoutMs: 25_000, maxBytes, method: 'GET', maxRedirects: 5 });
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

    const rawRepo = (process.env.VITRINE_GITHUB_REPO || 'TylerHats/Vitrine-RMM').trim().replace(/^\/+|\/+$/g, '');
    const githubRepo = /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(rawRepo) ? rawRepo : 'TylerHats/Vitrine-RMM';
    const tarUrl =
      process.env.VITRINE_MACOS_RELEASE_URL ||
      `https://github.com/${githubRepo}/releases/latest/download/vitrine-macos-universal.tar.gz`;

    let tarFileName = 'vitrine-macos-universal.tar.gz';
    try {
      const base = path.posix.basename(new URL(tarUrl).pathname);
      if (base) tarFileName = base;
    } catch {}

    const pinnedSha = (process.env.VITRINE_MACOS_PINNED_SHA256 || '').trim().toLowerCase();
    if (pinnedSha && !/^[0-9a-f]{64}$/.test(pinnedSha)) {
      return localFound;
    }

    const shaUrlCandidates: string[] = [];
    if (!pinnedSha) {
      if (process.env.VITRINE_MACOS_SHA256_URL) {
        shaUrlCandidates.push(process.env.VITRINE_MACOS_SHA256_URL);
      } else {
        shaUrlCandidates.push(`${tarUrl}.sha256`);
        try {
          shaUrlCandidates.push(new URL('vitrine-macos-universal.sha256', tarUrl).toString());
        } catch {}
      }
    }

    const tarBuf = await fetchWithRedirects(tarUrl, 25 * 1024 * 1024);
    if (!tarBuf || tarBuf.length < 4096) return localFound;

    let expectedSha = pinnedSha;
    if (!expectedSha) {
      for (const candidateUrl of shaUrlCandidates) {
        const shaBuf = await fetchWithRedirects(candidateUrl, 8192);
        if (!shaBuf) continue;
        const parsed = parseMacosSha256Manifest(shaBuf.toString('utf8'), tarFileName);
        if (parsed) {
          expectedSha = parsed;
          break;
        }
      }
    }
    if (!/^[0-9a-f]{64}$/.test(expectedSha)) return localFound;

    const actualSha = crypto.createHash('sha256').update(tarBuf).digest('hex').toLowerCase();
    if (!crypto.timingSafeEqual(Buffer.from(actualSha, 'ascii'), Buffer.from(expectedSha, 'ascii'))) {
      return localFound;
    }

    fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    const tmpTar = path.join(cacheDir, `vitrine-macos-${crypto.randomUUID()}.tar.gz`);
    try {
      fs.writeFileSync(tmpTar, tarBuf, { mode: 0o600 });
      const { stdout: tarListing } = await execFileAsync('tar', ['-tzf', tmpTar]);
      const { stdout: tarVerbose } = await execFileAsync('tar', ['-tvzf', tmpTar]);
      if (!validateMacosTarEntries(tarListing) || !validateMacosVerboseTarEntries(tarVerbose)) {
        return localFound;
      }
      await execFileAsync('tar', ['-xzf', tmpTar, '--no-same-owner', '--no-same-permissions', '-C', cacheDir]);
      for (const binName of ALLOWED_MACOS_TAR_ENTRIES) {
        const binPath = path.join(cacheDir, binName);
        if (fs.existsSync(binPath)) {
          fs.chmodSync(binPath, 0o755);
        }
      }
      fs.writeFileSync(path.join(cacheDir, 'version.txt'), APP_VERSION, { mode: 0o644 });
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
