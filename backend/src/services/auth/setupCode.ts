import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DATA_DIR_PATH } from '../../db/index.js';

/**
 * One-time first-run setup code.
 *
 * Until the first administrator exists, creating it requires this code. It is
 * generated on first start, kept in DATA_DIR/setup-code (mode 0600, readable
 * only by the server's own user), printed to the server console/container log
 * on every start until setup is done, and deleted once the admin is created.
 * Operators can pin it with VITRINE_SETUP_CODE (unattended installs) or
 * rotate it with `vitrine-setup-code regenerate`.
 */

const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I
const SETUP_CODE_FILE = path.join(DATA_DIR_PATH, 'setup-code');

export function getSetupCodeFilePath(): string {
  return SETUP_CODE_FILE;
}

export function normalizeSetupCode(raw: string | null | undefined): string {
  return String(raw || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

export function formatSetupCode(normalized: string): string {
  return (normalized.match(/.{1,4}/g) || []).join('-');
}

function generateCode(): string {
  const bytes = crypto.randomBytes(12);
  let out = '';
  for (const b of bytes) out += CODE_ALPHABET[b % CODE_ALPHABET.length];
  return formatSetupCode(out);
}

function envCode(): string | null {
  const v = normalizeSetupCode(process.env.VITRINE_SETUP_CODE);
  return v.length >= 8 ? formatSetupCode(v) : null;
}

function readStoredCode(): string | null {
  try {
    const v = normalizeSetupCode(fs.readFileSync(SETUP_CODE_FILE, 'utf8'));
    return v.length >= 8 ? formatSetupCode(v) : null;
  } catch {
    return null;
  }
}

function writeStoredCode(code: string): void {
  fs.mkdirSync(path.dirname(SETUP_CODE_FILE), { recursive: true, mode: 0o700 });
  const tmp = `${SETUP_CODE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${code}\n`, { mode: 0o600 });
  fs.renameSync(tmp, SETUP_CODE_FILE);
  try {
    fs.chmodSync(SETUP_CODE_FILE, 0o600);
  } catch {}
}

/** Returns the active code, creating one if none exists yet. */
export function ensureSetupCode(): string {
  const fromEnv = envCode();
  if (fromEnv) return fromEnv;
  const stored = readStoredCode();
  if (stored) return stored;
  const fresh = generateCode();
  writeStoredCode(fresh);
  return fresh;
}

/** Replaces the stored code with a new one. An env-pinned code can't be rotated here. */
export function regenerateSetupCode(): { code: string; pinnedByEnv: boolean } {
  const fromEnv = envCode();
  if (fromEnv) return { code: fromEnv, pinnedByEnv: true };
  const fresh = generateCode();
  writeStoredCode(fresh);
  return { code: fresh, pinnedByEnv: false };
}

export function verifySetupCode(candidate: string | null | undefined): boolean {
  const expected = normalizeSetupCode(envCode() || readStoredCode());
  const given = normalizeSetupCode(candidate);
  if (!expected || !given) return false;
  const a = crypto.createHash('sha256').update(expected).digest();
  const b = crypto.createHash('sha256').update(given).digest();
  return crypto.timingSafeEqual(a, b);
}

export function clearSetupCode(): void {
  try {
    fs.rmSync(SETUP_CODE_FILE, { force: true });
  } catch {}
}

export function renderSetupCodeBanner(code: string, url?: string): string {
  const lines = [
    'Vitrine RMM first-time setup',
    '',
    `Setup code:  ${code}`,
    url ? `Open:        ${url}` : '',
    '',
    'Enter this code on the setup page to create the first administrator.',
    process.env.VITRINE_DOCKER === 'true'
      ? 'New code:    docker exec <container> vitrine-setup-code regenerate'
      : 'New code:    sudo vitrine-setup-code regenerate'
  ].filter((l, i, arr) => l !== '' || (i > 0 && arr[i - 1] !== ''));
  const width = Math.max(...lines.map((l) => l.length)) + 4;
  const bar = '='.repeat(width);
  const body = lines.map((l) => `|  ${l.padEnd(width - 4)}  |`);
  return ['', bar, ...body, bar, ''].join('\n');
}
