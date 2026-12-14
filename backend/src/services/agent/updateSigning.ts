import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { DATA_DIR_PATH } from '../../db/index.js';

// Agent update signing. The server makes an Ed25519 key on first use and keeps it in the data folder
// (mode 0600), so admins never handle keys. Agents pin the public key at enrollment (or on their first
// check-in after upgrading) and then only accept OTA updates whose SHA-256 is signed with it.

const KEY_FILE = 'agent-update-signing.key';
let cached: { privateKey: crypto.KeyObject; publicKeyB64: string } | null = null;

function keyPath(): string {
  return path.join(DATA_DIR_PATH, KEY_FILE);
}

function loadOrCreate(): { privateKey: crypto.KeyObject; publicKeyB64: string } {
  if (cached) return cached;
  const p = keyPath();
  let privateKey: crypto.KeyObject;
  if (fs.existsSync(p)) {
    privateKey = crypto.createPrivateKey(fs.readFileSync(p, 'utf8'));
  } else {
    const pair = crypto.generateKeyPairSync('ed25519');
    privateKey = pair.privateKey;
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const tmp = `${p}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, pem, { mode: 0o600 });
    try {
      fs.linkSync(tmp, p); // fails if another process created it first
    } catch {}
    fs.rmSync(tmp, { force: true });
    privateKey = crypto.createPrivateKey(fs.readFileSync(p, 'utf8'));
  }
  try {
    fs.chmodSync(p, 0o600);
  } catch {}
  const spki = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  // Ed25519 SPKI DER is a fixed 12-byte prefix followed by the 32-byte raw key.
  const publicKeyB64 = Buffer.from(spki.subarray(spki.length - 32)).toString('base64');
  cached = { privateKey, publicKeyB64 };
  return cached;
}

export function getUpdateSigningPublicKey(): string {
  return loadOrCreate().publicKeyB64;
}

export function buildOtaSignedMessage(sha256: string, targetVersion: string, authenticodeSigned: boolean): string {
  return `vitrine-ota-v1\n${String(sha256 || '').trim().toLowerCase()}\n${String(targetVersion || '').trim()}\n${authenticodeSigned ? 1 : 0}`;
}

export function signOtaArtifact(sha256: string, targetVersion: string, authenticodeSigned: boolean): string {
  const msg = Buffer.from(buildOtaSignedMessage(sha256, targetVersion, authenticodeSigned), 'utf8');
  return crypto.sign(null, msg, loadOrCreate().privateKey).toString('base64');
}

export function invalidateUpdateSigningKeyCache(): void {
  cached = null;
}

export function resetUpdateSigningKeyCacheForTests(): void {
  invalidateUpdateSigningKeyCache();
}
