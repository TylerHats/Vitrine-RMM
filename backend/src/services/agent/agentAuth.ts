import crypto from 'crypto';
import type { FastifyRequest } from 'fastify';
import { db } from '../../db/index.js';
import {
  computeAgentTokenHash,
  computeLegacyAgentTokenHash,
  decryptVaultSecret,
  isEncryptedVaultSecret
} from '../vault/index.js';

export function constantTimeTokenEquals(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

export interface AgentAuthOptions {
  deviceIdHint?: string;
  hostnameHint?: string;
  requireDeviceIdMatch?: boolean;
  allowTombstone?: boolean;
  allowArchived?: boolean;
}

export interface AgentAuthResult {
  valid: boolean;
  device: any | null;
  tombstoned?: any | null;
}

function decryptStoredAgentToken(rawStored?: string | null): string {
  if (!rawStored) return '';
  if (isEncryptedVaultSecret(rawStored)) {
    return decryptVaultSecret(rawStored);
  }
  return decryptVaultSecret(rawStored);
}

/**
 * Unified agent authentication helper using O(1) HMAC-SHA256 `agent_token_hash` index
 * with targeted fallback for legacy unhashed rows and optional tombstone detection.
 */
export function authenticateAgentRequest(
  request: FastifyRequest,
  options: AgentAuthOptions = {}
): AgentAuthResult {
  const providedToken = String(request.headers?.['x-vitrine-agent-token'] || '').trim();
  if (!providedToken) return { valid: false, device: null };

  const tokHash = computeAgentTokenHash(providedToken);
  const legacyTokHash = computeLegacyAgentTokenHash(providedToken);
  const lifecycleClause = options.allowArchived ? '1=1' : "COALESCE(lifecycle_state, 'active') != 'archived'";

  const direct = db
    .prepare(`SELECT * FROM devices WHERE (agent_token_hash = ? OR agent_token_hash = ?) AND ${lifecycleClause} LIMIT 1`)
    .get(tokHash, legacyTokHash) as any;

  if (direct?.agent_auth_token) {
    const deviceToken = decryptStoredAgentToken(direct.agent_auth_token);
    if (deviceToken && constantTimeTokenEquals(providedToken, deviceToken)) {
      if (options.requireDeviceIdMatch && options.deviceIdHint && direct.id !== options.deviceIdHint) {
        return { valid: false, device: null };
      }
      if (direct.agent_token_hash !== tokHash) {
        try {
          db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokHash, direct.id);
        } catch {}
      }
      return { valid: true, device: direct };
    }
  }

  if (options.deviceIdHint) {
    const candidate = db
      .prepare(`SELECT * FROM devices WHERE id = ? AND ${lifecycleClause} LIMIT 1`)
      .get(options.deviceIdHint) as any;
    if (candidate?.agent_auth_token) {
      const deviceToken = decryptStoredAgentToken(candidate.agent_auth_token);
      if (deviceToken && constantTimeTokenEquals(providedToken, deviceToken)) {
        if (!candidate.agent_token_hash) {
          try {
            db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokHash, candidate.id);
          } catch {}
        }
        return { valid: true, device: candidate };
      }
    }
  } else if (options.hostnameHint) {
    const candidates = db
      .prepare(`SELECT * FROM devices WHERE LOWER(hostname) = LOWER(?) AND ${lifecycleClause}`)
      .all(options.hostnameHint) as any[];
    for (const candidate of candidates) {
      if (!candidate.agent_auth_token) continue;
      const deviceToken = decryptStoredAgentToken(candidate.agent_auth_token);
      if (deviceToken && constantTimeTokenEquals(providedToken, deviceToken)) {
        if (!candidate.agent_token_hash) {
          try {
            db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokHash, candidate.id);
          } catch {}
        }
        return { valid: true, device: candidate };
      }
    }
  } else {
    const legacyDevices = db
      .prepare(
        `SELECT * FROM devices WHERE agent_token_hash IS NULL AND agent_auth_token IS NOT NULL AND agent_auth_token != '' AND ${lifecycleClause}`
      )
      .all() as any[];
    for (const candidate of legacyDevices) {
      const deviceToken = decryptStoredAgentToken(candidate.agent_auth_token);
      if (deviceToken && constantTimeTokenEquals(providedToken, deviceToken)) {
        try {
          db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokHash, candidate.id);
        } catch {}
        return { valid: true, device: candidate };
      }
    }
  }

  if (options.allowTombstone) {
    try {
      const shaTokenHash = crypto.createHash('sha256').update(providedToken).digest('hex');
      const tombstone = db
        .prepare(
          'SELECT * FROM deleted_tenant_device_tombstones WHERE agent_token_hash = ? OR agent_token_hash = ? OR agent_token_hash = ? LIMIT 1'
        )
        .get(tokHash, legacyTokHash, shaTokenHash) as any;
      if (
        tombstone?.agent_token_hash &&
        (constantTimeTokenEquals(tokHash, String(tombstone.agent_token_hash)) ||
          constantTimeTokenEquals(legacyTokHash, String(tombstone.agent_token_hash)) ||
          constantTimeTokenEquals(shaTokenHash, String(tombstone.agent_token_hash)))
      ) {
        return { valid: true, device: null, tombstoned: tombstone };
      }
    } catch {
      // Ignore if column not migrated yet
    }
  }

  return { valid: false, device: null };
}
