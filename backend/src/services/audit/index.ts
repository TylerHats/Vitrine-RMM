import crypto from 'crypto';
import os from 'os';
import { APP_VERSION, db, getRawDatabaseHandle, registerAuditRowSealer } from '../../db/index.js';
import { decryptVaultSecret, getVaultMasterKey, safeOutboundFetch } from '../vault/index.js';
import { parseUtcSqlTimestampMs } from '../../utils/time.js';

const GENESIS_PREV_HASH = '0'.repeat(64);
const MAX_SIEM_QUEUE_SIZE = 500;

let cachedHmacKey: { masterHex: string; key: Buffer } | null = null;

interface SiemQueueItem {
  endpointUrl: string;
  authHeader: string;
  format: string;
  allowSelfSigned: boolean;
  body: string;
  contentType: string;
}

const siemQueue: SiemQueueItem[] = [];
let siemFlushScheduled = false;
let siemFlushRunning = false;

function isLoopbackIntegrationAllowed(): boolean {
  return process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true';
}

function getAuditHmacKey(): Buffer {
  const master = getVaultMasterKey();
  const hex = master.toString('hex');
  if (cachedHmacKey && cachedHmacKey.masterHex === hex) {
    return cachedHmacKey.key;
  }
  const key = Buffer.from(
    crypto.hkdfSync('sha256', master, Buffer.from('vitrine-audit-salt'), Buffer.from('vitrine-audit-chain-v1'), 32)
  );
  cachedHmacKey = { masterHex: hex, key };
  return key;
}

function escapeCefHeaderField(val: string): string {
  return String(val || '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/[\r\n]+/g, ' ');
}

function escapeCefExtensionValue(val: string): string {
  return String(val || '')
    .replace(/\\/g, '\\\\')
    .replace(/=/g, '\\=')
    .replace(/\r/g, ' ')
    .replace(/\n/g, '\\n');
}

function buildOutboundAuthHeaders(
  rawAuthSecret: string,
  contentType: string,
  siemFormat: string
): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': contentType
  };
  const clean = String(rawAuthSecret || '')
    .replace(/[\r\n]+/g, ' ')
    .trim();
  if (!clean) return headers;

  const colonIdx = clean.indexOf(':');
  const headerName = colonIdx > 0 ? clean.slice(0, colonIdx).trimEnd() : '';
  const headerValue = colonIdx > 0 ? clean.slice(colonIdx + 1).trim() : '';
  const customHeaderMatch =
    /^[A-Za-z0-9-]+$/.test(headerName) && headerValue ? ([clean, headerName, headerValue] as const) : null;
  if (
    customHeaderMatch &&
    !/^(Bearer|Splunk|Basic|ApiKey|Token)$/i.test(customHeaderMatch[1]) &&
    !/^(host|content-length|transfer-encoding|connection)$/i.test(customHeaderMatch[1])
  ) {
    headers[customHeaderMatch[1]] = customHeaderMatch[2].trim();
    return headers;
  }

  if (/^(Bearer|Splunk|Basic|ApiKey|Token)\s+/i.test(clean)) {
    headers.Authorization = clean;
    return headers;
  }

  headers.Authorization = siemFormat === 'splunk_hec' ? `Splunk ${clean}` : `Bearer ${clean}`;
  return headers;
}

/**
 * Formats an audit log record into Vitrine canonical JSON, CEF, or Splunk HEC envelope.
 */
export function formatAuditEventForSiem(row: any, format: 'json' | 'cef' | 'splunk_hec' | string = 'json'): string {
  const seqNum = Number(row?.seqNum ?? row?.seq_num ?? 0);
  const prevHash = String(row?.prevHash ?? row?.prev_hash ?? '');
  const rowHash = String(row?.rowHash ?? row?.row_hash ?? '');
  const id = String(row?.id ?? '');
  const timestamp = String(row?.timestamp ?? new Date().toISOString());
  const username = String(row?.username ?? '');
  const rawDeviceId = row?.deviceId ?? row?.device_id ?? null;
  const deviceId = rawDeviceId ? String(rawDeviceId) : null;
  const action = String(row?.action ?? 'Audit Event');
  const details = String(row?.details ?? '');

  const canonicalEvent = {
    schema: 'vitrine.audit.v2',
    id,
    seqNum,
    prevHash,
    rowHash,
    timestamp,
    username,
    deviceId,
    action,
    details
  };

  const normalizedFmt = String(format || 'json')
    .trim()
    .toLowerCase();

  if (normalizedFmt === 'cef') {
    const headerAction = escapeCefHeaderField(action);
    const extParts = [
      `externalId=${escapeCefExtensionValue(id)}`,
      `suser=${escapeCefExtensionValue(username)}`,
      `deviceExternalId=${escapeCefExtensionValue(deviceId || '')}`,
      `rt=${escapeCefExtensionValue(timestamp)}`,
      `cn1=${Number.isFinite(seqNum) ? seqNum : 0}`,
      `cn1Label=seqNum`,
      `cs1=${escapeCefExtensionValue(rowHash)}`,
      `cs1Label=rowHash`,
      `cs2=${escapeCefExtensionValue(prevHash)}`,
      `cs2Label=prevHash`,
      `msg=${escapeCefExtensionValue(details)}`
    ];
    return `CEF:0|VitrineRMM|ControlPlane|${APP_VERSION}|${headerAction}|${headerAction}|5|${extParts.join(' ')}`;
  }

  if (normalizedFmt === 'splunk_hec') {
    const parsedMs = parseUtcSqlTimestampMs(timestamp);
    const epochSec = Number.isFinite(parsedMs) ? Math.floor(parsedMs / 1000) : Math.floor(Date.now() / 1000);
    return JSON.stringify({
      time: epochSec,
      host: os.hostname() || 'vitrine-control-plane',
      source: 'vitrine-rmm',
      sourcetype: 'vitrine:rmm:audit',
      event: canonicalEvent
    });
  }

  return JSON.stringify(canonicalEvent);
}

async function drainSiemQueue(): Promise<void> {
  if (siemFlushRunning) return;
  siemFlushRunning = true;
  try {
    while (siemQueue.length > 0) {
      const item = siemQueue.shift()!;
      try {
        const headers = buildOutboundAuthHeaders(item.authHeader, item.contentType, item.format);
        await safeOutboundFetch(item.endpointUrl, {
          method: 'POST',
          headers,
          body: item.body,
          timeoutMs: 5000,
          maxBytes: 256 * 1024,
          allowSelfSigned: item.allowSelfSigned,
          safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
        });
      } catch {
        // Non-blocking WORM SIEM streaming must never crash control plane or block DB writes
      }
    }
  } finally {
    siemFlushRunning = false;
    if (siemQueue.length > 0 && !siemFlushScheduled) {
      scheduleSiemDrain();
    }
  }
}

function scheduleSiemDrain(): void {
  if (siemFlushScheduled) return;
  siemFlushScheduled = true;
  const timer = setTimeout(() => {
    siemFlushScheduled = false;
    void drainSiemQueue();
  }, 0);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
}

function readSettingsRowSafe(): Record<string, any> | null {
  try {
    const handle = getRawDatabaseHandle();
    if (!handle || !handle.open) return null;
    return (handle.prepare('SELECT * FROM settings WHERE id = 1').get() as Record<string, any> | undefined) || null;
  } catch {
    return null;
  }
}

export function enqueueSiemAuditEvent(row: any, cfgOverride?: Record<string, any> | null): void {
  try {
    const cfg = cfgOverride || readSettingsRowSafe();
    if (!cfg || Number(cfg.siem_enabled || 0) !== 1) return;
    const endpointUrl = String(cfg.siem_endpoint_url || '').trim();
    if (!endpointUrl) return;

    const format = String(cfg.siem_format || 'json')
      .trim()
      .toLowerCase();
    const authHeader = cfg.siem_auth_header_encrypted ? decryptVaultSecret(cfg.siem_auth_header_encrypted) : '';
    const allowSelfSigned = Boolean(cfg.siem_allow_self_signed);
    const body = formatAuditEventForSiem(row, format);
    const contentType = format === 'cef' ? 'text/plain; charset=utf-8' : 'application/json';

    while (siemQueue.length >= MAX_SIEM_QUEUE_SIZE) {
      siemQueue.shift();
    }
    siemQueue.push({
      endpointUrl,
      authHeader,
      format,
      allowSelfSigned,
      body,
      contentType
    });
    scheduleSiemDrain();
  } catch {
    // Never propagate errors from non-blocking SIEM enqueue
  }
}

export function computeAuditRowHash(
  params: {
    seqNum: number;
    prevHash: string;
    id: string;
    timestamp: string;
    username: string;
    deviceId: string | null;
    action: string;
    details: string;
  },
  version: 'v1' | 'v2' = 'v2'
): string {
  if (version === 'v1') {
    const legacyPayload = [
      String(params.seqNum),
      params.prevHash,
      params.id,
      params.timestamp,
      params.username,
      params.deviceId || '',
      params.action,
      params.details
    ].join('|');
    return crypto.createHmac('sha256', getAuditHmacKey()).update(legacyPayload, 'utf8').digest('hex');
  }
  // Canonical JSON framing prevents delimiter collision when details/username contain `|`.
  const canonicalPayload = JSON.stringify([
    params.seqNum,
    params.prevHash,
    params.id,
    params.timestamp,
    params.username,
    params.deviceId || '',
    params.action,
    params.details
  ]);
  return `v2:${crypto.createHmac('sha256', getAuditHmacKey()).update(canonicalPayload, 'utf8').digest('hex')}`;
}

function isSealedAuditHash(hash?: string | null): boolean {
  const h = String(hash || '');
  return h.startsWith('v2:') || /^[0-9a-f]{64}$/i.test(h);
}

export function sealAuditRowByRowId(rowid: number | bigint, options?: { skipSiem?: boolean }): void {
  const handle = getRawDatabaseHandle();
  if (!handle || !handle.open) return;

  const row = handle
    .prepare('SELECT rowid, id, username, device_id, action, details, timestamp, row_hash FROM audit_logs WHERE rowid = ?')
    .get(rowid) as any;
  if (!row || isSealedAuditHash(row.row_hash)) return;

  const prevRow = handle
    .prepare("SELECT COALESCE(seq_num, 0) as seq_num, row_hash FROM audit_logs WHERE row_hash IS NOT NULL AND row_hash != '' ORDER BY seq_num DESC, rowid DESC LIMIT 1")
    .get() as { seq_num: number; row_hash: string } | undefined;

  const seqNum = (prevRow?.seq_num || 0) + 1;
  const prevHash = prevRow?.row_hash || GENESIS_PREV_HASH;
  const ts = String(row.timestamp || new Date().toISOString());
  const username = String(row.username || '');
  const deviceId = row.device_id ? String(row.device_id) : null;
  const action = String(row.action || '');
  const details = String(row.details || '');

  const rowHash = computeAuditRowHash(
    {
      seqNum,
      prevHash,
      id: String(row.id),
      timestamp: ts,
      username,
      deviceId,
      action,
      details
    },
    'v2'
  );

  handle.prepare('UPDATE audit_logs SET seq_num = ?, prev_hash = ?, row_hash = ? WHERE rowid = ?').run(
    seqNum,
    prevHash,
    rowHash,
    rowid
  );

  if (!options?.skipSiem) {
    enqueueSiemAuditEvent({
      id: String(row.id),
      seqNum,
      prevHash,
      rowHash,
      timestamp: ts,
      username,
      deviceId,
      action,
      details
    });
  }
}

export function backfillAuditLogChain(): number {
  const unsealed = db
    .prepare("SELECT rowid FROM audit_logs WHERE row_hash IS NULL OR row_hash = '' OR seq_num IS NULL ORDER BY timestamp ASC, rowid ASC")
    .all() as Array<{ rowid: number }>;
  if (unsealed.length === 0) return 0;

  const tx = db.transaction(() => {
    for (const r of unsealed) {
      sealAuditRowByRowId(r.rowid, { skipSiem: true });
    }
  });
  tx.immediate();
  return unsealed.length;
}

export function verifyAuditLogChain(): {
  valid: boolean;
  totalChecked: number;
  genesisHash: string | null;
  headHash: string | null;
  brokenAtSeq: number | null;
  brokenId: string | null;
  reason?: string;
  verifiedAt: string;
} {
  const stmt = db.prepare(
    'SELECT rowid, id, username, device_id, action, details, timestamp, seq_num, prev_hash, row_hash FROM audit_logs ORDER BY COALESCE(seq_num, rowid) ASC, rowid ASC'
  );

  let expectedPrev = GENESIS_PREV_HASH;
  let expectedSeq = 1;
  let genesisHash: string | null = null;
  let headHash: string | null = null;
  let checked = 0;

  for (const r of stmt.iterate() as IterableIterator<any>) {
    checked++;
    const actualSeq = Number(r.seq_num || 0);
    if (!r.row_hash || !r.prev_hash || actualSeq !== expectedSeq || r.prev_hash !== expectedPrev) {
      return {
        valid: false,
        totalChecked: checked,
        genesisHash,
        headHash,
        brokenAtSeq: actualSeq || expectedSeq,
        brokenId: r.id,
        reason: `Chain sequence/prev_hash mismatch at row '${r.id}' (expected seq=${expectedSeq}, got=${actualSeq}).`,
        verifiedAt: new Date().toISOString()
      };
    }

    const rowHashStr = String(r.row_hash);
    const hashVersion: 'v1' | 'v2' = rowHashStr.startsWith('v2:') ? 'v2' : 'v1';
    const expectedHash = computeAuditRowHash(
      {
        seqNum: actualSeq,
        prevHash: String(r.prev_hash),
        id: String(r.id),
        timestamp: String(r.timestamp),
        username: String(r.username),
        deviceId: r.device_id ? String(r.device_id) : null,
        action: String(r.action),
        details: String(r.details)
      },
      hashVersion
    );

    const aBuf = Buffer.from(rowHashStr, 'utf8');
    const bBuf = Buffer.from(expectedHash, 'utf8');
    if (aBuf.length !== bBuf.length || !crypto.timingSafeEqual(aBuf, bBuf)) {
      return {
        valid: false,
        totalChecked: checked,
        genesisHash,
        headHash,
        brokenAtSeq: actualSeq,
        brokenId: r.id,
        reason: `Audit log verification failed at entry #${actualSeq}: record was altered after creation.`,
        verifiedAt: new Date().toISOString()
      };
    }

    if (!genesisHash) genesisHash = expectedHash;
    headHash = expectedHash;
    expectedPrev = expectedHash;
    expectedSeq++;
  }

  return {
    valid: true,
    totalChecked: checked,
    genesisHash,
    headHash,
    brokenAtSeq: null,
    brokenId: null,
    verifiedAt: new Date().toISOString()
  };
}

export async function testSiemDelivery(override?: {
  endpointUrl?: string;
  authHeader?: string;
  format?: string;
  allowSelfSigned?: boolean;
}): Promise<{ success: boolean; status?: number; error?: string }> {
  const settings = (readSettingsRowSafe() || {}) as Record<string, any>;
  const storedUrl = String(settings.siem_endpoint_url || '').trim();
  const endpointUrl = override?.endpointUrl !== undefined ? String(override.endpointUrl).trim() : storedUrl;
  if (!endpointUrl) {
    return { success: false, error: 'SIEM endpoint URL is not configured.' };
  }

  let sameOriginAsStored = false;
  if (storedUrl) {
    try {
      sameOriginAsStored = new URL(endpointUrl).origin === new URL(storedUrl).origin;
    } catch {
      sameOriginAsStored = false;
    }
  }

  const format = String(override?.format ?? settings.siem_format ?? 'json')
    .trim()
    .toLowerCase();
  const allowSelfSigned =
    override?.allowSelfSigned !== undefined ? Boolean(override.allowSelfSigned) : Boolean(settings.siem_allow_self_signed);
  const authHeader =
    override?.authHeader !== undefined
      ? String(override.authHeader)
      : sameOriginAsStored && settings.siem_auth_header_encrypted
      ? decryptVaultSecret(settings.siem_auth_header_encrypted)
      : '';

  const testRow = {
    id: `aud-siem-test-${crypto.randomUUID()}`,
    seqNum: 0,
    prevHash: GENESIS_PREV_HASH,
    rowHash: `v2:${crypto.createHash('sha256').update('siem-connectivity-probe').digest('hex')}`,
    timestamp: new Date().toISOString(),
    username: 'system:siem-test',
    deviceId: null,
    action: 'SIEM Connectivity Test',
    details: 'Synthetic WORM SIEM delivery probe from Vitrine RMM Control Plane.'
  };

  const body = formatAuditEventForSiem(testRow, format);
  const contentType = format === 'cef' ? 'text/plain; charset=utf-8' : 'application/json';
  const headers = buildOutboundAuthHeaders(authHeader, contentType, format);

  try {
    const res = await safeOutboundFetch(endpointUrl, {
      method: 'POST',
      headers,
      body,
      timeoutMs: 8000,
      maxBytes: 256 * 1024,
      allowSelfSigned,
      safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
    });
    if (!res.ok) {
      return {
        success: false,
        status: res.status,
        error: `SIEM endpoint returned HTTP ${res.status}: ${res.text().slice(0, 200)}`
      };
    }
    return { success: true, status: res.status };
  } catch (err: any) {
    return { success: false, error: err?.message || 'SIEM delivery failed' };
  }
}

export async function anchorAuditChainTip(
  actor: string,
  trigger: 'manual' | 'scheduled' = 'manual'
): Promise<{ success: boolean; anchor?: any; error?: string }> {
  const verification = verifyAuditLogChain();
  const anchoredAt = new Date().toISOString();

  if (!verification.valid) {
    try {
      db.prepare('UPDATE settings SET last_audit_anchor_at = ?, last_audit_anchor_status = ? WHERE id = 1').run(
        anchoredAt,
        'failed'
      );
    } catch {}
    return {
      success: false,
      error: verification.reason || 'Audit log chain verification failed; refusing to anchor tampered chain.'
    };
  }

  const settings = (readSettingsRowSafe() || {}) as Record<string, any>;
  const explicitAnchorUrl = String(settings.audit_anchor_url || '').trim();
  const fallbackSiemUrl = String(settings.siem_endpoint_url || '').trim();
  const targetUrl = explicitAnchorUrl || fallbackSiemUrl;

  if (!targetUrl) {
    return {
      success: false,
      error: 'External audit anchor endpoint URL is not configured.'
    };
  }

  const authHeader = explicitAnchorUrl
    ? settings.audit_anchor_auth_encrypted
      ? decryptVaultSecret(settings.audit_anchor_auth_encrypted)
      : ''
    : settings.siem_auth_header_encrypted
    ? decryptVaultSecret(settings.siem_auth_header_encrypted)
    : '';
  const allowSelfSigned = Boolean(settings.siem_allow_self_signed);

  const seqNum = verification.totalChecked;
  const headHash = verification.headHash || GENESIS_PREV_HASH;
  const genesisHash = verification.genesisHash || GENESIS_PREV_HASH;
  const proof = {
    chainVersion: 'v2',
    seqNum,
    headHash,
    totalRows: verification.totalChecked,
    genesisHash,
    anchoredAt,
    actor,
    trigger
  };

  const anchorId = `anch-${crypto.randomUUID()}`;
  const headers = buildOutboundAuthHeaders(authHeader, 'application/json', 'json');

  try {
    const res = await safeOutboundFetch(targetUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(proof),
      timeoutMs: 10_000,
      maxBytes: 1024 * 1024,
      allowSelfSigned,
      safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
    });

    if (!res.ok) {
      const errMsg = `Anchor endpoint returned HTTP ${res.status}: ${res.text().slice(0, 200)}`;
      const receiptJson = JSON.stringify({ httpStatus: res.status, proof });
      db.prepare(`
        INSERT INTO audit_chain_anchors (
          id, seq_num, head_hash, total_rows, destination, status, receipt_json, error_message, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, 'failed', ?, ?, ?, ?)
      `).run(anchorId, seqNum, headHash, verification.totalChecked, targetUrl, receiptJson, errMsg, actor, anchoredAt);
      db.prepare('UPDATE settings SET last_audit_anchor_at = ?, last_audit_anchor_status = ? WHERE id = 1').run(
        anchoredAt,
        'failed'
      );
      const anchor = db.prepare('SELECT * FROM audit_chain_anchors WHERE id = ?').get(anchorId);
      return { success: false, anchor, error: errMsg };
    }

    const receiptJson = JSON.stringify({
      httpStatus: res.status,
      proof,
      responseSnippet: res.text().slice(0, 1500)
    });
    db.prepare(`
      INSERT INTO audit_chain_anchors (
        id, seq_num, head_hash, total_rows, destination, status, receipt_json, error_message, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, 'anchored', ?, NULL, ?, ?)
    `).run(anchorId, seqNum, headHash, verification.totalChecked, targetUrl, receiptJson, actor, anchoredAt);
    db.prepare(`
      UPDATE settings
      SET last_audit_anchor_at = ?,
          last_audit_anchor_hash = ?,
          last_audit_anchor_seq = ?,
          last_audit_anchor_status = 'anchored'
      WHERE id = 1
    `).run(anchoredAt, headHash, seqNum);

    const anchor = db.prepare('SELECT * FROM audit_chain_anchors WHERE id = ?').get(anchorId);
    return { success: true, anchor };
  } catch (err: any) {
    const errMsg = err?.message || 'External audit anchor delivery failed';
    try {
      db.prepare(`
        INSERT INTO audit_chain_anchors (
          id, seq_num, head_hash, total_rows, destination, status, receipt_json, error_message, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, 'failed', ?, ?, ?, ?)
      `).run(
        anchorId,
        seqNum,
        headHash,
        verification.totalChecked,
        targetUrl,
        JSON.stringify({ proof }),
        errMsg,
        actor,
        anchoredAt
      );
      db.prepare('UPDATE settings SET last_audit_anchor_at = ?, last_audit_anchor_status = ? WHERE id = 1').run(
        anchoredAt,
        'failed'
      );
      const anchor = db.prepare('SELECT * FROM audit_chain_anchors WHERE id = ?').get(anchorId);
      return { success: false, anchor, error: errMsg };
    } catch {
      return { success: false, error: errMsg };
    }
  }
}

export function listAuditChainAnchors(limit = 50): any[] {
  const safeLimit = Math.max(1, Math.min(500, Math.floor(Number(limit) || 50)));
  try {
    return db
      .prepare('SELECT * FROM audit_chain_anchors ORDER BY created_at DESC, rowid DESC LIMIT ?')
      .all(safeLimit) as any[];
  } catch {
    return [];
  }
}

export function getSiemAnchorStatus(): {
  siemEnabled: boolean;
  siemFormat: string;
  siemEndpointUrl: string;
  siemAuthConfigured: boolean;
  siemAllowSelfSigned: boolean;
  auditAnchorEnabled: boolean;
  auditAnchorUrl: string;
  auditAnchorAuthConfigured: boolean;
  auditAnchorIntervalMin: number;
  lastAnchorAt: string | null;
  lastAnchorHash: string | null;
  lastAnchorSeq: number | null;
  lastAnchorStatus: string | null;
  recentAnchors: any[];
} {
  const s = (readSettingsRowSafe() || {}) as Record<string, any>;
  const siemAuthPlain = s.siem_auth_header_encrypted ? decryptVaultSecret(s.siem_auth_header_encrypted) : '';
  const anchorAuthPlain = s.audit_anchor_auth_encrypted ? decryptVaultSecret(s.audit_anchor_auth_encrypted) : '';
  return {
    siemEnabled: Number(s.siem_enabled || 0) === 1,
    siemFormat: String(s.siem_format || 'json'),
    siemEndpointUrl: String(s.siem_endpoint_url || ''),
    siemAuthConfigured: Boolean(siemAuthPlain),
    siemAllowSelfSigned: Number(s.siem_allow_self_signed || 0) === 1,
    auditAnchorEnabled: Number(s.audit_anchor_enabled || 0) === 1,
    auditAnchorUrl: String(s.audit_anchor_url || ''),
    auditAnchorAuthConfigured: Boolean(anchorAuthPlain),
    auditAnchorIntervalMin: Math.max(5, Math.min(10080, Number(s.audit_anchor_interval_min || 60))),
    lastAnchorAt: s.last_audit_anchor_at ? String(s.last_audit_anchor_at) : null,
    lastAnchorHash: s.last_audit_anchor_hash ? String(s.last_audit_anchor_hash) : null,
    lastAnchorSeq: s.last_audit_anchor_seq != null ? Number(s.last_audit_anchor_seq) : null,
    lastAnchorStatus: s.last_audit_anchor_status ? String(s.last_audit_anchor_status) : null,
    recentAnchors: listAuditChainAnchors(10)
  };
}

registerAuditRowSealer((rowid) => {
  try {
    sealAuditRowByRowId(rowid);
  } catch (err: any) {
    console.error('[audit] Failed to seal audit log row:', rowid, err?.message || err);
    throw err;
  }
});
