import crypto from 'crypto';
import { db, getRawDatabaseHandle, registerAuditRowSealer } from '../../db/index.js';
import { getVaultMasterKey } from '../vault/index.js';

const GENESIS_PREV_HASH = '0'.repeat(64);

let cachedHmacKey: { masterHex: string; key: Buffer } | null = null;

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

export function sealAuditRowByRowId(rowid: number | bigint): void {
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
  const rowHash = computeAuditRowHash(
    {
      seqNum,
      prevHash,
      id: String(row.id),
      timestamp: ts,
      username: String(row.username || ''),
      deviceId: row.device_id ? String(row.device_id) : null,
      action: String(row.action || ''),
      details: String(row.details || '')
    },
    'v2'
  );

  handle.prepare('UPDATE audit_logs SET seq_num = ?, prev_hash = ?, row_hash = ? WHERE rowid = ?').run(
    seqNum,
    prevHash,
    rowHash,
    rowid
  );
}

export function backfillAuditLogChain(): number {
  const unsealed = db
    .prepare("SELECT rowid FROM audit_logs WHERE row_hash IS NULL OR row_hash = '' OR seq_num IS NULL ORDER BY timestamp ASC, rowid ASC")
    .all() as Array<{ rowid: number }>;
  if (unsealed.length === 0) return 0;

  const tx = db.transaction(() => {
    for (const r of unsealed) {
      sealAuditRowByRowId(r.rowid);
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

registerAuditRowSealer((rowid) => {
  try {
    sealAuditRowByRowId(rowid);
  } catch (err: any) {
    console.error('[audit] Failed to seal audit log row:', rowid, err?.message || err);
    throw err;
  }
});
