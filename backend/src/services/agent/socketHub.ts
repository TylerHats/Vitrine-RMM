import crypto from 'crypto';
import { Readable } from 'stream';
import type { FastifyRequest } from 'fastify';
import { db, APP_VERSION } from '../../db/index.js';
import {
  decryptVaultSecret,
  computeAgentTokenHash,
  computeLegacyAgentTokenHash,
  constantTimeEquals
} from '../vault/index.js';
import {
  processAgentCheckin,
  processAgentTaskResult,
  hydrateTaskPayloadForDispatch
} from './checkinProcessor.js';
import { buildEffectiveTrayConfigForDevice } from '../policy/index.js';
import { mediaHub } from '../media/mediaHub.js';
import { recordDeviceAvailabilityTransition } from '../telemetry/index.js';
import { registerConsentPromptSender, recordAgentConsentResponse } from '../consent/index.js';
import { mergeHardwareDetailsJson } from '../telemetry/index.js';
import { decodeVft1Frame, encodeVft1Frame, parseVmfFrame } from '../native/index.js';

const MAX_INCOMING_MEDIA_FRAME_BYTES = 4 * 1024 * 1024;
const MAX_VFT_FRAME_BYTES = 2 * 1024 * 1024;
const VFT_MIN_CHUNK_BYTES = 128 * 1024;
const VFT_DEFAULT_CHUNK_BYTES = 256 * 1024;
const VFT_MAX_CHUNK_BYTES = 256 * 1024;
const VFT_FLAG_EOF = 0x01;
const WSS_CHECKIN_WINDOW_MS = 60_000;
const WSS_CHECKIN_MAX_PER_WINDOW = 12;
const WSS_CHAT_WINDOW_MS = 60_000;
const WSS_CHAT_MAX_PER_WINDOW = 30;
const WSS_TYPING_WINDOW_MS = 60_000;
const WSS_TYPING_MAX_PER_WINDOW = 300;
const WSS_AUTH_FAIL_WINDOW_MS = 60_000;
const WSS_AUTH_FAIL_MAX_PER_IP = 25;

export interface ChatAttachmentMeta {
  id?: string;
  name: string;
  mime: string;
  size: number;
  kind: 'image' | 'file' | 'screenshot' | string;
  url?: string;
}

export interface ChatTypingPreviewState {
  deviceId: string;
  sender: string;
  text: string;
  active: boolean;
  ts: number;
}

export interface NativeFileItem {
  name: string;
  path: string;
  size: number;
  isDirectory: boolean;
  modified: string;
  permissions: string;
}

export class VftTransferError extends Error {
  public readonly fallbackEligible: boolean;
  constructor(message: string, fallbackEligible = false) {
    super(message);
    this.name = 'VftTransferError';
    this.fallbackEligible = fallbackEligible;
  }
}

interface ConnectedAgentSession {
  socket: any;
  deviceId: string;
  tenantId: string;
  osType: string;
  variant: string;
  companionVersion: string;
  protocolVersion: number;
  capabilities: Set<string>;
  videoEncoders: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }>;
  videoDecoders: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }>;
  cpuCores: number;
  connectedAt: number;
  lastPongAt: number;
  cleaned: boolean;
  cleanup?: () => void;
}

export interface RpcExecResult {
  live: boolean;
  exitCode: number;
  output: string;
  /** The agent did not reply within the timeout (plus grace). */
  timedOut?: boolean;
  /** The agent disconnected (or the server stopped) after the command was sent. */
  interrupted?: boolean;
  /** Separate streams when the agent reported them (output is the combined text). */
  stdout?: string;
  stderr?: string;
}

const RPC_REPLY_GRACE_MS = 5000;

interface PendingRpcWaiter {
  deviceId: string;
  resolve: (res: RpcExecResult | null) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface PendingFsWaiter {
  deviceId: string;
  kind: 'fs_list' | 'fs_op';
  resolve: (res: any) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface ActiveUploadTransfer {
  transferId: string;
  deviceId: string;
  chunkSize: number;
  chunkCredits: number;
  byteCredits: number;
  hasByteCreditMode: boolean;
  opened: boolean;
  abortedOrErrored: Error | null;
  onAck?: (msg: any) => void;
  onAckReject?: (err: Error) => void;
  onCreditWake?: () => void;
  onComplete?: (msg: any) => void;
  onCompleteReject?: (err: Error) => void;
}

interface ActiveDownloadTransfer {
  transferId: string;
  deviceId: string;
  stream: Readable;
  expectedOffset: bigint;
  expectedSeq: number;
  receivedBytes: number;
  expectedSize: number | null;
  rangeLength?: number;
  expectedSha256?: string;
  hash: crypto.Hash;
  uncreditedChunks: number;
  uncreditedBytes: number;
  pausedByConsumer: boolean;
  finished: boolean;
  metaReceived: boolean;
  idleTimer: ReturnType<typeof setTimeout> | null;
  eofTimer: ReturnType<typeof setTimeout> | null;
  onMeta?: (meta: { size: number; totalSize: number; sha256?: string }) => void;
  onMetaReject?: (err: Error) => void;
}

interface ActivePtyWaiter {
  ptyId: string;
  deviceId: string;
  onData: (chunk: string) => void;
  onReady?: (protocol: string) => void;
  onExit?: (reason?: string) => void;
}

function parseSemverTuple(raw?: string | null): [number, number, number] | null {
  const cleaned = String(raw || '')
    .trim()
    .replace(/^v/i, '')
    .replace(/-.*$/, '');
  const m = cleaned.match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function isVersionAtLeast(raw: string | null | undefined, minMaj: number, minMin: number, minPatch: number): boolean {
  const t = parseSemverTuple(raw);
  if (!t) return false;
  if (t[0] !== minMaj) return t[0] > minMaj;
  if (t[1] !== minMin) return t[1] > minMin;
  return t[2] >= minPatch;
}

/**
 * Encodes a binary VFT1 file-transfer frame:
 * [4B "VFT1"][1B flags][1B tidLen][tidLen B transferId][4B seq uint32 BE][8B offset uint64 BE][raw payload]
 */
function encodeVftFrame(transferId: string, flags: number, seq: number, offset: bigint, payload: Buffer): Buffer {
  return encodeVft1Frame(transferId, flags, seq, offset, payload);
}

export class AgentSocketHub {
  private sessions = new Map<string, ConnectedAgentSession>();
  private pendingRpc = new Map<string, PendingRpcWaiter>();
  private pendingFs = new Map<string, PendingFsWaiter>();
  private activeUploads = new Map<string, ActiveUploadTransfer>();
  private activeDownloads = new Map<string, ActiveDownloadTransfer>();
  private activePtys = new Map<string, ActivePtyWaiter>();
  private wssCheckinRate = new Map<string, { windowStart: number; count: number }>();
  private wssChatRate = new Map<string, { windowStart: number; count: number }>();
  private wssTypingRate = new Map<string, { windowStart: number; count: number }>();
  private wssAuthFailRate = new Map<string, { windowStart: number; count: number }>();
  private telemetrySubscribers = new Map<string, Set<any>>();
  private latestTypingPreview = new Map<string, ChatTypingPreviewState>();
  private chatWindowStateByDevice = new Map<string, { open: boolean; updatedAt: number }>();
  private offlineGraceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private heartbeatTimer: ReturnType<typeof setInterval>;

  private isWindowRateLimited(
    rateMap: Map<string, { windowStart: number; count: number }>,
    deviceId: string,
    windowMs: number,
    maxPerWindow: number
  ): boolean {
    const now = Date.now();
    if (rateMap.size > 4096) {
      for (const [k, v] of rateMap.entries()) {
        if (now - v.windowStart > windowMs) {
          rateMap.delete(k);
        }
      }
    }
    const existing = rateMap.get(deviceId);
    if (!existing || now - existing.windowStart > windowMs) {
      rateMap.set(deviceId, { windowStart: now, count: 1 });
      return false;
    }
    existing.count += 1;
    return existing.count > maxPerWindow;
  }

  private isAuthFailureRateLimited(ip: string): boolean {
    const existing = this.wssAuthFailRate.get(ip);
    if (!existing) return false;
    if (Date.now() - existing.windowStart > WSS_AUTH_FAIL_WINDOW_MS) {
      this.wssAuthFailRate.delete(ip);
      return false;
    }
    return existing.count >= WSS_AUTH_FAIL_MAX_PER_IP;
  }

  constructor() {
    mediaHub.registerCommandSender((deviceId, payload) => this.sendMediaCommand(deviceId, payload));
    mediaHub.registerCapabilityChecker((deviceId, cap) => {
      const s = this.sessions.get(deviceId);
      return Boolean(s && s.capabilities.has(String(cap || '').toLowerCase()));
    });
    mediaHub.registerAgentMediaInfoProvider((deviceId) => {
      const s = this.sessions.get(deviceId);
      if (!s) return null;
      return {
        videoEncoders: s.videoEncoders,
        videoDecoders: s.videoDecoders,
        cpuCores: s.cpuCores
      };
    });
    registerConsentPromptSender((deviceId, payload) => this.sendConsentPrompt(deviceId, payload));
    this.heartbeatTimer = setInterval(() => {
      const now = Date.now();
      for (const session of Array.from(this.sessions.values())) {
        if (now - session.lastPongAt > 40_000 || session.socket.readyState !== 1) {
          this.cleanupSession(session, 'Heartbeat timeout', false);
          try {
            session.socket.terminate ? session.socket.terminate() : session.socket.close(4000, 'Heartbeat timeout');
          } catch {}
          continue;
        }
        try {
          if (typeof session.socket.ping === 'function') session.socket.ping();
        } catch {}
        this.sendJson(session.socket, { type: 'ping', ts: now });
      }
    }, 15_000);
    if (typeof this.heartbeatTimer.unref === 'function') this.heartbeatTimer.unref();
  }

  private cleanupSession(session: ConnectedAgentSession, reason: string, isReplacement: boolean): void {
    if (session.cleaned) return;
    session.cleaned = true;

    const devId = session.deviceId;
    if (this.sessions.get(devId) === session) {
      this.sessions.delete(devId);
    }

    for (const [ptyId, pw] of this.activePtys.entries()) {
      if (pw.deviceId === devId) {
        this.activePtys.delete(ptyId);
        try {
          pw.onExit?.(reason);
        } catch {}
      }
    }

    try {
      mediaHub.handleAgentDisconnect(devId);
    } catch {}

    if (!isReplacement) {
      try {
        db.prepare('UPDATE devices SET ws_connected = 0 WHERE id = ?').run(devId);
      } catch {}
      if (this.chatWindowStateByDevice.get(devId)?.open) {
        this.setChatWindowOpen(devId, false);
      }
      this.scheduleOfflineVerification(devId);
    }

    for (const [reqId, w] of this.pendingRpc.entries()) {
      if (w.deviceId === devId) {
        clearTimeout(w.timer);
        this.pendingRpc.delete(reqId);
        // The command was already delivered, so callers must not retry or
        // re-queue it (that would run it twice). Report an unknown outcome.
        w.resolve({
          live: true,
          exitCode: -1,
          interrupted: true,
          output: 'The agent disconnected before returning a result. The command may or may not have run on the device.'
        });
      }
    }

    for (const [reqId, fw] of this.pendingFs.entries()) {
      if (fw.deviceId === devId) {
        clearTimeout(fw.timer);
        this.pendingFs.delete(reqId);
        fw.resolve({ supported: false, ok: false, entries: null, error: reason });
      }
    }

    for (const [tid, up] of this.activeUploads.entries()) {
      if (up.deviceId === devId) {
        this.activeUploads.delete(tid);
        const err = new VftTransferError(reason, !up.opened);
        up.abortedOrErrored = err;
        up.onAckReject?.(err);
        up.onCompleteReject?.(err);
        up.onCreditWake?.();
      }
    }

    for (const [tid, dl] of this.activeDownloads.entries()) {
      if (dl.deviceId === devId) {
        this.activeDownloads.delete(tid);
        if (dl.idleTimer) clearTimeout(dl.idleTimer);
        if (dl.eofTimer) {
          clearTimeout(dl.eofTimer);
          dl.eofTimer = null;
        }
        const err = new VftTransferError(reason, !dl.metaReceived);
        dl.onMetaReject?.(err);
        if (!dl.finished) {
          dl.finished = true;
          dl.stream.destroy(err);
        }
      }
    }
  }

  public sendMediaCommand(deviceId: string, payload: Record<string, any>): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;
    return this.sendJson(sess.socket, payload);
  }

  public sendConsentPrompt(deviceId: string, payload: Record<string, any>): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;
    return this.sendJson(sess.socket, payload);
  }

  public isConnected(deviceId: string): boolean {
    const sess = this.sessions.get(deviceId);
    return Boolean(sess && sess.socket && sess.socket.readyState === 1);
  }

  public getAgentMediaInfo(deviceId: string): {
    online: boolean;
    videoEncoders: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }>;
    videoDecoders: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }>;
    cpuCores: number;
  } | null {
    const sess = this.sessions.get(deviceId);
    if (!sess || !sess.socket || sess.socket.readyState !== 1) return null;
    return {
      online: true,
      videoEncoders: sess.videoEncoders,
      videoDecoders: sess.videoDecoders,
      cpuCores: sess.cpuCores
    };
  }

  public isNativeVftCapable(deviceId: string): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || !sess.socket || sess.socket.readyState !== 1) return false;
    const variantLower = sess.variant.toLowerCase();
    if (variantLower.includes('python')) return false;
    if (sess.capabilities.has('vft1') || sess.protocolVersion >= 3) return true;
    return isVersionAtLeast(sess.companionVersion, 3, 2, 0);
  }

  private resolveClientIp(req: FastifyRequest): string {
    if (process.env.VITRINE_TRUST_PROXY === 'true') {
      const xff = req.headers['x-forwarded-for'];
      if (typeof xff === 'string' && xff.trim()) {
        return xff.split(',')[0].trim();
      }
      const xRealIp = req.headers['x-real-ip'];
      if (typeof xRealIp === 'string' && xRealIp.trim()) {
        return xRealIp.trim();
      }
    }
    return req.ip || '127.0.0.1';
  }

  public disconnectDevice(deviceId: string, code = 4010, reason = 'Device disconnected'): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess) return false;
    this.cleanupSession(sess, reason, false);
    try {
      if (sess.socket && sess.socket.readyState <= 1) {
        sess.socket.close(code, reason);
      }
    } catch {}
    return true;
  }

  private authenticateToken(
    token: string,
    deviceIdHint?: string
  ):
    | { kind: 'device'; device: any }
    | { kind: 'tombstone'; lapsAccountName?: string; lapsAction?: string }
    | null {
    if (!token) return null;

    const AUTH_DEV_COLS =
      'id, tenant_id, agent_auth_token, agent_token_hash, agent_binary_variant, companion_version, agent_protocol_version, quarantined, lifecycle_state, status, os_type, hostname, device_role, site_id';

    if (deviceIdHint) {
      const candidate = db
        .prepare(`SELECT ${AUTH_DEV_COLS} FROM devices WHERE id = ? AND COALESCE(lifecycle_state, 'active') != 'archived'`)
        .get(deviceIdHint) as any;
      if (candidate?.agent_auth_token) {
        const plain = decryptVaultSecret(candidate.agent_auth_token);
        if (plain && constantTimeEquals(plain, token)) {
          if (!candidate.agent_token_hash) {
            try {
              db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(computeAgentTokenHash(token), candidate.id);
            } catch {}
          }
          return { kind: 'device', device: candidate };
        }
      }
    }

    const tokenHmac = computeAgentTokenHash(token);
    const legacyTokenHmac = computeLegacyAgentTokenHash(token);
    if (tokenHmac) {
      const indexed = db
        .prepare(
          `SELECT ${AUTH_DEV_COLS} FROM devices WHERE (agent_token_hash = ? OR agent_token_hash = ?) AND COALESCE(lifecycle_state, 'active') != 'archived' LIMIT 1`
        )
        .get(tokenHmac, legacyTokenHmac || tokenHmac) as any;
      if (indexed?.agent_auth_token) {
        const plain = decryptVaultSecret(indexed.agent_auth_token);
        if (plain && constantTimeEquals(plain, token)) {
          if (indexed.agent_token_hash !== tokenHmac) {
            try {
              db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokenHmac, indexed.id);
            } catch {}
          }
          return { kind: 'device', device: indexed };
        }
      }
    }

    // Legacy fallback ONLY for rows missing agent_token_hash backfill (lazily populates hash on hit)
    const legacyCandidates = db
      .prepare(
        `SELECT ${AUTH_DEV_COLS} FROM devices WHERE agent_auth_token IS NOT NULL AND agent_token_hash IS NULL AND COALESCE(lifecycle_state, 'active') != 'archived'`
      )
      .all() as any[];
    for (const dev of legacyCandidates) {
      const plain = decryptVaultSecret(dev.agent_auth_token);
      if (plain && constantTimeEquals(plain, token)) {
        try {
          if (tokenHmac) db.prepare('UPDATE devices SET agent_token_hash = ? WHERE id = ?').run(tokenHmac, dev.id);
        } catch {}
        return { kind: 'device', device: dev };
      }
    }

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    try {
      const tomb = db
        .prepare(
          'SELECT laps_account_name, laps_action, agent_token_hash FROM deleted_tenant_device_tombstones WHERE agent_token_hash = ? OR agent_token_hash = ? LIMIT 1'
        )
        .get(tokenHash, tokenHmac || tokenHash) as
        | { laps_account_name?: string; laps_action?: string; agent_token_hash?: string }
        | undefined;
      if (
        tomb?.agent_token_hash &&
        (constantTimeEquals(tokenHash, String(tomb.agent_token_hash)) ||
          (tokenHmac ? constantTimeEquals(tokenHmac, String(tomb.agent_token_hash)) : false))
      ) {
        return {
          kind: 'tombstone',
          lapsAccountName: tomb.laps_account_name,
          lapsAction: tomb.laps_action
        };
      }
    } catch {}

    return null;
  }

  private sendJson(socket: any, payload: any): boolean {
    if (!socket || socket.readyState !== 1) return false;
    try {
      socket.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }

  private flushPendingForDevice(deviceId: string): void {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return;

    try {
      const pendingTasks = db
        .prepare("SELECT * FROM agent_tasks WHERE device_id = ? AND status = 'queued' ORDER BY created_at ASC LIMIT 20")
        .all(deviceId) as any[];
      for (const task of pendingTasks) {
        this.dispatchTaskIfConnected(deviceId, task);
      }

      const unreadChats = db
        .prepare(
          `SELECT id, sender, message, created_at,
                  attachment_name, attachment_mime, attachment_size, attachment_kind
           FROM chat_messages
           WHERE device_id = ? AND sender_role = 'technician' AND read_status = 0
           ORDER BY created_at ASC LIMIT 10`
        )
        .all(deviceId) as any[];
      if (unreadChats.length > 0) {
        const sentIds: string[] = [];
        for (const ch of unreadChats) {
          const attachment: ChatAttachmentMeta | undefined = ch.attachment_name
            ? {
                id: ch.id,
                name: String(ch.attachment_name),
                mime: String(ch.attachment_mime || 'application/octet-stream'),
                size: Number(ch.attachment_size || 0),
                kind: (ch.attachment_kind || 'file') as ChatAttachmentMeta['kind'],
                url: `/api/devices/${encodeURIComponent(deviceId)}/chat/attachments/${encodeURIComponent(ch.id)}`
              }
            : undefined;
          const ok = this.sendJson(sess.socket, {
            type: 'chat',
            id: ch.id,
            sender: ch.sender || 'IT Support',
            message: ch.message || '',
            createdAt: ch.created_at || new Date().toISOString(),
            ...(attachment ? { attachment } : {})
          });
          if (ok && ch.id) {
            sentIds.push(ch.id);
          }
        }
        if (sentIds.length > 0) {
          const placeholders = sentIds.map(() => '?').join(', ');
          db.prepare(`UPDATE chat_messages SET read_status = 1 WHERE id IN (${placeholders})`).run(...sentIds);
        }
      }
    } catch {}
  }

  private handleInboundVftFrame(
    deviceId: string,
    transferId: string,
    flags: number,
    seq: number,
    offset: bigint,
    payload: Buffer
  ): void {
    const dl = this.activeDownloads.get(transferId);
    if (!dl || dl.deviceId !== deviceId || dl.finished) return;

    if (payload.length > MAX_VFT_FRAME_BYTES) {
      this.failDownloadTransfer(transferId, new VftTransferError('VFT1 frame exceeds maximum size', false));
      return;
    }
    if (offset !== dl.expectedOffset || seq !== dl.expectedSeq) {
      this.failDownloadTransfer(
        transferId,
        new VftTransferError(
          `Out-of-order VFT1 frame (expected seq=${dl.expectedSeq} offset=${dl.expectedOffset}, got seq=${seq} offset=${offset})`,
          false
        )
      );
      return;
    }

    this.refreshDownloadIdleTimer(dl);
    dl.expectedSeq += 1;

    if (payload.length > 0) {
      const nextReceived = dl.receivedBytes + payload.length;
      if (dl.rangeLength !== undefined && dl.rangeLength >= 0 && nextReceived > dl.rangeLength) {
        this.failDownloadTransfer(transferId, new VftTransferError('VFT1 download exceeded requested range length', false));
        return;
      }
      if (dl.expectedSize !== null && dl.expectedSize >= 0 && dl.rangeLength === undefined && nextReceived > dl.expectedSize) {
        this.failDownloadTransfer(transferId, new VftTransferError('VFT1 download exceeded declared file size', false));
        return;
      }
      if (dl.stream.readableLength + payload.length > 8 * 1024 * 1024) {
        this.failDownloadTransfer(transferId, new VftTransferError('VFT1 agent ignored flow-control credits (buffer overflow)', false));
        return;
      }
      dl.hash.update(payload);
      dl.expectedOffset += BigInt(payload.length);
      dl.receivedBytes = nextReceived;
      dl.uncreditedChunks += 1;
      dl.uncreditedBytes += payload.length;
      const wantMore = dl.stream.push(payload);
      if (wantMore) {
        if (dl.uncreditedBytes >= VFT_DEFAULT_CHUNK_BYTES || dl.uncreditedChunks >= 2) {
          this.sendDownloadCreditReplenish(dl);
        }
      } else {
        dl.pausedByConsumer = true;
      }
    }

    if ((flags & VFT_FLAG_EOF) !== 0) {
      if (dl.expectedSha256) {
        this.completeDownloadTransfer(transferId);
      } else {
        // Agents compute streaming SHA-256 and deliver it in the trailing `ft_complete` JSON
        // immediately after VFT_FLAG_EOF; wait briefly so checksum verification actually runs.
        if (dl.eofTimer) clearTimeout(dl.eofTimer);
        dl.eofTimer = setTimeout(() => {
          dl.eofTimer = null;
          if (!dl.finished) {
            this.completeDownloadTransfer(transferId);
          }
        }, 5000);
        if (typeof dl.eofTimer.unref === 'function') dl.eofTimer.unref();
      }
    }
  }

  private sendDownloadCreditReplenish(dl: ActiveDownloadTransfer): void {
    if (dl.finished || (dl.uncreditedChunks === 0 && dl.uncreditedBytes === 0)) return;
    const sess = this.sessions.get(dl.deviceId);
    if (!sess || sess.socket.readyState !== 1) return;
    const chunks = dl.uncreditedChunks;
    const bytes = dl.uncreditedBytes;
    dl.uncreditedChunks = 0;
    dl.uncreditedBytes = 0;
    dl.pausedByConsumer = false;
    this.sendJson(sess.socket, {
      type: 'ft_credit',
      transferId: dl.transferId,
      credits: Math.max(1, chunks),
      creditBytes: bytes
    });
  }

  private refreshDownloadIdleTimer(dl: ActiveDownloadTransfer): void {
    if (dl.idleTimer) clearTimeout(dl.idleTimer);
    dl.idleTimer = setTimeout(() => {
      if (!dl.finished) {
        this.failDownloadTransfer(dl.transferId, new VftTransferError('VFT1 download stream timed out', !dl.metaReceived));
      }
    }, 45_000);
    if (typeof dl.idleTimer.unref === 'function') dl.idleTimer.unref();
  }

  private failDownloadTransfer(transferId: string, err: Error): void {
    const dl = this.activeDownloads.get(transferId);
    if (!dl) return;
    this.activeDownloads.delete(transferId);
    if (dl.idleTimer) {
      clearTimeout(dl.idleTimer);
      dl.idleTimer = null;
    }
    if (dl.eofTimer) {
      clearTimeout(dl.eofTimer);
      dl.eofTimer = null;
    }
    dl.onMetaReject?.(err);
    if (!dl.finished) {
      dl.finished = true;
      // Before ft_meta arrives the stream has not been handed to any consumer yet, so
      // nothing is listening for 'error'. Destroying it with an error would raise an
      // unhandled 'error' event and crash the whole server process (e.g. downloading a
      // folder or a missing file). The caller already receives the error through the
      // rejected metadata promise, so close the stream quietly in that case.
      if (dl.metaReceived) dl.stream.destroy(err);
      else dl.stream.destroy();
    }
  }

  private completeDownloadTransfer(transferId: string, msgSha256?: string): void {
    const dl = this.activeDownloads.get(transferId);
    if (!dl || dl.finished) return;
    this.activeDownloads.delete(transferId);
    if (dl.idleTimer) {
      clearTimeout(dl.idleTimer);
      dl.idleTimer = null;
    }
    if (dl.eofTimer) {
      clearTimeout(dl.eofTimer);
      dl.eofTimer = null;
    }

    const computedSha = dl.hash.digest('hex');
    const targetSha = (msgSha256 || dl.expectedSha256 || '').toLowerCase();
    if (targetSha && computedSha !== targetSha) {
      dl.finished = true;
      dl.stream.destroy(new VftTransferError(`VFT1 download SHA-256 mismatch (expected ${targetSha}, got ${computedSha})`, false));
      return;
    }

    if (dl.expectedSize !== null && dl.receivedBytes !== dl.expectedSize) {
      dl.finished = true;
      dl.stream.destroy(
        new VftTransferError(`VFT1 download truncated (${dl.receivedBytes} of ${dl.expectedSize} bytes received)`, false)
      );
      return;
    }

    dl.finished = true;
    dl.stream.push(null);
  }

  private handleFtJsonMessage(devId: string, msgType: string, msg: any): void {
    const transferId = String(msg.transferId || msg.tid || '').trim();
    if (!transferId) return;

    if (msgType === 'ft_ack') {
      const up = this.activeUploads.get(transferId);
      if (!up || up.deviceId !== devId) return;
      if (msg.ok === false || msg.error) {
        const errMsg = String(msg.error || 'Agent rejected file write');
        const fallback = /unsupported|unknown|not supported/i.test(errMsg);
        const err = new VftTransferError(errMsg, fallback);
        up.abortedOrErrored = err;
        up.onAckReject?.(err);
        return;
      }
      if (typeof msg.chunkSize === 'number' && Number.isFinite(msg.chunkSize)) {
        up.chunkSize = Math.max(VFT_MIN_CHUNK_BYTES, Math.min(VFT_MAX_CHUNK_BYTES, Math.floor(msg.chunkSize)));
      }
      if (typeof msg.creditBytes === 'number' && Number.isFinite(msg.creditBytes)) {
        up.hasByteCreditMode = true;
        up.byteCredits += Math.max(0, Math.floor(msg.creditBytes));
      } else if (typeof msg.credits === 'number' && Number.isFinite(msg.credits)) {
        up.chunkCredits += Math.max(0, Math.floor(msg.credits));
      } else if (typeof msg.creditChunks === 'number' && Number.isFinite(msg.creditChunks)) {
        up.chunkCredits += Math.max(0, Math.floor(msg.creditChunks));
      } else {
        up.chunkCredits = 4;
      }
      up.opened = true;
      up.onAck?.(msg);
      return;
    }

    if (msgType === 'ft_credit') {
      const up = this.activeUploads.get(transferId);
      if (!up || up.deviceId !== devId) return;
      if (typeof msg.creditBytes === 'number' && Number.isFinite(msg.creditBytes) && msg.creditBytes > 0) {
        up.hasByteCreditMode = true;
        up.byteCredits += Math.floor(msg.creditBytes);
      }
      const addChunks = Number(msg.credits ?? msg.creditChunks ?? msg.grant ?? 0);
      if (Number.isFinite(addChunks) && addChunks > 0) {
        up.chunkCredits += Math.floor(addChunks);
      }
      up.onCreditWake?.();
      return;
    }

    if (msgType === 'ft_meta') {
      const dl = this.activeDownloads.get(transferId);
      if (!dl || dl.deviceId !== devId) return;
      if (msg.ok === false || msg.error) {
        const errMsg = String(msg.error || 'Remote file unreadable');
        const fallback = /unsupported|unknown|not supported/i.test(errMsg);
        this.failDownloadTransfer(transferId, new VftTransferError(errMsg, fallback));
        return;
      }
      dl.metaReceived = true;
      dl.expectedSize = Number.isFinite(Number(msg.size)) ? Number(msg.size) : null;
      const totalSize = Number.isFinite(Number(msg.totalSize)) ? Number(msg.totalSize) : (dl.expectedSize ?? 0);
      dl.expectedSha256 = typeof msg.sha256 === 'string' && msg.sha256 ? msg.sha256.trim().toLowerCase() : undefined;
      this.refreshDownloadIdleTimer(dl);
      dl.onMeta?.({
        size: dl.expectedSize ?? 0,
        totalSize,
        sha256: dl.expectedSha256
      });
      return;
    }

    if (msgType === 'ft_complete') {
      const up = this.activeUploads.get(transferId);
      if (up && up.deviceId === devId) {
        up.onComplete?.(msg);
        return;
      }
      const dl = this.activeDownloads.get(transferId);
      if (dl && dl.deviceId === devId) {
        const msgSha = typeof msg.sha256 === 'string' && msg.sha256 ? msg.sha256.trim().toLowerCase() : undefined;
        this.completeDownloadTransfer(transferId, msgSha);
      }
      return;
    }

    if (msgType === 'ft_error') {
      const errMsg = String(msg.error || msg.message || 'File transfer error on agent');
      const isUnsupported = /unsupported|unknown|not supported/i.test(errMsg);
      const up = this.activeUploads.get(transferId);
      if (up && up.deviceId === devId) {
        const err = new VftTransferError(errMsg, !up.opened && isUnsupported);
        up.abortedOrErrored = err;
        up.onAckReject?.(err);
        up.onCompleteReject?.(err);
        up.onCreditWake?.();
        return;
      }
      const dl = this.activeDownloads.get(transferId);
      if (dl && dl.deviceId === devId) {
        this.failDownloadTransfer(transferId, new VftTransferError(errMsg, !dl.metaReceived && isUnsupported));
      }
    }
  }

  public handleConnection(socket: any, req: FastifyRequest): void {
    const query = (req.query || {}) as Record<string, string>;
    const token = String(req.headers['x-vitrine-agent-token'] || '').trim();
    const deviceIdHint = String(req.headers['x-vitrine-device-id'] || query.deviceId || '').trim();
    const failIp = this.resolveClientIp(req);

    if (this.isAuthFailureRateLimited(failIp)) {
      try {
        socket.close(1008, 'Too many authentication failures');
      } catch {}
      return;
    }

    const auth = this.authenticateToken(token, deviceIdHint || undefined);
    if (!auth) {
      this.isWindowRateLimited(this.wssAuthFailRate, failIp, WSS_AUTH_FAIL_WINDOW_MS, WSS_AUTH_FAIL_MAX_PER_IP);
      this.sendJson(socket, { type: 'error', code: 'UNAUTHORIZED', message: 'Invalid or revoked agent token' });
      try {
        socket.close(1008, 'Unauthorized');
      } catch {}
      return;
    }

    if (auth.kind === 'tombstone') {
      this.sendJson(socket, {
        type: 'task',
        task: {
          id: `tomb-${crypto.randomUUID().slice(0, 8)}`,
          type: 'self_uninstall',
          task_type: 'self_uninstall',
          payload: {
            reason: 'Tenant or endpoint archived in Vitrine RMM',
            lapsAccountName: auth.lapsAccountName || '',
            lapsAction: auth.lapsAction || 'keep_account'
          }
        }
      });
      const tombTimer = setTimeout(() => {
        try {
          socket.close(4010, 'Decommissioned');
        } catch {}
      }, 1500);
      if (typeof tombTimer.unref === 'function') tombTimer.unref();
      return;
    }

    const dev = auth.device;
    const prev = this.sessions.get(dev.id);
    if (prev) {
      this.cleanupSession(prev, 'Replaced by newer agent session', true);
      try {
        prev.socket.close(4001, 'Replaced by newer agent session');
      } catch {}
    }

    const clientIp = this.resolveClientIp(req);
    const variant = String(query.variant || dev.agent_binary_variant || '').trim();

    const session: ConnectedAgentSession = {
      socket,
      deviceId: dev.id,
      tenantId: dev.tenant_id,
      osType: String(dev.os_type || 'windows').toLowerCase(),
      variant,
      companionVersion: String(dev.companion_version || '').trim(),
      protocolVersion: Number(dev.agent_protocol_version || 2),
      capabilities: new Set<string>(),
      videoEncoders: [],
      videoDecoders: [],
      cpuCores: Number((dev as any).cpu_cores || 0),
      connectedAt: Date.now(),
      lastPongAt: Date.now(),
      cleaned: false
    };

    const cleanup = () => this.cleanupSession(session, 'Agent WebSocket disconnected', false);
    session.cleanup = cleanup;
    this.sessions.set(dev.id, session);
    const pendingOffline = this.offlineGraceTimers.get(dev.id);
    if (pendingOffline) {
      clearTimeout(pendingOffline);
      this.offlineGraceTimers.delete(dev.id);
    }

    try {
      db.prepare(
        `UPDATE devices
         SET ws_connected = 1,
             agent_transport = 'wss',
             agent_binary_variant = COALESCE(NULLIF(?, ''), agent_binary_variant),
             status = CASE WHEN quarantined = 1 THEN 'isolated' ELSE 'online' END,
             last_seen = CURRENT_TIMESTAMP
         WHERE id = ?`
      ).run(variant, dev.id);
      recordDeviceAvailabilityTransition(dev.id, 'online');
    } catch {}

    if (typeof socket.on === 'function') {
      socket.on('pong', () => {
        session.lastPongAt = Date.now();
      });

      socket.on('message', (raw: Buffer | string, isBinary?: boolean) => {
        session.lastPongAt = Date.now();
        const buf = Buffer.isBuffer(raw) ? raw : null;
        if (
          (isBinary || buf) &&
          buf &&
          buf.length >= 10 &&
          buf[0] === 0x56 &&
          buf[1] === 0x4d &&
          buf[2] === 0x46 &&
          (buf[3] === 0x31 || buf[3] === 0x32)
        ) {
          const parsed = parseVmfFrame(buf);
          if (parsed) {
            const msess = mediaHub.getSession(parsed.sessionId);
            if (msess && msess.deviceId === dev.id && parsed.payload.length > 0 && parsed.payload.length <= MAX_INCOMING_MEDIA_FRAME_BYTES) {
              if (parsed.version === 1) {
                mediaHub.handleAgentFrame(parsed.sessionId, parsed.width, parsed.height, parsed.payload);
              } else if (parsed.version === 2 && parsed.codec) {
                mediaHub.handleAgentVideoFrame(
                  parsed.sessionId,
                  parsed.codec,
                  parsed.width,
                  parsed.height,
                  Boolean(parsed.isKeyframe),
                  Boolean(parsed.isHw),
                  parsed.timestampMs ?? 0,
                  parsed.payload
                );
              }
            }
          }
          return;
        }
        if (
          (isBinary || buf) &&
          buf &&
          buf.length >= 18 &&
          buf[0] === 0x56 &&
          buf[1] === 0x46 &&
          buf[2] === 0x54 &&
          buf[3] === 0x31
        ) {
          const decoded = decodeVft1Frame(buf);
          if (decoded) {
            this.handleInboundVftFrame(
              dev.id,
              decoded.transferId,
              decoded.flags,
              decoded.seq,
              decoded.offset,
              decoded.payload
            );
          }
          return;
        }
        let msg: any;
        try {
          msg = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8'));
        } catch {
          return;
        }
        if (!msg || typeof msg !== 'object') return;
        const msgType = String(msg.type || '');

        if (msgType === 'media_frame') {
          const sessionId = String(msg.sessionId || '').trim();
          const jpegB64 = String(msg.jpegB64 || '');
          const msess = sessionId ? mediaHub.getSession(sessionId) : null;
          if (
            msess &&
            msess.deviceId === dev.id &&
            jpegB64 &&
            jpegB64.length <= Math.ceil((MAX_INCOMING_MEDIA_FRAME_BYTES * 4) / 3) + 4
          ) {
            try {
              const jpegBuf = Buffer.from(jpegB64, 'base64');
              if (jpegBuf.length > 0 && jpegBuf.length <= MAX_INCOMING_MEDIA_FRAME_BYTES) {
                mediaHub.handleAgentFrame(
                  sessionId,
                  Number(msg.width || 1280),
                  Number(msg.height || 720),
                  jpegBuf
                );
              }
            } catch {}
          }
          return;
        }

        if (msgType === 'media_status') {
          const sessionId = String(msg.sessionId || '').trim();
          const msess = sessionId ? mediaHub.getSession(sessionId) : null;
          if (msess && msess.deviceId === dev.id) {
            mediaHub.handleAgentStatus(sessionId, msg);
          }
          return;
        }

        if (msgType === 'media_clipboard') {
          const sessionId = String(msg.sessionId || '').trim();
          const msess = sessionId ? mediaHub.getSession(sessionId) : null;
          if (msess && msess.deviceId === dev.id) {
            mediaHub.handleAgentClipboard(sessionId, msg);
          }
          return;
        }

        if (
          msgType === 'ft_ack' ||
          msgType === 'ft_credit' ||
          msgType === 'ft_meta' ||
          msgType === 'ft_complete' ||
          msgType === 'ft_error'
        ) {
          this.handleFtJsonMessage(dev.id, msgType, msg);
          return;
        }

        if (msgType === 'fs_list_res') {
          const reqId = String(msg.reqId || msg.requestId || '').trim();
          const fw = this.pendingFs.get(reqId);
          if (fw && fw.deviceId === dev.id && fw.kind === 'fs_list') {
            clearTimeout(fw.timer);
            this.pendingFs.delete(reqId);
            const errStr = msg.error ? String(msg.error) : undefined;
            const unsupported = Boolean(errStr && /unsupported|unknown|not supported/i.test(errStr));
            fw.resolve({
              supported: !unsupported,
              entries: msg.ok !== false && !errStr && Array.isArray(msg.entries) ? msg.entries : null,
              error: errStr
            });
          }
          return;
        }

        if (msgType === 'fs_op_res') {
          const reqId = String(msg.reqId || msg.requestId || '').trim();
          const fw = this.pendingFs.get(reqId);
          if (fw && fw.deviceId === dev.id && fw.kind === 'fs_op') {
            clearTimeout(fw.timer);
            this.pendingFs.delete(reqId);
            const errStr = msg.error ? String(msg.error) : undefined;
            const unsupported = Boolean(errStr && /unsupported|unknown|not supported/i.test(errStr));
            fw.resolve({
              supported: !unsupported,
              ok: Boolean(msg.ok) && !errStr,
              stat: msg.stat,
              error: errStr
            });
          }
          return;
        }

        if (msgType === 'consent_response') {
          const reqId = String(msg.requestId || '').trim();
          const decision = String(msg.decision || 'deny').trim();
          const respondedBy = typeof msg.respondedBy === 'string' ? msg.respondedBy : undefined;
          if (reqId) {
            recordAgentConsentResponse(dev.id, reqId, decision, respondedBy);
          }
          return;
        }

        if (msgType === 'pong') {
          session.lastPongAt = Date.now();
          return;
        }

        if (msgType === 'ping') {
          this.sendJson(socket, { type: 'pong', ts: msg.ts || Date.now() });
          return;
        }

        if (msgType === 'hello') {
          const nextVariant = String(msg.variant || msg.agentVariant || '').trim();
          const protoNum = Number(msg.protocolVersion);
          const nextProto = Number.isInteger(protoNum) && protoNum >= 1 ? Math.min(99, protoNum) : null;
          const nextTrayVer =
            typeof msg.trayVersion === 'string' && msg.trayVersion.trim()
              ? msg.trayVersion.trim().slice(0, 32)
              : null;
          const nextCompVer =
            typeof msg.version === 'string' && msg.version.trim()
              ? msg.version.trim().slice(0, 32)
              : null;
          if (nextVariant) {
            session.variant = nextVariant;
          }
          if (nextCompVer) {
            session.companionVersion = nextCompVer;
          }
          if (nextProto !== null) {
            session.protocolVersion = nextProto;
          }
          if (typeof msg.osType === 'string' && msg.osType.trim()) {
            session.osType = msg.osType.trim().toLowerCase();
          }
          if (Array.isArray(msg.capabilities)) {
            for (const c of msg.capabilities.slice(0, 64)) {
              if (typeof c === 'string') {
                const cleanCap = c.trim().toLowerCase().slice(0, 64);
                if (cleanCap && session.capabilities.size < 64) {
                  session.capabilities.add(cleanCap);
                }
              }
            }
          }
          if (Number.isFinite(Number(msg.cpuCores)) && Number(msg.cpuCores) > 0) {
            session.cpuCores = Math.min(512, Math.floor(Number(msg.cpuCores)));
          }
          if (Array.isArray(msg.videoEncoders)) {
            const parsedEncoders: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }> = [];
            for (const entry of msg.videoEncoders.slice(0, 24)) {
              if (!entry || typeof entry !== 'object') continue;
              const c = String((entry as any).codec || '').trim().toLowerCase();
              if (c !== 'h264' && c !== 'vp9' && c !== 'av1') continue;
              const hw = Boolean((entry as any).hw);
              const backend = typeof (entry as any).backend === 'string' ? (entry as any).backend.trim().slice(0, 24) : undefined;
              parsedEncoders.push({ codec: c, hw, ...(backend ? { backend } : {}) });
            }
            if (parsedEncoders.length > 0) {
              session.videoEncoders = parsedEncoders;
            }
          } else if (session.videoEncoders.length === 0) {
            for (const c of ['h264', 'vp9', 'av1'] as const) {
              if (session.capabilities.has(`hw_${c}`)) {
                session.videoEncoders.push({ codec: c, hw: true });
              }
              if (session.capabilities.has(c)) {
                session.videoEncoders.push({ codec: c, hw: false });
              }
            }
          }
          if (Array.isArray(msg.videoDecoders)) {
            const parsedDecoders: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }> = [];
            for (const entry of msg.videoDecoders.slice(0, 24)) {
              if (!entry || typeof entry !== 'object') continue;
              const c = String((entry as any).codec || '').trim().toLowerCase();
              if (c !== 'h264' && c !== 'vp9' && c !== 'av1') continue;
              const hw = Boolean((entry as any).hw);
              const backend = typeof (entry as any).backend === 'string' ? (entry as any).backend.trim().slice(0, 24) : undefined;
              parsedDecoders.push({ codec: c, hw, ...(backend ? { backend } : {}) });
            }
            if (parsedDecoders.length > 0) {
              session.videoDecoders = parsedDecoders;
            }
          }
          try {
            let nextHwJson: string | null = null;
            if (session.videoEncoders.length > 0 || session.videoDecoders.length > 0 || session.cpuCores > 0) {
              const curHwRow = db.prepare('SELECT hardware_details_json FROM devices WHERE id = ?').get(dev.id) as
                | { hardware_details_json?: string | null }
                | undefined;
              nextHwJson = mergeHardwareDetailsJson(curHwRow?.hardware_details_json || null, {
                mediaCapabilities: {
                  videoEncoders: session.videoEncoders,
                  videoDecoders: session.videoDecoders,
                  cpuCores: session.cpuCores,
                  probedAt: new Date().toISOString()
                }
              });
            }
            db.prepare(
              `UPDATE devices
               SET agent_binary_variant = COALESCE(NULLIF(?, ''), agent_binary_variant),
                   agent_protocol_version = COALESCE(?, agent_protocol_version),
                   tray_version = COALESCE(?, tray_version),
                   companion_version = COALESCE(?, companion_version),
                   hardware_details_json = COALESCE(?, hardware_details_json),
                   last_seen = CURRENT_TIMESTAMP
               WHERE id = ?`
            ).run(nextVariant, nextProto, nextTrayVer, nextCompVer, nextHwJson, dev.id);
          } catch {}
          // Immediately push the latest resolved tray branding/menu config upon WSS connect
          this.pushTrayConfigIfConnected(dev.id);
          return;
        }

        if (msgType === 'telemetry' || msgType === 'checkin') {
          if (this.isWindowRateLimited(this.wssCheckinRate, dev.id, WSS_CHECKIN_WINDOW_MS, WSS_CHECKIN_MAX_PER_WINDOW)) {
            this.sendJson(socket, {
              type: 'checkin_ack',
              success: false,
              rateLimited: true,
              error: 'WSS checkin rate limit exceeded'
            });
            return;
          }
          const freshDev = db.prepare('SELECT * FROM devices WHERE id = ?').get(dev.id) as any;
          if (!freshDev || freshDev.lifecycle_state === 'archived') {
            this.disconnectDevice(dev.id, 4010, 'Device archived or removed');
            return;
          }
          const payload = (msg.payload && typeof msg.payload === 'object' ? msg.payload : msg) as any;
          if (session.variant && !payload.agentVariant) {
            payload.agentVariant = session.variant;
          }
          const result = processAgentCheckin(freshDev, payload, clientIp, 'wss');
          this.sendJson(socket, {
            type: 'checkin_ack',
            ...result
          });
          return;
        }

        if (msgType === 'task_result') {
          const taskId = String(msg.taskId || '').trim();
          if (taskId) {
            const taskRow = db
              .prepare('SELECT * FROM agent_tasks WHERE id = ? AND device_id = ?')
              .get(taskId, dev.id) as any;
            if (taskRow && (taskRow.status === 'queued' || taskRow.status === 'dispatched')) {
              const MAX_TASK_OUT = 2 * 1024 * 1024;
              const safeStdout = typeof msg.stdout === 'string' ? msg.stdout.slice(0, MAX_TASK_OUT) : '';
              const safeStderr = typeof msg.stderr === 'string' ? msg.stderr.slice(0, MAX_TASK_OUT) : '';
              processAgentTaskResult(taskRow, {
                exitCode: Number(msg.exitCode ?? 0),
                stdout: safeStdout,
                stderr: safeStderr,
                durationMs: typeof msg.durationMs === 'number' ? msg.durationMs : undefined
              });
            }
          }
          return;
        }

        if (msgType === 'rpc_response') {
          const reqId = String(msg.reqId || msg.requestId || '').trim();
          const waiter = this.pendingRpc.get(reqId);
          if (waiter && waiter.deviceId === dev.id) {
            clearTimeout(waiter.timer);
            this.pendingRpc.delete(reqId);
            const stdout = typeof msg.stdout === 'string' ? msg.stdout : '';
            const stderr = typeof msg.stderr === 'string' ? msg.stderr : '';
            const combined = [stdout, stderr].filter(Boolean).join('\n').trim();
            waiter.resolve({
              live: true,
              exitCode: Number(msg.exitCode ?? 0),
              output: combined || String(msg.output || ''),
              ...(typeof msg.stdout === 'string' || typeof msg.stderr === 'string' ? { stdout, stderr } : {})
            });
          }
          return;
        }

        if (msgType === 'pty_ready') {
          const ptyId = String(msg.ptyId || '').trim();
          const p = this.activePtys.get(ptyId);
          if (p && p.deviceId === dev.id) {
            p.onReady?.(String(msg.protocol || 'vitrine-native-pty'));
          }
          return;
        }

        if (msgType === 'pty_output') {
          const ptyId = String(msg.ptyId || '').trim();
          const p = this.activePtys.get(ptyId);
          if (p && p.deviceId === dev.id) {
            let text = '';
            if (typeof msg.dataB64 === 'string' && msg.dataB64) {
              try {
                text = Buffer.from(msg.dataB64, 'base64').toString('utf8');
              } catch {
                text = String(msg.data || '');
              }
            } else {
              text = String(msg.data || '');
            }
            if (text) p.onData(text);
          }
          return;
        }

        if (msgType === 'pty_exit') {
          const ptyId = String(msg.ptyId || '').trim();
          const p = this.activePtys.get(ptyId);
          if (p && p.deviceId === dev.id) {
            this.activePtys.delete(ptyId);
            p.onExit?.(String(msg.reason || 'Remote shell exited'));
          }
          return;
        }

        if (msgType === 'chat') {
          if (this.isWindowRateLimited(this.wssChatRate, dev.id, WSS_CHAT_WINDOW_MS, WSS_CHAT_MAX_PER_WINDOW)) {
            this.sendJson(socket, {
              type: 'chat_ack',
              success: false,
              rateLimited: true,
              error: 'WSS chat rate limit exceeded'
            });
            return;
          }
          const text = String(msg.message || '').trim().slice(0, 2000);
          const sender = String(msg.sender || 'Desktop User').trim().slice(0, 64) || 'Desktop User';
          const rawAtt = msg.attachment && typeof msg.attachment === 'object' ? msg.attachment : null;
          const attName = rawAtt?.name ? String(rawAtt.name).trim().slice(0, 255) : '';
          const attMime = rawAtt?.mime ? String(rawAtt.mime).trim().slice(0, 128) : 'application/octet-stream';
          const attSize = rawAtt?.size !== undefined && Number.isFinite(Number(rawAtt.size)) ? Math.max(0, Math.floor(Number(rawAtt.size))) : null;
          const attKindRaw = rawAtt?.kind ? String(rawAtt.kind).trim().toLowerCase() : '';
          const attKind = attKindRaw === 'image' || attKindRaw === 'screenshot' || attKindRaw === 'file' ? attKindRaw : null;

          if (text || attName) {
            const chatId =
              typeof msg.id === 'string' && /^chat-[a-zA-Z0-9_-]{4,40}$/.test(msg.id.trim())
                ? msg.id.trim()
                : `chat-${crypto.randomUUID().slice(0, 8)}`;
            try {
              db.prepare(
                `INSERT INTO chat_messages (
                   id, device_id, sender, sender_role, message, read_status,
                   attachment_name, attachment_mime, attachment_size, attachment_kind
                 ) VALUES (?, ?, ?, 'end_user', ?, 0, ?, ?, ?, ?)`
              ).run(
                chatId,
                dev.id,
                sender,
                text,
                attName || null,
                attName ? attMime : null,
                attName ? attSize : null,
                attName ? attKind || 'file' : null
              );
              const inserted = db.prepare('SELECT * FROM chat_messages WHERE id = ?').get(chatId) as any;
              this.broadcastChatTypingPreview(dev.id, { sender, text: '', active: false });
              this.broadcastChatMessage(
                dev.id,
                inserted || {
                  id: chatId,
                  device_id: dev.id,
                  sender,
                  sender_role: 'end_user',
                  message: text,
                  read_status: 0,
                  created_at: new Date().toISOString(),
                  ...(attName
                    ? {
                        attachment_name: attName,
                        attachment_mime: attMime,
                        attachment_size: attSize,
                        attachment_kind: attKind || 'file'
                      }
                    : {})
                }
              );
              db.prepare(
                `INSERT INTO notifications (id, tenant_id, type, title, message, severity, is_read)
                 VALUES (?, ?, 'endpoint_chat', ?, ?, 'info', 0)`
              ).run(
                `notif-chat-${crypto.randomUUID().slice(0, 8)}`,
                dev.tenant_id || null,
                `End-User Chat from ${dev.hostname || dev.id}`,
                (text || `Sent attachment: ${attName}`).slice(0, 200)
              );
            } catch {}
          }
          return;
        }

        if (msgType === 'chat_typing' || msgType === 'chat_typing_preview') {
          if (this.isWindowRateLimited(this.wssTypingRate, dev.id, WSS_TYPING_WINDOW_MS, WSS_TYPING_MAX_PER_WINDOW)) {
            return;
          }
          const sender = String(msg.sender || 'Desktop User').trim().slice(0, 64) || 'Desktop User';
          const hasText = typeof msg.text === 'string';
          const text = hasText ? msg.text.slice(0, 2000) : '';
          const active = msg.active !== undefined ? Boolean(msg.active) : Boolean(msg.isTyping ?? text.length > 0);
          if (msgType === 'chat_typing_preview') {
            this.broadcastChatTypingPreview(dev.id, { sender, text, active });
          } else {
            // chat_typing without explicit text must never clobber an active live typing preview
            if (!active) {
              this.broadcastChatTypingPreview(dev.id, { sender, text: '', active: false });
            } else if (hasText) {
              this.broadcastChatTypingPreview(dev.id, { sender, text, active: true });
            } else {
              const existing = this.getLatestChatTypingPreview(dev.id);
              if (!existing || !existing.active || !existing.text) {
                this.broadcastChatTypingPreview(dev.id, { sender, text: '', active: true });
              }
            }
          }
          return;
        }

        if (msgType === 'chat_window_state') {
          const isOpen = Boolean(msg.open ?? msg.isOpen ?? msg.visible);
          this.setChatWindowOpen(dev.id, isOpen);
          return;
        }
      });

      socket.on('close', cleanup);
      socket.on('error', cleanup);
    }

    this.sendJson(socket, {
      type: 'welcome',
      deviceId: dev.id,
      serverVersion: APP_VERSION,
      protocolVersion: 3,
      supportedProtocolVersions: [1, 2, 3],
      minSupportedAgentVersion: '2.4.0',
      serverTime: new Date().toISOString(),
      heartbeatSec: 25
    });
    this.flushPendingForDevice(dev.id);
  }

  public async streamUploadFileToAgent(
    deviceId: string,
    remotePath: string,
    stream: NodeJS.ReadableStream,
    totalSize: number,
    expectedSha256?: string,
    onProgress?: (bytesSent: number, totalBytes: number) => void,
    signal?: AbortSignal
  ): Promise<{ bytesWritten: number; sha256: string }> {
    const sess = this.sessions.get(deviceId);
    if (!sess || !this.isNativeVftCapable(deviceId)) {
      throw new VftTransferError('Native VFT1 agent session is unavailable', true);
    }
    if (signal?.aborted) {
      throw new VftTransferError('File upload aborted', false);
    }

    const transferId = `ftu-${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const normalizedExpectedSha = expectedSha256 ? expectedSha256.trim().toLowerCase() : undefined;
    const state: ActiveUploadTransfer = {
      transferId,
      deviceId,
      chunkSize: VFT_DEFAULT_CHUNK_BYTES,
      chunkCredits: 0,
      byteCredits: 0,
      hasByteCreditMode: false,
      opened: false,
      abortedOrErrored: null
    };
    this.activeUploads.set(transferId, state);

    const onAbort = () => {
      const err = new VftTransferError('File upload aborted', false);
      state.abortedOrErrored = err;
      this.sendJson(sess.socket, { type: 'ft_cancel', transferId });
      state.onAckReject?.(err);
      state.onCompleteReject?.(err);
      state.onCreditWake?.();
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    try {
      const ackPromise = new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new VftTransferError('Timed out waiting for VFT1 ft_ack handshake', true));
        }, 5000);
        if (typeof timer.unref === 'function') timer.unref();
        state.onAck = () => {
          clearTimeout(timer);
          resolve();
        };
        state.onAckReject = (err) => {
          clearTimeout(timer);
          reject(err);
        };
      });

      const openSent = this.sendJson(sess.socket, {
        type: 'ft_open_write',
        transferId,
        path: remotePath,
        size: totalSize,
        totalSize,
        sha256: normalizedExpectedSha,
        chunkSize: VFT_DEFAULT_CHUNK_BYTES
      });
      if (!openSent) {
        throw new VftTransferError('Failed sending VFT1 ft_open_write', true);
      }

      await ackPromise;

      const waitForSendSlot = async (neededBytes: number) => {
        while (true) {
          if (state.abortedOrErrored) throw state.abortedOrErrored;
          if (signal?.aborted) throw new VftTransferError('File upload aborted', false);
          if (this.sessions.get(deviceId) !== sess || sess.socket.readyState !== 1) {
            throw new VftTransferError('Agent WebSocket disconnected during upload', false);
          }
          const hasCredit = state.hasByteCreditMode ? state.byteCredits >= neededBytes : state.chunkCredits > 0;
          const wsBuffered = Number(sess.socket.bufferedAmount || 0);
          if (hasCredit && wsBuffered <= 4 * 1024 * 1024) {
            return;
          }
          await new Promise<void>((resolve, reject) => {
            const waitMs = hasCredit ? 50 : 45_000;
            const t = setTimeout(() => {
              state.onCreditWake = undefined;
              if (hasCredit) resolve();
              else reject(new VftTransferError('Timed out waiting for VFT1 ft_credit', false));
            }, waitMs);
            if (typeof t.unref === 'function') t.unref();
            state.onCreditWake = () => {
              clearTimeout(t);
              state.onCreditWake = undefined;
              resolve();
            };
          });
        }
      };

      const hash = crypto.createHash('sha256');
      let seq = 0;
      let offset = 0n;
      let bytesSent = 0;
      let pending: Buffer = Buffer.alloc(0);

      const sendChunk = async (framePayload: Buffer) => {
        await waitForSendSlot(framePayload.length);
        if (state.hasByteCreditMode) {
          state.byteCredits -= framePayload.length;
        } else {
          state.chunkCredits -= 1;
        }
        const frame = encodeVftFrame(transferId, 0, seq, offset, framePayload);
        try {
          sess.socket.send(frame, { binary: true });
        } catch (sendErr: any) {
          throw new VftTransferError(sendErr?.message || 'Failed sending VFT1 frame', false);
        }
        hash.update(framePayload);
        seq += 1;
        offset += BigInt(framePayload.length);
        bytesSent += framePayload.length;
        onProgress?.(bytesSent, totalSize);
      };

      for await (const rawPart of stream as AsyncIterable<Buffer | string>) {
        if (state.abortedOrErrored) throw state.abortedOrErrored;
        const part = Buffer.isBuffer(rawPart) ? rawPart : Buffer.from(rawPart);
        if (part.length === 0) continue;
        pending = pending.length === 0 ? part : Buffer.concat([pending, part]);
        while (pending.length >= state.chunkSize) {
          const slice = pending.subarray(0, state.chunkSize);
          pending = pending.subarray(state.chunkSize);
          await sendChunk(slice);
        }
      }
      if (pending.length > 0) {
        await sendChunk(pending);
      }

      const actualSha = hash.digest('hex');
      if (normalizedExpectedSha && actualSha !== normalizedExpectedSha) {
        this.sendJson(sess.socket, { type: 'ft_cancel', transferId });
        throw new VftTransferError(
          `Upload stream SHA-256 mismatch (expected ${normalizedExpectedSha}, got ${actualSha})`,
          false
        );
      }

      const completePromise = new Promise<any>((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new VftTransferError('Timed out waiting for VFT1 ft_complete', false));
        }, 30_000);
        if (typeof timer.unref === 'function') timer.unref();
        state.onComplete = (msg) => {
          clearTimeout(timer);
          resolve(msg);
        };
        state.onCompleteReject = (err) => {
          clearTimeout(timer);
          reject(err);
        };
      });

      const finishSent = this.sendJson(sess.socket, {
        type: 'ft_finish',
        transferId,
        totalBytes: bytesSent,
        totalChunks: seq,
        sha256: actualSha
      });
      if (!finishSent) {
        throw new VftTransferError('Failed sending VFT1 ft_finish', false);
      }

      const completeMsg = await completePromise;
      if (completeMsg?.ok === false) {
        throw new VftTransferError(String(completeMsg?.error || 'Agent rejected finalized file'), false);
      }
      if (completeMsg?.bytesWritten !== undefined && Number(completeMsg.bytesWritten) !== bytesSent) {
        throw new VftTransferError(
          `Agent wrote ${completeMsg.bytesWritten} bytes (expected ${bytesSent})`,
          false
        );
      }
      const remoteSha =
        typeof completeMsg?.sha256 === 'string' && completeMsg.sha256
          ? completeMsg.sha256.trim().toLowerCase()
          : '';
      if (remoteSha && remoteSha !== actualSha) {
        throw new VftTransferError(
          `Remote SHA-256 verification failed (expected ${actualSha}, got ${remoteSha})`,
          false
        );
      }
      if (normalizedExpectedSha && !remoteSha && completeMsg?.verified === false) {
        throw new VftTransferError('Remote SHA-256 verification failed on agent', false);
      }

      return { bytesWritten: bytesSent, sha256: remoteSha || actualSha };
    } catch (uploadErr) {
      if (this.sessions.get(deviceId) === sess && sess.socket.readyState === 1) {
        try {
          this.sendJson(sess.socket, { type: 'ft_cancel', transferId });
        } catch {}
      }
      throw uploadErr;
    } finally {
      signal?.removeEventListener('abort', onAbort);
      this.activeUploads.delete(transferId);
    }
  }

  public async streamDownloadFileFromAgent(
    deviceId: string,
    remotePath: string,
    offset?: number,
    length?: number,
    signal?: AbortSignal
  ): Promise<{ size: number; totalSize: number; sha256?: string; stream: Readable }> {
    const sess = this.sessions.get(deviceId);
    if (!sess || !this.isNativeVftCapable(deviceId)) {
      throw new VftTransferError('Native VFT1 agent session is unavailable', true);
    }
    if (signal?.aborted) {
      throw new VftTransferError('File download aborted', false);
    }

    const transferId = `ftd-${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const dl: ActiveDownloadTransfer = {
      transferId,
      deviceId,
      stream: null as unknown as Readable,
      expectedOffset: BigInt(offset && offset > 0 ? Math.floor(offset) : 0),
      expectedSeq: 0,
      receivedBytes: 0,
      expectedSize: null,
      rangeLength: length !== undefined ? Math.max(0, Math.floor(length)) : undefined,
      hash: crypto.createHash('sha256'),
      uncreditedChunks: 0,
      uncreditedBytes: 0,
      pausedByConsumer: false,
      finished: false,
      metaReceived: false,
      idleTimer: null,
      eofTimer: null
    };

    const stream = new Readable({
      highWaterMark: 1024 * 1024,
      read: () => {
        if (dl.pausedByConsumer || dl.uncreditedBytes >= VFT_DEFAULT_CHUNK_BYTES || dl.uncreditedChunks >= 2) {
          this.sendDownloadCreditReplenish(dl);
        }
      },
      destroy: (err, cb) => {
        if (!dl.finished) {
          dl.finished = true;
          this.activeDownloads.delete(transferId);
          if (dl.idleTimer) {
            clearTimeout(dl.idleTimer);
            dl.idleTimer = null;
          }
          if (dl.eofTimer) {
            clearTimeout(dl.eofTimer);
            dl.eofTimer = null;
          }
          const activeSess = this.sessions.get(deviceId);
          if (activeSess && activeSess.socket.readyState === 1) {
            this.sendJson(activeSess.socket, { type: 'ft_cancel', transferId });
          }
        }
        cb(err);
      }
    });
    dl.stream = stream;
    // Safety net: never let a transfer error escape as an unhandled 'error' event
    // (which terminates Node). Consumers that pipe the stream attach their own listeners.
    stream.on('error', (err: any) => {
      if (stream.listenerCount('error') <= 1) {
        console.warn(`[VFT1] Download ${transferId} for ${deviceId} ended with error: ${err?.message || err}`);
      }
    });
    this.activeDownloads.set(transferId, dl);

    const onAbort = () => {
      this.failDownloadTransfer(transferId, new VftTransferError('File download aborted', false));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    stream.once('close', () => signal?.removeEventListener('abort', onAbort));

    const metaPromise = new Promise<{ size: number; totalSize: number; sha256?: string }>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.failDownloadTransfer(transferId, new VftTransferError('Timed out waiting for VFT1 ft_meta', true));
      }, 5000);
      if (typeof timer.unref === 'function') timer.unref();
      dl.onMeta = (meta) => {
        clearTimeout(timer);
        resolve(meta);
      };
      dl.onMetaReject = (err) => {
        clearTimeout(timer);
        reject(err);
      };
    });

    const sent = this.sendJson(sess.socket, {
      type: 'ft_open_read',
      transferId,
      path: remotePath,
      ...(offset !== undefined ? { offset: Math.max(0, Math.floor(offset)) } : {}),
      ...(length !== undefined ? { length: Math.max(0, Math.floor(length)) } : {}),
      initialCredits: 8
    });
    if (!sent) {
      this.failDownloadTransfer(transferId, new VftTransferError('Failed sending VFT1 ft_open_read', true));
      throw new VftTransferError('Failed sending VFT1 ft_open_read', true);
    }

    const meta = await metaPromise;
    if (meta.size > 0 && !dl.finished) {
      this.sendJson(sess.socket, {
        type: 'ft_credit',
        transferId,
        credits: 8,
        creditBytes: 2 * 1024 * 1024
      });
    }
    return { size: meta.size, totalSize: meta.totalSize, sha256: meta.sha256, stream };
  }

  public async listDirectoryNative(
    deviceId: string,
    dirPath: string,
    timeoutMs = 4000
  ): Promise<{ supported: boolean; entries: NativeFileItem[] | null; error?: string }> {
    const sess = this.sessions.get(deviceId);
    if (!sess || !this.isNativeVftCapable(deviceId)) {
      return { supported: false, entries: null };
    }
    const reqId = `fsl-${crypto.randomUUID()}`;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingFs.delete(reqId);
        resolve({ supported: false, entries: null, error: 'Native directory listing timed out' });
      }, Math.max(500, Math.min(15_000, timeoutMs)));
      if (typeof timer.unref === 'function') timer.unref();

      this.pendingFs.set(reqId, { deviceId, kind: 'fs_list', resolve, timer });
      const sent = this.sendJson(sess.socket, {
        type: 'fs_list',
        reqId,
        requestId: reqId,
        path: dirPath
      });
      if (!sent) {
        clearTimeout(timer);
        this.pendingFs.delete(reqId);
        resolve({ supported: false, entries: null });
      }
    });
  }

  public async fileOpNative(
    deviceId: string,
    op: 'mkdir' | 'delete' | 'stat',
    targetPath: string,
    timeoutMs = 4000
  ): Promise<{ supported: boolean; ok: boolean; stat?: any; error?: string }> {
    const sess = this.sessions.get(deviceId);
    if (!sess || !this.isNativeVftCapable(deviceId)) {
      return { supported: false, ok: false };
    }
    const reqId = `fso-${crypto.randomUUID()}`;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingFs.delete(reqId);
        resolve({ supported: false, ok: false, error: 'Native file operation timed out' });
      }, Math.max(500, Math.min(15_000, timeoutMs)));
      if (typeof timer.unref === 'function') timer.unref();

      this.pendingFs.set(reqId, { deviceId, kind: 'fs_op', resolve, timer });
      const sent = this.sendJson(sess.socket, {
        type: 'fs_op',
        reqId,
        requestId: reqId,
        op,
        path: targetPath
      });
      if (!sent) {
        clearTimeout(timer);
        this.pendingFs.delete(reqId);
        resolve({ supported: false, ok: false });
      }
    });
  }

  public pushTrayConfigIfConnected(deviceId: string): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;
    try {
      const trayConfig = buildEffectiveTrayConfigForDevice(deviceId);
      return this.sendJson(sess.socket, {
        type: 'tray_config',
        trayConfig
      });
    } catch {
      return false;
    }
  }

  public broadcastTrayConfigForScope(scope: {
    tier: 'global' | 'client' | 'site' | 'device' | 'role' | 'quicksupport' | 'all' | string;
    targetId?: string | null;
  }): number {
    if (this.sessions.size === 0) return 0;
    const tier = String(scope.tier || 'global').toLowerCase();
    const targetId = String(scope.targetId || '').trim();
    const targetLower = targetId.toLowerCase();
    let pushed = 0;

    for (const [devId, sess] of this.sessions.entries()) {
      if (sess.socket.readyState !== 1) continue;
      if (tier === 'device') {
        if (!targetId || devId !== targetId) continue;
      } else if (tier === 'client') {
        if (targetId && sess.tenantId !== targetId) continue;
      } else if (tier === 'site' || tier === 'role' || tier === 'quicksupport') {
        const row = db
          .prepare('SELECT tenant_id, site_id, device_role, device_scope FROM devices WHERE id = ?')
          .get(devId) as
          | { tenant_id?: string | null; site_id?: string | null; device_role?: string | null; device_scope?: string | null }
          | undefined;
        if (!row) continue;
        if (tier === 'site' && targetId && row.site_id !== targetId) continue;
        if (tier === 'quicksupport' && row.device_scope !== 'quicksupport' && row.tenant_id !== 't-quicksupport') continue;
        if (tier === 'role' && targetLower) {
          const rLow = String(row.device_role || '').toLowerCase();
          if (rLow !== targetLower && !rLow.includes(targetLower)) continue;
        }
      }
      if (this.pushTrayConfigIfConnected(devId)) {
        pushed++;
      }
    }
    return pushed;
  }

  public dispatchTaskIfConnected(
    deviceId: string,
    task: { id: string; task_type: string; payload_json?: string; payload?: any }
  ): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;

    let claimed = false;
    try {
      const res = db
        .prepare("UPDATE agent_tasks SET status = 'dispatched', dispatched_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'queued'")
        .run(task.id);
      claimed = res.changes > 0;
    } catch {
      return false;
    }
    if (!claimed) {
      return false;
    }

    let isSigningEnabled = false;
    try {
      const signingRow = (db.prepare('SELECT code_signing_enabled FROM settings WHERE id = 1').get() || {}) as {
        code_signing_enabled?: number;
      };
      isSigningEnabled = Boolean(signingRow?.code_signing_enabled);
    } catch {}

    const rawInput = task.payload !== undefined ? task.payload : task.payload_json;
    const hydrated = hydrateTaskPayloadForDispatch(task.task_type, rawInput, isSigningEnabled);

    const sent = this.sendJson(sess.socket, {
      type: 'task',
      task: {
        id: task.id,
        type: task.task_type,
        task_type: task.task_type,
        payload: hydrated.payload,
        payload_json: hydrated.payload_json
      }
    });
    if (!sent) {
      try {
        db.prepare("UPDATE agent_tasks SET status = 'queued', dispatched_at = NULL WHERE id = ? AND status = 'dispatched'").run(
          task.id
        );
      } catch {}
    }
    return sent;
  }

  public pushChatIfConnected(
    deviceId: string,
    chat: {
      id?: string;
      sender: string;
      message: string;
      createdAt?: string;
      attachment?: ChatAttachmentMeta;
    }
  ): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;
    return this.sendJson(sess.socket, {
      type: 'chat',
      id: chat.id || `chat-${crypto.randomUUID().slice(0, 8)}`,
      sender: chat.sender || 'IT Support',
      message: chat.message,
      ...(chat.createdAt ? { createdAt: chat.createdAt } : {}),
      ...(chat.attachment ? { attachment: chat.attachment } : {})
    });
  }

  public sendChatTypingToAgent(deviceId: string, isTyping: boolean, sender?: string): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;
    return this.sendJson(sess.socket, {
      type: 'chat_typing',
      senderRole: 'technician',
      isTyping: Boolean(isTyping),
      ...(sender ? { sender: String(sender).slice(0, 64) } : {})
    });
  }

  public registerTelemetrySubscriber(deviceId: string, socket: any): void {
    if (!deviceId || !socket) return;
    let set = this.telemetrySubscribers.get(deviceId);
    if (!set) {
      set = new Set<any>();
      this.telemetrySubscribers.set(deviceId, set);
    }
    set.add(socket);
    const preview = this.getLatestChatTypingPreview(deviceId);
    if (preview && preview.active && socket.readyState === 1) {
      this.sendJson(socket, {
        type: 'chat_typing_preview',
        ...preview
      });
    }
    if (socket.readyState === 1) {
      this.sendJson(socket, {
        type: 'chat_window_state',
        deviceId,
        open: this.isChatWindowOpen(deviceId),
        ts: Date.now()
      });
    }
  }

  public unregisterTelemetrySubscriber(deviceId: string, socket: any): void {
    const set = this.telemetrySubscribers.get(deviceId);
    if (!set) return;
    set.delete(socket);
    if (set.size === 0) {
      this.telemetrySubscribers.delete(deviceId);
    }
  }

  private broadcastToTelemetrySubscribers(deviceId: string, payload: Record<string, any>): number {
    const set = this.telemetrySubscribers.get(deviceId);
    if (!set || set.size === 0) return 0;
    const serialized = JSON.stringify(payload);
    let sent = 0;
    for (const sock of Array.from(set)) {
      if (!sock || sock.readyState !== 1) {
        if (!sock || sock.readyState >= 2) {
          set.delete(sock);
        }
        continue;
      }
      try {
        sock.send(serialized);
        sent += 1;
      } catch {
        set.delete(sock);
      }
    }
    if (set.size === 0) {
      this.telemetrySubscribers.delete(deviceId);
    }
    return sent;
  }

  public broadcastChatMessage(deviceId: string, message: Record<string, any>): number {
    return this.broadcastToTelemetrySubscribers(deviceId, {
      type: 'chat_message',
      deviceId,
      message
    });
  }

  public setChatWindowOpen(deviceId: string, open: boolean): number {
    const next = Boolean(open);
    const now = Date.now();
    if (next) {
      this.chatWindowStateByDevice.set(deviceId, { open: true, updatedAt: now });
    } else {
      this.chatWindowStateByDevice.delete(deviceId);
    }
    return this.broadcastToTelemetrySubscribers(deviceId, {
      type: 'chat_window_state',
      deviceId,
      open: next,
      ts: now
    });
  }

  public isChatWindowOpen(deviceId: string): boolean {
    return Boolean(this.chatWindowStateByDevice.get(deviceId)?.open);
  }

  public sendChatClearedToAgent(deviceId: string): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;
    return this.sendJson(sess.socket, {
      type: 'chat_cleared',
      deviceId
    });
  }

  public broadcastChatCleared(deviceId: string, archiveId: string | null, clearedBy: string): number {
    this.latestTypingPreview.delete(deviceId);
    return this.broadcastToTelemetrySubscribers(deviceId, {
      type: 'chat_cleared',
      deviceId,
      archiveId,
      clearedBy,
      ts: Date.now()
    });
  }

  public broadcastChatTypingPreview(
    deviceId: string,
    preview: { sender: string; text: string; active: boolean; ts?: number }
  ): number {
    const now = Date.now();
    const state: ChatTypingPreviewState = {
      deviceId,
      sender: String(preview.sender || 'Desktop User').slice(0, 64),
      text: String(preview.text || '').slice(0, 2000),
      active: Boolean(preview.active),
      ts: preview.ts ?? now
    };
    if (state.active) {
      if (this.latestTypingPreview.size > 4096) {
        for (const [k, v] of this.latestTypingPreview.entries()) {
          if (now - v.ts > 30_000) this.latestTypingPreview.delete(k);
        }
      }
      this.latestTypingPreview.set(deviceId, state);
    } else {
      this.latestTypingPreview.delete(deviceId);
    }
    return this.broadcastToTelemetrySubscribers(deviceId, {
      type: 'chat_typing_preview',
      ...state
    });
  }

  public getLatestChatTypingPreview(deviceId: string): ChatTypingPreviewState | null {
    const state = this.latestTypingPreview.get(deviceId);
    if (!state) return null;
    if (Date.now() - state.ts > 15_000) {
      this.latestTypingPreview.delete(deviceId);
      return null;
    }
    return state;
  }

  /**
   * Run a command over the agent WebSocket.
   *
   * Resolves `null` only when the command could not be delivered at all (no
   * live session, or the send failed), so callers may safely fall back to
   * another transport. Once delivered, it always resolves with a result:
   * on timeout `timedOut: true` / exit 124, and on disconnect
   * `interrupted: true` / exit -1. Callers must not re-send in those cases.
   */
  public executeRpcCommand(
    deviceId: string,
    opts: { command: string; shell?: string; runAs?: 'system' | 'user'; timeoutMs?: number; env?: Record<string, string> }
  ): Promise<RpcExecResult | null>;
  public executeRpcCommand(
    deviceId: string,
    command: string,
    timeoutMs?: number,
    env?: Record<string, string>
  ): Promise<RpcExecResult | null>;
  public executeRpcCommand(
    deviceId: string,
    commandOrOpts:
      | string
      | { command: string; shell?: string; runAs?: 'system' | 'user'; timeoutMs?: number; env?: Record<string, string> },
    timeoutMsArg?: number,
    envArg?: Record<string, string>
  ): Promise<RpcExecResult | null> {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) {
      return Promise.resolve(null);
    }

    const opts =
      typeof commandOrOpts === 'string'
        ? { command: commandOrOpts, timeoutMs: timeoutMsArg, env: envArg }
        : commandOrOpts;

    const reqId = `rpc-${crypto.randomUUID()}`;
    const timeoutMs = Math.max(2000, Math.min(3_600_000, opts.timeoutMs || 15_000));

    let cleanEnv: Record<string, string> | undefined;
    if (opts.env && typeof opts.env === 'object') {
      const entries = Object.entries(opts.env).filter(
        ([k, v]) => /^[A-Za-z_][A-Za-z0-9_]{0,80}$/.test(k) && v !== undefined && v !== null
      );
      if (entries.length > 0) {
        cleanEnv = Object.fromEntries(entries.map(([k, v]) => [k, String(v)]));
      }
    }

    return new Promise((resolve) => {
      // The agent enforces timeoutSec itself and replies with exit 124; give
      // it a few seconds of grace to send that reply before giving up here.
      const timer = setTimeout(() => {
        this.pendingRpc.delete(reqId);
        resolve({
          live: true,
          exitCode: 124,
          timedOut: true,
          output: `No result from the agent within ${Math.ceil(timeoutMs / 1000)}s. The command timed out and may still be running on the device.`
        });
      }, timeoutMs + RPC_REPLY_GRACE_MS);
      if (typeof timer.unref === 'function') timer.unref();

      this.pendingRpc.set(reqId, { deviceId, resolve, timer });
      const sent = this.sendJson(sess.socket, {
        type: 'rpc_exec',
        reqId,
        requestId: reqId,
        command: opts.command,
        shell: opts.shell || (sess.osType === 'windows' ? 'powershell' : 'bash'),
        runAs: opts.runAs || 'system',
        timeoutSec: Math.ceil(timeoutMs / 1000),
        timeoutMs,
        ...(cleanEnv ? { env: cleanEnv } : {})
      });
      if (!sent) {
        clearTimeout(timer);
        this.pendingRpc.delete(reqId);
        resolve(null);
      }
    });
  }

  public openPtySession(
    deviceId: string,
    opts: {
      shell?: string;
      runAs?: 'system' | 'user';
      cols?: number;
      rows?: number;
      onData: (chunk: string) => void;
      onReady?: (protocol: string) => void;
      onExit?: (reason?: string) => void;
    }
  ): { ptyId: string; write: (data: string) => void; resize: (cols: number, rows: number) => void; close: () => void } | null {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return null;

    const ptyId = `pty-${crypto.randomUUID().slice(0, 12)}`;
    this.activePtys.set(ptyId, {
      ptyId,
      deviceId,
      onData: opts.onData,
      onReady: opts.onReady,
      onExit: opts.onExit
    });

    const ok = this.sendJson(sess.socket, {
      type: 'pty_open',
      ptyId,
      shell: opts.shell || 'powershell',
      runAs: opts.runAs || 'system',
      cols: Math.max(20, Math.min(400, opts.cols || 120)),
      rows: Math.max(10, Math.min(200, opts.rows || 34))
    });
    if (!ok) {
      this.activePtys.delete(ptyId);
      return null;
    }

    return {
      ptyId,
      write: (data: string) => {
        const s = this.sessions.get(deviceId);
        if (s && s.socket.readyState === 1) {
          this.sendJson(s.socket, {
            type: 'pty_input',
            ptyId,
            dataB64: Buffer.from(data, 'utf8').toString('base64')
          });
        }
      },
      resize: (cols: number, rows: number) => {
        const s = this.sessions.get(deviceId);
        if (s && s.socket.readyState === 1) {
          this.sendJson(s.socket, {
            type: 'pty_resize',
            ptyId,
            cols: Math.max(20, Math.min(400, cols)),
            rows: Math.max(10, Math.min(200, rows))
          });
        }
      },
      close: () => {
        this.activePtys.delete(ptyId);
        const s = this.sessions.get(deviceId);
        if (s && s.socket.readyState === 1) {
          this.sendJson(s.socket, { type: 'pty_close', ptyId });
        }
      }
    };
  }

  private scheduleOfflineVerification(deviceId: string): void {
    const existing = this.offlineGraceTimers.get(deviceId);
    if (existing) clearTimeout(existing);
    if (process.env.NODE_ENV === 'test') return;

    let pollSec = 60;
    try {
      const row = db
        .prepare("SELECT telemetry_interval_sec FROM policies WHERE tier = 'global' LIMIT 1")
        .get() as { telemetry_interval_sec?: number } | undefined;
      if (row?.telemetry_interval_sec && Number.isFinite(Number(row.telemetry_interval_sec))) {
        pollSec = Math.max(15, Math.min(3600, Number(row.telemetry_interval_sec)));
      }
    } catch {}
    const retrySec = Math.min(60, Math.max(5, Math.round(pollSec / 4)));
    let checksRemaining = 2;
    let disconnectSeenAt = '';
    try {
      const r = db.prepare('SELECT last_seen FROM devices WHERE id = ?').get(deviceId) as { last_seen?: string } | undefined;
      disconnectSeenAt = String(r?.last_seen || '');
    } catch {}

    const runCheck = () => {
      if (this.sessions.has(deviceId)) {
        this.offlineGraceTimers.delete(deviceId);
        return;
      }
      try {
        const r = db
          .prepare('SELECT status, last_seen FROM devices WHERE id = ?')
          .get(deviceId) as { status?: string; last_seen?: string } | undefined;
        if (!r || r.status !== 'online') {
          this.offlineGraceTimers.delete(deviceId);
          return;
        }
        if (String(r.last_seen || '') !== disconnectSeenAt && r.last_seen) {
          this.offlineGraceTimers.delete(deviceId);
          return;
        }
      } catch {
        this.offlineGraceTimers.delete(deviceId);
        return;
      }

      checksRemaining -= 1;
      if (checksRemaining > 0) {
        const t = setTimeout(runCheck, retrySec * 1000);
        if (typeof t.unref === 'function') t.unref();
        this.offlineGraceTimers.set(deviceId, t);
        return;
      }

      this.offlineGraceTimers.delete(deviceId);
      try {
        const upd = db
          .prepare("UPDATE devices SET status = 'offline', ws_connected = 0 WHERE id = ? AND status = 'online'")
          .run(deviceId);
        if (upd.changes > 0) {
          recordDeviceAvailabilityTransition(deviceId, 'offline');
        }
      } catch {}
    };

    const first = setTimeout(runCheck, retrySec * 1000);
    if (typeof first.unref === 'function') first.unref();
    this.offlineGraceTimers.set(deviceId, first);
  }

  public shutdown(): void {
    clearInterval(this.heartbeatTimer);
    for (const t of this.offlineGraceTimers.values()) {
      clearTimeout(t);
    }
    this.offlineGraceTimers.clear();
    for (const sess of Array.from(this.sessions.values())) {
      this.cleanupSession(sess, 'Server shutting down', false);
      try {
        sess.socket.close(1001, 'Server shutting down');
      } catch {}
    }
    this.sessions.clear();
    for (const [ptyId, pw] of this.activePtys.entries()) {
      this.activePtys.delete(ptyId);
      try {
        pw.onExit?.('Server shutting down');
      } catch {}
    }
    for (const [reqId, w] of this.pendingRpc.entries()) {
      clearTimeout(w.timer);
      this.pendingRpc.delete(reqId);
      w.resolve({
        live: true,
        exitCode: -1,
        interrupted: true,
        output: 'The server shut down before the agent returned a result. The command may or may not have run on the device.'
      });
    }
    for (const [reqId, fw] of this.pendingFs.entries()) {
      clearTimeout(fw.timer);
      this.pendingFs.delete(reqId);
      fw.resolve({ supported: false, ok: false, entries: null, error: 'Server shutting down' });
    }
    for (const [tid, up] of this.activeUploads.entries()) {
      this.activeUploads.delete(tid);
      const err = new VftTransferError('Server shutting down', false);
      up.abortedOrErrored = err;
      up.onAckReject?.(err);
      up.onCompleteReject?.(err);
      up.onCreditWake?.();
    }
    for (const [tid] of this.activeDownloads.entries()) {
      this.failDownloadTransfer(tid, new VftTransferError('Server shutting down', false));
    }
  }
}

export const agentSocketHub = new AgentSocketHub();
