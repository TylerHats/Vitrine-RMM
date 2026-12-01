import crypto from 'crypto';
import type { FastifyRequest } from 'fastify';
import { db } from '../../db/index.js';
import { decryptVaultSecret, computeAgentTokenHash } from '../vault/index.js';
import { processAgentCheckin, processAgentTaskResult } from './checkinProcessor.js';
import { mediaHub } from '../media/mediaHub.js';
import { registerConsentPromptSender, recordAgentConsentResponse } from '../consent/index.js';

interface ConnectedAgentSession {
  socket: any;
  deviceId: string;
  tenantId: string;
  variant: string;
  connectedAt: number;
  lastPongAt: number;
}

interface PendingRpcWaiter {
  deviceId: string;
  resolve: (res: { live: boolean; exitCode: number; output: string } | null) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface ActivePtyWaiter {
  ptyId: string;
  deviceId: string;
  onData: (chunk: string) => void;
  onReady?: (protocol: string) => void;
  onExit?: (reason?: string) => void;
}

function constantTimeEquals(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

class AgentSocketHub {
  private sessions = new Map<string, ConnectedAgentSession>();
  private pendingRpc = new Map<string, PendingRpcWaiter>();
  private activePtys = new Map<string, ActivePtyWaiter>();
  private heartbeatTimer: ReturnType<typeof setInterval>;

  constructor() {
    mediaHub.registerCommandSender((deviceId, payload) => this.sendMediaCommand(deviceId, payload));
    registerConsentPromptSender((deviceId, payload) => this.sendConsentPrompt(deviceId, payload));
    this.heartbeatTimer = setInterval(() => {
      const now = Date.now();
      for (const session of this.sessions.values()) {
        if (now - session.lastPongAt > 70_000 || session.socket.readyState !== 1) {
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
    }, 25_000);
    if (typeof this.heartbeatTimer.unref === 'function') this.heartbeatTimer.unref();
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

  public getConnectedCount(): number {
    return this.sessions.size;
  }

  public isConnected(deviceId: string): boolean {
    const sess = this.sessions.get(deviceId);
    return Boolean(sess && sess.socket && sess.socket.readyState === 1);
  }

  private resolveClientIp(req: FastifyRequest): string {
    if (process.env.VITRINE_TRUST_PROXY === 'true') {
      const xff = req.headers['x-forwarded-for'];
      if (typeof xff === 'string' && xff.trim()) {
        return xff.split(',')[0].trim();
      }
    }
    return req.ip || '127.0.0.1';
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
      'id, tenant_id, agent_auth_token, agent_token_hash, agent_binary_variant, quarantined, lifecycle_state, status, os_type, hostname, device_role, site_id';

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
    if (tokenHmac) {
      const indexed = db
        .prepare(
          `SELECT ${AUTH_DEV_COLS} FROM devices WHERE agent_token_hash = ? AND COALESCE(lifecycle_state, 'active') != 'archived' LIMIT 1`
        )
        .get(tokenHmac) as any;
      if (indexed?.agent_auth_token) {
        const plain = decryptVaultSecret(indexed.agent_auth_token);
        if (plain && constantTimeEquals(plain, token)) {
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
        .prepare('SELECT laps_account_name, laps_action FROM deleted_tenant_device_tombstones WHERE agent_token_hash = ? LIMIT 1')
        .get(tokenHash) as { laps_account_name?: string; laps_action?: string } | undefined;
      if (tomb) {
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
          "SELECT id, sender, message, created_at FROM chat_messages WHERE device_id = ? AND sender_role = 'technician' AND read_status = 0 ORDER BY created_at ASC LIMIT 10"
        )
        .all(deviceId) as any[];
      if (unreadChats.length > 0) {
        for (const ch of unreadChats) {
          this.sendJson(sess.socket, {
            type: 'chat',
            id: ch.id,
            sender: ch.sender || 'IT Support',
            message: ch.message || ''
          });
        }
        db.prepare(
          "UPDATE chat_messages SET read_status = 1 WHERE device_id = ? AND sender_role = 'technician' AND read_status = 0"
        ).run(deviceId);
      }
    } catch {}
  }

  public handleConnection(socket: any, req: FastifyRequest): void {
    const query = (req.query || {}) as Record<string, string>;
    const token = String(req.headers['x-vitrine-agent-token'] || '').trim();
    const deviceIdHint = String(req.headers['x-vitrine-device-id'] || query.deviceId || '').trim();

    const auth = this.authenticateToken(token, deviceIdHint || undefined);
    if (!auth) {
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
      setTimeout(() => {
        try {
          socket.close(4010, 'Decommissioned');
        } catch {}
      }, 1500);
      return;
    }

    const dev = auth.device;
    const prev = this.sessions.get(dev.id);
    if (prev) {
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
      variant,
      connectedAt: Date.now(),
      lastPongAt: Date.now()
    };

    this.sessions.set(dev.id, session);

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
          buf[3] === 0x31
        ) {
          const sidLen = buf[4];
          if (sidLen > 0 && 9 + sidLen < buf.length) {
            const sessionId = buf.subarray(5, 5 + sidLen).toString('utf8');
            const msess = mediaHub.getSession(sessionId);
            if (msess && msess.deviceId === dev.id) {
              const width = buf.readUInt16BE(5 + sidLen);
              const height = buf.readUInt16BE(7 + sidLen);
              const jpegBuf = buf.subarray(9 + sidLen);
              mediaHub.handleAgentFrame(sessionId, width, height, jpegBuf);
            }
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
          if (msess && msess.deviceId === dev.id && jpegB64) {
            try {
              const jpegBuf = Buffer.from(jpegB64, 'base64');
              mediaHub.handleAgentFrame(
                sessionId,
                Number(msg.width || 1280),
                Number(msg.height || 720),
                jpegBuf
              );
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
          if (nextVariant) {
            session.variant = nextVariant;
            try {
              db.prepare('UPDATE devices SET agent_binary_variant = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(
                nextVariant,
                dev.id
              );
            } catch {}
          }
          return;
        }

        if (msgType === 'telemetry' || msgType === 'checkin') {
          const freshDev = db.prepare('SELECT * FROM devices WHERE id = ?').get(dev.id) as any;
          if (!freshDev) return;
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
            if (taskRow) {
              processAgentTaskResult(taskRow, {
                exitCode: Number(msg.exitCode ?? 0),
                stdout: typeof msg.stdout === 'string' ? msg.stdout : '',
                stderr: typeof msg.stderr === 'string' ? msg.stderr : '',
                durationMs: typeof msg.durationMs === 'number' ? msg.durationMs : undefined
              });
            }
          }
          return;
        }

        if (msgType === 'rpc_response') {
          const reqId = String(msg.reqId || '').trim();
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
              output: combined || String(msg.output || '')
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
          const text = String(msg.message || '').trim().slice(0, 2000);
          const sender = String(msg.sender || 'Desktop User').trim().slice(0, 64) || 'Desktop User';
          if (text) {
            try {
              db.prepare(
                `INSERT INTO chat_messages (id, device_id, sender, sender_role, message, read_status)
                 VALUES (?, ?, ?, 'end_user', ?, 1)`
              ).run(`chat-${crypto.randomUUID().slice(0, 8)}`, dev.id, sender, text);
            } catch {}
          }
          return;
        }
      });

      const cleanup = () => {
        for (const [ptyId, pw] of this.activePtys.entries()) {
          if (pw.deviceId === dev.id) {
            this.activePtys.delete(ptyId);
            pw.onExit?.('Agent WebSocket disconnected');
          }
        }
        if (this.sessions.get(dev.id) === session) {
          this.sessions.delete(dev.id);
          mediaHub.handleAgentDisconnect(dev.id);
          try {
            db.prepare('UPDATE devices SET ws_connected = 0 WHERE id = ?').run(dev.id);
          } catch {}
        }
        for (const [reqId, w] of this.pendingRpc.entries()) {
          if (w.deviceId === dev.id) {
            clearTimeout(w.timer);
            this.pendingRpc.delete(reqId);
            w.resolve(null);
          }
        }
      };

      socket.on('close', cleanup);
      socket.on('error', cleanup);
    }

    this.sendJson(socket, {
      type: 'welcome',
      deviceId: dev.id,
      serverTime: new Date().toISOString(),
      heartbeatSec: 25
    });
    this.flushPendingForDevice(dev.id);
  }

  public dispatchTaskIfConnected(
    deviceId: string,
    task: { id: string; task_type: string; payload_json?: string; payload?: any }
  ): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;

    let payload = task.payload;
    if (!payload && task.payload_json) {
      try {
        payload = JSON.parse(task.payload_json);
      } catch {
        payload = {};
      }
    }
    if (payload && typeof payload === 'object' && typeof payload.resticPasswordEncrypted === 'string' && payload.resticPasswordEncrypted) {
      payload = { ...payload };
      const decryptedPass = decryptVaultSecret(payload.resticPasswordEncrypted);
      delete payload.resticPasswordEncrypted;
      if (decryptedPass) {
        payload.env = { ...(payload.env || {}), VITRINE_PARAM_RESTIC_PASSWORD: decryptedPass };
      }
    }

    const sent = this.sendJson(sess.socket, {
      type: 'task',
      task: {
        id: task.id,
        type: task.task_type,
        task_type: task.task_type,
        payload: payload || {}
      }
    });
    if (sent) {
      try {
        db.prepare("UPDATE agent_tasks SET status = 'dispatched', dispatched_at = CURRENT_TIMESTAMP WHERE id = ? AND status IN ('queued', 'pending')").run(
          task.id
        );
      } catch {}
    }
    return sent;
  }

  public pushChatIfConnected(
    deviceId: string,
    chat: { id?: string; sender: string; message: string }
  ): boolean {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) return false;
    return this.sendJson(sess.socket, {
      type: 'chat',
      id: chat.id || `chat-${crypto.randomUUID().slice(0, 8)}`,
      sender: chat.sender || 'IT Support',
      message: chat.message
    });
  }

  public executeRpcCommand(
    deviceId: string,
    opts: { command: string; shell?: string; timeoutMs?: number }
  ): Promise<{ live: boolean; exitCode: number; output: string } | null> {
    const sess = this.sessions.get(deviceId);
    if (!sess || sess.socket.readyState !== 1) {
      return Promise.resolve(null);
    }

    const reqId = `rpc-${crypto.randomUUID()}`;
    const timeoutMs = Math.max(2000, Math.min(180_000, opts.timeoutMs || 15_000));

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingRpc.delete(reqId);
        resolve(null);
      }, timeoutMs);

      this.pendingRpc.set(reqId, { deviceId, resolve, timer });
      const sent = this.sendJson(sess.socket, {
        type: 'rpc_exec',
        reqId,
        command: opts.command,
        shell: opts.shell || 'bash',
        timeoutSec: Math.ceil(timeoutMs / 1000)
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

  public shutdown(): void {
    clearInterval(this.heartbeatTimer);
    for (const [devId, sess] of this.sessions.entries()) {
      try {
        sess.socket.close(1001, 'Server shutting down');
      } catch {}
      try {
        db.prepare('UPDATE devices SET ws_connected = 0 WHERE id = ?').run(devId);
      } catch {}
    }
    this.sessions.clear();
    for (const [reqId, w] of this.pendingRpc.entries()) {
      clearTimeout(w.timer);
      this.pendingRpc.delete(reqId);
      w.resolve(null);
    }
  }
}

export const agentSocketHub = new AgentSocketHub();
