import tls from 'tls';
import net from 'net';
import crypto from 'crypto';
import stream from 'stream';
import { EventEmitter } from 'events';
import { db } from '../../db/index.js';
import { decryptVaultSecret, validateOutboundHostSafety } from '../vault/index.js';

// Intel AMT APF (AMT Port Forwarding) constants
const APF_DISCONNECT = 1;
const APF_SERVICE_REQUEST = 5;
const APF_SERVICE_ACCEPT = 6;
const APF_USERAUTH_REQUEST = 50;
const APF_USERAUTH_FAILURE = 51;
const APF_USERAUTH_SUCCESS = 52;
const MAX_CIRA_RX_BUF = 1024 * 1024; // 1 MiB CIRA frame buffer cap
const MAX_CONCURRENT_CIRA_SESSIONS = 256;
const AUTH_FAILURE_WINDOW_MS = 5 * 60 * 1000;
const AUTH_FAILURE_MAX_ATTEMPTS = 10;
const AUTH_FAILURE_BLOCK_MS = 5 * 60 * 1000;

function timingSafeStrEq(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
const APF_GLOBAL_REQUEST = 80;
const APF_REQUEST_SUCCESS = 81;
const APF_CHANNEL_OPEN = 90;
const APF_CHANNEL_OPEN_CONFIRMATION = 91;
const APF_CHANNEL_OPEN_FAILURE = 92;
const APF_CHANNEL_WINDOW_ADJUST = 93;
const APF_CHANNEL_DATA = 94;
const APF_CHANNEL_EOF = 96;
const APF_CHANNEL_CLOSE = 97;
const APF_PROTOCOLVERSION = 192;
const APF_KEEPALIVE_REQUEST = 208;
const APF_KEEPALIVE_REPLY = 209;
const APF_KEEPALIVE_OPTIONS = 210;

export class CiraChannel extends EventEmitter {
  public readonly senderChannel: number;
  public recipientChannel = 0;
  public windowSize = 32768;
  public closed = false;
  public paused = false;
  public pendingWindowAdjustBytes = 0;
  private socket: tls.TLSSocket;

  constructor(senderChannel: number, socket: tls.TLSSocket) {
    super();
    this.senderChannel = senderChannel;
    this.socket = socket;
  }

  public pauseFlow(): void {
    this.paused = true;
  }

  public resumeFlow(): void {
    if (!this.paused) return;
    this.paused = false;
    if (this.pendingWindowAdjustBytes > 0 && !this.closed && !this.socket.destroyed) {
      const bytes = this.pendingWindowAdjustBytes;
      this.pendingWindowAdjustBytes = 0;
      const winAdj = Buffer.allocUnsafe(9);
      winAdj[0] = APF_CHANNEL_WINDOW_ADJUST;
      winAdj.writeUInt32BE(this.recipientChannel, 1);
      winAdj.writeUInt32BE(bytes, 5);
      try {
        this.socket.write(winAdj);
      } catch {}
    }
  }

  public isClosed(): boolean {
    return this.closed || this.socket.destroyed;
  }

  public onceDrainOrClose(cb: (err?: Error | null) => void): void {
    if (this.isClosed()) {
      cb(new Error('CIRA channel closed'));
      return;
    }
    let settled = false;
    const onDrain = () => {
      if (settled) return;
      settled = true;
      this.removeListener('close', onClose);
      cb(null);
    };
    const onClose = () => {
      if (settled) return;
      settled = true;
      this.socket.removeListener('drain', onDrain);
      cb(new Error('CIRA channel closed'));
    };
    this.socket.once('drain', onDrain);
    this.once('close', onClose);
  }

  public writeData(data: Buffer): boolean {
    if (this.closed || this.socket.destroyed) return false;
    const pkt = Buffer.allocUnsafe(9 + data.length);
    pkt[0] = APF_CHANNEL_DATA;
    pkt.writeUInt32BE(this.recipientChannel, 1);
    pkt.writeUInt32BE(data.length, 5);
    data.copy(pkt, 9);
    return this.socket.write(pkt);
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.pendingWindowAdjustBytes = 0;
    if (!this.socket.destroyed) {
      const pkt = Buffer.allocUnsafe(5);
      pkt[0] = APF_CHANNEL_CLOSE;
      pkt.writeUInt32BE(this.recipientChannel, 1);
      try {
        this.socket.write(pkt);
      } catch {}
    }
    this.emit('close');
  }
}

interface CiraSession {
  socket: tls.TLSSocket;
  uuid: string | null;
  candidateDeviceId: string | null;
  deviceId: string | null;
  authenticated: boolean;
  remoteIp: string;
  connectedAt: string;
  lastActivityAt: string;
  rxBuf: Buffer;
  nextChannelId: number;
  channels: Map<number, CiraChannel>;
  pendingOpens: Map<number, { resolve: (ch: CiraChannel | null) => void; timer: ReturnType<typeof setTimeout> }>;
  preAuthTimer?: ReturnType<typeof setTimeout>;
}

function readU32String(buf: Buffer, offset: number): { value: string; nextOffset: number } | null {
  if (offset + 4 > buf.length) return null;
  const len = buf.readUInt32BE(offset);
  if (offset + 4 + len > buf.length) return null;
  return {
    value: buf.subarray(offset + 4, offset + 4 + len).toString('utf8'),
    nextOffset: offset + 4 + len
  };
}

function formatUuidBytes(b: Buffer): string {
  if (b.length < 16) return '';
  const hex = b.subarray(0, 16).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

class IntelAmtMpsServer {
  private server: tls.Server | null = null;
  private sessions = new Map<string, CiraSession>();
  private deviceToSessionKey = new Map<string, string>();
  private authFailuresByIp = new Map<string, { count: number; windowStart: number; blockedUntil: number }>();
  private listenPort = 0;
  private lastError: string | null = null;

  private isIpAuthBlocked(ip: string): boolean {
    if (!ip) return false;
    const rec = this.authFailuresByIp.get(ip);
    if (!rec) return false;
    const now = Date.now();
    if (rec.blockedUntil > now) return true;
    if (now - rec.windowStart > AUTH_FAILURE_WINDOW_MS && rec.blockedUntil <= now) {
      this.authFailuresByIp.delete(ip);
    }
    return false;
  }

  private recordAuthFailure(ip: string): void {
    if (!ip) return;
    const now = Date.now();
    if (this.authFailuresByIp.size > 1024) {
      for (const [k, v] of this.authFailuresByIp.entries()) {
        if (v.blockedUntil <= now && now - v.windowStart > AUTH_FAILURE_WINDOW_MS) {
          this.authFailuresByIp.delete(k);
        }
      }
    }
    const existing = this.authFailuresByIp.get(ip);
    if (!existing || now - existing.windowStart > AUTH_FAILURE_WINDOW_MS) {
      this.authFailuresByIp.set(ip, { count: 1, windowStart: now, blockedUntil: 0 });
      return;
    }
    existing.count += 1;
    if (existing.count >= AUTH_FAILURE_MAX_ATTEMPTS) {
      existing.blockedUntil = now + AUTH_FAILURE_BLOCK_MS;
    }
  }

  public async start(port: number, certPem: string, keyPem: string): Promise<{ running: boolean; port: number; error?: string }> {
    this.stop();
    this.lastError = null;
    try {
      // Server-side CIRA MPS TLS listener (authenticates Intel AMT devices via CIRA APF credentials, not client TLS certs).
      // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification
      const srv = tls.createServer(
        {
          cert: certPem,
          key: keyPem,
          minVersion: 'TLSv1.2',
          requestCert: false,
          rejectUnauthorized: false
        },
        (socket) => this.handleCiraSocket(socket)
      );

      return await new Promise((resolve) => {
        let settled = false;
        const onStartupError = (err: Error) => {
          this.lastError = err?.message || 'MPS TLS error';
          if (!settled) {
            settled = true;
            try {
              srv.close();
            } catch {}
            if (this.server === srv) {
              this.server = null;
            }
            this.listenPort = 0;
            resolve({ running: false, port: 0, error: this.lastError || undefined });
          }
        };

        srv.on('error', onStartupError);
        this.server = srv;

        srv.listen(port, '0.0.0.0', () => {
          if (settled) return;
          settled = true;
          const addr = srv.address();
          const boundPort = addr && typeof addr === 'object' ? addr.port : port;
          this.listenPort = boundPort;
          srv.removeListener('error', onStartupError);
          srv.on('error', (err) => {
            this.lastError = err?.message || 'MPS TLS error';
          });
          srv.on('close', () => {
            if (this.server === srv) {
              this.server = null;
              this.listenPort = 0;
            }
          });
          resolve({ running: true, port: boundPort });
        });
      });
    } catch (err: any) {
      this.lastError = err?.message || 'Failed to start MPS server';
      this.server = null;
      this.listenPort = 0;
      return { running: false, port: 0, error: this.lastError || undefined };
    }
  }

  public stop(): void {
    for (const s of this.sessions.values()) {
      for (const ch of Array.from(s.channels.values())) ch.close();
      s.channels.clear();
      for (const po of s.pendingOpens.values()) {
        clearTimeout(po.timer);
        po.resolve(null);
      }
      s.pendingOpens.clear();
      try {
        s.socket.destroy();
      } catch {}
    }
    this.sessions.clear();
    this.deviceToSessionKey.clear();
    if (this.server) {
      try {
        this.server.close();
      } catch {}
      this.server = null;
    }
    this.listenPort = 0;
  }

  public async syncFromDatabase(): Promise<{ running: boolean; port: number; error?: string }> {
    try {
      const row = db.prepare('SELECT * FROM settings WHERE id = 1').get() as any;
      if (!row) {
        this.stop();
        return { running: false, port: 0 };
      }
      let modules: Record<string, boolean> = {};
      try {
        modules = JSON.parse(row.enabled_modules_json || '{}');
      } catch {}

      if (!modules.intel_amt) {
        this.stop();
        return { running: false, port: 0 };
      }

      const fqdn = String(row.amt_mps_fqdn || '').trim();
      const port = Number(row.amt_mps_port || 4433);
      const certPem = String(row.amt_mps_tls_cert_pem || '').trim();
      const keyPem = row.amt_mps_tls_key_encrypted ? decryptVaultSecret(row.amt_mps_tls_key_encrypted) || '' : '';

      if (!fqdn || !certPem || !keyPem || port < 1 || port > 65535) {
        this.stop();
        return { running: false, port: 0, error: 'Missing MPS prerequisites' };
      }

      return await this.start(port, certPem, keyPem);
    } catch (err: any) {
      return { running: false, port: 0, error: err?.message || 'Failed syncing MPS state' };
    }
  }

  public getStatus(): {
    running: boolean;
    port: number;
    connectedClients: number;
    lastError: string | null;
    connectedDevices: Array<{ deviceId: string | null; uuid: string | null; remoteIp: string; connectedAt: string }>;
  } {
    return {
      running: Boolean(this.server && this.server.listening),
      port: this.listenPort,
      connectedClients: this.sessions.size,
      lastError: this.lastError,
      connectedDevices: Array.from(this.sessions.values()).map((s) => ({
        deviceId: s.deviceId,
        uuid: s.uuid,
        remoteIp: s.remoteIp,
        connectedAt: s.connectedAt
      }))
    };
  }

  public isDeviceConnected(deviceId: string): boolean {
    const key = this.deviceToSessionKey.get(deviceId);
    const sess = key ? this.sessions.get(key) : undefined;
    return Boolean(sess && sess.authenticated);
  }

  public async openCiraChannel(deviceId: string, targetPort: number, timeoutMs = 4000): Promise<CiraChannel | null> {
    const key = this.deviceToSessionKey.get(deviceId);
    const sess = key ? this.sessions.get(key) : undefined;
    if (!sess || !sess.authenticated || sess.socket.destroyed) return null;

    const senderChannel = sess.nextChannelId++;
    const channelType = Buffer.from('forwarded-tcpip', 'ascii');
    const addrBuf = Buffer.from('127.0.0.1', 'ascii');
    const origBuf = Buffer.from('127.0.0.1', 'ascii');

    const totalLen = 1 + 4 + channelType.length + 4 + 4 + 4 + 4 + addrBuf.length + 4 + 4 + origBuf.length + 4;
    const pkt = Buffer.allocUnsafe(totalLen);
    let p = 0;
    pkt[p++] = APF_CHANNEL_OPEN;
    pkt.writeUInt32BE(channelType.length, p); p += 4;
    channelType.copy(pkt, p); p += channelType.length;
    pkt.writeUInt32BE(senderChannel, p); p += 4;
    pkt.writeUInt32BE(32768, p); p += 4;
    pkt.writeUInt32BE(32768, p); p += 4;
    pkt.writeUInt32BE(addrBuf.length, p); p += 4;
    addrBuf.copy(pkt, p); p += addrBuf.length;
    pkt.writeUInt32BE(targetPort, p); p += 4;
    pkt.writeUInt32BE(origBuf.length, p); p += 4;
    origBuf.copy(pkt, p); p += origBuf.length;
    pkt.writeUInt32BE(49152, p);

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        sess.pendingOpens.delete(senderChannel);
        resolve(null);
      }, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
      sess.pendingOpens.set(senderChannel, { resolve, timer });
      try {
        sess.socket.write(pkt);
      } catch {
        clearTimeout(timer);
        sess.pendingOpens.delete(senderChannel);
        resolve(null);
      }
    });
  }

  private handleCiraSocket(socket: tls.TLSSocket): void {
    const remoteIp = String(socket.remoteAddress || '').replace(/^::ffff:/, '');
    if (this.sessions.size >= MAX_CONCURRENT_CIRA_SESSIONS || this.isIpAuthBlocked(remoteIp)) {
      try {
        socket.destroy();
      } catch {}
      return;
    }
    let preAuthFromIp = 0;
    for (const s of this.sessions.values()) {
      if (!s.authenticated && s.remoteIp === remoteIp) preAuthFromIp += 1;
    }
    if (preAuthFromIp >= 16) {
      try {
        socket.destroy();
      } catch {}
      return;
    }

    const key = crypto.randomUUID();
    const sess: CiraSession = {
      socket,
      uuid: null,
      candidateDeviceId: null,
      deviceId: null,
      authenticated: false,
      remoteIp,
      connectedAt: new Date().toISOString(),
      lastActivityAt: new Date().toISOString(),
      rxBuf: Buffer.alloc(0),
      nextChannelId: 1,
      channels: new Map(),
      pendingOpens: new Map()
    };
    sess.preAuthTimer = setTimeout(() => {
      if (!sess.authenticated) {
        try {
          socket.destroy();
        } catch {}
      }
    }, 15_000);
    if (typeof sess.preAuthTimer.unref === 'function') sess.preAuthTimer.unref();
    this.sessions.set(key, sess);

    try {
      socket.setKeepAlive(true, 30_000);
      socket.setTimeout(90_000, () => {
        try {
          socket.destroy();
        } catch {}
      });
    } catch {}

    const matched = db.prepare("SELECT id FROM devices WHERE ip_address = ? AND COALESCE(lifecycle_state, 'active') = 'active' LIMIT 1").get(remoteIp) as { id: string } | undefined;
    if (matched) {
      sess.candidateDeviceId = matched.id;
    }

    socket.on('data', (chunk: Buffer) => {
      sess.lastActivityAt = new Date().toISOString();
      if (sess.rxBuf.length + chunk.length > MAX_CIRA_RX_BUF) {
        try {
          socket.destroy();
        } catch {}
        return;
      }
      sess.rxBuf = Buffer.concat([sess.rxBuf, chunk]);
      this.processApfBuffer(key, sess);
    });

    const cleanup = () => {
      if (sess.preAuthTimer) {
        clearTimeout(sess.preAuthTimer);
        sess.preAuthTimer = undefined;
      }
      this.sessions.delete(key);
      if (sess.deviceId && this.deviceToSessionKey.get(sess.deviceId) === key) {
        this.deviceToSessionKey.delete(sess.deviceId);
        try {
          db.prepare('UPDATE devices SET intel_amt_reachable = 0 WHERE id = ?').run(sess.deviceId);
        } catch {}
      }
      for (const ch of Array.from(sess.channels.values())) ch.close();
      sess.channels.clear();
      for (const po of sess.pendingOpens.values()) {
        clearTimeout(po.timer);
        po.resolve(null);
      }
      sess.pendingOpens.clear();
    };

    socket.on('close', cleanup);
    socket.on('error', cleanup);
  }

  private processApfBuffer(sessionKey: string, sess: CiraSession): void {
    while (sess.rxBuf.length >= 1) {
      const cmd = sess.rxBuf[0];
      let consumed = 0;

      if (cmd === APF_PROTOCOLVERSION) {
        if (sess.rxBuf.length < 93) return;
        const uuid = formatUuidBytes(sess.rxBuf.subarray(17, 33));
        sess.uuid = uuid;
        if (uuid) {
          let dev = db
            .prepare("SELECT id FROM devices WHERE amt_uuid = ? AND COALESCE(lifecycle_state, 'active') = 'active' LIMIT 1")
            .get(uuid.toLowerCase()) as { id: string } | undefined;
          if (!dev) {
            dev = db
              .prepare("SELECT id FROM devices WHERE LOWER(hardware_details_json) LIKE ? AND COALESCE(lifecycle_state, 'active') = 'active' LIMIT 1")
              .get(`%${uuid.toLowerCase()}%`) as { id: string } | undefined;
          }
          if (dev) {
            sess.candidateDeviceId = dev.id;
          }
        }
        // Echo APF_PROTOCOLVERSION response (major=1, minor=0)
        const ack = Buffer.alloc(93, 0);
        ack[0] = APF_PROTOCOLVERSION;
        ack.writeUInt32BE(1, 1);
        ack.writeUInt32BE(0, 5);
        sess.socket.write(ack);
        consumed = 93;
      } else if (cmd === APF_SERVICE_REQUEST) {
        const svc = readU32String(sess.rxBuf, 1);
        if (!svc) return;
        const resp = Buffer.allocUnsafe(5 + Buffer.byteLength(svc.value));
        resp[0] = APF_SERVICE_ACCEPT;
        resp.writeUInt32BE(Buffer.byteLength(svc.value), 1);
        Buffer.from(svc.value, 'utf8').copy(resp, 5);
        sess.socket.write(resp);
        consumed = svc.nextOffset;
      } else if (cmd === APF_USERAUTH_REQUEST) {
        const usr = readU32String(sess.rxBuf, 1);
        if (!usr) return;
        const svc = readU32String(sess.rxBuf, usr.nextOffset);
        if (!svc) return;
        const method = readU32String(sess.rxBuf, svc.nextOffset);
        if (!method) return;
        consumed = method.nextOffset;
        let presentedPass = '';
        if (method.value === 'password') {
          if (consumed >= sess.rxBuf.length) return;
          consumed += 1;
          const pw = readU32String(sess.rxBuf, consumed);
          if (!pw) return;
          presentedPass = pw.value;
          consumed = pw.nextOffset;
        }

        // Authenticate strictly against per-device MEBx secret (never fall back to global enrollment secret)
        let authOk = false;
        if (method.value === 'password' && presentedPass && sess.candidateDeviceId && !this.isIpAuthBlocked(sess.remoteIp)) {
          const devSec = db
            .prepare('SELECT amt_mebx_password_encrypted FROM devices WHERE id = ?')
            .get(sess.candidateDeviceId) as { amt_mebx_password_encrypted?: string } | undefined;
          const mebxPlain = devSec?.amt_mebx_password_encrypted
            ? decryptVaultSecret(devSec.amt_mebx_password_encrypted)
            : '';
          if (mebxPlain && timingSafeStrEq(presentedPass, mebxPlain)) {
            authOk = true;
          }
        }

        if (!authOk) {
          this.recordAuthFailure(sess.remoteIp);
          const mBytes = Buffer.from('password', 'ascii');
          const failPkt = Buffer.allocUnsafe(6 + mBytes.length);
          failPkt[0] = APF_USERAUTH_FAILURE;
          failPkt.writeUInt32BE(mBytes.length, 1);
          mBytes.copy(failPkt, 5);
          failPkt[5 + mBytes.length] = 0;
          try {
            sess.socket.write(failPkt);
            sess.socket.destroy();
          } catch {}
          return;
        }

        this.authFailuresByIp.delete(sess.remoteIp);

        sess.authenticated = true;
        if (sess.preAuthTimer) {
          clearTimeout(sess.preAuthTimer);
          sess.preAuthTimer = undefined;
        }
        if (sess.candidateDeviceId) {
          const existingKey = this.deviceToSessionKey.get(sess.candidateDeviceId);
          if (existingKey && existingKey !== sessionKey) {
            const oldSess = this.sessions.get(existingKey);
            this.sessions.delete(existingKey);
            if (oldSess) {
              oldSess.deviceId = null;
              for (const ch of Array.from(oldSess.channels.values())) ch.close();
              oldSess.channels.clear();
              for (const po of oldSess.pendingOpens.values()) {
                clearTimeout(po.timer);
                po.resolve(null);
              }
              oldSess.pendingOpens.clear();
              try {
                oldSess.socket.destroy();
              } catch {}
            }
          }
          sess.deviceId = sess.candidateDeviceId;
          this.deviceToSessionKey.set(sess.candidateDeviceId, sessionKey);
          try {
            db.prepare('UPDATE devices SET intel_amt_reachable = 1, amt_provisioned = 1, amt_uuid = COALESCE(amt_uuid, ?) WHERE id = ?').run(
              sess.uuid ? sess.uuid.toLowerCase() : null,
              sess.candidateDeviceId
            );
          } catch {}
        }
        sess.socket.write(Buffer.from([APF_USERAUTH_SUCCESS]));
      } else if (cmd === APF_GLOBAL_REQUEST) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        const reqName = readU32String(sess.rxBuf, 1);
        if (!reqName || reqName.nextOffset + 1 > sess.rxBuf.length) return;
        const wantReply = sess.rxBuf[reqName.nextOffset];
        let p = reqName.nextOffset + 1;
        if (reqName.value === 'tcpip-forward' || reqName.value === 'cancel-tcpip-forward') {
          const bindAddr = readU32String(sess.rxBuf, p);
          if (!bindAddr || bindAddr.nextOffset + 4 > sess.rxBuf.length) return;
          const boundPort = sess.rxBuf.readUInt32BE(bindAddr.nextOffset);
          p = bindAddr.nextOffset + 4;
          if (wantReply) {
            const ok = Buffer.allocUnsafe(5);
            ok[0] = APF_REQUEST_SUCCESS;
            ok.writeUInt32BE(boundPort, 1);
            sess.socket.write(ok);
          }
        } else if (wantReply) {
          sess.socket.write(Buffer.from([APF_REQUEST_SUCCESS, 0, 0, 0, 0]));
        }
        consumed = p;
      } else if (cmd === APF_CHANNEL_OPEN) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        const chanType = readU32String(sess.rxBuf, 1);
        if (!chanType || chanType.nextOffset + 12 > sess.rxBuf.length) return;
        const peerChan = sess.rxBuf.readUInt32BE(chanType.nextOffset);
        const addr = readU32String(sess.rxBuf, chanType.nextOffset + 12);
        if (!addr || addr.nextOffset + 4 > sess.rxBuf.length) return;
        const origAddr = readU32String(sess.rxBuf, addr.nextOffset + 4);
        if (!origAddr || origAddr.nextOffset + 4 > sess.rxBuf.length) return;
        // Control plane does not accept inbound tunnel opens from AMT; reply with ADMINISTRATIVELY_PROHIBITED (1)
        const fail = Buffer.alloc(17, 0);
        fail[0] = APF_CHANNEL_OPEN_FAILURE;
        fail.writeUInt32BE(peerChan, 1);
        fail.writeUInt32BE(1, 5);
        try {
          sess.socket.write(fail);
        } catch {}
        consumed = origAddr.nextOffset + 4;
      } else if (cmd === APF_CHANNEL_OPEN_CONFIRMATION) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 17) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const sendChan = sess.rxBuf.readUInt32BE(5);
        const po = sess.pendingOpens.get(recChan);
        if (po) {
          clearTimeout(po.timer);
          sess.pendingOpens.delete(recChan);
          const ch = new CiraChannel(recChan, sess.socket);
          ch.recipientChannel = sendChan;
          ch.once('close', () => {
            sess.channels.delete(recChan);
          });
          sess.channels.set(recChan, ch);
          po.resolve(ch);
        }
        consumed = 17;
      } else if (cmd === APF_CHANNEL_OPEN_FAILURE) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 9) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const desc = readU32String(sess.rxBuf, 9);
        if (!desc) return;
        const lang = readU32String(sess.rxBuf, desc.nextOffset);
        if (!lang) return;
        const po = sess.pendingOpens.get(recChan);
        if (po) {
          clearTimeout(po.timer);
          sess.pendingOpens.delete(recChan);
          po.resolve(null);
        }
        consumed = lang.nextOffset;
      } else if (cmd === APF_CHANNEL_WINDOW_ADJUST) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 9) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const bytesToAdd = sess.rxBuf.readUInt32BE(5);
        const ch = sess.channels.get(recChan);
        if (ch) ch.windowSize += bytesToAdd;
        consumed = 9;
      } else if (cmd === APF_CHANNEL_DATA) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 9) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const dataLen = sess.rxBuf.readUInt32BE(5);
        if (sess.rxBuf.length < 9 + dataLen) return;
        const data = sess.rxBuf.subarray(9, 9 + dataLen);
        const ch = sess.channels.get(recChan);
        if (ch) {
          ch.emit('data', data);
          if (dataLen > 0 && !ch.closed && !sess.socket.destroyed) {
            if (ch.paused) {
              ch.pendingWindowAdjustBytes += dataLen;
            } else {
              const winAdj = Buffer.allocUnsafe(9);
              winAdj[0] = APF_CHANNEL_WINDOW_ADJUST;
              winAdj.writeUInt32BE(ch.recipientChannel, 1);
              winAdj.writeUInt32BE(dataLen, 5);
              try {
                sess.socket.write(winAdj);
              } catch {}
            }
          }
        }
        consumed = 9 + dataLen;
      } else if (cmd === APF_CHANNEL_EOF) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 5) return;
        consumed = 5;
      } else if (cmd === APF_CHANNEL_CLOSE) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 5) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const ch = sess.channels.get(recChan);
        if (ch) {
          sess.channels.delete(recChan);
          ch.close();
        }
        consumed = 5;
      } else if (cmd === APF_KEEPALIVE_REQUEST) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 5) return;
        const reply = Buffer.from(sess.rxBuf.subarray(0, 5));
        reply[0] = APF_KEEPALIVE_REPLY;
        try {
          sess.socket.write(reply);
        } catch {}
        consumed = 5;
      } else if (cmd === APF_KEEPALIVE_REPLY) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 5) return;
        consumed = 5;
      } else if (cmd === APF_KEEPALIVE_OPTIONS) {
        if (!sess.authenticated) {
          sess.socket.destroy();
          return;
        }
        if (sess.rxBuf.length < 9) return;
        consumed = 9;
      } else if (cmd === APF_DISCONNECT) {
        sess.rxBuf = Buffer.alloc(0);
        sess.socket.destroy();
        return;
      } else {
        // Unknown packet: clear buffer safely
        sess.rxBuf = Buffer.alloc(0);
        return;
      }

      if (consumed <= 0 || consumed > sess.rxBuf.length) break;
      sess.rxBuf = sess.rxBuf.subarray(consumed);
    }
  }
}

export const amtMpsServer = new IntelAmtMpsServer();

export async function connectAmtPort(
  deviceId: string,
  ipAddress: string | null | undefined,
  port: number,
  opts?: { useTls?: boolean; rejectUnauthorized?: boolean }
): Promise<{
  kind: 'cira' | 'tcp';
  write: (data: Buffer) => boolean;
  onData: (cb: (chunk: Buffer) => void) => void;
  onClose: (cb: () => void) => void;
  pause: () => void;
  resume: () => void;
  close: () => void;
} | null> {
  const useTls = Boolean(opts?.useTls || port === 16993 || port === 16995);
  const rejectUnauthorized = opts?.rejectUnauthorized ?? (process.env.VITRINE_AMT_TLS_REJECT_UNAUTHORIZED === 'true');

  if (amtMpsServer.isDeviceConnected(deviceId)) {
    const ch = await amtMpsServer.openCiraChannel(deviceId, port);
    if (ch) {
      if (!useTls) {
        return {
          kind: 'cira',
          write: (d) => ch.writeData(d),
          onData: (cb) => ch.on('data', cb),
          onClose: (cb) => ch.on('close', cb),
          pause: () => ch.pauseFlow(),
          resume: () => ch.resumeFlow(),
          close: () => ch.close()
        };
      }
      const duplex = new stream.Duplex({
        read() {},
        write(chunk, _enc, cb) {
          if (ch.isClosed()) {
            cb(new Error('CIRA channel closed'));
            return;
          }
          const ok = ch.writeData(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          if (ok) {
            cb(null);
          } else {
            ch.onceDrainOrClose(cb);
          }
        },
        destroy(_err, cb) {
          ch.close();
          cb(null);
        }
      });
      duplex.on('error', () => {
        ch.close();
      });
      ch.on('data', (d: Buffer) => duplex.push(d));
      ch.on('close', () => duplex.push(null));

      return new Promise((resolve) => {
        let settled = false;
        const tlsSock = tls.connect({ socket: duplex, rejectUnauthorized });
        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            tlsSock.destroy();
            ch.close();
            resolve(null);
          }
        }, 3500);
        if (typeof timer.unref === 'function') timer.unref();
        tlsSock.on('error', () => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            ch.close();
            resolve(null);
          } else {
            tlsSock.destroy();
            ch.close();
          }
        });
        tlsSock.once('secureConnect', () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({
            kind: 'cira',
            write: (d) => tlsSock.write(d),
            onData: (cb) => tlsSock.on('data', cb),
            onClose: (cb) => tlsSock.on('close', cb),
            pause: () => {
              ch.pauseFlow();
              tlsSock.pause();
            },
            resume: () => {
              tlsSock.resume();
              ch.resumeFlow();
            },
            close: () => {
              tlsSock.destroy();
              ch.close();
            }
          });
        });
      });
    }
  }

  const host = String(ipAddress || '').trim().replace(/^\[|\]$/g, '');
  if (!host) return null;

  const urlHost = net.isIP(host) === 6 ? `[${host}]` : host;
  // Enforce SSRF validation before dialing direct LAN AMT IP (H5)
  const safety = await validateOutboundHostSafety(`https://${urlHost}:${port}`, {
    allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
    allowPrivateLan: true
  });
  if (!safety.safe || !safety.resolvedAddresses?.length) {
    return null;
  }

  const pinnedHost = safety.resolvedAddresses[0];

  return new Promise((resolve) => {
    let settled = false;
    const sock = useTls
      ? tls.connect({
          host: pinnedHost,
          port,
          servername: net.isIP(host) === 0 ? host : undefined,
          rejectUnauthorized
        })
      : net.createConnection({ host: pinnedHost, port });
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        sock.destroy();
        resolve(null);
      }
    }, 3500);
    if (typeof timer.unref === 'function') timer.unref();
    sock.on('error', () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(null);
      } else {
        sock.destroy();
      }
    });
    sock.once(useTls ? 'secureConnect' : 'connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        kind: 'tcp',
        write: (d) => sock.write(d),
        onData: (cb) => sock.on('data', cb),
        onClose: (cb) => sock.on('close', cb),
        pause: () => sock.pause(),
        resume: () => sock.resume(),
        close: () => sock.destroy()
      });
    });
  });
}
