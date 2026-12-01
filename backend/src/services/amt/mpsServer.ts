import tls from 'tls';
import net from 'net';
import crypto from 'crypto';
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
const APF_CHANNEL_CLOSE = 97;
const APF_PROTOCOLVERSION = 192;

export class CiraChannel extends EventEmitter {
  public readonly senderChannel: number;
  public recipientChannel = 0;
  public windowSize = 32768;
  public closed = false;
  private socket: tls.TLSSocket;

  constructor(senderChannel: number, socket: tls.TLSSocket) {
    super();
    this.senderChannel = senderChannel;
    this.socket = socket;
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
  private listenPort = 0;
  private lastError: string | null = null;

  public start(port: number, certPem: string, keyPem: string): { running: boolean; port: number; error?: string } {
    this.stop();
    this.lastError = null;
    try {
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

      srv.on('error', (err) => {
        this.lastError = err?.message || 'MPS TLS error';
      });

      srv.listen(port, '0.0.0.0', () => {
        this.listenPort = port;
      });

      this.server = srv;
      this.listenPort = port;
      return { running: true, port };
    } catch (err: any) {
      this.lastError = err?.message || 'Failed to start MPS server';
      this.server = null;
      this.listenPort = 0;
      return { running: false, port: 0, error: this.lastError || undefined };
    }
  }

  public stop(): void {
    for (const s of this.sessions.values()) {
      for (const ch of s.channels.values()) ch.close();
      for (const po of s.pendingOpens.values()) {
        clearTimeout(po.timer);
        po.resolve(null);
      }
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

  public syncFromDatabase(): { running: boolean; port: number; error?: string } {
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

      return this.start(port, certPem, keyPem);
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
      running: Boolean(this.server),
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
    const key = crypto.randomUUID();
    const remoteIp = String(socket.remoteAddress || '').replace(/^::ffff:/, '');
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
      this.sessions.delete(key);
      if (sess.deviceId && this.deviceToSessionKey.get(sess.deviceId) === key) {
        this.deviceToSessionKey.delete(sess.deviceId);
        try {
          db.prepare('UPDATE devices SET intel_amt_reachable = 0 WHERE id = ?').run(sess.deviceId);
        } catch {}
      }
      for (const ch of sess.channels.values()) ch.close();
      for (const po of sess.pendingOpens.values()) {
        clearTimeout(po.timer);
        po.resolve(null);
      }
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

        // Authenticate against device MEBx secret or MPS enrollment secret BEFORE binding session (C2)
        let authOk = false;
        if (method.value === 'password' && presentedPass) {
          if (sess.candidateDeviceId) {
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
            const settingsRow = db
              .prepare('SELECT agent_enrollment_secret FROM settings WHERE id = 1')
              .get() as { agent_enrollment_secret?: string } | undefined;
            const enrollSecret = settingsRow?.agent_enrollment_secret
              ? decryptVaultSecret(settingsRow.agent_enrollment_secret)
              : '';
            if (enrollSecret && timingSafeStrEq(presentedPass, enrollSecret)) {
              authOk = true;
            }
          }
        }

        if (!authOk) {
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

        sess.authenticated = true;
        if (sess.candidateDeviceId) {
          const existingKey = this.deviceToSessionKey.get(sess.candidateDeviceId);
          if (!existingKey || !this.sessions.has(existingKey) || existingKey === sessionKey) {
            sess.deviceId = sess.candidateDeviceId;
            this.deviceToSessionKey.set(sess.candidateDeviceId, sessionKey);
            try {
              db.prepare('UPDATE devices SET intel_amt_reachable = 1, amt_provisioned = 1, amt_uuid = COALESCE(amt_uuid, ?) WHERE id = ?').run(
                sess.uuid ? sess.uuid.toLowerCase() : null,
                sess.candidateDeviceId
              );
            } catch {}
          }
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
      } else if (cmd === APF_CHANNEL_OPEN_CONFIRMATION) {
        if (sess.rxBuf.length < 17) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const sendChan = sess.rxBuf.readUInt32BE(5);
        const po = sess.pendingOpens.get(recChan);
        if (po) {
          clearTimeout(po.timer);
          sess.pendingOpens.delete(recChan);
          const ch = new CiraChannel(recChan, sess.socket);
          ch.recipientChannel = sendChan;
          sess.channels.set(recChan, ch);
          po.resolve(ch);
        }
        consumed = 17;
      } else if (cmd === APF_CHANNEL_OPEN_FAILURE) {
        if (sess.rxBuf.length < 9) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const po = sess.pendingOpens.get(recChan);
        if (po) {
          clearTimeout(po.timer);
          sess.pendingOpens.delete(recChan);
          po.resolve(null);
        }
        const desc = readU32String(sess.rxBuf, 13);
        consumed = desc ? desc.nextOffset + 4 : 9;
      } else if (cmd === APF_CHANNEL_WINDOW_ADJUST) {
        if (sess.rxBuf.length < 9) return;
        consumed = 9;
      } else if (cmd === APF_CHANNEL_DATA) {
        if (sess.rxBuf.length < 9) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const dataLen = sess.rxBuf.readUInt32BE(5);
        if (sess.rxBuf.length < 9 + dataLen) return;
        const data = sess.rxBuf.subarray(9, 9 + dataLen);
        const ch = sess.channels.get(recChan);
        if (ch) ch.emit('data', data);
        consumed = 9 + dataLen;
      } else if (cmd === APF_CHANNEL_CLOSE) {
        if (sess.rxBuf.length < 5) return;
        const recChan = sess.rxBuf.readUInt32BE(1);
        const ch = sess.channels.get(recChan);
        if (ch) {
          sess.channels.delete(recChan);
          ch.close();
        }
        consumed = 5;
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

export async function connectAmtPort(deviceId: string, ipAddress: string | null | undefined, port: number): Promise<{
  kind: 'cira' | 'tcp';
  write: (data: Buffer) => boolean;
  onData: (cb: (chunk: Buffer) => void) => void;
  onClose: (cb: () => void) => void;
  close: () => void;
} | null> {
  if (amtMpsServer.isDeviceConnected(deviceId)) {
    const ch = await amtMpsServer.openCiraChannel(deviceId, port);
    if (ch) {
      return {
        kind: 'cira',
        write: (d) => ch.writeData(d),
        onData: (cb) => ch.on('data', cb),
        onClose: (cb) => ch.on('close', cb),
        close: () => ch.close()
      };
    }
  }

  const host = String(ipAddress || '').trim();
  if (!host) return null;

  // Enforce SSRF validation before dialing direct LAN AMT IP (H5)
  const safety = await validateOutboundHostSafety(`https://${host}:${port}`, {
    allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
    allowPrivateLan: true
  });
  if (!safety.safe) {
    return null;
  }

  return new Promise((resolve) => {
    const sock = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      sock.destroy();
      resolve(null);
    }, 3500);
    sock.once('connect', () => {
      clearTimeout(timer);
      resolve({
        kind: 'tcp',
        write: (d) => sock.write(d),
        onData: (cb) => sock.on('data', cb),
        onClose: (cb) => sock.on('close', cb),
        close: () => sock.destroy()
      });
    });
    sock.once('error', () => {
      clearTimeout(timer);
      resolve(null);
    });
  });
}
