import crypto from 'crypto';
import { db } from '../../db/index.js';
import { decryptVaultSecret } from '../vault/index.js';
import { connectAmtPort } from './mpsServer.js';

// Intel AMT Redirection Protocol opcodes
const REDIR_START_SESSION = 0x10;
const REDIR_START_SESSION_REPLY = 0x11;
const REDIR_END_SESSION = 0x12;
const REDIR_AUTH_SESSION = 0x13;
const REDIR_AUTH_SESSION_REPLY = 0x14;

const SOL_START = 0x20;
const SOL_START_REPLY = 0x21;
const SOL_END = 0x22;
const SOL_DATA_TO_HOST = 0x28;
const SOL_CONTROLS_FROM_HOST = 0x29;
const SOL_DATA_FROM_HOST = 0x2a;
const SOL_HEARTBEAT = 0x2b;

type AmtSessionKind = 'KVMR' | 'SOL ';

function md5Hex(s: string): string {
  return crypto.createHash('md5').update(s, 'utf8').digest('hex');
}

function buildLenPrefixed(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  const len = Math.min(255, b.length);
  return Buffer.concat([Buffer.from([len]), b.subarray(0, len)]);
}

function parseLenPrefixed(buf: Buffer, offset: number): { value: string; next: number } | null {
  if (offset >= buf.length) return null;
  const len = buf[offset];
  if (offset + 1 + len > buf.length) return null;
  return {
    value: buf.subarray(offset + 1, offset + 1 + len).toString('utf8'),
    next: offset + 1 + len
  };
}

function buildAuthBasicPacket(username: string, password: string): Buffer {
  const payload = Buffer.concat([buildLenPrefixed(username), buildLenPrefixed(password)]);
  const pkt = Buffer.allocUnsafe(9 + payload.length);
  pkt[0] = REDIR_AUTH_SESSION;
  pkt[1] = 0x00;
  pkt[2] = 0x00;
  pkt[3] = 0x00;
  pkt[4] = 0x01; // Basic auth
  pkt.writeUInt32LE(payload.length, 5);
  payload.copy(pkt, 9);
  return pkt;
}

function buildAuthDigestProbePacket(): Buffer {
  const pkt = Buffer.alloc(9, 0);
  pkt[0] = REDIR_AUTH_SESSION;
  pkt[4] = 0x04; // Digest auth probe
  return pkt;
}

function buildAuthDigestResponsePacket(challengeBuf: Buffer, username: string, password: string): Buffer {
  let offset = 0;
  const realmP = parseLenPrefixed(challengeBuf, offset);
  offset = realmP ? realmP.next : offset;
  const nonceP = parseLenPrefixed(challengeBuf, offset);
  offset = nonceP ? nonceP.next : offset;
  const qopP = parseLenPrefixed(challengeBuf, offset);

  const realm = realmP?.value || 'Digest';
  const nonce = nonceP?.value || '';
  const qopRaw = qopP?.value || 'auth';
  const qop = qopRaw.split(',')[0].trim() || 'auth';
  const nc = '00000001';
  const cnonce = crypto.randomBytes(8).toString('hex');
  const uri = '/RedirectionService';

  const ha1 = md5Hex(`${username}:${realm}:${password}`);
  const ha2 = md5Hex(`POST:${uri}`);
  const response = qop
    ? md5Hex(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    : md5Hex(`${ha1}:${nonce}:${ha2}`);

  const payload = Buffer.concat([
    buildLenPrefixed(username),
    buildLenPrefixed(realm),
    buildLenPrefixed(nonce),
    buildLenPrefixed(cnonce),
    buildLenPrefixed(nc),
    buildLenPrefixed(qop),
    buildLenPrefixed(response),
    buildLenPrefixed(uri)
  ]);

  const pkt = Buffer.allocUnsafe(9 + payload.length);
  pkt[0] = REDIR_AUTH_SESSION;
  pkt[1] = 0x00;
  pkt[2] = 0x00;
  pkt[3] = 0x00;
  pkt[4] = 0x04;
  pkt.writeUInt32LE(payload.length, 5);
  payload.copy(pkt, 9);
  return pkt;
}

function buildStartSolPacket(): Buffer {
  const pkt = Buffer.alloc(24, 0);
  pkt[0] = SOL_START;
  pkt.writeUInt32LE(1000, 4); // maxTxBuffer
  pkt.writeUInt32LE(100, 8);  // txBufferTimeout (ms)
  pkt.writeUInt32LE(0, 12);   // txOverflowTimeout
  pkt.writeUInt32LE(5000, 16); // heartbeatInterval (ms)
  pkt.writeUInt32LE(100, 20); // fifoReceiveTimeout (ms)
  return pkt;
}

function buildSolDataPacket(textOrBuf: Buffer): Buffer {
  const len = Math.min(0xffff, textOrBuf.length);
  const pkt = Buffer.allocUnsafe(10 + len);
  pkt.fill(0, 0, 10);
  pkt[0] = SOL_DATA_TO_HOST;
  pkt.writeUInt16LE(len, 8);
  textOrBuf.copy(pkt, 10, 0, len);
  return pkt;
}

function buildSolBreakPacket(): Buffer {
  // Send serial break signal via AMT SOL ControlsToHost (0x29)
  const pkt = Buffer.alloc(9, 0);
  pkt[0] = SOL_CONTROLS_FROM_HOST;
  pkt[4] = 0x02; // Break assert control bit
  return pkt;
}

interface NegotiatedConn {
  dev: any;
  mebxPassword: string;
  conn: NonNullable<Awaited<ReturnType<typeof connectAmtPort>>>;
}

async function openAmtDeviceConn(
  socket: any,
  deviceId: string,
  label: string
): Promise<NegotiatedConn | null> {
  const dev = db
    .prepare('SELECT id, hostname, ip_address, amt_mebx_password_encrypted FROM devices WHERE id = ?')
    .get(deviceId) as any;

  if (!dev) {
    try {
      socket.send(JSON.stringify({ type: 'amt_status', state: 'error', detail: 'Device not found' }));
      socket.close(1008, 'Device not found');
    } catch {}
    return null;
  }

  const mebxPassword = dev.amt_mebx_password_encrypted
    ? decryptVaultSecret(dev.amt_mebx_password_encrypted) || ''
    : '';

  try {
    socket.send(
      JSON.stringify({
        type: 'amt_status',
        state: 'connecting',
        detail: `Connecting Intel AMT ${label} tunnel for ${dev.hostname} (port 16994)...`
      })
    );
  } catch {}

  const conn = await connectAmtPort(dev.id, dev.ip_address, 16994);
  if (!conn) {
    try {
      socket.send(
        JSON.stringify({
          type: 'amt_status',
          state: 'unavailable',
          detail: `Intel AMT port 16994 unreachable via CIRA MPS or ${dev.ip_address || 'LAN'}. Ensure CIRA is provisioned and Intel vPro redirection is enabled in MEBx.`
        })
      );
      socket.close(1011, 'AMT unreachable');
    } catch {}
    return null;
  }

  return { dev, mebxPassword, conn };
}

/**
 * Bridges Intel AMT KVM Redirection (port 16994 via CIRA or direct TCP)
 * through full Intel AMT StartSession/DigestAuth negotiation into raw RFB
 * framebuffer traffic over `/ws/amt-kvm/:deviceId`.
 */
export async function handleAmtKvmWebSocket(socket: any, deviceId: string): Promise<void> {
  const opened = await openAmtDeviceConn(socket, deviceId, 'KVMR');
  if (!opened) return;

  const { mebxPassword, conn } = opened;
  type KvmPhase = 'wait_start_reply' | 'wait_auth_challenge' | 'wait_auth_result' | 'rfb_live';
  let phase: KvmPhase = 'wait_start_reply';
  let rxBuf: Buffer = Buffer.alloc(0);
  let sentBasicFallback = false;

  const sendStatus = (state: string, detail: string) => {
    if (socket.readyState !== 1) return;
    try {
      socket.send(
        JSON.stringify({
          type: 'amt_status',
          state,
          transport: conn.kind,
          detail
        })
      );
    } catch {}
  };

  try {
    const startHdr = Buffer.from([REDIR_START_SESSION, 0x00, 0x00, 0x00, 0x4b, 0x56, 0x4d, 0x52]); // "KVMR"
    conn.write(startHdr);
    sendStatus('authenticating', `Negotiating Intel AMT KVMR redirection session via ${conn.kind.toUpperCase()}...`);
  } catch {
    conn.close();
    return;
  }

  conn.onData((chunk) => {
    if (phase === 'rfb_live') {
      if (socket.readyState === 1) {
        try {
          socket.send(chunk, { binary: true });
        } catch {}
      }
      return;
    }

    rxBuf = Buffer.concat([rxBuf, chunk]);

    // Support direct RFB proxy/test endpoints that emit "RFB ..." banner immediately
    if (phase === 'wait_start_reply' && rxBuf.length >= 4 && rxBuf.subarray(0, 4).toString('ascii') === 'RFB ') {
      phase = 'rfb_live';
      const initialRfb = rxBuf;
      rxBuf = Buffer.alloc(0);
      sendStatus('rfb_ready', `Direct RFB framebuffer stream active via ${conn.kind.toUpperCase()}`);
      if (socket.readyState === 1) {
        try {
          socket.send(initialRfb, { binary: true });
        } catch {}
      }
      return;
    }

    while (rxBuf.length > 0) {
      if (phase === 'wait_start_reply') {
        if (rxBuf.length < 13) return;
        if (rxBuf[0] !== REDIR_START_SESSION_REPLY) {
          sendStatus('error', `Unexpected AMT KVMR start opcode 0x${rxBuf[0].toString(16)}`);
          conn.close();
          return;
        }
        const status = rxBuf[1];
        rxBuf = rxBuf.subarray(13);
        if (status !== 0) {
          sendStatus('error', `Intel AMT rejected StartRedirectionSession (status=${status})`);
          conn.close();
          return;
        }
        if (!mebxPassword) {
          sendStatus('error', 'No MEBx password provisioned in Vitrine Vault for AMT redirection authentication.');
          conn.close();
          return;
        }
        phase = 'wait_auth_challenge';
        conn.write(buildAuthDigestProbePacket());
      } else if (phase === 'wait_auth_challenge' || phase === 'wait_auth_result') {
        if (rxBuf.length < 9) return;
        if (rxBuf[0] !== REDIR_AUTH_SESSION_REPLY) {
          sendStatus('error', `Unexpected AMT KVMR auth opcode 0x${rxBuf[0].toString(16)}`);
          conn.close();
          return;
        }
        const authStatus = rxBuf[1];
        const authType = rxBuf[4];
        const dataLen = rxBuf.readUInt32LE(5);
        if (rxBuf.length < 9 + dataLen) return;
        const payload = rxBuf.subarray(9, 9 + dataLen);
        rxBuf = rxBuf.subarray(9 + dataLen);

        if (authStatus === 0) {
          phase = 'rfb_live';
          const trailing = rxBuf;
          rxBuf = Buffer.alloc(0);
          sendStatus('rfb_ready', `Intel AMT Silicon KVMR RFB session authenticated via ${conn.kind.toUpperCase()}`);
          if (trailing.length > 0 && socket.readyState === 1) {
            try {
              socket.send(trailing, { binary: true });
            } catch {}
          }
          return;
        }

        if (phase === 'wait_auth_challenge' && authType === 0x04 && payload.length > 0) {
          phase = 'wait_auth_result';
          conn.write(buildAuthDigestResponsePacket(payload, 'admin', mebxPassword));
        } else if (!sentBasicFallback) {
          sentBasicFallback = true;
          phase = 'wait_auth_result';
          conn.write(buildAuthBasicPacket('admin', mebxPassword));
        } else {
          sendStatus('error', `Intel AMT KVMR authentication failed (status=${authStatus}). Verify MEBx credential.`);
          conn.close();
          return;
        }
      }
    }
  });

  conn.onClose(() => {
    try {
      if (socket.readyState === 1) {
        socket.send(JSON.stringify({ type: 'amt_status', state: 'closed', detail: 'AMT KVM tunnel closed by endpoint' }));
        socket.close(1000, 'AMT KVM closed');
      }
    } catch {}
  });

  socket.on('message', (raw: Buffer | string, isBinary?: boolean) => {
    if (isBinary || Buffer.isBuffer(raw)) {
      if (phase === 'rfb_live') {
        const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
        conn.write(buf);
      }
      return;
    }
    try {
      const str = Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw);
      const ctrl = JSON.parse(str);
      if (ctrl?.type === 'close') {
        try {
          conn.write(Buffer.from([REDIR_END_SESSION, 0, 0, 0]));
        } catch {}
        conn.close();
      }
    } catch {}
  });

  const cleanup = () => {
    try {
      conn.write(Buffer.from([REDIR_END_SESSION, 0, 0, 0]));
    } catch {}
    conn.close();
  };
  socket.on('close', cleanup);
  socket.on('error', cleanup);
}

/**
 * Bridges Intel AMT Serial-Over-LAN ("SOL ", port 16994 via CIRA or direct TCP)
 * into `@xterm/xterm` JSON frames over `/ws/amt-sol/:deviceId`.
 */
export async function handleAmtSolWebSocket(socket: any, deviceId: string): Promise<void> {
  const opened = await openAmtDeviceConn(socket, deviceId, 'SOL');
  if (!opened) return;

  const { mebxPassword, conn } = opened;
  type SolPhase = 'wait_start_reply' | 'wait_auth_challenge' | 'wait_auth_result' | 'wait_sol_start_reply' | 'sol_live';
  let phase: SolPhase = 'wait_start_reply';
  let rxBuf: Buffer = Buffer.alloc(0);
  let sentBasicFallback = false;

  const sendStatus = (state: string, detail: string) => {
    if (socket.readyState !== 1) return;
    try {
      socket.send(
        JSON.stringify({
          type: 'amt_status',
          state,
          transport: conn.kind,
          detail
        })
      );
    } catch {}
  };

  try {
    const startHdr = Buffer.from([REDIR_START_SESSION, 0x00, 0x00, 0x00, 0x53, 0x4f, 0x4c, 0x20]); // "SOL "
    conn.write(startHdr);
    sendStatus('authenticating', `Negotiating Intel AMT Serial-Over-LAN via ${conn.kind.toUpperCase()}...`);
  } catch {
    conn.close();
    return;
  }

  conn.onData((chunk) => {
    rxBuf = Buffer.concat([rxBuf, chunk]);

    while (rxBuf.length > 0) {
      if (phase === 'wait_start_reply') {
        if (rxBuf.length < 13) return;
        if (rxBuf[0] !== REDIR_START_SESSION_REPLY) {
          sendStatus('error', `Unexpected AMT SOL start opcode 0x${rxBuf[0].toString(16)}`);
          conn.close();
          return;
        }
        const status = rxBuf[1];
        rxBuf = rxBuf.subarray(13);
        if (status !== 0) {
          sendStatus('error', `Intel AMT rejected SOL session start (status=${status})`);
          conn.close();
          return;
        }
        if (!mebxPassword) {
          sendStatus('error', 'No MEBx password provisioned in Vitrine Vault for Intel AMT SOL.');
          conn.close();
          return;
        }
        phase = 'wait_auth_challenge';
        conn.write(buildAuthDigestProbePacket());
      } else if (phase === 'wait_auth_challenge' || phase === 'wait_auth_result') {
        if (rxBuf.length < 9) return;
        if (rxBuf[0] !== REDIR_AUTH_SESSION_REPLY) {
          sendStatus('error', `Unexpected AMT SOL auth opcode 0x${rxBuf[0].toString(16)}`);
          conn.close();
          return;
        }
        const authStatus = rxBuf[1];
        const authType = rxBuf[4];
        const dataLen = rxBuf.readUInt32LE(5);
        if (rxBuf.length < 9 + dataLen) return;
        const payload = rxBuf.subarray(9, 9 + dataLen);
        rxBuf = rxBuf.subarray(9 + dataLen);

        if (authStatus === 0) {
          phase = 'wait_sol_start_reply';
          conn.write(buildStartSolPacket());
          continue;
        }
        if (phase === 'wait_auth_challenge' && authType === 0x04 && payload.length > 0) {
          phase = 'wait_auth_result';
          conn.write(buildAuthDigestResponsePacket(payload, 'admin', mebxPassword));
        } else if (!sentBasicFallback) {
          sentBasicFallback = true;
          phase = 'wait_auth_result';
          conn.write(buildAuthBasicPacket('admin', mebxPassword));
        } else {
          sendStatus('error', `Intel AMT SOL authentication failed (status=${authStatus}).`);
          conn.close();
          return;
        }
      } else if (phase === 'wait_sol_start_reply') {
        if (rxBuf.length < 23) return;
        if (rxBuf[0] !== SOL_START_REPLY) {
          sendStatus('error', `Unexpected AMT StartSOLReply opcode 0x${rxBuf[0].toString(16)}`);
          conn.close();
          return;
        }
        const status = rxBuf[1];
        rxBuf = rxBuf.subarray(23);
        if (status !== 0) {
          sendStatus('error', `Intel AMT StartSOL failed (status=${status}). Enable SOL in MEBx.`);
          conn.close();
          return;
        }
        phase = 'sol_live';
        sendStatus('connected', `Intel AMT Serial-Over-LAN console active via ${conn.kind.toUpperCase()}`);
      } else if (phase === 'sol_live') {
        const op = rxBuf[0];
        if (op === SOL_DATA_FROM_HOST) {
          if (rxBuf.length < 10) return;
          const payloadLen = rxBuf.readUInt16LE(8);
          if (rxBuf.length < 10 + payloadLen) return;
          const text = rxBuf.subarray(10, 10 + payloadLen).toString('utf8');
          rxBuf = rxBuf.subarray(10 + payloadLen);
          if (socket.readyState === 1) {
            try {
              socket.send(JSON.stringify({ type: 'data', data: text }));
            } catch {}
          }
        } else if (op === SOL_HEARTBEAT) {
          if (rxBuf.length < 8) return;
          const echo = rxBuf.subarray(0, 8);
          rxBuf = rxBuf.subarray(8);
          try {
            conn.write(echo);
          } catch {}
        } else if (op === SOL_CONTROLS_FROM_HOST) {
          if (rxBuf.length < 9) return;
          rxBuf = rxBuf.subarray(9);
        } else if (op === SOL_END || op === REDIR_END_SESSION) {
          rxBuf = Buffer.alloc(0);
          conn.close();
          return;
        } else {
          rxBuf = rxBuf.subarray(1);
        }
      }
    }
  });

  conn.onClose(() => {
    try {
      if (socket.readyState === 1) {
        socket.send(JSON.stringify({ type: 'amt_status', state: 'closed', detail: 'AMT SOL console closed by endpoint' }));
        socket.close(1000, 'AMT SOL closed');
      }
    } catch {}
  });

  socket.on('message', (raw: Buffer | string) => {
    if (phase !== 'sol_live') return;
    try {
      const str = Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw);
      const msg = JSON.parse(str);
      if (msg?.type === 'data' && typeof msg.data === 'string' && msg.data.length > 0) {
        conn.write(buildSolDataPacket(Buffer.from(msg.data, 'utf8')));
      } else if (msg?.type === 'break') {
        conn.write(buildSolBreakPacket());
      } else if (msg?.type === 'ctrl_alt_del') {
        // Common ANSI ESC sequence or Ctrl+Alt+Del notification over serial BIOS
        conn.write(buildSolDataPacket(Buffer.from('\x1b[3~', 'utf8')));
      }
    } catch {}
  });

  const cleanup = () => {
    try {
      conn.write(Buffer.from([SOL_END, 0, 0, 0, 0, 0, 0, 0]));
    } catch {}
    conn.close();
  };
  socket.on('close', cleanup);
  socket.on('error', cleanup);
}

void (({} as unknown) as AmtSessionKind);
