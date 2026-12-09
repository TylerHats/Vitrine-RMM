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
const MAX_REDIR_RX_BUF = 2 * 1024 * 1024;
const MAX_WS_BUFFERED_BYTES = 2 * 1024 * 1024;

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

function buildSolBreakPacket(assertBreak = true): Buffer {
  // Send serial break signal via AMT SOL ControlsToHost (0x29):
  // Control bits (uint32 LE at offset 4): RTS=0x01, DTR=0x02, BREAK=0x04
  const pkt = Buffer.alloc(9, 0);
  pkt[0] = SOL_CONTROLS_FROM_HOST;
  pkt.writeUInt32LE(assertBreak ? 0x04 : 0x00, 4);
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
  label: string,
  isAborted: () => boolean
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

  const preferTls = process.env.VITRINE_AMT_TLS === 'true';
  const candidatePorts = preferTls ? [16995, 16994] : [16994, 16995];

  try {
    socket.send(
      JSON.stringify({
        type: 'amt_status',
        state: 'connecting',
        detail: `Connecting Intel AMT ${label} tunnel for ${dev.hostname} (port ${candidatePorts[0]})...`
      })
    );
  } catch {}

  let conn: NonNullable<Awaited<ReturnType<typeof connectAmtPort>>> | null = null;
  for (const redirPort of candidatePorts) {
    if (isAborted() || socket.readyState >= 2) {
      return null;
    }
    const attempt = await connectAmtPort(dev.id, dev.ip_address, redirPort, { useTls: redirPort === 16995 });
    if (attempt) {
      if (isAborted() || socket.readyState >= 2) {
        attempt.close();
        return null;
      }
      conn = attempt;
      break;
    }
  }

  if (!conn) {
    try {
      if (socket.readyState === 1) {
        socket.send(
          JSON.stringify({
            type: 'amt_status',
            state: 'unavailable',
            detail: `Unable to reach Intel vPro hardware on ${dev.hostname}. Verify out-of-band management is provisioned and enabled.`
          })
        );
        socket.close(1011, 'AMT unreachable');
      }
    } catch {}
    return null;
  }

  return { dev, mebxPassword, conn };
}

/**
 * Bridges Intel AMT KVM Redirection (port 16994/16995 via CIRA or direct TCP)
 * through full Intel AMT StartSession/DigestAuth negotiation into raw RFB
 * framebuffer traffic over `/ws/amt-kvm/:deviceId`.
 */
export async function handleAmtKvmWebSocket(socket: any, deviceId: string): Promise<void> {
  let wsClosed = socket.readyState >= 2;
  const earlyAbort = () => {
    wsClosed = true;
  };
  socket.on('close', earlyAbort);
  socket.on('error', earlyAbort);
  if (wsClosed) {
    socket.removeListener?.('close', earlyAbort);
    socket.removeListener?.('error', earlyAbort);
    return;
  }

  const opened = await openAmtDeviceConn(socket, deviceId, 'KVMR', () => wsClosed);
  socket.removeListener?.('close', earlyAbort);
  socket.removeListener?.('error', earlyAbort);
  if (!opened) return;
  if (wsClosed || socket.readyState >= 2) {
    opened.conn.close();
    return;
  }

  const { mebxPassword, conn } = opened;
  type KvmPhase = 'wait_start_reply' | 'wait_auth_challenge' | 'wait_auth_result' | 'rfb_live';
  let phase: KvmPhase = 'wait_start_reply';
  let rxBuf: Buffer = Buffer.alloc(0);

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

  let backpressurePaused = false;
  let drainPollTimer: ReturnType<typeof setInterval> | null = null;

  const clearDrainPoll = () => {
    if (drainPollTimer) {
      clearInterval(drainPollTimer);
      drainPollTimer = null;
    }
    if (backpressurePaused) {
      backpressurePaused = false;
      conn.resume();
    }
  };

  const applyWsBackpressureIfNeeded = () => {
    if (typeof socket.bufferedAmount !== 'number' || socket.bufferedAmount <= MAX_WS_BUFFERED_BYTES) {
      return;
    }
    if (!backpressurePaused) {
      backpressurePaused = true;
      conn.pause();
    }
    if (!drainPollTimer) {
      drainPollTimer = setInterval(() => {
        if (socket.readyState !== 1) {
          clearDrainPoll();
          return;
        }
        const buffered = typeof socket.bufferedAmount === 'number' ? socket.bufferedAmount : 0;
        if (buffered <= MAX_WS_BUFFERED_BYTES / 2) {
          clearDrainPoll();
        }
      }, 25);
      if (typeof drainPollTimer.unref === 'function') drainPollTimer.unref();
    }
  };

  conn.onData((chunk) => {
    if (phase === 'rfb_live') {
      if (socket.readyState === 1) {
        try {
          socket.send(chunk, { binary: true });
          applyWsBackpressureIfNeeded();
        } catch {}
      }
      return;
    }

    if (rxBuf.length + chunk.length > MAX_REDIR_RX_BUF) {
      conn.close();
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
        } else {
          sendStatus('error', `Intel AMT KVMR Digest authentication failed (status=${authStatus}). Verify MEBx credential.`);
          conn.close();
          return;
        }
      }
    }
  });

  conn.onClose(() => {
    clearDrainPoll();
    try {
      if (socket.readyState === 1) {
        socket.send(JSON.stringify({ type: 'amt_status', state: 'closed', detail: 'AMT KVM tunnel closed by endpoint' }));
        socket.close(1000, 'AMT KVM closed');
      }
    } catch {}
  });

  socket.on('message', (raw: Buffer | string, isBinary?: boolean) => {
    if (isBinary) {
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
    clearDrainPoll();
    try {
      conn.write(Buffer.from([REDIR_END_SESSION, 0, 0, 0]));
    } catch {}
    conn.close();
  };
  socket.on('close', cleanup);
  socket.on('error', cleanup);
}

/**
 * Bridges Intel AMT Serial-Over-LAN ("SOL ", port 16994/16995 via CIRA or direct TCP)
 * into `@xterm/xterm` JSON frames over `/ws/amt-sol/:deviceId`.
 */
export async function handleAmtSolWebSocket(socket: any, deviceId: string): Promise<void> {
  let wsClosed = socket.readyState >= 2;
  const earlyAbort = () => {
    wsClosed = true;
  };
  socket.on('close', earlyAbort);
  socket.on('error', earlyAbort);
  if (wsClosed) {
    socket.removeListener?.('close', earlyAbort);
    socket.removeListener?.('error', earlyAbort);
    return;
  }

  const opened = await openAmtDeviceConn(socket, deviceId, 'SOL', () => wsClosed);
  socket.removeListener?.('close', earlyAbort);
  socket.removeListener?.('error', earlyAbort);
  if (!opened) return;
  if (wsClosed || socket.readyState >= 2) {
    opened.conn.close();
    return;
  }

  const { mebxPassword, conn } = opened;
  type SolPhase = 'wait_start_reply' | 'wait_auth_challenge' | 'wait_auth_result' | 'wait_sol_start_reply' | 'sol_live';
  let phase: SolPhase = 'wait_start_reply';
  let rxBuf: Buffer = Buffer.alloc(0);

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
    if (rxBuf.length + chunk.length > MAX_REDIR_RX_BUF) {
      conn.close();
      return;
    }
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
        } else {
          sendStatus('error', `Intel AMT SOL Digest authentication failed (status=${authStatus}).`);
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

  let solBreakReleaseTimer: ReturnType<typeof setTimeout> | null = null;
  let solClosed = false;

  conn.onClose(() => {
    solClosed = true;
    if (solBreakReleaseTimer) {
      clearTimeout(solBreakReleaseTimer);
      solBreakReleaseTimer = null;
    }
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
        conn.write(buildSolBreakPacket(true));
        if (solBreakReleaseTimer) clearTimeout(solBreakReleaseTimer);
        solBreakReleaseTimer = setTimeout(() => {
          solBreakReleaseTimer = null;
          if (!solClosed) {
            try {
              conn.write(buildSolBreakPacket(false));
            } catch {}
          }
        }, 200);
        if (typeof solBreakReleaseTimer.unref === 'function') solBreakReleaseTimer.unref();
      } else if (msg?.type === 'ctrl_alt_del') {
        // VT100+ / Intel AMT BIOS SOL Ctrl+Alt+Del reboot sequence: ESC R ESC r ESC R
        conn.write(buildSolDataPacket(Buffer.from([0x1b, 0x52, 0x1b, 0x72, 0x1b, 0x52])));
      }
    } catch {}
  });

  const cleanup = () => {
    solClosed = true;
    if (solBreakReleaseTimer) {
      clearTimeout(solBreakReleaseTimer);
      solBreakReleaseTimer = null;
    }
    try {
      conn.write(Buffer.from([SOL_END, 0, 0, 0, 0, 0, 0, 0]));
    } catch {}
    conn.close();
  };
  socket.on('close', cleanup);
  socket.on('error', cleanup);
}

void (({} as unknown) as AmtSessionKind);
