import { db } from '../../db/index.js';
import { connectAmtPort } from './mpsServer.js';

/**
 * Bridges Intel AMT KVM Redirection (port 16994 via CIRA or direct TCP)
 * cleanly to an authenticated browser WebSocket over `/ws/amt-kvm/:deviceId`.
 */
export async function handleAmtKvmWebSocket(socket: any, deviceId: string): Promise<void> {
  const dev = db
    .prepare('SELECT id, hostname, ip_address, amt_mebx_password_encrypted FROM devices WHERE id = ?')
    .get(deviceId) as any;

  if (!dev) {
    try {
      socket.send(JSON.stringify({ type: 'amt_status', state: 'error', detail: 'Device not found' }));
      socket.close(1008, 'Device not found');
    } catch {}
    return;
  }

  try {
    socket.send(
      JSON.stringify({
        type: 'amt_status',
        state: 'connecting',
        detail: `Connecting Intel AMT KVM Redirection tunnel for ${dev.hostname} (port 16994)...`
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
          detail: `Intel AMT KVM port 16994 unreachable via CIRA MPS or ${dev.ip_address || 'LAN'}. Ensure CIRA is provisioned and Intel vPro KVM is enabled in MEBx.`
        })
      );
      socket.close(1011, 'AMT KVM unreachable');
    } catch {}
    return;
  }

  try {
    // Send Intel AMT Redirection Protocol Start KVM Redirection header (session type "KVMR")
    const startHdr = Buffer.from([0x10, 0x00, 0x00, 0x00, 0x4b, 0x56, 0x4d, 0x52]);
    conn.write(startHdr);
    socket.send(
      JSON.stringify({
        type: 'amt_status',
        state: 'connected',
        transport: conn.kind,
        detail: `Intel AMT Redirection KVMR active via ${conn.kind.toUpperCase()}`
      })
    );
  } catch {
    conn.close();
    return;
  }

  conn.onData((chunk) => {
    if (socket.readyState !== 1) return;
    try {
      socket.send(chunk, { binary: true });
    } catch {}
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
      const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      conn.write(buf);
    }
  });

  const cleanup = () => {
    conn.close();
  };
  socket.on('close', cleanup);
  socket.on('error', cleanup);
}
