import React, { useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { RefreshCw, Cpu, Zap, ShieldAlert } from 'lucide-react';
import { dispatchDeviceAmtPower, fetchWsTicket } from '../services/api.js';

interface AmtSolTerminalProps {
  deviceId: string;
  hostname: string;
  amtToken?: string | null;
  initialReconnectAttempt?: number;
  onReconnectAttemptChange?: (attempt: number) => void;
  onRequestFreshToken?: () => void;
}

/**
 * Hardware Serial-Over-LAN (SOL) terminal bridged via `/ws/amt-sol/:deviceId`
 * to `@xterm/xterm` for BIOS Setup, EFI shells, and headless serial recovery.
 */
export const AmtSolTerminal: React.FC<AmtSolTerminalProps> = ({
  deviceId,
  hostname,
  amtToken,
  initialReconnectAttempt = 0,
  onReconnectAttemptChange,
  onRequestFreshToken
}) => {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const onRequestFreshTokenRef = useRef(onRequestFreshToken);
  const onReconnectAttemptChangeRef = useRef(onReconnectAttemptChange);
  const initialAttemptRef = useRef(initialReconnectAttempt);
  useEffect(() => {
    onRequestFreshTokenRef.current = onRequestFreshToken;
    onReconnectAttemptChangeRef.current = onReconnectAttemptChange;
    initialAttemptRef.current = initialReconnectAttempt;
  }, [onRequestFreshToken, onReconnectAttemptChange, initialReconnectAttempt]);
  const [retrySeq, setRetrySeq] = useState(0);
  const [bootingBios, setBootingBios] = useState(false);
  const [solStatus, setSolStatus] = useState<{ state: string; transport: string; detail: string }>({
    state: 'connecting',
    transport: 'CIRA / TCP',
    detail: `Opening Intel AMT Serial-Over-LAN session for ${hostname}...`
  });

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    let cancelled = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let reconnectAttempt = Math.max(0, initialAttemptRef.current || 0);

    setSolStatus({
      state: 'connecting',
      transport: 'CIRA / TCP',
      detail: `Opening Intel AMT Serial-Over-LAN session for ${hostname}...`
    });

    const term = new XTerm({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: '#070b14',
        foreground: '#e2e8f0',
        cursor: '#38bdf8'
      },
      convertEol: true
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    container.innerHTML = '';
    term.open(container);
    try {
      fitAddon.fit();
    } catch {
      // Ignore fit timing errors while container mounts
    }
    termRef.current = term;

    term.writeln(`\x1b[36m[Serial Console]\x1b[0m Connecting to ${hostname}...`);

    const onDataDisp = term.onData((data) => {
      const activeWs = wsRef.current;
      if (activeWs && activeWs.readyState === WebSocket.OPEN) {
        activeWs.send(JSON.stringify({ type: 'data', data }));
      }
    });

    const ro = new ResizeObserver(() => {
      try {
        fitAddon.fit();
      } catch {
        // Ignore fit errors during resize transitions
      }
    });
    ro.observe(container);

    const connectSol = async () => {
      const queryParts: string[] = [];
      try {
        const tk = await fetchWsTicket();
        if (tk?.ticket) queryParts.push(`ticket=${encodeURIComponent(tk.ticket)}`);
      } catch {
        // Continue without ticket if fetch fails; server handles auth enforcement
      }
      if (amtToken) {
        queryParts.push(`amtToken=${encodeURIComponent(amtToken)}`);
      }
      if (cancelled) return;

      const query = queryParts.length > 0 ? `?${queryParts.join('&')}` : '';
      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${wsProto}//${window.location.host}/ws/amt-sol/${encodeURIComponent(deviceId)}${query}`);
      wsRef.current = ws;

      ws.onopen = () => {
        if (!cancelled) {
          reconnectAttempt = 0;
          onReconnectAttemptChangeRef.current?.(0);
        }
      };

      ws.onmessage = (ev) => {
        if (cancelled) return;
        if (typeof ev.data === 'string') {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'data' && typeof msg.data === 'string') {
              // Strip potentially hazardous OSC sequences (clipboard OSC 52, title/hyperlink spoofing)
              // eslint-disable-next-line no-control-regex
              const safeData = msg.data.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '');
              term.write(safeData);
            } else if (msg.type === 'amt_status') {
              const st = String(msg.state || 'info');
              const dt = String(msg.detail || '');
              if (st === 'connected') {
                reconnectAttempt = 0;
                onReconnectAttemptChangeRef.current?.(0);
              }
              setSolStatus({
                state: st,
                transport: msg.transport ? String(msg.transport).toUpperCase() : 'Out-of-Band',
                detail: dt
              });
              if (dt) {
                const color = st === 'connected' ? '32' : st === 'error' || st === 'unavailable' ? '31' : '36';
                term.writeln(`\r\n\x1b[${color}m[Serial Console]\x1b[0m ${dt}`);
              }
            }
          } catch {
            // Ignore malformed JSON frames
          }
        }
      };

      ws.onerror = () => {
        if (!cancelled) {
          setSolStatus((prev) => ({
            ...prev,
            state: 'unavailable',
            detail: prev.detail || 'Serial console connection error.'
          }));
        }
      };

      ws.onclose = (ev) => {
        if (cancelled) return;
        wsRef.current = null;
        if (ev.code === 1000 || ev.code === 1008) {
          setSolStatus((prev) => ({
            ...prev,
            state: 'disconnected',
            detail: ev.reason || 'Serial console connection closed.'
          }));
          return;
        }
        const delayMs = Math.min(30000, 1000 * Math.pow(2, reconnectAttempt));
        reconnectAttempt += 1;
        onReconnectAttemptChangeRef.current?.(reconnectAttempt);
        setSolStatus((prev) => ({
          ...prev,
          state: 'disconnected',
          detail: `Serial console disconnected. Reconnecting in ${Math.round(delayMs / 1000)}s...`
        }));
        reconnectTimer = setTimeout(() => {
          if (!cancelled) {
            setSolStatus((prev) => ({ ...prev, state: 'connecting' }));
            if (onRequestFreshTokenRef.current) {
              onRequestFreshTokenRef.current();
            } else {
              void connectSol();
            }
          }
        }, delayMs);
      };
    };

    void connectSol();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      onDataDisp.dispose();
      ro.disconnect();
      wsRef.current = null;
      try {
        ws?.close(1000, 'SOL terminal closed');
      } catch {
        // Ignore close errors during unmount
      }
      try {
        term.dispose();
      } catch {
        // Ignore terminal disposal errors
      }
    };
  }, [deviceId, hostname, retrySeq, amtToken]);

  const handleSendBreak = () => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'break' }));
      termRef.current?.writeln('\r\n\x1b[33m[Serial Console]\x1b[0m Sent serial BREAK signal.');
    }
  };

  const handleSendCad = () => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'ctrl_alt_del' }));
      termRef.current?.writeln('\r\n\x1b[33m[Serial Console]\x1b[0m Sent serial reboot sequence.');
    }
  };

  const handleBootBiosSol = async () => {
    setBootingBios(true);
    try {
      const res = await dispatchDeviceAmtPower(deviceId, 'boot_sol');
      termRef.current?.writeln(
        `\r\n\x1b[${res.success ? '32' : '31'}m[Hardware Power]\x1b[0m ${res.detail || res.error || 'Boot-to-BIOS requested'}`
      );
    } finally {
      setBootingBios(false);
    }
  };

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden', background: '#070b14' }} id="amt-sol-terminal-view">
      <div
        style={{
          padding: '0.45rem 1rem',
          background: 'rgba(15, 23, 42, 0.95)',
          borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '0.5rem',
          fontSize: '0.73rem',
          color: 'var(--text-dim)'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
          <span className={`status-pill ${solStatus.state === 'connected' ? 'status-online' : 'status-reboot'}`} style={{ fontSize: '0.68rem' }}>
            {solStatus.state === 'connected' ? 'Connected' : solStatus.state === 'connecting' ? 'Connecting' : 'Disconnected'}
          </span>
          <span>
            <Cpu size={12} style={{ verticalAlign: 'middle', marginRight: '0.3rem' }} />
            {solStatus.transport} • {solStatus.detail}
          </span>
        </div>
        <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
          <button type="button" className="btn-glass" style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }} disabled={bootingBios} onClick={handleBootBiosSol}>
            <Zap size={12} /> {bootingBios ? 'Rebooting...' : 'Boot BIOS (SOL)'}
          </button>
          <button type="button" className="btn-glass" style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }} onClick={handleSendBreak}>
            Send Break
          </button>
          <button type="button" className="btn-glass" style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }} onClick={handleSendCad}>
            <ShieldAlert size={12} /> Serial Del
          </button>
          <button
            type="button"
            className="btn-glass btn-primary"
            style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }}
            onClick={() => {
              if (onRequestFreshToken) {
                onRequestFreshToken();
              } else {
                setRetrySeq((s) => s + 1);
              }
            }}
          >
            <RefreshCw size={12} /> Reconnect SOL
          </button>
        </div>
      </div>

      <div ref={hostRef} style={{ flex: 1, padding: '0.5rem', minHeight: '340px' }} />
    </div>
  );
};
