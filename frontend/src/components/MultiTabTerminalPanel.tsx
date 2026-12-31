import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Terminal, Plus, X, ExternalLink } from 'lucide-react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { Device } from '../types/index.js';
import { fetchWsTicket } from '../services/api.js';

interface TerminalTabDef {
  id: string;
  title: string;
  runAs: 'system' | 'user';
  shell: string;
}

interface SingleTerminalPaneProps {
  device: Device;
  tab: TerminalTabDef;
  isActive: boolean;
  identityBadge: string;
  onUpdateTab: (patch: Partial<TerminalTabDef>) => void;
  onRegisterFit: (tabId: string, fn: (() => void) | null) => void;
  onNotify?: (msg: string, isError?: boolean) => void;
}

const SingleTerminalPane: React.FC<SingleTerminalPaneProps> = ({
  device,
  tab,
  isActive,
  identityBadge,
  onUpdateTab,
  onRegisterFit,
  onNotify
}) => {
  const osType = device.os_type || 'windows';
  const [wsState, setWsState] = useState<'connecting' | 'connected' | 'disconnected'>('connecting');
  const [terminalMode, setTerminalMode] = useState<'pty' | 'line_fallback' | 'connecting' | 'unconnected' | 'unavailable'>('connecting');
  const [terminalModeReason, setTerminalModeReason] = useState<string | null>(null);
  const [reconnectSeq, setReconnectSeq] = useState(0);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const xtermRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const runAsRef = useRef(tab.runAs);
  const shellRef = useRef(tab.shell);

  useEffect(() => {
    runAsRef.current = tab.runAs;
    shellRef.current = tab.shell;
  }, [tab.runAs, tab.shell]);

  const fitTerminal = useCallback(() => {
    const container = containerRef.current;
    if (!container || container.clientWidth === 0 || container.clientHeight === 0) return;
    if (!fitRef.current) return;
    try {
      fitRef.current.fit();
      xtermRef.current?.focus();
      const s = wsRef.current;
      if (s && s.readyState === WebSocket.OPEN && xtermRef.current) {
        s.send(JSON.stringify({ type: 'resize', cols: xtermRef.current.cols, rows: xtermRef.current.rows }));
      }
    } catch {
      // Ignore fit errors while tab transitions visibility
    }
  }, []);

  useEffect(() => {
    onRegisterFit(tab.id, fitTerminal);
    return () => onRegisterFit(tab.id, null);
  }, [tab.id, fitTerminal, onRegisterFit]);

  useEffect(() => {
    if (isActive && fitRef.current) {
      const fitTimer = setTimeout(() => {
        fitTerminal();
      }, 40);
      return () => clearTimeout(fitTimer);
    }
  }, [isActive, fitTerminal]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let cancelled = false;
    let activeSocket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let reconnectAttempt = 0;

    const term = new XTerm({
      cursorBlink: true,
      fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
      fontSize: 13,
      lineHeight: 1.35,
      scrollback: 5000,
      theme: {
        background: '#0a0f1c',
        foreground: '#e2e8f0',
        cursor: '#00f2fe',
        selectionBackground: 'rgba(0, 242, 254, 0.25)'
      }
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(container);
    try {
      fitAddon.fit();
    } catch {
      // Ignore initial fit errors before container layout settles
    }
    if (isActive) term.focus();

    xtermRef.current = term;
    fitRef.current = fitAddon;

    const dataDisp = term.onData((data) => {
      const s = wsRef.current;
      if (s && s.readyState === WebSocket.OPEN) {
        s.send(JSON.stringify({ type: 'data', data }));
      }
    });

    const resizeObs = new ResizeObserver(() => {
      if (container.clientWidth === 0 || container.clientHeight === 0) return;
      try {
        fitAddon.fit();
        const s = wsRef.current;
        if (s && s.readyState === WebSocket.OPEN) {
          s.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
        }
      } catch {
        // Ignore fit errors during resize
      }
    });
    resizeObs.observe(container);

    const connectSocket = async () => {
      setWsState('connecting');
      setTerminalMode('connecting');
      setTerminalModeReason(null);
      let ticketParam = '';
      try {
        const tRes = await fetchWsTicket();
        if (tRes?.ticket) ticketParam = `&ticket=${encodeURIComponent(tRes.ticket)}`;
      } catch {
        // Proceed without ticket; server enforces authentication
      }
      if (cancelled) return;

      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const cols = Math.max(40, term.cols || 120);
      const rows = Math.max(10, term.rows || 32);
      const socket = new WebSocket(
        `${protocol}//${window.location.host}/ws/terminal?deviceId=${encodeURIComponent(device.id)}&runAs=${runAsRef.current}&shell=${encodeURIComponent(shellRef.current)}&cols=${cols}&rows=${rows}${ticketParam}`
      );
      activeSocket = socket;

      socket.onopen = () => {
        if (!cancelled) {
          reconnectAttempt = 0;
          wsRef.current = socket;
          setWsState('connected');
          try {
            fitAddon.fit();
            socket.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
          } catch {
            // Ignore resize sync error on initial open
          }
          if (isActive) term.focus();
        }
      };

      const stripUnsafeOsc = (s: string) => {
        if (!s.includes('\x1b]')) return s;
        let out = '';
        let i = 0;
        while (i < s.length) {
          if (s.charCodeAt(i) === 0x1b && s.charCodeAt(i + 1) === 0x5d) {
            i += 2;
            while (i < s.length) {
              const c = s.charCodeAt(i);
              if (c === 0x07) {
                i += 1;
                break;
              }
              if (c === 0x1b && s.charCodeAt(i + 1) === 0x5c) {
                i += 2;
                break;
              }
              i += 1;
            }
          } else {
            out += s[i];
            i += 1;
          }
        }
        return out;
      };

      socket.onmessage = (ev) => {
        if (cancelled) return;
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'output' && typeof msg.data === 'string') {
            term.write(stripUnsafeOsc(msg.data));
          } else if (msg.type === 'status' && msg.mode) {
            setTerminalMode(msg.mode);
            if (msg.reason) setTerminalModeReason(String(msg.reason));
            if (msg.mode === 'line_fallback') {
              onNotify?.('Switched to basic command mode (interactive PTY unavailable)', true);
            } else if (msg.mode === 'unavailable') {
              onNotify?.('No user signed in — switch to System context', true);
            }
          }
        } catch {
          term.write(stripUnsafeOsc(String(ev.data || '')));
        }
      };

      socket.onclose = (ev) => {
        if (cancelled) return;
        wsRef.current = null;
        setWsState('disconnected');
        setTerminalMode('unconnected');
        if (ev.code !== 1000 && ev.code !== 1008) {
          const delayMs = Math.min(30000, 1000 * Math.pow(2, reconnectAttempt));
          reconnectAttempt += 1;
          reconnectTimer = setTimeout(() => {
            if (!cancelled) {
              void connectSocket();
            }
          }, delayMs);
        }
      };

      socket.onerror = () => {
        if (!cancelled) setWsState('disconnected');
      };
    };

    void connectSocket();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      resizeObs.disconnect();
      dataDisp.dispose();
      wsRef.current = null;
      if (activeSocket) {
        try {
          activeSocket.close(1000, 'Tab closed');
        } catch {
          // Ignore close errors during cleanup
        }
      }
      try {
        term.dispose();
      } catch {
        // Ignore terminal dispose errors during cleanup
      }
      xtermRef.current = null;
      fitRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [device.id, reconnectSeq]);

  const switchContext = (nextRunAs: 'system' | 'user', nextShell: string) => {
    runAsRef.current = nextRunAs;
    shellRef.current = nextShell;
    onUpdateTab({ runAs: nextRunAs, shell: nextShell });
    setTerminalMode('connecting');
    setTerminalModeReason(null);
    const contextLabel = nextRunAs === 'system' ? (osType === 'windows' ? 'SYSTEM' : 'root') : 'Logged-In User';
    onNotify?.(`Switched shell to ${contextLabel} (${nextShell})`);
    const s = wsRef.current;
    if (s && s.readyState === WebSocket.OPEN) {
      s.send(
        JSON.stringify({
          type: 'switch_context',
          deviceId: device.id,
          runAs: nextRunAs,
          shell: nextShell,
          cols: xtermRef.current?.cols || 120,
          rows: xtermRef.current?.rows || 32
        })
      );
      xtermRef.current?.focus();
    }
  };

  const sendSnippet = (cmd: string) => {
    if (cmd === 'clear') {
      xtermRef.current?.clear();
      xtermRef.current?.focus();
      return;
    }
    const s = wsRef.current;
    if (!s || s.readyState !== WebSocket.OPEN) return;
    s.send(JSON.stringify({ type: 'data', data: `${cmd}\r` }));
    xtermRef.current?.focus();
  };

  return (
    <div style={{ display: isActive ? 'flex' : 'none', flexDirection: 'column', gap: '0.75rem', flex: 1, minHeight: 0 }}>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '0.65rem',
          padding: '0.55rem 0.85rem',
          background: 'var(--glass-bg)',
          border: '1px solid var(--glass-border)',
          borderRadius: '8px'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '0.74rem', color: 'var(--text-dim)', fontWeight: 600 }}>Context:</span>
          <button
            type="button"
            className={`btn-glass ${tab.runAs === 'system' ? 'btn-primary' : ''}`}
            style={{ padding: '0.2rem 0.6rem', fontSize: '0.73rem' }}
            onClick={() => switchContext('system', tab.shell)}
          >
            {osType === 'windows' ? 'SYSTEM' : 'root'}
          </button>
          <button
            type="button"
            className={`btn-glass ${tab.runAs === 'user' ? 'btn-primary' : ''}`}
            style={{ padding: '0.2rem 0.6rem', fontSize: '0.73rem' }}
            onClick={() => switchContext('user', tab.shell)}
          >
            Logged-In User
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '0.74rem', color: 'var(--text-dim)', fontWeight: 600 }}>Shell:</span>
          {osType === 'windows' ? (
            <>
              <button
                type="button"
                className={`btn-glass ${tab.shell === 'powershell' ? 'btn-primary' : ''}`}
                style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                onClick={() => switchContext(tab.runAs, 'powershell')}
              >
                PowerShell
              </button>
              <button
                type="button"
                className={`btn-glass ${tab.shell === 'cmd' ? 'btn-primary' : ''}`}
                style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                onClick={() => switchContext(tab.runAs, 'cmd')}
              >
                CMD
              </button>
            </>
          ) : osType === 'macos' ? (
            <>
              <button
                type="button"
                className={`btn-glass ${tab.shell === 'zsh' ? 'btn-primary' : ''}`}
                style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                onClick={() => switchContext(tab.runAs, 'zsh')}
              >
                zsh
              </button>
              <button
                type="button"
                className={`btn-glass ${tab.shell === 'bash' ? 'btn-primary' : ''}`}
                style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                onClick={() => switchContext(tab.runAs, 'bash')}
              >
                bash
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                className={`btn-glass ${tab.shell === 'bash' ? 'btn-primary' : ''}`}
                style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                onClick={() => switchContext(tab.runAs, 'bash')}
              >
                bash
              </button>
              <button
                type="button"
                className={`btn-glass ${tab.shell === 'sh' ? 'btn-primary' : ''}`}
                style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                onClick={() => switchContext(tab.runAs, 'sh')}
              >
                sh
              </button>
            </>
          )}
          <span
            className={`status-pill ${
              wsState === 'connected' ? 'status-online' : wsState === 'connecting' ? 'status-reboot' : 'status-offline'
            }`}
            style={{ fontSize: '0.68rem' }}
          >
            {wsState === 'connected'
              ? terminalMode === 'pty'
                ? 'Interactive'
                : terminalMode === 'line_fallback'
                  ? 'Basic Mode'
                  : terminalMode === 'unavailable'
                    ? 'No User Signed In'
                    : 'Connecting...'
              : wsState === 'connecting'
                ? 'Connecting'
                : 'Disconnected'}
          </span>
          {wsState === 'disconnected' && (
            <button
              type="button"
              className="btn-glass"
              style={{ padding: '0.18rem 0.45rem', fontSize: '0.7rem' }}
              onClick={() => {
                onNotify?.('Reconnecting terminal session...');
                setReconnectSeq((n) => n + 1);
              }}
            >
              Reconnect
            </button>
          )}
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
        <span style={{ fontSize: '0.73rem', color: 'var(--text-dim)', fontWeight: 600 }}>Quick Snippets:</span>
        <button className="btn-glass" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => sendSnippet('whoami')}>whoami</button>
        {osType === 'windows' ? (
          <>
            <button className="btn-glass" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => sendSnippet('Get-Process')}>Get-Process</button>
            <button className="btn-glass" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => sendSnippet('Get-Service')}>Get-Service</button>
          </>
        ) : (
          <>
            <button className="btn-glass" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => sendSnippet('ps aux')}>ps aux</button>
            <button className="btn-glass" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => sendSnippet('df -h')}>df -h</button>
          </>
        )}
        <button className="btn-glass" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => sendSnippet('clear')}>clear</button>
      </div>

      <div
        ref={containerRef}
        className="xterm-terminal-host"
        onClick={() => xtermRef.current?.focus()}
        id={isActive ? 'terminal-window-output' : undefined}
        style={{ flex: 1, minHeight: '360px' }}
      />

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.72rem', color: 'var(--text-dim)' }}>
        <span>Connected to terminal session as {identityBadge}.</span>
        {terminalMode === 'line_fallback' && (
          <span style={{ color: 'var(--accent-warning)' }}>
            Basic command mode (
            {terminalModeReason === 'device_offline'
              ? 'device is offline'
              : terminalModeReason === 'pty_unavailable'
                ? 'interactive shell could not be opened'
                : terminalModeReason === 'agent_disconnected'
                  ? 'no live connection to the device'
                  : terminalModeReason || 'interactive shell unavailable'}
            )
          </span>
        )}
        {terminalMode === 'unavailable' && (
          <span style={{ color: 'var(--accent-warning)' }}>
            Nobody is signed in to this device. Switch to the System context or reconnect after a user signs in.
          </span>
        )}
      </div>
    </div>
  );
};

interface MultiTabTerminalPanelProps {
  device: Device;
  identityBadge: string;
  isStandalonePopout?: boolean;
  isVisible?: boolean;
  onClose?: () => void;
  onPopOutClose?: () => void;
}

export const MultiTabTerminalPanel: React.FC<MultiTabTerminalPanelProps> = ({
  device,
  identityBadge,
  isStandalonePopout = false,
  isVisible = true,
  onClose,
  onPopOutClose
}) => {
  const osType = device.os_type || 'windows';
  const defaultShell = osType === 'macos' ? 'zsh' : osType === 'linux' ? 'bash' : 'powershell';
  const [tabs, setTabs] = useState<TerminalTabDef[]>([
    { id: 'tab-1', title: 'Shell 1', runAs: 'system', shell: defaultShell }
  ]);
  const [activeId, setActiveId] = useState('tab-1');
  const nextCounterRef = useRef(2);
  const fitHandlersRef = useRef<Record<string, () => void>>({});
  const wasVisibleRef = useRef(isVisible);
  const [overlayToast, setOverlayToast] = useState<{ message: string; isError?: boolean } | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showOverlayToast = useCallback((message: string, isError = false) => {
    setOverlayToast({ message, isError });
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => {
      setOverlayToast(null);
    }, 2500);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    };
  }, []);

  const handleRegisterFit = useCallback((tabId: string, fn: (() => void) | null) => {
    if (fn) {
      fitHandlersRef.current[tabId] = fn;
    } else {
      delete fitHandlersRef.current[tabId];
    }
  }, []);

  const fitActiveTerminal = useCallback(() => {
    fitHandlersRef.current[activeId]?.();
  }, [activeId]);

  useEffect(() => {
    const wasVisible = wasVisibleRef.current;
    wasVisibleRef.current = isVisible;
    if (!wasVisible && isVisible) {
      const rafId = requestAnimationFrame(() => fitActiveTerminal());
      return () => cancelAnimationFrame(rafId);
    }
  }, [isVisible, fitActiveTerminal]);

  const handleAddTab = () => {
    const n = nextCounterRef.current++;
    const newTab: TerminalTabDef = {
      id: `tab-${n}`,
      title: `Shell ${n}`,
      runAs: 'system',
      shell: defaultShell
    };
    setTabs((prev) => [...prev, newTab]);
    setActiveId(newTab.id);
  };

  const handleCloseTab = (tabId: string) => {
    if (tabs.length <= 1) return;
    const filtered = tabs.filter((t) => t.id !== tabId);
    setTabs(filtered);
    if (activeId === tabId && filtered[0]) {
      setActiveId(filtered[0].id);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', gap: '0.6rem', minHeight: 0, position: 'relative' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
          {tabs.map((t) => {
            const active = t.id === activeId;
            return (
              <div
                key={t.id}
                onClick={() => setActiveId(t.id)}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.45rem',
                  padding: '0.3rem 0.65rem',
                  borderRadius: '6px',
                  cursor: 'pointer',
                  fontSize: '0.76rem',
                  fontWeight: active ? 700 : 500,
                  background: active ? 'rgba(0, 242, 254, 0.16)' : 'var(--surface-panel-muted)',
                  border: `1px solid ${active ? 'var(--primary)' : 'var(--glass-border)'}`,
                  color: active ? 'var(--primary)' : 'var(--text-muted)'
                }}
              >
                <Terminal size={12} />
                <span>{t.title} ({t.shell})</span>
                {tabs.length > 1 && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleCloseTab(t.id);
                    }}
                    style={{ background: 'transparent', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0, display: 'inline-flex' }}
                    title="Close terminal tab"
                  >
                    <X size={12} />
                  </button>
                )}
              </div>
            );
          })}
          <button
            type="button"
            className="btn-glass"
            style={{ padding: '0.28rem 0.55rem', fontSize: '0.74rem' }}
            onClick={handleAddTab}
            title="Open another independent PTY shell tab"
          >
            <Plus size={13} /> New Tab
          </button>
        </div>

        {!isStandalonePopout && (
          <button
            type="button"
            className="btn-glass"
            style={{ padding: '0.28rem 0.6rem', fontSize: '0.74rem' }}
            onClick={() => {
              window.open(`/popout/terminal/${encodeURIComponent(device.id)}`, '_blank', 'noopener,noreferrer,width=1280,height=820');
              (onPopOutClose || onClose)?.();
            }}
            title="Open dedicated full-window terminal pop-out"
            id="terminal-popout-btn"
          >
            <ExternalLink size={13} /> Pop Out Terminal
          </button>
        )}
      </div>

      {tabs.map((t) => (
        <SingleTerminalPane
          key={t.id}
          device={device}
          tab={t}
          isActive={t.id === activeId}
          identityBadge={identityBadge}
          onUpdateTab={(patch) => setTabs((prev) => prev.map((item) => (item.id === t.id ? { ...item, ...patch } : item)))}
          onRegisterFit={handleRegisterFit}
          onNotify={showOverlayToast}
        />
      ))}

      {overlayToast && (
        <div
          role="status"
          aria-live="polite"
          id="terminal-overlay-toast"
          style={{
            position: 'absolute',
            bottom: '34px',
            right: '12px',
            zIndex: 35,
            pointerEvents: 'none',
            maxWidth: 'min(380px, calc(100% - 24px))',
            padding: '0.45rem 0.85rem',
            borderRadius: '10px',
            background: overlayToast.isError ? 'rgba(127, 29, 29, 0.92)' : 'rgba(6, 78, 59, 0.92)',
            border: `1px solid ${overlayToast.isError ? 'rgba(248, 113, 113, 0.55)' : 'rgba(52, 211, 153, 0.55)'}`,
            color: overlayToast.isError ? '#fecaca' : '#d1fae5',
            backdropFilter: 'blur(10px)',
            boxShadow: '0 10px 28px rgba(0, 0, 0, 0.45)',
            fontSize: '0.76rem',
            fontWeight: 500,
            animation: 'slideUp 0.2s cubic-bezier(0.16, 1, 0.3, 1)'
          }}
        >
          {overlayToast.isError ? '⚠ ' : '✓ '}
          {overlayToast.message}
        </div>
      )}
    </div>
  );
};
