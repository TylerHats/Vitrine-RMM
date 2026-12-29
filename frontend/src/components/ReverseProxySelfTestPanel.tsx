import React, { useEffect, useRef, useState } from 'react';
import { RefreshCw, CheckCircle2, AlertTriangle, AlertCircle, Copy, Check } from 'lucide-react';
import { testProxyTlsSetup } from '../services/api.js';
import { copyToClipboard } from '../utils/clipboard.js';

export interface ProxyProbeCheck {
  name: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  remediation?: string;
}

interface ReverseProxySelfTestPanelProps {
  tlsMode?: string;
  proxyType?: string;
  customDomain?: string;
  quickSupportDomain?: string;
  initialChecks?: ProxyProbeCheck[];
}

function getProxyRemediationSnippet(proxyType: string): { title: string; snippet: string } {
  switch ((proxyType || 'nginx').toLowerCase()) {
    case 'caddy':
      return {
        title: 'Recommended Caddy Configuration (Caddyfile)',
        snippet: `rmm.yourdomain.com {\n  reverse_proxy 127.0.0.1:8080 {\n    flush_interval -1\n    transport http {\n      read_timeout 3600s\n      write_timeout 3600s\n    }\n  }\n}`
      };
    case 'traefik':
      return {
        title: 'Recommended Traefik Labels (Docker / Dynamic Config)',
        snippet: `# WebSocket Upgrade & Long Timeout Middleware\n- "traefik.http.services.vitrine.loadbalancer.server.port=8080"\n- "traefik.http.services.vitrine.loadbalancer.responseforwarding.flushinterval=-1ms"\n# In static entrypoints: respondingTimeouts.readTimeout=3600s, idleTimeout=3600s`
      };
    case 'apache':
      return {
        title: 'Recommended Apache VirtualHost Directives',
        snippet: `ProxyPreserveHost On\nRequestHeader set X-Forwarded-Proto "https"\nProxyTimeout 3600\nRewriteEngine On\nRewriteCond %{HTTP:Upgrade} =websocket [NC]\nRewriteRule /(.*) ws://127.0.0.1:8080/$1 [P,L]\nProxyPass / http://127.0.0.1:8080/ flushpackets=on\nProxyPassReverse / http://127.0.0.1:8080/`
      };
    case 'cloudflare':
      return {
        title: 'Cloudflare Tunnel / Proxy Checklist',
        snippet: `# 1. Cloudflare Dashboard -> Network -> Enable WebSockets (ON)\n# 2. Cloudflare Proxy caps single-request uploads at 100 MB (Free/Pro);\n#    Vitrine uses 2 MB chunked transfers so uploads bypass this limit cleanly.\n# 3. Set cloudflared originRequest: noTLSVerify: false, keepAliveTimeout: 300s`
      };
    default:
      return {
        title: 'Recommended Nginx / Nginx Proxy Manager Directives',
        snippet: `client_max_body_size 128M;\nproxy_http_version 1.1;\nproxy_set_header Upgrade $http_upgrade;\nproxy_set_header Connection "upgrade";\nproxy_set_header Host $host;\nproxy_set_header X-Real-IP $remote_addr;\nproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\nproxy_set_header X-Forwarded-Proto $scheme;\nproxy_buffering off;\nproxy_request_buffering off;\nproxy_read_timeout 3600s;\nproxy_send_timeout 3600s;`
      };
  }
}

export const ReverseProxySelfTestPanel: React.FC<ReverseProxySelfTestPanelProps> = ({
  tlsMode = 'reverse_proxy',
  proxyType = 'nginx',
  customDomain,
  quickSupportDomain,
  initialChecks = []
}) => {
  const [checks, setChecks] = useState<ProxyProbeCheck[]>(initialChecks);
  const [running, setRunning] = useState(false);
  const [deepTimeout, setDeepTimeout] = useState(false);
  const [largeUpload, setLargeUpload] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const activeWsRef = useRef<WebSocket | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
      abortRef.current?.abort();
      abortRef.current = null;
      try {
        activeWsRef.current?.close();
      } catch {
        // Ignore close errors on unmount
      }
      activeWsRef.current = null;
    };
  }, []);

  const runFullSuite = async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const signal = controller.signal;
    setRunning(true);
    const results: ProxyProbeCheck[] = [];
    const originProto = window.location.protocol;
    const isHttpsOrigin = originProto === 'https:';

    try {
      // 1. Control-plane Header & TLS inspection
      try {
        const res = await testProxyTlsSetup({
          tls_mode: tlsMode,
          reverse_proxy_type: proxyType,
          custom_domain: customDomain,
          quicksupport_custom_domain: quickSupportDomain
        });
        for (const c of res.checks || []) {
          const st = String(c.status);
          results.push({
            name: c.name,
            status: st === 'fail' ? 'fail' : st === 'warn' ? 'warn' : 'pass',
            detail: c.detail
          });
        }
      } catch (err: unknown) {
        results.push({
          name: 'Forwarded Headers & Origin Probe',
          status: 'fail',
          detail: err instanceof Error ? err.message : 'Failed to inspect HTTP proxy headers.'
        });
      }

      // 2. Live Browser -> Server WebSocket Upgrade + Binary Frame Echo Probe
      const wsResult = await new Promise<ProxyProbeCheck>((resolve) => {
        const wsProto = isHttpsOrigin ? 'wss:' : 'ws:';
        const wsUrl = `${wsProto}//${window.location.host}/ws/proxy-selftest`;
        let settled = false;
        const finish = (check: ProxyProbeCheck) => {
          if (settled) return;
          settled = true;
          try {
            ws.close();
          } catch {
            // Ignore WebSocket close errors after settling
          }
          resolve(check);
        };
        const timer = window.setTimeout(() => {
          finish({
            name: `WebSocket Upgrade & Connection Check (${wsProto}//)`,
            status: 'fail',
            detail: 'Timed out waiting for WebSocket connection across proxy. Verify Upgrade and Connection headers are forwarded.'
          });
        }, 7000);

        const ws = new WebSocket(wsUrl);
        activeWsRef.current = ws;
        ws.binaryType = 'arraybuffer';
        let pingStart = 0;
        let textOk = false;
        let binOk = false;

        const maybeFinishEcho = () => {
          if (!textOk || !binOk) return;
          window.clearTimeout(timer);
          const rtt = Math.round(performance.now() - pingStart);
          finish({
            name: `WebSocket Upgrade & Binary Frame Echo (${wsProto}//)`,
            status: 'pass',
            detail: `Live ${wsProto.replace(':', '').toUpperCase()} handshake succeeded; text ping (${rtt}ms RTT) and 4 KB binary frame echoed intact.`
          });
        };

        ws.onopen = () => {
          pingStart = performance.now();
          ws.send(`ping:${pingStart}`);
          const binProbe = new Uint8Array(4096);
          binProbe[0] = 0x56;
          binProbe[4095] = 0x52;
          ws.send(binProbe.buffer);
        };
        ws.onmessage = (ev) => {
          if (typeof ev.data === 'string' && ev.data.startsWith('pong:')) {
            textOk = true;
            maybeFinishEcho();
          } else if (ev.data instanceof ArrayBuffer && ev.data.byteLength === 4096) {
            const view = new Uint8Array(ev.data);
            if (view[0] === 0x56 && view[4095] === 0x52) {
              binOk = true;
              maybeFinishEcho();
            }
          }
        };
        ws.onclose = (ev) => {
          if (settled) return;
          window.clearTimeout(timer);
          finish({
            name: `WebSocket Upgrade & Binary Frame Echo (${wsProto}//)`,
            status: 'fail',
            detail: `WebSocket closed before echo completed (code ${ev.code}${ev.reason ? `: ${ev.reason}` : ''}). Ensure Upgrade, Connection, and Host headers are forwarded.`
          });
        };
        ws.onerror = () => {
          window.clearTimeout(timer);
          finish({
            name: `WebSocket Upgrade & Binary Frame Echo (${wsProto}//)`,
            status: 'fail',
            detail: 'WebSocket connection failed. Ensure proxy_http_version 1.1, Upgrade, and Connection "upgrade" headers are set.'
          });
        };
      });
      results.push(wsResult);

      // 3. Binary Upload Body Limit & Throughput Probe (5 MB or 22 MB)
      const uploadMb = largeUpload ? 22 : 5;
      if (signal.aborted || !mountedRef.current) return;
      try {
        const buf = new Uint8Array(uploadMb * 1024 * 1024);
        buf[0] = 0x55;
        const start = performance.now();
        const upRes = await fetch('/api/proxy-tls/upload-probe', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-Vitrine-CSRF': '1'
          },
          body: buf,
          credentials: 'include',
          signal
        });
        const durSec = Math.max(0.001, (performance.now() - start) / 1000);
        if (upRes.status === 413) {
          results.push({
            name: `Proxy Upload Size & Speed (${uploadMb} MB Binary)`,
            status: 'fail',
            detail: `Proxy rejected ${uploadMb} MB upload with HTTP 413 Request Entity Too Large. Increase client_max_body_size (Nginx/NPM) to at least 64M–128M.`
          });
        } else if (!upRes.ok) {
          results.push({
            name: `Proxy Upload Size & Speed (${uploadMb} MB Binary)`,
            status: 'warn',
            detail: `Upload probe returned HTTP ${upRes.status}.`
          });
        } else {
          const mbps = (uploadMb / durSec).toFixed(1);
          results.push({
            name: `Proxy Upload Size & Speed (${uploadMb} MB Binary)`,
            status: 'pass',
            detail: `Uploaded ${uploadMb} MB in ${durSec.toFixed(2)}s (${mbps} MB/s) without HTTP 413 body limit truncation.`
          });
        }
      } catch (err: unknown) {
        results.push({
          name: `Proxy Upload Size & Speed (${uploadMb} MB Binary)`,
          status: 'fail',
          detail: err instanceof Error ? err.message : 'Binary upload probe aborted across proxy.'
        });
      }

      if (signal?.aborted || !mountedRef.current) return;
      // 4. Unbuffered Download Throughput Probe (5 MB)
      try {
        const start = performance.now();
        const dlRes = await fetch('/api/proxy-tls/download-probe?sizeMb=5', { credentials: 'include', signal });
        const ab = await dlRes.arrayBuffer();
        const durSec = Math.max(0.001, (performance.now() - start) / 1000);
        const mbps = ((ab.byteLength / (1024 * 1024)) / durSec).toFixed(1);
        results.push({
          name: 'Unbuffered Streaming Download (5 MB)',
          status: dlRes.ok && ab.byteLength === 5 * 1024 * 1024 ? 'pass' : 'warn',
          detail: `Streamed ${(ab.byteLength / (1024 * 1024)).toFixed(1)} MB in ${durSec.toFixed(2)}s (${mbps} MB/s).`
        });
      } catch (err: unknown) {
        results.push({
          name: 'Unbuffered Streaming Download (5 MB)',
          status: 'fail',
          detail: err instanceof Error ? err.message : 'Streaming download probe failed.'
        });
      }

      if (signal?.aborted || !mountedRef.current) return;
      // 5. Proxy Idle Read Timeout SSE Probe (10s quick or 65s Nginx-timeout test)
      const holdSec = deepTimeout ? 65 : 10;
      try {
        const res = await fetch(`/api/proxy-tls/timeout-probe?seconds=${holdSec}`, { credentials: 'include', signal });
        const reader = res.body?.getReader();
        let sawDone = false;
        let lastSec = 0;
        if (reader) {
          const dec = new TextDecoder();
          while (true) {
            if (signal?.aborted || !mountedRef.current) {
              try {
                await reader.cancel();
              } catch {
                // ignore cancel errors on unmount
              }
              return;
            }
            const { value, done } = await reader.read();
            if (done) break;
            const txt = dec.decode(value, { stream: true });
            const secMatches = [...txt.matchAll(/"elapsedSec":(\d+)/g)];
            if (secMatches.length > 0) {
              lastSec = Number(secMatches[secMatches.length - 1][1]);
            }
            if (txt.includes('"done":true')) sawDone = true;
          }
        }
        if (sawDone) {
          results.push({
            name: `Proxy Long-Lived Stream Timeout (${holdSec}s Hold)`,
            status: 'pass',
            detail: `Stream stayed open continuously for full ${holdSec}s without proxy disconnect.`
          });
        } else {
          results.push({
            name: `Proxy Long-Lived Stream Timeout (${holdSec}s Hold)`,
            status: 'fail',
            detail: `Stream dropped at ~${lastSec}s before ${holdSec}s completion (likely default 60s proxy_read_timeout). Raise timeout to 3600s.`
          });
        }
      } catch (err: unknown) {
        results.push({
          name: `Proxy Long-Lived Stream Timeout (${holdSec}s Hold)`,
          status: 'fail',
          detail: err instanceof Error ? err.message : `Proxy dropped idle/streaming connection during ${holdSec}s probe.`
        });
      }
    } finally {
      if (mountedRef.current && !signal.aborted && abortRef.current === controller) {
        setChecks(results);
        setRunning(false);
      }
    }
  };

  const hasIssues = checks.some((c) => c.status === 'fail' || c.status === 'warn');
  const snippetInfo = getProxyRemediationSnippet(proxyType);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.6rem' }}>
        <div style={{ display: 'flex', gap: '0.9rem', flexWrap: 'wrap', fontSize: '0.75rem', color: 'var(--text-dim)' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
            <input type="checkbox" checked={largeUpload} onChange={(e) => setLargeUpload(e.target.checked)} disabled={running} />
            <span>Test 22 MB Upload Body Limit</span>
          </label>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
            <input type="checkbox" checked={deepTimeout} onChange={(e) => setDeepTimeout(e.target.checked)} disabled={running} />
            <span>Deep 65s Proxy Timeout Probe (detects Nginx 60s cutoff)</span>
          </label>
        </div>

        <button
          type="button"
          className="btn-glass btn-primary"
          onClick={runFullSuite}
          disabled={running}
          style={{ fontSize: '0.78rem' }}
        >
          <RefreshCw size={14} className={running ? 'spin' : ''} />
          <span>{running ? (deepTimeout ? 'Running (~65s)...' : 'Running Proxy Self-Tests...') : 'Run Reverse Proxy Self-Test'}</span>
        </button>
      </div>

      {checks.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
          {checks.map((c, idx) => (
            <div
              key={`${c.name}-${idx}`}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.55rem',
                padding: '0.55rem 0.75rem',
                borderRadius: '8px',
                background:
                  c.status === 'pass'
                    ? 'rgba(16, 185, 129, 0.08)'
                    : c.status === 'warn'
                      ? 'rgba(245, 158, 11, 0.08)'
                      : 'rgba(239, 68, 68, 0.1)',
                border: `1px solid ${
                  c.status === 'pass'
                    ? 'rgba(16, 185, 129, 0.28)'
                    : c.status === 'warn'
                      ? 'rgba(245, 158, 11, 0.3)'
                      : 'rgba(239, 68, 68, 0.35)'
                }`,
                fontSize: '0.77rem'
              }}
            >
              {c.status === 'pass' ? (
                <CheckCircle2 size={15} style={{ color: 'var(--accent-success)', flexShrink: 0 }} />
              ) : c.status === 'warn' ? (
                <AlertTriangle size={15} style={{ color: 'var(--accent-warning)', flexShrink: 0 }} />
              ) : (
                <AlertCircle size={15} style={{ color: 'var(--accent-danger)', flexShrink: 0 }} />
              )}
              <div>
                <strong>{c.name}:</strong> {c.detail}
              </div>
            </div>
          ))}
        </div>
      )}

      {(hasIssues || checks.length > 0) && (
        <div style={{ background: 'var(--surface-code-bg)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.75rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.45rem' }}>
            <span style={{ fontSize: '0.74rem', fontWeight: 600, color: hasIssues ? 'var(--accent-warning)' : 'var(--text-dim)' }}>
              {snippetInfo.title}
            </span>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
              onClick={() => {
                copyToClipboard(snippetInfo.snippet);
                setCopiedFix(true);
                if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
                copyTimerRef.current = window.setTimeout(() => setCopiedFix(false), 2000);
              }}
            >
              {copiedFix ? <Check size={12} style={{ color: 'var(--accent-success)' }} /> : <Copy size={12} />}
              <span>{copiedFix ? 'Copied' : 'Copy Snippet'}</span>
            </button>
          </div>
          <pre style={{ margin: 0, fontSize: '0.71rem', color: 'var(--text-main)', whiteSpace: 'pre-wrap', overflowX: 'auto' }}>
            {snippetInfo.snippet}
          </pre>
        </div>
      )}
    </div>
  );
};
