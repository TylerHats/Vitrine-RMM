import React, { useEffect, useRef, useState } from 'react';
import { HelpCircle, Copy, Check } from 'lucide-react';
import { copyToClipboard } from '../utils/clipboard.js';

const SAMPLE_SIGNER_SNIPPET = `# Minimal Python / Flask + osslsigncode Signing Webhook (Port 5000)
# Endpoints expected by Vitrine RMM:
#   GET  /health or GET /   -> HTTP 200 OK
#   POST /sign              -> multipart field "file" -> returns raw signed binary (or JSON {signed_base64})

from flask import Flask, request, send_file
import hmac, os, subprocess, tempfile

app = Flask(__name__)
API_KEY = os.environ.get("SIGNER_API_KEY", "")
ALLOWED_EXTS = {'.exe', '.msi', '.dll', '.ps1', '.sh', '.pkg'}

def _is_authorized():
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.startswith("Bearer ") else request.headers.get("X-API-Key", "").strip()
    return bool(API_KEY) and bool(token) and hmac.compare_digest(token.encode("utf-8"), API_KEY.encode("utf-8"))

@app.get("/")
@app.get("/health")
def health():
    return {"status": "ok"}, 200

@app.post("/sign")
def sign():
    if not _is_authorized():
        return {"error": "Unauthorized"}, 401
    f = request.files.get("file")
    if not f or not f.filename:
        return {"error": "Missing file upload"}, 400
    _, ext = os.path.splitext(f.filename)
    ext = ext.lower()
    if ext not in ALLOWED_EXTS:
        return {"error": "Unsupported file extension"}, 400
    with tempfile.TemporaryDirectory() as tmpdir:
        inp = os.path.join(tmpdir, "payload" + ext)
        out = inp + ".signed"
        f.save(inp)
        subprocess.run([
            "osslsigncode", "sign", "-certs", "/opt/signer/chain.pem",
            "-key", "/opt/signer/key.pem", "-h", "sha256",
            "-t", "http://timestamp.digicert.com", "-in", inp, "-out", out
        ], check=True)
        return send_file(out, mimetype="application/octet-stream")`;

export const SigningApiGuideBox: React.FC = () => {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
    };
  }, []);

  return (
    <div style={{ border: '1px solid var(--glass-border)', borderRadius: '8px', background: 'rgba(148,163,184,0.04)' }}>
      <button
        type="button"
        onClick={() => setOpen(!open)}
        style={{
          width: '100%',
          background: 'transparent',
          border: 'none',
          color: 'var(--primary)',
          padding: '0.6rem 0.85rem',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          cursor: 'pointer',
          fontSize: '0.78rem',
          fontWeight: 600
        }}
      >
        <span style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
          <HelpCircle size={15} /> Signing API Setup Guide &amp; Webhook Contract
        </span>
        <span>{open ? 'Hide' : 'Show'}</span>
      </button>

      {open && (
        <div style={{ padding: '0 0.85rem 0.85rem 0.85rem', display: 'flex', flexDirection: 'column', gap: '0.55rem', fontSize: '0.76rem', color: 'var(--text-dim)' }}>
          <ul style={{ margin: 0, paddingLeft: '1.1rem', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
            <li><strong>URL:</strong> Base URL (e.g. <code>http://10.10.10.20:5000</code>) or explicit <code>/sign</code> URL. Health check probes <code>/health</code> with automatic fallback to <code>/</code>.</li>
            <li><strong>Authentication:</strong> Select <code>None (Internal Network)</code> if your internal LAN signing service is unauthenticated, or configure <code>Bearer Token</code> / <code>API Key Header</code> / custom header.</li>
            <li><strong>Response Formats:</strong> Accepts raw signed binary bytes directly, or JSON with <code>signed_base64</code> / <code>file_base64</code> / <code>download_url</code>.</li>
            <li><strong>Auto Re-Signing:</strong> With Auto Re-Sign ON, Vitrine detects version or template binary changes at startup and re-signs cached Windows agents automatically.</li>
          </ul>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.2rem' }}>
            <strong style={{ color: 'var(--text-main)' }}>Reference Signer Microservice Contract:</strong>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem' }}
              onClick={() => {
                copyToClipboard(SAMPLE_SIGNER_SNIPPET);
                setCopied(true);
                if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
                copyTimerRef.current = window.setTimeout(() => setCopied(false), 1800);
              }}
            >
              {copied ? <Check size={12} style={{ color: 'var(--accent-success)' }} /> : <Copy size={12} />}
              <span>{copied ? 'Copied' : 'Copy Example'}</span>
            </button>
          </div>
          <pre style={{ margin: 0, padding: '0.65rem', borderRadius: '6px', background: 'var(--surface-code-bg)', border: '1px solid var(--glass-border)', fontSize: '0.7rem', color: 'var(--text-main)', overflowX: 'auto' }}>
            {SAMPLE_SIGNER_SNIPPET}
          </pre>
        </div>
      )}
    </div>
  );
};
