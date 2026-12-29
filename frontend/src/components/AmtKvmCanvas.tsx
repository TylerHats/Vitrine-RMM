import React, { useEffect, useRef, useState } from 'react';
import { Cpu, RefreshCw, ShieldAlert } from 'lucide-react';
import { fetchWsTicket } from '../services/api.js';

interface AmtKvmCanvasProps {
  deviceId: string;
  hostname: string;
  amtToken?: string | null;
  onRequestFreshToken?: () => void;
}

type RfbPhase =
  | 'proto'
  | 'sec_count'
  | 'sec_list'
  | 'sec_v33'
  | 'sec_result'
  | 'sec_fail_len'
  | 'sec_fail_msg'
  | 'server_init'
  | 'server_init_name'
  | 'msg_loop';

const MAX_RFB_RX_BYTES = 32 * 1024 * 1024;
const MAX_RFB_MSG_LEN = 16 * 1024 * 1024;

function concatU8(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function readU16BE(buf: Uint8Array, off: number): number {
  return ((buf[off] << 8) | buf[off + 1]) >>> 0;
}

function readU32BE(buf: Uint8Array, off: number): number {
  return (((buf[off] << 24) >>> 0) + (buf[off + 1] << 16) + (buf[off + 2] << 8) + buf[off + 3]) >>> 0;
}

function readI32BE(buf: Uint8Array, off: number): number {
  return (buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3];
}

function mapDomKeyToX11Keysym(key: string): number {
  const table: Record<string, number> = {
    Backspace: 0xff08,
    Tab: 0xff09,
    Enter: 0xff0d,
    Escape: 0xff1b,
    Delete: 0xffff,
    Home: 0xff50,
    Left: 0xff51,
    ArrowLeft: 0xff51,
    Up: 0xff52,
    ArrowUp: 0xff52,
    Right: 0xff53,
    ArrowRight: 0xff53,
    Down: 0xff54,
    ArrowDown: 0xff54,
    PageUp: 0xff55,
    PageDown: 0xff56,
    End: 0xff57,
    Insert: 0xff63,
    F1: 0xffbe,
    F2: 0xffbf,
    F3: 0xffc0,
    F4: 0xffc1,
    F5: 0xffc2,
    F6: 0xffc3,
    F7: 0xffc4,
    F8: 0xffc5,
    F9: 0xffc6,
    F10: 0xffc7,
    F11: 0xffc8,
    F12: 0xffc9,
    Shift: 0xffe1,
    Control: 0xffe3,
    Meta: 0xffe7,
    Alt: 0xffe9,
    CapsLock: 0xffe5
  };
  if (table[key] !== undefined) return table[key];
  if (key.length === 1) {
    const code = key.charCodeAt(0);
    if (code >= 0x20 && code <= 0xfe) return code;
    return 0x01000000 | code;
  }
  return 0;
}

/**
 * Interactive Intel AMT Hardware KVMR (RFB 3.8/4.0) HTML5 canvas client over `/ws/amt-kvm/:deviceId`.
 */
const AmtKvmSession: React.FC<AmtKvmCanvasProps & { onRetry: () => void }> = ({
  deviceId,
  hostname,
  amtToken,
  onRetry
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const fbDimRef = useRef<{ w: number; h: number }>({ w: 800, h: 600 });
  const btnMaskRef = useRef<number>(0);
  const pendingMouseRef = useRef<{ x: number; y: number; mask: number } | null>(null);
  const mouseRafRef = useRef<number | null>(null);

  const [status, setStatus] = useState<{
    state: string;
    transport: string;
    detail: string;
    w: number;
    h: number;
    frames: number;
    rxBytes: number;
    hasFramebuffer: boolean;
  }>({
    state: 'connecting',
    transport: 'CIRA / TCP',
    detail: `Connecting Intel AMT KVMR tunnel to ${hostname}...`,
    w: 800,
    h: 600,
    frames: 0,
    rxBytes: 0,
    hasFramebuffer: false
  });

  const sendKeySym = (keySym: number, down: boolean) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN || !keySym) return;
    const pkt = new Uint8Array(8);
    pkt[0] = 4; // KeyEvent
    pkt[1] = down ? 1 : 0;
    pkt[4] = (keySym >>> 24) & 0xff;
    pkt[5] = (keySym >>> 16) & 0xff;
    pkt[6] = (keySym >>> 8) & 0xff;
    pkt[7] = keySym & 0xff;
    ws.send(pkt);
  };

  const sendPointer = (x: number, y: number, mask: number) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const pkt = new Uint8Array(6);
    pkt[0] = 5; // PointerEvent
    pkt[1] = mask & 0xff;
    pkt[2] = (x >>> 8) & 0xff;
    pkt[3] = x & 0xff;
    pkt[4] = (y >>> 8) & 0xff;
    pkt[5] = y & 0xff;
    ws.send(pkt);
  };

  const handleSendCtrlAltDel = () => {
    sendKeySym(0xffe3, true); // Control_L
    sendKeySym(0xffe9, true); // Alt_L
    sendKeySym(0xffff, true); // Delete
    sendKeySym(0xffff, false);
    sendKeySym(0xffe9, false);
    sendKeySym(0xffe3, false);
  };

  useEffect(() => {
    let cancelled = false;
    let ws: WebSocket | null = null;
    btnMaskRef.current = 0;

    (async () => {
      const queryParts: string[] = [];
      try {
        const tk = await fetchWsTicket();
        if (tk?.ticket) queryParts.push(`ticket=${encodeURIComponent(tk.ticket)}`);
      } catch {
        // Proceed without ticket if ticket endpoint fails; server will enforce auth
      }
      if (amtToken) {
        queryParts.push(`amtToken=${encodeURIComponent(amtToken)}`);
      }
      if (cancelled) return;

      const query = queryParts.length > 0 ? `?${queryParts.join('&')}` : '';
      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${wsProto}//${window.location.host}/ws/amt-kvm/${encodeURIComponent(deviceId)}${query}`);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      let phase: RfbPhase = 'proto';
      let rfbMinor = 8;
      let secCount = 0;
      let serverInitPendingW = 800;
      let serverInitPendingH = 600;
      let serverInitNameLen = 0;
      let rxBuf: Uint8Array = new Uint8Array(0);
      let fbW = 800;
      let fbH = 600;
      let imgData: ImageData | null = null;

      // Active FramebufferUpdate decode state
      let inUpdate = false;
      let rectsRemaining = 0;
      let curRect: { x: number; y: number; w: number; h: number; enc: number } | null = null;
      let rreLeft = -1;
      let rreNeedBg = false;
      let hextileIdx = 0;
      let hextileBg: [number, number, number, number] = [0, 0, 0, 255];
      let hextileFg: [number, number, number, number] = [255, 255, 255, 255];
      let curSubMode: 'need_subenc' | 'raw' | 'bg' | 'fg' | 'subcount' | 'subrects' | 'done' = 'need_subenc';
      let curTileSubenc = 0;
      let curTileSubrects = 0;

      const ensureBacking = (w: number, h: number) => {
        fbW = Math.max(1, w);
        fbH = Math.max(1, h);
        fbDimRef.current = { w: fbW, h: fbH };
        const canvas = canvasRef.current;
        if (canvas) {
          canvas.width = fbW;
          canvas.height = fbH;
          const ctx = canvas.getContext('2d');
          if (ctx) {
            imgData = ctx.createImageData(fbW, fbH);
            const d = imgData.data;
            for (let i = 0; i < d.length; i += 4) {
              d[i] = 8;
              d[i + 1] = 12;
              d[i + 2] = 22;
              d[i + 3] = 255;
            }
          }
        }
      };

      const paintPixel = (px: number, py: number, r: number, g: number, b: number) => {
        if (!imgData || px < 0 || py < 0 || px >= fbW || py >= fbH) return;
        const idx = (py * fbW + px) * 4;
        imgData.data[idx] = r;
        imgData.data[idx + 1] = g;
        imgData.data[idx + 2] = b;
        imgData.data[idx + 3] = 255;
      };

      const fillBlock = (bx: number, by: number, bw: number, bh: number, rgba: [number, number, number, number]) => {
        if (!imgData) return;
        for (let yy = by; yy < by + bh && yy < fbH; yy++) {
          if (yy < 0) continue;
          for (let xx = bx; xx < bx + bw && xx < fbW; xx++) {
            if (xx < 0) continue;
            const idx = (yy * fbW + xx) * 4;
            imgData.data[idx] = rgba[0];
            imgData.data[idx + 1] = rgba[1];
            imgData.data[idx + 2] = rgba[2];
            imgData.data[idx + 3] = 255;
          }
        }
      };

      const flushCanvasAndRequestNext = () => {
        const canvas = canvasRef.current;
        const ctx = canvas?.getContext('2d');
        if (ctx && imgData) {
          ctx.putImageData(imgData, 0, 0);
        }
        setStatus((prev) =>
          prev.hasFramebuffer && prev.w === fbW && prev.h === fbH && prev.state === 'rfb_live'
            ? prev
            : {
                ...prev,
                state: 'rfb_live',
                w: fbW,
                h: fbH,
                hasFramebuffer: true
              }
        );
        sendFbRequest(1, 0, 0, fbW, fbH);
      };

      const sendFbRequest = (inc: number, x: number, y: number, w: number, h: number) => {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        const req = new Uint8Array(10);
        req[0] = 3; // FramebufferUpdateRequest
        req[1] = inc;
        req[2] = (x >>> 8) & 0xff;
        req[3] = x & 0xff;
        req[4] = (y >>> 8) & 0xff;
        req[5] = y & 0xff;
        req[6] = (w >>> 8) & 0xff;
        req[7] = w & 0xff;
        req[8] = (h >>> 8) & 0xff;
        req[9] = h & 0xff;
        ws.send(req);
      };

      const sendPixelFormatAndEncodings = () => {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        // SetPixelFormat: 32bpp, 24 depth, little endian, true-color, RGB at BGRX shifts (B=0, G=8, R=16)
        const pf = new Uint8Array(20);
        pf[0] = 0;
        pf[4] = 32; // bpp
        pf[5] = 24; // depth
        pf[6] = 0;  // little endian
        pf[7] = 1;  // true color
        pf[8] = 0; pf[9] = 255;   // red-max
        pf[10] = 0; pf[11] = 255; // green-max
        pf[12] = 0; pf[13] = 255; // blue-max
        pf[14] = 16; // red-shift
        pf[15] = 8;  // green-shift
        pf[16] = 0;  // blue-shift
        ws.send(pf);

        // SetEncodings: Raw(0), CopyRect(1), RRE(2), Hextile(5), DesktopSize(-223)
        const encs = [0, 1, 2, 5, -223];
        const se = new Uint8Array(4 + encs.length * 4);
        se[0] = 2;
        se[2] = (encs.length >>> 8) & 0xff;
        se[3] = encs.length & 0xff;
        encs.forEach((e, idx) => {
          const o = 4 + idx * 4;
          se[o] = (e >>> 24) & 0xff;
          se[o + 1] = (e >>> 16) & 0xff;
          se[o + 2] = (e >>> 8) & 0xff;
          se[o + 3] = e & 0xff;
        });
        ws.send(se);
      };

      const processRfb = () => {
        while (rxBuf.length > 0) {
          if (phase === 'proto') {
            if (rxBuf.length < 12) return;
            const verStr = new TextDecoder().decode(rxBuf.subarray(0, 12));
            rxBuf = rxBuf.subarray(12);
            const m = verStr.match(/RFB\s+(\d+)\.(\d+)/);
            rfbMinor = m ? parseInt(m[2], 10) : 8;
            const replyVer = rfbMinor >= 8 ? 'RFB 003.008\n' : rfbMinor === 7 ? 'RFB 003.007\n' : 'RFB 003.003\n';
            ws?.send(new TextEncoder().encode(replyVer));
            phase = rfbMinor >= 7 ? 'sec_count' : 'sec_v33';
          } else if (phase === 'sec_count') {
            if (rxBuf.length < 1) return;
            secCount = rxBuf[0];
            rxBuf = rxBuf.subarray(1);
            if (secCount === 0) {
              phase = 'sec_fail_len';
            } else {
              phase = 'sec_list';
            }
          } else if (phase === 'sec_list') {
            if (rxBuf.length < secCount) return;
            const types = Array.from(rxBuf.subarray(0, secCount));
            rxBuf = rxBuf.subarray(secCount);
            if (types.includes(1)) {
              ws?.send(new Uint8Array([1])); // Security None (AMT already authenticated at 0x13/0x14)
              phase = rfbMinor >= 8 ? 'sec_result' : 'server_init';
              if (phase === 'server_init') ws?.send(new Uint8Array([1]));
            } else {
              setStatus((p) => ({ ...p, state: 'error', detail: `Unsupported RFB security types: ${types.join(', ')}` }));
              ws?.close();
              return;
            }
          } else if (phase === 'sec_v33') {
            if (rxBuf.length < 4) return;
            const secType = readU32BE(rxBuf, 0);
            rxBuf = rxBuf.subarray(4);
            if (secType === 1) {
              ws?.send(new Uint8Array([1])); // ClientInit shared=1
              phase = 'server_init';
            } else if (secType === 0) {
              phase = 'sec_fail_len';
            } else {
              setStatus((p) => ({ ...p, state: 'error', detail: `RFB 3.3 requested unsupported auth type ${secType}` }));
              ws?.close();
              return;
            }
          } else if (phase === 'sec_result') {
            if (rxBuf.length < 4) return;
            const ok = readU32BE(rxBuf, 0);
            rxBuf = rxBuf.subarray(4);
            if (ok === 0) {
              ws?.send(new Uint8Array([1])); // ClientInit shared=1
              phase = 'server_init';
            } else {
              phase = 'sec_fail_len';
            }
          } else if (phase === 'sec_fail_len') {
            if (rxBuf.length < 4) return;
            serverInitNameLen = readU32BE(rxBuf, 0);
            if (serverInitNameLen > MAX_RFB_MSG_LEN) {
              setStatus((p) => ({ ...p, state: 'error', hasFramebuffer: false, detail: 'RFB security failure message exceeded size limit.' }));
              ws?.close();
              return;
            }
            rxBuf = rxBuf.subarray(4);
            phase = 'sec_fail_msg';
          } else if (phase === 'sec_fail_msg') {
            if (rxBuf.length < serverInitNameLen) return;
            const reason = new TextDecoder().decode(rxBuf.subarray(0, serverInitNameLen));
            rxBuf = rxBuf.subarray(serverInitNameLen);
            setStatus((p) => ({ ...p, state: 'error', detail: `RFB Security failed: ${reason}` }));
            ws?.close();
            return;
          } else if (phase === 'server_init') {
            if (rxBuf.length < 24) return;
            serverInitPendingW = Math.max(1, Math.min(8192, readU16BE(rxBuf, 0)));
            serverInitPendingH = Math.max(1, Math.min(8192, readU16BE(rxBuf, 2)));
            serverInitNameLen = readU32BE(rxBuf, 20);
            if (serverInitNameLen > MAX_RFB_MSG_LEN) {
              setStatus((p) => ({ ...p, state: 'error', hasFramebuffer: false, detail: 'RFB desktop name exceeded size limit.' }));
              ws?.close();
              return;
            }
            rxBuf = rxBuf.subarray(24);
            phase = 'server_init_name';
          } else if (phase === 'server_init_name') {
            if (rxBuf.length < serverInitNameLen) return;
            const deskName = new TextDecoder().decode(rxBuf.subarray(0, serverInitNameLen));
            rxBuf = rxBuf.subarray(serverInitNameLen);
            ensureBacking(serverInitPendingW, serverInitPendingH);
            setStatus((p) => ({
              ...p,
              state: 'rfb_live',
              w: fbW,
              h: fbH,
              detail: `Intel AMT KVMR live (${fbW}×${fbH}${deskName ? ` — ${deskName}` : ''})`
            }));
            sendPixelFormatAndEncodings();
            sendFbRequest(0, 0, 0, fbW, fbH);
            phase = 'msg_loop';
          } else if (phase === 'msg_loop') {
            if (!inUpdate) {
              const msgType = rxBuf[0];
              if (msgType === 0) {
                if (rxBuf.length < 4) return;
                rectsRemaining = readU16BE(rxBuf, 2);
                rxBuf = rxBuf.subarray(4);
                inUpdate = true;
                curRect = null;
                if (rectsRemaining === 0) {
                  inUpdate = false;
                  flushCanvasAndRequestNext();
                }
              } else if (msgType === 1) {
                // SetColourMapEntries
                if (rxBuf.length < 6) return;
                const numColors = readU16BE(rxBuf, 4);
                const need = 6 + numColors * 6;
                if (rxBuf.length < need) return;
                rxBuf = rxBuf.subarray(need);
              } else if (msgType === 2) {
                // Bell
                rxBuf = rxBuf.subarray(1);
              } else if (msgType === 3) {
                // ServerCutText
                if (rxBuf.length < 8) return;
                const txtLen = readU32BE(rxBuf, 4);
                if (txtLen > MAX_RFB_MSG_LEN) {
                  setStatus((p) => ({ ...p, state: 'error', hasFramebuffer: false, detail: 'RFB clipboard text exceeded size limit.' }));
                  ws?.close();
                  return;
                }
                if (rxBuf.length < 8 + txtLen) return;
                rxBuf = rxBuf.subarray(8 + txtLen);
              } else {
                rxBuf = rxBuf.subarray(1);
              }
            } else {
              if (!curRect) {
                if (rxBuf.length < 12) return;
                curRect = {
                  x: readU16BE(rxBuf, 0),
                  y: readU16BE(rxBuf, 2),
                  w: readU16BE(rxBuf, 4),
                  h: readU16BE(rxBuf, 6),
                  enc: readI32BE(rxBuf, 8)
                };
                rxBuf = rxBuf.subarray(12);
                rreLeft = -1;
                rreNeedBg = false;
                hextileIdx = 0;
                curSubMode = 'need_subenc';
              }

              const r = curRect;
              if (r.enc === -223) {
                // DesktopSize pseudo-encoding
                if (r.w <= 0 || r.h <= 0 || r.w > 8192 || r.h > 8192) {
                  setStatus((p) => ({
                    ...p,
                    state: 'error',
                    hasFramebuffer: false,
                    detail: `Invalid RFB desktop size (${r.w}x${r.h}).`
                  }));
                  ws?.close();
                  return;
                }
                ensureBacking(r.w, r.h);
                curRect = null;
                rectsRemaining--;
              } else if (r.w <= 0 || r.h <= 0 || r.x + r.w > fbW || r.y + r.h > fbH) {
                setStatus((p) => ({
                  ...p,
                  state: 'error',
                  hasFramebuffer: false,
                  detail: `Out-of-bounds RFB rectangle (${r.x},${r.y} ${r.w}x${r.h} for ${fbW}x${fbH}).`
                }));
                ws?.close();
                return;
              } else if (r.enc === 0) {
                // Raw 32-bit pixels (BGRX byte order matching our SetPixelFormat)
                const byteNeed = r.w * r.h * 4;
                if (rxBuf.length < byteNeed) return;
                for (let py = 0; py < r.h; py++) {
                  const rowBase = py * r.w * 4;
                  for (let px = 0; px < r.w; px++) {
                    const pIdx = rowBase + px * 4;
                    paintPixel(r.x + px, r.y + py, rxBuf[pIdx + 2], rxBuf[pIdx + 1], rxBuf[pIdx]);
                  }
                }
                rxBuf = rxBuf.subarray(byteNeed);
                curRect = null;
                rectsRemaining--;
              } else if (r.enc === 1) {
                // CopyRect
                if (rxBuf.length < 4) return;
                const srcX = readU16BE(rxBuf, 0);
                const srcY = readU16BE(rxBuf, 2);
                rxBuf = rxBuf.subarray(4);
                if (imgData) {
                  const snap = new Uint8ClampedArray(imgData.data);
                  for (let py = 0; py < r.h; py++) {
                    for (let px = 0; px < r.w; px++) {
                      const sx = srcX + px;
                      const sy = srcY + py;
                      if (sx < fbW && sy < fbH) {
                        const sIdx = (sy * fbW + sx) * 4;
                        paintPixel(r.x + px, r.y + py, snap[sIdx], snap[sIdx + 1], snap[sIdx + 2]);
                      }
                    }
                  }
                }
                curRect = null;
                rectsRemaining--;
              } else if (r.enc === 2) {
                // RRE
                if (rreLeft < 0) {
                  if (rxBuf.length < 4) return;
                  rreLeft = readU32BE(rxBuf, 0);
                  rreNeedBg = true;
                  rxBuf = rxBuf.subarray(4);
                }
                if (rreNeedBg) {
                  if (rxBuf.length < 4) return;
                  fillBlock(r.x, r.y, r.w, r.h, [rxBuf[2], rxBuf[1], rxBuf[0], 255]);
                  rxBuf = rxBuf.subarray(4);
                  rreNeedBg = false;
                }
                while (rreLeft > 0) {
                  if (rxBuf.length < 12) return;
                  const sx = readU16BE(rxBuf, 4);
                  const sy = readU16BE(rxBuf, 6);
                  const sw = readU16BE(rxBuf, 8);
                  const sh = readU16BE(rxBuf, 10);
                  fillBlock(r.x + sx, r.y + sy, sw, sh, [rxBuf[2], rxBuf[1], rxBuf[0], 255]);
                  rxBuf = rxBuf.subarray(12);
                  rreLeft--;
                }
                curRect = null;
                rectsRemaining--;
              } else if (r.enc === 5) {
                // Hextile
                const tilesX = Math.max(1, Math.ceil(r.w / 16));
                const tilesY = Math.max(1, Math.ceil(r.h / 16));
                const totalTiles = tilesX * tilesY;
                while (hextileIdx < totalTiles) {
                  const tx = hextileIdx % tilesX;
                  const ty = Math.floor(hextileIdx / tilesX);
                  const tileX = r.x + tx * 16;
                  const tileY = r.y + ty * 16;
                  const tileW = Math.min(16, r.x + r.w - tileX);
                  const tileH = Math.min(16, r.y + r.h - tileY);

                  if (curSubMode === 'need_subenc') {
                    if (rxBuf.length < 1) return;
                    curTileSubenc = rxBuf[0];
                    rxBuf = rxBuf.subarray(1);
                    curSubMode = (curTileSubenc & 1) ? 'raw' : (curTileSubenc & 2) ? 'bg' : (curTileSubenc & 4) ? 'fg' : (curTileSubenc & 8) ? 'subcount' : 'done';
                  }
                  if (curSubMode === 'raw') {
                    const need = tileW * tileH * 4;
                    if (rxBuf.length < need) return;
                    for (let py = 0; py < tileH; py++) {
                      for (let px = 0; px < tileW; px++) {
                        const o = (py * tileW + px) * 4;
                        paintPixel(tileX + px, tileY + py, rxBuf[o + 2], rxBuf[o + 1], rxBuf[o]);
                      }
                    }
                    rxBuf = rxBuf.subarray(need);
                    curSubMode = 'done';
                  }
                  if (curSubMode === 'bg') {
                    if (rxBuf.length < 4) return;
                    hextileBg = [rxBuf[2], rxBuf[1], rxBuf[0], 255];
                    rxBuf = rxBuf.subarray(4);
                    curSubMode = (curTileSubenc & 4) ? 'fg' : (curTileSubenc & 8) ? 'subcount' : 'done';
                  }
                  if (curSubMode === 'fg') {
                    if (rxBuf.length < 4) return;
                    hextileFg = [rxBuf[2], rxBuf[1], rxBuf[0], 255];
                    rxBuf = rxBuf.subarray(4);
                    curSubMode = (curTileSubenc & 8) ? 'subcount' : 'done';
                  }
                  if (curSubMode === 'subcount') {
                    if (!(curTileSubenc & 1)) {
                      fillBlock(tileX, tileY, tileW, tileH, hextileBg);
                    }
                    if (rxBuf.length < 1) return;
                    curTileSubrects = rxBuf[0];
                    rxBuf = rxBuf.subarray(1);
                    curSubMode = 'subrects';
                  }
                  if (curSubMode === 'subrects') {
                    const colored = Boolean(curTileSubenc & 16);
                    const recSz = colored ? 6 : 2;
                    const need = curTileSubrects * recSz;
                    if (rxBuf.length < need) return;
                    for (let si = 0; si < curTileSubrects; si++) {
                      const base = si * recSz;
                      const col: [number, number, number, number] = colored
                        ? [rxBuf[base + 2], rxBuf[base + 1], rxBuf[base], 255]
                        : hextileFg;
                      const xy = rxBuf[base + (colored ? 4 : 0)];
                      const wh = rxBuf[base + (colored ? 5 : 1)];
                      fillBlock(tileX + (xy >> 4), tileY + (xy & 0x0f), (wh >> 4) + 1, (wh & 0x0f) + 1, col);
                    }
                    rxBuf = rxBuf.subarray(need);
                    curSubMode = 'done';
                  }
                  if (curSubMode === 'done') {
                    if (!(curTileSubenc & 1) && !(curTileSubenc & 8)) {
                      fillBlock(tileX, tileY, tileW, tileH, hextileBg);
                    }
                    hextileIdx++;
                    curSubMode = 'need_subenc';
                  }
                }
                curRect = null;
                rectsRemaining--;
              } else {
                // Disconnect on unknown encoding to prevent RFB byte stream desynchronization
                setStatus((p) => ({
                  ...p,
                  state: 'error',
                  hasFramebuffer: false,
                  detail: `Unsupported RFB encoding (${r.enc}) — disconnected to prevent stream desync.`
                }));
                ws?.close();
                return;
              }

              if (rectsRemaining <= 0) {
                inUpdate = false;
                flushCanvasAndRequestNext();
              }
            }
          }
        }
      };

      ws.onmessage = (ev) => {
        if (cancelled) return;
        if (typeof ev.data === 'string') {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'amt_status') {
              setStatus((prev) => ({
                ...prev,
                state: String(msg.state || prev.state),
                transport: msg.transport ? String(msg.transport).toUpperCase() : prev.transport,
                detail: String(msg.detail || prev.detail)
              }));
            }
          } catch {
            // Ignore malformed JSON control frames
          }
        } else if (ev.data instanceof ArrayBuffer) {
          const chunk = new Uint8Array(ev.data);
          if (rxBuf.length + chunk.length > MAX_RFB_RX_BYTES) {
            setStatus((p) => ({ ...p, state: 'error', hasFramebuffer: false, detail: 'RFB receive buffer exceeded 32 MiB limit.' }));
            ws?.close();
            return;
          }
          rxBuf = concatU8(rxBuf, chunk);
          processRfb();
          if (rxBuf.byteOffset > 65536 && rxBuf.byteOffset > rxBuf.buffer.byteLength / 2) {
            rxBuf = rxBuf.slice();
          }
        }
      };

      ws.onerror = () => {
        if (!cancelled) {
          setStatus((prev) => ({
            ...prev,
            state: 'unavailable',
            hasFramebuffer: false,
            detail: prev.detail || 'Unable to connect to Intel vPro Hardware KVM.'
          }));
        }
      };

      ws.onclose = (ev) => {
        if (wsRef.current === ws) wsRef.current = null;
        if (!cancelled) {
          setStatus((prev) => ({
            ...prev,
            state: prev.state === 'error' ? 'error' : 'disconnected',
            hasFramebuffer: false,
            detail:
              prev.state === 'error'
                ? prev.detail
                : ev.reason || 'Intel AMT KVMR connection closed.'
          }));
        }
      };
    })();

    return () => {
      cancelled = true;
      if (mouseRafRef.current !== null) {
        cancelAnimationFrame(mouseRafRef.current);
        mouseRafRef.current = null;
      }
      if (wsRef.current === ws) wsRef.current = null;
      try {
        ws?.close();
      } catch {
        // Ignore WebSocket close errors on unmount
      }
    };
  }, [deviceId, hostname, amtToken]);

  const toCanvasPoint = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    return {
      x: Math.max(0, Math.min(fbDimRef.current.w - 1, Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * fbDimRef.current.w))),
      y: Math.max(0, Math.min(fbDimRef.current.h - 1, Math.round(((e.clientY - rect.top) / Math.max(1, rect.height)) * fbDimRef.current.h)))
    };
  };

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden', background: '#070b14' }} id="amt-kvm-canvas-view">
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
          <span className={`status-pill ${status.hasFramebuffer ? 'status-online' : 'status-reboot'}`} style={{ fontSize: '0.68rem' }}>
            {status.hasFramebuffer ? 'Connected' : status.state === 'connecting' ? 'Connecting' : 'Disconnected'}
          </span>
          <span>
            {status.detail}{status.hasFramebuffer ? ` • ${status.w}×${status.h}` : ''}
          </span>
        </div>
        <div style={{ display: 'flex', gap: '0.45rem' }}>
          <button type="button" className="btn-glass" style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }} onClick={handleSendCtrlAltDel}>
            <ShieldAlert size={12} /> Ctrl+Alt+Del
          </button>
          <button type="button" className="btn-glass btn-primary" style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }} onClick={onRetry}>
            <RefreshCw size={12} /> Reconnect
          </button>
        </div>
      </div>

      <div style={{ flex: 1, position: 'relative', display: 'flex', alignItems: 'center', justifyContent: 'center', overflow: 'auto', padding: '0.5rem' }}>
        <canvas
          ref={canvasRef}
          id="amt-rfb-canvas"
          tabIndex={0}
          style={{
            maxWidth: '100%',
            maxHeight: '100%',
            objectFit: 'contain',
            outline: 'none',
            borderRadius: '4px',
            display: status.hasFramebuffer ? 'block' : 'none',
            background: '#080c16',
            cursor: 'crosshair'
          }}
          onMouseMove={(e) => {
            const pt = toCanvasPoint(e);
            pendingMouseRef.current = { x: pt.x, y: pt.y, mask: btnMaskRef.current };
            if (mouseRafRef.current === null) {
              mouseRafRef.current = requestAnimationFrame(() => {
                mouseRafRef.current = null;
                if (pendingMouseRef.current) {
                  sendPointer(pendingMouseRef.current.x, pendingMouseRef.current.y, pendingMouseRef.current.mask);
                  pendingMouseRef.current = null;
                }
              });
            }
          }}
          onMouseDown={(e) => {
            e.currentTarget.focus();
            const bit = e.button === 0 ? 1 : e.button === 1 ? 2 : e.button === 2 ? 4 : 0;
            btnMaskRef.current |= bit;
            const pt = toCanvasPoint(e);
            sendPointer(pt.x, pt.y, btnMaskRef.current);
          }}
          onMouseUp={(e) => {
            const bit = e.button === 0 ? 1 : e.button === 1 ? 2 : e.button === 2 ? 4 : 0;
            btnMaskRef.current &= ~bit;
            const pt = toCanvasPoint(e);
            sendPointer(pt.x, pt.y, btnMaskRef.current);
          }}
          onWheel={(e) => {
            const pt = toCanvasPoint(e);
            const wheelBit = e.deltaY < 0 ? 8 : 16;
            sendPointer(pt.x, pt.y, btnMaskRef.current | wheelBit);
            sendPointer(pt.x, pt.y, btnMaskRef.current);
          }}
          onContextMenu={(e) => e.preventDefault()}
          onKeyDown={(e) => {
            e.preventDefault();
            const ks = mapDomKeyToX11Keysym(e.key);
            if (ks) sendKeySym(ks, true);
          }}
          onKeyUp={(e) => {
            e.preventDefault();
            const ks = mapDomKeyToX11Keysym(e.key);
            if (ks) sendKeySym(ks, false);
          }}
        />

        {!status.hasFramebuffer && (
          <div className="glass-card" style={{ maxWidth: '580px', width: '100%', padding: '1.65rem', display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <Cpu size={24} style={{ color: status.state === 'error' || status.state === 'unavailable' ? 'var(--accent-danger)' : 'var(--primary)' }} />
              <div>
                <h3 style={{ margin: 0, fontSize: '1.05rem' }}>Intel vPro Hardware KVM — {hostname}</h3>
                <div style={{ fontSize: '0.77rem', color: 'var(--text-dim)', marginTop: '0.15rem' }}>
                  Connection: <strong>{status.transport}</strong> • Status: <strong>{status.state === 'connecting' ? 'Connecting' : status.state === 'disconnected' ? 'Disconnected' : status.state === 'error' || status.state === 'unavailable' ? 'Unavailable' : status.state}</strong>
                </div>
              </div>
            </div>
            <div style={{ padding: '0.8rem 0.95rem', borderRadius: '8px', background: 'rgba(56, 189, 248, 0.08)', border: '1px solid rgba(56, 189, 248, 0.25)', fontSize: '0.82rem' }}>
              {status.detail}
            </div>
            <div>
              <button type="button" className="btn-glass btn-primary" onClick={onRetry}>
                <RefreshCw size={14} /> Retry Connection
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export const AmtKvmCanvas: React.FC<AmtKvmCanvasProps> = ({ deviceId, hostname, amtToken, onRequestFreshToken }) => {
  const [retrySeq, setRetrySeq] = useState(0);
  return (
    <AmtKvmSession
      key={`${deviceId}:${retrySeq}:${amtToken || ''}`}
      deviceId={deviceId}
      hostname={hostname}
      amtToken={amtToken}
      onRetry={() => {
        if (onRequestFreshToken) {
          onRequestFreshToken();
        } else {
          setRetrySeq((s) => s + 1);
        }
      }}
    />
  );
};
