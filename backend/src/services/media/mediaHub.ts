import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { spawn, type ChildProcessByStdio } from 'child_process';
import type { Writable, Readable } from 'stream';
import { db, RECORDINGS_DIR_PATH } from '../../db/index.js';

export type MediaSessionMode = 'interactive' | 'ghost';

export interface ActiveMediaSession {
  sessionId: string;
  deviceId: string;
  mode: MediaSessionMode;
  technician: string;
  startedAt: number;
  lastFrameAt: number;
  width: number;
  height: number;
  framesReceived: number;
  viewers: Set<any>;
  recordingEnabled: boolean;
  recordingId: string | null;
  videoPath: string | null;
  ffmpegProc: ChildProcessByStdio<Writable, null, Readable> | null;
  ffmpegFailed: boolean;
  ffmpegBackpressured: boolean;
  closing: boolean;
  recordingSaved: boolean;
  statusState?: string;
  statusMessage?: string;
  ghostDesktop?: string | null;
  lastFrame?: Buffer;
  lastFrameWidth?: number;
  lastFrameHeight?: number;
  idleCloseTimer?: ReturnType<typeof setTimeout>;
}

const ALLOWED_GHOST_LAUNCH_APPS = new Set([
  'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
  'taskmgr', 'taskmgr.exe', 'regedit', 'regedit.exe', 'notepad', 'notepad.exe',
  'control', 'control.exe', 'services.msc', 'eventvwr.msc', 'devmgmt.msc',
  'diskmgmt.msc', 'compmgmt.msc', 'mmc', 'mmc.exe', 'explorer', 'explorer.exe',
  'wt.exe', 'terminal', 'xterm', 'gnome-terminal', 'konsole', 'xfce4-terminal',
  'htop', 'top', 'bash', 'sh', 'zsh'
]);

const MAX_VIEWER_BUFFERED_BYTES = 2 * 1024 * 1024;

type AgentCommandSender = (deviceId: string, payload: Record<string, any>) => boolean;

class MediaRelayHub {
  private sessions = new Map<string, ActiveMediaSession>();
  private sendToAgent: AgentCommandSender | null = null;
  private ffmpegAvailableChecked = false;
  private ffmpegAvailable = true;

  public registerCommandSender(sender: AgentCommandSender): void {
    this.sendToAgent = sender;
  }

  public getSession(sessionId: string): ActiveMediaSession | undefined {
    return this.sessions.get(sessionId);
  }

  public createMediaSession(opts: {
    sessionId: string;
    deviceId: string;
    mode: MediaSessionMode;
    technician: string;
    recordingEnabled: boolean;
    fps?: number;
    maxWidth?: number;
    quality?: number;
  }): ActiveMediaSession {
    // Close any prior native media session for the same device cleanly
    for (const [existingId, existing] of this.sessions.entries()) {
      if (existing.deviceId === opts.deviceId && existingId !== opts.sessionId) {
        void this.closeMediaSession(existingId, 'Replaced by newer remote session');
      }
    }

    const session: ActiveMediaSession = {
      sessionId: opts.sessionId,
      deviceId: opts.deviceId,
      mode: opts.mode,
      technician: opts.technician || 'admin',
      startedAt: Date.now(),
      lastFrameAt: 0,
      width: 0,
      height: 0,
      framesReceived: 0,
      viewers: new Set(),
      recordingEnabled: opts.recordingEnabled,
      recordingId: opts.recordingEnabled ? `rec-${crypto.randomUUID().slice(0, 8)}` : null,
      videoPath: null,
      ffmpegProc: null,
      ffmpegFailed: false,
      ffmpegBackpressured: false,
      closing: false,
      recordingSaved: false
    };

    this.sessions.set(opts.sessionId, session);

    if (this.sendToAgent) {
      this.sendToAgent(opts.deviceId, {
        type: 'media_start',
        sessionId: opts.sessionId,
        mode: opts.mode,
        fps: opts.fps || 8,
        maxWidth: opts.maxWidth || 1280,
        quality: opts.quality || 65
      });
    }

    // Safety timer if viewer never connects within 45s
    session.idleCloseTimer = setTimeout(() => {
      const cur = this.sessions.get(opts.sessionId);
      if (cur && cur.viewers.size === 0) {
        void this.closeMediaSession(opts.sessionId, 'No viewer connected within startup timeout');
      }
    }, 45_000);
    if (typeof session.idleCloseTimer.unref === 'function') session.idleCloseTimer.unref();

    return session;
  }

  private ensureFfmpegRecorder(sess: ActiveMediaSession): void {
    if (!sess.recordingEnabled || sess.ffmpegProc || sess.ffmpegFailed || sess.closing) return;
    if (this.ffmpegAvailableChecked && !this.ffmpegAvailable) {
      sess.ffmpegFailed = true;
      return;
    }

    try {
      fs.mkdirSync(RECORDINGS_DIR_PATH, { recursive: true });
      const recId = sess.recordingId || `rec-${crypto.randomUUID().slice(0, 8)}`;
      sess.recordingId = recId;
      const outPath = path.join(RECORDINGS_DIR_PATH, `${recId}.webm`);
      sess.videoPath = outPath;

      const proc = spawn(
        'ffmpeg',
        [
          '-hide_banner',
          '-loglevel',
          'error',
          '-y',
          '-f',
          'image2pipe',
          '-vcodec',
          'mjpeg',
          '-r',
          '8',
          '-i',
          '-',
          '-c:v',
          'libvpx',
          '-b:v',
          '1M',
          '-deadline',
          'realtime',
          '-cpu-used',
          '6',
          '-auto-alt-ref',
          '0',
          outPath
        ],
        { stdio: ['pipe', 'ignore', 'pipe'] }
      );

      this.ffmpegAvailableChecked = true;
      this.ffmpegAvailable = true;

      proc.on('error', () => {
        sess.ffmpegFailed = true;
        sess.ffmpegProc = null;
        this.ffmpegAvailable = false;
      });

      proc.on('exit', () => {
        if (sess.ffmpegProc === proc) {
          sess.ffmpegProc = null;
        }
      });

      proc.stdin.on('error', () => {
        sess.ffmpegFailed = true;
      });

      proc.stdin.on('drain', () => {
        sess.ffmpegBackpressured = false;
      });

      proc.stderr.on('data', () => {
        // Drain stderr so pipe never blocks
      });

      sess.ffmpegProc = proc;
    } catch {
      sess.ffmpegFailed = true;
      sess.ffmpegProc = null;
    }
  }

  public attachViewer(sessionId: string, viewerSocket: any): boolean {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing) return false;

    if (sess.idleCloseTimer) {
      clearTimeout(sess.idleCloseTimer);
      sess.idleCloseTimer = undefined;
    }

    sess.viewers.add(viewerSocket);

    try {
      viewerSocket.send(
        JSON.stringify({
          type: 'media_info',
          sessionId: sess.sessionId,
          deviceId: sess.deviceId,
          mode: sess.mode,
          recordingEnabled: sess.recordingEnabled,
          width: sess.width,
          height: sess.height,
          statusState: sess.statusState || null,
          statusMessage: sess.statusMessage || null,
          ghostDesktop: sess.ghostDesktop || null
        })
      );
      if (sess.statusState || sess.statusMessage) {
        viewerSocket.send(
          JSON.stringify({
            type: 'media_status',
            sessionId: sess.sessionId,
            state: sess.statusState || 'active',
            detail: sess.statusMessage || '',
            ghostDesktop: sess.ghostDesktop || null
          })
        );
      }
      if (sess.lastFrame && sess.lastFrameWidth && sess.lastFrameHeight) {
        const pkt = this.buildViewerPacket(sess.lastFrameWidth, sess.lastFrameHeight, sess.lastFrame);
        viewerSocket.send(pkt, { binary: true });
      }
    } catch {
      // Ignore send error on attach
    }

    return true;
  }

  public detachViewer(sessionId: string, viewerSocket: any): void {
    const sess = this.sessions.get(sessionId);
    if (!sess) return;
    sess.viewers.delete(viewerSocket);

    if (sess.viewers.size === 0 && !sess.closing) {
      // Short grace period for pop-out reload or transient reconnect before finalizing session
      sess.idleCloseTimer = setTimeout(() => {
        const cur = this.sessions.get(sessionId);
        if (cur && cur.viewers.size === 0) {
          void this.closeMediaSession(sessionId, 'All viewers disconnected');
        }
      }, 2500);
      if (typeof sess.idleCloseTimer.unref === 'function') sess.idleCloseTimer.unref();
    }
  }

  private buildViewerPacket(width: number, height: number, jpegBuf: Buffer): Buffer {
    const header = Buffer.allocUnsafe(4);
    header.writeUInt16BE(Math.max(1, Math.min(65535, width)), 0);
    header.writeUInt16BE(Math.max(1, Math.min(65535, height)), 2);
    return Buffer.concat([header, jpegBuf]);
  }

  public handleAgentFrame(sessionId: string, width: number, height: number, jpegBuf: Buffer): void {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing || jpegBuf.length === 0) return;

    sess.lastFrameAt = Date.now();
    sess.width = width || sess.width;
    sess.height = height || sess.height;
    sess.framesReceived += 1;
    sess.lastFrame = jpegBuf;
    sess.lastFrameWidth = sess.width;
    sess.lastFrameHeight = sess.height;

    const packet = this.buildViewerPacket(sess.width, sess.height, jpegBuf);
    for (const viewer of Array.from(sess.viewers)) {
      if (viewer.readyState === 1) {
        if (typeof viewer.bufferedAmount === 'number' && viewer.bufferedAmount > MAX_VIEWER_BUFFERED_BYTES) {
          continue; // Drop frame for slow viewer rather than growing heap unboundedly
        }
        try {
          viewer.send(packet, { binary: true });
        } catch {
          sess.viewers.delete(viewer);
        }
      } else if (viewer.readyState >= 2) {
        sess.viewers.delete(viewer);
      }
    }

    if (sess.recordingEnabled && !sess.ffmpegFailed) {
      this.ensureFfmpegRecorder(sess);
      const stdin = sess.ffmpegProc?.stdin;
      if (stdin && stdin.writable && !sess.ffmpegBackpressured) {
        try {
          const ok = stdin.write(jpegBuf);
          if (!ok) sess.ffmpegBackpressured = true;
        } catch {
          sess.ffmpegFailed = true;
        }
      }
    }
  }

  public handleAgentStatus(sessionId: string, status: Record<string, any>): void {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing) return;
    if (typeof status.state === 'string') {
      sess.statusState = status.state;
    }
    if (typeof status.detail === 'string') {
      sess.statusMessage = status.detail;
    }
    if (status.ghostDesktop !== undefined) {
      sess.ghostDesktop = status.ghostDesktop ? String(status.ghostDesktop) : null;
    }
    const payload = JSON.stringify({
      type: 'media_status',
      sessionId,
      state: status.state || 'active',
      detail: status.detail || '',
      ghostDesktop: status.ghostDesktop || null,
      windows: status.windows || undefined
    });
    for (const viewer of Array.from(sess.viewers)) {
      if (viewer.readyState === 1) {
        try {
          viewer.send(payload);
        } catch {}
      }
    }
  }

  public forwardViewerMessage(sessionId: string, msg: Record<string, any>, isGhostPermitted = true): boolean {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing || !this.sendToAgent) return false;
    const msgType = String(msg.type || '');
    if (msgType === 'media_stop') {
      void this.closeMediaSession(sessionId, 'Closed by technician');
      return true;
    }

    // Strict viewer-to-agent allowlist prevents injecting rpc_exec / task / pty_open / media_start (C1)
    let sanitized: Record<string, any> | null = null;
    if (msgType === 'media_input') {
      sanitized = {
        type: 'media_input',
        sessionId,
        event: String(msg.event || '').slice(0, 32),
        x: Number.isFinite(Number(msg.x)) ? Number(msg.x) : 0,
        y: Number.isFinite(Number(msg.y)) ? Number(msg.y) : 0,
        button: msg.button ? String(msg.button).slice(0, 16) : undefined,
        deltaY: Number.isFinite(Number(msg.deltaY)) ? Number(msg.deltaY) : undefined,
        key: msg.key !== undefined ? String(msg.key).slice(0, 64) : undefined,
        code: msg.code !== undefined ? String(msg.code).slice(0, 64) : undefined,
        ctrl: Boolean(msg.ctrl),
        shift: Boolean(msg.shift),
        alt: Boolean(msg.alt),
        meta: Boolean(msg.meta)
      };
    } else if (msgType === 'media_clipboard') {
      const text = typeof msg.text === 'string' ? msg.text.slice(0, 65536) : '';
      if (!text) return false;
      sanitized = { type: 'media_clipboard', sessionId, text };
    } else if (msgType === 'set_quality') {
      sanitized = {
        type: 'set_quality',
        sessionId,
        fps: Math.max(2, Math.min(20, Number(msg.fps) || 8)),
        maxWidth: Math.max(640, Math.min(1920, Number(msg.maxWidth) || 1280)),
        quality: Math.max(30, Math.min(95, Number(msg.quality) || 65))
      };
    } else if (msgType === 'send_sas') {
      sanitized = { type: 'send_sas', sessionId };
    } else if (msgType === 'ghost_launch' && sess.mode === 'ghost' && isGhostPermitted) {
      const rawCmd = String(msg.command || msg.app || '').trim();
      const normalized = rawCmd.toLowerCase();
      if (!rawCmd || !ALLOWED_GHOST_LAUNCH_APPS.has(normalized)) {
        return false;
      }
      sanitized = { type: 'ghost_launch', sessionId, command: rawCmd };
    }

    if (!sanitized) return false;
    return this.sendToAgent(sess.deviceId, sanitized);
  }

  public handleAgentDisconnect(deviceId: string): void {
    for (const [sid, sess] of this.sessions.entries()) {
      if (sess.deviceId === deviceId) {
        void this.closeMediaSession(sid, 'Endpoint WebSocket disconnected');
      }
    }
  }

  public async closeMediaSession(sessionId: string, reason = 'Session closed'): Promise<{ recordingId?: string; saved: boolean }> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing) {
      return { saved: false };
    }
    sess.closing = true;
    if (sess.idleCloseTimer) {
      clearTimeout(sess.idleCloseTimer);
      sess.idleCloseTimer = undefined;
    }
    this.sessions.delete(sessionId);

    if (this.sendToAgent) {
      try {
        this.sendToAgent(sess.deviceId, { type: 'media_stop', sessionId, reason });
      } catch {}
    }

    for (const viewer of Array.from(sess.viewers)) {
      try {
        if (viewer.readyState === 1) {
          viewer.send(JSON.stringify({ type: 'media_closed', sessionId, reason }));
          viewer.close(1000, reason);
        }
      } catch {}
    }
    sess.viewers.clear();

    const proc = sess.ffmpegProc;
    sess.ffmpegProc = null;
    if (proc) {
      await new Promise<void>((resolve) => {
        let settled = false;
        const done = () => {
          if (!settled) {
            settled = true;
            resolve();
          }
        };
        const killTimer = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {}
          done();
        }, 5000);
        if (typeof killTimer.unref === 'function') killTimer.unref();

        proc.once('close', () => {
          clearTimeout(killTimer);
          done();
        });
        try {
          if (proc.stdin.writable) {
            proc.stdin.end();
          } else {
            clearTimeout(killTimer);
            done();
          }
        } catch {
          clearTimeout(killTimer);
          done();
        }
      });
    }

    if (sess.recordingEnabled && !sess.recordingSaved && (sess.framesReceived > 0 || Date.now() - sess.startedAt >= 1000)) {
      sess.recordingSaved = true;
      const recId = sess.recordingId || `rec-${crypto.randomUUID().slice(0, 8)}`;
      const durationSec = Math.max(1, Math.round((Date.now() - sess.startedAt) / 1000));
      let videoPath: string | null = null;
      let fileSizeBytes = 0;
      let sizeMb = 0;
      let sha256 = '';

      if (sess.videoPath && fs.existsSync(sess.videoPath)) {
        try {
          const stat = fs.statSync(sess.videoPath);
          if (stat.size > 0) {
            videoPath = sess.videoPath;
            fileSizeBytes = stat.size;
            sizeMb = Number((stat.size / (1024 * 1024)).toFixed(3));
            sha256 = await new Promise<string>((resolve, reject) => {
              const hash = crypto.createHash('sha256');
              const rs = fs.createReadStream(sess.videoPath!);
              rs.on('data', (chunk) => hash.update(chunk));
              rs.on('end', () => resolve(hash.digest('hex')));
              rs.on('error', reject);
            });
          }
        } catch {
          videoPath = null;
        }
      }

      if (!sha256) {
        const metaPayload = JSON.stringify({
          id: recId,
          deviceId: sess.deviceId,
          technician: sess.technician,
          durationSec,
          framesReceived: sess.framesReceived,
          mode: sess.mode,
          recordedAt: new Date().toISOString()
        });
        fileSizeBytes = Buffer.byteLength(metaPayload, 'utf8');
        sizeMb = Number((fileSizeBytes / (1024 * 1024)).toFixed(4));
        sha256 = crypto.createHash('sha256').update(metaPayload).digest('hex');
      }

      try {
        db.prepare(
          `INSERT INTO session_recordings (
             id, device_id, technician, duration_sec, file_path, video_path, mime_type,
             file_size_bytes, file_size_mb, sha256_hash, is_ghost_session
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          recId,
          sess.deviceId,
          sess.technician,
          durationSec,
          videoPath || path.join(RECORDINGS_DIR_PATH, `${recId}.json`),
          videoPath,
          videoPath ? 'video/webm' : 'application/json',
          fileSizeBytes,
          sizeMb,
          sha256,
          sess.mode === 'ghost' ? 1 : 0
        );
        return { recordingId: recId, saved: true };
      } catch {
        // Ignore DB write failures during teardown
      }
    }

    return { saved: false };
  }

  public async shutdown(): Promise<void> {
    const closingAll = Array.from(this.sessions.keys()).map((sid) =>
      this.closeMediaSession(sid, 'Server shutting down').catch(() => ({ saved: false }))
    );
    await Promise.all(closingAll);
  }
}

export const mediaHub = new MediaRelayHub();
