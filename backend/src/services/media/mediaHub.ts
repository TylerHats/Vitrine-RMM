import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { spawn, type ChildProcessByStdio } from 'child_process';
import type { Writable, Readable } from 'stream';
import { db, RECORDINGS_DIR_PATH } from '../../db/index.js';

export type MediaSessionMode = 'interactive' | 'ghost' | 'view_only';

export interface ViewerMessageContext {
  isGuest?: boolean;
  viewOnly?: boolean;
  isGhostPermitted?: boolean;
  actor?: string;
}

export interface ActiveMediaSession {
  sessionId: string;
  deviceId: string;
  mode: MediaSessionMode;
  technician: string;
  ownerUserId?: string | null;
  guestGrantId?: string | null;
  startedAt: number;
  lastFrameAt: number;
  width: number;
  height: number;
  framesReceived: number;
  recordedFrames: number;
  viewers: Set<any>;
  recordingEnabled: boolean;
  recordingPaused: boolean;
  recordingId: string | null;
  recordingStartedAt: number | null;
  recordingActor: string | null;
  videoPath: string | null;
  ffmpegProc: ChildProcessByStdio<Writable, null, Readable> | null;
  ffmpegFailed: boolean;
  ffmpegBackpressured: boolean;
  closing: boolean;
  recordingSaved: boolean;
  recordingPresetWidth: number;
  recordingPresetHeight: number;
  recordingPresetBitrate: string;
  statusState?: string;
  statusMessage?: string;
  ghostDesktop?: string | null;
  displays?: any[];
  activeMonitorIndex?: number;
  lastFrame?: Buffer;
  lastFrameWidth?: number;
  lastFrameHeight?: number;
  idleCloseTimer?: ReturnType<typeof setTimeout>;
  recordingTransitionChain?: Promise<any>;
  recordingTransitionDepth?: number;
}

const ALLOWED_GHOST_LAUNCH_APPS = new Set([
  'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
  'taskmgr', 'taskmgr.exe', 'regedit', 'regedit.exe', 'notepad', 'notepad.exe',
  'control', 'control.exe', 'services.msc', 'eventvwr.msc', 'devmgmt.msc',
  'diskmgmt.msc', 'compmgmt.msc', 'mmc', 'mmc.exe', 'explorer', 'explorer.exe',
  'appwiz.cpl', 'sysdm.cpl', 'ncpa.cpl', 'inetcpl.cpl', 'timedate.cpl', 'msiexec', 'msiexec.exe',
  'file-manager', 'settings', 'nautilus', 'dolphin', 'thunar', 'gnome-control-center', 'systemsettings',
  'wt.exe', 'terminal', 'xterm', 'gnome-terminal', 'konsole', 'xfce4-terminal',
  'htop', 'top', 'bash', 'sh', 'zsh'
]);

const ALLOWED_COMBOS = new Set([
  'ctrl_alt_del',
  'alt_tab',
  'alt_f4',
  'win',
  'ctrl_shift_esc',
  'ctrl_alt_backspace',
  'print_screen'
]);

interface RecordingQualityPreset {
  recWidth: number;
  recHeight: number;
  bitrate: string;
  fps: number;
  maxWidth: number;
  quality: number;
}

function resolveRecordingQualityPreset(): RecordingQualityPreset {
  let rawSetting = '';
  try {
    const row = db.prepare('SELECT session_recording_quality FROM settings WHERE id = 1').get() as
      | { session_recording_quality?: string }
      | undefined;
    rawSetting = String(row?.session_recording_quality || '').trim().toLowerCase();
  } catch {
    rawSetting = '';
  }

  if (rawSetting === '480p_compact' || rawSetting === 'compact' || rawSetting === 'low') {
    return {
      recWidth: 854,
      recHeight: 480,
      bitrate: '500k',
      fps: 8,
      maxWidth: 1280,
      quality: 60
    };
  }
  if (rawSetting === '720p_balanced' || rawSetting === 'balanced' || rawSetting === 'medium') {
    return {
      recWidth: 1280,
      recHeight: 720,
      bitrate: '1M',
      fps: 12,
      maxWidth: 1920,
      quality: 75
    };
  }
  if (rawSetting === '1080p_high') {
    return {
      recWidth: 1920,
      recHeight: 1080,
      bitrate: '2.5M',
      fps: 12,
      maxWidth: 1920,
      quality: 85
    };
  }
  // Default ('high' / unset)
  return {
    recWidth: 1920,
    recHeight: 1080,
    bitrate: '2M',
    fps: 12,
    maxWidth: 1920,
    quality: 75
  };
}

function clampInt(val: unknown, min: number, max: number, fallback: number): number {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (Buffer.byteLength(input, 'utf8') <= maxBytes) return input;
  let end = Math.min(input.length, maxBytes);
  while (end > 0 && Buffer.byteLength(input.slice(0, end), 'utf8') > maxBytes) {
    end = Math.max(0, end - Math.max(1, Math.ceil((Buffer.byteLength(input.slice(0, end), 'utf8') - maxBytes) / 4)));
  }
  return input.slice(0, end);
}

function sanitizeGhostLaunchCommand(rawInput: unknown): string | null {
  const raw = String(rawInput ?? '').trim();
  if (!raw || raw.length > 260) return null;
  if (/[\r\n\0]/.test(raw)) return null;
  if (/[;&|`$<>!{}()*?~'"]/.test(raw)) return null;
  if (/\.\.[\\/]/.test(raw)) return null;

  if (ALLOWED_GHOST_LAUNCH_APPS.has(raw.toLowerCase())) {
    return raw;
  }

  // Safe explicit Windows binary/applet (.exe, .msi, .cpl, .msc)
  if (
    /^(?:[a-zA-Z]:\\[^\\/:*?"<>|\r\n\0]+(?:\\[^\\/:*?"<>|\r\n\0]+)*|[a-zA-Z0-9._-]+)\.(?:exe|msi|cpl|msc)$/i.test(
      raw
    )
  ) {
    return raw;
  }

  // Safe explicit Unix executable path inside standard system/application directories
  if (
    /^\/(?:usr\/(?:local\/)?s?bin|bin|sbin|opt|Applications|System\/Applications)\/[a-zA-Z0-9._/@+\- ]+(?:\.app)?$/.test(
      raw
    ) &&
    !raw.includes('//')
  ) {
    return raw;
  }

  return null;
}

const MAX_VIEWER_BUFFERED_BYTES = 2 * 1024 * 1024;
const MAX_MEDIA_FRAME_BYTES = 4 * 1024 * 1024;
const MAX_CONCURRENT_FFMPEG_RECORDERS = 8;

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

  private scheduleIdleClose(sess: ActiveMediaSession, delayMs: number, reason: string): void {
    if (sess.idleCloseTimer) {
      clearTimeout(sess.idleCloseTimer);
      sess.idleCloseTimer = undefined;
    }
    sess.idleCloseTimer = setTimeout(() => {
      const cur = this.sessions.get(sess.sessionId);
      if (cur === sess && cur.viewers.size === 0 && !cur.closing) {
        void this.closeMediaSession(sess.sessionId, reason);
      }
    }, delayMs);
    if (typeof sess.idleCloseTimer.unref === 'function') sess.idleCloseTimer.unref();
  }

  private broadcastToViewers(sess: ActiveMediaSession, payloadObj: Record<string, any>): void {
    const serialized = JSON.stringify(payloadObj);
    for (const viewer of Array.from(sess.viewers)) {
      if (viewer.readyState === 1) {
        try {
          viewer.send(serialized);
        } catch {}
      }
    }
  }

  private broadcastRecordingStatus(sess: ActiveMediaSession): void {
    this.broadcastToViewers(sess, {
      type: 'recording_status',
      sessionId: sess.sessionId,
      recordingEnabled: sess.recordingEnabled,
      recordingPaused: sess.recordingPaused,
      recordingId: sess.recordingId,
      recordingSaved: sess.recordingSaved
    });
  }

  public createMediaSession(opts: {
    sessionId: string;
    deviceId: string;
    mode: MediaSessionMode;
    technician: string;
    ownerUserId?: string | null;
    guestGrantId?: string | null;
    recordingEnabled: boolean;
    fps?: number;
    maxWidth?: number;
    quality?: number;
  }): ActiveMediaSession {
    // Close any prior native media session for the same device or matching duplicate sessionId
    for (const [existingId, existing] of Array.from(this.sessions.entries())) {
      if (existing.deviceId === opts.deviceId || existingId === opts.sessionId) {
        void this.closeMediaSession(existingId, existingId === opts.sessionId ? 'Replaced by duplicate media session' : 'Replaced by newer remote session');
      }
    }

    const preset = resolveRecordingQualityPreset();
    const initialFps = clampInt(opts.fps, 2, 24, preset.fps);
    const initialMaxWidth = clampInt(opts.maxWidth, 640, 3840, preset.maxWidth);
    const initialQuality = clampInt(opts.quality, 30, 95, preset.quality);
    const initialActor = opts.technician || 'admin';
    const recEnabled = Boolean(opts.recordingEnabled);

    const session: ActiveMediaSession = {
      sessionId: opts.sessionId,
      deviceId: opts.deviceId,
      mode: opts.mode,
      technician: initialActor,
      ownerUserId: opts.ownerUserId ?? null,
      guestGrantId: opts.guestGrantId ?? null,
      startedAt: Date.now(),
      lastFrameAt: 0,
      width: 0,
      height: 0,
      framesReceived: 0,
      recordedFrames: 0,
      viewers: new Set(),
      recordingEnabled: recEnabled,
      recordingPaused: false,
      recordingId: recEnabled ? `rec-${crypto.randomUUID().slice(0, 8)}` : null,
      recordingStartedAt: recEnabled ? Date.now() : null,
      recordingActor: recEnabled ? initialActor : null,
      videoPath: null,
      ffmpegProc: null,
      ffmpegFailed: false,
      ffmpegBackpressured: false,
      closing: false,
      recordingSaved: false,
      recordingPresetWidth: preset.recWidth,
      recordingPresetHeight: preset.recHeight,
      recordingPresetBitrate: preset.bitrate
    };

    this.sessions.set(opts.sessionId, session);

    if (this.sendToAgent) {
      this.sendToAgent(opts.deviceId, {
        type: 'media_start',
        sessionId: opts.sessionId,
        mode: opts.mode,
        fps: initialFps,
        maxWidth: initialMaxWidth,
        quality: initialQuality
      });
    }

    // Safety timer if viewer never connects within 45s
    this.scheduleIdleClose(session, 45_000, 'No viewer connected within startup timeout');

    return session;
  }

  private ensureFfmpegRecorder(sess: ActiveMediaSession): void {
    if (!sess.recordingEnabled || sess.recordingPaused || sess.recordingSaved || sess.ffmpegProc || sess.ffmpegFailed || sess.closing) return;
    if (this.ffmpegAvailableChecked && !this.ffmpegAvailable) {
      sess.ffmpegFailed = true;
      return;
    }
    let activeRecorders = 0;
    for (const s of this.sessions.values()) {
      if (s.ffmpegProc && s.ffmpegProc.exitCode === null && !s.ffmpegProc.killed) {
        activeRecorders++;
      }
    }
    if (activeRecorders >= MAX_CONCURRENT_FFMPEG_RECORDERS) {
      sess.ffmpegFailed = true;
      return;
    }

    try {
      fs.mkdirSync(RECORDINGS_DIR_PATH, { recursive: true });
      const recId = sess.recordingId || `rec-${crypto.randomUUID().slice(0, 8)}`;
      sess.recordingId = recId;
      const outPath = path.join(RECORDINGS_DIR_PATH, `${recId}.webm`);
      sess.videoPath = outPath;

      const targetW = sess.recordingPresetWidth || 1920;
      const targetH = sess.recordingPresetHeight || 1080;
      const targetBitrate = sess.recordingPresetBitrate || '2M';
      // Scale & pad incoming MJPEG frames to constant dimensions so monitor/resolution changes mid-session never kill ffmpeg
      const safeVf = `scale=w=min(iw\\,${targetW}):h=min(ih\\,${targetH}):force_original_aspect_ratio=decrease:force_divisible_by=2,pad=${targetW}:${targetH}:(ow-iw)/2:(oh-ih)/2`;

      const proc = spawn(
        'ffmpeg',
        [
          '-hide_banner',
          '-loglevel',
          'error',
          '-y',
          '-use_wallclock_as_timestamps',
          '1',
          '-f',
          'image2pipe',
          '-vcodec',
          'mjpeg',
          '-i',
          '-',
          '-vf',
          safeVf,
          '-c:v',
          'libvpx',
          '-b:v',
          targetBitrate,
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

      proc.on('error', (err: NodeJS.ErrnoException) => {
        sess.ffmpegFailed = true;
        sess.ffmpegProc = null;
        if (err && err.code === 'ENOENT') {
          this.ffmpegAvailable = false;
        }
      });

      proc.on('exit', (_code, _signal) => {
        if (sess.ffmpegProc === proc) {
          sess.ffmpegProc = null;
          // Any unexpected exit (even code 0) while recording is active must latch ffmpegFailed
          // so subsequent frames do not respawn ffmpeg and overwrite the partial recording.
          if (sess.recordingEnabled && !sess.closing) {
            sess.ffmpegFailed = true;
          }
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
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        this.ffmpegAvailableChecked = true;
        this.ffmpegAvailable = false;
      }
      sess.ffmpegFailed = true;
      sess.ffmpegProc = null;
    }
  }

  private async stopFfmpegProcess(sess: ActiveMediaSession, preDetachedProc?: any): Promise<void> {
    const proc = preDetachedProc !== undefined ? preDetachedProc : sess.ffmpegProc;
    sess.ffmpegProc = null;
    if (proc && proc.exitCode === null && !proc.killed) {
      await new Promise<void>((resolve) => {
        let settled = false;
        const done = () => {
          if (!settled) {
            settled = true;
            clearTimeout(killTimer);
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

        proc.once('close', done);
        if (proc.exitCode !== null || proc.killed) {
          done();
          return;
        }
        try {
          if (proc.stdin.writable) {
            proc.stdin.end();
          } else {
            done();
          }
        } catch {
          done();
        }
      });
    } else if (proc) {
      try {
        proc.stdin?.end();
      } catch {}
    }
  }

  private async finalizeAndSaveRecording(
    sess: ActiveMediaSession,
    preDetachedProc?: any
  ): Promise<{ recordingId?: string; saved: boolean }> {
    const recIdSnapshot = sess.recordingId;
    const videoPathSnapshot = sess.videoPath;
    const recStartSnapshot = sess.recordingStartedAt || sess.startedAt;
    const actorSnapshot = sess.recordingActor || sess.technician;
    const recordedFramesSnapshot = sess.recordedFrames;
    const totalFramesSnapshot = sess.framesReceived;
    sess.recordingEnabled = false;
    sess.recordingPaused = false;
    sess.videoPath = null;
    sess.recordingStartedAt = null;
    await this.stopFfmpegProcess(sess, preDetachedProc);

    const elapsedMs = Date.now() - recStartSnapshot;
    if (
      sess.recordingSaved ||
      (!recIdSnapshot && !videoPathSnapshot) ||
      (recordedFramesSnapshot === 0 && totalFramesSnapshot === 0 && elapsedMs < 1000)
    ) {
      if (videoPathSnapshot && fs.existsSync(videoPathSnapshot)) {
        try {
          const stat = fs.statSync(videoPathSnapshot);
          if (stat.size === 0) fs.unlinkSync(videoPathSnapshot);
        } catch {}
      }
      return { saved: false };
    }

    sess.recordingSaved = true;
    const recId = recIdSnapshot || `rec-${crypto.randomUUID().slice(0, 8)}`;
    const durationSec = Math.max(1, Math.round(elapsedMs / 1000));
    const technicianActor = actorSnapshot;
    let videoPath: string | null = null;
    let fileSizeBytes = 0;
    let sizeMb = 0;
    let sha256 = '';
    const metaFilePath = path.join(RECORDINGS_DIR_PATH, `${recId}.json`);

    if (videoPathSnapshot && fs.existsSync(videoPathSnapshot)) {
      try {
        const stat = fs.statSync(videoPathSnapshot);
        if (stat.size > 0) {
          videoPath = videoPathSnapshot;
          fileSizeBytes = stat.size;
          sizeMb = Number((stat.size / (1024 * 1024)).toFixed(3));
          sha256 = await new Promise<string>((resolve, reject) => {
            const hash = crypto.createHash('sha256');
            const rs = fs.createReadStream(videoPathSnapshot);
            rs.on('data', (chunk) => hash.update(chunk));
            rs.on('end', () => resolve(hash.digest('hex')));
            rs.on('error', reject);
          });
        } else {
          // Remove empty 0-byte .webm left behind by failed or frame-starved ffmpeg spawns
          try {
            fs.unlinkSync(videoPathSnapshot);
          } catch {}
          videoPath = null;
        }
      } catch {
        try {
          if (videoPathSnapshot && fs.existsSync(videoPathSnapshot)) {
            const st = fs.statSync(videoPathSnapshot);
            if (st.size === 0) fs.unlinkSync(videoPathSnapshot);
          }
        } catch {}
        videoPath = null;
      }
    }

    if (!sha256) {
      const metaPayload = JSON.stringify({
        id: recId,
        deviceId: sess.deviceId,
        technician: technicianActor,
        durationSec,
        framesReceived: recordedFramesSnapshot || totalFramesSnapshot,
        mode: sess.mode,
        recordedAt: new Date().toISOString()
      });
      fileSizeBytes = Buffer.byteLength(metaPayload, 'utf8');
      sizeMb = Number((fileSizeBytes / (1024 * 1024)).toFixed(4));
      sha256 = crypto.createHash('sha256').update(metaPayload).digest('hex');
      try {
        fs.mkdirSync(RECORDINGS_DIR_PATH, { recursive: true });
        fs.writeFileSync(metaFilePath, metaPayload, 'utf8');
      } catch {
        // Ignore fallback metadata disk write failure
      }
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
        technicianActor,
        durationSec,
        videoPath || metaFilePath,
        videoPath,
        videoPath ? 'video/webm' : 'application/json',
        fileSizeBytes,
        sizeMb,
        sha256,
        sess.mode === 'ghost' ? 1 : 0
      );
      return { recordingId: recId, saved: true };
    } catch {
      return { saved: false };
    }
  }

  private enqueueRecordingTransition<T>(sess: ActiveMediaSession, op: () => Promise<T>): Promise<T> {
    sess.recordingTransitionDepth = (sess.recordingTransitionDepth || 0) + 1;
    const prev = sess.recordingTransitionChain || Promise.resolve();
    const next = prev.catch(() => {}).then(async () => {
      try {
        return await op();
      } finally {
        sess.recordingTransitionDepth = Math.max(0, (sess.recordingTransitionDepth || 1) - 1);
      }
    });
    sess.recordingTransitionChain = next.catch(() => {});
    return next;
  }

  public async startRecording(
    sessionId: string,
    actor?: string
  ): Promise<{ success: boolean; recordingEnabled: boolean; recordingPaused: boolean; recordingId: string | null; saved?: boolean; error?: string }> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing) {
      return { success: false, recordingEnabled: false, recordingPaused: false, recordingId: null, error: 'Active media session not found' };
    }
    return this.enqueueRecordingTransition(sess, async () => {
      if (sess.closing) {
        return { success: false, recordingEnabled: false, recordingPaused: false, recordingId: null, error: 'Active media session not found' };
      }
      if (sess.recordingEnabled && sess.recordingPaused) {
        sess.recordingPaused = false;
        this.broadcastRecordingStatus(sess);
        return {
          success: true,
          recordingEnabled: true,
          recordingPaused: false,
          recordingId: sess.recordingId
        };
      }

      if (sess.recordingEnabled && !sess.recordingPaused && sess.recordingId) {
        return {
          success: true,
          recordingEnabled: true,
          recordingPaused: false,
          recordingId: sess.recordingId
        };
      }

      const preset = resolveRecordingQualityPreset();
      sess.recordingPresetWidth = preset.recWidth;
      sess.recordingPresetHeight = preset.recHeight;
      sess.recordingPresetBitrate = preset.bitrate;
      sess.recordingId = `rec-${crypto.randomUUID().slice(0, 8)}`;
      sess.videoPath = null;
      sess.ffmpegFailed = false;
      sess.ffmpegBackpressured = false;
      sess.recordingSaved = false;
      sess.recordedFrames = 0;
      sess.recordingEnabled = true;
      sess.recordingPaused = false;
      sess.recordingStartedAt = Date.now();
      sess.recordingActor = actor || sess.technician;

      this.broadcastRecordingStatus(sess);
      return {
        success: true,
        recordingEnabled: true,
        recordingPaused: false,
        recordingId: sess.recordingId
      };
    });
  }

  public async pauseRecording(
    sessionId: string,
    paused = true
  ): Promise<{ success: boolean; recordingEnabled: boolean; recordingPaused: boolean; recordingId: string | null; saved?: boolean; error?: string }> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing || !sess.recordingEnabled) {
      return {
        success: false,
        recordingEnabled: Boolean(sess?.recordingEnabled),
        recordingPaused: Boolean(sess?.recordingPaused),
        recordingId: sess?.recordingId || null,
        error: 'Recording is not active on this session'
      };
    }
    return this.enqueueRecordingTransition(sess, async () => {
      if (sess.closing || !sess.recordingEnabled) {
        return {
          success: false,
          recordingEnabled: Boolean(sess.recordingEnabled),
          recordingPaused: Boolean(sess.recordingPaused),
          recordingId: sess.recordingId || null,
          error: 'Recording is not active on this session'
        };
      }
      sess.recordingPaused = Boolean(paused);
      this.broadcastRecordingStatus(sess);
      return {
        success: true,
        recordingEnabled: sess.recordingEnabled,
        recordingPaused: sess.recordingPaused,
        recordingId: sess.recordingId
      };
    });
  }

  public async stopRecording(
    sessionId: string
  ): Promise<{ success: boolean; recordingEnabled: boolean; recordingPaused: boolean; recordingId: string | null; saved: boolean; error?: string }> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing) {
      return { success: false, recordingEnabled: false, recordingPaused: false, recordingId: null, saved: false, error: 'Active media session not found' };
    }
    const idle = (sess.recordingTransitionDepth || 0) === 0;
    let syncPrevRecId: string | null = null;
    let syncShouldFinalize = false;
    let syncDetachedProc: ChildProcessByStdio<Writable, null, Readable> | null = null;
    if (idle) {
      // Detach synchronously when idle so in-flight video frames cannot respawn FFmpeg mid-stop
      syncPrevRecId = sess.recordingId;
      syncShouldFinalize = Boolean(sess.recordingEnabled || sess.ffmpegProc);
      syncDetachedProc = sess.ffmpegProc;
      sess.recordingEnabled = false;
      sess.recordingPaused = false;
      sess.ffmpegProc = null;
    }
    return this.enqueueRecordingTransition(sess, async () => {
      const prevRecId = idle ? syncPrevRecId : sess.recordingId;
      const detachedProc = idle ? syncDetachedProc : sess.ffmpegProc;
      const shouldFinalize = idle ? syncShouldFinalize : Boolean(sess.recordingEnabled || sess.ffmpegProc);
      if (!idle) {
        sess.recordingEnabled = false;
        sess.recordingPaused = false;
        sess.ffmpegProc = null;
      }
      const savedRes = shouldFinalize ? await this.finalizeAndSaveRecording(sess, detachedProc) : { saved: false };
      sess.videoPath = null;
      sess.recordingStartedAt = null;
      this.broadcastRecordingStatus(sess);
      return {
        success: true,
        recordingEnabled: false,
        recordingPaused: false,
        recordingId: savedRes.recordingId || prevRecId,
        saved: savedRes.saved
      };
    });
  }

  public async controlSessionRecording(
    sessionId: string,
    action: 'start' | 'pause' | 'resume' | 'stop',
    actor?: string
  ): Promise<{ success: boolean; recordingEnabled: boolean; recordingPaused: boolean; recordingId: string | null; saved?: boolean; error?: string }> {
    if (action === 'start') return this.startRecording(sessionId, actor);
    if (action === 'pause') return this.pauseRecording(sessionId, true);
    if (action === 'resume') return this.pauseRecording(sessionId, false);
    return this.stopRecording(sessionId);
  }

  public startSessionRecording(sessionId: string, actor?: string) {
    return this.startRecording(sessionId, actor);
  }
  public pauseSessionRecording(sessionId: string) {
    return this.pauseRecording(sessionId, true);
  }
  public resumeSessionRecording(sessionId: string) {
    return this.pauseRecording(sessionId, false);
  }
  public stopSessionRecording(sessionId: string) {
    return this.stopRecording(sessionId);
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
          recordingPaused: sess.recordingPaused,
          recordingId: sess.recordingId,
          width: sess.width,
          height: sess.height,
          statusState: sess.statusState || null,
          statusMessage: sess.statusMessage || null,
          ghostDesktop: sess.ghostDesktop || null,
          displays: sess.displays || undefined,
          activeMonitorIndex: sess.activeMonitorIndex
        })
      );
      if (sess.statusState || sess.statusMessage || sess.displays) {
        viewerSocket.send(
          JSON.stringify({
            type: 'media_status',
            sessionId: sess.sessionId,
            state: sess.statusState || 'active',
            detail: sess.statusMessage || '',
            ghostDesktop: sess.ghostDesktop || null,
            displays: sess.displays || undefined,
            activeMonitorIndex: sess.activeMonitorIndex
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
      this.scheduleIdleClose(sess, 2500, 'All viewers disconnected');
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
    if (!sess || sess.closing || jpegBuf.length === 0 || jpegBuf.length > MAX_MEDIA_FRAME_BYTES) return;

    sess.lastFrameAt = Date.now();
    sess.width = width || sess.width;
    sess.height = height || sess.height;
    sess.framesReceived += 1;
    sess.lastFrame = jpegBuf;
    sess.lastFrameWidth = sess.width;
    sess.lastFrameHeight = sess.height;

    const hadViewers = sess.viewers.size > 0;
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

    if (hadViewers && sess.viewers.size === 0 && !sess.closing && !sess.idleCloseTimer) {
      this.scheduleIdleClose(sess, 2500, 'All viewers disconnected');
    }

    if (sess.recordingEnabled && !sess.recordingPaused && !sess.recordingSaved && !sess.closing && !sess.ffmpegFailed) {
      this.ensureFfmpegRecorder(sess);
      const stdin = sess.ffmpegProc?.stdin;
      if (stdin && stdin.writable && !sess.ffmpegBackpressured) {
        try {
          const ok = stdin.write(jpegBuf);
          sess.recordedFrames += 1;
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
    if (Array.isArray(status.displays)) {
      sess.displays = status.displays;
    }
    if (Number.isInteger(status.activeMonitorIndex)) {
      sess.activeMonitorIndex = Number(status.activeMonitorIndex);
    }

    this.broadcastToViewers(sess, {
      type: 'media_status',
      sessionId,
      state: status.state || 'active',
      detail: status.detail || '',
      ghostDesktop: status.ghostDesktop || null,
      windows: status.windows || undefined,
      displays: status.displays !== undefined ? status.displays : sess.displays || undefined,
      activeMonitorIndex:
        status.activeMonitorIndex !== undefined ? status.activeMonitorIndex : sess.activeMonitorIndex
    });
  }

  public forwardViewerMessage(
    sessionId: string,
    rawData: Record<string, any> | Buffer | string,
    viewerCtx: boolean | ViewerMessageContext = true
  ): boolean {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing || !this.sendToAgent) return false;

    let msg: Record<string, any> | null = null;
    if (typeof rawData === 'string' || Buffer.isBuffer(rawData)) {
      try {
        const parsed = JSON.parse(typeof rawData === 'string' ? rawData : rawData.toString('utf8'));
        if (parsed && typeof parsed === 'object') {
          msg = parsed as Record<string, any>;
        }
      } catch {
        return false;
      }
    } else if (rawData && typeof rawData === 'object') {
      msg = rawData;
    }
    if (!msg) return false;

    const isGuest = typeof viewerCtx === 'object' && Boolean(viewerCtx?.isGuest);
    const isViewOnly = sess.mode === 'view_only' || (typeof viewerCtx === 'object' && Boolean(viewerCtx?.viewOnly));
    const isGhostPermitted =
      typeof viewerCtx === 'boolean'
        ? viewerCtx
        : viewerCtx?.isGhostPermitted !== undefined
          ? Boolean(viewerCtx.isGhostPermitted)
          : !isGuest;
    const actor = typeof viewerCtx === 'object' && viewerCtx?.actor ? String(viewerCtx.actor) : sess.technician;

    const msgType = String(msg.type || '');
    if (msgType === 'media_stop') {
      if (isGuest || isViewOnly) return false;
      void this.closeMediaSession(sessionId, 'Closed by technician');
      return true;
    }

    if (
      isViewOnly &&
      (msgType === 'media_input' ||
        msgType === 'media_clipboard' ||
        msgType === 'send_sas' ||
        msgType === 'send_combo' ||
        msgType === 'ghost_launch' ||
        msgType === 'set_quality' ||
        msgType === 'select_monitor')
    ) {
      return false;
    }
    if (
      isGuest &&
      (msgType === 'send_sas' ||
        msgType === 'send_combo' ||
        msgType === 'ghost_launch' ||
        msgType === 'set_quality' ||
        msgType === 'select_monitor')
    ) {
      return false;
    }

    if (
      msgType === 'start_recording' ||
      msgType === 'pause_recording' ||
      msgType === 'resume_recording' ||
      msgType === 'stop_recording'
    ) {
      if (isGuest || isViewOnly) return false;
      if (msgType === 'pause_recording' || msgType === 'stop_recording') {
        try {
          const st = db
            .prepare('SELECT session_recording_enabled, session_recording_stealth_for_techs FROM settings WHERE id = 1')
            .get() as { session_recording_enabled?: number; session_recording_stealth_for_techs?: number } | undefined;
          if (st?.session_recording_enabled && st?.session_recording_stealth_for_techs) {
            return false;
          }
        } catch {}
      }
      if (msgType === 'start_recording') void this.startRecording(sessionId, actor);
      else if (msgType === 'pause_recording') void this.pauseRecording(sessionId, true);
      else if (msgType === 'resume_recording') void this.pauseRecording(sessionId, false);
      else void this.stopRecording(sessionId);
      return true;
    }

    // Strict viewer-to-agent allowlist prevents injecting rpc_exec / task / pty_open / media_start (C1)
    let sanitized: Record<string, any> | null = null;
    if (msgType === 'media_input') {
      const textStr = typeof msg.text === 'string' && msg.text.length > 0 ? truncateUtf8Bytes(msg.text, 16384) : undefined;
      const keyCodeNum = msg.keyCode !== undefined && Number.isFinite(Number(msg.keyCode)) ? Number(msg.keyCode) : undefined;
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
        ...(keyCodeNum !== undefined ? { keyCode: keyCodeNum } : {}),
        ...(textStr !== undefined ? { text: textStr } : {}),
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
        fps: clampInt(msg.fps, 2, 24, 12),
        maxWidth: clampInt(msg.maxWidth, 640, 3840, 1920),
        quality: clampInt(msg.quality, 30, 95, 75)
      };
    } else if (msgType === 'send_sas') {
      sanitized = { type: 'send_sas', sessionId };
    } else if (msgType === 'send_combo') {
      const combo = String(msg.combo || '').trim().toLowerCase();
      if (!ALLOWED_COMBOS.has(combo)) return false;
      sanitized = { type: 'send_combo', sessionId, combo };
    } else if (msgType === 'select_monitor') {
      const monitorIndex = Number(msg.monitorIndex);
      if (!Number.isInteger(monitorIndex) || monitorIndex < -1 || monitorIndex > 32) return false;
      sess.activeMonitorIndex = monitorIndex;
      sanitized = { type: 'select_monitor', sessionId, monitorIndex };
    } else if (msgType === 'ghost_launch' && sess.mode === 'ghost' && isGhostPermitted) {
      const safeCmd = sanitizeGhostLaunchCommand(msg.command || msg.app);
      if (!safeCmd) {
        return false;
      }
      sanitized = { type: 'ghost_launch', sessionId, command: safeCmd };
    }

    if (!sanitized) return false;
    return this.sendToAgent(sess.deviceId, sanitized);
  }

  public handleAgentDisconnect(deviceId: string): void {
    for (const [sid, sess] of Array.from(this.sessions.entries())) {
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

    return this.enqueueRecordingTransition(sess, async () => {
      if (sess.recordingEnabled && !sess.recordingSaved) {
        sess.recordingEnabled = false;
        sess.recordingPaused = false;
        const detached = sess.ffmpegProc;
        sess.ffmpegProc = null;
        return this.finalizeAndSaveRecording(sess, detached);
      }

      await this.stopFfmpegProcess(sess);
      return { saved: false };
    });
  }

  public async shutdown(): Promise<void> {
    for (const sess of this.sessions.values()) {
      if (sess.idleCloseTimer) {
        clearTimeout(sess.idleCloseTimer);
        sess.idleCloseTimer = undefined;
      }
    }
    const closingAll = Array.from(this.sessions.keys()).map((sid) =>
      this.closeMediaSession(sid, 'Server shutting down').catch(() => ({ saved: false }))
    );
    await Promise.all(closingAll);
  }
}

export const mediaHub = new MediaRelayHub();
