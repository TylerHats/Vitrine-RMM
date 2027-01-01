import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { spawn, type ChildProcessByStdio } from 'child_process';
import type { Writable, Readable } from 'stream';
import { db, RECORDINGS_DIR_PATH } from '../../db/index.js';
import { type BlankScreenHoldTheme, getDefaultBlankScreenHoldTheme } from '../policy/holdTheme.js';
import { getActiveServerRecordingEncoder, getMediaHwSettings } from './hwAccel.js';
import { buildVh26Packet, buildVvidPacket } from '../native/index.js';

interface ConsentGraceHooks {
  grant: (params: {
    deviceId: string;
    mode: 'screen' | 'ghost';
    actorKey: string;
    actorUsername: string;
    sessionId?: string | null;
    durationMs?: number;
    active?: boolean;
  }) => void;
  startCountdown: (params: {
    deviceId: string;
    mode: 'screen' | 'ghost';
    actorKey: string;
    sessionId?: string | null;
    durationMs?: number;
  }) => void;
  defaultDurationMs: number;
  involuntaryDisconnectDurationMs?: number;
}

function getConsentGraceHooks(): ConsentGraceHooks | null {
  return (
    ((globalThis as Record<symbol, unknown>)[Symbol.for('vitrine.consentGraceHooks')] as ConsentGraceHooks | null) ??
    null
  );
}

export type MediaSessionMode = 'interactive' | 'ghost' | 'view_only';
export type MediaStreamCodec = 'jpeg' | 'h264' | 'vp9' | 'av1';
export type VideoStreamCodec = 'h264' | 'vp9' | 'av1';

export interface AgentVideoEncoderEntry {
  codec: VideoStreamCodec;
  hw: boolean;
  backend?: string;
}

export interface ViewerCodecCapability {
  codecs: Set<MediaStreamCodec>;
  hwCodecs: Set<VideoStreamCodec>;
  supportsVvid: boolean;
  downlinkMbps?: number;
  rttMs?: number;
}

export interface ViewerMessageContext {
  isGuest?: boolean;
  viewOnly?: boolean;
  isGhostPermitted?: boolean;
  actor?: string;
  viewerSocket?: any;
}

export interface ActiveMediaSession {
  sessionId: string;
  deviceId: string;
  mode: MediaSessionMode;
  technician: string;
  ownerUserId?: string | null;
  guestGrantId?: string | null;
  consentActorKey?: string | null;
  consentMode?: 'screen' | 'ghost' | null;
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
  ghostWindows?: Array<{ id: string; title: string; active?: boolean; minimized?: boolean }>;
  displays?: any[];
  activeMonitorIndex?: number;
  codec: MediaStreamCodec;
  codecHw: boolean;
  agentSupportsH264: boolean;
  agentEncoders: AgentVideoEncoderEntry[];
  agentCpuCores: number;
  manualCodecOverride?: MediaStreamCodec | 'auto';
  viewerH264Sockets: Set<any>;
  viewerCodecMap: Map<any, ViewerCodecCapability>;
  viewerNeedsKeyframe: Set<any>;
  networkConstrained: boolean;
  backpressureCount: number;
  lastKeyframeReqAt?: number;
  lastFrame?: Buffer;
  lastFrameWidth?: number;
  lastFrameHeight?: number;
  lastH264Keyframe?: Buffer;
  lastH264KeyframeWidth?: number;
  lastH264KeyframeHeight?: number;
  lastH264KeyframeTsMs?: number;
  lastVideoKeyframe?: Buffer;
  lastVideoKeyframeCodec?: VideoStreamCodec;
  lastVideoKeyframeWidth?: number;
  lastVideoKeyframeHeight?: number;
  lastVideoKeyframeTsMs?: number;
  lastVideoKeyframeHw?: boolean;
  ffmpegInputCodec?: 'mjpeg' | 'h264' | 'vp9' | 'av1';
  ffmpegOutputMimeType?: 'video/mp4' | 'video/webm';
  ffmpegIvfHeaderWritten?: boolean;
  waitingForH264KeyframeForRec?: boolean;
  showRemoteCursor: boolean;
  blockUserInput: boolean;
  blankUserScreen: boolean;
  activeHoldThemeMode: string;
  lockFps?: boolean;
  annotations: Array<Record<string, any>>;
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
      fps: 15,
      maxWidth: 1280,
      quality: 60
    };
  }
  if (rawSetting === '720p_balanced' || rawSetting === 'balanced' || rawSetting === 'medium') {
    return {
      recWidth: 1280,
      recHeight: 720,
      bitrate: '1M',
      fps: 24,
      maxWidth: 1920,
      quality: 75
    };
  }
  if (rawSetting === '1080p_high') {
    return {
      recWidth: 1920,
      recHeight: 1080,
      bitrate: '2.5M',
      fps: 30,
      maxWidth: 1920,
      quality: 85
    };
  }
  // Default ('high' / unset)
  return {
    recWidth: 1920,
    recHeight: 1080,
    bitrate: '2M',
    fps: 30,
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

  // Safe explicit Unix executable path inside standard system/application directories (no whitespace args)
  if (
    /^\/(?:usr\/(?:local\/)?s?bin|bin|sbin|opt|Applications|System\/Applications)\/[a-zA-Z0-9._/@+\-]+(?:\.app)?$/.test(
      raw
    ) &&
    !raw.includes('//')
  ) {
    return raw;
  }

  return null;
}

const MAX_VIEWER_BUFFERED_BYTES_JPEG = 384 * 1024;
const MAX_VIEWER_BUFFERED_BYTES_H264 = 512 * 1024;
const MAX_MEDIA_FRAME_BYTES = 4 * 1024 * 1024;
const MAX_CONCURRENT_FFMPEG_RECORDERS = 8;

type AgentCommandSender = (deviceId: string, payload: Record<string, any>) => boolean;
type AgentCapabilityChecker = (deviceId: string, cap: string) => boolean;
type AgentMediaInfoProvider = (deviceId: string) => {
  videoEncoders: AgentVideoEncoderEntry[];
  videoDecoders?: AgentVideoEncoderEntry[];
  cpuCores: number;
} | null;
type PolicyHoldThemeResolver = (deviceId: string) => {
  blankScreenTheme?: BlankScreenHoldTheme;
  trayBrandName?: string;
  trayIconUrl?: string;
} | null;

function buildIvfFileHeader(fourcc: 'VP90' | 'AV01', width: number, height: number, fps = 15): Buffer {
  const hdr = Buffer.alloc(32, 0);
  hdr.write('DKIF', 0, 'ascii');
  hdr.writeUInt16LE(0, 4);
  hdr.writeUInt16LE(32, 6);
  hdr.write(fourcc, 8, 'ascii');
  hdr.writeUInt16LE(Math.max(16, Math.min(65535, width)), 12);
  hdr.writeUInt16LE(Math.max(16, Math.min(65535, height)), 14);
  hdr.writeUInt32LE(Math.max(1, fps), 16);
  hdr.writeUInt32LE(1, 20);
  hdr.writeUInt32LE(0, 24);
  return hdr;
}

function buildIvfFramePacket(frameBuf: Buffer, pts: number): Buffer {
  const hdr = Buffer.allocUnsafe(12);
  hdr.writeUInt32LE(frameBuf.length, 0);
  hdr.writeBigUInt64LE(BigInt(Math.max(0, pts)), 4);
  return Buffer.concat([hdr, frameBuf]);
}

class MediaRelayHub {
  private sessions = new Map<string, ActiveMediaSession>();
  private sendToAgent: AgentCommandSender | null = null;
  private checkAgentCap: AgentCapabilityChecker | null = null;
  private getAgentMediaInfo: AgentMediaInfoProvider | null = null;
  private resolvePolicyHoldTheme: PolicyHoldThemeResolver | null = null;
  private ffmpegAvailableChecked = false;
  private ffmpegAvailable = true;

  public registerCommandSender(sender: AgentCommandSender): void {
    this.sendToAgent = sender;
  }

  public registerCapabilityChecker(checker: AgentCapabilityChecker): void {
    this.checkAgentCap = checker;
  }

  public registerAgentMediaInfoProvider(provider: AgentMediaInfoProvider): void {
    this.getAgentMediaInfo = provider;
  }

  public registerPolicyHoldThemeResolver(resolver: PolicyHoldThemeResolver): void {
    this.resolvePolicyHoldTheme = resolver;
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
    consentActorKey?: string | null;
    consentMode?: 'screen' | 'ghost' | null;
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
    const initialFps = clampInt(opts.fps, 2, 30, preset.fps);
    const initialMaxWidth = clampInt(opts.maxWidth, 640, 3840, preset.maxWidth);
    const initialQuality = clampInt(opts.quality, 30, 95, preset.quality);
    const initialActor = opts.technician || 'admin';
    const recEnabled = Boolean(opts.recordingEnabled);

    const agentSupportsH264 = Boolean(this.checkAgentCap && this.checkAgentCap(opts.deviceId, 'h264'));
    const mediaInfo = this.getAgentMediaInfo?.(opts.deviceId) || null;
    const agentEncoders: AgentVideoEncoderEntry[] = [];
    if (mediaInfo?.videoEncoders?.length) {
      agentEncoders.push(...mediaInfo.videoEncoders);
    } else if (this.checkAgentCap) {
      for (const c of ['h264', 'vp9', 'av1'] as const) {
        if (this.checkAgentCap(opts.deviceId, `hw_${c}`)) {
          agentEncoders.push({ codec: c, hw: true });
        }
        if (this.checkAgentCap(opts.deviceId, c)) {
          agentEncoders.push({ codec: c, hw: false });
        }
      }
    }
    const agentCpuCores = mediaInfo?.cpuCores && mediaInfo.cpuCores > 0 ? mediaInfo.cpuCores : 4;
    let h264EnabledSetting = true;
    try {
      const st = db.prepare('SELECT h264_streaming_enabled FROM settings WHERE id = 1').get() as
        | { h264_streaming_enabled?: number | null }
        | undefined;
      if (st && st.h264_streaming_enabled !== undefined && st.h264_streaming_enabled !== null) {
        h264EnabledSetting = Number(st.h264_streaming_enabled) !== 0;
      }
    } catch {
      h264EnabledSetting = true;
    }
    const mediaHwCfg = getMediaHwSettings();
    const effectivePref: MediaStreamCodec | 'auto' = !h264EnabledSetting
      ? 'jpeg'
      : mediaHwCfg.preferredCodec;

    let initialHoldMode = 'branded_message';
    try {
      const resolved = this.resolvePolicyHoldTheme?.(opts.deviceId);
      if (resolved?.blankScreenTheme?.mode) {
        initialHoldMode = resolved.blankScreenTheme.mode;
      }
    } catch {
      // Fallback to default branded_message if policy lookup fails
    }

    const session: ActiveMediaSession = {
      sessionId: opts.sessionId,
      deviceId: opts.deviceId,
      mode: opts.mode,
      technician: initialActor,
      ownerUserId: opts.ownerUserId ?? null,
      guestGrantId: opts.guestGrantId ?? null,
      consentActorKey: opts.consentActorKey ?? null,
      consentMode: opts.consentMode ?? null,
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
      annotations: [],
      recordingPresetWidth: preset.recWidth,
      recordingPresetHeight: preset.recHeight,
      recordingPresetBitrate: preset.bitrate,
      codec: 'jpeg',
      codecHw: false,
      agentSupportsH264: h264EnabledSetting && (agentSupportsH264 || agentEncoders.some((e) => e.codec === 'h264')),
      agentEncoders: h264EnabledSetting ? agentEncoders : [],
      agentCpuCores,
      manualCodecOverride: effectivePref === 'auto' ? undefined : effectivePref,
      viewerH264Sockets: new Set(),
      viewerCodecMap: new Map(),
      viewerNeedsKeyframe: new Set(),
      networkConstrained: false,
      backpressureCount: 0,
      lastKeyframeReqAt: 0,
      showRemoteCursor: true,
      blockUserInput: false,
      blankUserScreen: false,
      activeHoldThemeMode: initialHoldMode
    };

    this.sessions.set(opts.sessionId, session);

    if (opts.consentActorKey && opts.consentMode) {
      getConsentGraceHooks()?.grant({
        deviceId: opts.deviceId,
        mode: opts.consentMode,
        actorKey: opts.consentActorKey,
        actorUsername: initialActor,
        sessionId: opts.sessionId,
        active: true
      });
    }

    if (this.sendToAgent) {
      this.sendToAgent(opts.deviceId, {
        type: 'media_start',
        sessionId: opts.sessionId,
        mode: opts.mode,
        fps: initialFps,
        maxWidth: initialMaxWidth,
        quality: initialQuality,
        codec: 'jpeg',
        showRemoteCursor: true
      });
    }

    // Safety timer if viewer never connects within 45s
    this.scheduleIdleClose(session, 45_000, 'No viewer connected within startup timeout');

    return session;
  }

  private ensureFfmpegRecorder(
    sess: ActiveMediaSession,
    inputCodec: 'mjpeg' | 'h264' | 'vp9' | 'av1' = 'mjpeg'
  ): void {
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
      const recEnc = getActiveServerRecordingEncoder();
      const outPath = path.join(RECORDINGS_DIR_PATH, `${recId}.${recEnc.container}`);
      sess.videoPath = outPath;
      sess.ffmpegInputCodec = inputCodec;
      sess.ffmpegOutputMimeType = recEnc.mimeType;
      sess.ffmpegIvfHeaderWritten = false;

      const targetW = sess.recordingPresetWidth || 1920;
      const targetH = sess.recordingPresetHeight || 1080;
      const targetBitrate = sess.recordingPresetBitrate || '2M';
      // Scale & pad incoming frames to constant dimensions so monitor/resolution changes mid-session never kill ffmpeg
      const baseScale = `scale=w=min(iw\\,${targetW}):h=min(ih\\,${targetH}):force_original_aspect_ratio=decrease:force_divisible_by=2,pad=${targetW}:${targetH}:(ow-iw)/2:(oh-ih)/2`;
      const inputArgs =
        inputCodec === 'h264'
          ? ['-f', 'h264', '-i', '-']
          : inputCodec === 'vp9' || inputCodec === 'av1'
            ? ['-f', 'ivf', '-i', '-']
            : ['-f', 'image2pipe', '-vcodec', 'mjpeg', '-i', '-'];

      const hwPreArgs: string[] = [];
      let vfArg = baseScale;
      const encArgs: string[] = [];
      if (recEnc.hw && recEnc.backend === 'vaapi' && recEnc.vaapiDevice) {
        const useHwDecode =
          inputCodec !== 'mjpeg' &&
          recEnc.hwDecodeBackend === 'vaapi' &&
          recEnc.hwDecodeCodecs.includes(inputCodec);
        if (useHwDecode) {
          hwPreArgs.push(
            '-init_hw_device',
            `vaapi=va:${recEnc.vaapiDevice}`,
            '-hwaccel',
            'vaapi',
            '-hwaccel_device',
            'va',
            '-filter_hw_device',
            'va'
          );
        } else {
          hwPreArgs.push('-vaapi_device', recEnc.vaapiDevice);
        }
        vfArg = `${baseScale},format=nv12,hwupload`;
        encArgs.push('-c:v', recEnc.encoder, '-b:v', targetBitrate);
      } else if (recEnc.hw && (recEnc.backend === 'nvenc' || recEnc.backend === 'qsv')) {
        if (inputCodec !== 'mjpeg' && recEnc.hwDecodeCodecs.includes(inputCodec)) {
          hwPreArgs.push('-hwaccel', recEnc.backend === 'nvenc' ? 'cuda' : 'qsv');
        }
        encArgs.push('-c:v', recEnc.encoder, '-b:v', targetBitrate);
      } else if (recEnc.encoder === 'libx264') {
        encArgs.push('-c:v', 'libx264', '-preset', 'veryfast', '-pix_fmt', 'yuv420p', '-b:v', targetBitrate);
      } else {
        encArgs.push('-c:v', 'libvpx-vp9', '-b:v', targetBitrate, '-deadline', 'realtime', '-cpu-used', '8', '-row-mt', '1');
      }
      if (recEnc.container === 'mp4') {
        encArgs.push('-movflags', '+frag_keyframe+empty_moov+default_base_moof');
      }

      const proc = spawn(
        'ffmpeg',
        [
          '-hide_banner',
          '-loglevel',
          'error',
          '-y',
          ...hwPreArgs,
          '-use_wallclock_as_timestamps',
          '1',
          ...inputArgs,
          '-vf',
          vfArg,
          ...encArgs,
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
          if (proc.stdin?.writable) {
            proc.stdin.end();
          } else {
            try {
              proc.kill('SIGTERM');
            } catch {
              done();
            }
          }
        } catch {
          try {
            proc.kill('SIGTERM');
          } catch {
            done();
          }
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
        videoPath ? sess.ffmpegOutputMimeType || 'video/webm' : 'application/json',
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
        if (sess.codec !== 'jpeg' && this.sendToAgent) {
          sess.waitingForH264KeyframeForRec = true;
          this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
        }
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
      sess.ffmpegInputCodec = undefined;
      sess.waitingForH264KeyframeForRec = sess.codec !== 'jpeg';
      sess.recordingSaved = false;
      sess.recordedFrames = 0;
      sess.recordingEnabled = true;
      sess.recordingPaused = false;
      sess.recordingStartedAt = Date.now();
      sess.recordingActor = actor || sess.technician;
      if (sess.codec !== 'jpeg' && this.sendToAgent) {
        this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
      }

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
          codec: sess.codec,
          codecHw: sess.codecHw,
          availableCodecs: this.getAvailableCodecsForSession(sess),
          networkConstrained: sess.networkConstrained,
          recordingEnabled: sess.recordingEnabled,
          recordingPaused: sess.recordingPaused,
          recordingId: sess.recordingId,
          width: sess.width,
          height: sess.height,
          statusState: sess.statusState || null,
          statusMessage: sess.statusMessage || null,
          ghostDesktop: sess.ghostDesktop || null,
          displays: sess.displays || undefined,
          activeMonitorIndex: sess.activeMonitorIndex,
          showRemoteCursor: sess.showRemoteCursor,
          blockUserInput: sess.blockUserInput,
          blankUserScreen: sess.blankUserScreen,
          activeHoldThemeMode: sess.activeHoldThemeMode
        })
      );
      if (sess.statusState || sess.statusMessage || sess.displays || sess.ghostWindows) {
        viewerSocket.send(
          JSON.stringify({
            type: 'media_status',
            sessionId: sess.sessionId,
            state: sess.statusState || 'active',
            detail: sess.statusMessage || '',
            ghostDesktop: sess.ghostDesktop || null,
            windows: sess.ghostWindows || undefined,
            displays: sess.displays || undefined,
            activeMonitorIndex: sess.activeMonitorIndex
          })
        );
      }
      if (sess.annotations.length > 0) {
        viewerSocket.send(
          JSON.stringify({
            type: 'media_annotations_sync',
            sessionId: sess.sessionId,
            items: sess.annotations
          })
        );
      }
      if (sess.codec === 'vp9' || sess.codec === 'av1') {
        if (
          sess.lastVideoKeyframe &&
          sess.lastVideoKeyframeCodec === sess.codec &&
          sess.lastVideoKeyframeWidth &&
          sess.lastVideoKeyframeHeight
        ) {
          const cid = sess.codec === 'vp9' ? 2 : 3;
          const pkt = this.buildVvidViewerPacket(
            cid,
            true,
            Boolean(sess.lastVideoKeyframeHw),
            sess.lastVideoKeyframeWidth,
            sess.lastVideoKeyframeHeight,
            sess.lastVideoKeyframeTsMs || 0,
            sess.lastVideoKeyframe
          );
          viewerSocket.send(pkt, { binary: true });
        }
        if (this.sendToAgent) {
          this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
        }
      } else if (sess.codec === 'h264') {
        if (sess.lastH264Keyframe && sess.lastH264KeyframeWidth && sess.lastH264KeyframeHeight) {
          const pkt = this.buildH264ViewerPacket(
            sess.lastH264KeyframeWidth,
            sess.lastH264KeyframeHeight,
            true,
            sess.lastH264KeyframeTsMs || 0,
            sess.lastH264Keyframe,
            Boolean(sess.lastVideoKeyframeCodec === 'h264' && sess.lastVideoKeyframeHw)
          );
          viewerSocket.send(pkt, { binary: true });
        }
        if (this.sendToAgent) {
          this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
        }
      } else if (sess.lastFrame && sess.lastFrameWidth && sess.lastFrameHeight) {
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
    sess.viewerH264Sockets.delete(viewerSocket);
    sess.viewerCodecMap.delete(viewerSocket);
    sess.viewerNeedsKeyframe.delete(viewerSocket);
    this.renegotiateStreamCodec(sess);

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

  private buildH264ViewerPacket(
    width: number,
    height: number,
    isKeyframe: boolean,
    timestampMs: number,
    h264Buf: Buffer,
    isHw = false
  ): Buffer {
    // 13-byte header: "VH26" (4B) + flags (1B: bit0=key,bit1=hw) + width (2B BE) + height (2B BE) + timestampMs (4B BE)
    return buildVh26Packet(width, height, isKeyframe, timestampMs, h264Buf, isHw);
  }

  private buildVvidViewerPacket(
    codecId: 1 | 2 | 3,
    isKeyframe: boolean,
    isHw: boolean,
    width: number,
    height: number,
    timestampMs: number,
    payloadBuf: Buffer
  ): Buffer {
    // 14-byte header: "VVID" (4B) + codecId (1B: 1=h264,2=vp9,3=av1) + flags (1B: bit0=key,bit1=hw) + width (2B BE) + height (2B BE) + timestampMs (4B BE)
    return buildVvidPacket(codecId, isKeyframe, isHw, width, height, timestampMs, payloadBuf);
  }

  private getAvailableCodecsForSession(sess: ActiveMediaSession): MediaStreamCodec[] {
    const out = new Set<MediaStreamCodec>(['jpeg']);
    if (sess.agentSupportsH264 || sess.agentEncoders.some((e) => e.codec === 'h264')) out.add('h264');
    if (sess.agentEncoders.some((e) => e.codec === 'vp9')) out.add('vp9');
    if (sess.agentEncoders.some((e) => e.codec === 'av1')) out.add('av1');
    return Array.from(out);
  }

  private isSessionNetworkConstrained(sess: ActiveMediaSession): boolean {
    if (sess.backpressureCount >= 3) return true;
    for (const vInfo of sess.viewerCodecMap.values()) {
      if (vInfo.downlinkMbps !== undefined && vInfo.downlinkMbps > 0 && vInfo.downlinkMbps < 3) return true;
      if (vInfo.rttMs !== undefined && vInfo.rttMs > 120) return true;
    }
    return false;
  }

  private selectOptimalCodec(sess: ActiveMediaSession): { codec: MediaStreamCodec; hw: boolean } {
    if (sess.viewers.size === 0) return { codec: 'jpeg', hw: false };
    const agentHas = (c: VideoStreamCodec, hw: boolean): boolean => {
      if (sess.agentEncoders.some((e) => e.codec === c && e.hw === hw)) return true;
      if (c === 'h264' && !hw && sess.agentSupportsH264) return true;
      return false;
    };
    const allViewersSupport = (c: MediaStreamCodec): boolean => {
      for (const v of sess.viewers) {
        const cap = sess.viewerCodecMap.get(v);
        if (cap) {
          if (!cap.codecs.has(c)) return false;
          if ((c === 'vp9' || c === 'av1') && !cap.supportsVvid) return false;
        } else {
          // Legacy viewer without rich capability map: only h264 (via viewerH264Sockets) or jpeg
          if (c === 'h264') {
            if (!sess.viewerH264Sockets.has(v)) return false;
          } else if (c !== 'jpeg') {
            return false;
          }
        }
      }
      return true;
    };

    const pref = sess.manualCodecOverride && sess.manualCodecOverride !== 'auto' ? sess.manualCodecOverride : null;
    if (pref === 'jpeg') return { codec: 'jpeg', hw: false };
    if (pref && allViewersSupport(pref)) {
      if (agentHas(pref, true)) return { codec: pref, hw: true };
      if (agentHas(pref, false)) return { codec: pref, hw: false };
    }

    const constrained = this.isSessionNetworkConstrained(sess);
    sess.networkConstrained = constrained;
    const allowSwAv1 = sess.agentCpuCores >= 4;
    const priority: Array<{ codec: VideoStreamCodec; hw: boolean }> = constrained
      ? [
          { codec: 'av1', hw: true },
          { codec: 'vp9', hw: true },
          ...(allowSwAv1 ? [{ codec: 'av1' as const, hw: false }] : []),
          { codec: 'vp9', hw: false },
          { codec: 'h264', hw: true },
          { codec: 'h264', hw: false }
        ]
      : [
          { codec: 'h264', hw: true },
          { codec: 'av1', hw: true },
          { codec: 'vp9', hw: true },
          { codec: 'h264', hw: false },
          { codec: 'vp9', hw: false },
          ...(allowSwAv1 ? [{ codec: 'av1' as const, hw: false }] : [])
        ];

    for (const cand of priority) {
      if (agentHas(cand.codec, cand.hw) && allViewersSupport(cand.codec)) {
        return cand;
      }
    }
    return { codec: 'jpeg', hw: false };
  }

  private broadcastViewerBinaryPacket(
    sess: ActiveMediaSession,
    packet: Buffer,
    isH264 = false,
    isH264Keyframe = false
  ): void {
    const hadViewers = sess.viewers.size > 0;
    let shouldRequestKeyframe = false;
    for (const viewer of Array.from(sess.viewers)) {
      if (viewer.readyState === 1) {
        if (isH264 && isH264Keyframe) {
          sess.viewerNeedsKeyframe.delete(viewer);
        } else if (isH264 && sess.viewerNeedsKeyframe.has(viewer)) {
          continue; // Wait for next IDR keyframe instead of feeding broken delta chain
        }
        if (
          typeof viewer.bufferedAmount === 'number' &&
          viewer.bufferedAmount > (isH264 ? MAX_VIEWER_BUFFERED_BYTES_H264 : MAX_VIEWER_BUFFERED_BYTES_JPEG)
        ) {
          if (isH264) {
            sess.viewerNeedsKeyframe.add(viewer);
            sess.backpressureCount = Math.min(20, (sess.backpressureCount || 0) + 1);
            shouldRequestKeyframe = true;
          }
          continue; // Drop frame for slow viewer rather than growing heap unboundedly
        }
        try {
          viewer.send(packet, { binary: true });
        } catch {
          sess.viewers.delete(viewer);
          sess.viewerH264Sockets.delete(viewer);
          sess.viewerNeedsKeyframe.delete(viewer);
        }
      } else if (viewer.readyState >= 2) {
        sess.viewers.delete(viewer);
        sess.viewerH264Sockets.delete(viewer);
        sess.viewerNeedsKeyframe.delete(viewer);
      }
    }

    if (shouldRequestKeyframe && this.sendToAgent) {
      const now = Date.now();
      if (now - (sess.lastKeyframeReqAt || 0) >= 500) {
        sess.lastKeyframeReqAt = now;
        this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
      }
    }

    if (hadViewers && sess.viewers.size === 0 && !sess.closing && !sess.idleCloseTimer) {
      this.scheduleIdleClose(sess, 2500, 'All viewers disconnected');
    }
  }

  private renegotiateStreamCodec(sess: ActiveMediaSession): void {
    if (sess.closing || !this.sendToAgent) return;
    // Lock codec while an active ffmpeg pipe is already ingesting a format (prevents silent frame drop)
    if (sess.ffmpegProc && sess.ffmpegInputCodec) {
      const lockedCodec: MediaStreamCodec =
        sess.ffmpegInputCodec === 'mjpeg' ? 'jpeg' : sess.ffmpegInputCodec;
      if (sess.codec !== lockedCodec) {
        sess.codec = lockedCodec;
        this.sendToAgent(sess.deviceId, { type: 'set_codec', sessionId: sess.sessionId, codec: lockedCodec });
        if (lockedCodec !== 'jpeg') {
          this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
        }
        this.broadcastToViewers(sess, {
          type: 'media_info',
          sessionId: sess.sessionId,
          codec: lockedCodec,
          codecHw: sess.codecHw,
          availableCodecs: this.getAvailableCodecsForSession(sess),
          networkConstrained: sess.networkConstrained
        });
      }
      return;
    }

    const picked = this.selectOptimalCodec(sess);
    const desiredCodec = picked.codec;
    const changed = desiredCodec !== sess.codec || picked.hw !== sess.codecHw;
    sess.codecHw = picked.hw;

    if (desiredCodec !== sess.codec) {
      sess.codec = desiredCodec;
      if (desiredCodec !== 'jpeg') {
        sess.waitingForH264KeyframeForRec = sess.recordingEnabled;
      }
      this.sendToAgent(sess.deviceId, { type: 'set_codec', sessionId: sess.sessionId, codec: desiredCodec });
      if (desiredCodec !== 'jpeg') {
        this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
      }
    }
    if (changed) {
      this.broadcastToViewers(sess, {
        type: 'media_info',
        sessionId: sess.sessionId,
        deviceId: sess.deviceId,
        mode: sess.mode,
        codec: desiredCodec,
        codecHw: sess.codecHw,
        availableCodecs: this.getAvailableCodecsForSession(sess),
        networkConstrained: sess.networkConstrained,
        recordingEnabled: sess.recordingEnabled,
        recordingPaused: sess.recordingPaused,
        recordingId: sess.recordingId
      });
    }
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

    const packet = this.buildViewerPacket(sess.width, sess.height, jpegBuf);
    this.broadcastViewerBinaryPacket(sess, packet);

    if (sess.recordingEnabled && !sess.recordingPaused && !sess.recordingSaved && !sess.closing && !sess.ffmpegFailed) {
      if (sess.ffmpegProc && sess.ffmpegInputCodec && sess.ffmpegInputCodec !== 'mjpeg') {
        return;
      }
      this.ensureFfmpegRecorder(sess, 'mjpeg');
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

  public handleAgentVideoFrame(
    sessionId: string,
    codec: VideoStreamCodec,
    width: number,
    height: number,
    isKeyframe: boolean,
    isHw: boolean,
    timestampMs: number,
    frameBuf: Buffer
  ): void {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing || frameBuf.length === 0 || frameBuf.length > MAX_MEDIA_FRAME_BYTES) return;

    const hwChanged = sess.codec !== codec || sess.codecHw !== isHw;
    sess.codec = codec;
    sess.codecHw = isHw;
    sess.lastFrameAt = Date.now();
    sess.width = width || sess.width;
    sess.height = height || sess.height;
    sess.framesReceived += 1;
    if (isKeyframe) {
      sess.lastVideoKeyframe = frameBuf;
      sess.lastVideoKeyframeCodec = codec;
      sess.lastVideoKeyframeWidth = sess.width;
      sess.lastVideoKeyframeHeight = sess.height;
      sess.lastVideoKeyframeTsMs = timestampMs;
      sess.lastVideoKeyframeHw = isHw;
      if (codec === 'h264') {
        sess.lastH264Keyframe = frameBuf;
        sess.lastH264KeyframeWidth = sess.width;
        sess.lastH264KeyframeHeight = sess.height;
        sess.lastH264KeyframeTsMs = timestampMs;
      }
    }

    if (hwChanged && sess.viewers.size > 0) {
      this.broadcastToViewers(sess, {
        type: 'media_info',
        sessionId: sess.sessionId,
        codec: sess.codec,
        codecHw: sess.codecHw,
        availableCodecs: this.getAvailableCodecsForSession(sess),
        networkConstrained: sess.networkConstrained
      });
    }

    const packet =
      codec === 'h264'
        ? this.buildH264ViewerPacket(sess.width, sess.height, isKeyframe, timestampMs, frameBuf, isHw)
        : this.buildVvidViewerPacket(codec === 'vp9' ? 2 : 3, isKeyframe, isHw, sess.width, sess.height, timestampMs, frameBuf);
    this.broadcastViewerBinaryPacket(sess, packet, true, isKeyframe);

    if (sess.recordingEnabled && !sess.recordingPaused && !sess.recordingSaved && !sess.closing && !sess.ffmpegFailed) {
      if (sess.ffmpegProc && sess.ffmpegInputCodec && sess.ffmpegInputCodec !== codec) {
        return;
      }
      if (!sess.ffmpegProc && !isKeyframe) {
        sess.waitingForH264KeyframeForRec = true;
        if (this.sendToAgent) {
          this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
        }
        return;
      }
      if (sess.waitingForH264KeyframeForRec && !isKeyframe) {
        return;
      }
      sess.waitingForH264KeyframeForRec = false;
      this.ensureFfmpegRecorder(sess, codec);
      const stdin = sess.ffmpegProc?.stdin;
      if (stdin && stdin.writable && !sess.ffmpegBackpressured) {
        try {
          let payloadToWrite = frameBuf;
          if (codec === 'vp9' || codec === 'av1') {
            if (!sess.ffmpegIvfHeaderWritten) {
              const fourcc = codec === 'vp9' ? 'VP90' : 'AV01';
              stdin.write(buildIvfFileHeader(fourcc, sess.width || 1280, sess.height || 720, 15));
              sess.ffmpegIvfHeaderWritten = true;
            }
            payloadToWrite = buildIvfFramePacket(frameBuf, sess.recordedFrames);
          }
          const ok = stdin.write(payloadToWrite);
          sess.recordedFrames += 1;
          if (!ok) sess.ffmpegBackpressured = true;
        } catch {
          sess.ffmpegFailed = true;
        }
      }
    }
  }

  public handleAgentH264Frame(
    sessionId: string,
    width: number,
    height: number,
    isKeyframe: boolean,
    timestampMs: number,
    h264Buf: Buffer
  ): void {
    this.handleAgentVideoFrame(sessionId, 'h264', width, height, isKeyframe, false, timestampMs, h264Buf);
  }

  public handleAgentStatus(sessionId: string, status: Record<string, any>): void {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing) return;
    if (typeof status.state === 'string') {
      sess.statusState = status.state;
    }
    if (status.state === 'desktop_switched') {
      sess.lastH264Keyframe = undefined;
      sess.lastVideoKeyframe = undefined;
      sess.lastFrame = undefined;
      for (const viewer of sess.viewers) {
        sess.viewerNeedsKeyframe.add(viewer);
      }
      if (this.sendToAgent && sess.codec !== 'jpeg') {
        const retryTimer = setTimeout(() => {
          if (!sess.closing && sess.codec !== 'jpeg' && this.sendToAgent) {
            this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
          }
        }, 350);
        if (typeof retryTimer.unref === 'function') retryTimer.unref();
      }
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
    if (Array.isArray(status.windows)) {
      sess.ghostWindows = status.windows
        .filter((w: any) => w && typeof w.id === 'string')
        .slice(0, 64)
        .map((w: any) => ({
          id: String(w.id),
          title: String(w.title || 'Window').slice(0, 120),
          active: Boolean(w.active),
          minimized: Boolean(w.minimized)
        }));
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
      windows: status.windows !== undefined ? sess.ghostWindows : undefined,
      displays: status.displays !== undefined ? status.displays : sess.displays || undefined,
      activeMonitorIndex:
        status.activeMonitorIndex !== undefined ? status.activeMonitorIndex : sess.activeMonitorIndex
    });
  }

  public handleAgentClipboard(sessionId: string, msg: Record<string, any>): void {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing || sess.guestGrantId) return;
    const text = String(msg.text ?? '').slice(0, 65536);
    const explicitPull = Boolean(msg.explicitPull);
    this.broadcastToViewers(sess, {
      type: 'media_clipboard',
      sessionId,
      text,
      explicitPull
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
    if (msgType === 'viewer_capabilities') {
      const allowedCodecs = new Set<MediaStreamCodec>(['jpeg', 'h264', 'vp9', 'av1']);
      const codecsRaw = Array.isArray(msg.codecs) ? msg.codecs : [];
      const codecSet = new Set<MediaStreamCodec>();
      for (const item of codecsRaw) {
        const c = String(item || '').trim().toLowerCase() as MediaStreamCodec;
        if (allowedCodecs.has(c)) codecSet.add(c);
      }
      const hwCodecSet = new Set<VideoStreamCodec>();
      if (Array.isArray(msg.codecDetails)) {
        for (const d of msg.codecDetails) {
          if (!d || typeof d !== 'object') continue;
          const c = String((d as any).codec || '').trim().toLowerCase();
          if ((c === 'h264' || c === 'vp9' || c === 'av1') && (d as any).hw) {
            hwCodecSet.add(c);
          }
        }
      }
      const supportsH264 = codecSet.has('h264');
      const vSock = typeof viewerCtx === 'object' ? viewerCtx?.viewerSocket : undefined;
      const dl = Number(msg.downlinkMbps);
      const rtt = Number(msg.rttMs);
      if (vSock) {
        if (supportsH264) sess.viewerH264Sockets.add(vSock);
        else sess.viewerH264Sockets.delete(vSock);
        sess.viewerCodecMap.set(vSock, {
          codecs: codecSet.size > 0 ? codecSet : new Set<MediaStreamCodec>(['jpeg']),
          hwCodecs: hwCodecSet,
          supportsVvid: Boolean(msg.supportsVvid),
          downlinkMbps: Number.isFinite(dl) && dl > 0 ? dl : undefined,
          rttMs: Number.isFinite(rtt) && rtt >= 0 ? rtt : undefined
        });
      } else if (!supportsH264) {
        sess.viewerH264Sockets.clear();
      }
      if (typeof msg.preferredCodec === 'string') {
        const p = msg.preferredCodec.trim().toLowerCase();
        if (p === 'auto' || p === 'jpeg' || p === 'h264' || p === 'vp9' || p === 'av1') {
          sess.manualCodecOverride = p;
        }
      }
      this.renegotiateStreamCodec(sess);
      return true;
    }
    if (msgType === 'media_ping') {
      const vSock = typeof viewerCtx === 'object' ? viewerCtx?.viewerSocket : undefined;
      if (vSock && vSock.readyState === 1) {
        try {
          vSock.send(JSON.stringify({ type: 'media_pong', t: msg.t ?? Date.now() }));
        } catch {}
      }
      return true;
    }
    if (msgType === 'network_metrics') {
      const vSock = typeof viewerCtx === 'object' ? viewerCtx?.viewerSocket : undefined;
      const dl = Number(msg.downlinkMbps);
      const rtt = Number(msg.rttMs);
      if (vSock) {
        const cur = sess.viewerCodecMap.get(vSock);
        if (cur) {
          if (Number.isFinite(dl) && dl > 0) cur.downlinkMbps = dl;
          if (Number.isFinite(rtt) && rtt >= 0) cur.rttMs = rtt;
        }
      }
      this.renegotiateStreamCodec(sess);
      return true;
    }
    if (msgType === 'set_codec') {
      if (isGuest || isViewOnly) return false;
      const c = String(msg.codec || 'auto').trim().toLowerCase();
      if (c === 'auto' || c === 'jpeg' || c === 'h264' || c === 'vp9' || c === 'av1') {
        sess.manualCodecOverride = c;
        this.renegotiateStreamCodec(sess);
        return true;
      }
      return false;
    }
    if (msgType === 'request_keyframe') {
      const now = Date.now();
      if (now - (sess.lastKeyframeReqAt || 0) >= 500) {
        sess.lastKeyframeReqAt = now;
        this.sendToAgent(sess.deviceId, { type: 'request_keyframe', sessionId: sess.sessionId });
      }
      return true;
    }
    if (msgType === 'media_stop') {
      if (isGuest || isViewOnly) return false;
      void this.closeMediaSession(sessionId, 'Closed by technician');
      return true;
    }

    if (
      isViewOnly &&
      (msgType === 'media_input' ||
        msgType === 'media_clipboard' ||
        msgType === 'media_clipboard_pull' ||
        msgType === 'send_sas' ||
        msgType === 'send_combo' ||
        msgType === 'ghost_launch' ||
        msgType === 'ghost_clear' ||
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
        msgType === 'ghost_clear' ||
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
    } else if (msgType === 'media_clipboard_pull') {
      sanitized = { type: 'media_clipboard_pull', sessionId };
    } else if (msgType === 'set_quality') {
      const lockFps = Boolean(msg.lockFps);
      sess.lockFps = lockFps;
      sanitized = {
        type: 'set_quality',
        sessionId,
        fps: clampInt(msg.fps, 2, 60, 30),
        maxWidth: clampInt(msg.maxWidth, 640, 3840, 1920),
        quality: clampInt(msg.quality, 30, 95, 75),
        lockFps
      };
    } else if (msgType === 'media_annotate') {
      if (isViewOnly) return false;
      const action = String(msg.action || '').trim().toLowerCase();
      if (action === 'clear') {
        sess.annotations = [];
        sanitized = { type: 'media_annotate', sessionId, action: 'clear' };
        this.broadcastToViewers(sess, sanitized);
      } else if (action === 'undo') {
        if (sess.annotations.length > 0) sess.annotations.pop();
        sanitized = { type: 'media_annotate', sessionId, action: 'undo' };
        this.broadcastToViewers(sess, sanitized);
      } else if (action === 'stroke' || action === 'shape') {
        const rawTool = String(msg.tool || 'pen').toLowerCase();
        const tool =
          rawTool === 'arrow' || rawTool === 'rect' || rawTool === 'circle' || rawTool === 'highlight'
            ? rawTool
            : 'pen';
        const rawColor = String(msg.color || '#ef4444').trim();
        const color = /^#[0-9a-fA-F]{6}$/.test(rawColor) ? rawColor : '#ef4444';
        const width = clampInt(msg.width, 1, 24, 4);
        const annId = String(msg.id || crypto.randomUUID().slice(0, 12)).replace(/[^A-Za-z0-9._-]/g, '').slice(0, 48);
        const rawPts = Array.isArray(msg.points) ? msg.points : [];
        const points: Array<[number, number]> = [];
        for (let i = 0; i < Math.min(rawPts.length, 512); i++) {
          const p = rawPts[i];
          if (!Array.isArray(p) || p.length < 2) continue;
          const x = Number(p[0]);
          const y = Number(p[1]);
          if (Number.isFinite(x) && Number.isFinite(y)) {
            points.push([
              Number(Math.max(0, Math.min(1, x)).toFixed(4)),
              Number(Math.max(0, Math.min(1, y)).toFixed(4))
            ]);
          }
        }
        if (points.length === 0) return false;
        const item = {
          id: annId,
          action,
          tool,
          color,
          width,
          points,
          final: Boolean(msg.final)
        };
        const existingIdx = sess.annotations.findIndex((a) => a.id === annId);
        if (existingIdx >= 0) {
          sess.annotations[existingIdx] = item;
        } else {
          sess.annotations.push(item);
          if (sess.annotations.length > 200) sess.annotations.shift();
        }
        sanitized = { type: 'media_annotate', sessionId, ...item };
        this.broadcastToViewers(sess, sanitized);
      } else {
        return false;
      }
    } else if (msgType === 'set_cursor_options') {
      if (isGuest || isViewOnly) return false;
      const show = msg.showRemoteCursor !== undefined ? Boolean(msg.showRemoteCursor) : true;
      sess.showRemoteCursor = show;
      sanitized = {
        type: 'set_cursor_options',
        sessionId,
        showRemoteCursor: show
      };
      this.broadcastToViewers(sess, {
        type: 'cursor_options',
        sessionId,
        showRemoteCursor: show
      });
    } else if (msgType === 'set_privacy_mode') {
      if (isGuest || isViewOnly || sess.mode === 'ghost') return false;
      const blockInput = msg.blockInput !== undefined ? Boolean(msg.blockInput) : sess.blockUserInput;
      const blankScreen = msg.blankScreen !== undefined ? Boolean(msg.blankScreen) : sess.blankUserScreen;
      const overrideBlack = String(msg.holdThemeOverride || '').trim().toLowerCase() === 'black';

      let effHold = getDefaultBlankScreenHoldTheme();
      let brandName = 'Vitrine RMM';
      let brandLogoUrl = '';
      try {
        const effPol = this.resolvePolicyHoldTheme?.(sess.deviceId);
        if (effPol) {
          effHold = effPol.blankScreenTheme || effHold;
          brandName = effPol.trayBrandName || brandName;
          brandLogoUrl = effPol.trayIconUrl || '';
        }
      } catch {
        // Fallback to default hold theme if device is ephemeral/unregistered
      }
      if (overrideBlack) {
        effHold = { ...effHold, mode: 'black' };
      }

      const changed = blockInput !== sess.blockUserInput || blankScreen !== sess.blankUserScreen;
      sess.blockUserInput = blockInput;
      sess.blankUserScreen = blankScreen;
      sess.activeHoldThemeMode = effHold.mode;

      sanitized = {
        type: 'set_privacy_mode',
        sessionId,
        blockInput,
        blankScreen,
        holdTheme: {
          mode: effHold.mode,
          title: effHold.title,
          message: effHold.message,
          backgroundColor: effHold.backgroundColor,
          accentColor: effHold.accentColor,
          textColor: effHold.textColor,
          videoUrl: effHold.videoUrl,
          videoSha256: effHold.videoSha256,
          playAudio: effHold.playAudio,
          loopVideo: effHold.loopVideo,
          showBrandLogo: effHold.showBrandLogo,
          showMessageOverlay: effHold.showMessageOverlay,
          brandName,
          brandLogoUrl
        }
      };

      this.broadcastToViewers(sess, {
        type: 'privacy_status',
        sessionId,
        blockInput,
        blankScreen,
        holdThemeMode: effHold.mode,
        holdThemeTitle: effHold.title
      });

      if (changed) {
        try {
          db.prepare(`INSERT INTO audit_logs (id, username, action, details, device_id) VALUES (?, ?, 'Remote Privacy Mode', ?, ?)`).run(
            `aud-priv-${crypto.randomUUID()}`,
            actor,
            `Remote session ${sessionId}: blockInput=${blockInput}, blankScreen=${blankScreen} (holdTheme=${effHold.mode}).`,
            sess.deviceId
          );
        } catch {}
      }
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
    } else if (msgType === 'ghost_clear' && sess.mode === 'ghost' && isGhostPermitted && !isViewOnly) {
      sanitized = { type: 'ghost_clear', sessionId };
    } else if (
      (msgType === 'ghost_focus_window' || msgType === 'ghost_close_window') &&
      sess.mode === 'ghost' &&
      isGhostPermitted &&
      !isViewOnly
    ) {
      const winId = String(msg.windowId || '').trim();
      if (!/^(0x[0-9a-fA-F]{1,16}|[1-9][0-9]{0,19})$/.test(winId)) return false;
      sanitized = { type: msgType, sessionId, windowId: winId };
    }

    if (!sanitized) return false;
    if (
      sanitized.type === 'media_input' &&
      sanitized.event === 'key_tap' &&
      this.checkAgentCap &&
      !this.checkAgentCap(sess.deviceId, 'key_tap')
    ) {
      const downOk = this.sendToAgent(sess.deviceId, { ...sanitized, event: 'key_down' });
      const upOk = this.sendToAgent(sess.deviceId, { ...sanitized, event: 'key_up' });
      return downOk || upOk;
    }
    return this.sendToAgent(sess.deviceId, sanitized);
  }

  public handleAgentDisconnect(deviceId: string): void {
    for (const [sid, sess] of Array.from(this.sessions.entries())) {
      if (sess.deviceId === deviceId) {
        void this.closeMediaSession(sid, 'Endpoint WebSocket disconnected', { involuntaryDisconnect: true });
      }
    }
  }

  public async closeMediaSession(
    sessionId: string,
    reason = 'Session closed',
    opts?: { involuntaryDisconnect?: boolean }
  ): Promise<{ recordingId?: string; saved: boolean }> {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.closing) {
      return { saved: false };
    }
    if (sess.annotations.length > 0 && this.sendToAgent) {
      sess.annotations = [];
      try {
        this.sendToAgent(sess.deviceId, { type: 'media_annotate', sessionId, action: 'clear' });
      } catch {}
    }
    sess.closing = true;
    if (sess.idleCloseTimer) {
      clearTimeout(sess.idleCloseTimer);
      sess.idleCloseTimer = undefined;
    }
    this.sessions.delete(sessionId);

    if (sess.consentActorKey && sess.consentMode) {
      const graceHooks = getConsentGraceHooks();
      graceHooks?.startCountdown({
        deviceId: sess.deviceId,
        mode: sess.consentMode,
        actorKey: sess.consentActorKey,
        sessionId: sess.sessionId,
        durationMs: opts?.involuntaryDisconnect
          ? graceHooks.involuntaryDisconnectDurationMs || graceHooks.defaultDurationMs
          : graceHooks.defaultDurationMs
      });
    }

    if (this.sendToAgent) {
      if (sess.blockUserInput || sess.blankUserScreen) {
        try {
          this.sendToAgent(sess.deviceId, {
            type: 'set_privacy_mode',
            sessionId,
            blockInput: false,
            blankScreen: false
          });
        } catch {}
      }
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
