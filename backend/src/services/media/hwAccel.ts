import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { db, DATA_DIR_PATH } from '../../db/index.js';

const execFileAsync = promisify(execFile);

export type ServerHwAccelMode = 'auto' | 'disabled' | 'vaapi' | 'nvenc' | 'qsv';
export type HwVendor = 'intel' | 'amd' | 'nvidia' | 'unknown';
export type MediaCodecId = 'h264' | 'vp9' | 'av1' | 'jpeg';

export interface DetectedGpuDevice {
  path: string;
  vendor: HwVendor;
  name: string;
  accessible: boolean;
  backend: 'vaapi' | 'nvenc';
}

export interface EncoderTestResult {
  encoder: string;
  codec: 'h264' | 'vp9' | 'av1';
  backend: 'vaapi' | 'qsv' | 'nvenc' | 'software';
  vendor: HwVendor | 'cpu';
  availableInFfmpeg: boolean;
  tested: boolean;
  ok: boolean;
  durationMs: number;
  devicePath?: string;
  error?: string;
}

export interface ActiveRecordingEncoderConfig {
  encoder: string;
  codec: 'h264' | 'vp9';
  hw: boolean;
  backend: 'vaapi' | 'qsv' | 'nvenc' | 'software';
  container: 'mp4' | 'webm';
  mimeType: 'video/mp4' | 'video/webm';
  vaapiDevice?: string;
}

export interface CodecPackInfo {
  platform: 'windows-x64' | 'linux-x64' | 'linux-arm64';
  installed: boolean;
  filename: string;
  sizeBytes: number;
  sha256: string | null;
}

export interface HwAccelProbeReport {
  checkedAt: string;
  environment: 'docker' | 'lxc' | 'bare_metal';
  ffmpegFound: boolean;
  ffmpegVersion: string | null;
  gpus: DetectedGpuDevice[];
  encoders: EncoderTestResult[];
  recommendedRecording: ActiveRecordingEncoderConfig;
  configuredMode: ServerHwAccelMode;
  configuredPreferredCodec: 'auto' | MediaCodecId;
  codecPacks: CodecPackInfo[];
  setupGuides: {
    bareMetalLinux: string;
    dockerCompose: string;
    proxmoxLxc: string;
  };
}

export const CODEC_PACKS_DIR_PATH = path.join(DATA_DIR_PATH, 'codec-packs');

const HW_ENCODER_SPECS: Array<{
  encoder: string;
  codec: 'h264' | 'vp9' | 'av1';
  backend: 'vaapi' | 'qsv' | 'nvenc';
}> = [
  { encoder: 'h264_nvenc', codec: 'h264', backend: 'nvenc' },
  { encoder: 'h264_vaapi', codec: 'h264', backend: 'vaapi' },
  { encoder: 'h264_qsv', codec: 'h264', backend: 'qsv' },
  { encoder: 'vp9_vaapi', codec: 'vp9', backend: 'vaapi' },
  { encoder: 'vp9_qsv', codec: 'vp9', backend: 'qsv' },
  { encoder: 'av1_nvenc', codec: 'av1', backend: 'nvenc' },
  { encoder: 'av1_vaapi', codec: 'av1', backend: 'vaapi' },
  { encoder: 'av1_qsv', codec: 'av1', backend: 'qsv' }
];

const SW_ENCODER_SPECS: Array<{
  encoder: string;
  codec: 'h264' | 'vp9' | 'av1';
}> = [
  { encoder: 'libx264', codec: 'h264' },
  { encoder: 'libvpx-vp9', codec: 'vp9' },
  { encoder: 'libsvtav1', codec: 'av1' }
];

let cachedReport: HwAccelProbeReport | null = null;
let cachedAtMs = 0;
const PROBE_CACHE_TTL_MS = 5 * 60_000;

export function getMediaHwSettings(): {
  hwAccelMode: ServerHwAccelMode;
  preferredCodec: 'auto' | MediaCodecId;
} {
  try {
    const row = db
      .prepare('SELECT media_hw_accel_mode, media_preferred_codec FROM settings WHERE id = 1')
      .get() as { media_hw_accel_mode?: string; media_preferred_codec?: string } | undefined;
    const rawMode = String(row?.media_hw_accel_mode || 'auto').trim().toLowerCase();
    const rawCodec = String(row?.media_preferred_codec || 'auto').trim().toLowerCase();
    const hwAccelMode: ServerHwAccelMode =
      rawMode === 'disabled' || rawMode === 'vaapi' || rawMode === 'nvenc' || rawMode === 'qsv' ? rawMode : 'auto';
    const preferredCodec: 'auto' | MediaCodecId =
      rawCodec === 'h264' || rawCodec === 'vp9' || rawCodec === 'av1' || rawCodec === 'jpeg' ? rawCodec : 'auto';
    return { hwAccelMode, preferredCodec };
  } catch {
    return { hwAccelMode: 'auto', preferredCodec: 'auto' };
  }
}

function detectEnvironment(): 'docker' | 'lxc' | 'bare_metal' {
  try {
    if (fs.existsSync('/.dockerenv')) return 'docker';
  } catch {}
  try {
    if (fs.existsSync('/run/systemd/container')) {
      const c = fs.readFileSync('/run/systemd/container', 'utf8').trim().toLowerCase();
      if (c.includes('lxc')) return 'lxc';
      if (c.includes('docker') || c.includes('podman')) return 'docker';
    }
  } catch {}
  try {
    const cg = fs.readFileSync('/proc/1/cgroup', 'utf8').toLowerCase();
    if (cg.includes('/docker/') || cg.includes('kubepods') || cg.includes('containerd')) return 'docker';
    if (cg.includes('/lxc/')) return 'lxc';
  } catch {}
  return 'bare_metal';
}

function mapPciVendorHex(hex: string): HwVendor {
  const clean = hex.trim().toLowerCase();
  if (clean === '0x8086') return 'intel';
  if (clean === '0x1002') return 'amd';
  if (clean === '0x10de') return 'nvidia';
  return 'unknown';
}

async function detectGpus(): Promise<DetectedGpuDevice[]> {
  const gpus: DetectedGpuDevice[] = [];
  if (process.platform === 'linux') {
    try {
      const entries = fs.readdirSync('/dev/dri').filter((e) => /^renderD\d+$/.test(e)).sort();
      for (const entry of entries) {
        const devPath = `/dev/dri/${entry}`;
        let accessible = false;
        try {
          fs.accessSync(devPath, fs.constants.R_OK | fs.constants.W_OK);
          accessible = true;
        } catch {
          accessible = false;
        }
        let vendor: HwVendor = 'unknown';
        try {
          const vHex = fs.readFileSync(`/sys/class/drm/${entry}/device/vendor`, 'utf8');
          vendor = mapPciVendorHex(vHex);
        } catch {}
        const label =
          vendor === 'intel'
            ? `Intel GPU/iGPU (${entry})`
            : vendor === 'amd'
              ? `AMD Radeon GPU/iGPU (${entry})`
              : vendor === 'nvidia'
                ? `NVIDIA GPU (${entry})`
                : `DRI Render Node (${entry})`;
        gpus.push({
          path: devPath,
          vendor,
          name: label,
          accessible,
          backend: 'vaapi'
        });
      }
    } catch {}

    try {
      const nvDevExists = fs.existsSync('/dev/nvidia0');
      let nvNames: string[] = [];
      try {
        const { stdout } = await execFileAsync('nvidia-smi', ['--query-gpu=name', '--format=csv,noheader'], {
          timeout: 2500
        });
        nvNames = stdout
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean);
      } catch {}
      if (nvDevExists || nvNames.length > 0) {
        let nvOk = false;
        if (nvDevExists) {
          try {
            fs.accessSync('/dev/nvidia0', fs.constants.R_OK | fs.constants.W_OK);
            nvOk = true;
          } catch {}
        }
        gpus.push({
          path: '/dev/nvidia0',
          vendor: 'nvidia',
          name: nvNames[0] ? `NVIDIA ${nvNames[0]}` : 'NVIDIA GPU (NVENC)',
          accessible: nvOk || nvNames.length > 0,
          backend: 'nvenc'
        });
      }
    } catch {}
  }
  return gpus;
}

export function getCodecPackStatus(): CodecPackInfo[] {
  const specs: Array<{ platform: CodecPackInfo['platform']; rel: string; filename: string }> = [
    { platform: 'windows-x64', rel: 'windows-x64/ffmpeg.exe', filename: 'ffmpeg.exe' },
    { platform: 'linux-x64', rel: 'linux-x64/ffmpeg', filename: 'ffmpeg' },
    { platform: 'linux-arm64', rel: 'linux-arm64/ffmpeg', filename: 'ffmpeg' }
  ];
  return specs.map((s) => {
    const fullPath = path.join(CODEC_PACKS_DIR_PATH, s.rel);
    try {
      if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
        const st = fs.statSync(fullPath);
        const hash = crypto.createHash('sha256').update(fs.readFileSync(fullPath)).digest('hex');
        return {
          platform: s.platform,
          installed: true,
          filename: s.filename,
          sizeBytes: st.size,
          sha256: hash
        };
      }
    } catch {}
    return {
      platform: s.platform,
      installed: false,
      filename: s.filename,
      sizeBytes: 0,
      sha256: null
    };
  });
}

export function resolveCodecPackFilePath(osName: string, archName: string): string | null {
  const osNorm = osName.trim().toLowerCase();
  const archNorm = archName.trim().toLowerCase();
  let rel: string | null = null;
  if (osNorm === 'windows' && (archNorm === 'x64' || archNorm === 'x86_64' || archNorm === 'amd64')) {
    rel = 'windows-x64/ffmpeg.exe';
  } else if (osNorm === 'linux' && (archNorm === 'x64' || archNorm === 'x86_64' || archNorm === 'amd64')) {
    rel = 'linux-x64/ffmpeg';
  } else if (osNorm === 'linux' && (archNorm === 'arm64' || archNorm === 'aarch64')) {
    rel = 'linux-arm64/ffmpeg';
  }
  if (!rel) return null;
  const fullPath = path.join(CODEC_PACKS_DIR_PATH, rel);
  try {
    if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) return fullPath;
  } catch {}
  return null;
}

async function runSyntheticEncoderTest(
  encoder: string,
  backend: 'vaapi' | 'qsv' | 'nvenc',
  vaapiDevice?: string
): Promise<{ ok: boolean; durationMs: number; error?: string }> {
  const t0 = Date.now();
  const args: string[] = ['-hide_banner', '-loglevel', 'error'];
  if (backend === 'vaapi' && vaapiDevice) {
    args.push('-vaapi_device', vaapiDevice);
  }
  args.push('-f', 'lavfi', '-i', 'testsrc=size=320x240:rate=10', '-frames:v', '2');
  if (backend === 'vaapi') {
    args.push('-vf', 'format=nv12,hwupload');
  } else {
    args.push('-pix_fmt', 'yuv420p');
  }
  args.push('-c:v', encoder, '-f', 'null', '-');
  try {
    await execFileAsync('ffmpeg', args, { timeout: 3500 });
    return { ok: true, durationMs: Date.now() - t0 };
  } catch (err: any) {
    const stderr = String(err?.stderr || err?.message || 'Encode probe failed').trim().split('\n')[0].slice(0, 180);
    return { ok: false, durationMs: Date.now() - t0, error: stderr };
  }
}

function buildSetupGuides(): HwAccelProbeReport['setupGuides'] {
  return {
    bareMetalLinux: `# Intel iGPU / Arc (VA-API + QSV):
sudo apt update && sudo apt install -y intel-media-va-driver vainfo
# AMD Radeon / Ryzen iGPU (VA-API):
sudo apt install -y mesa-va-drivers vainfo
# NVIDIA GPU (NVENC): install vendor driver + libnvidia-encode1
# Grant the Vitrine service user render access:
sudo usermod -aG render,video vitrine && sudo systemctl restart vitrine-rmm`,
    dockerCompose: `# Intel / AMD VA-API or QSV passthrough in docker-compose.yml:
services:
  vitrine-rmm:
    devices:
      - /dev/dri:/dev/dri
    group_add:
      - "render"
      - "video"
# NVIDIA NVENC (requires nvidia-container-toolkit):
#   deploy:
#     resources:
#       reservations:
#         devices:
#           - driver: nvidia
#             count: 1
#             capabilities: [gpu, video]`,
    proxmoxLxc: `# On the Proxmox VE host, edit /etc/pve/lxc/<CTID>.conf:
# Intel / AMD GPU (/dev/dri):
lxc.cgroup2.devices.allow: c 226:* rwm
lxc.mount.entry: /dev/dri dev/dri none bind,optional,create=dir
# Inside the LXC container:
apt install -y intel-media-va-driver mesa-va-drivers vainfo
usermod -aG render,video vitrine && systemctl restart vitrine-rmm`
  };
}

function chooseRecordingEncoder(
  encoders: EncoderTestResult[],
  mode: ServerHwAccelMode
): ActiveRecordingEncoderConfig {
  const usableHw = encoders.filter((e) => e.backend !== 'software' && e.ok);
  const byMode = (e: EncoderTestResult) => mode === 'auto' || e.backend === mode;
  const pickHw = (name: string) => usableHw.find((e) => e.encoder === name && byMode(e));

  if (mode !== 'disabled') {
    for (const cand of ['h264_nvenc', 'h264_vaapi', 'h264_qsv']) {
      const hit = pickHw(cand);
      if (hit) {
        return {
          encoder: hit.encoder,
          codec: 'h264',
          hw: true,
          backend: hit.backend as 'vaapi' | 'qsv' | 'nvenc',
          container: 'mp4',
          mimeType: 'video/mp4',
          vaapiDevice: hit.devicePath
        };
      }
    }
    for (const cand of ['vp9_vaapi', 'vp9_qsv']) {
      const hit = pickHw(cand);
      if (hit) {
        return {
          encoder: hit.encoder,
          codec: 'vp9',
          hw: true,
          backend: hit.backend as 'vaapi' | 'qsv',
          container: 'webm',
          mimeType: 'video/webm',
          vaapiDevice: hit.devicePath
        };
      }
    }
  }

  const hasLibx264 = encoders.some((e) => e.encoder === 'libx264' && e.availableInFfmpeg);
  if (encoders.length === 0 || hasLibx264) {
    return {
      encoder: 'libx264',
      codec: 'h264',
      hw: false,
      backend: 'software',
      container: 'mp4',
      mimeType: 'video/mp4'
    };
  }
  return {
    encoder: 'libvpx-vp9',
    codec: 'vp9',
    hw: false,
    backend: 'software',
    container: 'webm',
    mimeType: 'video/webm'
  };
}

export async function probeServerHardwareAcceleration(opts?: {
  forceRefresh?: boolean;
}): Promise<HwAccelProbeReport> {
  const settings = getMediaHwSettings();
  if (!opts?.forceRefresh && cachedReport && Date.now() - cachedAtMs < PROBE_CACHE_TTL_MS) {
    return {
      ...cachedReport,
      configuredMode: settings.hwAccelMode,
      configuredPreferredCodec: settings.preferredCodec,
      recommendedRecording: chooseRecordingEncoder(cachedReport.encoders, settings.hwAccelMode),
      codecPacks: getCodecPackStatus()
    };
  }

  const environment = detectEnvironment();
  const gpus = await detectGpus();
  const accessibleVaapi = gpus.find((g) => g.backend === 'vaapi' && g.accessible);
  const accessibleNvenc = gpus.some((g) => g.backend === 'nvenc' && g.accessible);
  const accessibleIntelQsv = gpus.find((g) => g.backend === 'vaapi' && g.vendor === 'intel' && g.accessible);

  let ffmpegFound = false;
  let ffmpegVersion: string | null = null;
  const availableEncoders = new Set<string>();
  try {
    const { stdout: verOut } = await execFileAsync('ffmpeg', ['-version'], { timeout: 3000 });
    ffmpegFound = true;
    ffmpegVersion = (verOut.split('\n')[0] || '').trim().slice(0, 120) || null;
  } catch {
    ffmpegFound = false;
  }

  if (ffmpegFound) {
    try {
      const { stdout: encOut } = await execFileAsync('ffmpeg', ['-hide_banner', '-encoders'], { timeout: 4000 });
      for (const line of encOut.split('\n')) {
        const m = line.match(/^\s*V[A-Z.]{5}\s+([a-zA-Z0-9_-]+)/);
        if (m) availableEncoders.add(m[1]);
      }
    } catch {}
  }

  const encoders: EncoderTestResult[] = [];
  for (const spec of HW_ENCODER_SPECS) {
    const present = availableEncoders.has(spec.encoder);
    let devicePath: string | undefined;
    let vendor: HwVendor = 'unknown';
    let shouldTest = false;
    if (spec.backend === 'vaapi' && accessibleVaapi) {
      shouldTest = present;
      devicePath = accessibleVaapi.path;
      vendor = accessibleVaapi.vendor;
    } else if (spec.backend === 'qsv' && accessibleIntelQsv) {
      shouldTest = present;
      devicePath = accessibleIntelQsv.path;
      vendor = 'intel';
    } else if (spec.backend === 'nvenc' && accessibleNvenc) {
      shouldTest = present;
      devicePath = '/dev/nvidia0';
      vendor = 'nvidia';
    }

    if (shouldTest) {
      const t = await runSyntheticEncoderTest(spec.encoder, spec.backend, devicePath);
      encoders.push({
        encoder: spec.encoder,
        codec: spec.codec,
        backend: spec.backend,
        vendor,
        availableInFfmpeg: present,
        tested: true,
        ok: t.ok,
        durationMs: t.durationMs,
        devicePath,
        error: t.error
      });
    } else {
      encoders.push({
        encoder: spec.encoder,
        codec: spec.codec,
        backend: spec.backend,
        vendor,
        availableInFfmpeg: present,
        tested: false,
        ok: false,
        durationMs: 0,
        devicePath,
        error: !present
          ? 'Encoder not compiled in host ffmpeg'
          : spec.backend === 'nvenc'
            ? 'No accessible NVIDIA GPU detected'
            : spec.backend === 'qsv'
              ? 'No accessible Intel GPU render node detected'
              : 'No accessible /dev/dri/renderD* device detected'
      });
    }
  }

  for (const spec of SW_ENCODER_SPECS) {
    const present = availableEncoders.has(spec.encoder);
    encoders.push({
      encoder: spec.encoder,
      codec: spec.codec,
      backend: 'software',
      vendor: 'cpu',
      availableInFfmpeg: present,
      tested: false,
      ok: present,
      durationMs: 0,
      error: present ? undefined : 'Software encoder not compiled in host ffmpeg'
    });
  }

  const report: HwAccelProbeReport = {
    checkedAt: new Date().toISOString(),
    environment,
    ffmpegFound,
    ffmpegVersion,
    gpus,
    encoders,
    recommendedRecording: chooseRecordingEncoder(encoders, settings.hwAccelMode),
    configuredMode: settings.hwAccelMode,
    configuredPreferredCodec: settings.preferredCodec,
    codecPacks: getCodecPackStatus(),
    setupGuides: buildSetupGuides()
  };

  cachedReport = report;
  cachedAtMs = Date.now();
  return report;
}

export function getCachedServerHwAccelReport(): HwAccelProbeReport | null {
  if (!cachedReport) return null;
  const settings = getMediaHwSettings();
  return {
    ...cachedReport,
    configuredMode: settings.hwAccelMode,
    configuredPreferredCodec: settings.preferredCodec,
    recommendedRecording: chooseRecordingEncoder(cachedReport.encoders, settings.hwAccelMode),
    codecPacks: getCodecPackStatus()
  };
}

export function getActiveServerRecordingEncoder(): ActiveRecordingEncoderConfig {
  const settings = getMediaHwSettings();
  if (settings.hwAccelMode === 'disabled' || !cachedReport) {
    return chooseRecordingEncoder(cachedReport?.encoders || [], settings.hwAccelMode);
  }
  return chooseRecordingEncoder(cachedReport.encoders, settings.hwAccelMode);
}
