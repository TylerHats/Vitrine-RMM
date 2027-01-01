import crypto from 'crypto';
import { signOtaArtifact } from '../agent/updateSigning.js';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { db, APP_VERSION, DATA_DIR_PATH, BRANDING_DIR_PATH } from '../../db/index.js';
import { codeSigningService } from '../signing/index.js';
import { resolveCompiledPosixBinaryPath } from '../agent/linuxPackageBuilder.js';
import { buildLinuxTrayPy } from '../agent/linuxAgentTemplates.js';
import { agentSocketHub } from '../agent/socketHub.js';
import {
  buildStampedWindowsPe,
  resolveBrandingIconBuffer,
  resolveWindowsTemplatePath,
  type WindowsTemplateName
} from '../agent/windowsPeBuilder.js';
import { resolveEffectiveDevicePolicy } from '../policy/index.js';
import { installerGenerator } from '../agent/installerGenerator.js';
import { cutAtFirst } from '../../utils/safeTrim.js';
import {
  formatLookAheadAlphaVersion,
  getActiveAgentSlotBinaryPath,
  getActiveAgentSlotVersion,
  readAgentSlotMetadata,
  osTypeToAgentFamily,
  type AgentFamily
} from './agentSlots.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export type AgentUpdateMode = 'auto_immediate' | 'scheduled_window' | 'manual_only' | 'pinned';
export type AgentUpdateScopeTier = 'global' | 'client' | 'site' | 'device';
export type AgentCompatibilityStatus =
  | 'up_to_date'
  | 'update_available'
  | 'forward_compat'
  | 'legacy_compat'
  | 'unsupported'
  | 'unknown';

export interface AgentUpdatePolicyRecord {
  id: string;
  scope_tier: AgentUpdateScopeTier;
  target_id: string | null;
  target_name?: string | null;
  mode: AgentUpdateMode;
  update_tray: boolean;
  auto_rollback: boolean;
  allow_newer_agents: boolean;
  pinned_version: string | null;
  window_days: string[];
  window_start_utc: string;
  window_end_utc: string;
  updated_at?: string;
}

export interface OtaArtifactResolution {
  platform: string;
  filePath?: string;
  inlineBuffer?: Buffer;
  signed: boolean;
  filename: string;
  contentType: string;
  size: number;
  sha256: string;
  url: string;
}

const MIN_SUPPORTED_AGENT_VERSION = '2.4.0';
export const SUPPORTED_PROTOCOL_VERSIONS = [1, 2, 3];
const otaShaCache = new Map<string, { mtimeMs: number; size: number; sha256: string }>();
const brandedWindowsOtaCache = new Map<string, { buffer: Buffer; sha256: string; size: number }>();

export function clearOtaPlatformCache(): void {
  otaShaCache.clear();
  brandedWindowsOtaCache.clear();
}

export function cleanAgentSemver(raw?: string | null): string {
  const s = cutAtFirst(
    String(raw || '')
      .trim()
      .replace(/^v/i, ''),
    '-'
  );
  return /^\d+\.\d+\.\d+$/.test(s) ? s : '';
}

export function compareSemver(a: string, b: string): number {
  const cleanA = String(a || '0.0.0')
    .replace(/^v/i, '')
    .split('-')[0]
    .split('.')
    .map((n) => parseInt(n, 10) || 0);
  const cleanB = String(b || '0.0.0')
    .replace(/^v/i, '')
    .split('-')[0]
    .split('.')
    .map((n) => parseInt(n, 10) || 0);
  const len = Math.max(cleanA.length, cleanB.length, 3);
  for (let i = 0; i < len; i++) {
    const diff = (cleanA[i] || 0) - (cleanB[i] || 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  return 0;
}

export const compareSemverStrings = compareSemver;

export function isArm64Architecture(rawInfo: string): boolean {
  return /arm64|aarch64|cortex-a|bcm2711|neoverse|ampere/i.test(rawInfo);
}

export function classifyAgentCompatibility(
  reportedVersion?: string | null,
  serverVersion = APP_VERSION
): {
  status: AgentCompatibilityStatus;
  cleanReported: string | null;
  serverVersion: string;
  compatible: boolean;
  updateRecommended: boolean;
} {
  const cleanReported = cleanAgentSemver(reportedVersion);
  const cleanServer = cleanAgentSemver(serverVersion) || APP_VERSION;
  if (!cleanReported) {
    return {
      status: 'unknown',
      cleanReported: null,
      serverVersion: cleanServer,
      compatible: true,
      updateRecommended: false
    };
  }
  const cmp = compareSemverStrings(cleanReported, cleanServer);
  if (cmp === 0) {
    return {
      status: 'up_to_date',
      cleanReported,
      serverVersion: cleanServer,
      compatible: true,
      updateRecommended: false
    };
  }
  if (cmp > 0) {
    return {
      status: 'forward_compat',
      cleanReported,
      serverVersion: cleanServer,
      compatible: true,
      updateRecommended: false
    };
  }
  if (compareSemverStrings(cleanReported, MIN_SUPPORTED_AGENT_VERSION) < 0) {
    return {
      status: 'unsupported',
      cleanReported,
      serverVersion: cleanServer,
      compatible: false,
      updateRecommended: true
    };
  }
  const repParts = cleanReported.split('.').map(Number);
  const srvParts = cleanServer.split('.').map(Number);
  const sameMinor = repParts[0] === srvParts[0] && repParts[1] === srvParts[1];
  return {
    status: sameMinor ? 'update_available' : 'legacy_compat',
    cleanReported,
    serverVersion: cleanServer,
    compatible: true,
    updateRecommended: true
  };
}

function getFileArtifactInfo(filePath: string): { size: number; sha256: string } | null {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return null;
    const cached = otaShaCache.get(filePath);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      return { size: cached.size, sha256: cached.sha256 };
    }
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
    otaShaCache.set(filePath, { mtimeMs: st.mtimeMs, size: st.size, sha256 });
    return { size: st.size, sha256 };
  } catch {
    return null;
  }
}

export function resolveMacosHelperPath(): string | null {
  const slotHelper = getActiveAgentSlotBinaryPath('macos', 'VitrineHelper');
  if (slotHelper) return slotHelper;

  const candidates = [
    path.resolve(__dirname, '../../posix-agents/VitrineHelper'),
    path.resolve(__dirname, '../../../dist/posix-agents/VitrineHelper'),
    path.resolve(__dirname, '../../../posix-agent/prebuilt/VitrineHelper'),
    path.resolve(process.cwd(), 'posix-agent/prebuilt/VitrineHelper'),
    path.resolve(process.cwd(), 'backend/posix-agent/prebuilt/VitrineHelper'),
    path.join(DATA_DIR_PATH, 'macos-cache/VitrineHelper')
  ];
  for (const cand of candidates) {
    try {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile() && fs.statSync(cand).size > 4096) {
        return cand;
      }
    } catch {}
  }
  return null;
}

export interface OtaPlatformOptions {
  device?: { id?: string; tenant_id?: string | null; site_id?: string | null; device_role?: string | null };
  deviceId?: string;
  tenantId?: string | null;
  brandName?: string;
  iconUrl?: string;
}

function resolveWindowsOtaBranding(opts?: OtaPlatformOptions): {
  brandName: string;
  iconUrl: string;
  hasCustomBrandOrIcon: boolean;
} {
  let settingsBrand = 'Vitrine RMM';
  let settingsIcon = '';
  let globalBrand = '';
  let globalIcon = '';
  try {
    const s = (db.prepare('SELECT brand_name, brand_logo_url FROM settings WHERE id = 1').get() || {}) as {
      brand_name?: string;
      brand_logo_url?: string;
    };
    if (s.brand_name) settingsBrand = String(s.brand_name).replace(/[\r\n\0]/g, '').trim() || 'Vitrine RMM';
    if (s.brand_logo_url) settingsIcon = String(s.brand_logo_url).trim();
  } catch {}
  try {
    const gp = (db.prepare("SELECT tray_brand_name, tray_icon_url FROM policies WHERE tier = 'global' LIMIT 1").get() ||
      {}) as { tray_brand_name?: string; tray_icon_url?: string };
    if (gp.tray_brand_name) globalBrand = String(gp.tray_brand_name).replace(/[\r\n\0]/g, '').trim();
    if (gp.tray_icon_url) globalIcon = String(gp.tray_icon_url).trim();
  } catch {}

  let effBrand = opts?.brandName ?? (globalBrand || settingsBrand);
  let effIcon = opts?.iconUrl ?? (globalIcon || settingsIcon);

  const devId = opts?.device?.id || opts?.deviceId;
  if ((opts?.brandName === undefined || opts?.iconUrl === undefined) && devId) {
    try {
      const effPol = resolveEffectiveDevicePolicy(devId);
      if (opts?.brandName === undefined && effPol.trayBrandName) effBrand = effPol.trayBrandName;
      if (opts?.iconUrl === undefined && effPol.trayIconUrl !== undefined) effIcon = effPol.trayIconUrl;
    } catch {}
  }

  const brandName = String(effBrand || 'Vitrine RMM').replace(/[\r\n\0]/g, '').trim() || 'Vitrine RMM';
  const iconUrl = String(effIcon || '').trim();
  const hasCustomBrand = brandName !== 'Vitrine RMM';
  const hasCustomIconUrl = Boolean(iconUrl && iconUrl !== '/branding/logo.png');
  return {
    brandName,
    iconUrl,
    hasCustomBrandOrIcon: hasCustomBrand || hasCustomIconUrl
  };
}

function getBrandingIconStampKey(iconUrl: string): string {
  try {
    const cleanRel = iconUrl.startsWith('/branding/')
      ? iconUrl.slice('/branding/'.length).split('?')[0].replace(/[^a-zA-Z0-9._-]/g, '')
      : '';
    const candidates = [
      cleanRel ? path.join(BRANDING_DIR_PATH, cleanRel) : '',
      path.join(BRANDING_DIR_PATH, 'logo.ico'),
      path.join(BRANDING_DIR_PATH, 'logo.png')
    ].filter(Boolean);
    for (const p of candidates) {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        const st = fs.statSync(p);
        return `${p}:${st.mtimeMs}:${st.size}`;
      }
    }
  } catch {}
  return 'default';
}

function resolveBrandedWindowsOtaArtifact(
  component: 'companion' | 'tray',
  opts?: OtaPlatformOptions
): {
  filePath?: string;
  inlineBuffer?: Buffer;
  signed: boolean;
  size: number;
  sha256: string;
} | null {
  const templateName: WindowsTemplateName =
    component === 'tray' ? 'vitrine-tray-template.exe' : 'vitrine-companion-template.exe';
  const targetFilename = component === 'tray' ? 'vitrine-tray.exe' : 'vitrine-companion.exe';

  let signingSettings: {
    code_signing_enabled?: number;
    code_signing_sign_agents?: number;
    code_signing_url?: string;
  } = {};
  try {
    signingSettings =
      (db
        .prepare('SELECT code_signing_enabled, code_signing_sign_agents, code_signing_url FROM settings WHERE id = 1')
        .get() as any) || {};
  } catch {}

  const signingActive = Boolean(
    signingSettings.code_signing_enabled &&
      (signingSettings.code_signing_sign_agents ?? 1) &&
      signingSettings.code_signing_url
  );
  const branding = resolveWindowsOtaBranding(opts);

  if (branding.hasCustomBrandOrIcon) {
    try {
      const tplPath = resolveWindowsTemplatePath(templateName);
      const tplStat = fs.statSync(tplPath);
      const iconKey = getBrandingIconStampKey(branding.iconUrl);
      const cacheKey = `${templateName}:${tplStat.mtimeMs}:${tplStat.size}:${branding.brandName}:${branding.iconUrl}:${iconKey}`;
      let stamped = brandedWindowsOtaCache.get(cacheKey);
      if (stamped) {
        brandedWindowsOtaCache.delete(cacheKey);
        brandedWindowsOtaCache.set(cacheKey, stamped);
      }
      if (!stamped) {
        const customIcon = resolveBrandingIconBuffer(branding.iconUrl);
        const fileDescription =
          component === 'tray'
            ? `${branding.brandName} Desktop Support Tray`
            : `${branding.brandName} Background Companion Service`;
        const buffer = buildStampedWindowsPe(templateName, {
          companyName: branding.brandName,
          productName: branding.brandName,
          fileDescription,
          originalFilename: targetFilename,
          internalName: targetFilename,
          customIconBuffer: customIcon
        });
        const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
        stamped = { buffer, sha256, size: buffer.length };
        while (brandedWindowsOtaCache.size >= 16) {
          const oldestKey = brandedWindowsOtaCache.keys().next().value;
          if (oldestKey === undefined) break;
          brandedWindowsOtaCache.delete(oldestKey);
        }
        brandedWindowsOtaCache.set(cacheKey, stamped);
      }

      if (signingActive) {
        const sha16 = stamped.sha256.slice(0, 16);
        const signedCacheDir = path.join(DATA_DIR_PATH, 'signed-agents');
        const cachedSignedPath = path.join(signedCacheDir, `vitrine-${component}-${sha16}.signed.exe`);
        const cachedMetaPath = path.join(signedCacheDir, `vitrine-${component}-${sha16}.signed.meta.json`);
        const expectedFingerprint = codeSigningService.getSigningConfigFingerprint();
        if (fs.existsSync(cachedSignedPath) && fs.existsSync(cachedMetaPath)) {
          try {
            const meta = JSON.parse(fs.readFileSync(cachedMetaPath, 'utf8'));
            if (
              meta?.rawSha256 === stamped.sha256 &&
              meta?.signed === true &&
              meta?.signingEndpoint === signingSettings.code_signing_url &&
              meta?.signingFingerprint === expectedFingerprint
            ) {
              const info = getFileArtifactInfo(cachedSignedPath);
              if (info) {
                return { filePath: cachedSignedPath, signed: true, size: info.size, sha256: info.sha256 };
              }
            }
          } catch {}
        }
        // Cache miss with signing active and custom branding: warm cache asynchronously and do NOT silently serve unbranded template.
        void installerGenerator
          .getOrBuildSignedWindowsComponent(component, {
            brandName: branding.brandName,
            iconUrl: branding.iconUrl
          })
          .catch(() => {});
        return null;
      } else {
        return {
          inlineBuffer: stamped.buffer,
          signed: false,
          size: stamped.size,
          sha256: stamped.sha256
        };
      }
    } catch {
      // Fall back to standard template resolution when PE stamping cannot run (e.g., unit tests without PE templates)
    }
  }

  const resolved = codeSigningService.getSignedOrRawTemplatePath(templateName);
  if (resolved && fs.existsSync(resolved.path)) {
    const info = getFileArtifactInfo(resolved.path);
    if (info) {
      return {
        filePath: resolved.path,
        signed: resolved.signed,
        size: info.size,
        sha256: info.sha256
      };
    }
  }
  return null;
}

async function resolveBrandedWindowsOtaArtifactAsync(
  component: 'companion' | 'tray',
  opts?: OtaPlatformOptions
): Promise<{
  filePath?: string;
  inlineBuffer?: Buffer;
  signed: boolean;
  size: number;
  sha256: string;
} | null> {
  const syncRes = resolveBrandedWindowsOtaArtifact(component, opts);
  if (syncRes) return syncRes;

  const branding = resolveWindowsOtaBranding(opts);
  if (!branding.hasCustomBrandOrIcon) return null;

  let signingSettings: {
    code_signing_enabled?: number;
    code_signing_sign_agents?: number;
    code_signing_url?: string;
  } = {};
  try {
    signingSettings =
      (db
        .prepare('SELECT code_signing_enabled, code_signing_sign_agents, code_signing_url FROM settings WHERE id = 1')
        .get() as any) || {};
  } catch {}

  const signingActive = Boolean(
    signingSettings.code_signing_enabled &&
      (signingSettings.code_signing_sign_agents ?? 1) &&
      signingSettings.code_signing_url
  );
  if (!signingActive) return null;

  try {
    const built = await installerGenerator.getOrBuildSignedWindowsComponent(component, {
      brandName: branding.brandName,
      iconUrl: branding.iconUrl
    });
    const afterSign = resolveBrandedWindowsOtaArtifact(component, opts);
    if (afterSign) return afterSign;
    return {
      inlineBuffer: built.buffer,
      signed: built.signed,
      size: built.buffer.length,
      sha256: built.sha256
    };
  } catch {
    return null;
  }
}

export async function resolveOtaPlatformMetaAsync(
  platform: string,
  opts?: OtaPlatformOptions
): Promise<OtaArtifactResolution | null> {
  const p = String(platform || '').trim().toLowerCase();
  if (p === 'windows' || p === 'win64' || p === 'windows-x86_64') {
    const winRes = await resolveBrandedWindowsOtaArtifactAsync('companion', opts);
    if (winRes) {
      return {
        platform: 'windows',
        filePath: winRes.filePath,
        inlineBuffer: winRes.inlineBuffer,
        signed: winRes.signed,
        filename: 'vitrine-companion.exe',
        contentType: 'application/octet-stream',
        size: winRes.size,
        sha256: winRes.sha256,
        url: '/api/agent/ota-binary/windows'
      };
    }
    return null;
  }

  if (p === 'windows-tray') {
    const trayRes = await resolveBrandedWindowsOtaArtifactAsync('tray', opts);
    if (trayRes) {
      return {
        platform: 'windows-tray',
        filePath: trayRes.filePath,
        inlineBuffer: trayRes.inlineBuffer,
        signed: trayRes.signed,
        filename: 'vitrine-tray.exe',
        contentType: 'application/octet-stream',
        size: trayRes.size,
        sha256: trayRes.sha256,
        url: '/api/agent/ota-binary/windows-tray'
      };
    }
    return null;
  }

  return resolveOtaPlatformMeta(platform, opts);
}

export function resolveOtaPlatformMeta(platform: string, opts?: OtaPlatformOptions): OtaArtifactResolution | null {
  const p = String(platform || '').trim().toLowerCase();
  if (p === 'windows' || p === 'win64' || p === 'windows-x86_64') {
    const winRes = resolveBrandedWindowsOtaArtifact('companion', opts);
    if (winRes) {
      return {
        platform: 'windows',
        filePath: winRes.filePath,
        inlineBuffer: winRes.inlineBuffer,
        signed: winRes.signed,
        filename: 'vitrine-companion.exe',
        contentType: 'application/octet-stream',
        size: winRes.size,
        sha256: winRes.sha256,
        url: '/api/agent/ota-binary/windows'
      };
    }
    return null;
  }

  if (p === 'windows-tray') {
    const trayRes = resolveBrandedWindowsOtaArtifact('tray', opts);
    if (trayRes) {
      return {
        platform: 'windows-tray',
        filePath: trayRes.filePath,
        inlineBuffer: trayRes.inlineBuffer,
        signed: trayRes.signed,
        filename: 'vitrine-tray.exe',
        contentType: 'application/octet-stream',
        size: trayRes.size,
        sha256: trayRes.sha256,
        url: '/api/agent/ota-binary/windows-tray'
      };
    }
    return null;
  }

  if (p === 'linux-tray') {
    const buf = Buffer.from(buildLinuxTrayPy(), 'utf8');
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    return {
      platform: 'linux-tray',
      inlineBuffer: buf,
      signed: false,
      filename: 'vitrine-tray.py',
      contentType: 'text/x-python; charset=utf-8',
      size: buf.length,
      sha256,
      url: '/api/agent/ota-binary/linux-tray'
    };
  }

  if (p === 'macos-helper') {
    const helperPath = resolveMacosHelperPath();
    if (!helperPath) return null;
    const info = getFileArtifactInfo(helperPath);
    if (!info) return null;
    return {
      platform: 'macos-helper',
      filePath: helperPath,
      signed: false,
      filename: 'VitrineHelper',
      contentType: 'application/octet-stream',
      size: info.size,
      sha256: info.sha256,
      url: '/api/agent/ota-binary/macos-helper'
    };
  }

  const posixMap: Record<
    string,
    { target: 'linux-desktop' | 'linux-headless' | 'macos'; arch: 'amd64' | 'arm64' | 'universal'; fn: string }
  > = {
    'linux-x86_64': { target: 'linux-desktop', arch: 'amd64', fn: 'vitrine-agent-linux-x86_64' },
    'linux-arm64': { target: 'linux-desktop', arch: 'arm64', fn: 'vitrine-agent-linux-arm64' },
    'linux-headless-x86_64': { target: 'linux-headless', arch: 'amd64', fn: 'vitrine-agent-linux-headless-x86_64' },
    'linux-headless-arm64': { target: 'linux-headless', arch: 'arm64', fn: 'vitrine-agent-linux-headless-arm64' },
    'macos-universal': { target: 'macos', arch: 'universal', fn: 'vitrine-agent-macos-universal' }
  };

  const cfg = posixMap[p];
  if (!cfg) return null;
  let binPath = resolveCompiledPosixBinaryPath(cfg.target, cfg.arch);
  if (!binPath && cfg.target === 'macos') {
    const macCachePath = path.join(DATA_DIR_PATH, 'macos-cache', 'vitrine-agent-macos-universal');
    if (fs.existsSync(macCachePath) && fs.statSync(macCachePath).isFile()) {
      binPath = macCachePath;
    }
  }
  if (!binPath) return null;
  const info = getFileArtifactInfo(binPath);
  if (!info) return null;
  return {
    platform: p,
    filePath: binPath,
    signed: false,
    filename: cfg.fn,
    contentType: 'application/octet-stream',
    size: info.size,
    sha256: info.sha256,
    url: `/api/agent/ota-binary/${p}`
  };
}

export function getTargetVersionForOs(osType?: string | null): string {
  const family = osTypeToAgentFamily(osType);
  return getActiveAgentSlotVersion(family) || APP_VERSION;
}

export function buildOtaManifestPayload() {
  const winVer = getActiveAgentSlotVersion('windows') || APP_VERSION;
  const linuxVer = getActiveAgentSlotVersion('linux') || APP_VERSION;
  const macVer = getActiveAgentSlotVersion('macos') || APP_VERSION;
  const versionForPlatform = (plat: string): string => {
    if (plat.startsWith('windows')) return winVer;
    if (plat.startsWith('linux')) return linuxVer;
    if (plat.startsWith('macos')) return macVer;
    return APP_VERSION;
  };
  const plats = [
    'windows',
    'windows-tray',
    'linux-x86_64',
    'linux-arm64',
    'linux-headless-x86_64',
    'linux-headless-arm64',
    'linux-tray',
    'macos-universal',
    'macos-helper'
  ];
  const entries: Record<string, { version: string; size: number; signed: boolean; sha256: string; url: string }> = {};
  for (const p of plats) {
    const meta = resolveOtaPlatformMeta(p);
    if (meta) {
      entries[p] = {
        version: versionForPlatform(p),
        size: meta.size,
        signed: meta.signed,
        sha256: meta.sha256,
        url: meta.url
      };
    }
  }
  return {
    version: APP_VERSION,
    familyVersions: {
      windows: winVer,
      linux: linuxVer,
      macos: macVer
    },
    protocolVersion: 2,
    supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
    minSupportedAgentVersion: MIN_SUPPORTED_AGENT_VERSION,
    platforms: entries
  };
}

const VALID_DAYS = new Set(['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat']);

function parseWindowDays(raw?: string | string[] | null): string[] {
  const fallback = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
  try {
    const parsed = Array.isArray(raw) ? raw : JSON.parse(String(raw || '[]'));
    if (Array.isArray(parsed)) {
      const clean = parsed.map((d) => String(d || '').trim().toLowerCase()).filter((d) => VALID_DAYS.has(d));
      if (clean.length > 0) return Array.from(new Set(clean));
    }
  } catch {}
  return fallback;
}

function normalizeHhMm(raw?: string | null, fallback = '02:00'): string {
  const m = /^(\d{1,2}):(\d{2})$/.exec(String(raw || '').trim());
  if (!m) return fallback;
  const hh = Number(m[1]);
  const mm = Number(m[2]);
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return fallback;
  return `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}`;
}

function formatPolicyRow(row: any): AgentUpdatePolicyRecord {
  const tier = (['global', 'client', 'site', 'device'].includes(row.scope_tier)
    ? row.scope_tier
    : 'global') as AgentUpdateScopeTier;
  const mode = (['auto_immediate', 'scheduled_window', 'manual_only', 'pinned'].includes(row.mode)
    ? row.mode
    : 'scheduled_window') as AgentUpdateMode;
  return {
    id: row.id,
    scope_tier: tier,
    target_id: row.target_id || null,
    target_name: row.target_name || null,
    mode,
    update_tray: Boolean(row.update_tray ?? 1),
    auto_rollback: Boolean(row.auto_rollback ?? 1),
    allow_newer_agents: Boolean(row.allow_newer_agents ?? 1),
    pinned_version: row.pinned_version || null,
    window_days: parseWindowDays(row.window_days_json),
    window_start_utc: normalizeHhMm(row.window_start_utc, '02:00'),
    window_end_utc: normalizeHhMm(row.window_end_utc, '05:00'),
    updated_at: row.updated_at
  };
}

export function listAgentUpdatePolicies(allowedTenants?: string[] | null): AgentUpdatePolicyRecord[] {
  if (allowedTenants !== undefined && allowedTenants !== null && allowedTenants.length === 0) {
    return [];
  }

  const rows = db
    .prepare(`
      SELECT a.*,
        CASE
          WHEN a.scope_tier = 'global' THEN 'Global MSP Default'
          WHEN a.scope_tier = 'client' THEN COALESCE((SELECT name FROM tenants WHERE id = a.target_id LIMIT 1), a.target_id)
          WHEN a.scope_tier = 'site' THEN COALESCE((SELECT name FROM sites WHERE id = a.target_id LIMIT 1), a.target_id)
          WHEN a.scope_tier = 'device' THEN COALESCE((SELECT hostname FROM devices WHERE id = a.target_id LIMIT 1), a.target_id)
          ELSE a.target_id
        END AS target_name,
        CASE
          WHEN a.scope_tier = 'global' THEN NULL
          WHEN a.scope_tier = 'client' THEN a.target_id
          WHEN a.scope_tier = 'site' THEN (SELECT tenant_id FROM sites WHERE id = a.target_id LIMIT 1)
          WHEN a.scope_tier = 'device' THEN (SELECT tenant_id FROM devices WHERE id = a.target_id LIMIT 1)
          ELSE NULL
        END AS resolved_tenant_id
      FROM agent_update_policies a
      ORDER BY
        CASE a.scope_tier
          WHEN 'global' THEN 0
          WHEN 'client' THEN 1
          WHEN 'site' THEN 2
          ELSE 3
        END,
        a.updated_at DESC
    `)
    .all() as any[];

  const filtered =
    allowedTenants !== undefined && allowedTenants !== null
      ? rows.filter((r) => {
          if (r.scope_tier === 'global') return true;
          return Boolean(r.resolved_tenant_id && allowedTenants.includes(String(r.resolved_tenant_id)));
        })
      : rows;

  return filtered.map(formatPolicyRow);
}

export function upsertAgentUpdatePolicy(
  input: {
    id?: string;
    scope_tier?: string;
    target_id?: string | null;
    mode?: string;
    update_tray?: boolean | number;
    auto_rollback?: boolean | number;
    allow_newer_agents?: boolean | number;
    pinned_version?: string | null;
    window_days?: string[];
    window_start_utc?: string;
    window_end_utc?: string;
  },
  actorUsername = 'admin'
): AgentUpdatePolicyRecord {
  const rawTier = String(input.scope_tier || 'global').trim().toLowerCase();
  if (!['global', 'client', 'site', 'device'].includes(rawTier)) {
    throw new Error(`Invalid agent update scope_tier '${rawTier}'.`);
  }
  const scopeTier = rawTier as AgentUpdateScopeTier;
  const targetId = scopeTier === 'global' ? null : String(input.target_id || '').trim();
  if (scopeTier !== 'global' && !targetId) {
    throw new Error(`target_id is required for '${scopeTier}' agent update policy.`);
  }

  const rawMode = String(input.mode || 'scheduled_window').trim().toLowerCase();
  if (!['auto_immediate', 'scheduled_window', 'manual_only', 'pinned'].includes(rawMode)) {
    throw new Error(`Invalid agent update mode '${rawMode}'.`);
  }
  const mode = rawMode as AgentUpdateMode;
  const pinnedVersion =
    mode === 'pinned' ? cleanAgentSemver(input.pinned_version) || String(input.pinned_version || '').trim().slice(0, 32) || null : null;
  if (mode === 'pinned' && !pinnedVersion) {
    throw new Error('pinned_version (e.g. 3.8.1) is required when mode is set to pinned.');
  }

  const updateTray = input.update_tray === false || input.update_tray === 0 ? 0 : 1;
  const autoRollback = input.auto_rollback === false || input.auto_rollback === 0 ? 0 : 1;
  const allowNewerAgents = input.allow_newer_agents === false || input.allow_newer_agents === 0 ? 0 : 1;
  const windowDaysJson = JSON.stringify(parseWindowDays(input.window_days || null));
  const winStart = normalizeHhMm(input.window_start_utc, '02:00');
  const winEnd = normalizeHhMm(input.window_end_utc, '05:00');

  let existing: any = null;
  if (scopeTier === 'global') {
    existing = db.prepare("SELECT * FROM agent_update_policies WHERE id = 'aup-global' OR scope_tier = 'global' LIMIT 1").get();
  } else {
    existing = db
      .prepare('SELECT * FROM agent_update_policies WHERE scope_tier = ? AND target_id = ? LIMIT 1')
      .get(scopeTier, targetId);
  }

  const recordId = existing?.id || (scopeTier === 'global' ? 'aup-global' : `aup-${crypto.randomUUID().slice(0, 8)}`);
  if (existing) {
    db.prepare(`
      UPDATE agent_update_policies SET
        mode = ?, update_tray = ?, auto_rollback = ?, allow_newer_agents = ?,
        pinned_version = ?, window_days_json = ?, window_start_utc = ?, window_end_utc = ?,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(mode, updateTray, autoRollback, allowNewerAgents, pinnedVersion, windowDaysJson, winStart, winEnd, recordId);
  } else {
    db.prepare(`
      INSERT INTO agent_update_policies (
        id, scope_tier, target_id, mode, update_tray, auto_rollback, allow_newer_agents,
        pinned_version, window_days_json, window_start_utc, window_end_utc
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      recordId,
      scopeTier,
      targetId,
      mode,
      updateTray,
      autoRollback,
      allowNewerAgents,
      pinnedVersion,
      windowDaysJson,
      winStart,
      winEnd
    );
  }

  db.prepare(`
    INSERT INTO audit_logs (id, username, action, details)
    VALUES (?, ?, 'Agent Update Policy Saved', ?)
  `).run(
    `aud-aup-${crypto.randomUUID().slice(0, 8)}`,
    actorUsername,
    `Updated ${scopeTier}${targetId ? `:${targetId}` : ''} agent rollout policy to '${mode}'`
  );

  const saved = db.prepare('SELECT * FROM agent_update_policies WHERE id = ?').get(recordId) as any;
  return formatPolicyRow(saved);
}

export function deleteAgentUpdatePolicy(id: string, actorUsername = 'admin'): boolean {
  const existing = db.prepare('SELECT * FROM agent_update_policies WHERE id = ?').get(id) as any;
  if (!existing) return false;
  if (existing.id === 'aup-global' || existing.scope_tier === 'global') {
    throw new Error('Cannot delete the Global default agent update policy.');
  }
  db.prepare('DELETE FROM agent_update_policies WHERE id = ?').run(id);
  db.prepare(`
    INSERT INTO audit_logs (id, username, action, details)
    VALUES (?, ?, 'Agent Update Policy Deleted', ?)
  `).run(
    `aud-aup-${crypto.randomUUID().slice(0, 8)}`,
    actorUsername,
    `Deleted ${existing.scope_tier}:${existing.target_id} agent rollout policy`
  );
  return true;
}

const DEFAULT_GLOBAL_AGENT_UPDATE_POLICY: AgentUpdatePolicyRecord = {
  id: 'aup-global',
  scope_tier: 'global',
  target_id: null,
  target_name: 'Global MSP Default',
  mode: 'scheduled_window',
  update_tray: true,
  auto_rollback: true,
  allow_newer_agents: true,
  pinned_version: null,
  window_days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'],
  window_start_utc: '02:00',
  window_end_utc: '05:00'
};

function createAgentUpdatePolicyResolver(): (device: {
  id: string;
  tenant_id?: string | null;
  site_id?: string | null;
}) => AgentUpdatePolicyRecord {
  const rows = db.prepare('SELECT * FROM agent_update_policies').all() as any[];
  const byDevice = new Map<string, AgentUpdatePolicyRecord>();
  const bySite = new Map<string, AgentUpdatePolicyRecord>();
  const byClient = new Map<string, AgentUpdatePolicyRecord>();
  let globalPol: AgentUpdatePolicyRecord | null = null;

  for (const r of rows) {
    const formatted = formatPolicyRow(r);
    if (formatted.scope_tier === 'device' && formatted.target_id) {
      byDevice.set(formatted.target_id, formatted);
    } else if (formatted.scope_tier === 'site' && formatted.target_id) {
      bySite.set(formatted.target_id, formatted);
    } else if (formatted.scope_tier === 'client' && formatted.target_id) {
      byClient.set(formatted.target_id, formatted);
    } else if (formatted.scope_tier === 'global' || formatted.id === 'aup-global') {
      globalPol = formatted;
    }
  }

  const fallbackGlobal = globalPol || DEFAULT_GLOBAL_AGENT_UPDATE_POLICY;
  return (device) => {
    if (byDevice.has(device.id)) return byDevice.get(device.id)!;
    if (device.site_id && bySite.has(device.site_id)) return bySite.get(device.site_id)!;
    if (device.tenant_id && byClient.has(device.tenant_id)) return byClient.get(device.tenant_id)!;
    return fallbackGlobal;
  };
}

export function resolveEffectiveAgentUpdatePolicy(
  device: { id: string; tenant_id?: string | null; site_id?: string | null } | string
): AgentUpdatePolicyRecord {
  const devRow =
    typeof device === 'string'
      ? (db.prepare('SELECT id, tenant_id, site_id FROM devices WHERE id = ?').get(device) as
          | { id: string; tenant_id?: string | null; site_id?: string | null }
          | undefined)
      : device;

  if (devRow) {
    const devPol = db
      .prepare("SELECT * FROM agent_update_policies WHERE scope_tier = 'device' AND target_id = ? LIMIT 1")
      .get(devRow.id) as any;
    if (devPol) return formatPolicyRow(devPol);

    if (devRow.site_id) {
      const sitePol = db
        .prepare("SELECT * FROM agent_update_policies WHERE scope_tier = 'site' AND target_id = ? LIMIT 1")
        .get(devRow.site_id) as any;
      if (sitePol) return formatPolicyRow(sitePol);
    }

    if (devRow.tenant_id) {
      const clientPol = db
        .prepare("SELECT * FROM agent_update_policies WHERE scope_tier = 'client' AND target_id = ? LIMIT 1")
        .get(devRow.tenant_id) as any;
      if (clientPol) return formatPolicyRow(clientPol);
    }
  }

  const globalPol = db
    .prepare("SELECT * FROM agent_update_policies WHERE id = 'aup-global' OR scope_tier = 'global' LIMIT 1")
    .get() as any;
  if (globalPol) return formatPolicyRow(globalPol);

  return { ...DEFAULT_GLOBAL_AGENT_UPDATE_POLICY };
}

export function isWithinMaintenanceWindow(
  policy: Pick<AgentUpdatePolicyRecord, 'window_days' | 'window_start_utc' | 'window_end_utc'>,
  now = new Date()
): boolean {
  const dayNames = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
  const todayIdx = now.getUTCDay();
  const todayDay = dayNames[todayIdx];
  const yesterdayDay = dayNames[(todayIdx + 6) % 7];

  const parseMin = (hhmm: string) => {
    const [h, m] = hhmm.split(':').map((n) => parseInt(n, 10) || 0);
    return h * 60 + m;
  };
  const nowMin = now.getUTCHours() * 60 + now.getUTCMinutes();
  const startMin = parseMin(policy.window_start_utc);
  const endMin = parseMin(policy.window_end_utc);

  if (startMin === endMin) {
    return policy.window_days.includes(todayDay);
  }
  if (startMin < endMin) {
    return policy.window_days.includes(todayDay) && nowMin >= startMin && nowMin <= endMin;
  }
  // Overnight window crossing midnight UTC: startMin..23:59 belongs to today, 00:00..endMin belongs to yesterday's window
  if (nowMin >= startMin) {
    return policy.window_days.includes(todayDay);
  }
  if (nowMin <= endMin) {
    return policy.window_days.includes(yesterdayDay);
  }
  return false;
}

export function resolveDeviceOtaPlatforms(dev: {
  os_type?: string | null;
  os_version?: string | null;
  cpu_model?: string | null;
  agent_binary_variant?: string | null;
}): { agentPlat: string; trayPlat: string | null } {
  const osNorm = String(dev.os_type || 'windows').toLowerCase();
  const isArm = isArm64Architecture(
    `${String(dev.os_version || '')} ${String(dev.cpu_model || '')} ${String(dev.agent_binary_variant || '')}`
  );
  const isHeadless = String(dev.agent_binary_variant || '').includes('headless');
  if (osNorm === 'windows') {
    return { agentPlat: 'windows', trayPlat: 'windows-tray' };
  }
  if (osNorm === 'macos') {
    return { agentPlat: 'macos-universal', trayPlat: 'macos-helper' };
  }
  const agentPlat = isHeadless
    ? isArm
      ? 'linux-headless-arm64'
      : 'linux-headless-x86_64'
    : isArm
      ? 'linux-arm64'
      : 'linux-x86_64';
  return { agentPlat, trayPlat: isHeadless ? null : 'linux-tray' };
}

export function isDeviceEligibleForAutoUpdate(
  compat: ReturnType<typeof classifyAgentCompatibility>,
  policy: AgentUpdatePolicyRecord,
  artifactAvailable: boolean,
  targetVersion = APP_VERSION
): boolean {
  if (!artifactAvailable) return false;
  if (policy.mode === 'manual_only') return false;
  if (policy.mode === 'pinned') {
    const cleanPinned = cleanAgentSemver(policy.pinned_version) || String(policy.pinned_version || '').trim();
    const cleanTarget = cleanAgentSemver(targetVersion) || targetVersion;
    if (!cleanPinned || cleanPinned !== cleanTarget) {
      return false;
    }
    if (compat.cleanReported === cleanPinned) {
      return false;
    }
    return compat.updateRecommended;
  }
  if (!compat.updateRecommended) return false;
  if (policy.allow_newer_agents && compat.status === 'forward_compat') return false;
  return true;
}

export async function queueAgentOtaUpdateForDevice(
  deviceId: string,
  opts: {
    actor?: string;
    includeTray?: boolean;
    force?: boolean;
    allowRollback?: boolean;
  } = {}
): Promise<{
  success: boolean;
  skipped?: boolean;
  reason?: string;
  taskId?: string;
  liveDispatched?: boolean;
  version: string;
  signed: boolean;
  sha256?: string;
  trayIncluded?: boolean;
  statusCode?: number;
}> {
  const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(deviceId) as any;
  if (!dev) {
    return { success: false, statusCode: 404, reason: 'Device not found', version: APP_VERSION, signed: false };
  }
  const actor = opts.actor || 'admin';
  const effPolicy = resolveEffectiveAgentUpdatePolicy(dev);
  const targetVer = getTargetVersionForOs(dev.os_type);
  const compat = classifyAgentCompatibility(dev.companion_version, targetVer);

  if (!opts.force) {
    if (effPolicy.mode === 'manual_only') {
      return {
        success: false,
        skipped: true,
        statusCode: 409,
        reason: `Skipped: policy (${effPolicy.scope_tier}) sets endpoint to Manual Only.`,
        version: targetVer,
        signed: false
      };
    }
    if (effPolicy.mode === 'pinned') {
      const cleanPinned = cleanAgentSemver(effPolicy.pinned_version) || String(effPolicy.pinned_version || '').trim();
      const cleanTarget = cleanAgentSemver(targetVer) || targetVer;
      if (cleanPinned && compat.cleanReported === cleanPinned) {
        return {
          success: false,
          skipped: true,
          statusCode: 409,
          reason: `Skipped: endpoint already matches pinned version v${cleanPinned}.`,
          version: targetVer,
          signed: false
        };
      }
      if (!cleanPinned || cleanPinned !== cleanTarget) {
        return {
          success: false,
          skipped: true,
          statusCode: 409,
          reason: `Skipped: endpoint is pinned to v${cleanPinned || 'unspecified'}, which differs from target ${dev.os_type || 'agent'} version v${targetVer}.`,
          version: targetVer,
          signed: false
        };
      }
    }
    if (effPolicy.allow_newer_agents && compat.status === 'forward_compat') {
      return {
        success: false,
        skipped: true,
        statusCode: 409,
        reason: `Skipped: endpoint agent (v${compat.cleanReported}) is newer than active ${dev.os_type || 'agent'} target (v${targetVer}) and Allow Newer Test Agents is enabled.`,
        version: targetVer,
        signed: false
      };
    }
    const existingPending = db
      .prepare(
        "SELECT id FROM agent_tasks WHERE device_id = ? AND task_type = 'self_update' AND status IN ('queued', 'dispatched') LIMIT 1"
      )
      .get(dev.id) as { id?: string } | undefined;
    if (existingPending?.id) {
      return {
        success: false,
        skipped: true,
        statusCode: 409,
        reason: 'Skipped: a self_update task is already queued or dispatched for this endpoint.',
        version: targetVer,
        signed: false
      };
    }
  }

  const signingSettings = (db
    .prepare(
      'SELECT code_signing_enabled, code_signing_strict_verify, code_signing_sign_agents, code_signing_url FROM settings WHERE id = 1'
    )
    .get() || {}) as {
    code_signing_enabled?: number;
    code_signing_strict_verify?: number;
    code_signing_sign_agents?: number;
    code_signing_url?: string;
  };
  const signingEnabled = Boolean(signingSettings.code_signing_enabled);
  const strictVerify = signingEnabled && Boolean(signingSettings.code_signing_strict_verify ?? 1);
  const signAgents = Boolean(signingSettings.code_signing_sign_agents ?? 1);

  const { agentPlat, trayPlat } = resolveDeviceOtaPlatforms(dev);
  const includeTray = opts.includeTray !== undefined ? opts.includeTray : effPolicy.update_tray;

  let otaBrandOpts: OtaPlatformOptions = { device: dev };
  if (agentPlat === 'windows') {
    const devBranding = resolveWindowsOtaBranding({ device: dev });
    otaBrandOpts = {
      device: dev,
      brandName: devBranding.brandName,
      iconUrl: devBranding.iconUrl
    };
    if (devBranding.hasCustomBrandOrIcon && signingEnabled && signAgents && signingSettings.code_signing_url) {
      try {
        await installerGenerator.getOrBuildSignedWindowsComponent('companion', {
          brandName: devBranding.brandName,
          iconUrl: devBranding.iconUrl
        });
        if (includeTray && trayPlat === 'windows-tray') {
          await installerGenerator.getOrBuildSignedWindowsComponent('tray', {
            brandName: devBranding.brandName,
            iconUrl: devBranding.iconUrl
          });
        }
      } catch (signErr: any) {
          if (strictVerify) {
          return {
            success: false,
            statusCode: 409,
            reason: `Refused OTA dispatch: ${signErr?.message || 'strict Authenticode signing failed for branded Windows OTA binary.'}`,
            version: targetVer,
            signed: false
          };
        }
      }
    }
  }

  const meta = await resolveOtaPlatformMetaAsync(agentPlat, otaBrandOpts);
  if (!meta) {
    return {
      success: false,
      statusCode: 404,
      reason: `No compiled OTA agent template found for ${agentPlat}`,
      version: targetVer,
      signed: false
    };
  }

  const trayMeta = includeTray && trayPlat ? await resolveOtaPlatformMetaAsync(trayPlat, otaBrandOpts) : null;

  if (
    strictVerify &&
    ((meta.platform === 'windows' && !meta.signed) ||
      (trayMeta && trayMeta.platform === 'windows-tray' && !trayMeta.signed))
  ) {
    return {
      success: false,
      statusCode: 409,
      reason:
        'Refused OTA dispatch: strict code signing verification is enabled, but the Windows OTA binary is unsigned.',
      version: targetVer,
      signed: false
    };
  }

  const allowRollback = opts.allowRollback !== undefined ? opts.allowRollback : effPolicy.auto_rollback;

  const taskId = `task-ota-${crypto.randomUUID().slice(0, 10)}`;
  const slotFam = osTypeToAgentFamily(String(dev.os_type || 'windows'));
  const slotMeta = slotFam ? readAgentSlotMetadata(slotFam) : null;
  const payloadObj: Record<string, unknown> = {
    targetVersion: targetVer,
    ...(slotMeta?.channel === 'alpha' && slotMeta?.commit
      ? { displayVersion: formatLookAheadAlphaVersion(targetVer, slotMeta.commit) }
      : {}),
    ...(slotMeta?.channel ? { channel: slotMeta.channel } : {}),
    ...(slotMeta?.commit ? { commit: slotMeta.commit } : {}),
    ...(slotMeta?.releaseTag ? { releaseTag: slotMeta.releaseTag } : {}),
    platform: meta.platform,
    sha256: meta.sha256,
    signed: meta.signed,
    url: meta.url,
    downloadUrl: meta.url,
    autoRollback: Boolean(allowRollback),
    updateTray: Boolean(trayMeta)
  };
  payloadObj.signature = signOtaArtifact(meta.sha256, targetVer, meta.signed);
  if (trayMeta) {
    payloadObj.trayPlatform = trayMeta.platform;
    payloadObj.trayUrl = trayMeta.url;
    payloadObj.traySha256 = trayMeta.sha256;
    payloadObj.traySigned = trayMeta.signed;
    payloadObj.traySignature = signOtaArtifact(trayMeta.sha256, targetVer, trayMeta.signed);
  }
  const payloadJson = JSON.stringify(payloadObj);

  db.prepare(`
    INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
    VALUES (?, ?, ?, 'self_update', ?, 'queued', ?)
  `).run(taskId, dev.id, dev.tenant_id || null, payloadJson, actor);

  db.prepare(`
    UPDATE devices
    SET last_ota_status = 'queued',
        last_ota_at = CURRENT_TIMESTAMP,
        last_ota_error = NULL
    WHERE id = ?
  `).run(dev.id);

  const liveSent = agentSocketHub.dispatchTaskIfConnected(dev.id, {
    id: taskId,
    task_type: 'self_update',
    payload_json: payloadJson
  });

  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, ?, 'Agent OTA Self-Update Queued', ?)
  `).run(
    `aud-${crypto.randomUUID()}`,
    actor,
    dev.id,
    `Dispatched OTA update v${targetVer} (${meta.platform}, signed=${meta.signed}, tray=${Boolean(trayMeta)}, rollback=${Boolean(allowRollback)})`
  );

  return {
    success: true,
    taskId,
    liveDispatched: liveSent,
    version: targetVer,
    signed: meta.signed,
    sha256: meta.sha256,
    trayIncluded: Boolean(trayMeta)
  };
}

export function listAgentFleetUpdateStatus(allowedTenantIds: string[] | null) {
  if (allowedTenantIds !== null && allowedTenantIds.length === 0) {
    return [];
  }

  const rows = db
    .prepare(`
      SELECT d.id, d.hostname, d.tenant_id, t.name AS tenant_name, d.site_id, s.name AS site_name,
             d.os_type, d.os_version, d.cpu_model, d.status, d.ws_connected, d.companion_installed,
             d.companion_version, d.tray_version, d.agent_protocol_version, d.agent_binary_variant,
             d.last_ota_status, d.last_ota_at, d.last_ota_error, d.last_seen, d.lifecycle_state
      FROM devices d
      LEFT JOIN tenants t ON t.id = d.tenant_id
      LEFT JOIN sites s ON s.id = d.site_id
      WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
        AND COALESCE(d.companion_installed, 0) = 1
      ORDER BY d.hostname ASC
    `)
    .all() as any[];

  const resolvePolicy = createAgentUpdatePolicyResolver();
  const platAvailabilityCache = new Map<string, boolean>();
  const isPlatAvailable = (plat: string): boolean => {
    if (platAvailabilityCache.has(plat)) return platAvailabilityCache.get(plat)!;
    // Check base artifact availability without triggering per-tenant synchronous PE stamping on read-only status polls
    const avail = Boolean(resolveOtaPlatformMeta(plat));
    platAvailabilityCache.set(plat, avail);
    return avail;
  };

  return rows
    .filter((d) => allowedTenantIds === null || (d.tenant_id && allowedTenantIds.includes(d.tenant_id)))
    .map((d) => {
      const policy = resolvePolicy(d);
      const targetVersion = getTargetVersionForOs(d.os_type);
      const compat = classifyAgentCompatibility(d.companion_version, targetVersion);
      const platforms = resolveDeviceOtaPlatforms(d);
      const artifactAvailable = isPlatAvailable(platforms.agentPlat);
      const updateEligible =
        Boolean(d.companion_installed) &&
        isDeviceEligibleForAutoUpdate(compat, policy, artifactAvailable, targetVersion);

      return {
        id: d.id,
        hostname: d.hostname,
        tenant_id: d.tenant_id,
        tenant_name: d.tenant_name || 'Unassigned',
        site_id: d.site_id || null,
        site_name: d.site_name || null,
        os_type: d.os_type,
        status: d.status,
        ws_connected: Boolean(d.ws_connected),
        companion_installed: Boolean(d.companion_installed),
        agent_version: d.companion_version || null,
        target_version: targetVersion,
        tray_version: d.tray_version || null,
        protocol_version: Number(d.agent_protocol_version || 1),
        agent_binary_variant: d.agent_binary_variant || null,
        compatibility: compat.status,
        compatible: compat.compatible,
        update_eligible: updateEligible,
        artifact_available: artifactAvailable,
        effective_policy: policy,
        last_ota_status: d.last_ota_status || null,
        last_ota_at: d.last_ota_at || null,
        last_ota_error: d.last_ota_error || null,
        last_seen: d.last_seen
      };
    });
}

export async function pushAgentUpdatesForScope(opts: {
  scopeTier?: 'all' | 'client' | 'site' | 'device';
  targetId?: string | null;
  deviceIds?: string[];
  osFamily?: AgentFamily;
  force?: boolean;
  actor?: string;
  onlyAutoImmediate?: boolean;
}): Promise<{
  success: boolean;
  queuedCount: number;
  liveDispatchedCount: number;
  skippedCount: number;
  results: Array<{ deviceId: string; hostname: string; queued: boolean; live?: boolean; reason?: string }>;
}> {
  let devs: any[] = [];
  if (Array.isArray(opts.deviceIds) && opts.deviceIds.length > 0) {
    const ph = opts.deviceIds.map(() => '?').join(', ');
    devs = db
      .prepare(`SELECT * FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND id IN (${ph})`)
      .all(...opts.deviceIds) as any[];
  } else if (opts.scopeTier === 'device' && opts.targetId) {
    devs = db
      .prepare("SELECT * FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND id = ?")
      .all(opts.targetId) as any[];
  } else if (opts.scopeTier === 'site' && opts.targetId) {
    devs = db
      .prepare("SELECT * FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND site_id = ?")
      .all(opts.targetId) as any[];
  } else if (opts.scopeTier === 'client' && opts.targetId) {
    devs = db
      .prepare("SELECT * FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND tenant_id = ?")
      .all(opts.targetId) as any[];
  } else {
    devs = db
      .prepare("SELECT * FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active'")
      .all() as any[];
  }

  if (opts.osFamily) {
    devs = devs.filter((d) => osTypeToAgentFamily(d.os_type) === opts.osFamily);
  }

  const resolvePolicy = createAgentUpdatePolicyResolver();
  const pendingUpdateDeviceIds = new Set<string>(
    (
      db
        .prepare("SELECT DISTINCT device_id FROM agent_tasks WHERE task_type = 'self_update' AND status IN ('queued', 'dispatched')")
        .all() as Array<{ device_id: string }>
    ).map((r) => r.device_id)
  );

  let queuedCount = 0;
  let liveDispatchedCount = 0;
  let skippedCount = 0;
  const results: Array<{ deviceId: string; hostname: string; queued: boolean; live?: boolean; reason?: string }> = [];

  for (const dev of devs) {
    if (Number(dev.companion_installed || 0) !== 1) {
      skippedCount++;
      results.push({
        deviceId: dev.id,
        hostname: dev.hostname,
        queued: false,
        reason: 'Skipped: native companion agent is not installed'
      });
      continue;
    }

    const policy = resolvePolicy(dev);
    const targetVer = getTargetVersionForOs(dev.os_type);
    const compat = classifyAgentCompatibility(dev.companion_version, targetVer);

    if (opts.onlyAutoImmediate && policy.mode !== 'auto_immediate') {
      skippedCount++;
      continue;
    }
    if (!opts.force && pendingUpdateDeviceIds.has(dev.id)) {
      skippedCount++;
      results.push({
        deviceId: dev.id,
        hostname: dev.hostname,
        queued: false,
        reason: 'Skipped: self_update already queued or dispatched'
      });
      continue;
    }
    if (!opts.force && !isDeviceEligibleForAutoUpdate(compat, policy, true, targetVer)) {
      skippedCount++;
      results.push({
        deviceId: dev.id,
        hostname: dev.hostname,
        queued: false,
        reason:
          policy.mode === 'manual_only'
            ? `Skipped: manual_only (${policy.scope_tier})`
            : policy.mode === 'pinned'
              ? `Skipped: pinned to v${policy.pinned_version || 'unspecified'}`
              : `Already compatible (${compat.status})`
      });
      continue;
    }

    const r = await queueAgentOtaUpdateForDevice(dev.id, {
      actor: opts.actor || 'admin',
      force: Boolean(opts.force)
    });
    if (r.success) {
      queuedCount++;
      if (r.liveDispatched) liveDispatchedCount++;
      results.push({ deviceId: dev.id, hostname: dev.hostname, queued: true, live: r.liveDispatched });
    } else {
      skippedCount++;
      results.push({ deviceId: dev.id, hostname: dev.hostname, queued: false, reason: r.reason });
    }
  }

  return {
    success: true,
    queuedCount,
    liveDispatchedCount,
    skippedCount,
    results
  };
}

export async function evaluateScheduledAgentUpdates(now = new Date()): Promise<number> {
  try {
    const devs = db
      .prepare(
        `SELECT * FROM devices
         WHERE COALESCE(lifecycle_state, 'active') = 'active'
           AND status = 'online'
           AND COALESCE(companion_installed, 0) = 1`
      )
      .all() as any[];

    const resolvePolicy = createAgentUpdatePolicyResolver();
    const pendingUpdateDeviceIds = new Set<string>(
      (
        db
          .prepare("SELECT DISTINCT device_id FROM agent_tasks WHERE task_type = 'self_update' AND status IN ('queued', 'dispatched')")
          .all() as Array<{ device_id: string }>
      ).map((r) => r.device_id)
    );

    let dispatched = 0;
    for (const dev of devs) {
      const policy = resolvePolicy(dev);
      if (policy.mode !== 'auto_immediate' && policy.mode !== 'scheduled_window') continue;
      if (policy.mode === 'scheduled_window' && !isWithinMaintenanceWindow(policy, now)) continue;

      const targetVer = getTargetVersionForOs(dev.os_type);
      const compat = classifyAgentCompatibility(dev.companion_version, targetVer);
      if (!isDeviceEligibleForAutoUpdate(compat, policy, true, targetVer)) continue;

      // Enforce 6-hour cooldown after a queued/rolled-back/failed attempt so failing endpoints aren't spammed
      if (dev.last_ota_at) {
        const lastMs = Date.parse(String(dev.last_ota_at).replace(' ', 'T') + (String(dev.last_ota_at).endsWith('Z') ? '' : 'Z'));
        if (Number.isFinite(lastMs) && now.getTime() - lastMs < 6 * 3600_000) {
          continue;
        }
      }

      if (pendingUpdateDeviceIds.has(dev.id)) continue;

      const res = await queueAgentOtaUpdateForDevice(dev.id, { actor: 'auto-updater' });
      if (res.success) {
        pendingUpdateDeviceIds.add(dev.id);
        dispatched++;
      }
    }
    return dispatched;
  } catch {
    return 0;
  }
}
