import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { db, DATA_DIR_PATH, APP_VERSION } from '../../db/index.js';
import { CodeSigningService } from '../signing/index.js';
import { safeOutboundFetch } from '../vault/index.js';
import { resolveActiveTlsPinFromSettings } from '../../utils/tlsPin.js';
import {
  buildStampedWindowsPe,
  resolveBrandingIconBuffer,
  resolveBrandingPngBuffer,
  resolveWindowsTemplatePath,
  type WindowsTemplateName
} from './windowsPeBuilder.js';
import {
  buildLinuxDebPackageAsync,
  buildLinuxRpmPackageAsync,
  buildDefaultBrandPng,
  buildLinuxInstallConfirmPy,
  resolveCompiledPosixBinary
} from './linuxPackageBuilder.js';
import {
  buildMacosPkgAsync,
  resolveCompiledMacosArtifacts,
  type MacosPackageFile
} from './macosPackageBuilder.js';
import {
  getDefaultTrayMenuItems,
  resolveEffectiveDevicePolicy,
  resolvePolicyForInstallerScope,
  type TrayMenuItem
} from '../policy/index.js';
import { buildLinuxCompanionPy, buildLinuxTrayPy } from './linuxAgentTemplates.js';

export interface InstallerOptions {
  os: 'windows' | 'linux' | 'darwin' | 'macos';
  tenantId?: string;
  siteId?: string;
  deviceRole?: string;
  serverUrl?: string;
  vitrineServerUrl?: string;
  meshGroupId?: string;
  tokenId?: string;
  mode?: 'permanent' | 'quicksupport' | 'companion_only';
  sessionCode?: string;
  meshServerId?: string;
  allowSelfSignedTls?: boolean;
  targetDeviceId?: string;
  linuxFormat?: 'deb' | 'rpm' | 'sh';
  macFormat?: 'pkg' | 'sh';
  linuxVariant?: 'desktop' | 'headless';
  arch?: 'amd64' | 'arm64';
}

export interface SigningStageReport {
  stepNumber: number;
  component: string;
  description: string;
  status: 'signed' | 'verified' | 'bypassed' | 'unreachable';
  sha256: string;
  timestampAuthority: string;
  durationMs: number;
}

/**
 * Safely quotes an arbitrary string as a PowerShell single-quoted literal ('...').
 * In PowerShell 5.1 & 7+, Unicode curly single-quote characters (\u2018..\u201B) are treated
 * identically to ASCII ' as string delimiters, so ALL single-quote variants MUST be doubled!
 */
export function quotePowerShellLiteral(value: string | null | undefined): string {
  const clean = String(value ?? '').replace(/\0/g, '');
  return `'${clean.replace(/['\u2018\u2019\u201A\u201B]/g, "''")}'`;
}

/**
 * Safely quotes an arbitrary string as a POSIX/Bash single-quoted literal ('...').
 * Single-quoted strings in POSIX shell disable $, `, \, and ! expansion completely.
 */
export function quoteBashLiteral(value: string | null | undefined): string {
  const clean = String(value ?? '').replace(/\0/g, '');
  return `'${clean.replace(/'/g, `'\\''`)}'`;
}

/**
 * QuickSupport sessions have no deployment token: the one-time session code is the
 * credential accepted by /api/agent/enroll and /api/agent/binary. Bash/macOS scripts
 * authenticate with ENROLLMENT_TOKEN, so fall back to the session code there.
 */
function resolveBrandAccentColor(): string {
  try {
    const row = db.prepare('SELECT primary_color FROM settings WHERE id = 1').get() as { primary_color?: string } | undefined;
    const c = String(row?.primary_color || '').trim();
    return /^#[0-9a-fA-F]{6}$/.test(c) ? c : '';
  } catch {
    return '';
  }
}

function resolveScriptEnrollmentToken(vars: { enrollmentToken?: string; isQuickSupport?: boolean; sessionCode?: string }): string {
  const token = String(vars.enrollmentToken || '').trim();
  if (token) return token;
  return vars.isQuickSupport ? String(vars.sessionCode || '').trim() : '';
}

function sanitizeIdentifier(raw: string | undefined, fallback: string, maxLen = 48): string {
  const cleaned = String(raw || '')
    .replace(/[^a-zA-Z0-9._-]/g, '')
    .slice(0, maxLen);
  return cleaned || fallback;
}

function sanitizeSingleLine(raw: unknown, fallback = '', maxLen = 160): string {
  const cleaned = String(raw ?? '')
    .replace(/[\r\n\0]+/g, ' ')
    .trim()
    .slice(0, maxLen);
  return cleaned || fallback;
}

function sanitizeHexColor(raw: string | undefined): string {
  const val = String(raw || '').trim();
  return /^#[0-9a-fA-F]{6}$/.test(val) ? val : '#00f2fe';
}

function sanitizeServerUrl(raw: string | undefined, fallback = 'https://127.0.0.1:443'): string {
  const val = String(raw || '').trim();
  try {
    const u = new URL(val);
    if (u.protocol === 'https:' || u.protocol === 'http:') {
      return u.toString().replace(/\/$/, '');
    }
  } catch {
    // Fallback
  }
  return fallback;
}

export class InstallerGeneratorService {
  private signer: CodeSigningService;

  constructor() {
    this.signer = new CodeSigningService();
  }

  public async getOrBuildSignedMeshBinary(
    arch: 'x64' | 'arm64' | 'x86' = 'x64',
    allowSelfSignedTls = false
  ): Promise<{ buffer: Buffer; filename: string; sha256: string; signed: boolean }> {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const primaryRow = db
      .prepare('SELECT url, allow_self_signed FROM mesh_servers ORDER BY is_primary DESC, created_at ASC LIMIT 1')
      .get() as { url?: string; allow_self_signed?: number } | undefined;

    const rawServerUrl = String(primaryRow?.url || settings.meshcentral_url || '').trim();
    if (
      !rawServerUrl ||
      rawServerUrl === 'https://mesh.vitrine.local' ||
      rawServerUrl === 'https://mesh.yourdomain.com'
    ) {
      throw new Error('Primary MeshCentral server URL is not configured.');
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawServerUrl);
    } catch {
      throw new Error('Configured MeshCentral server URL is invalid.');
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error('MeshCentral server URL must use http:// or https://.');
    }

    const cleanHost = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const isLoopback = cleanHost === 'localhost' || cleanHost === '127.0.0.1' || cleanHost === '::1';
    const allowInsecure = Boolean(
      allowSelfSignedTls ||
        primaryRow?.allow_self_signed ||
        settings.meshcentral_allow_self_signed ||
        process.env.MESHCENTRAL_ALLOW_SELF_SIGNED === 'true' ||
        isLoopback
    );

    const agentMeta =
      arch === 'arm64'
        ? { agentId: 43, filename: 'MeshServiceARM64.exe' }
        : arch === 'x86'
          ? { agentId: 3, filename: 'MeshService32.exe' }
          : { agentId: 4, filename: 'MeshService64.exe' };

    const downloadUrl = `${parsedUrl.origin}/meshagents?id=${agentMeta.agentId}`;
    const res = await safeOutboundFetch(downloadUrl, {
      method: 'GET',
      timeoutMs: 30000,
      maxBytes: 32 * 1024 * 1024,
      allowInsecureTls: allowInsecure,
      safety: { allowLoopback: true, allowPrivateLan: true }
    });

    if (res.status < 200 || res.status >= 300 || !res.body || res.body.length < 1024) {
      throw new Error(`Failed to fetch MeshCentral agent binary (${agentMeta.filename}, HTTP ${res.status}).`);
    }
    if (res.body[0] !== 0x4d || res.body[1] !== 0x5a) {
      throw new Error(`Downloaded ${agentMeta.filename} is not a valid Windows PE executable.`);
    }

    const rawSha256 = crypto.createHash('sha256').update(res.body).digest('hex');
    const sha16 = rawSha256.slice(0, 16);
    const signingEnabled = Boolean(settings.code_signing_enabled && settings.code_signing_url);
    const signMs2 = Boolean(settings.code_signing_sign_ms2_binary ?? 1);
    const strictVerify = Boolean(settings.code_signing_enabled && (settings.code_signing_strict_verify ?? 1));

    if (!signingEnabled || !signMs2) {
      return { buffer: res.body, filename: agentMeta.filename, sha256: rawSha256, signed: false };
    }

    const signedCacheDir = path.join(DATA_DIR_PATH, 'signed-agents');
    if (!fs.existsSync(signedCacheDir)) {
      fs.mkdirSync(signedCacheDir, { recursive: true, mode: 0o700 });
    }

    const cachedSignedPath = path.join(signedCacheDir, `meshagent-${arch}-${sha16}.signed.exe`);
    const cachedMetaPath = path.join(signedCacheDir, `meshagent-${arch}-${sha16}.signed.meta.json`);
    const latestArchMetaPath = path.join(signedCacheDir, `meshagent-${arch}.signed.meta.json`);

    if (fs.existsSync(cachedSignedPath) && fs.existsSync(cachedMetaPath)) {
      try {
        const meta = JSON.parse(fs.readFileSync(cachedMetaPath, 'utf8'));
        if (
          meta?.rawSha256 === rawSha256 &&
          meta?.signed === true &&
          meta?.signingEndpoint === settings.code_signing_url &&
          fs.statSync(cachedSignedPath).size > 1024
        ) {
          const cachedBuf = fs.readFileSync(cachedSignedPath);
          const cachedSha = crypto.createHash('sha256').update(cachedBuf).digest('hex');
          return { buffer: cachedBuf, filename: agentMeta.filename, sha256: cachedSha, signed: true };
        }
      } catch {}
    }

    const rawStagePath = path.join(signedCacheDir, `meshagent-${arch}-${sha16}-${crypto.randomUUID()}.exe`);
    let signedPathToClean: string | undefined;
    try {
      fs.writeFileSync(rawStagePath, res.body, { mode: 0o600 });
      const signRes = await this.signer.signFile(rawStagePath);
      signedPathToClean = signRes.signedFilePath;
      if (signRes.success && signRes.signedFilePath && fs.existsSync(signRes.signedFilePath)) {
        const signedBuf = fs.readFileSync(signRes.signedFilePath);
        const signedSha = crypto.createHash('sha256').update(signedBuf).digest('hex');
        const tmpCachePath = `${cachedSignedPath}.tmp.${crypto.randomUUID()}`;
        fs.writeFileSync(tmpCachePath, signedBuf, { mode: 0o600 });
        fs.renameSync(tmpCachePath, cachedSignedPath);
        const metaPayload = JSON.stringify(
          {
            arch,
            filename: agentMeta.filename,
            cachedFile: path.basename(cachedSignedPath),
            rawSha256,
            sha256: signedSha,
            signed: true,
            endpointVerified: true,
            signingEndpoint: settings.code_signing_url,
            recordedAt: new Date().toISOString(),
            disableUnsignedAutoUpdate: Boolean(strictVerify)
          },
          null,
          2
        );
        fs.writeFileSync(cachedMetaPath, metaPayload, { mode: 0o600 });
        fs.writeFileSync(latestArchMetaPath, metaPayload, { mode: 0o600 });
        return { buffer: signedBuf, filename: agentMeta.filename, sha256: signedSha, signed: true };
      }

      if (strictVerify) {
        throw new Error(
          `Strict Authenticode signing failed for ${agentMeta.filename}: ${signRes.error || 'Unknown signing error'}`
        );
      }
      return { buffer: res.body, filename: agentMeta.filename, sha256: rawSha256, signed: false };
    } finally {
      try {
        if (fs.existsSync(rawStagePath)) fs.unlinkSync(rawStagePath);
      } catch {}
      try {
        if (
          signedPathToClean &&
          signedPathToClean !== rawStagePath &&
          signedPathToClean !== cachedSignedPath &&
          fs.existsSync(signedPathToClean)
        ) {
          fs.unlinkSync(signedPathToClean);
        }
      } catch {}
    }
  }

  private resolveInstallerContext(options: InstallerOptions) {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;

    const tenantId = sanitizeIdentifier(options.tenantId, options.mode === 'quicksupport' ? 'quicksupport' : 'default', 64);
    const siteId = options.siteId ? sanitizeIdentifier(options.siteId, '', 64) : undefined;
    const rawDeviceRole = options.deviceRole ? sanitizeSingleLine(options.deviceRole, '', 64) : undefined;
    const deviceRole =
      rawDeviceRole && !['auto', 'auto-detect'].includes(rawDeviceRole.toLowerCase()) ? rawDeviceRole : undefined;
    const tenantRow =
      tenantId && tenantId !== 'quicksupport'
        ? ((db.prepare('SELECT * FROM tenants WHERE id = ?').get(tenantId) || {}) as any)
        : {};
    const meshServerRow = options.meshServerId
      ? ((db.prepare('SELECT * FROM mesh_servers WHERE id = ?').get(options.meshServerId) || {}) as any)
      : ((db.prepare('SELECT * FROM mesh_servers ORDER BY is_primary DESC LIMIT 1').get() || {}) as any);

    const isCompanionOnly = options.mode === 'companion_only';
    const isQuickSupport = !isCompanionOnly && options.mode === 'quicksupport';

    const effectivePolicy = resolvePolicyForInstallerScope({
      mode: options.mode || 'permanent',
      tenantId: tenantId === 'quicksupport' ? null : tenantId,
      siteId: siteId || null,
      deviceRole: deviceRole || null,
      deviceId: options.targetDeviceId || null
    });

    const brandName = sanitizeSingleLine(settings.brand_name, 'Vitrine RMM', 64);
    const primaryColor = sanitizeHexColor(settings.primary_color);

    const hasActiveMesh = Boolean(
      (meshServerRow?.url && String(meshServerRow.url).trim()) ||
        (settings.meshcentral_connected && String(settings.meshcentral_url || '').trim()) ||
        (String(settings.meshcentral_api_token || '').trim() && String(settings.meshcentral_url || '').trim())
    );
    const meshServerUrl = hasActiveMesh
      ? sanitizeServerUrl(meshServerRow?.url || settings.meshcentral_url, '')
      : '';
    const customDomainUrl = settings.custom_domain
      ? settings.custom_domain.startsWith('http')
        ? settings.custom_domain
        : `https://${settings.custom_domain}`
      : undefined;
    const vitrineServerUrl = sanitizeServerUrl(
      options.vitrineServerUrl || options.serverUrl || customDomainUrl,
      'http://127.0.0.1:8080'
    );
    const meshGroupId = String(options.meshGroupId || tenantRow?.mesh_group_id || '').replace(/[\r\n\0]/g, '').slice(0, 160);
    const enrollmentToken = sanitizeIdentifier(options.tokenId, '', 96);

    const resolvedTrayBrand = sanitizeSingleLine(effectivePolicy.trayBrandName || brandName, 'Vitrine RMM', 64);
    const resolvedTrayIconUrl = sanitizeSingleLine(effectivePolicy.trayIconUrl || settings.brand_logo_url || '', '', 512);
    const resolvedTrayTheme = effectivePolicy.trayThemeMode || 'system';
    const resolvedTrayEnabled = effectivePolicy.trayEnabled !== false;
    const resolvedTrayTooltip = sanitizeSingleLine(effectivePolicy.trayTooltip || '', '', 63);
    const resolvedTraySupportUrl = sanitizeSingleLine(effectivePolicy.traySupportUrl || '', '', 256);
    const resolvedTraySupportPhone = sanitizeSingleLine(effectivePolicy.traySupportPhone || '', '', 64);
    const resolvedTraySupportEmail = sanitizeSingleLine(effectivePolicy.traySupportEmail || '', '', 128);
    const resolvedMenuItems: TrayMenuItem[] = effectivePolicy.trayMenuItems || getDefaultTrayMenuItems();

    const customSvc = settings.installer_service_name || resolvedTrayBrand.replace(/[^a-zA-Z0-9]/g, '') + 'Agent';
    const serviceName = sanitizeIdentifier(customSvc, 'VitrineAgent', 40).replace(/\./g, '');
    const welcomeText = sanitizeSingleLine(
      settings.installer_welcome_text,
      'Installing Enterprise IT Support & Endpoint Protection',
      160
    );
    const guiStyle: 'modern_glass' | 'silent_headless' | 'native_ms2' =
      settings.installer_gui_style === 'silent_headless' || settings.installer_gui_style === 'native_ms2'
        ? settings.installer_gui_style
        : 'modern_glass';
    const sessionCode = sanitizeIdentifier(options.sessionCode, '', 24);

    const maxSnoozeHours = Math.max(0, Math.min(168, Number(effectivePolicy.maxSnoozeHours ?? 8)));
    const forceRebootEnabled = effectivePolicy.forceRebootAfterSnooze ? 1 : 0;
    const finalCountdownSec = Math.max(30, Math.min(3600, Number(effectivePolicy.finalCountdownSec ?? 300)));
    const telemetryIntervalSec = Math.max(10, Math.min(3600, Number(effectivePolicy.telemetryIntervalSec ?? 30)));
    // QuickSupport never creates or changes local accounts, even when the client runs it elevated.
    const lapsAutoCreate = !isQuickSupport && effectivePolicy.lapsAutoCreateAccount !== false ? 1 : 0;
    const lapsAccountName = sanitizeIdentifier(effectivePolicy.lapsAccountName, 'LocalAdmin', 20);
    const strictVerify = Boolean(settings.code_signing_enabled && (settings.code_signing_strict_verify ?? 1));
    const allowSelfSignedTls = Boolean(
      options.allowSelfSignedTls ??
        (settings.tls_mode === 'self_signed' ||
          (meshServerRow?.allow_self_signed != null
            ? Boolean(meshServerRow.allow_self_signed)
            : settings.meshcentral_allow_self_signed != null
              ? Boolean(settings.meshcentral_allow_self_signed)
              : meshServerUrl.includes('127.0.0.1')))
    );
    const tlsPinnedPubKey = resolveActiveTlsPinFromSettings(settings).pinnedPubKey;

    return {
      settings,
      tenantId,
      tenantName: sanitizeSingleLine(tenantRow?.name, '', 80),
      siteId,
      deviceRole,
      brandName,
      primaryColor,
      meshServerUrl,
      vitrineServerUrl,
      meshGroupId,
      enrollmentToken,
      serviceName,
      welcomeText,
      trayThemeMode: resolvedTrayTheme,
      guiStyle,
      isQuickSupport,
      isCompanionOnly,
      targetDeviceId: options.targetDeviceId,
      sessionCode,
      maxSnoozeHours,
      forceRebootEnabled,
      finalCountdownSec,
      telemetryIntervalSec,
      lapsAutoCreate,
      lapsAccountName,
      strictVerify,
      allowSelfSignedTls,
      tlsPinnedPubKey,
      resolvedTrayBrand,
      resolvedTrayIconUrl,
      resolvedTrayTheme,
      resolvedTrayEnabled,
      resolvedTrayTooltip,
      resolvedTraySupportUrl,
      resolvedTraySupportPhone,
      resolvedTraySupportEmail,
      resolvedMenuItems
    };
  }

  private buildWindowsRuntimeSpec(ctx: ReturnType<InstallerGeneratorService['resolveInstallerContext']>): {
    templateName: WindowsTemplateName;
    outputFilename: string;
    fileDescription: string;
    configJson: Record<string, unknown>;
    customIcon: Buffer | null;
  } {
    const safeBrand = sanitizeSingleLine(ctx.resolvedTrayBrand || ctx.brandName, 'Vitrine RMM', 64);
    const safeWelcome = sanitizeSingleLine(
      ctx.welcomeText,
      'Installing Enterprise IT Support & Endpoint Protection',
      160
    );
    const sleepSec = Math.max(10, Math.min(3600, Math.round(Number(ctx.telemetryIntervalSec || 30))));

    const companionConfig = {
      BrandName: safeBrand,
      ServiceName: ctx.serviceName,
      VitrineServerUrl: ctx.vitrineServerUrl,
      MaxSnoozeHours: ctx.maxSnoozeHours,
      ForceRebootEnabled: ctx.forceRebootEnabled === 1,
      FinalCountdownSec: ctx.finalCountdownSec,
      TelemetryIntervalSec: sleepSec,
      AllowSelfSignedTls: Boolean(ctx.allowSelfSignedTls),
      strictAuthenticodeVerify: Boolean(ctx.strictVerify),
      IconUrl: ctx.resolvedTrayIconUrl || '',
      EmbeddedIconUrl: ctx.resolvedTrayIconUrl || '',
      ThemeMode: ctx.resolvedTrayTheme || 'system',
      TrayEnabled: ctx.resolvedTrayEnabled !== false,
      Tooltip: ctx.resolvedTrayTooltip || '',
      SupportUrl: ctx.resolvedTraySupportUrl || '',
      SupportPhone: ctx.resolvedTraySupportPhone || '',
      SupportEmail: ctx.resolvedTraySupportEmail || '',
      MenuItems: ctx.resolvedMenuItems || getDefaultTrayMenuItems()
    };

    const templateName: WindowsTemplateName = ctx.isQuickSupport
      ? 'vitrine-quicksupport-template.exe'
      : ctx.isCompanionOnly
        ? 'vitrine-companion-setup-template.exe'
        : 'vitrine-installer-template.exe';

    const prefix = ctx.isQuickSupport
      ? `QuickSupport-${ctx.serviceName}`
      : ctx.isCompanionOnly
        ? `CompanionSetup-${ctx.serviceName}`
        : `Install-${ctx.serviceName}`;

    const fileDescription = ctx.isQuickSupport
      ? `${safeBrand} QuickSupport On-Demand Launcher`
      : ctx.isCompanionOnly
        ? `${safeBrand} Companion Service Setup`
        : `${safeBrand} Endpoint Agent Installer`;

    return {
      templateName,
      outputFilename: `${prefix}.exe`,
      fileDescription,
      customIcon: resolveBrandingIconBuffer(ctx.resolvedTrayIconUrl),
      configJson: {
        brandName: safeBrand,
        serviceName: ctx.serviceName,
        welcomeText: safeWelcome,
        meshServerUrl: ctx.meshServerUrl,
        vitrineServerUrl: ctx.vitrineServerUrl,
        meshGroupId: ctx.meshGroupId,
        enrollmentToken: ctx.enrollmentToken,
        sessionCode: ctx.sessionCode || '',
        tenantId: ctx.tenantId,
        targetDeviceId: ctx.targetDeviceId || '',
        guiStyle: ctx.guiStyle,
        trayThemeMode: ctx.resolvedTrayTheme,
        isQuickSupport: ctx.isQuickSupport,
        companionOnly: ctx.isCompanionOnly,
        strictAuthenticodeVerify: ctx.strictVerify,
        allowSelfSignedTls: ctx.allowSelfSignedTls,
        lapsAutoCreate: !ctx.isQuickSupport && ctx.lapsAutoCreate === 1,
        lapsAccountName: ctx.lapsAccountName,
        trayEnabled: ctx.resolvedTrayEnabled !== false,
        // Admin brand color, compiled into the QuickSupport toolbar. Changing branding changes this
        // config, so the next download is a fresh build (signed builds are cached by content hash).
        brandAccentColor: ctx.isQuickSupport ? resolveBrandAccentColor() : '',
        companionConfig
      }
    };
  }

  public async getOrBuildSignedWindowsComponent(
    component: 'companion' | 'tray',
    opts?: { brandName?: string; iconUrl?: string }
  ): Promise<{ buffer: Buffer; filename: string; sha256: string; signed: boolean }> {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const policy = (db.prepare("SELECT tray_brand_name, tray_icon_url FROM policies WHERE tier = 'global' LIMIT 1").get() || {}) as any;
    const brandName = sanitizeSingleLine(opts?.brandName || policy.tray_brand_name || settings.brand_name, 'Vitrine RMM', 64);
    const iconUrl = String(opts?.iconUrl || policy.tray_icon_url || settings.brand_logo_url || '').trim();
    const customIcon = resolveBrandingIconBuffer(iconUrl);

    const templateName: WindowsTemplateName =
      component === 'tray' ? 'vitrine-tray-template.exe' : 'vitrine-companion-template.exe';
    const targetFilename = component === 'tray' ? 'vitrine-tray.exe' : 'vitrine-companion.exe';
    const fileDescription =
      component === 'tray' ? `${brandName} Desktop Support Tray` : `${brandName} Background Companion Service`;

    const stampedBuf = buildStampedWindowsPe(templateName, {
      companyName: brandName,
      productName: brandName,
      fileDescription,
      originalFilename: targetFilename,
      internalName: targetFilename,
      customIconBuffer: customIcon
    });

    const rawSha256 = crypto.createHash('sha256').update(stampedBuf).digest('hex');
    const sha16 = rawSha256.slice(0, 16);
    const signingEnabled = Boolean(settings.code_signing_enabled && settings.code_signing_url);
    const signAgents = Boolean(settings.code_signing_sign_agents ?? 1);
    const strictVerify = Boolean(settings.code_signing_enabled && (settings.code_signing_strict_verify ?? 1));

    if (!signingEnabled || !signAgents) {
      return { buffer: stampedBuf, filename: targetFilename, sha256: rawSha256, signed: false };
    }

    const signedCacheDir = path.join(DATA_DIR_PATH, 'signed-agents');
    if (!fs.existsSync(signedCacheDir)) {
      fs.mkdirSync(signedCacheDir, { recursive: true, mode: 0o700 });
    }

    const cachedSignedPath = path.join(signedCacheDir, `vitrine-${component}-${sha16}.signed.exe`);
    const cachedMetaPath = path.join(signedCacheDir, `vitrine-${component}-${sha16}.signed.meta.json`);
    if (fs.existsSync(cachedSignedPath) && fs.existsSync(cachedMetaPath)) {
      try {
        const meta = JSON.parse(fs.readFileSync(cachedMetaPath, 'utf8'));
        if (
          meta?.rawSha256 === rawSha256 &&
          meta?.signed === true &&
          meta?.signingEndpoint === settings.code_signing_url &&
          fs.statSync(cachedSignedPath).size > 1024
        ) {
          const cachedBuf = fs.readFileSync(cachedSignedPath);
          const cachedSha = crypto.createHash('sha256').update(cachedBuf).digest('hex');
          return { buffer: cachedBuf, filename: targetFilename, sha256: cachedSha, signed: true };
        }
      } catch {}
    }

    const rawStagePath = path.join(signedCacheDir, `vitrine-${component}-${sha16}-${crypto.randomUUID()}.exe`);
    let signedPathToClean: string | undefined;
    try {
      fs.writeFileSync(rawStagePath, stampedBuf, { mode: 0o600 });
      const signRes = await this.signer.signFile(rawStagePath);
      signedPathToClean = signRes.signedFilePath;
      if (signRes.success && signRes.signedFilePath && fs.existsSync(signRes.signedFilePath)) {
        const signedBuf = fs.readFileSync(signRes.signedFilePath);
        const signedSha = crypto.createHash('sha256').update(signedBuf).digest('hex');
        const tmpCachePath = `${cachedSignedPath}.tmp.${crypto.randomUUID()}`;
        fs.writeFileSync(tmpCachePath, signedBuf, { mode: 0o600 });
        fs.renameSync(tmpCachePath, cachedSignedPath);
        const metaPayload = JSON.stringify(
          {
            component,
            filename: targetFilename,
            cachedFile: path.basename(cachedSignedPath),
            rawSha256,
            sha256: signedSha,
            signed: true,
            signingEndpoint: settings.code_signing_url,
            recordedAt: new Date().toISOString()
          },
          null,
          2
        );
        fs.writeFileSync(cachedMetaPath, metaPayload, { mode: 0o600 });
        return { buffer: signedBuf, filename: targetFilename, sha256: signedSha, signed: true };
      }
      if (strictVerify) {
        throw new Error(`Strict Authenticode signing failed for ${targetFilename}: ${signRes.error || 'Unknown signing error'}`);
      }
      return { buffer: stampedBuf, filename: targetFilename, sha256: rawSha256, signed: false };
    } finally {
      try {
        if (fs.existsSync(rawStagePath)) fs.unlinkSync(rawStagePath);
      } catch {}
      try {
        if (
          signedPathToClean &&
          signedPathToClean !== rawStagePath &&
          signedPathToClean !== cachedSignedPath &&
          fs.existsSync(signedPathToClean)
        ) {
          fs.unlinkSync(signedPathToClean);
        }
      } catch {}
    }
  }

  public async runSigningPipeline(options: InstallerOptions): Promise<{
    allSigned: boolean;
    signed?: boolean;
    endpointVerified?: boolean;
    strictVerified: boolean;
    stages: SigningStageReport[];
  }> {
    const ctx = this.resolveInstallerContext(options);
    const settings = ctx.settings;
    const signingEnabled = Boolean(settings.code_signing_enabled && settings.code_signing_url);
    const signMs2 = Boolean(settings.code_signing_sign_ms2_binary ?? 1);
    const signAgents = Boolean(settings.code_signing_sign_agents ?? 1);
    const strictVerify = Boolean(settings.code_signing_strict_verify ?? 1);

    const signedCacheDir = path.join(DATA_DIR_PATH, 'signed-agents');
    if (!fs.existsSync(signedCacheDir)) {
      fs.mkdirSync(signedCacheDir, { recursive: true, mode: 0o700 });
    }

    let endpointReady = false;
    let probeLatency = 0;
    let probeError = '';
    if (signingEnabled) {
      const probe = await this.signer.testConnection(settings.code_signing_url);
      endpointReady = Boolean(probe.reachable && probe.authenticated !== false);
      probeLatency = probe.latencyMs;
      probeError = probe.error || '';
    }

    const stages: SigningStageReport[] = [];
    const safeOs =
      options.os === 'linux' ? 'linux' : options.os === 'darwin' || options.os === 'macos' ? 'macos' : 'windows';

    const resolveStatus = (stageFlag: boolean): SigningStageReport['status'] => {
      if (!signingEnabled || !stageFlag) return 'bypassed';
      return endpointReady ? 'verified' : 'unreachable';
    };

    const resolveAuthority = (stageFlag: boolean): string => {
      if (!signingEnabled || !stageFlag) return 'Unsigned (Signing Disabled in Settings)';
      if (endpointReady) return `Signing Endpoint Verified (${settings.code_signing_url})`;
      return probeError
        ? `Signing Service Unreachable (${probeError})`
        : `Signing Service Unreachable (${settings.code_signing_url})`;
    };

    // Stage 1: Native MeshCentral 2 Core Agent Binary
    const stage1Start = Date.now();
    let stage1Status: SigningStageReport['status'] = resolveStatus(signMs2);
    let stage1Authority = resolveAuthority(signMs2);
    let stage1Sha256 = '';
    if (safeOs === 'windows') {
      const cachedMetaPath = path.join(signedCacheDir, 'meshagent-x64.signed.meta.json');
      if (fs.existsSync(cachedMetaPath)) {
        try {
          const cachedMeta = JSON.parse(fs.readFileSync(cachedMetaPath, 'utf8'));
          const cachedExe = cachedMeta?.cachedFile ? path.join(signedCacheDir, path.basename(cachedMeta.cachedFile)) : '';
          if (
            cachedMeta?.signed === true &&
            cachedExe &&
            fs.existsSync(cachedExe) &&
            (!signingEnabled || cachedMeta?.signingEndpoint === settings.code_signing_url)
          ) {
            stage1Sha256 = crypto.createHash('sha256').update(fs.readFileSync(cachedExe)).digest('hex');
            if (signingEnabled && signMs2) {
              stage1Status = 'signed';
              stage1Authority = `Authenticode + RFC 3161 (${settings.code_signing_url})`;
            }
          }
        } catch {}
      }
    }

    stages.push({
      stepNumber: 1,
      component: 'Core Agent Service',
      description: 'Verified package integrity and update verification',
      status: stage1Status,
      sha256: stage1Sha256,
      timestampAuthority: stage1Authority,
      durationMs: Math.max(1, probeLatency || Date.now() - stage1Start)
    });

    // Stage 2 & Stage 3: Component & Outer Package Verification / Digest
    const stage2Start = Date.now();
    let companionHash = '';
    let companionStatus: SigningStageReport['status'] = resolveStatus(signAgents);
    let companionAuthority = resolveAuthority(signAgents);
    let installerHash = '';

    if (safeOs === 'windows') {
      if (signingEnabled && signAgents && endpointReady) {
        try {
          const comp = await this.getOrBuildSignedWindowsComponent('companion', {
            brandName: ctx.resolvedTrayBrand,
            iconUrl: ctx.resolvedTrayIconUrl
          });
          await this.getOrBuildSignedWindowsComponent('tray', {
            brandName: ctx.resolvedTrayBrand,
            iconUrl: ctx.resolvedTrayIconUrl
          });
          companionHash = comp.sha256;
          if (comp.signed) {
            companionStatus = 'signed';
            companionAuthority = `Authenticode + RFC 3161 (${settings.code_signing_url})`;
          }
        } catch {
          companionHash = crypto
            .createHash('sha256')
            .update(fs.readFileSync(resolveWindowsTemplatePath('vitrine-companion-template.exe')))
            .digest('hex');
        }
      } else {
        try {
          companionHash = crypto
            .createHash('sha256')
            .update(fs.readFileSync(resolveWindowsTemplatePath('vitrine-companion-template.exe')))
            .digest('hex');
        } catch {}
      }

      const spec = this.buildWindowsRuntimeSpec(ctx);
      const previewPe = buildStampedWindowsPe(spec.templateName, {
        companyName: ctx.resolvedTrayBrand || ctx.brandName,
        productName: ctx.resolvedTrayBrand || ctx.brandName,
        fileDescription: spec.fileDescription,
        originalFilename: spec.outputFilename,
        internalName: spec.outputFilename,
        configJson: spec.configJson,
        customIconBuffer: spec.customIcon
      });
      installerHash = crypto.createHash('sha256').update(previewPe).digest('hex');
    } else if (safeOs === 'linux') {
      const linuxSrc = this.generateLinuxInstaller({
        brandName: ctx.resolvedTrayBrand || ctx.brandName,
        primaryColor: ctx.primaryColor,
        meshServerUrl: ctx.meshServerUrl,
        vitrineServerUrl: ctx.vitrineServerUrl,
        meshGroupId: ctx.meshGroupId,
        enrollmentToken: ctx.enrollmentToken,
        tenantId: ctx.tenantId,
        serviceName: ctx.serviceName.toLowerCase(),
        trayThemeMode: ctx.resolvedTrayTheme,
        trayEnabled: ctx.resolvedTrayEnabled,
        trayTooltip: ctx.resolvedTrayTooltip,
        trayIconUrl: ctx.resolvedTrayIconUrl,
        traySupportUrl: ctx.resolvedTraySupportUrl,
        traySupportPhone: ctx.resolvedTraySupportPhone,
        traySupportEmail: ctx.resolvedTraySupportEmail,
        trayMenuItems: ctx.resolvedMenuItems,
        isQuickSupport: ctx.isQuickSupport,
        sessionCode: ctx.sessionCode,
        lapsAutoCreate: ctx.lapsAutoCreate,
        lapsAccountName: ctx.lapsAccountName,
        allowSelfSignedTls: ctx.allowSelfSignedTls,
        tlsPinnedPubKey: ctx.tlsPinnedPubKey,
        telemetryIntervalSec: ctx.telemetryIntervalSec
      });
      companionHash = crypto.createHash('sha256').update(linuxSrc, 'utf8').digest('hex');
      installerHash = companionHash;
    } else {
      const macSrc = this.generateMacInstaller({
        brandName: ctx.resolvedTrayBrand || ctx.brandName,
        primaryColor: ctx.primaryColor,
        meshServerUrl: ctx.meshServerUrl,
        vitrineServerUrl: ctx.vitrineServerUrl,
        meshGroupId: ctx.meshGroupId,
        enrollmentToken: ctx.enrollmentToken,
        tenantId: ctx.tenantId,
        serviceName: ctx.serviceName,
        trayThemeMode: ctx.resolvedTrayTheme,
        trayEnabled: ctx.resolvedTrayEnabled,
        trayTooltip: ctx.resolvedTrayTooltip,
        trayIconUrl: ctx.resolvedTrayIconUrl,
        traySupportUrl: ctx.resolvedTraySupportUrl,
        traySupportPhone: ctx.resolvedTraySupportPhone,
        traySupportEmail: ctx.resolvedTraySupportEmail,
        trayMenuItems: ctx.resolvedMenuItems,
        isQuickSupport: ctx.isQuickSupport,
        sessionCode: ctx.sessionCode,
        lapsAutoCreate: ctx.lapsAutoCreate,
        lapsAccountName: ctx.lapsAccountName,
        allowSelfSignedTls: ctx.allowSelfSignedTls,
        tlsPinnedPubKey: ctx.tlsPinnedPubKey,
        telemetryIntervalSec: ctx.telemetryIntervalSec
      });
      companionHash = crypto.createHash('sha256').update(macSrc, 'utf8').digest('hex');
      installerHash = companionHash;
    }

    stages.push({
      stepNumber: 2,
      component:
        safeOs === 'windows'
          ? 'Desktop Companion & System Tray'
          : 'Desktop Companion & Telemetry Service',
      description: 'Background monitoring service, system tray interface, and local admin security',
      status: companionStatus,
      sha256: companionHash,
      timestampAuthority: companionAuthority,
      durationMs: Math.max(1, Date.now() - stage2Start)
    });

    const stage3Start = Date.now();
    stages.push({
      stepNumber: 3,
      component:
        options.mode === 'quicksupport'
          ? 'QuickSupport Launcher'
          : options.mode === 'companion_only'
            ? 'Companion Setup Package'
            : 'Branded Installer Package',
      description: 'Signed platform installer with custom organization branding',
      status: resolveStatus(signAgents),
      sha256: installerHash,
      timestampAuthority: resolveAuthority(signAgents),
      durationMs: Math.max(1, Date.now() - stage3Start)
    });

    const hasSignedOrVerified = stages.some((s) => s.status === 'signed' || s.status === 'verified');
    return {
      allSigned:
        hasSignedOrVerified &&
        stages.every((s) => s.status === 'signed' || s.status === 'verified' || s.status === 'bypassed'),
      signed: hasSignedOrVerified,
      endpointVerified: Boolean(signingEnabled && endpointReady),
      strictVerified: strictVerify,
      stages
    };
  }

  public async generateInstaller(options: InstallerOptions): Promise<{
    filename: string;
    contentType: string;
    content: string | Buffer;
    signingPipeline?: {
      allSigned: boolean;
      signed?: boolean;
      endpointVerified?: boolean;
      strictVerified: boolean;
      stages: SigningStageReport[];
    };
  }> {
    const ctx = this.resolveInstallerContext(options);
    const settings = ctx.settings;
    const signingPipeline = await this.runSigningPipeline(options);

    if (options.os === 'windows') {
      const spec = this.buildWindowsRuntimeSpec(ctx);
      let finalPe: Buffer = buildStampedWindowsPe(spec.templateName, {
        companyName: ctx.resolvedTrayBrand || ctx.brandName,
        productName: ctx.resolvedTrayBrand || ctx.brandName,
        fileDescription: spec.fileDescription,
        originalFilename: spec.outputFilename,
        internalName: spec.outputFilename,
        configJson: spec.configJson,
        customIconBuffer: spec.customIcon
      });

      if (settings.code_signing_enabled && (settings.code_signing_sign_agents ?? 1) && settings.code_signing_url) {
        const stagingDir = path.join(DATA_DIR_PATH, 'signing-staging');
        if (!fs.existsSync(stagingDir)) {
          fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
        }
        const tmpExe = path.join(stagingDir, `vitrine-inst-${crypto.randomUUID()}.exe`);
        let signedPathToClean: string | undefined;
        try {
          fs.writeFileSync(tmpExe, finalPe, { mode: 0o600 });
          const signRes = await this.signer.signFile(tmpExe);
          signedPathToClean = signRes.signedFilePath;
          if (signRes.success && signRes.signedFilePath && fs.existsSync(signRes.signedFilePath)) {
            finalPe = fs.readFileSync(signRes.signedFilePath);
            const signedSha = crypto.createHash('sha256').update(finalPe).digest('hex');
            signingPipeline.signed = true;
            const stg3 = signingPipeline.stages.find((s) => s.stepNumber === 3);
            if (stg3 && stg3.status !== 'bypassed') {
              stg3.status = 'signed';
              stg3.sha256 = signedSha;
              stg3.timestampAuthority = `Authenticode + RFC 3161 (${settings.code_signing_url})`;
              if (signRes.durationMs) stg3.durationMs = signRes.durationMs;
            }
            signingPipeline.allSigned =
              signingPipeline.stages.some((s) => s.status === 'signed' || s.status === 'verified') &&
              signingPipeline.stages.every(
                (s) => s.status === 'signed' || s.status === 'verified' || s.status === 'bypassed'
              );
          } else if (ctx.strictVerify) {
            throw new Error(
              `Strict code signing is enforced, and signing server failed: ${signRes.error || 'Unknown error'}`
            );
          }
        } finally {
          try {
            if (fs.existsSync(tmpExe)) fs.unlinkSync(tmpExe);
          } catch {}
          try {
            if (signedPathToClean && fs.existsSync(signedPathToClean)) fs.unlinkSync(signedPathToClean);
          } catch {}
        }
      }

      return {
        filename: spec.outputFilename,
        contentType: 'application/vnd.microsoft.portable-executable',
        content: finalPe,
        signingPipeline
      };
    } else if (options.os === 'linux') {
      const linuxFormat = options.linuxFormat || 'sh';
      const linuxVariant = options.linuxVariant || 'desktop';
      const pkgArch: 'amd64' | 'arm64' = options.arch === 'arm64' ? 'arm64' : 'amd64';

      if (!ctx.isQuickSupport && !ctx.isCompanionOnly && (linuxFormat === 'deb' || linuxFormat === 'rpm')) {
        const pkgBuf = await this.buildLinuxPackageInstaller(linuxFormat, pkgArch, linuxVariant, ctx);
        return {
          filename: `install-${ctx.serviceName.toLowerCase()}-${pkgArch}.${linuxFormat}`,
          contentType:
            linuxFormat === 'deb' ? 'application/vnd.debian.binary-package' : 'application/x-rpm',
          content: pkgBuf,
          signingPipeline
        };
      }

      const script = this.generateLinuxInstaller({
        brandName: ctx.resolvedTrayBrand || ctx.brandName,
        primaryColor: ctx.primaryColor,
        meshServerUrl: ctx.meshServerUrl,
        vitrineServerUrl: ctx.vitrineServerUrl,
        meshGroupId: ctx.meshGroupId,
        enrollmentToken: ctx.enrollmentToken,
        tenantId: ctx.tenantId,
        tenantName: ctx.tenantName,
        serviceName: ctx.serviceName.toLowerCase(),
        trayThemeMode: ctx.resolvedTrayTheme,
        trayEnabled: ctx.resolvedTrayEnabled,
        trayTooltip: ctx.resolvedTrayTooltip,
        trayIconUrl: ctx.resolvedTrayIconUrl,
        traySupportUrl: ctx.resolvedTraySupportUrl,
        traySupportPhone: ctx.resolvedTraySupportPhone,
        traySupportEmail: ctx.resolvedTraySupportEmail,
        trayMenuItems: ctx.resolvedMenuItems,
        isQuickSupport: ctx.isQuickSupport,
        headless: !ctx.isQuickSupport && linuxVariant === 'headless',
        sessionCode: ctx.sessionCode,
        lapsAutoCreate: ctx.lapsAutoCreate,
        lapsAccountName: ctx.lapsAccountName,
        allowSelfSignedTls: ctx.allowSelfSignedTls,
        tlsPinnedPubKey: ctx.tlsPinnedPubKey,
        telemetryIntervalSec: ctx.telemetryIntervalSec
      });

      return {
        filename: ctx.isQuickSupport
          ? `quicksupport-${ctx.serviceName.toLowerCase()}.sh`
          : linuxVariant === 'headless'
            ? `install-${ctx.serviceName.toLowerCase()}-headless.sh`
            : `install-${ctx.serviceName.toLowerCase()}.sh`,
        contentType: 'text/x-shellscript; charset=utf-8',
        content: script,
        signingPipeline
      };
    } else {
      const script = this.generateMacInstaller({
        brandName: ctx.resolvedTrayBrand || ctx.brandName,
        primaryColor: ctx.primaryColor,
        meshServerUrl: ctx.meshServerUrl,
        vitrineServerUrl: ctx.vitrineServerUrl,
        meshGroupId: ctx.meshGroupId,
        enrollmentToken: ctx.enrollmentToken,
        tenantId: ctx.tenantId,
        serviceName: ctx.serviceName,
        trayThemeMode: ctx.resolvedTrayTheme,
        trayEnabled: ctx.resolvedTrayEnabled,
        trayTooltip: ctx.resolvedTrayTooltip,
        trayIconUrl: ctx.resolvedTrayIconUrl,
        traySupportUrl: ctx.resolvedTraySupportUrl,
        traySupportPhone: ctx.resolvedTraySupportPhone,
        traySupportEmail: ctx.resolvedTraySupportEmail,
        trayMenuItems: ctx.resolvedMenuItems,
        isQuickSupport: ctx.isQuickSupport,
        sessionCode: ctx.sessionCode,
        lapsAutoCreate: ctx.lapsAutoCreate,
        lapsAccountName: ctx.lapsAccountName,
        allowSelfSignedTls: ctx.allowSelfSignedTls,
        tlsPinnedPubKey: ctx.tlsPinnedPubKey,
        telemetryIntervalSec: ctx.telemetryIntervalSec
      });

      if (!ctx.isQuickSupport && !ctx.isCompanionOnly && options.macFormat === 'pkg') {
        const slug = ctx.serviceName.toLowerCase();
        const installDirRel = `Library/Application Support/${slug}`;
        const pkgFiles: MacosPackageFile[] = [
          {
            relativePath: `${installDirRel}/install-${slug}-mac.sh`,
            content: Buffer.from(script, 'utf8'),
            mode: 0o755
          }
        ];
        const artifacts = await resolveCompiledMacosArtifacts().catch(() => ({
          agentBuffer: null,
          helperBuffer: null
        }));
        if (artifacts.agentBuffer) {
          pkgFiles.push({
            relativePath: `${installDirRel}/vitrine-agent`,
            content: artifacts.agentBuffer,
            mode: 0o755
          });
        }
        if (artifacts.helperBuffer) {
          pkgFiles.push({
            relativePath: `${installDirRel}/VitrineHelper`,
            content: artifacts.helperBuffer,
            mode: 0o755
          });
        }

        const postinstall = [
          '#!/usr/bin/env bash',
          'set -e',
          `INSTALL_DIR="/${installDirRel}"`,
          'mkdir -p /var/log',
          `if [ -x "$INSTALL_DIR/install-${slug}-mac.sh" ]; then`,
          `  bash "$INSTALL_DIR/install-${slug}-mac.sh" >"/var/log/${slug}-pkg-install.log" 2>&1`,
          `  rm -f "$INSTALL_DIR/install-${slug}-mac.sh"`,
          'fi',
          'chmod 755 "$INSTALL_DIR"',
          'mkdir -p "$INSTALL_DIR/tray/inbox" "$INSTALL_DIR/tray/outbox"',
          'chown root:wheel "$INSTALL_DIR/tray" "$INSTALL_DIR/tray/inbox" 2>/dev/null || true',
          'chmod 755 "$INSTALL_DIR/tray" "$INSTALL_DIR/tray/inbox"',
          'if [ -f "$INSTALL_DIR/agent-identity.json" ]; then chmod 600 "$INSTALL_DIR/agent-identity.json"; fi',
          'CONSOLE_USER="$(stat -f%Su /dev/console 2>/dev/null || true)"',
          'if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ]; then',
          '  chown "$CONSOLE_USER" "$INSTALL_DIR/tray/outbox" 2>/dev/null || true',
          '  chmod 700 "$INSTALL_DIR/tray/outbox"',
          'else',
          '  chown root:wheel "$INSTALL_DIR/tray/outbox" 2>/dev/null || true',
          '  chmod 700 "$INSTALL_DIR/tray/outbox"',
          'fi',
          'if [ -x "$INSTALL_DIR/VitrineHelper" ]; then',
          '  mkdir -p /Library/LaunchAgents',
          `  PLIST="/Library/LaunchAgents/com.${slug}.helper.plist"`,
          '  cat > "$PLIST" <<EOF',
          '<?xml version="1.0" encoding="UTF-8"?>',
          '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
          '<plist version="1.0"><dict>',
          `  <key>Label</key><string>com.${slug}.helper</string>`,
          '  <key>ProgramArguments</key><array>',
          '    <string>/Library/Application Support/' + slug + '/VitrineHelper</string>',
          '    <string>--base-dir</string>',
          '    <string>/Library/Application Support/' + slug + '</string>',
          '  </array>',
          '  <key>RunAtLoad</key><true/>',
          '  <key>KeepAlive</key><true/>',
          '</dict></plist>',
          'EOF',
          '  chmod 644 "$PLIST"',
          '  chown root:wheel "$PLIST" 2>/dev/null || true',
          '  if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ]; then',
          '    USER_UID="$(id -u "$CONSOLE_USER" 2>/dev/null || true)"',
          '    if [ -n "$USER_UID" ]; then',
          `      launchctl bootout "gui/$USER_UID/com.${slug}.helper" 2>/dev/null || true`,
          '      launchctl bootstrap "gui/$USER_UID" "$PLIST" 2>/dev/null || true',
          `      launchctl kickstart -k "gui/$USER_UID/com.${slug}.helper" 2>/dev/null || true`,
          '    fi',
          '  fi',
          'fi',
          'exit 0',
          ''
        ].join('\n');

        const pkgBuf = await buildMacosPkgAsync({
          identifier: `com.${slug}.agent`,
          version: APP_VERSION,
          installLocation: '/',
          directories: [
            { relativePath: 'Library', mode: 0o755 },
            { relativePath: 'Library/Application Support', mode: 0o755 },
            { relativePath: installDirRel, mode: 0o755 }
          ],
          files: pkgFiles,
          postinstallScript: postinstall
        });

        return {
          filename: `install-${slug}-universal.pkg`,
          contentType: 'application/octet-stream',
          content: pkgBuf,
          signingPipeline
        };
      }

      return {
        filename: ctx.isQuickSupport
          ? `quicksupport-${ctx.serviceName.toLowerCase()}-mac.sh`
          : `install-${ctx.serviceName.toLowerCase()}-mac.sh`,
        contentType: 'text/x-shellscript; charset=utf-8',
        content: script,
        signingPipeline
      };
    }
  }

  public async generateCompanionOnlyBootstrap(options: {
    os: 'windows' | 'linux' | 'macos';
    deviceId: string;
    tenantId: string;
    enrollmentToken: string;
    vitrineServerUrl: string;
    allowSelfSignedTls?: boolean;
  }): Promise<string> {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    let eff: ReturnType<typeof resolveEffectiveDevicePolicy> | null = null;
    try {
      eff = resolveEffectiveDevicePolicy(options.deviceId);
    } catch {
      eff = null;
    }

    const brandName = sanitizeSingleLine(eff?.trayBrandName || settings.brand_name, 'Vitrine RMM', 64);
    const customSvc = settings.installer_service_name || brandName.replace(/[^a-zA-Z0-9]/g, '') + 'Agent';
    const serviceName = sanitizeIdentifier(customSvc, 'VitrineAgent', 40).replace(/\./g, '');
    const vitrineServerUrl = sanitizeServerUrl(options.vitrineServerUrl, 'http://127.0.0.1:8080');
    const enrollmentToken = sanitizeIdentifier(options.enrollmentToken, '', 96);
    const tenantId = sanitizeIdentifier(options.tenantId, 'default', 64);
    const allowSelfSignedTls = Boolean(options.allowSelfSignedTls);

    if (options.os === 'windows') {
      const setupUrl = `${vitrineServerUrl}/api/agent/download?token=${encodeURIComponent(enrollmentToken)}&os=windows&mode=companion&deviceId=${encodeURIComponent(options.deviceId)}`;
      const strictVerify = Boolean(settings.code_signing_enabled && (settings.code_signing_strict_verify ?? 1));
      return [
        '$ErrorActionPreference = "Stop"',
        '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13',
        ...(allowSelfSignedTls ? ['[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }'] : []),
        `$exeUrl = ${quotePowerShellLiteral(setupUrl)}`,
        `$tmpExe = Join-Path $env:TEMP ('CompanionSetup-' + [guid]::NewGuid().ToString('N') + '.exe')`,
        'try {',
        '    Invoke-WebRequest -Uri $exeUrl -OutFile $tmpExe -UseBasicParsing -TimeoutSec 45',
        ...(strictVerify
          ? [
              '$sig = Get-AuthenticodeSignature -FilePath $tmpExe -ErrorAction SilentlyContinue',
              'if ($null -eq $sig -or $sig.Status -ne "Valid") { throw "Strict Authenticode check failed for CompanionSetup executable ($($sig.Status))" }'
            ]
          : []),
        '    $proc = Start-Process -FilePath $tmpExe -ArgumentList @("/S") -Wait -PassThru -WindowStyle Hidden',
        '    if ($proc.ExitCode -ne 0) { throw "CompanionSetup exited with code $($proc.ExitCode)" }',
        '    Write-Output "COMPANION_DEPLOY_OK"',
        '} finally {',
        '    if (Test-Path -LiteralPath $tmpExe) { Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue }',
        '}'
      ].join('\r\n');
    }

    const tlsPinnedPubKey = resolveActiveTlsPinFromSettings(settings).pinnedPubKey;
    const telemetryIntervalSec = Math.max(10, Math.min(3600, Math.round(Number(eff?.telemetryIntervalSec ?? 30))));
    const full =
      options.os === 'linux'
        ? this.generateLinuxInstaller({
            brandName,
            primaryColor: sanitizeHexColor(settings.primary_color),
            meshServerUrl: vitrineServerUrl,
            vitrineServerUrl,
            meshGroupId: '',
            enrollmentToken,
            tenantId,
            serviceName: serviceName.toLowerCase(),
            trayThemeMode: eff?.trayThemeMode || 'system',
            trayEnabled: eff?.trayEnabled !== false,
            trayTooltip: eff?.trayTooltip || '',
            trayIconUrl: eff?.trayIconUrl || settings.brand_logo_url || '',
            traySupportUrl: eff?.traySupportUrl || '',
            traySupportPhone: eff?.traySupportPhone || '',
            traySupportEmail: eff?.traySupportEmail || '',
            trayMenuItems: eff?.trayMenuItems || getDefaultTrayMenuItems(),
            isQuickSupport: false,
            lapsAutoCreate: 0,
            lapsAccountName: 'LocalAdmin',
            allowSelfSignedTls,
            tlsPinnedPubKey,
            skipMeshAgentDownload: true,
            targetDeviceId: options.deviceId,
            telemetryIntervalSec
          })
        : this.generateMacInstaller({
            brandName: eff?.trayBrandName || brandName,
            primaryColor: sanitizeHexColor(settings.primary_color),
            meshServerUrl: vitrineServerUrl,
            vitrineServerUrl,
            meshGroupId: '',
            enrollmentToken,
            tenantId,
            serviceName,
            trayThemeMode: eff?.trayThemeMode || 'system',
            trayEnabled: eff?.trayEnabled !== false,
            trayTooltip: eff?.trayTooltip || '',
            trayIconUrl: eff?.trayIconUrl || settings.brand_logo_url || '',
            traySupportUrl: eff?.traySupportUrl || '',
            traySupportPhone: eff?.traySupportPhone || '',
            traySupportEmail: eff?.traySupportEmail || '',
            trayMenuItems: eff?.trayMenuItems || getDefaultTrayMenuItems(),
            isQuickSupport: false,
            lapsAutoCreate: 0,
            lapsAccountName: 'LocalAdmin',
            allowSelfSignedTls,
            tlsPinnedPubKey,
            skipMeshAgentDownload: true,
            targetDeviceId: options.deviceId,
            telemetryIntervalSec
          });
    return `${full}\necho "COMPANION_DEPLOY_OK"`;
  }

  private async buildLinuxPackageInstaller(
    format: 'deb' | 'rpm',
    arch: 'amd64' | 'arm64',
    variant: 'desktop' | 'headless',
    ctx: ReturnType<InstallerGeneratorService['resolveInstallerContext']>
  ): Promise<Buffer> {
    const cleanBrand = sanitizeSingleLine(ctx.resolvedTrayBrand || ctx.brandName, 'Vitrine RMM', 64);
    const slug = sanitizeIdentifier(ctx.serviceName, 'vitrineagent', 36).toLowerCase().replace(/[^a-z0-9-]/g, '') || 'vitrineagent';
    const pkgName = `${slug}-agent`;
    const installDir = `/opt/${slug}`;
    const trayDir = `/var/lib/${slug}/tray`;
    const sleepSec = Math.max(10, Math.min(3600, Math.round(Number(ctx.telemetryIntervalSec || 25))));
    const isHeadless = variant === 'headless';

    const companionConfigJson = JSON.stringify({
      BrandName: cleanBrand,
      ServiceName: slug,
      serviceSlug: slug,
      VitrineServerUrl: ctx.vitrineServerUrl,
      TelemetryIntervalSec: sleepSec,
      AllowSelfSignedTls: Boolean(ctx.allowSelfSignedTls),
      strictAuthenticodeVerify: Boolean(ctx.strictVerify),
      IconUrl: ctx.resolvedTrayIconUrl || '',
      ThemeMode: ctx.resolvedTrayTheme || 'system',
      TrayEnabled: !isHeadless && ctx.resolvedTrayEnabled !== false,
      Tooltip: ctx.resolvedTrayTooltip || `${cleanBrand} Support`,
      SupportUrl: ctx.resolvedTraySupportUrl || '',
      SupportPhone: ctx.resolvedTraySupportPhone || '',
      SupportEmail: ctx.resolvedTraySupportEmail || '',
      MenuItems: ctx.resolvedMenuItems || getDefaultTrayMenuItems(),
      isQuickSupport: false,
      headless: isHeadless
    });

    const bootstrapJson = JSON.stringify({
      brandName: cleanBrand,
      tenantName: ctx.tenantName || '',
      tenantId: ctx.tenantId,
      siteId: ctx.siteId || '',
      deviceRole: ctx.deviceRole || '',
      vitrineServerUrl: ctx.vitrineServerUrl,
      meshServerUrl: ctx.meshServerUrl,
      meshGroupId: ctx.meshGroupId.replace(/^mesh\/\//, ''),
      enrollmentToken: ctx.enrollmentToken,
      serviceName: slug,
      themeMode: ctx.resolvedTrayTheme || 'system',
      allowSelfSignedTls: Boolean(ctx.allowSelfSignedTls),
      lapsAutoCreate: ctx.lapsAutoCreate === 1,
      lapsAccountName: sanitizeIdentifier(ctx.lapsAccountName, 'LocalAdmin', 20),
      trayEnabled: !isHeadless && ctx.resolvedTrayEnabled !== false,
      headless: isHeadless
    });

    const compiledBin = resolveCompiledPosixBinary(isHeadless ? 'linux-headless' : 'linux-desktop', arch);
    const fallbackPy = buildLinuxCompanionPy(sleepSec);
    const hasCompiledBin = Boolean(compiledBin && compiledBin.length > 1024);
    const execStartLine = hasCompiledBin
      ? `${installDir}/vitrine-agent${isHeadless ? ' --headless' : ''}`
      : `/usr/bin/env python3 ${installDir}/vitrine-companion.py`;

    const systemdUnit = [
      '[Unit]',
      `Description=${cleanBrand} Endpoint Telemetry & Task Agent`,
      'After=network-online.target',
      'Wants=network-online.target',
      '',
      '[Service]',
      'Type=simple',
      `ExecStart=${execStartLine}`,
      'Restart=always',
      'RestartSec=10',
      'KillMode=process',
      '',
      '[Install]',
      'WantedBy=multi-user.target',
      ''
    ].join('\n');

    const brandPng = resolveBrandingPngBuffer(ctx.resolvedTrayIconUrl, 128) || buildDefaultBrandPng(128);
    const xmlEsc = (s: string) =>
      s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

    const metainfoXml = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<component type="desktop-application">',
      `  <id>com.vitrine.${slug}</id>`,
      `  <name>${xmlEsc(cleanBrand)} Endpoint Agent</name>`,
      `  <summary>${xmlEsc(ctx.welcomeText || 'Managed IT Endpoint Monitoring & Remote Support Agent')}</summary>`,
      '  <metadata_license>FSFAP</metadata_license>',
      '  <project_license>LicenseRef-proprietary</project_license>',
      '  <description>',
      `    <p>${xmlEsc(cleanBrand)} Endpoint Agent provides secure telemetry, automated patch compliance, and remote IT assistance${ctx.tenantName ? ` for ${xmlEsc(ctx.tenantName)}` : ''}.</p>`,
      '  </description>',
      `  <launchable type="desktop-id">${slug}-agent.desktop</launchable>`,
      `  <icon type="stock">${slug}</icon>`,
      '</component>',
      ''
    ].join('\n');

    const appDesktop = [
      '[Desktop Entry]',
      'Type=Application',
      `Name=${cleanBrand} Endpoint Agent`,
      `Comment=${ctx.welcomeText || 'Managed Endpoint Support'}`,
      `Icon=${slug}`,
      'NoDisplay=true',
      'Categories=System;',
      ''
    ].join('\n');

    const files = [
      { path: `${installDir}/companion-config.json`, content: Buffer.from(companionConfigJson, 'utf8'), mode: 0o644 },
      { path: `${installDir}/install-bootstrap.json`, content: Buffer.from(bootstrapJson, 'utf8'), mode: 0o600 },
      { path: `${installDir}/vitrine-companion.py`, content: Buffer.from(fallbackPy, 'utf8'), mode: 0o700 },
      { path: `/etc/systemd/system/${slug}-companion.service`, content: Buffer.from(systemdUnit, 'utf8'), mode: 0o644 },
      { path: `/usr/share/icons/hicolor/128x128/apps/${slug}.png`, content: brandPng, mode: 0o644 },
      { path: `/usr/share/applications/${slug}-agent.desktop`, content: Buffer.from(appDesktop, 'utf8'), mode: 0o644 },
      { path: `/usr/share/metainfo/com.vitrine.${slug}.metainfo.xml`, content: Buffer.from(metainfoXml, 'utf8'), mode: 0o644 }
    ];

    if (hasCompiledBin && compiledBin) {
      files.push({ path: `${installDir}/vitrine-agent`, content: compiledBin, mode: 0o755 });
    }
    if (!isHeadless) {
      files.push(
        { path: `${installDir}/brand-icon.png`, content: brandPng, mode: 0o644 },
        { path: `${installDir}/vitrine-install-confirm.py`, content: Buffer.from(buildLinuxInstallConfirmPy(), 'utf8'), mode: 0o755 },
        { path: `${installDir}/vitrine-tray.py`, content: Buffer.from(buildLinuxTrayPy(), 'utf8'), mode: 0o755 }
      );
    }

    const postinst = [
      '#!/bin/sh',
      'set -e',
      `SLUG=${quoteBashLiteral(slug)}`,
      `INSTALL_DIR=${quoteBashLiteral(installDir)}`,
      `TRAY_DIR=${quoteBashLiteral(trayDir)}`,
      `BRAND_NAME=${quoteBashLiteral(cleanBrand)}`,
      `TENANT_NAME=${quoteBashLiteral(ctx.tenantName || '')}`,
      `TENANT_ID=${quoteBashLiteral(ctx.tenantId)}`,
      `VITRINE_URL=${quoteBashLiteral(ctx.vitrineServerUrl)}`,
      `MESH_URL=${quoteBashLiteral(ctx.meshServerUrl)}`,
      `MESH_GROUP=${quoteBashLiteral(ctx.meshGroupId.replace(/^mesh\/\//, ''))}`,
      `TOKEN=${quoteBashLiteral(ctx.enrollmentToken)}`,
      `THEME_MODE=${quoteBashLiteral(ctx.resolvedTrayTheme || 'system')}`,
      `LAPS_CREATE=${quoteBashLiteral(String(ctx.lapsAutoCreate))}`,
      `LAPS_USER=${quoteBashLiteral(sanitizeIdentifier(ctx.lapsAccountName, 'LocalAdmin', 20))}`,
      `TRAY_ENABLED=${quoteBashLiteral(!isHeadless && ctx.resolvedTrayEnabled !== false ? '1' : '0')}`,
      `HEADLESS=${quoteBashLiteral(isHeadless ? '1' : '0')}`,
      `INSECURE_FLAG=${quoteBashLiteral(ctx.allowSelfSignedTls ? '--insecure' : '')}`,
      `TLS_PINNED_PUBKEY=${quoteBashLiteral(ctx.tlsPinnedPubKey || '')}`,
      `TARGET_DEV_ID=${quoteBashLiteral(ctx.targetDeviceId || '')}`,
      `AGENT_VARIANT=${quoteBashLiteral(isHeadless ? 'posix-headless' : 'posix-desktop')}`,
      '',
      'json_esc_sh() {',
      '  printf "%s" "$1" | tr "\\r\\n\\t" "   " | sed \'s/\\\\/\\\\\\\\/g; s/"/\\\\"/g\'',
      '}',
      'json_str_field() {',
      '  printf "%s" "$1" | sed -n "s/.*\\"$2\\"[[:space:]]*:[[:space:]]*\\"\\([^\\"]*\\)\\".*/\\1/p" | head -n 1',
      '}',
      '',
      'GUI_USER="${SUDO_USER:-}"',
      'if [ "$HEADLESS" = "0" ]; then',
      '  if [ -z "$GUI_USER" ] || [ "$GUI_USER" = "root" ]; then',
      '    GUI_USER="$(loginctl list-sessions --no-legend 2>/dev/null | awk \'$3 != "" && $3 != "root" && $3 != "gdm" && $3 != "lightdm" && $3 != "sddm" {print $3; exit}\' || true)"',
      '  fi',
      '  if [ -z "$GUI_USER" ] || [ "$GUI_USER" = "root" ]; then',
      '    for sock in /run/user/*/wayland-[0-9]* /run/user/*/bus; do',
      '      if [ -S "$sock" ]; then',
      '        CAND_UID="$(basename "$(dirname "$sock")")"',
      '        CAND_USER="$(id -nu "$CAND_UID" 2>/dev/null || true)"',
      '        if [ -n "$CAND_USER" ] && [ "$CAND_USER" != "root" ] && [ "$CAND_USER" != "gdm" ] && [ "$CAND_USER" != "lightdm" ] && [ "$CAND_USER" != "sddm" ]; then GUI_USER="$CAND_USER"; break; fi',
      '      fi',
      '    done',
      '  fi',
      '  if [ -z "$GUI_USER" ] || [ "$GUI_USER" = "root" ]; then',
      '    RAW_WHO="$(who 2>/dev/null | awk \'{print $1; exit}\' || true)"',
      '    case "$RAW_WHO" in ""|root|gdm|lightdm|sddm) ;; [0-9]*) GUI_USER="$(id -nu "$RAW_WHO" 2>/dev/null || true)" ;; *) GUI_USER="$RAW_WHO" ;; esac',
      '  fi',
      'fi',
      '',
      'mkdir -p "$INSTALL_DIR" "/var/lib/$SLUG" "$TRAY_DIR/inbox" "$TRAY_DIR/outbox"',
      'chown root:root "$TRAY_DIR" "$TRAY_DIR/inbox" 2>/dev/null || true',
      'chmod 755 "$INSTALL_DIR" "/var/lib/$SLUG" "$TRAY_DIR" "$TRAY_DIR/inbox"',
      'if [ -n "$GUI_USER" ] && [ "$GUI_USER" != "root" ] && id "$GUI_USER" >/dev/null 2>&1; then',
      '  chown "$GUI_USER" "$TRAY_DIR/outbox" 2>/dev/null || true',
      'else',
      '  chown root:root "$TRAY_DIR/outbox" 2>/dev/null || true',
      'fi',
      'chmod 700 "$TRAY_DIR/outbox"',
      'if [ "$HEADLESS" = "0" ] && [ -f "$INSTALL_DIR/brand-icon.png" ]; then',
      '  cp "$INSTALL_DIR/brand-icon.png" "$TRAY_DIR/tray-icon.png" 2>/dev/null || true',
      '  chmod 644 "$TRAY_DIR/tray-icon.png" 2>/dev/null || true',
      'fi',
      '',
      '# Optional MeshCentral agent bootstrap (non-fatal if MeshCentral is absent or offline)',
      'ARCH="$(uname -m)"',
      'MESH_TYPE=6',
      'if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then MESH_TYPE=25; fi',
      'if [ -n "$MESH_URL" ] && command -v curl >/dev/null 2>&1; then',
      '  if [ -n "$MESH_GROUP" ]; then curl ${INSECURE_FLAG} -fsSL --max-time 8 "$MESH_URL/meshsettings?id=$MESH_GROUP" -o "$INSTALL_DIR/meshagent.msh" 2>/dev/null || true; fi',
      '  if curl ${INSECURE_FLAG} -fsSL --max-time 12 "$MESH_URL/meshagents?id=$MESH_TYPE" -o "$INSTALL_DIR/meshagent" 2>/dev/null && [ -s "$INSTALL_DIR/meshagent" ]; then',
      '    chmod 755 "$INSTALL_DIR/meshagent"',
      '    mkdir -p "$INSTALL_DIR/meshcore"',
      '    if [ -s "$INSTALL_DIR/meshagent.msh" ]; then cp "$INSTALL_DIR/meshagent.msh" "$INSTALL_DIR/meshcore/meshagent.msh" && chmod 600 "$INSTALL_DIR/meshcore/meshagent.msh"; fi',
      '    (cd "$INSTALL_DIR" && "$INSTALL_DIR/meshagent" -install --installPath="$INSTALL_DIR/meshcore") >/dev/null 2>&1 || true',
      '  fi',
      'fi',
      '',
      '# Enroll with Vitrine Control Plane (skip if valid agent-identity.json already exists on upgrade)',
      'HOSTNAME_VAL="$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n)"',
      'IP_ADDR="$(hostname -I 2>/dev/null | awk \'{print $1}\' || echo 127.0.0.1)"',
      'MAC_ADDR="$(ip link show 2>/dev/null | awk \'/link\\/ether/ {print $2; exit}\' || echo "")"',
      'ENROLLED_OK="0"',
      'if [ -s "$INSTALL_DIR/agent-identity.json" ] && grep -Eq \'"(agentToken|agentAuthToken)"[[:space:]]*:[[:space:]]*"[^"]+"\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null; then',
      '  ENROLLED_OK="1"',
      'else',
      '  HW_ENROLL_JSON="{}"',
      '  if [ -x "$INSTALL_DIR/vitrine-agent" ]; then',
      '    HW_ENROLL_JSON="$("$INSTALL_DIR/vitrine-agent" --print-enroll-hw 2>/dev/null || echo \'{}\')"',
      '  elif command -v python3 >/dev/null 2>&1 && [ -f "$INSTALL_DIR/vitrine-companion.py" ]; then',
      '    HW_ENROLL_JSON="$(python3 "$INSTALL_DIR/vitrine-companion.py" --print-enroll-hw 2>/dev/null || echo \'{}\')"',
      '  fi',
      '  if command -v python3 >/dev/null 2>&1; then',
      '    ENROLL_JSON="$(python3 -c \'import json,sys; hw=json.loads(sys.argv[9]) if sys.argv[9].strip().startswith("{") else {}; d={"token":sys.argv[1],"enrollmentToken":sys.argv[1],"tenantId":sys.argv[2],"hostname":sys.argv[3],"osType":"linux","ipAddress":sys.argv[4] or "127.0.0.1","macAddress":sys.argv[5] or "","deviceId":sys.argv[6] or None,"trayThemeMode":sys.argv[7] or "system","agentVariant":sys.argv[8]}; d.update(hw); print(json.dumps(d))\' "$TOKEN" "$TENANT_ID" "$HOSTNAME_VAL" "$IP_ADDR" "$MAC_ADDR" "$TARGET_DEV_ID" "$THEME_MODE" "$AGENT_VARIANT" "$HW_ENROLL_JSON")"',
      '    if [ -n "$TLS_PINNED_PUBKEY" ]; then',
      '      if [ -n "$INSECURE_FLAG" ]; then ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | curl --insecure --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL --max-time 20 -X POST -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; else ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | curl --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL --max-time 20 -X POST -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; fi',
      '    else',
      '      ENROLL_RESP="$(python3 -c \'import ssl,sys,urllib.request; ctx=ssl._create_unverified_context() if sys.argv[3]=="--insecure" else ssl.create_default_context(); req=urllib.request.Request(sys.argv[1],data=sys.argv[2].encode("utf-8"),method="POST",headers={"Content-Type":"application/json"}); sys.stdout.write(urllib.request.urlopen(req,timeout=20,context=ctx).read().decode("utf-8"))\' "$VITRINE_URL/api/agent/enroll" "$ENROLL_JSON" "$INSECURE_FLAG" 2>/dev/null || true)"',
      '    fi',
      '    if [ -n "$ENROLL_RESP" ]; then',
      '      if python3 - "$ENROLL_RESP" "$VITRINE_URL" "$TENANT_ID" "$INSTALL_DIR/agent-identity.json" "$INSECURE_FLAG" "$SLUG" <<\'PYEOF\'',
      'import json, os, sys',
      'resp = json.loads(sys.argv[1])',
      'tok = resp.get("agentToken") or resp.get("agentAuthToken")',
      'if tok:',
      '    out = {"deviceId": resp.get("deviceId"), "agentToken": tok, "agentAuthToken": tok, "vitrineServerUrl": sys.argv[2], "tenantId": sys.argv[3], "insecureTls": sys.argv[5] == "--insecure", "serviceSlug": sys.argv[6]}',
      '    fd = os.open(sys.argv[4], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)',
      '    with os.fdopen(fd, "w") as f: json.dump(out, f)',
      '    sys.exit(0)',
      'sys.exit(1)',
      'PYEOF',
      '      then ENROLLED_OK="1"; fi',
      '    fi',
      '  else',
      '    E_DEV_JSON="null"',
      '    if [ -n "$TARGET_DEV_ID" ]; then E_DEV_JSON="\\"$(json_esc_sh "$TARGET_DEV_ID")\\""; fi',
      '    E_BASE=$(printf \'{"token":"%s","enrollmentToken":"%s","tenantId":"%s","hostname":"%s","osType":"linux","ipAddress":"%s","macAddress":"%s","deviceId":%s,"trayThemeMode":"%s","agentVariant":"%s"\' "$(json_esc_sh "$TOKEN")" "$(json_esc_sh "$TOKEN")" "$(json_esc_sh "$TENANT_ID")" "$(json_esc_sh "$HOSTNAME_VAL")" "$(json_esc_sh "${IP_ADDR:-127.0.0.1}")" "$(json_esc_sh "$MAC_ADDR")" "$E_DEV_JSON" "$(json_esc_sh "${THEME_MODE:-system}")" "$(json_esc_sh "$AGENT_VARIANT")")',
      '    HW_INNER="$(printf "%s" "$HW_ENROLL_JSON" | tr -d "\\r\\n" | sed -n \'s/^[[:space:]]*{\\(.*\\)}[[:space:]]*$/\\1/p\')"',
      '    if [ -n "$HW_INNER" ]; then ENROLL_JSON="${E_BASE},${HW_INNER}}"; else ENROLL_JSON="${E_BASE}}"; fi',
      '    ENROLL_RESP=""',
      '    if [ -n "$TLS_PINNED_PUBKEY" ]; then',
      '      if [ -n "$INSECURE_FLAG" ]; then ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | curl --insecure --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL --max-time 20 -X POST -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; else ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | curl --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL --max-time 20 -X POST -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; fi',
      '    elif command -v curl >/dev/null 2>&1; then',
      '      if [ -n "$INSECURE_FLAG" ]; then ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | curl --insecure -fsSL --max-time 20 -X POST -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; else ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | curl -fsSL --max-time 20 -X POST -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; fi',
      '    elif command -v wget >/dev/null 2>&1; then',
      '      if [ -n "$INSECURE_FLAG" ]; then ENROLL_RESP="$(wget --no-check-certificate -qO- --timeout=20 --header="Content-Type: application/json" --post-data="$ENROLL_JSON" "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; else ENROLL_RESP="$(wget -qO- --timeout=20 --header="Content-Type: application/json" --post-data="$ENROLL_JSON" "$VITRINE_URL/api/agent/enroll" 2>/dev/null || true)"; fi',
      '    fi',
      '    if [ -n "$ENROLL_RESP" ]; then',
      '      R_TOK="$(json_str_field "$ENROLL_RESP" "agentToken")"',
      '      [ -z "$R_TOK" ] && R_TOK="$(json_str_field "$ENROLL_RESP" "agentAuthToken")"',
      '      R_DEV="$(json_str_field "$ENROLL_RESP" "deviceId")"',
      '      if [ -n "$R_TOK" ] && [ -n "$R_DEV" ]; then',
      '        INSEC_JSON="false"; [ "$INSECURE_FLAG" = "--insecure" ] && INSEC_JSON="true"',
      '        TMP_ID="$INSTALL_DIR/agent-identity.json.tmp.$$"',
      '        (umask 077 && printf \'{"deviceId":"%s","agentToken":"%s","agentAuthToken":"%s","vitrineServerUrl":"%s","tenantId":"%s","insecureTls":%s,"serviceSlug":"%s"}\' "$(json_esc_sh "$R_DEV")" "$(json_esc_sh "$R_TOK")" "$(json_esc_sh "$R_TOK")" "$(json_esc_sh "$VITRINE_URL")" "$(json_esc_sh "$TENANT_ID")" "$INSEC_JSON" "$(json_esc_sh "$SLUG")" > "$TMP_ID")',
      '        chmod 600 "$TMP_ID" && mv -f "$TMP_ID" "$INSTALL_DIR/agent-identity.json"',
      '        ENROLLED_OK="1"',
      '      fi',
      '    fi',
      '  fi',
      'fi',
      'if [ "$LAPS_CREATE" = "1" ] && [ -s "$INSTALL_DIR/agent-identity.json" ]; then',
      '  if command -v python3 >/dev/null 2>&1; then',
      '    LAPS_DEV_ID="$(python3 -c \'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("deviceId") or "")\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
      '    LAPS_AG_TOK="$(python3 -c \'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("agentToken") or d.get("agentAuthToken") or "")\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
      '  else',
      '    ID_RAW="$(cat "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
      '    LAPS_DEV_ID="$(json_str_field "$ID_RAW" "deviceId")"',
      '    LAPS_AG_TOK="$(json_str_field "$ID_RAW" "agentToken")"',
      '    [ -z "$LAPS_AG_TOK" ] && LAPS_AG_TOK="$(json_str_field "$ID_RAW" "agentAuthToken")"',
      '  fi',
      '  if [ -n "$LAPS_DEV_ID" ] && [ -n "$LAPS_AG_TOK" ]; then',
      '    INIT_PASS="$(head -c 24 /dev/urandom | base64 | tr -dc "A-Za-z0-9" | head -c 24)!9vR"',
      '    ESCROW_JSON=$(printf \'{"deviceId":"%s","accountName":"%s","password":"%s"}\' "$(json_esc_sh "$LAPS_DEV_ID")" "$(json_esc_sh "$LAPS_USER")" "$(json_esc_sh "$INIT_PASS")")',
      '    ESCROW_CODE="000"',
      '    if [ -n "$TLS_PINNED_PUBKEY" ] && command -v curl >/dev/null 2>&1; then',
      '      CURL_CFG="$(umask 077 && mktemp /tmp/.vitrine-laps-XXXXXX)"',
      '      printf \'header = "x-vitrine-agent-token: %s"\\n\' "$LAPS_AG_TOK" > "$CURL_CFG"',
      '      if [ -n "$INSECURE_FLAG" ]; then',
      '        ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl --insecure --pinnedpubkey "$TLS_PINNED_PUBKEY" -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"',
      '      else',
      '        ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl --pinnedpubkey "$TLS_PINNED_PUBKEY" -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"',
      '      fi',
      '      rm -f "$CURL_CFG"',
      '    elif [ -z "$TLS_PINNED_PUBKEY" ] && command -v python3 >/dev/null 2>&1; then',
      '      ESCROW_CODE="$(VITRINE_LAPS_URL="$VITRINE_URL/api/agent/laps-escrow" VITRINE_LAPS_TOK="$LAPS_AG_TOK" VITRINE_LAPS_JSON="$ESCROW_JSON" VITRINE_LAPS_INSECURE="$INSECURE_FLAG" python3 - <<\'PYLAPS\' 2>/dev/null || echo 000',
      'import os,ssl,urllib.error,urllib.request',
      'ctx=ssl._create_unverified_context() if os.environ.get("VITRINE_LAPS_INSECURE")=="--insecure" else ssl.create_default_context()',
      'req=urllib.request.Request(os.environ["VITRINE_LAPS_URL"],data=os.environ["VITRINE_LAPS_JSON"].encode("utf-8"),method="POST",headers={"Content-Type":"application/json","x-vitrine-agent-token":os.environ["VITRINE_LAPS_TOK"]})',
      'try:',
      '    with urllib.request.urlopen(req,timeout=15,context=ctx) as r: print(r.status)',
      'except urllib.error.HTTPError as e:',
      '    print(e.code)',
      'except Exception:',
      '    print("000")',
      'PYLAPS',
      ')"',
      '    elif command -v curl >/dev/null 2>&1; then',
      '      CURL_CFG="$(umask 077 && mktemp /tmp/.vitrine-laps-XXXXXX)"',
      '      printf \'header = "x-vitrine-agent-token: %s"\\n\' "$LAPS_AG_TOK" > "$CURL_CFG"',
      '      if [ -n "$INSECURE_FLAG" ]; then ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl --insecure -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"; else ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"; fi',
      '      rm -f "$CURL_CFG"',
      '    elif [ -z "$TLS_PINNED_PUBKEY" ] && command -v wget >/dev/null 2>&1; then',
      '      if [ -n "$INSECURE_FLAG" ]; then W_ARG="--no-check-certificate"; else W_ARG=""; fi',
      '      WGET_CFG="$(umask 077 && mktemp /tmp/.vitrine-laps-wcfg-XXXXXX)"',
      '      WGET_BODY="$(umask 077 && mktemp /tmp/.vitrine-laps-body-XXXXXX)"',
      '      printf \'header = x-vitrine-agent-token: %s\\n\' "$LAPS_AG_TOK" > "$WGET_CFG"',
      '      printf "%s" "$ESCROW_JSON" > "$WGET_BODY"',
      '      ESCROW_CODE="$(WGETRC="$WGET_CFG" wget $W_ARG -S -q -O /dev/null --timeout=15 --header="Content-Type: application/json" --post-file="$WGET_BODY" "$VITRINE_URL/api/agent/laps-escrow" 2>&1 | awk \'/^[[:space:]]*HTTP\\// {code=$2} END {print (code ? code : "000")}\')"',
      '      rm -f "$WGET_CFG" "$WGET_BODY"',
      '    fi',
      '    case "$ESCROW_CODE" in',
      '      200|201|204)',
      '        if ! id "$LAPS_USER" >/dev/null 2>&1; then',
      '          if command -v useradd >/dev/null 2>&1; then useradd -m -s "$(command -v bash || echo /bin/sh)" "$LAPS_USER"; elif command -v adduser >/dev/null 2>&1; then adduser -D -s "$(command -v bash || echo /bin/sh)" "$LAPS_USER"; else echo "[!] No useradd/adduser found; skipping the managed local admin account." >&2; fi || true',
      '        fi',
      '        if id "$LAPS_USER" >/dev/null 2>&1; then',
      '          printf "%s:%s\\n" "$LAPS_USER" "$INIT_PASS" | chpasswd 2>/dev/null || true',
      '          if getent group sudo >/dev/null 2>&1 || grep -q "^sudo:" /etc/group 2>/dev/null; then ADMIN_GRP=sudo; elif getent group wheel >/dev/null 2>&1 || grep -q "^wheel:" /etc/group 2>/dev/null; then ADMIN_GRP=wheel; else ADMIN_GRP=""; fi',
      '          if [ -n "$ADMIN_GRP" ]; then if command -v usermod >/dev/null 2>&1; then usermod -aG "$ADMIN_GRP" "$LAPS_USER" 2>/dev/null || true; else addgroup "$LAPS_USER" "$ADMIN_GRP" 2>/dev/null || true; fi; fi',
      '          if [ -d /etc/sudoers.d ]; then',
      '            printf "%s ALL=(ALL:ALL) ALL\\n" "$LAPS_USER" > "/etc/sudoers.d/90-vitrine-laps"',
      '            chmod 0440 "/etc/sudoers.d/90-vitrine-laps"',
      '            if command -v visudo >/dev/null 2>&1 && ! visudo -cf "/etc/sudoers.d/90-vitrine-laps" >/dev/null 2>&1; then rm -f "/etc/sudoers.d/90-vitrine-laps"; fi',
      '          fi',
      '        fi',
      '        ;;',
      '      409)',
      '        echo "[*] LAPS local account \'$LAPS_USER\' left unchanged (already escrowed or disabled by policy)."',
      '        ;;',
      '      401|403)',
      '        echo "[!] WARNING: LAPS escrow failed (HTTP $ESCROW_CODE); existing agent-identity.json credentials were rejected by this server (remove stale agent-identity.json and reinstall if migrating servers). Local account \'$LAPS_USER\' was not modified." >&2',
      '        ;;',
      '      *)',
      '        echo "[!] WARNING: LAPS escrow failed (HTTP $ESCROW_CODE); local account \'$LAPS_USER\' was not modified." >&2',
      '        ;;',
      '    esac',
      '    INIT_PASS=""',
      '    ESCROW_JSON=""',
      '  fi',
      'fi',
      'rm -f "$INSTALL_DIR/install-bootstrap.json"',
      '',
      'if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then',
      '  systemctl daemon-reload >/dev/null 2>&1 || true',
      '  systemctl enable "$SLUG-companion.service" >/dev/null 2>&1 || true',
      '  systemctl restart "$SLUG-companion.service" >/dev/null 2>&1 || true',
      'fi',
      '',
      'if [ "$TRAY_ENABLED" = "1" ] && [ "$HEADLESS" = "0" ]; then',
      '  mkdir -p /etc/xdg/autostart 2>/dev/null || true',
      '  cat > "/etc/xdg/autostart/${SLUG}-tray.desktop" <<DESKEOF',
      '[Desktop Entry]',
      'Type=Application',
      'Name=${BRAND_NAME} Support Tray',
      'Exec=/usr/bin/env python3 ${INSTALL_DIR}/vitrine-tray.py',
      'Terminal=false',
      'X-GNOME-Autostart-enabled=true',
      'DESKEOF',
      '  chmod 644 "/etc/xdg/autostart/${SLUG}-tray.desktop"',
      'else',
      '  rm -f "/etc/xdg/autostart/${SLUG}-tray.desktop"',
      'fi',
      '',
      'if [ "$HEADLESS" = "0" ]; then',
      '  if command -v python3 >/dev/null 2>&1; then',
      '    python3 - "$INSTALL_DIR/install-confirm.json" "$BRAND_NAME" "$TENANT_NAME" "$HOSTNAME_VAL" "$ENROLLED_OK" "$THEME_MODE" <<\'PYCONF\'',
      'import json, os, sys',
      'with open(sys.argv[1], "w", encoding="utf-8") as f:',
      '    json.dump({"brandName": sys.argv[2], "tenantName": sys.argv[3], "hostname": sys.argv[4], "enrolled": sys.argv[5] == "1", "themeMode": sys.argv[6]}, f)',
      'os.chmod(sys.argv[1], 0o644)',
      'PYCONF',
      '  else',
      '    CONF_ENROLLED="false"; [ "$ENROLLED_OK" = "1" ] && CONF_ENROLLED="true"',
      '    printf \'{"brandName":"%s","tenantName":"%s","hostname":"%s","enrolled":%s,"themeMode":"%s"}\' "$(json_esc_sh "$BRAND_NAME")" "$(json_esc_sh "$TENANT_NAME")" "$(json_esc_sh "$HOSTNAME_VAL")" "$CONF_ENROLLED" "$(json_esc_sh "$THEME_MODE")" > "$INSTALL_DIR/install-confirm.json"',
      '    chmod 644 "$INSTALL_DIR/install-confirm.json"',
      '  fi',
      '  if [ -n "$GUI_USER" ] && [ "$GUI_USER" != "root" ] && id "$GUI_USER" >/dev/null 2>&1; then',
      '    GUI_UID="$(id -u "$GUI_USER")"',
      '    GUI_RT="/run/user/$GUI_UID"',
      '    if [ -d "$GUI_RT" ]; then',
      '      GUI_DISP=""; GUI_WL=""; GUI_BUS=""',
      '      for s in "$GUI_RT"/wayland-[0-9]*; do [ -S "$s" ] && GUI_WL="$(basename "$s")" && break; done',
      '      if [ -n "${DISPLAY:-}" ]; then GUI_DISP="$DISPLAY"; elif [ -S /tmp/.X11-unix/X0 ]; then GUI_DISP=":0"; elif [ -S /tmp/.X11-unix/X1 ]; then GUI_DISP=":1"; fi',
      '      [ -S "$GUI_RT/bus" ] && GUI_BUS="unix:path=$GUI_RT/bus"',
      '      if [ -n "$GUI_DISP" ] || [ -n "$GUI_WL" ]; then',
      '        if [ "$TRAY_ENABLED" = "1" ]; then pkill -f "${INSTALL_DIR}/vitrine-tray.py" >/dev/null 2>&1 || true; fi',
      '        if command -v python3 >/dev/null 2>&1; then',
      '          RUN_CONFIRM=""',
      '          [ -f "$INSTALL_DIR/vitrine-install-confirm.py" ] && RUN_CONFIRM="1"',
      '          su -s /bin/sh "$GUI_USER" -c \'',
      '            export XDG_RUNTIME_DIR="$1"',
      '            [ -n "$2" ] && export DISPLAY="$2"',
      '            [ -n "$3" ] && export WAYLAND_DISPLAY="$3"',
      '            [ -n "$4" ] && export DBUS_SESSION_BUS_ADDRESS="$4"',
      '            [ -n "$5" ] && nohup python3 "$6/vitrine-install-confirm.py" >/dev/null 2>&1 &',
      '            [ "$7" = "1" ] && [ -f "$6/vitrine-tray.py" ] && nohup python3 "$6/vitrine-tray.py" >/dev/null 2>&1 &',
      '          \' sh "$GUI_RT" "$GUI_DISP" "$GUI_WL" "$GUI_BUS" "$RUN_CONFIRM" "$INSTALL_DIR" "$TRAY_ENABLED" >/dev/null 2>&1 || true',
      '        fi',
      '      fi',
      '    fi',
      '  fi',
      'fi',
      'exit 0',
      ''
    ].join('\n');

    const prerm = [
      '#!/bin/sh',
      `SLUG=${quoteBashLiteral(slug)}`,
      `INSTALL_DIR=${quoteBashLiteral(installDir)}`,
      'if [ "${1:-}" = "remove" ] || [ "${1:-}" = "0" ]; then',
      '  pkill -f "$INSTALL_DIR/vitrine-tray.py" >/dev/null 2>&1 || true',
      '  if command -v systemctl >/dev/null 2>&1; then',
      '    systemctl disable --now "$SLUG-companion.service" >/dev/null 2>&1 || true',
      '  fi',
      '  rm -f "/etc/xdg/autostart/${SLUG}-tray.desktop"',
      'fi',
      'exit 0',
      ''
    ].join('\n');

    const postrm = [
      '#!/bin/sh',
      `SLUG=${quoteBashLiteral(slug)}`,
      `INSTALL_DIR=${quoteBashLiteral(installDir)}`,
      'if [ "${1:-}" = "purge" ] || [ "${1:-}" = "remove" ] || [ "${1:-}" = "0" ]; then',
      '  rm -rf "/var/lib/$SLUG" "$INSTALL_DIR" "/etc/systemd/system/${SLUG}-companion.service"',
      '  command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload >/dev/null 2>&1 || true',
      'fi',
      'exit 0',
      ''
    ].join('\n');

    const directories = [
      { path: installDir, mode: 0o755 },
      { path: '/etc/systemd/system', mode: 0o755 },
      { path: '/usr/share/icons/hicolor/128x128/apps', mode: 0o755 },
      { path: '/usr/share/applications', mode: 0o755 },
      { path: '/usr/share/metainfo', mode: 0o755 }
    ];

    const pkgSpec = {
      format,
      arch,
      packageName: pkgName,
      version: APP_VERSION,
      release: '1',
      summary: `${cleanBrand} Endpoint Management & Support Agent`,
      description: `Managed endpoint telemetry, automation, and remote support agent for ${cleanBrand}${ctx.tenantName ? ` (${ctx.tenantName})` : ''}.`,
      maintainer: `${cleanBrand} IT <support@vitrine.local>`,
      url: ctx.vitrineServerUrl,
      directories,
      files,
      postinst,
      prerm,
      postrm
    };

    return format === 'deb' ? buildLinuxDebPackageAsync(pkgSpec) : buildLinuxRpmPackageAsync(pkgSpec);
  }

  private generateLinuxInstaller(vars: {
    brandName: string;
    primaryColor: string;
    meshServerUrl: string;
    vitrineServerUrl: string;
    meshGroupId: string;
    enrollmentToken: string;
    tenantId: string;
    tenantName?: string;
    serviceName: string;
    trayThemeMode: 'system' | 'dark' | 'light';
    trayEnabled?: boolean;
    trayTooltip?: string;
    trayIconUrl?: string;
    traySupportUrl?: string;
    traySupportPhone?: string;
    traySupportEmail?: string;
    trayMenuItems?: TrayMenuItem[];
    isQuickSupport: boolean;
    headless?: boolean;
    sessionCode?: string;
    lapsAutoCreate: number;
    lapsAccountName: string;
    allowSelfSignedTls?: boolean;
    tlsPinnedPubKey?: string;
    skipMeshAgentDownload?: boolean;
    targetDeviceId?: string;
    telemetryIntervalSec?: number;
  }): string {
    const cleanBrand = sanitizeSingleLine(vars.brandName, 'Vitrine RMM', 64);
    const safeServiceName = sanitizeIdentifier(vars.serviceName, 'vitrineagent', 40).toLowerCase();
    const safeCommentBrand = cleanBrand.replace(/#/g, '');
    const safeUnitBrand = cleanBrand.replace(/["\\]/g, '').trim() || 'Vitrine RMM';
    const curlTlsFlag = vars.allowSelfSignedTls ? '--insecure ' : '';
    const sleepSec = Math.max(10, Math.min(3600, Math.round(Number(vars.telemetryIntervalSec || 25))));
    const isHeadless = !vars.isQuickSupport && Boolean(vars.headless);
    const companionConfigJson = JSON.stringify({
      BrandName: cleanBrand,
      ServiceName: safeServiceName,
      serviceSlug: safeServiceName,
      VitrineServerUrl: vars.vitrineServerUrl,
      TelemetryIntervalSec: sleepSec,
      AllowSelfSignedTls: Boolean(vars.allowSelfSignedTls),
      IconUrl: vars.trayIconUrl || '',
      ThemeMode: vars.trayThemeMode || 'system',
      TrayEnabled: !isHeadless && vars.trayEnabled !== false,
      Tooltip: vars.trayTooltip || `${cleanBrand} Support`,
      SupportUrl: vars.traySupportUrl || '',
      SupportPhone: vars.traySupportPhone || '',
      SupportEmail: vars.traySupportEmail || '',
      MenuItems: vars.trayMenuItems || getDefaultTrayMenuItems(),
      isQuickSupport: Boolean(vars.isQuickSupport),
      headless: isHeadless,
      SessionCode: vars.sessionCode || ''
    });
    const companionPy = buildLinuxCompanionPy(sleepSec);
    const trayPy = buildLinuxTrayPy();
    const confirmPy = buildLinuxInstallConfirmPy();
    const binComponent = isHeadless ? 'posix-headless' : 'posix-desktop';
    const agentVariantLabel = vars.isQuickSupport ? 'posix-quicksupport' : isHeadless ? 'posix-headless' : 'posix-desktop';

    const lines = [
      '#!/usr/bin/env bash',
      '# ==============================================================================',
      `# ${safeCommentBrand} - Linux Cross-Distro ${isHeadless ? 'Headless Server Agent' : 'Agent, Companion & Desktop Tray'}`,
      `# Distros: Debian / Ubuntu / RHEL / Fedora / Rocky / Alma / Arch`,
      `# Mode: ${vars.isQuickSupport ? 'QuickSupport On-Demand (User Space)' : isHeadless ? 'Permanent Systemd Headless Server Service' : 'Permanent Systemd Service + Desktop Tray'}`,
      '# ==============================================================================',
      'set -euo pipefail',
      '',
      ...(vars.isQuickSupport
        ? ['# QuickSupport runs in standard user session; supports pkexec/sudo remote elevation']
        : [
            'if [ "${EUID:-$(id -u)}" -ne 0 ]; then',
            '  echo "[-] Please run as root (sudo ./install.sh)" >&2',
            '  exit 1',
            'fi'
          ]),
      '',
      `BRAND_NAME=${quoteBashLiteral(cleanBrand)}`,
      `SAFE_UNIT_BRAND=${quoteBashLiteral(safeUnitBrand)}`,
      `SERVICE_NAME=${quoteBashLiteral(safeServiceName)}`,
      `MESH_SERVER_URL=${quoteBashLiteral(vars.meshServerUrl)}`,
      `VITRINE_SERVER_URL=${quoteBashLiteral(vars.vitrineServerUrl)}`,
      `MESH_GROUP_ID=${quoteBashLiteral(vars.meshGroupId.replace(/^mesh\/\//, ''))}`,
      `ENROLLMENT_TOKEN=${quoteBashLiteral(resolveScriptEnrollmentToken(vars))}`,
      `TENANT_ID=${quoteBashLiteral(vars.tenantId)}`,
      `TRAY_THEME=${quoteBashLiteral(vars.trayThemeMode)}`,
      `TRAY_ICON_URL=${quoteBashLiteral(vars.trayIconUrl || '')}`,
      `SESSION_CODE=${quoteBashLiteral(vars.sessionCode || '')}`,
      ...(vars.isQuickSupport
        ? []
        : [
            `LAPS_AUTO_CREATE=${quoteBashLiteral(vars.isQuickSupport ? '0' : String(vars.lapsAutoCreate))}`,
            `LAPS_USER=${quoteBashLiteral(sanitizeIdentifier(vars.lapsAccountName, 'LocalAdmin', 20))}`
          ]),
      `CURL_TLS_FLAG=${quoteBashLiteral(vars.allowSelfSignedTls ? '--insecure' : '')}`,
      `TLS_PINNED_PUBKEY=${quoteBashLiteral(vars.tlsPinnedPubKey || '')}`,
      vars.isQuickSupport
        ? 'INSTALL_DIR="$HOME/.local/share/${SERVICE_NAME}-quicksupport"'
        : 'INSTALL_DIR="/opt/${SERVICE_NAME}"',
      vars.isQuickSupport
        ? 'TRAY_DIR="$INSTALL_DIR/tray"'
        : 'TRAY_DIR="/var/lib/${SERVICE_NAME}/tray"',
      '',
      'http_get_file() {',
      '  USE_PIN=0',
      '  case "$1" in "${VITRINE_SERVER_URL}"/*|"${VITRINE_SERVER_URL}") [ -n "$TLS_PINNED_PUBKEY" ] && USE_PIN=1 ;; esac',
      '  if [ "$USE_PIN" = "1" ]; then',
      '    command -v curl >/dev/null 2>&1 || return 1',
      '    if [ -n "$CURL_TLS_FLAG" ]; then curl --insecure --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL "$1" -o "$2"; else curl --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL "$1" -o "$2"; fi',
      '  elif command -v curl >/dev/null 2>&1; then',
      '    if [ -n "$CURL_TLS_FLAG" ]; then curl --insecure -fsSL "$1" -o "$2"; else curl -fsSL "$1" -o "$2"; fi',
      '  elif command -v wget >/dev/null 2>&1; then',
      '    if [ -n "$CURL_TLS_FLAG" ]; then wget --no-check-certificate -qO "$2" "$1"; else wget -qO "$2" "$1"; fi',
      '  elif command -v python3 >/dev/null 2>&1; then',
      '    python3 -c \'import ssl,sys,urllib.request; ctx=ssl._create_unverified_context() if sys.argv[3]=="--insecure" else ssl.create_default_context(); r=urllib.request.urlopen(urllib.request.Request(sys.argv[1],method="GET"),timeout=30,context=ctx); open(sys.argv[2],"wb").write(r.read())\' "$1" "$2" "$CURL_TLS_FLAG"',
      '  else',
      '    return 1',
      '  fi',
      '}',
      'http_post_json() {',
      '  USE_PIN=0',
      '  case "$1" in "${VITRINE_SERVER_URL}"/*|"${VITRINE_SERVER_URL}") [ -n "$TLS_PINNED_PUBKEY" ] && USE_PIN=1 ;; esac',
      '  if [ "$USE_PIN" = "1" ]; then',
      '    command -v curl >/dev/null 2>&1 || return 1',
      '    if [ -n "$CURL_TLS_FLAG" ]; then printf "%s" "$2" | curl --insecure --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL -X POST "$1" -H "Content-Type: application/json" --data-binary @-; else printf "%s" "$2" | curl --pinnedpubkey "$TLS_PINNED_PUBKEY" -fsSL -X POST "$1" -H "Content-Type: application/json" --data-binary @-; fi',
      '  elif command -v curl >/dev/null 2>&1; then',
      '    if [ -n "$CURL_TLS_FLAG" ]; then printf "%s" "$2" | curl --insecure -fsSL -X POST "$1" -H "Content-Type: application/json" --data-binary @-; else printf "%s" "$2" | curl -fsSL -X POST "$1" -H "Content-Type: application/json" --data-binary @-; fi',
      '  elif command -v wget >/dev/null 2>&1; then',
      '    if [ -n "$CURL_TLS_FLAG" ]; then wget --no-check-certificate -qO- --header="Content-Type: application/json" --post-data="$2" "$1"; else wget -qO- --header="Content-Type: application/json" --post-data="$2" "$1"; fi',
      '  elif command -v python3 >/dev/null 2>&1; then',
      '    python3 -c \'import ssl,sys,urllib.request; ctx=ssl._create_unverified_context() if sys.argv[3]=="--insecure" else ssl.create_default_context(); req=urllib.request.Request(sys.argv[1],data=sys.argv[2].encode("utf-8"),method="POST",headers={"Content-Type":"application/json"}); sys.stdout.write(urllib.request.urlopen(req,timeout=30,context=ctx).read().decode("utf-8"))\' "$1" "$2" "$CURL_TLS_FLAG"',
      '  else',
      '    return 1',
      '  fi',
      '}',
      'json_esc_sh() {',
      '  printf "%s" "$1" | tr "\\r\\n\\t" "   " | sed \'s/\\\\/\\\\\\\\/g; s/"/\\\\"/g\'',
      '}',
      'json_str_field() {',
      '  printf "%s" "$1" | sed -n "s/.*\\"$2\\"[[:space:]]*:[[:space:]]*\\"\\([^\\"]*\\)\\".*/\\1/p" | head -n 1',
      '}',
      '',
      ...(vars.isQuickSupport
        ? []
        : [
            'GUI_USER="${SUDO_USER:-}"',
            ...(isHeadless
              ? []
              : [
                  'if [ -z "$GUI_USER" ] || [ "$GUI_USER" = "root" ]; then',
                  '  GUI_USER="$(loginctl list-sessions --no-legend 2>/dev/null | awk \'$3 != "" && $3 != "root" && $3 != "gdm" && $3 != "lightdm" && $3 != "sddm" {print $3; exit}\' || true)"',
                  'fi',
                  'if [ -z "$GUI_USER" ] || [ "$GUI_USER" = "root" ]; then',
                  '  for sock in /run/user/*/wayland-[0-9]* /run/user/*/bus; do',
                  '    if [ -S "$sock" ]; then',
                  '      CAND_UID="$(basename "$(dirname "$sock")")"',
                  '      CAND_USER="$(id -nu "$CAND_UID" 2>/dev/null || true)"',
                  '      if [ -n "$CAND_USER" ] && [ "$CAND_USER" != "root" ] && [ "$CAND_USER" != "gdm" ] && [ "$CAND_USER" != "lightdm" ] && [ "$CAND_USER" != "sddm" ]; then GUI_USER="$CAND_USER"; break; fi',
                  '    fi',
                  '  done',
                  'fi',
                  'if [ -z "$GUI_USER" ] || [ "$GUI_USER" = "root" ]; then',
                  '  RAW_WHO="$(who 2>/dev/null | awk \'{print $1; exit}\' || true)"',
                  '  case "$RAW_WHO" in ""|root|gdm|lightdm|sddm) ;; [0-9]*) GUI_USER="$(id -nu "$RAW_WHO" 2>/dev/null || true)" ;; *) GUI_USER="$RAW_WHO" ;; esac',
                  'fi'
                ])
          ]),
      vars.isQuickSupport ? 'umask 077' : 'umask 022',
      'mkdir -p "$INSTALL_DIR" "$TRAY_DIR/inbox" "$TRAY_DIR/outbox"',
      ...(vars.isQuickSupport
        ? ['chmod 700 "$INSTALL_DIR" "$TRAY_DIR" "$TRAY_DIR/inbox" "$TRAY_DIR/outbox"']
        : [
            'chown root:root "$TRAY_DIR" "$TRAY_DIR/inbox" 2>/dev/null || true',
            'chmod 755 "$INSTALL_DIR" "/var/lib/${SERVICE_NAME}" "$TRAY_DIR" "$TRAY_DIR/inbox"',
            'if [ -n "$GUI_USER" ] && [ "$GUI_USER" != "root" ] && id "$GUI_USER" >/dev/null 2>&1; then',
            '  chown "$GUI_USER" "$TRAY_DIR/outbox" 2>/dev/null || true',
            'else',
            '  chown root:root "$TRAY_DIR/outbox" 2>/dev/null || true',
            'fi',
            'chmod 700 "$TRAY_DIR/outbox"'
          ]),
      '',
      'ARCH="$(uname -m)"',
      'MESH_TYPE=6',
      'if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then MESH_TYPE=25; fi',
      '',
      'if [ -n "$MESH_SERVER_URL" ] && [ -n "$MESH_GROUP_ID" ]; then',
      '  http_get_file "$MESH_SERVER_URL/meshsettings?id=$MESH_GROUP_ID" "$INSTALL_DIR/meshagent.msh" || true',
      'fi',
      '',
      ...(vars.skipMeshAgentDownload
        ? ['# Companion-only deployment over live MeshCentral tunnel (leaving existing MeshAgent untouched)']
        : [
            'if [ -n "$MESH_SERVER_URL" ] && http_get_file "$MESH_SERVER_URL/meshagents?id=$MESH_TYPE" "$INSTALL_DIR/meshagent" 2>/dev/null; then',
            '  if [ -s "$INSTALL_DIR/meshagent" ]; then',
            '    chmod 755 "$INSTALL_DIR/meshagent"',
            ...(vars.isQuickSupport
              ? ['    "$INSTALL_DIR/meshagent" -connect >/dev/null 2>&1 &']
              : [
                  '    mkdir -p "$INSTALL_DIR/meshcore"',
                  '    if [ -s "$INSTALL_DIR/meshagent.msh" ]; then cp "$INSTALL_DIR/meshagent.msh" "$INSTALL_DIR/meshcore/meshagent.msh" && chmod 600 "$INSTALL_DIR/meshcore/meshagent.msh"; fi',
                  '    (cd "$INSTALL_DIR" && "$INSTALL_DIR/meshagent" -install --installPath="$INSTALL_DIR/meshcore") || true',
                  '    if [ -s "$INSTALL_DIR/meshagent.msh" ]; then cp "$INSTALL_DIR/meshagent.msh" "$INSTALL_DIR/meshcore/meshagent.msh" && chmod 600 "$INSTALL_DIR/meshcore/meshagent.msh" && (systemctl restart meshagent 2>/dev/null || true); fi'
                ]),
            '  fi',
            'elif [ -n "$MESH_SERVER_URL" ]; then',
            '  echo "[!] Could not download the optional MeshCentral agent; continuing with the standard agent only." >&2',
            'fi'
          ]),
      '',
      '# Write Tray/Companion Policy Configuration',
      "cat > \"$INSTALL_DIR/companion-config.json\" <<'VITRINE_CFG_EOF'",
      companionConfigJson,
      'VITRINE_CFG_EOF',
      vars.isQuickSupport
        ? 'chmod 600 "$INSTALL_DIR/companion-config.json"'
        : 'chmod 644 "$INSTALL_DIR/companion-config.json"',
      '',
      'if [ -n "$TRAY_ICON_URL" ]; then',
      '  ICON_DL="$TRAY_ICON_URL"',
      '  case "$ICON_DL" in',
      '    http://*|https://*) ;;',
      '    /*) ICON_DL="${VITRINE_SERVER_URL%/}$ICON_DL" ;;',
      '    *) ICON_DL="${VITRINE_SERVER_URL%/}/$ICON_DL" ;;',
      '  esac',
      '  if http_get_file "$ICON_DL" "$TRAY_DIR/tray-icon.png" 2>/dev/null; then',
      '    chmod 644 "$TRAY_DIR/tray-icon.png" 2>/dev/null || true',
      '    printf "%s" "$TRAY_ICON_URL" > "$TRAY_DIR/tray-icon.url" && chmod 644 "$TRAY_DIR/tray-icon.url" 2>/dev/null || true',
      '  else',
      '    rm -f "$TRAY_DIR/tray-icon.png"',
      '  fi',
      'fi',
      '',
      '# Write Cross-Distro Companion Worker & Fetch Compiled Native POSIX Binary (with Python Fallback)',
      'USE_NATIVE_BIN=0',
      'BIN_ARCH="amd64"',
      'if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then BIN_ARCH="arm64"; fi',
      `BIN_DL_URL="$VITRINE_SERVER_URL/api/agent/binary?component=${binComponent}&arch=$BIN_ARCH&token=$ENROLLMENT_TOKEN"`,
      'TMP_AGENT="$INSTALL_DIR/vitrine-agent.new.$$"',
      'if http_get_file "$BIN_DL_URL" "$TMP_AGENT" 2>/dev/null && [ -s "$TMP_AGENT" ]; then',
      '  chmod 755 "$TMP_AGENT"',
      '  if "$TMP_AGENT" --version >/dev/null 2>&1; then',
      '    mv -f "$TMP_AGENT" "$INSTALL_DIR/vitrine-agent"',
      '    USE_NATIVE_BIN=1',
      '  else',
      '    rm -f "$TMP_AGENT"',
      '  fi',
      'else',
      '  rm -f "$TMP_AGENT"',
      'fi',
      'if [ "$USE_NATIVE_BIN" = "0" ] && [ -s "$INSTALL_DIR/vitrine-agent" ]; then',
      '  chmod 755 "$INSTALL_DIR/vitrine-agent"',
      '  if "$INSTALL_DIR/vitrine-agent" --version >/dev/null 2>&1; then',
      '    USE_NATIVE_BIN=1',
      '  else',
      '    rm -f "$INSTALL_DIR/vitrine-agent"',
      '  fi',
      'fi',
      '# The native agent is built for glibc; on musl systems (Alpine) the Python agent is used, so make sure Python 3 is there.',
      'if [ "$USE_NATIVE_BIN" = "0" ] && ! command -v python3 >/dev/null 2>&1 && command -v apk >/dev/null 2>&1; then',
      '  echo "[*] Installing Python 3 (needed for the agent on Alpine)..."',
      '  apk add --no-cache python3 >/dev/null 2>&1 || echo "[!] Could not install python3 with apk." >&2',
      'fi',
      ...(vars.isQuickSupport
        ? [
            '# QuickSupport is one file: the agent and its window run straight from this script (python3 -c).',
            "read -r -d '' VITRINE_AGENT_SRC <<'PYAGENT' || true",
            companionPy,
            'PYAGENT'
          ]
        : [
            "cat > \"$INSTALL_DIR/vitrine-companion.py\" <<'PYAGENT'",
            companionPy,
            'PYAGENT',
            'chmod 700 "$INSTALL_DIR/vitrine-companion.py"'
          ]),
      '',
      ...(isHeadless
        ? []
        : [
            ...(vars.isQuickSupport
              ? ["read -r -d '' VITRINE_TRAY_SRC <<'PYTRAY' || true", trayPy, 'PYTRAY']
              : ["cat > \"$INSTALL_DIR/vitrine-tray.py\" <<'PYTRAY'", trayPy, 'PYTRAY', 'chmod 755 "$INSTALL_DIR/vitrine-tray.py"']),
            ...(vars.isQuickSupport
              ? []
              : [
                  "cat > \"$INSTALL_DIR/vitrine-install-confirm.py\" <<'PYCONF'",
                  confirmPy,
                  'PYCONF',
                  'chmod 755 "$INSTALL_DIR/vitrine-install-confirm.py"'
                ]),
            ''
          ]),
      '# Enroll with VitrineRMM Control Plane (including full hardware/role telemetry; skip on upgrade if enrolled)',
      'HOSTNAME_VAL="$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n)"',
      'IP_ADDR="$(hostname -I 2>/dev/null | awk \'{print $1}\' || true)"',
      'MAC_ADDR="$(ip link show 2>/dev/null | awk \'/link\\/ether/ {print $2; exit}\' || true)"',
      'ENROLLED_OK="0"',
      'if [ -s "$INSTALL_DIR/agent-identity.json" ] && grep -Eq \'"(agentToken|agentAuthToken)"[[:space:]]*:[[:space:]]*"[^"]+"\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null; then',
      '  ENROLLED_OK="1"',
      'else',
      '  HW_ENROLL_JSON="{}"',
      '  if [ "$USE_NATIVE_BIN" = "1" ]; then',
      '    HW_ENROLL_JSON="$("$INSTALL_DIR/vitrine-agent" --print-enroll-hw 2>/dev/null || echo \'{}\')"',
      '  elif command -v python3 >/dev/null 2>&1; then',
      vars.isQuickSupport
        ? '    HW_ENROLL_JSON="$(VITRINE_BASE_DIR="$INSTALL_DIR" python3 -c "$VITRINE_AGENT_SRC" vitrine-quicksupport-agent --print-enroll-hw 2>/dev/null || echo \'{}\')"'
        : '    HW_ENROLL_JSON="$(python3 "$INSTALL_DIR/vitrine-companion.py" --print-enroll-hw 2>/dev/null || echo \'{}\')"',
      '  fi',
      '  if command -v python3 >/dev/null 2>&1; then',
      '    ENROLL_JSON="$(python3 -c \'import json,sys; hw=json.loads(sys.argv[9]) if sys.argv[9].strip().startswith("{") else {}; d={"token":sys.argv[1],"enrollmentToken":sys.argv[1],"tenantId":sys.argv[2],"hostname":sys.argv[3],"osType":"linux","ipAddress":sys.argv[4] or "127.0.0.1","macAddress":sys.argv[5] or "","deviceId":sys.argv[6] or None,"trayThemeMode":sys.argv[7] or "system","agentVariant":sys.argv[8]}; d.update(hw); print(json.dumps(d))\' "$ENROLLMENT_TOKEN" "$TENANT_ID" "$HOSTNAME_VAL" "$IP_ADDR" "$MAC_ADDR" ' + quoteBashLiteral(vars.targetDeviceId || '') + ' "$TRAY_THEME" ' + quoteBashLiteral(agentVariantLabel) + ' "$HW_ENROLL_JSON")"',
      '    if ENROLL_RESP="$(http_post_json "$VITRINE_SERVER_URL/api/agent/enroll" "$ENROLL_JSON" 2>/dev/null)"; then',
      '      if python3 - "$ENROLL_RESP" "$VITRINE_SERVER_URL" "$TENANT_ID" "$INSTALL_DIR/agent-identity.json" "$CURL_TLS_FLAG" "$SERVICE_NAME" <<\'PYEOF\'',
      'import json, os, sys',
      'resp = json.loads(sys.argv[1])',
      'tok = resp.get("agentToken") or resp.get("agentAuthToken")',
      'if tok:',
      '    out = {',
      '        "deviceId": resp.get("deviceId"),',
      '        "agentToken": tok,',
      '        "agentAuthToken": tok,',
      '        "vitrineServerUrl": sys.argv[2],',
      '        "tenantId": sys.argv[3],',
      '        "insecureTls": sys.argv[5] == "--insecure",',
      '        "serviceSlug": sys.argv[6]',
      '    }',
      '    fd = os.open(sys.argv[4], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)',
      '    with os.fdopen(fd, "w") as f:',
      '        json.dump(out, f)',
      '    sys.exit(0)',
      'sys.exit(1)',
      'PYEOF',
      '      then ENROLLED_OK="1"; fi',
      '    fi',
      '  else',
      `    TARGET_DEV_VAL=${quoteBashLiteral(vars.targetDeviceId || '')}`,
      `    AGENT_VAR_VAL=${quoteBashLiteral(agentVariantLabel)}`,
      '    E_DEV_JSON="null"',
      '    if [ -n "$TARGET_DEV_VAL" ]; then E_DEV_JSON="\\"$(json_esc_sh "$TARGET_DEV_VAL")\\""; fi',
      '    E_BASE=$(printf \'{"token":"%s","enrollmentToken":"%s","tenantId":"%s","hostname":"%s","osType":"linux","ipAddress":"%s","macAddress":"%s","deviceId":%s,"trayThemeMode":"%s","agentVariant":"%s"\' "$(json_esc_sh "$ENROLLMENT_TOKEN")" "$(json_esc_sh "$ENROLLMENT_TOKEN")" "$(json_esc_sh "$TENANT_ID")" "$(json_esc_sh "$HOSTNAME_VAL")" "$(json_esc_sh "${IP_ADDR:-127.0.0.1}")" "$(json_esc_sh "$MAC_ADDR")" "$E_DEV_JSON" "$(json_esc_sh "${TRAY_THEME:-system}")" "$(json_esc_sh "$AGENT_VAR_VAL")")',
      '    HW_INNER="$(printf "%s" "$HW_ENROLL_JSON" | tr -d "\\r\\n" | sed -n \'s/^[[:space:]]*{\\(.*\\)}[[:space:]]*$/\\1/p\')"',
      '    if [ -n "$HW_INNER" ]; then ENROLL_JSON="${E_BASE},${HW_INNER}}"; else ENROLL_JSON="${E_BASE}}"; fi',
      '    if ENROLL_RESP="$(http_post_json "$VITRINE_SERVER_URL/api/agent/enroll" "$ENROLL_JSON" 2>/dev/null)" && [ -n "$ENROLL_RESP" ]; then',
      '      R_TOK="$(json_str_field "$ENROLL_RESP" "agentToken")"',
      '      [ -z "$R_TOK" ] && R_TOK="$(json_str_field "$ENROLL_RESP" "agentAuthToken")"',
      '      R_DEV="$(json_str_field "$ENROLL_RESP" "deviceId")"',
      '      if [ -n "$R_TOK" ] && [ -n "$R_DEV" ]; then',
      '        INSEC_JSON="false"; [ "$CURL_TLS_FLAG" = "--insecure" ] && INSEC_JSON="true"',
      '        TMP_ID="$INSTALL_DIR/agent-identity.json.tmp.$$"',
      '        (umask 077 && printf \'{"deviceId":"%s","agentToken":"%s","agentAuthToken":"%s","vitrineServerUrl":"%s","tenantId":"%s","insecureTls":%s,"serviceSlug":"%s"}\' "$(json_esc_sh "$R_DEV")" "$(json_esc_sh "$R_TOK")" "$(json_esc_sh "$R_TOK")" "$(json_esc_sh "$VITRINE_SERVER_URL")" "$(json_esc_sh "$TENANT_ID")" "$INSEC_JSON" "$(json_esc_sh "$SERVICE_NAME")" > "$TMP_ID")',
      '        chmod 600 "$TMP_ID" && mv -f "$TMP_ID" "$INSTALL_DIR/agent-identity.json"',
      '        ENROLLED_OK="1"',
      '      fi',
      '    fi',
      '  fi',
      'fi',
      ...(vars.isQuickSupport
        ? []
        : [
          'if [ "${EUID:-$(id -u)}" -eq 0 ] && [ "$LAPS_AUTO_CREATE" = "1" ] && [ -s "$INSTALL_DIR/agent-identity.json" ]; then',
          '  if command -v python3 >/dev/null 2>&1; then',
          '    LAPS_DEV_ID="$(python3 -c \'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("deviceId") or "")\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
          '    LAPS_AG_TOK="$(python3 -c \'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("agentToken") or d.get("agentAuthToken") or "")\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
          '  else',
          '    ID_RAW="$(cat "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
          '    LAPS_DEV_ID="$(json_str_field "$ID_RAW" "deviceId")"',
          '    LAPS_AG_TOK="$(json_str_field "$ID_RAW" "agentToken")"',
          '    [ -z "$LAPS_AG_TOK" ] && LAPS_AG_TOK="$(json_str_field "$ID_RAW" "agentAuthToken")"',
          '  fi',
          '  if [ -n "$LAPS_DEV_ID" ] && [ -n "$LAPS_AG_TOK" ]; then',
          '    INIT_PASS="$(head -c 24 /dev/urandom | base64 | tr -dc "A-Za-z0-9" | head -c 24)!9vR"',
          '    ESCROW_JSON=$(printf \'{"deviceId":"%s","accountName":"%s","password":"%s"}\' "$(json_esc_sh "$LAPS_DEV_ID")" "$(json_esc_sh "$LAPS_USER")" "$(json_esc_sh "$INIT_PASS")")',
          '    ESCROW_CODE="000"',
          '    if command -v curl >/dev/null 2>&1; then',
          '      CURL_CFG="$(umask 077 && mktemp /tmp/.vitrine-laps-XXXXXX)"',
          '      printf \'header = "x-vitrine-agent-token: %s"\\n\' "$LAPS_AG_TOK" > "$CURL_CFG"',
          '      if [ -n "$TLS_PINNED_PUBKEY" ]; then',
          '        if [ -n "$CURL_TLS_FLAG" ]; then ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl --insecure --pinnedpubkey "$TLS_PINNED_PUBKEY" -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_SERVER_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"; else ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl --pinnedpubkey "$TLS_PINNED_PUBKEY" -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_SERVER_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"; fi',
          '      elif [ -n "$CURL_TLS_FLAG" ]; then',
          '        ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl --insecure -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_SERVER_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"',
          '      else',
          '        ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | curl -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_SERVER_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"',
          '      fi',
          '      rm -f "$CURL_CFG"',
          '    elif [ -z "$TLS_PINNED_PUBKEY" ] && command -v python3 >/dev/null 2>&1; then',
          '      ESCROW_CODE="$(VITRINE_LAPS_URL="$VITRINE_SERVER_URL/api/agent/laps-escrow" VITRINE_LAPS_TOK="$LAPS_AG_TOK" VITRINE_LAPS_JSON="$ESCROW_JSON" VITRINE_LAPS_INSECURE="$CURL_TLS_FLAG" python3 - <<\'PYLAPS\' 2>/dev/null || echo 000',
          'import os,ssl,urllib.error,urllib.request',
          'ctx=ssl._create_unverified_context() if os.environ.get("VITRINE_LAPS_INSECURE")=="--insecure" else ssl.create_default_context()',
          'req=urllib.request.Request(os.environ["VITRINE_LAPS_URL"],data=os.environ["VITRINE_LAPS_JSON"].encode("utf-8"),method="POST",headers={"Content-Type":"application/json","x-vitrine-agent-token":os.environ["VITRINE_LAPS_TOK"]})',
          'try:',
          '    with urllib.request.urlopen(req,timeout=15,context=ctx) as r: print(r.status)',
          'except urllib.error.HTTPError as e:',
          '    print(e.code)',
          'except Exception:',
          '    print("000")',
          'PYLAPS',
          ')"',
          '    elif [ -z "$TLS_PINNED_PUBKEY" ] && command -v wget >/dev/null 2>&1; then',
          '      if [ -n "$CURL_TLS_FLAG" ]; then W_ARG="--no-check-certificate"; else W_ARG=""; fi',
          '      WGET_CFG="$(umask 077 && mktemp /tmp/.vitrine-laps-wcfg-XXXXXX)"',
          '      WGET_BODY="$(umask 077 && mktemp /tmp/.vitrine-laps-body-XXXXXX)"',
          '      printf \'header = x-vitrine-agent-token: %s\\n\' "$LAPS_AG_TOK" > "$WGET_CFG"',
          '      printf "%s" "$ESCROW_JSON" > "$WGET_BODY"',
          '      ESCROW_CODE="$(WGETRC="$WGET_CFG" wget $W_ARG -S -q -O /dev/null --timeout=15 --header="Content-Type: application/json" --post-file="$WGET_BODY" "$VITRINE_SERVER_URL/api/agent/laps-escrow" 2>&1 | awk \'/^[[:space:]]*HTTP\\// {code=$2} END {print (code ? code : "000")}\')"',
          '      rm -f "$WGET_CFG" "$WGET_BODY"',
          '    fi',
          '    case "$ESCROW_CODE" in',
          '      200|201|204)',
          '        if ! id "$LAPS_USER" >/dev/null 2>&1; then',
          '          if command -v useradd >/dev/null 2>&1; then useradd -m -s "$(command -v bash || echo /bin/sh)" "$LAPS_USER"; elif command -v adduser >/dev/null 2>&1; then adduser -D -s "$(command -v bash || echo /bin/sh)" "$LAPS_USER"; else echo "[!] No useradd/adduser found; skipping the managed local admin account." >&2; fi || true',
          '        fi',
          '        if id "$LAPS_USER" >/dev/null 2>&1; then',
          '          printf "%s:%s\\n" "$LAPS_USER" "$INIT_PASS" | chpasswd 2>/dev/null || true',
          '          if getent group sudo >/dev/null 2>&1 || grep -q "^sudo:" /etc/group 2>/dev/null; then ADMIN_GRP=sudo; elif getent group wheel >/dev/null 2>&1 || grep -q "^wheel:" /etc/group 2>/dev/null; then ADMIN_GRP=wheel; else ADMIN_GRP=""; fi',
          '          if [ -n "$ADMIN_GRP" ]; then',
          '            if command -v usermod >/dev/null 2>&1; then usermod -aG "$ADMIN_GRP" "$LAPS_USER" 2>/dev/null || true; else addgroup "$LAPS_USER" "$ADMIN_GRP" 2>/dev/null || true; fi',
          '          fi',
          '          if [ -d /etc/sudoers.d ]; then',
          '            printf "%s ALL=(ALL:ALL) ALL\\n" "$LAPS_USER" > "/etc/sudoers.d/90-vitrine-laps"',
          '            chmod 0440 "/etc/sudoers.d/90-vitrine-laps"',
          '            if command -v visudo >/dev/null 2>&1 && ! visudo -cf "/etc/sudoers.d/90-vitrine-laps" >/dev/null 2>&1; then rm -f "/etc/sudoers.d/90-vitrine-laps"; fi',
          '          fi',
          '        fi',
          '        ;;',
          '      409)',
          '        echo "[*] LAPS local account \'$LAPS_USER\' left unchanged (already escrowed or disabled by policy)."',
          '        ;;',
          '      401|403)',
          '        echo "[!] WARNING: LAPS escrow failed (HTTP $ESCROW_CODE); existing agent-identity.json credentials were rejected by this server (remove stale agent-identity.json and reinstall if migrating servers). Local account \'$LAPS_USER\' was not modified." >&2',
          '        ;;',
          '      *)',
          '        echo "[!] WARNING: LAPS escrow failed (HTTP $ESCROW_CODE); local account \'$LAPS_USER\' was not modified." >&2',
          '        ;;',
          '    esac',
          '    INIT_PASS=""',
          '    ESCROW_JSON=""',
          '  fi',
          'fi'
          ]),
      '',
      ...(vars.isQuickSupport
        ? [
            'if [ "$USE_NATIVE_BIN" = "1" ]; then',
            '  nohup "$INSTALL_DIR/vitrine-agent" >/dev/null 2>&1 &',
            'else',
            '  VITRINE_BASE_DIR="$INSTALL_DIR" nohup python3 -c "$VITRINE_AGENT_SRC" vitrine-quicksupport-agent >/dev/null 2>&1 &',
            'fi',
            'if { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } && command -v python3 >/dev/null 2>&1; then',
            '  VITRINE_BASE_DIR="$INSTALL_DIR" nohup python3 -c "$VITRINE_TRAY_SRC" vitrine-quicksupport-ui --quicksupport --code "${SESSION_CODE:-$ENROLLMENT_TOKEN}" >/dev/null 2>&1 &',
            'fi'
          ]
        : [
            'EXEC_START="/usr/bin/env python3 ${INSTALL_DIR}/vitrine-companion.py"',
            'if [ "$USE_NATIVE_BIN" = "1" ]; then',
            `  EXEC_START="\${INSTALL_DIR}/vitrine-agent${isHeadless ? ' --headless' : ''}"`,
            'fi',
            'UNIT_DESC="$(printf "%s Endpoint Telemetry & Task Companion" "$SAFE_UNIT_BRAND" | tr "\\r\\n" "  ")"',
            'UNIT_EXEC="$(printf "%s" "$EXEC_START" | tr -d "\\r\\n")"',
            'if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then',
            '  UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}-companion.service"',
            '  cat > "$UNIT_PATH" <<EOF',
            '[Unit]',
            'Description=${UNIT_DESC}',
            'After=network-online.target',
            '',
            '[Service]',
            'Type=simple',
            'ExecStart=${UNIT_EXEC}',
            'Restart=always',
            'RestartSec=10',
            'KillMode=process',
            '',
            '[Install]',
            'WantedBy=multi-user.target',
            'EOF',
            '  chmod 644 "$UNIT_PATH"',
            '  systemctl daemon-reload || true',
            '  (systemctl enable "${SERVICE_NAME}-companion.service" && systemctl restart "${SERVICE_NAME}-companion.service") || nohup $EXEC_START >/dev/null 2>&1 &',
            'elif command -v rc-update >/dev/null 2>&1 && [ -d /etc/init.d ]; then',
            '  # OpenRC (Alpine and others without systemd)',
            '  RC_PATH="/etc/init.d/${SERVICE_NAME}-companion"',
            '  RC_CMD="${UNIT_EXEC%% *}"',
            '  RC_ARGS="${UNIT_EXEC#"$RC_CMD"}"',
            '  cat > "$RC_PATH" <<EOF',
            '#!/sbin/openrc-run',
            'description="${UNIT_DESC}"',
            'command="${RC_CMD}"',
            'command_args="${RC_ARGS}"',
            'command_background=true',
            'pidfile="/run/${SERVICE_NAME}-companion.pid"',
            'depend() { need net; }',
            'EOF',
            '  chmod 755 "$RC_PATH"',
            '  rc-update add "${SERVICE_NAME}-companion" default >/dev/null 2>&1 || true',
            '  rc-service "${SERVICE_NAME}-companion" restart >/dev/null 2>&1 || nohup $EXEC_START >/dev/null 2>&1 &',
            'else',
            '  nohup $EXEC_START >/dev/null 2>&1 &',
            'fi',
            ...(isHeadless
              ? []
              : [
                  '',
                  '# Install XDG Autostart entry ONLY if tray is enabled, and show install confirmation in desktop session',
                  `TRAY_ENABLED=${quoteBashLiteral(vars.trayEnabled !== false ? '1' : '0')}`,
                  'if [ "$TRAY_ENABLED" = "1" ]; then',
                  '  if [ -d /etc/xdg/autostart ] || mkdir -p /etc/xdg/autostart 2>/dev/null; then',
                  '    cat > "/etc/xdg/autostart/${SERVICE_NAME}-tray.desktop" <<DESKEOF',
                  '[Desktop Entry]',
                  'Type=Application',
                  'Name=${SAFE_UNIT_BRAND} Support Tray',
                  'Exec=/usr/bin/env python3 ${INSTALL_DIR}/vitrine-tray.py',
                  'Terminal=false',
                  'X-GNOME-Autostart-enabled=true',
                  'DESKEOF',
                  '    chmod 644 "/etc/xdg/autostart/${SERVICE_NAME}-tray.desktop"',
                  '  fi',
                  'fi',
                  'if [ -f "$TRAY_DIR/tray-icon.png" ]; then cp "$TRAY_DIR/tray-icon.png" "$INSTALL_DIR/brand-icon.png" 2>/dev/null || true; fi',
                  'if command -v python3 >/dev/null 2>&1; then',
                  '  python3 - "$INSTALL_DIR/install-confirm.json" "$BRAND_NAME" ' + quoteBashLiteral(vars.tenantName || '') + ' "$HOSTNAME_VAL" "$ENROLLED_OK" "$TRAY_THEME" <<\'PYCONFJSON\'',
                  'import json, os, sys',
                  'with open(sys.argv[1], "w", encoding="utf-8") as f:',
                  '    json.dump({"brandName": sys.argv[2], "tenantName": sys.argv[3], "hostname": sys.argv[4], "enrolled": sys.argv[5] == "1", "themeMode": sys.argv[6]}, f)',
                  'os.chmod(sys.argv[1], 0o644)',
                  'PYCONFJSON',
                  'else',
                  '  CONF_ENROLLED="false"; [ "$ENROLLED_OK" = "1" ] && CONF_ENROLLED="true"',
                  '  printf \'{"brandName":"%s","tenantName":"%s","hostname":"%s","enrolled":%s,"themeMode":"%s"}\' "$(json_esc_sh "$BRAND_NAME")" "$(json_esc_sh ' + quoteBashLiteral(vars.tenantName || '') + ')" "$(json_esc_sh "$HOSTNAME_VAL")" "$CONF_ENROLLED" "$(json_esc_sh "$TRAY_THEME")" > "$INSTALL_DIR/install-confirm.json"',
                  '  chmod 644 "$INSTALL_DIR/install-confirm.json"',
                  'fi',
                  'pkill -f "${INSTALL_DIR}/vitrine-tray.py" >/dev/null 2>&1 || true',
                  'if [ -n "$GUI_USER" ] && [ "$GUI_USER" != "root" ] && id "$GUI_USER" >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then',
                  '  GUI_UID="$(id -u "$GUI_USER")"',
                  '  GUI_RT="/run/user/$GUI_UID"',
                  '  if [ -d "$GUI_RT" ]; then',
                  '    GUI_DISP=""',
                  '    GUI_WL=""',
                  '    GUI_BUS=""',
                  '    for s in "$GUI_RT"/wayland-[0-9]*; do [ -S "$s" ] && GUI_WL="$(basename "$s")" && break; done',
                  '    if [ -n "${DISPLAY:-}" ]; then GUI_DISP="$DISPLAY"; elif [ -S /tmp/.X11-unix/X0 ]; then GUI_DISP=":0"; elif [ -S /tmp/.X11-unix/X1 ]; then GUI_DISP=":1"; fi',
                  '    [ -S "$GUI_RT/bus" ] && GUI_BUS="unix:path=$GUI_RT/bus"',
                  '    if [ -n "$GUI_DISP" ] || [ -n "$GUI_WL" ]; then',
                  '      RUN_CONFIRM=""; [ -f "$INSTALL_DIR/vitrine-install-confirm.py" ] && RUN_CONFIRM="1"',
                  '      su -s /bin/sh "$GUI_USER" -c \'',
                  '        export XDG_RUNTIME_DIR="$1"',
                  '        [ -n "$2" ] && export DISPLAY="$2"',
                  '        [ -n "$3" ] && export WAYLAND_DISPLAY="$3"',
                  '        [ -n "$4" ] && export DBUS_SESSION_BUS_ADDRESS="$4"',
                  '        [ -n "$5" ] && nohup python3 "$6/vitrine-install-confirm.py" >/dev/null 2>&1 &',
                  '        [ "$7" = "1" ] && [ -f "$6/vitrine-tray.py" ] && nohup python3 "$6/vitrine-tray.py" >/dev/null 2>&1 &',
                  '      \' sh "$GUI_RT" "$GUI_DISP" "$GUI_WL" "$GUI_BUS" "$RUN_CONFIRM" "$INSTALL_DIR" "$TRAY_ENABLED" >/dev/null 2>&1 || true',
                  '    fi',
                  '  fi',
                  'fi'
                ])
          ]),
      '',
      '# Post-install health check: only report success when the agent enrolled and is still running',
      'agent_process_running() {',
      '  for p in /proc/[0-9]*; do',
      '    [ "${p#/proc/}" = "$$" ] && continue',
      '    c="$(tr "\\000" " " < "$p/cmdline" 2>/dev/null)" || continue',
      '    case "$c" in',
      '      *"$INSTALL_DIR/vitrine-agent"*|*"$INSTALL_DIR/vitrine-companion.py"*|*vitrine-quicksupport-agent*) return 0 ;;',
      '    esac',
      '  done',
      '  return 1',
      '}',
      'AGENT_KIND="native agent"; [ "$USE_NATIVE_BIN" = "1" ] || AGENT_KIND="Python agent"',
      'HEALTH_OK="0"',
      'for _vt_try in 1 2 3 4 5 6 7 8; do',
      '  sleep 1',
      '  if agent_process_running; then HEALTH_OK="1"; else HEALTH_OK="0"; fi',
      'done',
      'if [ "$ENROLLED_OK" != "1" ]; then',
      '  printf "[X] %s could not register this device with the server (%s). Check that the install link is still valid (not expired or already used) and that %s is reachable, then run the installer again.\\n" "$BRAND_NAME" "$VITRINE_SERVER_URL" "$VITRINE_SERVER_URL" >&2',
      '  exit 1',
      'fi',
      'if [ "$HEALTH_OK" != "1" ]; then',
      '  printf "[X] %s was installed, but the %s stopped right after starting.\\n" "$BRAND_NAME" "$AGENT_KIND" >&2',
      '  if [ "$USE_NATIVE_BIN" != "1" ]; then',
      '    if ! command -v python3 >/dev/null 2>&1; then',
      '      echo "    Python 3 is not installed, and the native agent cannot run on this system." >&2',
      '    else',
      '      echo "    Details from a test start:" >&2',
      vars.isQuickSupport
        ? '      (cd "$INSTALL_DIR" && VITRINE_BASE_DIR="$INSTALL_DIR" timeout 5 python3 -c "$VITRINE_AGENT_SRC" vitrine-quicksupport-agent 2>&1 | tail -n 5 | sed "s/^/    /" >&2) || true'
        : '      (cd "$INSTALL_DIR" && timeout 5 python3 "$INSTALL_DIR/vitrine-companion.py" 2>&1 | tail -n 5 | sed "s/^/    /" >&2) || true',
      '    fi',
      '  fi',
      '  exit 1',
      'fi',
      'printf "[OK] %s Linux deployment completed. The %s is running and registered.\\n" "$BRAND_NAME" "$AGENT_KIND"'
    ];

    return lines.join('\n');
  }

  private generateMacInstaller(vars: {
    brandName: string;
    primaryColor: string;
    meshServerUrl: string;
    vitrineServerUrl: string;
    meshGroupId: string;
    enrollmentToken: string;
    tenantId: string;
    serviceName: string;
    trayThemeMode: 'system' | 'dark' | 'light';
    trayEnabled?: boolean;
    trayTooltip?: string;
    trayIconUrl?: string;
    traySupportUrl?: string;
    traySupportPhone?: string;
    traySupportEmail?: string;
    trayMenuItems?: TrayMenuItem[];
    isQuickSupport: boolean;
    sessionCode?: string;
    lapsAutoCreate?: number;
    lapsAccountName?: string;
    allowSelfSignedTls?: boolean;
    tlsPinnedPubKey?: string;
    skipMeshAgentDownload?: boolean;
    targetDeviceId?: string;
    telemetryIntervalSec?: number;
  }): string {
    const cleanBrand = sanitizeSingleLine(vars.brandName, 'Vitrine RMM', 64);
    const safeCommentBrand = cleanBrand.replace(/#/g, '');
    const curlTlsFlag = vars.allowSelfSignedTls ? '--insecure ' : '';
    const safeService = vars.serviceName.toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'vitrineagent';
    const plistLabel = `com.${safeService}.companion`;
    const sleepSec = Math.max(10, Math.min(3600, Math.round(Number(vars.telemetryIntervalSec || 25))));
    const macConfigJson = JSON.stringify({
      BrandName: cleanBrand,
      brandName: cleanBrand,
      ServiceName: safeService,
      serviceSlug: safeService,
      VitrineServerUrl: vars.vitrineServerUrl,
      TelemetryIntervalSec: sleepSec,
      AllowSelfSignedTls: Boolean(vars.allowSelfSignedTls),
      IconUrl: vars.trayIconUrl || '',
      iconUrl: vars.trayIconUrl || '',
      ThemeMode: vars.trayThemeMode || 'system',
      themeMode: vars.trayThemeMode || 'system',
      TrayEnabled: vars.trayEnabled !== false,
      enabled: vars.trayEnabled !== false,
      Tooltip: vars.trayTooltip || `${cleanBrand} Support`,
      trayTooltip: vars.trayTooltip || `${cleanBrand} Support`,
      SupportUrl: vars.traySupportUrl || '',
      supportUrl: vars.traySupportUrl || '',
      SupportPhone: vars.traySupportPhone || '',
      supportPhone: vars.traySupportPhone || '',
      SupportEmail: vars.traySupportEmail || '',
      supportEmail: vars.traySupportEmail || '',
      MenuItems: vars.trayMenuItems || getDefaultTrayMenuItems(),
      menuItems: vars.trayMenuItems || getDefaultTrayMenuItems(),
      isQuickSupport: Boolean(vars.isQuickSupport)
    });

    const lines = [
      '#!/usr/bin/env bash',
      '# ==============================================================================',
      `# ${safeCommentBrand} - macOS Universal Agent & Telemetry Companion`,
      `# Mode: ${vars.isQuickSupport ? 'QuickSupport On-Demand (User Space)' : 'Permanent LaunchDaemon'}`,
      '# ==============================================================================',
      'set -euo pipefail',
      '',
      ...(vars.isQuickSupport
        ? ['# QuickSupport runs in standard user space']
        : [
            'if [ "${EUID:-$(id -u)}" -ne 0 ]; then',
            '  echo "[-] Please run as root (sudo ./install-mac.sh)" >&2',
            '  exit 1',
            'fi'
          ]),
      '',
      `BRAND_NAME=${quoteBashLiteral(cleanBrand)}`,
      `MESH_SERVER_URL=${quoteBashLiteral(vars.meshServerUrl)}`,
      `VITRINE_SERVER_URL=${quoteBashLiteral(vars.vitrineServerUrl)}`,
      `MESH_GROUP_ID=${quoteBashLiteral(vars.meshGroupId.replace(/^mesh\/\//, ''))}`,
      `ENROLLMENT_TOKEN=${quoteBashLiteral(resolveScriptEnrollmentToken(vars))}`,
      `TENANT_ID=${quoteBashLiteral(vars.tenantId)}`,
      `TRAY_THEME=${quoteBashLiteral(vars.trayThemeMode)}`,
      `TRAY_ICON_URL=${quoteBashLiteral(vars.trayIconUrl || '')}`,
      `SERVICE_SLUG=${quoteBashLiteral(safeService)}`,
      `PLIST_LABEL=${quoteBashLiteral(plistLabel)}`,
      ...(vars.isQuickSupport
        ? []
        : [
            `LAPS_AUTO_CREATE=${quoteBashLiteral(vars.isQuickSupport ? '0' : String(vars.lapsAutoCreate ?? 1))}`,
            `LAPS_USER=${quoteBashLiteral(sanitizeIdentifier(vars.lapsAccountName, 'LocalAdmin', 20))}`
          ]),
      `CURL_TLS_FLAG=${quoteBashLiteral(vars.allowSelfSignedTls ? '--insecure' : '')}`,
      `TLS_PINNED_PUBKEY=${quoteBashLiteral(vars.tlsPinnedPubKey || '')}`,
      vars.isQuickSupport
        ? 'INSTALL_DIR="$HOME/Library/Application Support/${SERVICE_SLUG}-quicksupport"'
        : 'INSTALL_DIR="/Library/Application Support/${SERVICE_SLUG}"',
      '',
      'vitrine_curl() {',
      '  USE_PIN=0',
      '  if [ -n "$TLS_PINNED_PUBKEY" ]; then',
      '    for arg in "$@"; do',
      '      case "$arg" in "${VITRINE_SERVER_URL}"/*|"${VITRINE_SERVER_URL}") USE_PIN=1 ;; esac',
      '    done',
      '  fi',
      '  if [ "$USE_PIN" = "1" ]; then',
      '    if [ -n "$CURL_TLS_FLAG" ]; then curl --insecure --pinnedpubkey "$TLS_PINNED_PUBKEY" "$@"; else curl --pinnedpubkey "$TLS_PINNED_PUBKEY" "$@"; fi',
      '  elif [ -n "$CURL_TLS_FLAG" ]; then',
      '    curl --insecure "$@"',
      '  else',
      '    curl "$@"',
      '  fi',
      '}',
      '',
      'umask 077',
      'mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/tray/inbox" "$INSTALL_DIR/tray/outbox"',
      ...(vars.isQuickSupport
        ? ['chmod 700 "$INSTALL_DIR" "$INSTALL_DIR/tray" "$INSTALL_DIR/tray/inbox" "$INSTALL_DIR/tray/outbox"']
        : [
            'chmod 755 "$INSTALL_DIR" "$INSTALL_DIR/tray" "$INSTALL_DIR/tray/inbox"',
            'chown root:wheel "$INSTALL_DIR/tray" "$INSTALL_DIR/tray/inbox" 2>/dev/null || true',
            'CONSOLE_USER="$(stat -f%Su /dev/console 2>/dev/null || true)"',
            'if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ]; then',
            '  chown "$CONSOLE_USER" "$INSTALL_DIR/tray/outbox" 2>/dev/null || true',
            'else',
            '  chown root:wheel "$INSTALL_DIR/tray/outbox" 2>/dev/null || true',
            'fi',
            'chmod 700 "$INSTALL_DIR/tray/outbox"'
          ]),
      '',
      '# Write initial Companion & Tray policy configuration before helper startup',
      "cat > \"$INSTALL_DIR/companion-config.json\" <<'VITRINE_MAC_CFG_EOF'",
      macConfigJson,
      'VITRINE_MAC_CFG_EOF',
      "cat > \"$INSTALL_DIR/tray/tray-config.json\" <<'VITRINE_MAC_TRAY_EOF'",
      macConfigJson,
      'VITRINE_MAC_TRAY_EOF',
      vars.isQuickSupport
        ? 'chmod 600 "$INSTALL_DIR/companion-config.json" "$INSTALL_DIR/tray/tray-config.json"'
        : 'chmod 644 "$INSTALL_DIR/companion-config.json" "$INSTALL_DIR/tray/tray-config.json"',
      '',
      'if [ -n "$TRAY_ICON_URL" ]; then',
      '  ICON_DL="$TRAY_ICON_URL"',
      '  case "$ICON_DL" in',
      '    http://*|https://*) ;;',
      '    /*) ICON_DL="${VITRINE_SERVER_URL%/}$ICON_DL" ;;',
      '    *) ICON_DL="${VITRINE_SERVER_URL%/}/$ICON_DL" ;;',
      '  esac',
      '  if vitrine_curl -fsSL --max-time 15 "$ICON_DL" -o "$INSTALL_DIR/tray/tray-icon.png" 2>/dev/null && [ -s "$INSTALL_DIR/tray/tray-icon.png" ]; then',
      '    chmod 644 "$INSTALL_DIR/tray/tray-icon.png" 2>/dev/null || true',
      '  else',
      '    rm -f "$INSTALL_DIR/tray/tray-icon.png"',
      '  fi',
      'fi',
      '',
      'ARCH="$(uname -m)"',
      'MESH_TYPE=16',
      'if [ "$ARCH" = "arm64" ]; then MESH_TYPE=29; fi',
      '',
      'if [ -n "$MESH_SERVER_URL" ] && [ -n "$MESH_GROUP_ID" ]; then',
      `  curl ${curlTlsFlag}-fsSL "$MESH_SERVER_URL/meshsettings?id=$MESH_GROUP_ID" -o "$INSTALL_DIR/meshagent.msh" || true`,
      'fi',
      '',
      ...(vars.skipMeshAgentDownload
        ? ['# Companion-only deployment over live MeshCentral tunnel (leaving existing MeshAgent untouched)']
        : [
            `if [ -n "$MESH_SERVER_URL" ] && curl ${curlTlsFlag}-fsSL "$MESH_SERVER_URL/meshagents?id=$MESH_TYPE" -o "$INSTALL_DIR/meshagent"; then`,
            '  if [ -s "$INSTALL_DIR/meshagent" ]; then',
            '    chmod 755 "$INSTALL_DIR/meshagent"',
            ...(vars.isQuickSupport
              ? ['    "$INSTALL_DIR/meshagent" -connect >/dev/null 2>&1 &']
              : [
                  '    mkdir -p "$INSTALL_DIR/meshcore"',
                  '    if [ -s "$INSTALL_DIR/meshagent.msh" ]; then cp "$INSTALL_DIR/meshagent.msh" "$INSTALL_DIR/meshcore/meshagent.msh" && chmod 600 "$INSTALL_DIR/meshcore/meshagent.msh"; fi',
                  '    (cd "$INSTALL_DIR" && "$INSTALL_DIR/meshagent" -install --installPath="$INSTALL_DIR/meshcore") || true',
                  '    if [ -s "$INSTALL_DIR/meshagent.msh" ]; then cp "$INSTALL_DIR/meshagent.msh" "$INSTALL_DIR/meshcore/meshagent.msh" && chmod 600 "$INSTALL_DIR/meshcore/meshagent.msh"; fi'
                ]),
            '  fi',
            'elif [ -n "$MESH_SERVER_URL" ]; then',
            '  echo "[!] Could not download the optional MeshCentral agent; continuing with the standard agent only." >&2',
            'fi'
          ]),
      '',
      'json_esc_sh() {',
      '  printf "%s" "$1" | tr "\\r\\n\\t" "   " | sed \'s/\\\\/\\\\\\\\/g; s/"/\\\\"/g\'',
      '}',
      'json_str_field() {',
      '  printf "%s" "$1" | sed -n "s/.*\\"$2\\"[[:space:]]*:[[:space:]]*\\"\\([^\\"]*\\)\\".*/\\1/p" | head -n 1',
      '}',
      'HAVE_PYTHON3=0',
      'if { xcode-select -p >/dev/null 2>&1 || [ -x /opt/homebrew/bin/python3 ] || [ -x /usr/local/bin/python3 ] || [ -x /Library/Frameworks/Python.framework/Versions/Current/bin/python3 ]; } && python3 -c "import sys" </dev/null >/dev/null 2>&1; then',
      '  HAVE_PYTHON3=1',
      'fi',
      '',
      '# Attempt native universal macOS C++ binary first (supports WSS + HTTP fallback), retaining Python companion fallback',
      'USE_NATIVE_BIN=0',
      'BIN_DL_URL="$VITRINE_SERVER_URL/api/agent/binary?component=macos&arch=universal&token=$ENROLLMENT_TOKEN"',
      'TMP_AGENT="$INSTALL_DIR/vitrine-agent.new.$$"',
      'if vitrine_curl -fsSL "$BIN_DL_URL" -o "$TMP_AGENT" 2>/dev/null && [ -s "$TMP_AGENT" ]; then',
      '  chmod 755 "$TMP_AGENT"',
      '  if "$TMP_AGENT" --version >/dev/null 2>&1; then',
      '    mv -f "$TMP_AGENT" "$INSTALL_DIR/vitrine-agent"',
      '    USE_NATIVE_BIN=1',
      '  else',
      '    rm -f "$TMP_AGENT"',
      '  fi',
      'else',
      '  rm -f "$TMP_AGENT"',
      'fi',
      'if [ "$USE_NATIVE_BIN" = "0" ] && [ -s "$INSTALL_DIR/vitrine-agent" ]; then',
      '  chmod 755 "$INSTALL_DIR/vitrine-agent"',
      '  if "$INSTALL_DIR/vitrine-agent" --version >/dev/null 2>&1; then',
      '    USE_NATIVE_BIN=1',
      '  fi',
      'fi',
      'HELPER_DL_URL="$VITRINE_SERVER_URL/api/agent/binary?component=macos-helper&arch=universal&token=$ENROLLMENT_TOKEN"',
      'TMP_HELPER="$INSTALL_DIR/VitrineHelper.new.$$"',
      'if vitrine_curl -fsSL "$HELPER_DL_URL" -o "$TMP_HELPER" 2>/dev/null && [ -s "$TMP_HELPER" ]; then',
      '  chmod 755 "$TMP_HELPER"',
      '  if "$TMP_HELPER" --version >/dev/null 2>&1; then',
      '    mv -f "$TMP_HELPER" "$INSTALL_DIR/VitrineHelper"',
      '  else',
      '    rm -f "$TMP_HELPER"',
      '  fi',
      'else',
      '  rm -f "$TMP_HELPER"',
      'fi',
      '',
      'HOSTNAME_VAL="$(scutil --get LocalHostName 2>/dev/null || hostname)"',
      'OS_VER="macOS $(sw_vers -productVersion 2>/dev/null || uname -r)"',
      'DEF_IFACE="$(route -n get default 2>/dev/null | awk \'/interface:/ {print $2; exit}\')"',
      'IP_ADDR="$(ipconfig getifaddr "${DEF_IFACE:-en0}" 2>/dev/null || echo "")"',
      'MAC_ADDR="$(ifconfig "${DEF_IFACE:-en0}" 2>/dev/null | awk \'/ether / {print $2; exit}\')"',
      'HW_ENROLL_JSON="{}"',
      'if [ "$USE_NATIVE_BIN" = "1" ]; then',
      '  HW_ENROLL_JSON="$("$INSTALL_DIR/vitrine-agent" --print-enroll-hw 2>/dev/null || echo \'{}\')"',
      'fi',
      'if ! { [ -s "$INSTALL_DIR/agent-identity.json" ] && grep -Eq \'"(agentToken|agentAuthToken)"[[:space:]]*:[[:space:]]*"[^"]+"\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null; }; then',
      '  if [ "$HAVE_PYTHON3" = "1" ]; then',
      '    ENROLL_JSON="$(python3 -c \'import json,sys; hw=json.loads(sys.argv[8]) if sys.argv[8].strip().startswith("{") else {}; d={"token":sys.argv[1],"enrollmentToken":sys.argv[1],"tenantId":sys.argv[2],"hostname":sys.argv[3],"osType":"macos","osVersion":sys.argv[4],"ipAddress":sys.argv[5] or "127.0.0.1","macAddress":sys.argv[6] or "","deviceId":sys.argv[7] or None,"trayThemeMode":sys.argv[10] or "system","agentVariant":sys.argv[9]}; d.update(hw); print(json.dumps(d))\' "$ENROLLMENT_TOKEN" "$TENANT_ID" "$HOSTNAME_VAL" "$OS_VER" "$IP_ADDR" "$MAC_ADDR" ' + quoteBashLiteral(vars.targetDeviceId || '') + ' "$HW_ENROLL_JSON" "$( [ "$USE_NATIVE_BIN" = "1" ] && echo "macos-native" || echo "macos-python" )" "$TRAY_THEME")"',
      '    if ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | vitrine_curl -fsSL -X POST "$VITRINE_SERVER_URL/api/agent/enroll" -H "Content-Type: application/json" --data-binary @- 2>/dev/null)"; then',
      '      python3 - "$ENROLL_RESP" "$VITRINE_SERVER_URL" "$TENANT_ID" "$INSTALL_DIR/agent-identity.json" "$CURL_TLS_FLAG" "$SERVICE_SLUG" <<\'PYEOF\'',
      'import json, os, sys',
      'r = json.loads(sys.argv[1])',
      'tok = r.get("agentToken") or r.get("agentAuthToken")',
      'if tok:',
      '    fd = os.open(sys.argv[4], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)',
      '    with os.fdopen(fd, "w") as f:',
      '        json.dump({',
      '            "deviceId": r.get("deviceId"),',
      '            "agentToken": tok,',
      '            "agentAuthToken": tok,',
      '            "vitrineServerUrl": sys.argv[2],',
      '            "tenantId": sys.argv[3],',
      '            "insecureTls": sys.argv[5] == "--insecure",',
      '            "serviceSlug": sys.argv[6]',
      '        }, f)',
      'PYEOF',
      '    fi',
      '  else',
      `    TARGET_DEV_VAL=${quoteBashLiteral(vars.targetDeviceId || '')}`,
      '    MAC_VAR_VAL="$( [ "$USE_NATIVE_BIN" = "1" ] && echo "macos-native" || echo "macos-python" )"',
      '    E_DEV_JSON="null"',
      '    if [ -n "$TARGET_DEV_VAL" ]; then E_DEV_JSON="\\"$(json_esc_sh "$TARGET_DEV_VAL")\\""; fi',
      '    E_BASE=$(printf \'{"token":"%s","enrollmentToken":"%s","tenantId":"%s","hostname":"%s","osType":"macos","osVersion":"%s","ipAddress":"%s","macAddress":"%s","deviceId":%s,"trayThemeMode":"%s","agentVariant":"%s"\' "$(json_esc_sh "$ENROLLMENT_TOKEN")" "$(json_esc_sh "$ENROLLMENT_TOKEN")" "$(json_esc_sh "$TENANT_ID")" "$(json_esc_sh "$HOSTNAME_VAL")" "$(json_esc_sh "$OS_VER")" "$(json_esc_sh "${IP_ADDR:-127.0.0.1}")" "$(json_esc_sh "$MAC_ADDR")" "$E_DEV_JSON" "$(json_esc_sh "${TRAY_THEME:-system}")" "$(json_esc_sh "$MAC_VAR_VAL")")',
      '    HW_INNER="$(printf "%s" "$HW_ENROLL_JSON" | tr -d "\\r\\n" | sed -n \'s/^[[:space:]]*{\\(.*\\)}[[:space:]]*$/\\1/p\')"',
      '    if [ -n "$HW_INNER" ]; then ENROLL_JSON="${E_BASE},${HW_INNER}}"; else ENROLL_JSON="${E_BASE}}"; fi',
      '    if ENROLL_RESP="$(printf "%s" "$ENROLL_JSON" | vitrine_curl -fsSL -X POST "$VITRINE_SERVER_URL/api/agent/enroll" -H "Content-Type: application/json" --data-binary @- 2>/dev/null)" && [ -n "$ENROLL_RESP" ]; then',
      '      R_TOK="$(json_str_field "$ENROLL_RESP" "agentToken")"',
      '      [ -z "$R_TOK" ] && R_TOK="$(json_str_field "$ENROLL_RESP" "agentAuthToken")"',
      '      R_DEV="$(json_str_field "$ENROLL_RESP" "deviceId")"',
      '      if [ -n "$R_TOK" ] && [ -n "$R_DEV" ]; then',
      '        INSEC_JSON="false"; [ "$CURL_TLS_FLAG" = "--insecure" ] && INSEC_JSON="true"',
      '        TMP_ID="$INSTALL_DIR/agent-identity.json.tmp.$$"',
      '        (umask 077 && printf \'{"deviceId":"%s","agentToken":"%s","agentAuthToken":"%s","vitrineServerUrl":"%s","tenantId":"%s","insecureTls":%s,"serviceSlug":"%s"}\' "$(json_esc_sh "$R_DEV")" "$(json_esc_sh "$R_TOK")" "$(json_esc_sh "$R_TOK")" "$(json_esc_sh "$VITRINE_SERVER_URL")" "$(json_esc_sh "$TENANT_ID")" "$INSEC_JSON" "$(json_esc_sh "$SERVICE_SLUG")" > "$TMP_ID")',
      '        chmod 600 "$TMP_ID" && mv -f "$TMP_ID" "$INSTALL_DIR/agent-identity.json"',
      '      fi',
      '    fi',
      '  fi',
      'fi',
      ...(vars.isQuickSupport
        ? []
        : [
          'if [ "${EUID:-$(id -u)}" -eq 0 ] && [ "$LAPS_AUTO_CREATE" = "1" ] && [ -s "$INSTALL_DIR/agent-identity.json" ]; then',
          '  if [ "$HAVE_PYTHON3" = "1" ]; then',
          '    LAPS_DEV_ID="$(python3 -c \'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("deviceId") or "")\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
          '    LAPS_AG_TOK="$(python3 -c \'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("agentToken") or d.get("agentAuthToken") or "")\' "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
          '  else',
          '    ID_RAW="$(cat "$INSTALL_DIR/agent-identity.json" 2>/dev/null || true)"',
          '    LAPS_DEV_ID="$(json_str_field "$ID_RAW" "deviceId")"',
          '    LAPS_AG_TOK="$(json_str_field "$ID_RAW" "agentToken")"',
          '    [ -z "$LAPS_AG_TOK" ] && LAPS_AG_TOK="$(json_str_field "$ID_RAW" "agentAuthToken")"',
          '  fi',
          '  if [ -n "$LAPS_DEV_ID" ] && [ -n "$LAPS_AG_TOK" ]; then',
          '    INIT_PASS="$(head -c 24 /dev/urandom | base64 | tr -dc "A-Za-z0-9" | head -c 24)!9vR"',
          '    ESCROW_JSON=$(printf \'{"deviceId":"%s","accountName":"%s","password":"%s"}\' "$(json_esc_sh "$LAPS_DEV_ID")" "$(json_esc_sh "$LAPS_USER")" "$(json_esc_sh "$INIT_PASS")")',
          '    CURL_CFG="$(umask 077 && mktemp /tmp/.vitrine-laps-XXXXXX)"',
          '    printf \'header = "x-vitrine-agent-token: %s"\\n\' "$LAPS_AG_TOK" > "$CURL_CFG"',
          '    ESCROW_CODE="$(printf "%s" "$ESCROW_JSON" | vitrine_curl -sS -o /dev/null -w "%{http_code}" --max-time 15 -X POST -K "$CURL_CFG" -H "Content-Type: application/json" --data-binary @- "$VITRINE_SERVER_URL/api/agent/laps-escrow" 2>/dev/null || echo 000)"',
          '    rm -f "$CURL_CFG"',
          '    case "$ESCROW_CODE" in',
          '      200|201|204)',
          '        if ! id "$LAPS_USER" >/dev/null 2>&1; then',
          '          sysadminctl -addUser "$LAPS_USER" -fullName "$BRAND_NAME Managed Admin" -admin >/dev/null 2>&1 || true',
          '        fi',
          '        if id "$LAPS_USER" >/dev/null 2>&1; then',
          '          dseditgroup -o edit -a "$LAPS_USER" -t user admin 2>/dev/null || true',
          '          PW_SET=0',
          '          if [ -x /usr/bin/expect ]; then',
          '            VITRINE_LAPS_USER="$LAPS_USER" VITRINE_LAPS_PASS="$INIT_PASS" /usr/bin/expect <<\'EXPEOF\' >/dev/null 2>&1 && PW_SET=1 || true',
          'set timeout 15',
          'spawn /usr/bin/dscl . -passwd "/Users/$env(VITRINE_LAPS_USER)"',
          'expect {',
          '  -re "New Password:" { send -- "$env(VITRINE_LAPS_PASS)\\r"; exp_continue }',
          '  eof {}',
          '}',
          'lassign [wait] _p _sp _os code',
          'exit $code',
          'EXPEOF',
          '          elif [ "$HAVE_PYTHON3" = "1" ]; then',
          '            VITRINE_LAPS_USER="$LAPS_USER" VITRINE_LAPS_PASS="$INIT_PASS" python3 - <<\'PYPWE\' >/dev/null 2>&1 && PW_SET=1 || true',
          'import os, pty, select, time',
          'u = os.environ["VITRINE_LAPS_USER"]; pw = os.environ["VITRINE_LAPS_PASS"]',
          'pid, fd = pty.fork()',
          'if pid == 0:',
          '    os.execv("/usr/bin/dscl", ["/usr/bin/dscl", ".", "-passwd", f"/Users/{u}"])',
          'buf = b""',
          'for _ in range(40):',
          '    r, _, _ = select.select([fd], [], [], 0.25)',
          '    if not r: continue',
          '    try: chunk = os.read(fd, 4096)',
          '    except Exception: break',
          '    if not chunk: break',
          '    buf += chunk',
          '    if b"Password:" in buf or b"password:" in buf:',
          '        os.write(fd, (pw + "\\n").encode()); break',
          '_, st = os.waitpid(pid, 0)',
          'os.close(fd)',
          'raise SystemExit(os.waitstatus_to_exitcode(st) if hasattr(os, "waitstatus_to_exitcode") else (st >> 8))',
          'PYPWE',
          '          fi',
          '          if [ "$PW_SET" = "0" ]; then echo "[!] WARNING: Could not set macOS LAPS password cleanly via interactive dscl without argv exposure." >&2; fi',
          '        fi',
          '        ;;',
          '      409)',
          '        echo "[*] LAPS local account \'$LAPS_USER\' left unchanged (already escrowed or disabled by policy)."',
          '        ;;',
          '      401|403)',
          '        echo "[!] WARNING: LAPS escrow failed (HTTP $ESCROW_CODE); existing agent-identity.json credentials were rejected by this server (remove stale agent-identity.json and reinstall if migrating servers). Local account \'$LAPS_USER\' was not modified." >&2',
          '        ;;',
          '      *)',
          '        echo "[!] WARNING: LAPS escrow failed (HTTP $ESCROW_CODE); local account \'$LAPS_USER\' was not modified." >&2',
          '        ;;',
          '    esac',
          '    INIT_PASS=""',
          '    ESCROW_JSON=""',
          '  fi',
          'fi'
          ]),
      '',
      '# Write Python3 macOS Companion Worker (Telemetry, Unified Task Runner, WoL Relay & Self-Uninstall)',
      'cat > "$INSTALL_DIR/vitrine-companion.py" <<\'PYMAC\'',
      '#!/usr/bin/env python3',
      'import base64, getpass, hashlib, json, os, platform, pwd, re, shlex, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request',
      '',
      'BASE_DIR = os.path.dirname(os.path.abspath(__file__))',
      'ID_PATH = os.path.join(BASE_DIR, "agent-identity.json")',
      'UPDATE_KEY_PATH = os.path.join(BASE_DIR, "update-signing-key")',
      'PARAM_KEY_RE = re.compile(r"^(?:VITRINE_PARAM_[A-Z0-9_]+|V_(?:RESTIC_PW|AWS_KEY|AWS_SECRET|SMB_USER|SMB_PASS|REST_AUTH|SFTP_KEY|AZURE_KEY|B2_KEY))$")',
      'SAFE_ACC_RE = re.compile(r"^[a-zA-Z0-9._-]{1,20}$")',
      '',
      '_ED_Q = (1 << 255) - 19',
      '_ED_L = (1 << 252) + 27742317777372353535851937790883648493',
      '_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q',
      '_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)',
      'def _ed_xr(y):',
      '    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)',
      '    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)',
      '    if (x * x - xx) % _ED_Q != 0: x = (x * _ED_I) % _ED_Q',
      '    if x % 2 != 0: x = _ED_Q - x',
      '    return x',
      '_ED_GY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q',
      '_ED_G = (_ed_xr(_ED_GY), _ED_GY, 1, (_ed_xr(_ED_GY) * _ED_GY) % _ED_Q)',
      'def _ed_add(P, Q):',
      '    A = ((P[1] - P[0]) * (Q[1] - Q[0])) % _ED_Q',
      '    B = ((P[1] + P[0]) * (Q[1] + Q[0])) % _ED_Q',
      '    C = (2 * P[3] * Q[3] * _ED_D) % _ED_Q',
      '    D = (2 * P[2] * Q[2]) % _ED_Q',
      '    E, F, G, H = (B - A) % _ED_Q, (D - C) % _ED_Q, (D + C) % _ED_Q, (B + A) % _ED_Q',
      '    return ((E * F) % _ED_Q, (G * H) % _ED_Q, (F * G) % _ED_Q, (E * H) % _ED_Q)',
      'def _ed_mul(P, e):',
      '    R = (0, 1, 1, 0)',
      '    while e > 0:',
      '        if e & 1: R = _ed_add(R, P)',
      '        P = _ed_add(P, P)',
      '        e >>= 1',
      '    return R',
      'def _ed_dec(b):',
      '    y = int.from_bytes(b, "little")',
      '    s = y >> 255',
      '    y &= (1 << 255) - 1',
      '    if y >= _ED_Q: return None',
      '    xx = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)) % _ED_Q',
      '    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)',
      '    if (x * x - xx) % _ED_Q != 0: x = (x * _ED_I) % _ED_Q',
      '    if (x * x - xx) % _ED_Q != 0: return None',
      '    if x == 0 and s: return None',
      '    if (x & 1) != s: x = _ED_Q - x',
      '    return (x, y, 1, (x * y) % _ED_Q)',
      'def _ed_enc(P):',
      '    zi = pow(P[2], _ED_Q - 2, _ED_Q)',
      '    return (((P[1] * zi) % _ED_Q) | ((((P[0] * zi) % _ED_Q) & 1) << 255)).to_bytes(32, "little")',
      'def pin_update_key_if_unset(key_b64):',
      '    val = str(key_b64 or "").strip()',
      '    if not val or os.path.exists(UPDATE_KEY_PATH): return',
      '    try:',
      '        if len(base64.b64decode(val, validate=True)) != 32: return',
      '        fd_k = os.open(UPDATE_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)',
      '        with os.fdopen(fd_k, "w", encoding="utf-8") as fk: fk.write(val + "\\n")',
      '    except Exception: pass',
      'def verify_ota_sig(sig_b64, sha_hex, ver, auth_signed):',
      '    if not os.path.exists(UPDATE_KEY_PATH): return True',
      '    try:',
      '        pk = base64.b64decode(open(UPDATE_KEY_PATH, "r", encoding="utf-8").read().strip(), validate=True)',
      '        sig = base64.b64decode(str(sig_b64 or "").strip(), validate=True)',
      '        if len(pk) != 32 or len(sig) != 64: return False',
      '        S = int.from_bytes(sig[32:], "little")',
      '        if S >= _ED_L: return False',
      '        A, R = _ed_dec(pk), _ed_dec(sig[:32])',
      '        if A is None or R is None: return False',
      '        msg = f"vitrine-ota-v1\\n{str(sha_hex).strip().lower()}\\n{str(ver).strip()}\\n{1 if auth_signed else 0}".encode("utf-8")',
      '        h = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _ED_L',
      '        return _ed_enc(_ed_mul(_ED_G, S)) == _ed_enc(_ed_add(R, _ed_mul(A, h)))',
      '    except Exception: return False',
      '',
      'def get_console_user_uid():',
      '    try:',
      '        p_who = subprocess.run(["stat", "-f", "%Su", "/dev/console"], capture_output=True, text=True, timeout=3)',
      '        console_u = (p_who.stdout or "").strip()',
      '        if console_u and console_u not in ("root", "loginwindow"):',
      '            return console_u, pwd.getpwnam(console_u).pw_uid',
      '    except Exception:',
      '        pass',
      '    return "", None',
      '',
      'def run_osascript_console(osa_args, timeout=10, script_stdin=None):',
      '    cmd = ["osascript"] + osa_args',
      '    if os.geteuid() == 0:',
      '        _u, console_uid = get_console_user_uid()',
      '        if console_uid is None:',
      '            raise RuntimeError("No active non-root console GUI session")',
      '        cmd = ["launchctl", "asuser", str(console_uid), "osascript"] + osa_args',
      '    return subprocess.run(cmd, input=script_stdin, capture_output=True, text=True, timeout=timeout)',
      '',
      'def post_json(url, payload, token, insecure=False):',
      '    data = json.dumps(payload).encode("utf-8")',
      '    req = urllib.request.Request(url, data=data, method="POST")',
      '    req.add_header("Content-Type", "application/json")',
      '    req.add_header("x-vitrine-agent-token", token)',
      '    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()',
      '    with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:',
      '        return json.loads(resp.read().decode("utf-8"))',
      '',
      'def send_chat(ident, message):',
      '    token = ident.get("agentToken") or ident.get("agentAuthToken")',
      '    srv = (ident.get("vitrineServerUrl") or "").rstrip("/")',
      '    if not token or not srv:',
      '        return',
      '    post_json(f"{srv}/api/agent/chat", {',
      '        "deviceId": ident.get("deviceId"),',
      '        "sender": getpass.getuser(),',
      '        "message": str(message)',
      '    }, token, bool(ident.get("insecureTls")))',
      '',
      'def collect_metrics(device_id=None):',
      '    cpu_pct = 10',
      '    try:',
      '        load1 = os.getloadavg()[0]',
      '        cores = max(1, os.cpu_count() or 1)',
      '        cpu_pct = min(100, max(1, int(round((load1 / cores) * 100))))',
      '    except Exception:',
      '        pass',
      '    ram_pct = 30',
      '    ram_total_gb = 16.0',
      '    ram_used_gb = 4.8',
      '    try:',
      '        total_bytes = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip())',
      '        vm_out = subprocess.check_output(["vm_stat"], text=True, timeout=3)',
      '        page_size = 4096',
      '        m_ps = re.search(r"page size of (\\d+) bytes", vm_out)',
      '        if m_ps:',
      '            page_size = int(m_ps.group(1))',
      '        free_pages = 0',
      '        for key in ("Pages free", "Pages speculative"):',
      '            m_pg = re.search(rf"{key}:\\s+(\\d+)\\.", vm_out)',
      '            if m_pg:',
      '                free_pages += int(m_pg.group(1))',
      '        used_bytes = max(0, total_bytes - (free_pages * page_size))',
      '        if total_bytes > 0:',
      '            ram_total_gb = round(total_bytes / (1024.0 ** 3), 2)',
      '            ram_used_gb = round(used_bytes / (1024.0 ** 3), 2)',
      '            ram_pct = min(100, max(1, int(round((used_bytes / total_bytes) * 100))))',
      '    except Exception:',
      '        pass',
      '    disk_pct = 25',
      '    disk_total_gb = 256.0',
      '    disk_free_gb = 180.0',
      '    try:',
      '        st = os.statvfs("/")',
      '        if st.f_blocks > 0:',
      '            disk_pct = min(100, max(1, int(round(((st.f_blocks - st.f_bavail) / st.f_blocks) * 100))))',
      '            disk_total_gb = round((st.f_blocks * st.f_frsize) / (1024.0 ** 3), 2)',
      '            disk_free_gb = round((st.f_bavail * st.f_frsize) / (1024.0 ** 3), 2)',
      '    except Exception:',
      '        pass',
      '    os_ver = f"macOS {platform.mac_ver()[0] or platform.release()}"',
      '    mac_model = ""; has_battery = False; is_vm = False',
      '    try:',
      '        mac_model = subprocess.check_output(["sysctl", "-n", "hw.model"], text=True, timeout=2).strip()',
      '    except Exception: pass',
      '    try:',
      '        batt_out = subprocess.check_output(["pmset", "-g", "batt"], text=True, timeout=2)',
      '        has_battery = "InternalBattery" in batt_out',
      '    except Exception: pass',
      '    try:',
      '        vmm = subprocess.check_output(["sysctl", "-n", "kern.hv_vmm_present"], text=True, timeout=2).strip()',
      '        if vmm == "1": is_vm = True',
      '    except Exception: pass',
      '    if "virtualmac" in mac_model.lower() or "vmware" in mac_model.lower() or "parallels" in mac_model.lower(): is_vm = True',
      '    hw_sys = {"manufacturer": "Apple Inc.", "model": mac_model, "hasBattery": has_battery, "isVirtualMachine": is_vm, "osProductType": "server" if mac_model.lower().startswith("xserve") else "workstation"}',
      '    fv_active = False',
      '    try:',
      '        fv = subprocess.run(["fdesetup", "isactive"], capture_output=True, text=True, timeout=4)',
      '        fv_active = fv.returncode == 0 or "true" in (fv.stdout or "").lower()',
      '    except Exception:',
      '        pass',
      '    # XProtect ships with every Mac; it is not a managed EDR/AV, so do not report it as one.',
      '    edr_status = "Built-in only" if os.path.exists("/Library/Apple/System/Library/CoreServices/XProtect.bundle") else "Unmonitored"',
      '    reboot_req = bool(os.path.exists("/Library/Updates/ProductMetadata.plist") or os.path.exists("/var/db/.AppleUpgrade"))',
      '    uptime_sec = 0',
      '    try:',
      '        bt = subprocess.check_output(["sysctl", "-n", "kern.boottime"], text=True, timeout=3)',
      '        m_bt = re.search(r"sec\\s*=\\s*(\\d+)", bt)',
      '        if m_bt:',
      '            uptime_sec = max(0, int(time.time() - int(m_bt.group(1))))',
      '    except Exception:',
      '        pass',
      '    net_rx_mbps = 0.0',
      '    net_tx_mbps = 0.0',
      '    try:',
      '        def _read_mac_net():',
      '            rx = tx = 0',
      '            out_ns = subprocess.check_output(["netstat", "-ib"], text=True, timeout=4)',
      '            seen = set()',
      '            for ln in out_ns.splitlines()[1:]:',
      '                cols = ln.split()',
      '                if len(cols) >= 10 and not cols[0].startswith("lo") and cols[2].startswith("<Link#"):',
      '                    if cols[0] in seen: continue',
      '                    seen.add(cols[0])',
      '                    try:',
      '                        rx += int(cols[6]); tx += int(cols[9])',
      '                    except Exception:',
      '                        pass',
      '            return rx, tx',
      '        r1, t1 = _read_mac_net()',
      '        time.sleep(1.0)',
      '        r2, t2 = _read_mac_net()',
      '        net_rx_mbps = round(max(0, r2 - r1) * 8 / 1000000.0, 3)',
      '        net_tx_mbps = round(max(0, t2 - t1) * 8 / 1000000.0, 3)',
      '    except Exception:',
      '        pass',
      '    arp_neighbors = []',
      '    try:',
      '        arp_out = subprocess.check_output(["arp", "-an"], text=True, timeout=4)',
      '        for ln in arp_out.splitlines():',
      '            m = re.search(r"\\((\\d+\\.\\d+\\.\\d+\\.\\d+)\\)\\s+at\\s+([0-9a-fA-F:]{11,17})", ln)',
      '            if m and m.group(2).lower() != "ff:ff:ff:ff:ff:ff":',
      '                arp_neighbors.append({"ip": m.group(1), "mac": m.group(2).lower()})',
      '    except Exception:',
      '        pass',
      '    return {',
      '        "deviceId": device_id,',
      '        "hostname": socket.gethostname(),',
      '        "osType": "macos",',
      '        "osVersion": os_ver,',
      `        "companionVersion": "${APP_VERSION}-python",`,
      '        "cpuUsage": cpu_pct,',
      '        "ramUsage": ram_pct,',
      '        "ramUsedGb": ram_used_gb,',
      '        "ramTotalGb": ram_total_gb,',
      '        "diskUsage": disk_pct,',
      '        "diskFreeGb": disk_free_gb,',
      '        "diskTotalGb": disk_total_gb,',
      '        "netRxMbps": net_rx_mbps,',
      '        "netTxMbps": net_tx_mbps,',
      '        "uptimeSeconds": uptime_sec,',
      '        "edrStatus": edr_status,',
      '        "avStatus": edr_status,',
      '        "bitlockerEncrypted": fv_active,',
      '        "bitlockerStatus": "Encrypted" if fv_active else "Unencrypted",',
      '        "rebootPending": reboot_req,',
      '        "rebootRequired": reboot_req,',
      '        "hardwareDetails": {"system": hw_sys},',
      '        "arpNeighbors": arp_neighbors[:64]',
      '    }',
      '',
      'def execute_task(t, server_url, token, insecure, ident):',
      '    tid = str(t.get("id") or "")',
      '    uri_tid = urllib.parse.quote(tid, safe="")',
      '    ttype = t.get("type") or t.get("task_type") or ""',
      '    try:',
      '        payload = t.get("payload") if isinstance(t.get("payload"), dict) else json.loads(t.get("payload_json") or "{}")',
      '    except Exception:',
      '        payload = {}',
      '    if not isinstance(payload, dict):',
      '        payload = {}',
      '    exit_code = 0',
      '    stdout_str = ""',
      '    stderr_str = ""',
      '    if ttype == "self_uninstall":',
      '        try:',
      '            post_json(f"{server_url}/api/agent/tasks/{uri_tid}/result", {',
      '                "deviceId": ident.get("deviceId"),',
      '                "exitCode": 0,',
      '                "stdout": "Self-uninstall initiated",',
      '                "stderr": ""',
      '            }, token, insecure)',
      '        except Exception:',
      '            pass',
      '        acc = str(payload.get("lapsAccountName") or "")',
      '        act = str(payload.get("lapsAction") or "")',
      '        if SAFE_ACC_RE.match(acc):',
      '            if act == "remove_account":',
      '                subprocess.run(["sysadminctl", "-deleteUser", acc], capture_output=True)',
      '            elif act == "disable_account":',
      '                subprocess.run(["pwpolicy", "-u", acc, "-disableuser"], capture_output=True)',
      '        slug = re.sub(r"[^a-z0-9_-]", "", str(payload.get("serviceName") or ident.get("serviceSlug") or "vitrineagent").lower()) or "vitrineagent"',
      '        plist_path = f"/Library/LaunchDaemons/com.{slug}.companion.plist"',
      '        helper_plist = f"/Library/LaunchAgents/com.{slug}.helper.plist"',
      '        if not payload.get("preserveMeshAgent"):',
      '            mesh_bin = os.path.join(BASE_DIR, "meshagent")',
      '            if os.path.exists(mesh_bin):',
      '                subprocess.run([mesh_bin, "-uninstall"], capture_output=True)',
      '        _cu, c_uid = get_console_user_uid()',
      '        if c_uid is not None:',
      '            subprocess.run(["launchctl", "bootout", f"gui/{c_uid}/com.{slug}.helper"], capture_output=True)',
      '        subprocess.run(["pkill", "-x", "VitrineHelper"], capture_output=True)',
      '        if os.path.exists(helper_plist):',
      '            try:',
      '                os.remove(helper_plist)',
      '            except Exception:',
      '                pass',
      '        subprocess.run(["launchctl", "bootout", "system", plist_path], capture_output=True)',
      '        try:',
      '            if os.path.exists(plist_path):',
      '                os.remove(plist_path)',
      '            shutil.rmtree(BASE_DIR, ignore_errors=True)',
      '        except Exception:',
      '            pass',
      '        sys.exit(0)',
      '    try:',
      '        if ttype in ("script", "run_script", "patch_scan", "patch_install", "software_deploy", "backup_job"):',
      '            code = payload.get("code") or payload.get("command") or "echo ok"',
      '            env = os.environ.copy()',
      '            for k, v in (payload.get("env") or {}).items():',
      '                if isinstance(k, str) and PARAM_KEY_RE.match(k):',
      '                    env[k] = str(v)',
      '            timeout_s = max(5, min(3600, int(payload.get("timeoutSec") or 120)))',
      '            if payload.get("shell") == "python" or payload.get("language") == "python":',
      '                proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=timeout_s)',
      '            else:',
      '                shell_bin = "/bin/zsh" if os.path.exists("/bin/zsh") else "/bin/bash"',
      '                proc = subprocess.run([shell_bin, "-c", code], env=env, capture_output=True, text=True, timeout=timeout_s)',
      '            exit_code = proc.returncode',
      '            stdout_str = (proc.stdout or "")[-32000:]',
      '            stderr_str = (proc.stderr or "")[-16000:]',
      '        elif ttype == "wol_relay":',
      '            mac_hex = (payload.get("mac") or "").replace(":", "").replace("-", "").strip()',
      '            if len(mac_hex) == 12:',
      '                pkt = bytes.fromhex("FF" * 6 + mac_hex * 16)',
      '                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)',
      '                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)',
      '                s.sendto(pkt, (payload.get("broadcastIp") or "255.255.255.255", int(payload.get("port") or 9)))',
      '                s.close()',
      '                stdout_str = f"Magic packet relayed to {mac_hex}"',
      '            else:',
      '                exit_code = 1',
      '                stderr_str = "Invalid MAC address"',
      '        elif ttype in ("tray_notify", "reboot_prompt", "show_notice"):',
      '            title = str(payload.get("title") or "IT Support")',
      '            msg = str(payload.get("message") or "")',
      '            try:',
      '                run_osascript_console(["-e", "on run argv", "-e", "display notification (item 1 of argv) with title (item 2 of argv)", "-e", "end run", msg, title], timeout=5)',
      '            except Exception:',
      '                pass',
      '            stdout_str = "Notification delivered"',
      '        elif ttype == "elevate_session":',
      '            elev_action = str(payload.get("elevationAction") or "")',
      '            if elev_action == "promote_permanent_service":',
      '                cred = str(payload.get("credSource") or "end_user_uac")',
      '                admin_user = str(payload.get("adminUsername") or "").strip()',
      '                admin_pass = str(payload.get("adminPassword") or "")',
      '                try:',
      '                    promo = post_json(f"{server_url}/api/agent/quicksupport/promote", {"deviceId": ident.get("deviceId"), "osType": "macos"}, token, insecure)',
      '                    path = str((promo or {}).get("installerPath") or "")',
      '                    if not path.startswith("/"):',
      '                        raise RuntimeError("Server did not allow the permanent install")',
      '                    ctx_p = ssl._create_unverified_context() if insecure else ssl.create_default_context()',
      '                    with urllib.request.urlopen(server_url.rstrip("/") + path, timeout=60, context=ctx_p) as r_p:',
      '                        script = r_p.read(16 * 1024 * 1024)',
      '                    fd_s, script_path = tempfile.mkstemp(prefix="vitrine-permanent-", suffix=".sh")',
      '                    with os.fdopen(fd_s, "wb") as f_s:',
      '                        f_s.write(script)',
      '                    os.chmod(script_path, 0o700)',
      '                    try:',
      '                        if os.geteuid() == 0:',
      '                            rc = subprocess.run(["/bin/bash", script_path], capture_output=True, timeout=900).returncode',
      '                        elif cred == "end_user_uac" or not admin_user or not admin_pass:',
      '                            osa_cmd = "do shell script " + chr(34) + "bash " + shlex.quote(script_path) + chr(34) + " with administrator privileges\\n"',
      '                            osa = run_osascript_console(["-"], timeout=900, script_stdin=osa_cmd)',
      '                            rc = osa.returncode',
      '                        else:',
      '                            if any(ch in admin_user for ch in (chr(13), chr(10), chr(0))):',
      '                                raise RuntimeError("Invalid admin username")',
      '                            if chr(0) in admin_pass:',
      '                                raise RuntimeError("Invalid admin password")',
      '                            q = chr(34); bs = chr(92)',
      '                            au = admin_user.replace(bs, bs*2).replace(q, bs+q).replace(chr(13), "").replace(chr(10), "")',
      '                            ap = admin_pass.replace(bs, bs*2).replace(q, bs+q).replace(chr(13), bs+"r").replace(chr(10), bs+"n")',
      '                            osa_cmd = "do shell script " + q + "bash " + shlex.quote(script_path) + q + " user name " + q + au + q + " password " + q + ap + q + " with administrator privileges\\n"',
      '                            osa = run_osascript_console(["-"], timeout=900, script_stdin=osa_cmd)',
      '                            rc = osa.returncode',
      '                    finally:',
      '                        admin_pass = ""',
      '                        try: os.unlink(script_path)',
      '                        except Exception: pass',
      '                    if rc != 0:',
      '                        raise RuntimeError("Permanent install failed (exit %s)" % rc)',
      '                    def _cleanup_qs_helper():',
      '                        if BASE_DIR.rstrip("/").endswith("-quicksupport"):',
      '                            try: subprocess.run(["pkill", "-f", os.path.join(BASE_DIR, "VitrineHelper")], capture_output=True, timeout=3)',
      '                            except Exception: pass',
      '                            try: shutil.rmtree(BASE_DIR, ignore_errors=True)',
      '                            except Exception: pass',
      '                        os._exit(0)',
      '                    threading.Timer(5.0, _cleanup_qs_helper).start()',
      '                    stdout_str = "PROMOTED_PERMANENT_SERVICE: re-enrolled as a standard managed device"',
      '                except Exception as prom_err:',
      '                    exit_code = 1',
      '                    stderr_str = str(prom_err)',
      '            else:',
      '                stdout_str = "Companion service running under elevated LaunchDaemon context."',
      '        elif ttype == "self_update":',
      '            expected_sha = str(payload.get("sha256") or "").strip().lower()',
      '            dl_url = str(payload.get("downloadUrl") or payload.get("url") or "").strip()',
      '            if dl_url.startswith("/") and server_url:',
      '                dl_url = server_url.rstrip("/") + dl_url',
      '            srv_parsed = urllib.parse.urlparse(server_url)',
      '            dl_parsed = urllib.parse.urlparse(dl_url)',
      '            same_origin = (',
      '                dl_parsed.scheme in ("http", "https")',
      '                and dl_parsed.scheme == srv_parsed.scheme',
      '                and dl_parsed.netloc == srv_parsed.netloc',
      '                and ".." not in dl_parsed.path.split("/")',
      '            )',
      '            if len(expected_sha) != 64 or not re.fullmatch(r"[0-9a-f]{64}", expected_sha) or not dl_url or not same_origin:',
      '                exit_code = 1',
      '                stderr_str = "OTA update requires same-origin downloadUrl and valid 64-hex sha256."',
      '            elif not verify_ota_sig(payload.get("signature") or payload.get("updateSignature"), expected_sha, payload.get("targetVersion") or "3.6.0", bool(payload.get("signed"))):',
      '                exit_code = 1',
      '                stderr_str = "OTA Ed25519 signature verification failed against pinned update signing key."',
      '            else:',
      '                class _NoRedirect(urllib.request.HTTPRedirectHandler):',
      '                    def redirect_request(self, req, fp, code, msg, headers, newurl):',
      '                        return None',
      '                req_u = urllib.request.Request(dl_url, method="GET")',
      '                req_u.add_header("x-vitrine-agent-token", token)',
      '                ctx_u = ssl._create_unverified_context() if insecure else ssl.create_default_context()',
      '                opener_u = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx_u), _NoRedirect())',
      '                with opener_u.open(req_u, timeout=60) as r_u:',
      '                    raw_u = r_u.read(64 * 1024 * 1024)',
      '                actual_sha = hashlib.sha256(raw_u).hexdigest().lower()',
      '                macho_magics = (b"\\xfe\\xed\\xfa\\xce", b"\\xce\\xfa\\xed\\xfe", b"\\xfe\\xed\\xfa\\xcf", b"\\xcf\\xfa\\xed\\xfe", b"\\xca\\xfe\\xba\\xbe", b"\\xbe\\xba\\xfe\\xca")',
      '                if actual_sha != expected_sha:',
      '                    exit_code = 1',
      '                    stderr_str = f"OTA SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"',
      '                elif len(raw_u) < 4096 or raw_u[:4] not in macho_magics:',
      '                    exit_code = 1',
      '                    stderr_str = "OTA payload is not a valid macOS Mach-O executable."',
      '                else:',
      '                    target_bin = os.path.join(BASE_DIR, "vitrine-agent")',
      '                    tmp_bin = target_bin + ".ota.tmp"',
      '                    fd_u = os.open(tmp_bin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)',
      '                    with os.fdopen(fd_u, "wb") as f_u:',
      '                        f_u.write(raw_u)',
      '                    os.chmod(tmp_bin, 0o755)',
      '                    os.replace(tmp_bin, target_bin)',
      '                    slug = re.sub(r"[^a-z0-9_-]", "", str(ident.get("serviceSlug") or "vitrineagent").lower()) or "vitrineagent"',
      '                    plist_path = f"/Library/LaunchDaemons/com.{slug}.companion.plist"',
      '                    plist_xml = (',
      '                        \'<?xml version="1.0" encoding="UTF-8"?>\\n\'',
      '                        \'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\\n\'',
      '                        \'<plist version="1.0"><dict>\\n\'',
      '                        f"  <key>Label</key><string>com.{slug}.companion</string>\\n"',
      '                        f"  <key>ProgramArguments</key><array><string>{target_bin}</string></array>\\n"',
      '                        \'  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\\n\'',
      '                        f"  <key>StandardOutPath</key><string>/var/log/{slug}-companion.log</string>\\n"',
      '                        f"  <key>StandardErrorPath</key><string>/var/log/{slug}-companion.err.log</string>\\n"',
      '                        \'</dict></plist>\\n\'',
      '                    )',
      '                    if os.geteuid() == 0 and os.path.isdir("/Library/LaunchDaemons"):',
      '                        with open(plist_path + ".tmp", "w", encoding="utf-8") as pf:',
      '                            pf.write(plist_xml)',
      '                        os.chmod(plist_path + ".tmp", 0o644)',
      '                        os.replace(plist_path + ".tmp", plist_path)',
      '                        q_plist = shlex.quote(plist_path)',
      '                        subprocess.Popen(["/bin/sh", "-c", f"sleep 1; launchctl bootout system {q_plist} 2>/dev/null || true; launchctl bootstrap system {q_plist} 2>/dev/null || launchctl kickstart -k system/com.{slug}.companion 2>/dev/null || true"])',
      '                    stdout_str = f"Verified OTA payload ({actual_sha[:12]}), restarting into native binary"',
      '        elif ttype == "remote_consent_prompt":',
      '            req_id = str(payload.get("requestId") or "").strip()',
      '            req_by = str(payload.get("requestedBy") or payload.get("technician") or "Administrator").strip()',
      '            reason = str(payload.get("reason") or "Interactive remote support session").strip()',
      '            t_sec = max(5, min(300, int(payload.get("timeoutSec") or 30)))',
      '            t_act = "allow" if str(payload.get("timeoutAction") or "deny").lower() == "allow" else "deny"',
      '            skip_locked = bool(payload.get("skipWhenLocked", True))',
      '            is_locked = False',
      '            try:',
      '                console_u, _console_uid = get_console_user_uid()',
      '                if not console_u:',
      '                    is_locked = True',
      '                else:',
      '                    p_cg = subprocess.run([sys.executable, "-c", "import Quartz; d=Quartz.CGSessionCopyCurrentDictionary() or {}; print(1 if d.get(\\"CGSSessionScreenIsLocked\\") else 0)"], capture_output=True, text=True, timeout=3)',
      '                    if (p_cg.stdout or "").strip() == "1":',
      '                        is_locked = True',
      '            except Exception:',
      '                pass',
      '            decision = ""',
      '            auto_reason = ""',
      '            if skip_locked and is_locked:',
      '                decision = "approved"',
      '                auto_reason = "login_screen_or_locked"',
      '            else:',
      '                prompt_txt = f"{req_by} is requesting remote desktop access to this Mac.\\n\\nReason: {reason}\\n\\nDo you allow this session?"',
      '                try:',
      '                    p_osa = run_osascript_console([',
      '                        "-e", "on run argv",',
      '                        "-e", f"display dialog (item 1 of argv) buttons {{\\"Deny\\", \\"Allow\\"}} default button \\"Deny\\" with title (item 2 of argv) giving up after {t_sec}",',
      '                        "-e", "end run",',
      '                        prompt_txt, "Remote Support Consent"',
      '                    ], timeout=t_sec + 5)',
      '                    osa_out = (p_osa.stdout or "").strip()',
      '                    if "gave up:true" in osa_out:',
      '                        decision = "approved" if t_act == "allow" else "denied"',
      '                        auto_reason = "timeout"',
      '                    elif "button returned:Allow" in osa_out:',
      '                        decision = "approved"',
      '                    else:',
      '                        decision = "denied"',
      '                except Exception:',
      '                    decision = "approved" if t_act == "allow" else "denied"',
      '                    auto_reason = "prompt_unavailable"',
      '            if req_id:',
      '                post_json(f"{server_url}/api/agent/consent-response", {',
      '                    "deviceId": ident.get("deviceId"), "requestId": req_id,',
      '                    "decision": decision, "autoReason": auto_reason or None',
      '                }, token, insecure)',
      '            stdout_str = f"Consent {decision} ({auto_reason or \'user\'})"',
      '        else:',
      '            exit_code = 1',
      '            stderr_str = f"Unsupported task type for Python companion: {ttype}"',
      '    except Exception as exc:',
      '        exit_code = 1',
      '        stderr_str = str(exc)',
      '    try:',
      '        post_json(f"{server_url}/api/agent/tasks/{uri_tid}/result", {',
      '            "deviceId": ident.get("deviceId"),',
      '            "exitCode": exit_code,',
      '            "stdout": stdout_str,',
      '            "stderr": stderr_str,',
      '            "backupJobId": payload.get("backupJobId")',
      '        }, token, insecure)',
      '    except Exception:',
      '        pass',
      '',
      'def main():',
      '    if len(sys.argv) >= 3 and sys.argv[1] == "--chat":',
      '        if os.path.exists(ID_PATH):',
      '            with open(ID_PATH, "r") as f:',
      '                send_chat(json.load(f), sys.argv[2])',
      '        return',
      '    once = "--once" in sys.argv',
      '    while True:',
      '        try:',
      '            if os.path.exists(ID_PATH):',
      '                with open(ID_PATH, "r") as f:',
      '                    ident = json.load(f)',
      '                token = ident.get("agentToken") or ident.get("agentAuthToken")',
      '                srv = (ident.get("vitrineServerUrl") or "").rstrip("/")',
      '                insec = bool(ident.get("insecureTls"))',
      '                if token and srv:',
      '                    resp = post_json(f"{srv}/api/agent/checkin", collect_metrics(ident.get("deviceId")), token, insec)',
      '                    if isinstance(resp, dict):',
      '                        pin_update_key_if_unset(resp.get("updateSigningKey"))',
      '                    for task in (resp.get("tasks") or []):',
      '                        execute_task(task, srv, token, insec, ident)',
      '        except Exception:',
      '            pass',
      '        if once:',
      '            break',
      `        time.sleep(${sleepSec})`,
      '',
      'if __name__ == "__main__":',
      '    main()',
      'PYMAC',
      'chmod 700 "$INSTALL_DIR/vitrine-companion.py"',
      '',
      ...(vars.isQuickSupport
        ? [
            'if [ -x "$INSTALL_DIR/VitrineHelper" ]; then',
            '  nohup "$INSTALL_DIR/VitrineHelper" --base-dir "$INSTALL_DIR" >/dev/null 2>&1 &',
            'fi',
            'if [ "$USE_NATIVE_BIN" = "1" ]; then',
            '  nohup "$INSTALL_DIR/vitrine-agent" >/dev/null 2>&1 &',
            'elif [ "$HAVE_PYTHON3" = "1" ]; then',
            '  nohup python3 "$INSTALL_DIR/vitrine-companion.py" >/dev/null 2>&1 &',
            'else',
            '  echo "[-] macOS QuickSupport native agent unavailable and Python 3 is not installed." >&2',
            '  exit 1',
            'fi'
          ]
        : [
            `PLIST_PATH="/Library/LaunchDaemons/com.${safeService}.companion.plist"`,
            'if [ "$USE_NATIVE_BIN" = "1" ]; then',
            '  cat > "$PLIST_PATH" <<EOF',
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            '<plist version="1.0">',
            '<dict>',
            '  <key>Label</key>',
            `  <string>com.${safeService}.companion</string>`,
            '  <key>ProgramArguments</key>',
            '  <array>',
            '    <string>${INSTALL_DIR}/vitrine-agent</string>',
            '  </array>',
            '  <key>RunAtLoad</key>',
            '  <true/>',
            '  <key>KeepAlive</key>',
            '  <true/>',
            '  <key>StandardOutPath</key>',
            `  <string>/var/log/${safeService}-companion.log</string>`,
            '  <key>StandardErrorPath</key>',
            `  <string>/var/log/${safeService}-companion.err.log</string>`,
            '</dict>',
            '</plist>',
            'EOF',
            'else',
            '  cat > "$PLIST_PATH" <<EOF',
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            '<plist version="1.0">',
            '<dict>',
            '  <key>Label</key>',
            `  <string>com.${safeService}.companion</string>`,
            '  <key>ProgramArguments</key>',
            '  <array>',
            '    <string>/usr/bin/python3</string>',
            '    <string>${INSTALL_DIR}/vitrine-companion.py</string>',
            '  </array>',
            '  <key>RunAtLoad</key>',
            '  <true/>',
            '  <key>KeepAlive</key>',
            '  <true/>',
            '  <key>StandardOutPath</key>',
            `  <string>/var/log/${safeService}-companion.log</string>`,
            '  <key>StandardErrorPath</key>',
            `  <string>/var/log/${safeService}-companion.err.log</string>`,
            '</dict>',
            '</plist>',
            'EOF',
            'fi',
            'chmod 644 "$PLIST_PATH"',
            'chown root:wheel "$PLIST_PATH" 2>/dev/null || true',
            'launchctl bootout system "$PLIST_PATH" 2>/dev/null || true',
            'launchctl bootstrap system "$PLIST_PATH" 2>/dev/null || launchctl load -w "$PLIST_PATH" 2>/dev/null || nohup python3 "$INSTALL_DIR/vitrine-companion.py" >/dev/null 2>&1 &',
            'if [ -x "$INSTALL_DIR/VitrineHelper" ]; then',
            '  mkdir -p /Library/LaunchAgents',
            `  H_PLIST="/Library/LaunchAgents/com.${safeService}.helper.plist"`,
            '  cat > "$H_PLIST" <<HEOF',
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            '<plist version="1.0"><dict>',
            `  <key>Label</key><string>com.${safeService}.helper</string>`,
            '  <key>ProgramArguments</key><array>',
            '    <string>${INSTALL_DIR}/VitrineHelper</string>',
            '    <string>--base-dir</string>',
            '    <string>${INSTALL_DIR}</string>',
            '  </array>',
            '  <key>RunAtLoad</key><true/>',
            '  <key>KeepAlive</key><true/>',
            '</dict></plist>',
            'HEOF',
            '  chmod 644 "$H_PLIST"',
            '  chown root:wheel "$H_PLIST" 2>/dev/null || true',
            '  C_USER="$(stat -f%Su /dev/console 2>/dev/null || true)"',
            '  if [ -n "$C_USER" ] && [ "$C_USER" != "root" ] && [ "$C_USER" != "loginwindow" ]; then',
            '    C_UID="$(id -u "$C_USER" 2>/dev/null || true)"',
            '    if [ -n "$C_UID" ]; then',
            `      launchctl bootout "gui/$C_UID/com.${safeService}.helper" 2>/dev/null || true`,
            '      launchctl bootstrap "gui/$C_UID" "$H_PLIST" 2>/dev/null || true',
            `      launchctl kickstart -k "gui/$C_UID/com.${safeService}.helper" 2>/dev/null || true`,
            '    fi',
            '  fi',
            'fi'
          ]),
      '',
      'printf "[OK] %s macOS deployment completed.\\n" "$BRAND_NAME"'
    ];

    return lines.join('\n');
  }
}

export const installerGenerator = new InstallerGeneratorService();

export async function getOrBuildSignedMeshBinary(
  arch: 'x64' | 'arm64' | 'x86' = 'x64',
  allowSelfSignedTls = false
) {
  return installerGenerator.getOrBuildSignedMeshBinary(arch, allowSelfSignedTls);
}
