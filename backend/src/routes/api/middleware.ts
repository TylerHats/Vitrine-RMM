import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import fs from 'fs';
import path from 'path';
import net from 'net';
import tls from 'tls';
import crypto from 'crypto';
import { db, BRANDING_DIR_PATH } from '../../db/index.js';
import { deviceExecutor } from '../../services/agent/deviceExecutor.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { resolveEffectiveDevicePolicy } from '../../services/policy/index.js';
import { sanitizeAndSquareBrandingPng } from '../../services/agent/iconProcessor.js';
import {
  isModuleEnabled,
  isGlobalAdminUser,
  parseEnabledModules,
  requireModuleEnabled,
  type FeatureModuleKey
} from '../../services/modules/index.js';
import {
  maskSecretValue,
  validateOutboundHostSafety,
  computeAgentTokenHash,
  constantTimeEquals
} from '../../services/vault/index.js';
import { safeJsonParse } from '../../utils/json.js';
import { systemUpdaterService } from '../../services/updater/index.js';
export { safeJsonParse, constantTimeEquals };

export function sendApprovalBlockedResponse(
  reply: FastifyReply,
  evalRes: { approvalRequired?: boolean; request?: unknown; errorStatus?: number; errorMessage?: string },
  pendingMessage: string
) {
  if (evalRes.approvalRequired) {
    return reply.status(202).send({
      success: false,
      approvalRequired: true,
      approvalRequest: evalRes.request,
      message: pendingMessage
    });
  }
  return reply.status(evalRes.errorStatus || 403).send({
    success: false,
    error: evalRes.errorMessage || 'Dual-Control approval check failed.'
  });
}
import {
  isSuperAdminRole,
  isTechnicianOrAbove,
  canUserAccessTenant,
  hasUserPermission,
  extractAuthContext,
  getCachedSettingsRow,
  checkRateLimit
} from '../../services/auth/index.js';
import { getWarrantyApiConfigurationSummary } from '../../services/warranty/index.js';
import { configureRateLimitKeyResolvers } from './rateLimiting.js';

export function buildSafeContentDisposition(rawFilename: string): string {
  const cleaned =
    path
      .basename(String(rawFilename || 'download.bin'))
      .replace(/[\r\n"\\<>|?*:\0]/g, '_')
      .trim() || 'download.bin';
  const encoded = encodeURIComponent(cleaned);
  return `attachment; filename="${cleaned}"; filename*=UTF-8''${encoded}`;
}

export function resolveSafeRequestOriginParts(request: FastifyRequest): { proto: string; host: string } {
  const trustProxy = process.env.VITRINE_TRUST_PROXY === 'true';
  const fwdProto = trustProxy
    ? String(request.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase()
    : '';
  const proto = fwdProto === 'https' || fwdProto === 'http' ? fwdProto : request.protocol === 'https' ? 'https' : 'http';
  const rawHost = String((trustProxy ? request.headers['x-forwarded-host'] : '') || request.headers.host || 'localhost:8080')
    .split(',')[0]
    .trim();
  const host = /^[a-zA-Z0-9.:[\]-]+$/.test(rawHost) ? rawHost : 'localhost:8080';
  return { proto, host };
}

export function resolvePublicBaseUrl(request: FastifyRequest, settings?: { custom_domain?: string | null }): string {
  const rawCustom = String(settings?.custom_domain || '').trim().replace(/\/+$/, '');
  if (rawCustom) {
    const candidate = /^https?:\/\//i.test(rawCustom) ? rawCustom : `https://${rawCustom}`;
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.origin;
      }
    } catch {
      // Fall through to VITRINE_PUBLIC_URL / request headers on malformed custom_domain
    }
  }
  const publicEnv = String(process.env.VITRINE_PUBLIC_URL || '').trim();
  if (publicEnv && /^https?:\/\//i.test(publicEnv)) {
    try {
      const parsedEnv = new URL(publicEnv);
      if (parsedEnv.protocol === 'http:' || parsedEnv.protocol === 'https:') {
        return parsedEnv.origin;
      }
    } catch {}
  }
  const { proto, host } = resolveSafeRequestOriginParts(request);
  return `${proto}://${host}`;
}

export function resolveServerBaseOrigin(request: FastifyRequest): string | undefined {
  const row = getCachedSettingsRow<{ custom_domain?: string }>();
  const customDom = String(row?.custom_domain || '').trim();
  if (customDom) {
    return customDom.startsWith('http') ? customDom : `https://${customDom}`;
  }
  const { proto: protoHdr, host: hostHdr } = resolveSafeRequestOriginParts(request);
  return `${protoHdr}://${hostHdr}`;
}

export function isSameUrlOrigin(candidateUrl: string, storedUrl?: string | null): boolean {
  if (!storedUrl) return false;
  try {
    return new URL(candidateUrl.trim()).origin === new URL(storedUrl.trim()).origin;
  } catch {
    return false;
  }
}

export function isValidHttpOrBrandingLogoUrl(rawUrl: string): boolean {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || /[\x00-\x1f\x7f\\]/.test(trimmed)) return false;
  if (trimmed.startsWith('/branding/')) {
    if (trimmed.includes('..') || trimmed.startsWith('//')) return false;
    try {
      const parsed = new URL(trimmed, 'https://localhost.invalid');
      return parsed.origin === 'https://localhost.invalid' && parsed.pathname.startsWith('/branding/');
    } catch {
      return false;
    }
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function isValidOutboundHttpUrl(rawUrl: string): boolean {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function extractHostFromAddress(rawTarget: string): string | null {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed) return null;
  if (trimmed.includes('://')) {
    try {
      const host = new URL(trimmed).hostname.replace(/^\[|\]$/g, '');
      return host || null;
    } catch {
      return null;
    }
  }
  if (trimmed.startsWith('[')) {
    const endBracket = trimmed.indexOf(']');
    if (endBracket <= 1) return null;
    return trimmed.slice(1, endBracket);
  }
  if (net.isIP(trimmed) !== 0) {
    return trimmed;
  }
  const hostOnly = trimmed.split(':')[0]?.trim();
  return hostOnly || null;
}

export function sanitizeDeviceRowForResponse(row: any): any {
  if (!row) return row;
  const copy = { ...row };
  copy.has_bitlocker_key = Boolean(copy.bitlocker_key && String(copy.bitlocker_key).trim() !== '');
  copy.has_os_product_key = Boolean(copy.os_product_key_encrypted && String(copy.os_product_key_encrypted).trim() !== '');
  copy.has_amt_mebx_password = Boolean(copy.amt_mebx_password_encrypted && String(copy.amt_mebx_password_encrypted).trim() !== '');
  delete copy.bitlocker_key;
  delete copy.os_product_key_encrypted;
  delete copy.amt_mebx_password_encrypted;
  delete copy.agent_auth_token;
  delete copy.agent_token_hash;
  return copy;
}

export function sanitizeSettingsRowForResponse(row: any): any {
  if (!row) return row;
  const copy = { ...row };
  const secretCols = [
    'meshcentral_api_token',
    'smtp_pass',
    'itflow_api_key',
    'totp_secret',
    'backup_encryption_passphrase',
    'backup_offsite_access_key',
    'backup_offsite_secret_key',
    'oidc_client_secret',
    'psa_webhook_secret',
    'agent_enrollment_secret',
    'code_signing_api_key',
    'amt_mps_tls_key_encrypted',
    'warranty_dell_client_secret_encrypted',
    'warranty_lenovo_api_key_encrypted',
    'warranty_hp_api_key_encrypted',
    'warranty_hp_api_secret_encrypted',
    'warranty_ms_client_secret_encrypted',
    'cve_nvd_api_key_encrypted'
  ];
  for (const col of secretCols) {
    copy[col] = maskSecretValue(copy[col]);
  }
  copy.has_amt_mps_tls_key = Boolean(row.amt_mps_tls_key_encrypted && String(row.amt_mps_tls_key_encrypted).trim() !== '');
  copy.cve_nvd_api_key_configured = Boolean(row.cve_nvd_api_key_encrypted && String(row.cve_nvd_api_key_encrypted).trim() !== '');
  copy.warranty_ms_configured = Boolean(
    row.warranty_ms_tenant_id && row.warranty_ms_client_id && row.warranty_ms_client_secret_encrypted
  );
  delete copy.amt_mps_tls_key_encrypted;
  delete copy.warranty_dell_client_secret_encrypted;
  delete copy.warranty_lenovo_api_key_encrypted;
  delete copy.warranty_hp_api_key_encrypted;
  delete copy.warranty_hp_api_secret_encrypted;
  delete copy.warranty_ms_client_secret_encrypted;
  delete copy.cve_nvd_api_key_encrypted;
  const warrantySummary = getWarrantyApiConfigurationSummary();
  Object.assign(copy, warrantySummary);
  copy.warranty_dell_configured = warrantySummary.dellConfigured;
  copy.warranty_lenovo_configured = warrantySummary.lenovoConfigured;
  copy.warranty_hp_configured = warrantySummary.hpConfigured;
  copy.warrantyApiConfig = warrantySummary;
  copy.itflow_allow_self_signed = Boolean(row.itflow_allow_self_signed);
  copy.quicksupport_require_tech_code = Boolean(row.quicksupport_require_tech_code);
  copy.tls_cert_pin_enabled = Boolean(row.tls_cert_pin_enabled);
  copy.tls_cert_pin_sha256 = String(row.tls_cert_pin_sha256 || '');
  copy.tls_cert_pin_backup_sha256 = String(row.tls_cert_pin_backup_sha256 || '');
  copy.scim_enabled = Boolean(row.scim_enabled);
  copy.scim_token_configured = Boolean(row.scim_token_hash);
  delete copy.scim_token_hash;
  copy.passkeys_enabled = row.passkeys_enabled === undefined || row.passkeys_enabled === null ? true : Boolean(row.passkeys_enabled);
  copy.h264_streaming_enabled = row.h264_streaming_enabled === undefined || row.h264_streaming_enabled === null ? true : Boolean(row.h264_streaming_enabled);
  copy.media_hw_accel_mode = String(row.media_hw_accel_mode || 'auto');
  copy.media_preferred_codec = String(row.media_preferred_codec || 'auto');
  copy.oidc_stepup_acr_values = String(row.oidc_stepup_acr_values || '');
  copy.meshcentral_connected = 0;
  copy.backup_key_acknowledged = Boolean(copy.backup_key_acknowledged);
  copy.enabled_modules = parseEnabledModules(copy.enabled_modules_json);
  if (copy.mesh_external_delete_prompt === 1 || copy.mesh_external_delete_prompt === '1') {
    copy.mesh_external_delete_prompt = 'prompt';
  } else if (copy.mesh_external_delete_prompt === 0 || copy.mesh_external_delete_prompt === '0') {
    copy.mesh_external_delete_prompt = 'auto_unassigned';
  }
  return copy;
}

export function sanitizeUserRowForResponse(row: any): any {
  if (!row) return row;
  const copy = { ...row };
  const hasLocalPassword = Boolean(String(row.password_hash || '').trim());
  copy.has_local_password = hasLocalPassword;
  copy.sso_only = !hasLocalPassword;
  copy.totp_enabled = Boolean(copy.totp_enabled);
  delete copy.password_hash;
  delete copy.totp_secret;
  delete copy.recovery_codes_json;
  delete copy.last_totp_step;
  return copy;
}

export function ensureDeviceTenantAccess(
  req: FastifyRequest,
  reply: FastifyReply,
  deviceId: string
): { allowed: boolean; device?: any } {
  const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(deviceId) as any;
  if (!dev) {
    reply.status(404).send({ error: 'Device not found' });
    return { allowed: false };
  }
  if (!canUserAccessTenant(req.auth?.user, dev.tenant_id)) {
    reply.status(403).send({ error: 'Forbidden: insufficient tenant permissions for this endpoint' });
    return { allowed: false };
  }
  return { allowed: true, device: dev };
}

export function requireStepUpMfaIfEnforced(
  req: FastifyRequest,
  reply: FastifyReply,
  deviceId?: string | null
): boolean {
  let mfaRequired = true;
  if (deviceId) {
    try {
      const eff = resolveEffectiveDevicePolicy(deviceId);
      mfaRequired = Boolean(eff.requireMfaForSecrets);
    } catch {
      mfaRequired = true;
    }
  } else {
    const globalPol = db
      .prepare("SELECT require_mfa_for_secrets FROM policies WHERE tier = 'global' LIMIT 1")
      .get() as { require_mfa_for_secrets?: number } | undefined;
    mfaRequired = Boolean(globalPol?.require_mfa_for_secrets ?? 1);
  }

  if (mfaRequired && !req.auth?.mfaVerified) {
    reply.status(403).send({
      error: 'Two-factor authentication verification is required to access protected vault secrets.',
      code: 'MFA_REQUIRED',
      mfaRequired: true,
      // SSO sessions confirm with the identity provider (GET /api/auth/oidc/step-up) instead of TOTP.
      ssoStepUp: req.auth?.authMethod === 'oidc'
    });
    return false;
  }
  return true;
}

export function setBackgroundToolHeaders(
  reply: FastifyReply,
  dev: any,
  isEmpty: boolean,
  toolError?: string | null
): void {
  if (!dev || (dev.status !== 'online' && dev.status !== 'isolated')) {
    reply.header('X-Vitrine-Tool-Status', 'offline');
    reply.header(
      'X-Vitrine-Tool-Error',
      `Endpoint ${dev?.hostname || 'device'} is offline; live query cannot run.`
    );
    return;
  }
  const perDeviceErr = toolError !== undefined ? toolError : deviceExecutor.getToolError(dev?.id);
  if (perDeviceErr) {
    const cleanErr = String(perDeviceErr)
      .replace(/[\r\n]+/g, ' ')
      .trim()
      .slice(0, 260);
    reply.header('X-Vitrine-Tool-Status', 'error');
    reply.header('X-Vitrine-Tool-Error', cleanErr);
    return;
  }
  if (dev?.id && !agentSocketHub.isConnected(dev.id) && isEmpty) {
    reply.header('X-Vitrine-Tool-Status', 'disconnected');
    reply.header(
      'X-Vitrine-Tool-Error',
      `Endpoint agent WebSocket is not connected for ${dev?.hostname || 'device'}.`
    );
    return;
  }
  reply.header('X-Vitrine-Tool-Status', 'live');
}

export function saveValidatedBrandingRasterImage(
  base64Data: string | undefined,
  filePrefix: string
): { ok: true; url: string } | { ok: false; status: number; error: string } {
  if (!base64Data) {
    return { ok: false, status: 400, error: 'Image data is required.' };
  }
  const cleanB64 = base64Data.includes(',') ? base64Data.split(',').pop()! : base64Data;
  const buf = Buffer.from(cleanB64, 'base64');
  if (buf.length === 0 || buf.length > 2 * 1024 * 1024) {
    return { ok: false, status: 400, error: 'Branding image must be between 1 byte and 2 MB.' };
  }

  let ext = '';
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    ext = '.png';
  } else if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    ext = '.jpg';
  } else if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    ext = '.webp';
  } else if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0x01 && buf[3] === 0x00) {
    ext = '.ico';
  } else {
    return {
      ok: false,
      status: 400,
      error: 'Unsupported image format. Upload a valid PNG, JPEG, WebP, or ICO image.'
    };
  }

  let outBuf: Buffer = buf;
  if (ext === '.png' || ext === '.ico') {
    try {
      const squared = sanitizeAndSquareBrandingPng(buf, 256);
      if (!squared) {
        return {
          ok: false,
          status: 400,
          error: 'Malformed or unreadable PNG/ICO branding image.'
        };
      }
      outBuf = squared;
      ext = '.png';
    } catch {
      return {
        ok: false,
        status: 400,
        error: 'Malformed or unreadable PNG/ICO branding image.'
      };
    }
  }

  if (!fs.existsSync(BRANDING_DIR_PATH)) {
    fs.mkdirSync(BRANDING_DIR_PATH, { recursive: true });
  }
  const realBrandingRoot = fs.realpathSync(BRANDING_DIR_PATH);
  const safePrefix = filePrefix.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40) || 'branding';
  const targetFilename = path.basename(`${safePrefix}-${Date.now()}${ext}`);
  const targetPath = path.resolve(realBrandingRoot, targetFilename);
  if (!targetPath.startsWith(realBrandingRoot + path.sep)) {
    return { ok: false, status: 400, error: 'Invalid branding asset target path.' };
  }
  fs.writeFileSync(targetPath, outBuf);
  return { ok: true, url: `/branding/${targetFilename}` };
}

export async function probeNetworkEndpoint(params: {
  ipOrHost: string;
  protocol?: string;
  apiEndpoint?: string | null;
  apiToken?: string | null;
  allowSelfSigned?: boolean;
}): Promise<{
  reachable: boolean;
  latencyMs: number;
  tlsDaysRemaining?: number;
  httpStatus?: number;
  detail: string;
}> {
  const start = Date.now();
  const cleanHost = extractHostFromAddress(params.ipOrHost);

  if (!cleanHost) {
    return { reachable: false, latencyMs: 0, detail: 'Target hostname or IP is empty' };
  }

  const hostSafety = await validateOutboundHostSafety(cleanHost, {
    allowLoopback: false,
    allowPrivateLan: true
  });
  if (!hostSafety.safe) {
    return {
      reachable: false,
      latencyMs: 0,
      detail: hostSafety.reason || 'Blocked invalid or restricted address'
    };
  }

  const bracketedHost = net.isIP(cleanHost) === 6 ? `[${cleanHost}]` : cleanHost;
  const targetUrl =
    params.apiEndpoint && params.apiEndpoint.includes('://')
      ? params.apiEndpoint
      : params.protocol === 'https_tls_cert'
        ? `https://${bracketedHost}`
        : null;

  if (targetUrl) {
    const urlSafety = await validateOutboundHostSafety(targetUrl, {
      allowLoopback: false,
      allowPrivateLan: true
    });
    if (!urlSafety.safe) {
      return {
        reachable: false,
        latencyMs: 0,
        detail: urlSafety.reason || 'Blocked restricted API endpoint URL'
      };
    }
    try {
      const parsed = new URL(targetUrl);
      const pinnedIp = urlSafety.resolvedAddresses?.[0] || parsed.hostname.replace(/^\[|\]$/g, '');
      let tlsDaysRemaining: number | undefined;
      let tlsAuthorized = false;

      if (parsed.protocol === 'https:') {
        const tlsInfo = await new Promise<{ days?: number; authorized: boolean }>((resolve) => {
          let settled = false;
          let sock: tls.TLSSocket | null = null;
          const finish = (info: { days?: number; authorized: boolean }) => {
            if (settled) return;
            settled = true;
            clearTimeout(hardTimer);
            try {
              sock?.destroy();
            } catch {}
            resolve(info);
          };
          const hardTimer = setTimeout(() => finish({ days: undefined, authorized: false }), 4000);

          // Intentionally skip CA verification here solely to inspect leaf certificate expiry metadata.
          // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification
          sock = tls.connect(
            {
              host: pinnedIp,
              port: Number(parsed.port || 443),
              servername: parsed.hostname.replace(/^\[|\]$/g, ''),
              rejectUnauthorized: false,
              timeout: 3500
            },
            () => {
              try {
                const cert = sock?.getPeerCertificate();
                const authorized = Boolean(sock?.authorized);
                if (cert?.valid_to) {
                  const days = Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / 86400000);
                  finish({ days, authorized });
                } else {
                  finish({ days: undefined, authorized });
                }
              } catch {
                finish({ days: undefined, authorized: false });
              }
            }
          );
          sock.on('error', () => finish({ days: undefined, authorized: false }));
          sock.on('timeout', () => finish({ days: undefined, authorized: false }));
          sock.on('close', () => finish({ days: undefined, authorized: false }));
        });
        tlsDaysRemaining = tlsInfo.days;
        tlsAuthorized = tlsInfo.authorized;
      }

      const headers: Record<string, string> = {};
      if (params.apiToken) {
        headers.Authorization = `Bearer ${params.apiToken}`;
        headers['X-API-KEY'] = params.apiToken;
      }

      const res = await safeOutboundFetchProxy(targetUrl, {
        method: 'GET',
        headers,
        timeoutMs: 4000,
        allowPrivateLan: true,
        allowSelfSigned: Boolean(params.allowSelfSigned)
      });

      const tlsSummary =
        tlsDaysRemaining != null
          ? tlsDaysRemaining <= 0
            ? ` | TLS EXPIRED (${tlsDaysRemaining}d)`
            : tlsAuthorized
              ? ` | TLS valid (${tlsDaysRemaining}d remaining)`
              : ` | TLS self-signed/untrusted (${tlsDaysRemaining}d remaining)`
          : '';

      return {
        reachable: true,
        latencyMs: Math.max(1, Date.now() - start),
        tlsDaysRemaining,
        httpStatus: res.status,
        detail: `HTTP ${res.status}${tlsSummary}`
      };
    } catch (err: any) {
      return {
        reachable: false,
        latencyMs: Math.max(1, Date.now() - start),
        detail: `API/HTTPS probe failed: ${err?.message || 'Unreachable'}`
      };
    }
  }

  const pinnedTcpHost = hostSafety.resolvedAddresses?.[0] || cleanHost;
  const candidatePorts = [443, 80, 22, 8443, 8006];
  for (const port of candidatePorts) {
    const portStart = Date.now();
    const ok = await new Promise<boolean>((resolve) => {
      const socket = new net.Socket();
      let done = false;
      const finish = (val: boolean) => {
        if (done) return;
        done = true;
        socket.destroy();
        resolve(val);
      };
      socket.setTimeout(1200);
      socket.once('connect', () => finish(true));
      socket.once('timeout', () => finish(false));
      socket.once('error', () => finish(false));
      socket.connect(port, pinnedTcpHost);
    });
    if (ok) {
      return {
        reachable: true,
        latencyMs: Math.max(1, Date.now() - portStart),
        detail: `TCP port ${port} open on ${cleanHost}`
      };
    }
  }

  return {
    reachable: false,
    latencyMs: Math.max(1, Date.now() - start),
    detail: `No management response from ${cleanHost} across TCP probe ports`
  };
}

async function safeOutboundFetchProxy(
  url: string,
  opts: {
    method: string;
    headers: Record<string, string>;
    timeoutMs: number;
    allowPrivateLan: boolean;
    allowSelfSigned: boolean;
  }
) {
  const { safeOutboundFetch } = await import('../../services/vault/index.js');
  return safeOutboundFetch(url, opts);
}

export function validateRelayDeviceTenantAccess(
  relayDeviceId: string | null | undefined,
  expectedTenantId: string | null | undefined,
  user: any
): { ok: true } | { ok: false; status: number; error: string } {
  const cleanId = String(relayDeviceId || '').trim();
  if (!cleanId) return { ok: true };
  const relayDev = db.prepare('SELECT id, tenant_id FROM devices WHERE id = ?').get(cleanId) as
    | { id: string; tenant_id: string }
    | undefined;
  if (!relayDev) return { ok: false, status: 404, error: 'Selected relay device not found.' };
  if (!canUserAccessTenant(user, relayDev.tenant_id)) {
    return { ok: false, status: 403, error: 'Forbidden: relay device belongs to another client.' };
  }
  if (expectedTenantId && relayDev.tenant_id !== expectedTenantId) {
    return { ok: false, status: 400, error: 'Selected relay device must belong to the same client.' };
  }
  return { ok: true };
}

export function getVerifiedNonMfaUser(request: FastifyRequest) {
  if (!request.auth || request.auth.mfaEnrollmentOnly) return null;
  return request.auth.user || null;
}

function isRevealQueryTrue(parsedSearchParams?: URLSearchParams | null, rawUrl?: string): boolean {
  if (parsedSearchParams) {
    return parsedSearchParams.getAll('reveal').some((v) => v.trim().toLowerCase() === 'true');
  }
  if (!rawUrl) return false;
  try {
    const sp = new URL(rawUrl, 'http://localhost').searchParams;
    return sp.getAll('reveal').some((v) => v.trim().toLowerCase() === 'true');
  } catch {
    return /[?&]reveal=true(?:&|$)/i.test(rawUrl);
  }
}

export function getRequiredRoutePermission(
  pathname: string,
  method: string,
  rawUrl: string,
  isApiKey = false,
  parsedSearchParams?: URLSearchParams | null
): string | null {
  const isSafe = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
  const hasRevealQuery = isRevealQueryTrue(parsedSearchParams, rawUrl);

  if (
    /^\/api\/devices\/[^/]+\/bitlocker$/.test(pathname) ||
    (/^\/api\/devices\/[^/]+\/laps$/.test(pathname) && hasRevealQuery) ||
    /^\/api\/devices\/[^/]+\/(reveal-os-key|amt\/reveal-mebx)$/.test(pathname) ||
    /^\/api\/documentation\/[^/]+\/secrets$/.test(pathname) ||
    (/^\/api\/devices\/[^/]+\/custom-fields$/.test(pathname) && hasRevealQuery) ||
    pathname === '/api/laps/break-glass-export'
  ) {
    return 'laps:reveal';
  }
  if (/^\/api\/devices\/[^/]+\/laps\/rotate$/.test(pathname)) {
    return 'laps:rotate';
  }
  if (
    /^\/api\/devices\/[^/]+\/elevate-agent$/.test(pathname) ||
    /^\/api\/remote-sessions\/[^/]+\/elevate$/.test(pathname)
  ) {
    return 'remote:elevate';
  }
  if (/^\/api\/devices\/[^/]+\/remote-session\/consent-bypass$/.test(pathname)) {
    return 'remote:unattended';
  }
  if (/^\/api\/devices\/[^/]+\/quicksupport-bar$/.test(pathname)) {
    return 'remote:connect';
  }
  if (/^\/api\/devices\/[^/]+\/remote-consent(\/|$)/.test(pathname)) {
    return 'remote:connect';
  }
  if (/^\/api\/devices\/[^/]+\/(remote-session|mesh-url|lock-screen)$/.test(pathname)) {
    return 'remote:connect';
  }
  if (pathname.startsWith('/api/remote-sessions')) {
    return 'remote:connect';
  }
  if (
    !isSafe &&
    (/^\/api\/devices\/[^/]+\/tasks\/(create|update)$/.test(pathname) ||
      (method === 'DELETE' && /^\/api\/devices\/[^/]+\/tasks\/[^/]+$/.test(pathname)) ||
      /^\/api\/devices\/[^/]+\/startup-items$/.test(pathname) ||
      /^\/api\/devices\/[^/]+\/processes\/[^/]+\/kill-tree$/.test(pathname))
  ) {
    return 'scripts:run';
  }
  if (/^\/api\/devices\/[^/]+\/(files|registry|processes|processes-tree|services|tasks|eventlogs|os-config|startup-items)(\/|$)/.test(pathname)) {
    return isSafe ? 'remote:connect' : 'devices:manage';
  }
  if (/^\/api\/scripts\/[^/]+\/run$/.test(pathname) && !isSafe) {
    return 'scripts:run';
  }
  if (pathname.startsWith('/api/scripts')) {
    return isSafe ? 'scripts:run' : 'scripts:write';
  }
  if (pathname.startsWith('/api/automations') || pathname.startsWith('/api/self-healing')) {
    return 'automations:manage';
  }
  if (pathname.startsWith('/api/patches/blacklist')) {
    return !isSafe || isApiKey ? 'patches:approve' : 'devices:read';
  }
  if (pathname.startsWith('/api/patches')) {
    return !isSafe ? 'patches:approve' : 'devices:read';
  }
  if (
    pathname.startsWith('/api/software-packages') ||
    pathname.startsWith('/api/software-deployments') ||
    /^\/api\/devices\/[^/]+\/software\//.test(pathname)
  ) {
    return !isSafe ? 'software:deploy' : 'devices:read';
  }
  if (pathname === '/api/policies/evaluate-conditions') {
    return 'alerts:triage';
  }
  if (pathname.startsWith('/api/policies') || pathname.startsWith('/api/backup-policies')) {
    if (!isSafe) return 'policies:write';
    return isApiKey ? 'policies:write' : 'devices:read';
  }
  if (/^\/api\/notifications\/[^/]+\/read$/.test(pathname)) {
    return isApiKey ? 'alerts:triage' : 'devices:read';
  }
  if (pathname.startsWith('/api/alerts') || pathname.startsWith('/api/notifications')) {
    if (!isSafe) return 'alerts:triage';
    return isApiKey ? 'alerts:read' : 'devices:read';
  }
  if (pathname.startsWith('/api/notification-channels')) {
    return 'alerts:triage';
  }
  if (pathname.startsWith('/api/documentation')) {
    if (!isSafe) return 'docs:write';
    return isApiKey ? 'docs:read' : 'devices:read';
  }
  if (pathname === '/api/itflow/sync-tickets') {
    return 'psa:manage';
  }
  if (pathname.startsWith('/api/psa/integrations') || pathname.startsWith('/api/itflow')) {
    return 'settings:write';
  }
  if (pathname.startsWith('/api/psa')) {
    return 'psa:manage';
  }
  if (pathname.startsWith('/api/users') || pathname.startsWith('/api/roles') || pathname.startsWith('/api/api-keys')) {
    return !isSafe || isApiKey ? 'users:manage' : 'devices:read';
  }
  if (pathname.startsWith('/api/auth/sessions')) {
    return isApiKey ? 'users:manage' : null;
  }
  if (pathname.startsWith('/api/backups')) {
    return 'backups:manage';
  }
  if (pathname.startsWith('/api/backup-jobs') || pathname.startsWith('/api/backup-storage-targets')) {
    if (!isSafe) return 'backups:manage';
    return isApiKey ? 'backups:manage' : 'devices:read';
  }
  if (/^\/api\/devices\/[^/]+\/backups?(\/|$)/.test(pathname)) {
    return isSafe ? 'devices:read' : 'devices:manage';
  }
  if (
    pathname.startsWith('/api/settings') ||
    pathname === '/api/smtp/test' ||
    pathname === '/api/signing/sign' ||
    pathname === '/api/signing/test-sign' ||
    pathname === '/api/code-signing/test' ||
    pathname.startsWith('/api/proxy-tls/') ||
    pathname === '/api/auth/oidc/test' ||
    pathname.startsWith('/api/updater') ||
    pathname.startsWith('/api/system/')
  ) {
    if (
      isSafe &&
      !isApiKey &&
      (pathname === '/api/settings' ||
        pathname === '/api/updater/status' ||
        pathname === '/api/updater/agent-policies' ||
        pathname === '/api/updater/agent-fleet' ||
        pathname === '/api/updater/agent-slots' ||
        pathname === '/api/updater/agent-slots/progress' ||
        /^\/api\/updater\/agent-slots\/[^/]+\/preflight$/.test(pathname))
    ) {
      return 'devices:read';
    }
    return 'settings:write';
  }
  if (pathname === '/api/modules') {
    if (!isSafe) return 'settings:write';
    return isApiKey ? 'settings:write' : null;
  }
  if (pathname === '/api/audit' || pathname.startsWith('/api/audit/') || pathname.startsWith('/api/audit-logs')) {
    return 'audit:export';
  }
  if (pathname === '/api/tasks/activity') {
    return 'devices:read';
  }
  if (pathname === '/api/recordings' || pathname.startsWith('/api/recordings/')) {
    return 'remote:connect';
  }
  if (pathname.startsWith('/api/guest-grants') || pathname.startsWith('/api/quicksupport')) {
    return 'remote:connect';
  }
  if (pathname === '/api/agent/installer' || pathname.startsWith('/api/installers')) {
    return 'devices:manage';
  }
  if (
    pathname.startsWith('/api/tenants') ||
    pathname.startsWith('/api/sites') ||
    pathname.startsWith('/api/smart-groups') ||
    pathname.startsWith('/api/custom-fields') ||
    pathname.startsWith('/api/maintenance-windows') ||
    pathname.startsWith('/api/discovery') ||
    pathname.startsWith('/api/network-appliances') ||
    pathname.startsWith('/api/virtualization') ||
    pathname.startsWith('/api/relays') ||
    pathname.startsWith('/api/shadow-it') ||
    pathname.startsWith('/api/reports/qbr')
  ) {
    return isSafe ? 'devices:read' : 'devices:manage';
  }
  if (pathname.startsWith('/api/migrations') || pathname.startsWith('/api/amt')) {
    return isSafe ? 'devices:read' : 'settings:write';
  }
  if (pathname === '/api/search') {
    return isApiKey ? 'devices:read' : null;
  }
  if (pathname === '/api/devices/query') {
    return 'devices:read';
  }
  if (pathname === '/api/compliance/cis/summary') {
    return 'devices:read';
  }
  if (pathname === '/api/compliance/cis/scan-fleet') {
    return 'devices:manage';
  }
  if (/^\/api\/devices\/[^/]+\/cis\/scan$/.test(pathname) && !isSafe) {
    return 'scripts:run';
  }
  if (/^\/api\/devices\/[^/]+\/cis$/.test(pathname) && isSafe) {
    return 'devices:read';
  }
  if (/^\/api\/devices\/[^/]+\/jit-elevation(\/|$)/.test(pathname)) {
    return isSafe ? 'devices:read' : 'remote:elevate';
  }
  if (pathname.startsWith('/api/devices') && !isSafe) {
    return 'devices:manage';
  }
  if (pathname.startsWith('/api/devices') && isSafe) {
    return 'devices:read';
  }
  return null;
}

/**
 * Returns the request path decoded the way the router decodes it (each segment
 * percent-decoded, duplicate slashes collapsed), or null when the path is
 * malformed or a segment decodes to a separator / NUL byte.
 */
export function canonicalizeRequestPath(rawUrl: string): string | null {
  const rawPath = String(rawUrl || '/').split(/[?#]/)[0] || '/';
  const segments = rawPath.split('/');
  const decoded: string[] = [];
  for (const seg of segments) {
    let d: string;
    try {
      d = decodeURIComponent(seg);
    } catch {
      return null;
    }
    if (d.includes('/') || d.includes('\\') || d.includes('\0')) return null;
    decoded.push(d);
  }
  const joined = decoded.join('/').replace(/\/+/g, '/');
  return joined.startsWith('/') ? joined : '/' + joined;
}

const ALLOWED_MFA_ENROLLMENT_PATHS = new Set([
  '/api/auth/status',
  '/api/auth/mfa-setup',
  '/api/auth/mfa/enroll',
  '/api/auth/verify-mfa',
  '/api/auth/passkey/step-up/options',
  '/api/auth/passkey/step-up/verify',
  '/api/auth/logout',
  '/api/public/portal-config',
  '/api/health'
]);

function parsePositiveRateLimitEnv(envKey: string, fallback: number): number {
  const raw = Number(process.env[envKey]);
  return Number.isFinite(raw) && raw >= 10 ? Math.floor(raw) : fallback;
}

/**
 * Tiered baseline API rate limiter applied across all `/api/*` requests.
 * Agent endpoints key by device token hash (falling back to IP before enrollment)
 * and authenticated console/API traffic keys by user/API-key ID so NAT-sharing
 * offices and fleets do not throttle one another.
 */
export function checkGlobalApiRateLimit(params: {
  pathname: string;
  ip: string;
  authUserId?: string | null;
  agentToken?: string | null;
  limits?: {
    publicPerMin?: number;
    userPerMin?: number;
    agentPerMin?: number;
    healthPerMin?: number;
  };
}): { allowed: boolean; retryAfterSec: number; bucket: string } {
  const ip = String(params.ip || 'unknown').trim() || 'unknown';
  const pathname = String(params.pathname || '/');
  const windowMs = 60_000;

  if (pathname === '/api/health') {
    const limit = params.limits?.healthPerMin ?? parsePositiveRateLimitEnv('VITRINE_RATE_LIMIT_HEALTH_PER_MIN', 300);
    const bucket = `global-health:${ip}`;
    return { ...checkRateLimit(bucket, limit, windowMs), bucket };
  }

  const isAgentPath =
    pathname.startsWith('/api/agent/') || /^\/api\/software-packages\/[^/]+\/download$/.test(pathname);
  if (isAgentPath) {
    const limit =
      params.limits?.agentPerMin ??
      parsePositiveRateLimitEnv(
        process.env.VITRINE_RATE_LIMIT_MAX_AGENT ? 'VITRINE_RATE_LIMIT_MAX_AGENT' : 'VITRINE_RATE_LIMIT_AGENT_PER_MIN',
        1200
      );
    const tok = String(params.agentToken || '').trim();
    const bucket = tok
      ? `global-agent:${crypto.createHash('sha256').update(tok).digest('hex').slice(0, 16)}`
      : `global-agent-ip:${ip}`;
    return { ...checkRateLimit(bucket, limit, windowMs), bucket };
  }

  const uid = String(params.authUserId || '').trim();
  if (uid) {
    const limit = params.limits?.userPerMin ?? parsePositiveRateLimitEnv('VITRINE_RATE_LIMIT_USER_PER_MIN', 1200);
    const bucket = `global-user:${uid}`;
    return { ...checkRateLimit(bucket, limit, windowMs), bucket };
  }

  const limit = params.limits?.publicPerMin ?? parsePositiveRateLimitEnv('VITRINE_RATE_LIMIT_PUBLIC_PER_MIN', 300);
  const bucket = `global-pub:${ip}`;
  return { ...checkRateLimit(bucket, limit, windowMs), bucket };
}

export function applyStrictNoCacheHeaders(reply: FastifyReply): void {
  const existingCc = String(reply.getHeader('cache-control') || '');
  const contentDisp = String(reply.getHeader('content-disposition') || '');
  const isAttachmentOrNoTransform =
    contentDisp.length > 0 || /\bno-transform\b/i.test(existingCc);

  if (isAttachmentOrNoTransform) {
    if (!/\bno-transform\b/i.test(existingCc)) {
      reply.header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0, no-transform');
    } else if (!/\bno-store\b/i.test(existingCc) && !/\bno-cache\b/i.test(existingCc)) {
      reply.header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0, no-transform');
    }
    return;
  }

  reply.header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
  reply.header('Pragma', 'no-cache');
  reply.header('Expires', '0');
}

export function registerGlobalAuthHook(server: FastifyInstance): void {
  server.addHook('onSend', (_request, reply, payload, done) => {
    try {
      applyStrictNoCacheHeaders(reply);
    } catch {
      // Never block response delivery if header serialization throws
    }
    done(null, payload);
  });
  configureRateLimitKeyResolvers({
    resolveVerifiedAgentDeviceId: (rawToken: string) => {
      const tok = String(rawToken || '').trim();
      if (!tok) return null;
      const tokHash = computeAgentTokenHash(tok);
      const row = db.prepare('SELECT id FROM devices WHERE agent_token_hash = ? LIMIT 1').get(tokHash) as
        | { id: string }
        | undefined;
      return row?.id || null;
    },
    resolveVerifiedUserId: (req: FastifyRequest) => {
      if (req.auth === undefined) {
        req.auth = extractAuthContext(req);
      }
      return req.auth?.user?.id || null;
    }
  });

  // ============================================================================
  // Global Zero-Trust Authentication, Normalized URL, CSRF & RBAC Enforcement Hook
  // ============================================================================
  server.addHook('onRequest', async (request, reply) => {
    if (request.method === 'OPTIONS') {
      return;
    }

    const rawUrl = request.raw.url || request.url || '/';
    let parsedSearchParams: URLSearchParams | null = null;
    try {
      parsedSearchParams = new URL(rawUrl, 'http://localhost').searchParams;
    } catch {
      parsedSearchParams = null;
    }
    // Authorize against the same decoded path the router matches on, so that
    // percent-encoded spellings (e.g. /api/%75sers) can't skip the checks below.
    const pathname = canonicalizeRequestPath(rawUrl);
    if (pathname === null) {
      return reply.status(400).send({ error: 'Malformed request path.' });
    }

    if (!pathname.startsWith('/api/') && pathname !== '/api') {
      return;
    }

    // Block TOTP secret / otpauth URI generation via query-string QR utility
    if (pathname === '/api/utils/qr.svg' && parsedSearchParams) {
      const rawCandidate = String(parsedSearchParams.get('data') || parsedSearchParams.get('text') || '');
      let decodedCandidate = rawCandidate;
      try {
        decodedCandidate = decodeURIComponent(rawCandidate);
      } catch {
        // Use rawCandidate as-is when malformed escape sequences exist
      }
      if (/otpauth:\/\/|secret=/i.test(rawCandidate) || /otpauth:\/\/|secret=/i.test(decodedCandidate)) {
        return reply.status(400).send({
          error: 'TOTP QR codes must be generated via authenticated enrollment responses, never query strings'
        });
      }
    }

    if (request.auth === undefined) {
      request.auth = extractAuthContext(request);
    }

    const hasAgentTokenHeader =
      typeof request.headers['x-vitrine-agent-token'] === 'string' &&
      request.headers['x-vitrine-agent-token'].trim().length > 0;
    const isAgentChatAttachmentRequest =
      (request.method === 'GET' || request.method === 'HEAD') &&
      hasAgentTokenHeader &&
      /^\/api\/devices\/[^/]+\/chat\/attachments\/[^/]+$/.test(pathname);

    // Explicitly scoped public or agent-token endpoints (each enforces its own token/rate-limit check inside its handler)
    const isPublicEndpoint =
      pathname === '/api/health' ||
      pathname === '/api/updater/progress' ||
      pathname === '/api/agent/enroll' ||
      pathname === '/api/agent/my-ip' ||
      pathname === '/api/agent/consent-response' ||
      pathname === '/api/agent/checkin' ||
      pathname === '/api/agent/chat' ||
      pathname === '/api/agent/chat/typing' ||
      pathname === '/api/agent/chat/typing-preview' ||
      pathname === '/api/agent/chat/window-state' ||
      pathname === '/api/agent/codec-pack' ||
      pathname === '/api/agent/binary' ||
      pathname === '/api/agent/quicksupport/promote' ||
      pathname === '/api/agent/ota-manifest' ||
      pathname.startsWith('/api/agent/ota-binary/') ||
      pathname === '/api/agent/banner-ack' ||
      pathname === '/api/agent/filevault-escrow' ||
      pathname === '/api/agent/laps-escrow' ||
      isAgentChatAttachmentRequest ||
      /^\/api\/agent\/tasks\/[^/]+\/result$/.test(pathname) ||
      /^\/api\/software-packages\/[^/]+\/download$/.test(pathname) ||
      /^\/api\/hold-themes\/media\/[^/]+$/.test(pathname) ||
      pathname === '/api/public/portal-config' ||
      pathname === '/api/utils/qr.svg' ||
      pathname === '/api/auth/status' ||
      pathname === '/api/auth/setup-initial-admin' ||
      pathname === '/api/auth/login' ||
      pathname === '/api/auth/login/verify-mfa' ||
      pathname === '/api/auth/passkey/login/options' ||
      pathname === '/api/auth/passkey/login/verify' ||
      pathname === '/api/auth/logout' ||
      pathname === '/api/auth/oidc/login' ||
      pathname === '/api/auth/oidc/callback' ||
      pathname === '/api/auth/password-reset/request' ||
      pathname === '/api/auth/password-reset/check' ||
      pathname === '/api/auth/password-reset/complete' ||
      pathname === '/api/agent/deploy' ||
      pathname === '/api/agent/download' ||
      pathname === '/api/psa/webhook' ||
      (pathname === '/api/quicksupport/sessions' && request.method === 'POST') ||
      pathname.startsWith('/api/guest-portal/');

    if (pathname.startsWith('/api/guest-portal/') && !isModuleEnabled('guest_access')) {
      return reply.status(403).send({
        error: 'The Guest & Third-Party Vendor Access module is disabled by the Global Administrator.',
        module: 'guest_access',
        moduleDisabled: true
      });
    }

    // Pause mutating console, auth, QuickSupport, and guest-portal writes while a live server update or rollback is running
    if (
      systemUpdaterService.isOperationInProgress() &&
      request.method !== 'GET' &&
      request.method !== 'HEAD' &&
      request.method !== 'OPTIONS' &&
      !pathname.startsWith('/api/agent/') &&
      pathname !== '/api/auth/logout' &&
      pathname !== '/api/auth/status'
    ) {
      return reply.status(503).send({
        error: 'Vitrine RMM is currently applying a live server update. Actions are temporarily paused until the restart completes.',
        maintenance: true,
        updateProgress: systemUpdaterService.getOperationProgress(false)
      });
    }

    if (isPublicEndpoint) {
      return;
    }

    if (!request.auth) {
      return reply.status(401).send({
        error: 'Authentication required. Please sign in to Vitrine RMM.',
        code: 'AUTH_REQUIRED'
      });
    }

    // Enforce initial MFA enrollment completion before allowing access to any console route
    if (request.auth.mfaEnrollmentOnly && !ALLOWED_MFA_ENROLLMENT_PATHS.has(pathname)) {
      return reply.status(403).send({
        error: 'Initial MFA enrollment verification is required before accessing the console.',
        code: 'MFA_ENROLLMENT_REQUIRED',
        requiresMfaEnrollment: true
      });
    }

    // Enforce Feature Module toggles (non-Global-Admin roles & disabled operational modules)
    const resolveRouteFeatureModule = (p: string): FeatureModuleKey | null => {
      if (
        p.startsWith('/api/backup-policies') ||
        p.startsWith('/api/backup-jobs') ||
        p.startsWith('/api/backup-storage-targets') ||
        /^\/api\/devices\/[^/]+\/backups?(\/|$)/.test(p)
      ) {
        return 'backups';
      }
      if (p.startsWith('/api/virtualization')) return 'virtualization';
      if (p.startsWith('/api/discovery') || p.startsWith('/api/network-appliances')) return 'network_topology';
      if (p.startsWith('/api/documentation')) return 'documentation';
      if (p.startsWith('/api/psa/tickets') || p.startsWith('/api/psa/time-entries')) return 'psa_ticketing';
      if (p.startsWith('/api/guest-grants')) return 'guest_access';
      if (p.startsWith('/api/shadow-it')) return 'shadow_it';
      if (p.startsWith('/api/amt') || /^\/api\/devices\/[^/]+\/(amt|provision-amt|configure-amt)(\/|$)/.test(p)) {
        return 'intel_amt';
      }
      return null;
    };
    const gatedModule = resolveRouteFeatureModule(pathname);
    if (gatedModule && !isModuleEnabled(gatedModule) && !isGlobalAdminUser(request.auth.user)) {
      return requireModuleEnabled(gatedModule, request, reply);
    }

    // Enforce CSRF header (`X-Vitrine-CSRF: 1`) on cookie-authenticated state-mutating requests
    const isSafeMethod = request.method === 'GET' || request.method === 'HEAD' || request.method === 'OPTIONS';
    if (!isSafeMethod && request.auth.authSource === 'cookie') {
      const csrfHeader = String(request.headers['x-vitrine-csrf'] || '').trim();
      if (csrfHeader !== '1') {
        return reply.status(403).send({
          error: 'Session security check failed. Please refresh the page and try again.',
          code: 'CSRF_REQUIRED'
        });
      }
    }

    const userRole = request.auth.user.role;
    const isApiKey = Boolean(request.auth.isApiKey || request.auth.user.is_api_key);

    // Super-Admin-Only Administrative Routes (never permitted for API keys)
    const isSuperAdminOnly =
      (pathname === '/api/settings' && !isSafeMethod) ||
      pathname === '/api/settings/logo' ||
      pathname.startsWith('/api/scim') ||
      pathname.startsWith('/api/users') ||
      (pathname.startsWith('/api/roles') && !isSafeMethod) ||
      pathname.startsWith('/api/api-keys') ||
      pathname.startsWith('/api/backups') ||
      pathname === '/api/auth/oidc/test' ||
      (pathname.startsWith('/api/updater') && !isSafeMethod) ||
      pathname === '/api/laps/break-glass-export' ||
      pathname === '/api/smtp/test' ||
      (pathname === '/api/smtp/digest-now' && request.method === 'POST') ||
      pathname === '/api/amt/generate-cert' ||
      pathname === '/api/signing/sign' ||
      pathname === '/api/code-signing/test' ||
      pathname === '/api/proxy-tls/test' ||
      pathname === '/api/proxy-tls/extract-pin' ||
      pathname === '/api/proxy-tls/upload-probe' ||
      pathname === '/api/proxy-tls/download-probe' ||
      pathname === '/api/proxy-tls/timeout-probe' ||
      pathname === '/api/signing/test-sign' ||
      (pathname === '/api/modules' && !isSafeMethod) ||
      pathname.startsWith('/api/migrations/') ||
      (pathname.startsWith('/api/psa/integrations') && !isSafeMethod) ||
      (pathname.startsWith('/api/notification-channels') && !isSafeMethod) ||
      (pathname.startsWith('/api/patches/blacklist') && !isSafeMethod) ||
      (pathname === '/api/tenants' && !isSafeMethod) ||
      (pathname === '/api/sites' && !isSafeMethod) ||
      (pathname.startsWith('/api/tenants/') &&
        (request.method === 'PUT' ||
          request.method === 'DELETE' ||
          pathname.endsWith('/offboard') ||
          pathname.endsWith('/reactivate'))) ||
      (pathname.startsWith('/api/recordings/') && request.method === 'DELETE') ||
      pathname.startsWith('/api/itflow') && pathname !== '/api/itflow/sync-tickets' ||
      pathname.endsWith('/archive-purge');

    if (isSuperAdminOnly && (!isSuperAdminRole(userRole) || isApiKey)) {
      return reply.status(403).send({
        error: 'Forbidden: MSP Super Admin privileges are required for this operation.'
      });
    }

    // Enforce granular RBAC / API key permission scopes uniformly across REST routes
    const requiredPerm = getRequiredRoutePermission(pathname, request.method, rawUrl, isApiKey, parsedSearchParams);
    if (isApiKey && !requiredPerm) {
      return reply.status(403).send({
        error: 'API key endpoint not permitted by scoped route policy'
      });
    }
    if (requiredPerm && !hasUserPermission(request.auth.user, requiredPerm)) {
      return reply.status(403).send({
        error: `Forbidden: missing required permission '${requiredPerm}'.`,
        requiredPermission: requiredPerm
      });
    }

    // Scoped API keys have already been strictly gated by isSuperAdminOnly,
    // allowlisted getRequiredRoutePermission(), and explicit permission scopes above.
    if (isApiKey) {
      return;
    }

    // Compliance Auditor role: read-only visibility across fleet, policies, alerts, docs, and audit logs
    if (userRole === 'auditor') {
      const isAllowedAuditorWrite =
        pathname.startsWith('/api/auth/') ||
        (request.method === 'POST' && /^\/api\/notifications\/[^/]+\/read$/.test(pathname));
      const isBlockedVaultOrInternalRead =
        /^\/api\/devices\/[^/]+\/(bitlocker|laps|files|registry|processes|processes-tree|services|tasks|eventlogs|os-config|startup-items|backup|backups|tools|oem-drivers|security|reveal-os-key|amt)(\/|$)/.test(
          pathname
        ) ||
        /^\/api\/documentation\/[^/]+\/secrets$/.test(pathname) ||
        (pathname.includes('/custom-fields') && isRevealQueryTrue(parsedSearchParams, rawUrl)) ||
        pathname === '/api/settings' ||
        pathname.startsWith('/api/psa/integrations') ||
        pathname.startsWith('/api/notification-channels') ||
        pathname.startsWith('/api/backup-policies');
      if ((!isSafeMethod && !isAllowedAuditorWrite && pathname !== '/api/devices/query') || isBlockedVaultOrInternalRead) {
        return reply.status(403).send({
          error: 'Forbidden: Compliance Auditor accounts are strictly read-only and cannot access endpoint vaults.'
        });
      }
      return;
    }

    // Client Admins have strictly tenant-scoped read-only visibility on safe inventory routes only
    const isReadMethod = request.method === 'GET' || request.method === 'HEAD';
    const isSafeClientAdminDeviceSubroute =
      /^\/api\/devices\/[^/]+$/.test(pathname) ||
      (/^\/api\/devices\/[^/]+\/(software|warranty|hardware-history|network-history|custom-fields|cis|jit-elevation)$/.test(pathname) &&
        !isRevealQueryTrue(parsedSearchParams, rawUrl)) ||
      // Read-only CVE status for the device's software (tenant scope is enforced by the route).
      /^\/api\/devices\/[^/]+\/software\/cve-status$/.test(pathname);
    const isAllowedForClientAdmin =
      pathname.startsWith('/api/auth/') ||
      (request.method === 'POST' && /^\/api\/notifications\/[^/]+\/read$/.test(pathname)) ||
      (request.method === 'POST' && pathname === '/api/devices/query') ||
      (isReadMethod &&
        (pathname === '/api/tenants' ||
          pathname === '/api/modules' ||
          pathname === '/api/search' ||
          pathname === '/api/devices' ||
          pathname === '/api/devices/filter-options' ||
          pathname === '/api/compliance/cis/summary' ||
          isSafeClientAdminDeviceSubroute ||
          pathname === '/api/patches' ||
          pathname === '/api/alerts' ||
          pathname === '/api/documentation' ||
          pathname === '/api/reports/qbr' ||
          pathname === '/api/reports/qbr.pdf' ||
          pathname === '/api/notifications'));

    if (!isTechnicianOrAbove(userRole) && !isAllowedForClientAdmin) {
      return reply.status(403).send({
        error: 'Forbidden: Technician or Super Admin role is required.'
      });
    }
  });
}

let securityHeaderCacheEpoch = 0;

export function getSecurityHeaderCacheEpoch(): number {
  return securityHeaderCacheEpoch;
}

export function invalidateSecurityHeaderCaches(): void {
  securityHeaderCacheEpoch++;
}
