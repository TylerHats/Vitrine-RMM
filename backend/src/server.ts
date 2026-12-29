import Fastify from 'fastify';
import { ensureSetupCode, renderSetupCodeBanner, clearSetupCode } from './services/auth/setupCode.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import cors from '@fastify/cors';
import compress from '@fastify/compress';
import fastifyWebsocket from '@fastify/websocket';
import { registerGlobalRateLimiting } from './routes/api/rateLimiting.js';
import path from 'path';
import fs from 'fs';
import os from 'os';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { initDatabase, closeDatabase, db, BRANDING_DIR_PATH, APP_VERSION } from './db/index.js';
import { backfillAuditLogChain } from './services/audit/index.js';
import { registerApiRoutes } from './routes/api.js';
import {
  canonicalizeRequestPath,
  getSecurityHeaderCacheEpoch,
  invalidateSecurityHeaderCaches as bumpSecurityHeaderCacheEpoch
} from './routes/api/middleware.js';
import { parseUtcSqlTimestampMs } from './utils/time.js';
import {
  isHttpsRequest,
  extractAuthContext,
  isSessionTokenActive,
  getAuthEpoch,
  getAllowedTenantIds,
  isTechnicianOrAbove,
  isSuperAdminRole,
  canUserAccessTenant,
  hasUserPermission,
  consumeEphemeralWsTicket,
  extractWsTicketAuth,
  consumeAmtWsToken,
  type AmtWsMode,
  hasConfiguredAdminUser
} from './services/auth/index.js';
import { resolveDeviceRemoteConsentPolicy } from './services/consent/index.js';
import { meshBridge } from './services/meshcentral/index.js';
import { agentSocketHub } from './services/agent/socketHub.js';
import { mediaHub } from './services/media/mediaHub.js';
import { amtMpsServer } from './services/amt/mpsServer.js';
import { handleAmtKvmWebSocket, handleAmtSolWebSocket } from './services/amt/kvmRedir.js';
import { codeSigningService } from './services/signing/index.js';
import { startScheduler, stopScheduler } from './services/scheduler/index.js';
import { systemUpdaterService } from './services/updater/index.js';
import { isModuleEnabled } from './services/modules/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MIME_MAP: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8'
};

function sendVerifiedStaticFile(
  rootDir: string,
  relativePath: string,
  req: FastifyRequest,
  reply: FastifyReply
): boolean {
  try {
    if (!fs.existsSync(rootDir)) return false;
    const realRoot = fs.realpathSync(rootDir);
    const cleanedRel = decodeURIComponent(relativePath).replace(/^[/\\]+/, '');
    if (cleanedRel.includes('\0')) return false;

    const candidate = path.resolve(realRoot, cleanedRel);
    if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
      return false;
    }
    if (!fs.existsSync(candidate)) return false;

    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      return false;
    }

    const stat = fs.statSync(realTarget);
    if (!stat.isFile()) return false;

    const ext = path.extname(realTarget).toLowerCase();
    const contentType = MIME_MAP[ext] || 'application/octet-stream';
    const baseName = path.basename(realTarget);

    if (
      baseName === 'index.html' ||
      baseName === 'sw.js' ||
      baseName === 'manifest.json' ||
      baseName === 'manifest.webmanifest'
    ) {
      reply.header('Cache-Control', 'no-cache, no-store, must-revalidate');
    } else if (cleanedRel.startsWith('assets/')) {
      reply.header('Cache-Control', 'public, max-age=31536000, immutable');
    } else {
      reply.header('Cache-Control', 'public, max-age=300');
    }

    reply.header('Content-Type', contentType);

    if (req.method === 'HEAD') {
      reply.header('Content-Length', stat.size);
      reply.status(200).send();
      return true;
    }

    reply.status(200).send(fs.createReadStream(realTarget));
    return true;
  } catch {
    return false;
  }
}

const SAFE_BRANDING_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.ico']);
const SECURITY_HEADER_CACHE_TTL_MS = 10_000;
let cachedCorsDomains: { customDomain?: string; qsCustomDomain?: string; epoch: number; expiresAt: number } | null = null;
let cachedCspResult: { value: string; isProd: boolean; epoch: number; expiresAt: number } | null = null;

// Shared non-blocking host network throughput sampler for /ws/telemetry
let sharedHostNetPrev: { bytes: number; ts: number } | null = null;
let sharedHostNetMbps = 0;
let sharedHostNetLastAttemptMs = 0;
let sharedHostNetInFlight: Promise<void> | null = null;

function refreshSharedHostNetMbpsAsync(): void {
  const nowMs = Date.now();
  if (sharedHostNetInFlight || nowMs - sharedHostNetLastAttemptMs < 2000) return;
  sharedHostNetLastAttemptMs = nowMs;
  sharedHostNetInFlight = (async () => {
    try {
      const raw = await fs.promises.readFile('/proc/net/dev', 'utf8');
      let totalBytes = 0;
      for (const line of raw.split('\n')) {
        const trimmed = line.trim();
        const colonIdx = trimmed.indexOf(':');
        if (colonIdx <= 0) continue;
        const iface = trimmed.slice(0, colonIdx).trim();
        if (iface === 'lo') continue;
        const cols = trimmed.slice(colonIdx + 1).trim().split(/\s+/);
        if (cols.length >= 9) {
          totalBytes += (Number(cols[0]) || 0) + (Number(cols[8]) || 0);
        }
      }
      const ts = Date.now();
      if (sharedHostNetPrev && ts > sharedHostNetPrev.ts) {
        const deltaBytes = Math.max(0, totalBytes - sharedHostNetPrev.bytes);
        const deltaSec = (ts - sharedHostNetPrev.ts) / 1000;
        sharedHostNetMbps = Number(((deltaBytes * 8) / (deltaSec * 1_000_000)).toFixed(2));
      }
      sharedHostNetPrev = { bytes: totalBytes, ts };
    } catch {
      // /proc/net/dev unavailable on non-Linux hosts
    } finally {
      sharedHostNetInFlight = null;
    }
  })();
}

export function invalidateSecurityHeaderCaches(): void {
  bumpSecurityHeaderCacheEpoch();
  cachedCorsDomains = null;
  cachedCspResult = null;
}

function resolveEffectiveRequestHost(req: Pick<FastifyRequest, 'headers'>): string | undefined {
  if (process.env.VITRINE_TRUST_PROXY === 'true') {
    const fwdHost = String(req.headers['x-forwarded-host'] || '')
      .split(',')[0]
      .trim();
    if (fwdHost && /^[a-zA-Z0-9.:[\]-]+$/.test(fwdHost)) {
      return fwdHost;
    }
  }
  return req.headers.host;
}

function resolveExpectedCorsProto(req: FastifyRequest): 'https:' | 'http:' | undefined {
  if (isHttpsRequest(req)) return 'https:';
  return process.env.NODE_ENV === 'production' ? undefined : 'http:';
}

function resolveEffectiveDeviceTenantId(dev: { tenant_id?: string | null; device_scope?: string | null } | null | undefined): string | null {
  if (!dev) return null;
  if (dev.tenant_id) return dev.tenant_id;
  if (dev.device_scope === 'quicksupport') return 't-quicksupport';
  return null;
}

export function isAllowedCorsOrigin(
  origin: string | undefined,
  requestHost?: string,
  expectedProto?: string
): boolean {
  if (!origin) return true;
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }

    const normExpectedProto = expectedProto
      ? expectedProto.trim().toLowerCase().endsWith(':')
        ? expectedProto.trim().toLowerCase()
        : `${expectedProto.trim().toLowerCase()}:`
      : undefined;
    if (normExpectedProto && parsed.protocol !== normExpectedProto) {
      return false;
    }

    const host = parsed.hostname.toLowerCase();
    const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
    const originHostWithPort = parsed.host.toLowerCase();
    const normalizedOrigin = parsed.origin.toLowerCase();
    const sameHost = Boolean(requestHost && originHostWithPort === requestHost.trim().toLowerCase());
    const isProd = process.env.NODE_ENV === 'production';

    if (isProd && parsed.protocol === 'http:') {
      const explicitlyLocalDev =
        (isLoopback && sameHost) ||
        (process.env.VITRINE_ALLOWED_ORIGINS || '')
          .split(',')
          .map((o) => o.trim().toLowerCase())
          .filter(Boolean)
          .some((extra) => extra === normalizedOrigin && isLoopback);
      if (!explicitlyLocalDev) {
        return false;
      }
    }

    // Same-origin requests (matching the HTTP Host header, e.g. LAN OOBE or reverse proxy) are valid once scheme checks pass
    if (sameHost) {
      return true;
    }

    // Allow local loopback cross-port origins only in non-production dev mode (e.g. Vite 5173 -> Fastify 8080)
    if (!isProd && isLoopback) {
      return true;
    }

    const nowMs = Date.now();
    const headerEpoch = getSecurityHeaderCacheEpoch();
    if (!cachedCorsDomains || cachedCorsDomains.epoch !== headerEpoch || cachedCorsDomains.expiresAt <= nowMs) {
      try {
        const settings = (db.prepare('SELECT custom_domain, quicksupport_custom_domain FROM settings WHERE id = 1').get() ||
          {}) as { custom_domain?: string; quicksupport_custom_domain?: string };
        cachedCorsDomains = {
          customDomain: settings.custom_domain,
          qsCustomDomain: settings.quicksupport_custom_domain,
          epoch: headerEpoch,
          expiresAt: nowMs + SECURITY_HEADER_CACHE_TTL_MS
        };
      } catch {
        cachedCorsDomains = { epoch: headerEpoch, expiresAt: nowMs + 2000 };
      }
    }

    for (const val of [cachedCorsDomains.customDomain, cachedCorsDomains.qsCustomDomain]) {
      if (!val) continue;
      const s = String(val).trim();
      if (!s) continue;
      try {
        if (s.includes('://')) {
          if (new URL(s).origin.toLowerCase() === normalizedOrigin) return true;
        } else {
          const cleanHost = s.split('/')[0].toLowerCase();
          if (
            normalizedOrigin === `https://${cleanHost}` ||
            (!isProd && normalizedOrigin === `http://${cleanHost}`)
          ) {
            return true;
          }
        }
      } catch {
        // Ignore malformed configured domain
      }
    }

    if (process.env.VITRINE_ALLOWED_ORIGINS) {
      const extras = process.env.VITRINE_ALLOWED_ORIGINS.split(',')
        .map((o) => o.trim().toLowerCase())
        .filter(Boolean);
      for (const extra of extras) {
        if (extra.includes('://')) {
          if (extra === normalizedOrigin) return true;
        } else if (
          normalizedOrigin === `https://${extra}` ||
          (!isProd && normalizedOrigin === `http://${extra}`)
        ) {
          return true;
        }
      }
    }

    return false;
  } catch {
    return false;
  }
}

function buildContentSecurityPolicy(): string {
  const isProd = process.env.NODE_ENV === 'production';
  const nowMs = Date.now();
  const headerEpoch = getSecurityHeaderCacheEpoch();
  if (
    cachedCspResult &&
    cachedCspResult.isProd === isProd &&
    cachedCspResult.epoch === headerEpoch &&
    cachedCspResult.expiresAt > nowMs
  ) {
    return cachedCspResult.value;
  }

  const frameOrigins = new Set<string>(["'self'"]);
  try {
    const s = db.prepare('SELECT meshcentral_url FROM settings WHERE id = 1').get() as { meshcentral_url?: string } | undefined;
    const msRows = db.prepare('SELECT url FROM mesh_servers').all() as Array<{ url?: string }>;
    for (const raw of [s?.meshcentral_url, ...msRows.map((r) => r.url)]) {
      if (!raw) continue;
      try {
        const parsed = new URL(String(raw).trim());
        if (parsed.protocol === 'https:' || (!isProd && parsed.protocol === 'http:')) {
          frameOrigins.add(parsed.origin);
        }
      } catch {
        // Ignore malformed URL
      }
    }
  } catch {
    // DB initializing
  }

  const connectSrc = isProd
    ? "connect-src 'self' wss: https:"
    : "connect-src 'self' ws: wss: https: http://localhost:* http://127.0.0.1:*";

  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https:",
    "media-src 'self' data: blob:",
    connectSrc,
    `frame-src ${Array.from(frameOrigins).join(' ')}`,
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'self'"
  ].join('; ');

  cachedCspResult = { value: csp, isProd, epoch: headerEpoch, expiresAt: nowMs + SECURITY_HEADER_CACHE_TTL_MS };
  return csp;
}

async function startServer() {
  // Run pre-DB boot watchdog check before initDatabase()
  try {
    const preDbWatchdog = await systemUpdaterService.checkPendingBootWatchdogBeforeDb();
    if (preDbWatchdog?.restartScheduled) {
      return;
    }
  } catch (preWdErr) {
    console.error('[Vitrine RMM] Pre-DB boot watchdog check error:', preWdErr);
  }
  initDatabase();
  const bootWatchdog = systemUpdaterService.recordBootAttemptFromWatchdog();
  if (bootWatchdog.shouldRollback) {
    console.warn(
      `[Vitrine RMM] Boot watchdog triggered automatic rollback after repeated failed startup (attempts=${bootWatchdog.data?.bootAttempts || 2}).`
    );
    try {
      const rbRes = await systemUpdaterService.executeRollback({
        backupId: bootWatchdog.data?.backupId || undefined,
        backupFilePath: bootWatchdog.data?.backupFilePath || undefined,
        backupSha256: bootWatchdog.data?.backupSha256 || undefined,
        backupPassphraseEnc: bootWatchdog.data?.backupPassphraseEnc || undefined,
        targetCommit: bootWatchdog.data?.fromCommit,
        actorUsername: 'watchdog'
      });
      if (rbRes?.restartScheduled) {
        return;
      }
    } catch (rbErr) {
      console.error('[Vitrine RMM] Watchdog automatic rollback error:', rbErr);
    }
  }
  backfillAuditLogChain();
  void codeSigningService.autoResignTemplatesOnVersionUpdate().catch(() => {});
  meshBridge.checkConfig();

  const server = Fastify({
    trustProxy: process.env.VITRINE_TRUST_PROXY === 'true',
    bodyLimit: 25 * 1024 * 1024, // 25 MiB body limit (supports encrypted backup & WebM recording uploads)
    logger: {
      level: process.env.NODE_ENV === 'production' ? 'warn' : 'info'
    }
  });

  // Defensive HTTP security headers & strict Content-Security-Policy on every response
  server.addHook('onSend', (req, reply, payload, done) => {
    try {
      reply.header('X-Content-Type-Options', 'nosniff');
      reply.header('X-Frame-Options', 'SAMEORIGIN');
      reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
      reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
      if (isHttpsRequest(req)) {
        reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      }
      const canonPath = canonicalizeRequestPath(req.raw.url || '/');
      if (canonPath && canonPath.startsWith('/branding/')) {
        reply.header('Content-Security-Policy', "default-src 'none'; sandbox");
      } else {
        reply.header('Content-Security-Policy', buildContentSecurityPolicy());
      }
    } catch {
      // Never block response delivery if header serialization throws
    }
    done(null, payload);
  });

  await server.register(compress, {
    global: true,
    threshold: 1024
  });

  await server.register(cors, {
    delegator: (req, cb) => {
      const expectedProto = resolveExpectedCorsProto(req);
      cb(null, {
        origin: (origin, originCb) => {
          if (isAllowedCorsOrigin(origin, resolveEffectiveRequestHost(req), expectedProto)) {
            originCb(null, true);
          } else {
            originCb(null, false);
          }
        },
        credentials: true,
        methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        allowedHeaders: [
          'Content-Type',
          'Authorization',
          'X-API-Key',
          'X-Vitrine-CSRF',
          'X-Vitrine-Guest-Token',
          'X-Guest-Token',
          'X-Vitrine-Signature'
        ]
      });
    }
  });

  await server.register(fastifyWebsocket, {
    options: {
      maxPayload: 4 * 1024 * 1024
    }
  });

  await registerGlobalRateLimiting(server);

  // Raw binary stream support (Reverse Proxy Upload Probe + High-Speed Chunked File Transfer)
  server.addContentTypeParser('application/octet-stream', { parseAs: 'buffer' }, (_req, payload, done) => {
    done(null, payload);
  });

  // RFC 7644 SCIM 2.0 JSON media type support
  server.addContentTypeParser('application/scim+json', { parseAs: 'string' }, (_req, payload, done) => {
    try {
      const body = typeof payload === 'string' && payload.trim() ? JSON.parse(payload) : {};
      done(null, body);
    } catch (err: any) {
      done(err, undefined);
    }
  });

  // ============================================================================
  // Branding Assets Static Endpoint (/branding/*) — Raster Images Only
  // ============================================================================
  server.get('/branding/*', (req, reply) => {
    const params = req.params as { '*'?: string };
    const rel = params['*'] || '';
    const ext = path.extname(rel).toLowerCase();
    if (!SAFE_BRANDING_EXTENSIONS.has(ext)) {
      return reply.status(403).send({ error: 'Unsupported branding asset format' });
    }
    if (sendVerifiedStaticFile(BRANDING_DIR_PATH, rel, req, reply)) {
      return;
    }
    return reply.status(404).send({ error: 'Branding asset not found' });
  });

  // ============================================================================
  // Authenticated WebSocket: Interactive Background Shell (/ws/terminal)
  // ============================================================================
  server.get('/ws/terminal', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    if (!isAllowedCorsOrigin(req.headers.origin as string | undefined, resolveEffectiveRequestHost(req), resolveExpectedCorsProto(req))) {
      try {
        socket.close(1008, 'Cross-origin WebSocket rejected');
      } catch {}
      return;
    }

    const auth = extractAuthContext(req);

    if (
      !auth ||
      auth.mfaEnrollmentOnly ||
      !isTechnicianOrAbove(auth.user.role) ||
      !hasUserPermission(auth.user, 'remote:connect')
    ) {
      try {
        socket.send(
          JSON.stringify({
            type: 'output',
            data: '\r\n\x1b[31m[Access Denied] Valid Technician or Super Admin session required for remote PTY shell.\x1b[0m\r\n'
          })
        );
        socket.close(1008, auth?.mfaEnrollmentOnly ? 'MFA enrollment confirmation required' : 'Authentication required');
      } catch {
        // Ignore
      }
      return;
    }

    const query = (req.query || {}) as Record<string, string>;
    let currentDeviceId = query.deviceId || '';
    const canInitialElevate = hasUserPermission(auth.user, 'remote:elevate');
    let currentRunAs: 'system' | 'user' =
      query.runAs === 'user' || !canInitialElevate ? 'user' : 'system';
    let currentShell = query.shell || '';
    let currentCols = Math.max(40, Math.min(300, parseInt(query.cols || '120', 10) || 120));
    let currentRows = Math.max(10, Math.min(120, parseInt(query.rows || '34', 10) || 34));
    let activeRelay: { write: (data: string) => void; resize: (cols: number, rows: number) => void; close: () => void } | null = null;
    let terminalMode: 'pty' | 'line_fallback' | 'unconnected' = 'unconnected';
    let fallbackLineBuffer = '';
    let openGeneration = 0;

    const closeActiveRelay = () => {
      if (activeRelay) {
        try {
          activeRelay.close();
        } catch {}
        activeRelay = null;
      }
    };

    const getDeviceRow = (devId: string) => {
      if (!devId) return null;
      return db
        .prepare(
          'SELECT id, tenant_id, device_scope, hostname, os_type, os_version, ip_address, cpu_model, ram_total_gb, status, lifecycle_state FROM devices WHERE id = ?'
        )
        .get(devId) as any;
    };

    const resolveShell = (osType: string, requestedShell: string) => {
      if (requestedShell) return requestedShell;
      if (osType === 'macos') return 'zsh';
      if (osType === 'linux') return 'bash';
      return 'powershell';
    };

    // Prompt for basic (one command per line) mode. It deliberately does not
    // imitate a real shell prompt: there is no persistent shell, no working
    // directory and (for user context) no guarantee a user is signed in.
    const getPrompt = (dev: any, runAs: 'system' | 'user', shell: string) => {
      const host = dev?.hostname || 'endpoint';
      const ctx = runAs === 'system' ? (dev?.os_type === 'windows' ? 'SYSTEM' : 'root') : 'signed-in user';
      return `[${host} · ${ctx} · ${shell} · one command per line]> `;
    };

    const NO_USER_SESSION_RE = /user session unavailable|no active non-root|no active (desktop |gui )?user|no user session|no interactive user/i;
    let noUserSession = false;
    const noUserSessionMessage = (dev: any) =>
      `\r\n\x1b[33m[No user signed in] Nobody is signed in to ${dev?.hostname || 'this device'} right now, so a terminal in the signed-in user's context isn't available. ` +
      `Switch the terminal to the System/root context, or reconnect after a user signs in.\x1b[0m\r\n`;
    const enterNoUserSessionState = (dev: any) => {
      noUserSession = true;
      terminalMode = 'unconnected';
      if (socket.readyState !== 1) return;
      try {
        socket.send(JSON.stringify({ type: 'output', data: noUserSessionMessage(dev) }));
        socket.send(
          JSON.stringify({
            type: 'status',
            mode: 'unavailable',
            deviceId: dev?.id,
            shell: currentShell,
            runAs: currentRunAs,
            reason: 'no_user_session'
          })
        );
      } catch {}
    };

    const buildBanner = () => {
      if (!currentDeviceId) {
        return `\r\n\x1b[33m[Vitrine PTY] Select an online endpoint to open a terminal session.\x1b[0m\r\n> `;
      }
      const dev = getDeviceRow(currentDeviceId);
      if (!dev || dev.lifecycle_state === 'archived' || !canUserAccessTenant(auth.user, resolveEffectiveDeviceTenantId(dev))) {
        return `\r\n\x1b[31m[Access Denied] Endpoint unavailable or not authorized for your account.\x1b[0m\r\n> `;
      }
      const osType = dev.os_type || 'windows';
      const shell = resolveShell(osType, currentShell);
      currentShell = shell;
      const prompt = getPrompt(dev, currentRunAs, shell);
      const bridgeState = agentSocketHub.isConnected(dev.id) ? 'Direct agent connection' : meshBridge.getStatus().connected ? 'MeshCentral relay' : 'Agent check-in (commands may be delayed)';
      const statusBadge = dev.status === 'online' ? 'ONLINE' : String(dev.status || 'OFFLINE').toUpperCase();

      return [
        '',
        '\x1b[36m======================================================================\x1b[0m',
        `\x1b[1;36m  Vitrine RMM Remote Shell — ${dev.hostname} (${dev.ip_address || 'N/A'}) [${statusBadge}]\x1b[0m`,
        `\x1b[33m  Operator : ${auth.user.username} | Context : ${currentRunAs === 'system' ? 'System/root' : 'Signed-in user'} | Connection : ${bridgeState}\x1b[0m`,
        `\x1b[32m  Shell    : ${shell.toUpperCase()} (${dev.os_version || osType})\x1b[0m`,
        '\x1b[36m======================================================================\x1b[0m',
        '',
        prompt
      ].join('\r\n');
    };

    const openTerminalSession = async () => {
      const gen = ++openGeneration;
      closeActiveRelay();
      fallbackLineBuffer = '';
      noUserSession = false;

      if (!currentDeviceId) {
        terminalMode = 'unconnected';
        socket.send(JSON.stringify({ type: 'status', mode: 'unconnected' }));
        socket.send(JSON.stringify({ type: 'output', data: buildBanner() }));
        return;
      }

      const dev = getDeviceRow(currentDeviceId);
      if (!dev || dev.lifecycle_state === 'archived' || !canUserAccessTenant(auth.user, resolveEffectiveDeviceTenantId(dev))) {
        terminalMode = 'unconnected';
        socket.send(JSON.stringify({ type: 'status', mode: 'unconnected', error: 'Endpoint unavailable or access denied' }));
        socket.send(
          JSON.stringify({
            type: 'output',
            data: `\r\n\x1b[31m[Access Denied] Endpoint unavailable or not authorized for your account.\x1b[0m\r\n> `
          })
        );
        return;
      }

      if (currentRunAs === 'system' && !hasUserPermission(auth.user, 'remote:elevate')) {
        currentRunAs = 'user';
      }

      const osType = dev.os_type || 'windows';
      currentShell = resolveShell(osType, currentShell);
      socket.send(
        JSON.stringify({
          type: 'status',
          mode: 'connecting',
          deviceId: dev.id,
          shell: currentShell,
          runAs: currentRunAs
        })
      );

      let relay: { write: (data: string) => void; resize: (cols: number, rows: number) => void; close: () => void } | null = null;
      let usedProtocol = 'ms2-pty';
      if (dev.status === 'online' || dev.status === 'isolated') {
        if (agentSocketHub.isConnected(dev.id)) {
          relay = agentSocketHub.openPtySession(dev.id, {
            runAs: currentRunAs,
            shell: currentShell,
            cols: currentCols,
            rows: currentRows,
            onData: (chunk) => {
              if (gen !== openGeneration || socket.readyState !== 1) return;
              if (typeof socket.bufferedAmount === 'number' && socket.bufferedAmount > 2 * 1024 * 1024) return;
              try {
                socket.send(JSON.stringify({ type: 'output', data: chunk }));
              } catch {}
            },
            onReady: (protocol) => {
              if (gen !== openGeneration || socket.readyState !== 1) return;
              try {
                socket.send(
                  JSON.stringify({
                    type: 'status',
                    mode: 'pty',
                    deviceId: dev.id,
                    shell: currentShell,
                    runAs: currentRunAs,
                    protocol,
                    recorded: false
                  })
                );
              } catch {}
            },
            onExit: (reason) => {
              if (gen !== openGeneration) return;
              activeRelay = null;
              if (currentRunAs === 'user' && NO_USER_SESSION_RE.test(String(reason || ''))) {
                enterNoUserSessionState(dev);
                return;
              }
              if (terminalMode === 'pty') {
                terminalMode = 'line_fallback';
              }
              if (socket.readyState === 1) {
                try {
                  socket.send(
                    JSON.stringify({
                      type: 'output',
                      data: `\r\n\x1b[33m[Session ended] ${reason || 'The remote shell disconnected.'} Switched to basic mode: each line you enter runs as a separate command.\x1b[0m\r\n${getPrompt(dev, currentRunAs, currentShell)}`
                    })
                  );
                  socket.send(
                    JSON.stringify({
                      type: 'status',
                      mode: 'line_fallback',
                      deviceId: dev.id,
                      shell: currentShell,
                      runAs: currentRunAs
                    })
                  );
                } catch {}
              }
            }
          });
          if (relay) usedProtocol = 'vitrine-native-pty';
        }
        if (!relay) {
          relay = await meshBridge.openInteractiveTerminalRelay(dev.id, {
            runAs: currentRunAs,
            shell: currentShell,
            cols: currentCols,
            rows: currentRows,
            onData: (chunk) => {
              if (gen !== openGeneration || socket.readyState !== 1) return;
              if (typeof socket.bufferedAmount === 'number' && socket.bufferedAmount > 2 * 1024 * 1024) return;
              try {
                socket.send(JSON.stringify({ type: 'output', data: chunk }));
              } catch {}
            },
            onReady: ({ protocol, recorded }) => {
              if (gen !== openGeneration || socket.readyState !== 1) return;
              try {
                socket.send(
                  JSON.stringify({
                    type: 'status',
                    mode: 'pty',
                    deviceId: dev.id,
                    shell: currentShell,
                    runAs: currentRunAs,
                    protocol,
                    recorded
                  })
                );
              } catch {}
            },
            onClose: (reason) => {
              if (gen !== openGeneration) return;
              activeRelay = null;
              if (currentRunAs === 'user' && NO_USER_SESSION_RE.test(String(reason || ''))) {
                enterNoUserSessionState(dev);
                return;
              }
              if (terminalMode === 'pty') {
                terminalMode = 'line_fallback';
              }
              if (socket.readyState === 1) {
                try {
                  socket.send(
                    JSON.stringify({
                      type: 'output',
                      data: `\r\n\x1b[33m[Session ended] ${reason || 'The remote connection closed.'} Switched to basic mode: each line you enter runs as a separate command.\x1b[0m\r\n${getPrompt(dev, currentRunAs, currentShell)}`
                    })
                  );
                  socket.send(
                    JSON.stringify({
                      type: 'status',
                      mode: 'line_fallback',
                      deviceId: dev.id,
                      shell: currentShell,
                      runAs: currentRunAs
                    })
                  );
                } catch {}
              }
            },
            onError: (err) => {
              if (gen !== openGeneration || socket.readyState !== 1) return;
              try {
                socket.send(
                  JSON.stringify({
                    type: 'output',
                    data: `\r\n\x1b[31m[Terminal error] ${err}\x1b[0m\r\n`
                  })
                );
              } catch {}
            }
          });
        }
      }

      if (gen !== openGeneration || socket.readyState !== 1) {
        relay?.close();
        return;
      }

      if (relay) {
        activeRelay = relay;
        terminalMode = 'pty';
        db.prepare(`
          INSERT INTO audit_logs (id, username, device_id, action, details)
          VALUES (?, ?, ?, 'Interactive PTY Shell Opened', ?)
        `).run(
          `aud-pty-${crypto.randomUUID()}`,
          auth.user.username,
          dev.id,
          `Opened live PTY tunnel (${usedProtocol} · ${currentRunAs.toUpperCase()}/${currentShell}) on ${dev.hostname}`
        );
        socket.send(
          JSON.stringify({
            type: 'output',
            data: `\x1b[36m[Connected to ${dev.hostname} — ${currentShell} as ${currentRunAs === 'system' ? (dev.os_type === 'windows' ? 'SYSTEM' : 'root') : 'the signed-in user'}${usedProtocol === 'vitrine-native-pty' ? '' : ' via MeshCentral'}]\x1b[0m\r\n`
          })
        );
        socket.send(
          JSON.stringify({
            type: 'status',
            mode: 'pty',
            deviceId: dev.id,
            shell: currentShell,
            runAs: currentRunAs
          })
        );
        return;
      }

      terminalMode = 'line_fallback';
      const reason =
        dev.status !== 'online' && dev.status !== 'isolated'
          ? 'device_offline'
          : meshBridge.getStatus().connected
            ? 'meshrelay_unavailable'
            : 'mesh_bridge_disconnected';
      socket.send(
        JSON.stringify({
          type: 'status',
          mode: 'line_fallback',
          deviceId: dev.id,
          shell: currentShell,
          runAs: currentRunAs,
          reason
        })
      );
      socket.send(
        JSON.stringify({
          type: 'output',
          data:
            `\r\n\x1b[33m[Basic mode] An interactive shell isn't available (${
              reason === 'device_offline'
                ? 'the device is offline'
                : reason === 'meshrelay_unavailable'
                  ? 'the remote connection could not be opened'
                  : 'the device has no live connection right now'
            }). Each line you enter runs as a separate command when you press Enter.\x1b[0m` +
            buildBanner()
        })
      );
    };

    const runLineCommand = async (rawCmd: string) => {
      const cmd = rawCmd.trim();
      const dev = getDeviceRow(currentDeviceId);
      if (!dev || dev.lifecycle_state === 'archived') {
        socket.send(JSON.stringify({ type: 'output', data: '\r\nDevice unavailable or archived.\r\n> ' }));
        return;
      }
      if (!canUserAccessTenant(auth.user, resolveEffectiveDeviceTenantId(dev))) {
        socket.send(JSON.stringify({ type: 'output', data: '\r\nAccess denied for target device.\r\n' }));
        return;
      }

      if (noUserSession && currentRunAs === 'user') {
        socket.send(JSON.stringify({ type: 'output', data: noUserSessionMessage(dev) }));
        return;
      }

      const shell = resolveShell(dev.os_type || 'windows', currentShell);
      const prompt = getPrompt(dev, currentRunAs, shell);

      if (!cmd) {
        socket.send(JSON.stringify({ type: 'output', data: `\r\n${prompt}` }));
        return;
      }

      if (cmd === 'clear' || cmd === 'cls') {
        socket.send(JSON.stringify({ type: 'output', data: `\x1b[2J\x1b[H${prompt}` }));
        return;
      }

      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Remote Shell Command', ?)
      `).run(
        `aud-pty-${crypto.randomUUID()}`,
        auth.user.username,
        dev.id,
        `[${currentRunAs.toUpperCase()}/${shell}] ${cmd.slice(0, 240)}`
      );

      const execRes = await meshBridge.executeCommandOnNode(dev.id, cmd, {
        runAs: currentRunAs,
        shell
      });

      if (currentRunAs === 'user' && execRes.exitCode !== 0 && NO_USER_SESSION_RE.test(String(execRes.output || ''))) {
        enterNoUserSessionState(dev);
        return;
      }

      socket.send(
        JSON.stringify({
          type: 'output',
          data: `\r\n${execRes.output}\r\n\r\n${prompt}`
        })
      );
    };

    void openTerminalSession();

    let lastTerminalAuthCheck = Date.now();
    let lastTerminalAuthEpoch = getAuthEpoch();

    const terminateTerminalSocket = (reason: string) => {
      clearInterval(terminalWatchdog);
      openGeneration++;
      closeActiveRelay();
      try {
        if (socket.readyState === 1) {
          socket.send(
            JSON.stringify({
              type: 'output',
              data: `\r\n\x1b[31m[Session Terminated] ${reason}\x1b[0m\r\n`
            })
          );
        }
      } catch {}
      try {
        socket.close(1008, reason);
      } catch {}
    };

    const verifyTerminalLiveAuth = (): boolean => {
      const currentEpoch = getAuthEpoch();
      const liveUser = isSessionTokenActive(auth.tokenHash);
      const currentDev = currentDeviceId ? getDeviceRow(currentDeviceId) : null;
      const tenantRevoked = Boolean(
        currentDeviceId &&
          (!currentDev ||
            currentDev.lifecycle_state === 'archived' ||
            !canUserAccessTenant(liveUser, resolveEffectiveDeviceTenantId(currentDev)))
      );
      const elevateRevoked = Boolean(
        currentRunAs === 'system' && (!liveUser || !hasUserPermission(liveUser, 'remote:elevate'))
      );
      if (
        !liveUser ||
        !isTechnicianOrAbove(liveUser.role) ||
        !hasUserPermission(liveUser, 'remote:connect') ||
        elevateRevoked ||
        tenantRevoked
      ) {
        terminateTerminalSocket('Your session expired or privileges were revoked.');
        return false;
      }
      auth.user = liveUser;
      lastTerminalAuthCheck = Date.now();
      lastTerminalAuthEpoch = currentEpoch;
      return true;
    };

    const terminalWatchdog = setInterval(() => {
      if (socket.readyState >= 2) {
        clearInterval(terminalWatchdog);
        return;
      }
      try {
        verifyTerminalLiveAuth();
      } catch {}
    }, 15_000);
    terminalWatchdog.unref();

    const cleanupTerminal = () => {
      clearInterval(terminalWatchdog);
      openGeneration++;
      closeActiveRelay();
    };

    socket.on('close', cleanupTerminal);
    socket.on('error', cleanupTerminal);

    socket.on('message', async (message: Buffer) => {
      try {
        const nowMs = Date.now();
        const currentEpoch = getAuthEpoch();
        const parsed = JSON.parse(message.toString());
        if (
          nowMs - lastTerminalAuthCheck > 15_000 ||
          currentEpoch !== lastTerminalAuthEpoch ||
          parsed.type === 'switch_context'
        ) {
          if (!verifyTerminalLiveAuth()) return;
        }

        if (parsed.type === 'switch_context') {
          if (parsed.runAs === 'system' && !hasUserPermission(auth.user, 'remote:elevate')) {
            socket.send(
              JSON.stringify({
                type: 'error',
                code: 'FORBIDDEN',
                status: 403,
                message: "Missing required permission 'remote:elevate' for SYSTEM/root shell context."
              })
            );
            socket.send(
              JSON.stringify({
                type: 'output',
                data: "\r\n\x1b[31m[Access Denied (403)] Missing required permission 'remote:elevate' for SYSTEM/root context.\x1b[0m\r\n> "
              })
            );
            return;
          }
          if (parsed.deviceId) {
            const candidateDev = getDeviceRow(String(parsed.deviceId));
            if (!candidateDev || !canUserAccessTenant(auth.user, resolveEffectiveDeviceTenantId(candidateDev))) {
              socket.send(
                JSON.stringify({
                  type: 'output',
                  data: `\r\n\x1b[31m[Access Denied] Endpoint unavailable or not authorized for your account.\x1b[0m\r\n> `
                })
              );
              return;
            }
            currentDeviceId = candidateDev.id;
          }
          if (parsed.runAs === 'system' || parsed.runAs === 'user') currentRunAs = parsed.runAs;
          if (parsed.shell) currentShell = String(parsed.shell);
          if (typeof parsed.cols === 'number') currentCols = Math.max(40, Math.min(300, parsed.cols));
          if (typeof parsed.rows === 'number') currentRows = Math.max(10, Math.min(120, parsed.rows));
          await openTerminalSession();
          return;
        }

        if (parsed.type === 'resize') {
          const nextCols = Math.max(40, Math.min(300, Number(parsed.cols) || currentCols));
          const nextRows = Math.max(10, Math.min(120, Number(parsed.rows) || currentRows));
          currentCols = nextCols;
          currentRows = nextRows;
          if (activeRelay) {
            activeRelay.resize(nextCols, nextRows);
          }
          return;
        }

        if (parsed.type === 'data') {
          const data = String(parsed.data ?? '');
          if (terminalMode === 'pty' && activeRelay) {
            activeRelay.write(data);
            return;
          }
          if (noUserSession && terminalMode === 'unconnected') {
            if (data.includes('\r') || data.includes('\n')) {
              socket.send(JSON.stringify({ type: 'output', data: noUserSessionMessage(getDeviceRow(currentDeviceId)) }));
            }
            return;
          }
          if (terminalMode === 'line_fallback') {
            for (const ch of data) {
              if (ch === '\r' || ch === '\n') {
                const toRun = fallbackLineBuffer;
                fallbackLineBuffer = '';
                await runLineCommand(toRun);
              } else if (ch === '\x7f' || ch === '\b') {
                if (fallbackLineBuffer.length > 0) {
                  fallbackLineBuffer = fallbackLineBuffer.slice(0, -1);
                  socket.send(JSON.stringify({ type: 'output', data: '\b \b' }));
                }
              } else if (ch === '\x03') {
                fallbackLineBuffer = '';
                const dev = getDeviceRow(currentDeviceId);
                const shell = resolveShell(dev?.os_type || 'windows', currentShell);
                socket.send(JSON.stringify({ type: 'output', data: `^C\r\n${getPrompt(dev, currentRunAs, shell)}` }));
              } else if (ch >= ' ') {
                if (fallbackLineBuffer.length < 16 * 1024) {
                  fallbackLineBuffer += ch;
                  socket.send(JSON.stringify({ type: 'output', data: ch }));
                }
              }
            }
          }
          return;
        }

        if (parsed.type === 'input') {
          const rawInput = String(parsed.data || '');
          if (terminalMode === 'pty' && activeRelay) {
            activeRelay.write(rawInput.endsWith('\r') || rawInput.endsWith('\n') ? rawInput : `${rawInput}\r`);
            return;
          }
          await runLineCommand(rawInput);
        }
      } catch {
        // Ignore malformed WS frames
      }
    });
  });

  // ============================================================================
  // Authenticated WebSocket: Real-Time Telemetry Pulse (/ws/telemetry)
  // ============================================================================
  server.get('/ws/telemetry', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    if (!isAllowedCorsOrigin(req.headers.origin as string | undefined, resolveEffectiveRequestHost(req), resolveExpectedCorsProto(req))) {
      try {
        socket.close(1008, 'Cross-origin WebSocket rejected');
      } catch {}
      return;
    }

    const query = (req.query || {}) as Record<string, string>;
    const auth = extractAuthContext(req);
    const hasAuthHeader = typeof req.headers.authorization === 'string' && req.headers.authorization.trim().length > 0;
    const hasApiKeyHeader = typeof req.headers['x-api-key'] === 'string' && req.headers['x-api-key'].trim().length > 0;

    if (auth?.mfaEnrollmentOnly) {
      try {
        socket.close(1008, 'MFA enrollment confirmation required');
      } catch {}
      return;
    }

    // Reject raw ?token= query parameter authentication on /ws/telemetry (use ephemeral ?ticket= or HttpOnly cookie)
    if ((query.token && !hasAuthHeader && !hasApiKeyHeader) || (auth && auth.authSource === 'bearer' && !hasAuthHeader)) {
      try {
        socket.close(1008, 'Raw query token is not permitted; use ephemeral ticket or session cookie');
      } catch {}
      return;
    }

    // Allow scoped Guest Portal telemetry exclusively via single-use ephemeral WS ticket
    let authorizedGuestDeviceId: string | null = null;
    let authorizedGuestGrantId: string | null = null;
    if (!auth && query.ticket) {
      const consumed = consumeEphemeralWsTicket(query.ticket);
      const resolvedGrantId = consumed?.grantId ? String(consumed.grantId) : '';
      if (resolvedGrantId) {
        const grant = db
          .prepare('SELECT id, status, expires_at, can_view_telemetry, device_ids_json FROM guest_access_grants WHERE id = ?')
          .get(resolvedGrantId) as any;
        if (
          grant &&
          grant.status === 'active' &&
          grant.can_view_telemetry &&
          grant.expires_at &&
          new Date(grant.expires_at).getTime() > Date.now()
        ) {
          try {
            const allowedIds: string[] = JSON.parse(grant.device_ids_json || '[]');
            if (query.deviceId && allowedIds.includes(query.deviceId)) {
              authorizedGuestDeviceId = query.deviceId;
              authorizedGuestGrantId = resolvedGrantId;
            }
          } catch {
            authorizedGuestDeviceId = null;
          }
        }
      }
    }

    if (!auth && !authorizedGuestDeviceId) {
      try {
        socket.close(1008, 'Authentication required');
      } catch {
        // Ignore
      }
      return;
    }

    const targetDeviceId = authorizedGuestDeviceId || query.deviceId || '';
    let lastLiveProbeAt = 0;

    const triggerLiveTelemetryProbeIfStale = (dev: any) => {
      if (!dev || !dev.mesh_node_id || dev.status !== 'online' || (dev.lifecycle_state || 'active') !== 'active') return;
      if (!meshBridge.getStatus().connected) return;
      const nowMs = Date.now();
      if (nowMs - lastLiveProbeAt < 15_000) return;

      let stale = Number(dev.ram_used_gb || 0) <= 0;
      if (!stale) {
        try {
          const latest = db
            .prepare('SELECT recorded_at FROM device_telemetry_history WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 1')
            .get(dev.id) as { recorded_at?: string } | undefined;
          if (!latest?.recorded_at) {
            stale = true;
          } else {
            const latestMs = parseUtcSqlTimestampMs(latest.recorded_at);
            stale = !Number.isFinite(latestMs) || nowMs - latestMs >= 30_000;
          }
        } catch {
          stale = true;
        }
      }
      if (stale) {
        lastLiveProbeAt = nowMs;
        void meshBridge.sampleLiveTelemetry(dev.id).catch(() => {});
      }
    };

    const emitSample = () => {
      if (socket.readyState !== 1) return; // 1 = WebSocket.OPEN

      if (auth) {
        const liveUser = isSessionTokenActive(auth.tokenHash);
        if (!liveUser) {
          socket.close(1008, 'Session expired or revoked');
          return;
        }
        auth.user = liveUser;
      } else if (authorizedGuestDeviceId && authorizedGuestGrantId) {
        const grantCheck = db
          .prepare('SELECT status, expires_at, can_view_telemetry, device_ids_json FROM guest_access_grants WHERE id = ?')
          .get(authorizedGuestGrantId) as
          | { status?: string; expires_at?: string; can_view_telemetry?: number; device_ids_json?: string }
          | undefined;
        let guestValid = false;
        if (
          grantCheck &&
          grantCheck.status === 'active' &&
          Boolean(grantCheck.can_view_telemetry) &&
          grantCheck.expires_at &&
          new Date(grantCheck.expires_at).getTime() > Date.now()
        ) {
          try {
            const allowedIds: string[] = JSON.parse(grantCheck.device_ids_json || '[]');
            guestValid = allowedIds.includes(authorizedGuestDeviceId);
          } catch {
            guestValid = false;
          }
        }
        if (!guestValid) {
          socket.close(1008, 'Guest grant expired or revoked');
          return;
        }
      }

      if (targetDeviceId) {
        const dev = db
          .prepare(`
            SELECT id, tenant_id, device_scope, status, lifecycle_state, mesh_node_id,
                   cpu_usage, ram_used_gb, ram_total_gb,
                   disk_free_gb, disk_total_gb,
                   net_rx_mbps, net_tx_mbps, uptime_seconds, last_seen
            FROM devices
            WHERE id = ?
          `)
          .get(targetDeviceId) as any;

        if (
          !dev ||
          (auth && (!hasUserPermission(auth.user, 'devices:read') || !canUserAccessTenant(auth.user, resolveEffectiveDeviceTenantId(dev))))
        ) {
          socket.close(1008, 'Unauthorized device');
          return;
        }

        const isOnline = dev.status === 'online' && (dev.lifecycle_state || 'active') === 'active';
        if (!isOnline) {
          socket.send(
            JSON.stringify({
              timestamp: new Date().toISOString(),
              deviceId: dev.id,
              online: false,
              cpuUsage: 0,
              ramUsageGb: 0,
              ramTotalGb: Number(dev.ram_total_gb || 0),
              diskFreeGb: Number(dev.disk_free_gb || 0),
              diskTotalGb: Number(dev.disk_total_gb || 0),
              netRxMbps: 0,
              netTxMbps: 0,
              networkMbps: 0
            })
          );
          return;
        }

        triggerLiveTelemetryProbeIfStale(dev);

        const cpuVal = Number(Number(dev.cpu_usage || 0).toFixed(1));
        const ramVal = Number(Number(dev.ram_used_gb || 0).toFixed(2));
        const ramTotal = Number(Number(dev.ram_total_gb || 0).toFixed(2));
        const diskFree = Number(Number(dev.disk_free_gb || 0).toFixed(2));
        const diskTotal = Number(Number(dev.disk_total_gb || 0).toFixed(2));
        const netRx = Number(Number(dev.net_rx_mbps || 0).toFixed(3));
        const netTx = Number(Number(dev.net_tx_mbps || 0).toFixed(3));
        const netTotal = Number((netRx + netTx).toFixed(2));
        socket.send(
          JSON.stringify({
            type: 'telemetry_tick',
            timestamp: new Date().toISOString(),
            deviceId: dev.id,
            online: true,
            cpu: cpuVal,
            ramGb: ramVal,
            ramTotalGb: ramTotal,
            diskFreeGb: diskFree,
            diskTotalGb: diskTotal,
            netRxMbps: netRx,
            netTxMbps: netTx,
            netMbps: netTotal.toFixed(2),
            cpuUsage: cpuVal,
            ramUsageGb: ramVal,
            networkMbps: netTotal,
            uptimeSeconds: Number(dev.uptime_seconds || 0)
          })
        );
        return;
      }

      // Control plane host telemetry fallback when no deviceId is passed (restricted to global MSP Technicians/Admins)
      if (!auth || !isTechnicianOrAbove(auth.user.role) || getAllowedTenantIds(auth.user) !== null) {
        socket.close(1008, 'Device ID required for scoped telemetry');
        return;
      }

      const cpus = os.cpus().length || 1;
      const loadPct = Number(Math.min(100, Math.max(0.5, (os.loadavg()[0] / cpus) * 100)).toFixed(1));
      const usedRamGb = Number(((os.totalmem() - os.freemem()) / (1024 * 1024 * 1024)).toFixed(1));
      refreshSharedHostNetMbpsAsync();
      const hostNetMbps = sharedHostNetMbps;

      socket.send(
        JSON.stringify({
          type: 'telemetry_tick',
          timestamp: new Date().toISOString(),
          online: true,
          cpu: loadPct,
          ramGb: usedRamGb,
          netMbps: hostNetMbps.toFixed(2),
          cpuUsage: loadPct,
          ramUsageGb: usedRamGb,
          networkMbps: hostNetMbps
        })
      );
    };

    emitSample();
    const interval = setInterval(() => {
      if (socket.readyState === 1) {
        emitSample();
      } else if (socket.readyState >= 2) {
        clearInterval(interval);
      }
    }, 2500);

    const cleanup = () => clearInterval(interval);
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  });

  // ============================================================================
  // Reverse Proxy WebSocket Self-Test Probe (/ws/proxy-selftest)
  // ============================================================================
  server.get('/ws/proxy-selftest', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    if (!isAllowedCorsOrigin(req.headers.origin as string | undefined, resolveEffectiveRequestHost(req), resolveExpectedCorsProto(req))) {
      try {
        socket.close(1008, 'Cross-origin WebSocket rejected');
      } catch {}
      return;
    }
    const auth = extractAuthContext(req);
    if (!auth || auth.mfaEnrollmentOnly) {
      try {
        socket.close(1008, auth?.mfaEnrollmentOnly ? 'MFA enrollment confirmation required' : 'Authentication required');
      } catch {}
      return;
    }
    if (!isSuperAdminRole(auth.user?.role)) {
      try {
        socket.close(1008, 'Super Admin role required for proxy self-test');
      } catch {}
      return;
    }
    const watchdog = setInterval(() => {
      if (!isSessionTokenActive(auth.tokenHash)) {
        try {
          socket.close(1008, 'Session expired or revoked');
        } catch {}
        clearInterval(watchdog);
      }
    }, 30_000);
    const stopWatchdog = () => clearInterval(watchdog);
    socket.on('close', stopWatchdog);
    socket.on('error', stopWatchdog);
    try {
      socket.send(
        JSON.stringify({
          type: 'proxy_ws_ready',
          ts: Date.now(),
          forwardedProto: req.headers['x-forwarded-proto'] || req.protocol || 'http'
        })
      );
    } catch {}

    socket.on('message', (data: Buffer | string, isBinary: boolean) => {
      try {
        if (isBinary) {
          const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
          if (buf.length > 2 * 1024 * 1024) {
            socket.close(1009, 'Probe payload exceeds 2 MiB limit');
            return;
          }
          socket.send(buf, { binary: true });
        } else {
          const text = data.toString();
          if (Buffer.byteLength(text) > 65_536) {
            socket.close(1009, 'Text probe payload exceeds 64 KiB limit');
            return;
          }
          if (text.startsWith('ping:')) {
            socket.send(`pong:${text.slice(5)}`);
          } else {
            socket.send(JSON.stringify({ type: 'echo', bytes: Buffer.byteLength(text), ts: Date.now() }));
          }
        }
      } catch {}
    });
  });

  // ============================================================================
  // Native & Companion Agent Bidirectional WebSocket Hub (/ws/agent)
  // ============================================================================
  server.get('/ws/agent', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    agentSocketHub.handleConnection(socket, req);
  });

  // ============================================================================
  // Native Live Screen & Ghost Session Binary Media Relay (/ws/media/:sessionId)
  // ============================================================================
  server.get('/ws/media/:sessionId', { websocket: true }, (rawSocket, req) => {
    const socket = (rawSocket as any).socket || rawSocket;
    if (!isAllowedCorsOrigin(req.headers.origin as string | undefined, resolveEffectiveRequestHost(req), resolveExpectedCorsProto(req))) {
      try {
        socket.close(1008, 'Cross-origin WebSocket rejected');
      } catch {}
      return;
    }

    const params = (req.params || {}) as { sessionId?: string };
    const sessionId = String(params.sessionId || '').trim();
    const sess = mediaHub.getSession(sessionId);
    if (!sess) {
      try {
        socket.close(1008, 'Media session not found or expired');
      } catch {}
      return;
    }

    const query = (req.query || {}) as Record<string, string>;
    const authCtx = extractAuthContext(req);
    const ticketAuth = !authCtx && query.ticket ? extractWsTicketAuth(query.ticket) : null;
    if (authCtx?.mfaEnrollmentOnly || ticketAuth?.mfaEnrollmentOnly) {
      try {
        socket.close(1008, 'MFA enrollment confirmation required');
      } catch {}
      return;
    }
    const authedUser = authCtx?.user || ticketAuth?.user || null;
    const sessionTokenHash = authCtx?.tokenHash || ticketAuth?.sessionTokenHash || null;

    let authorizedGuest = false;
    let authorizedGuestGrantId: string | null = null;
    let authorizedGuestCanGhost = false;
    let authorizedGuestCanScreen = false;
    if (!authedUser && query.ticket) {
      const consumed = consumeEphemeralWsTicket(query.ticket);
      if (consumed?.grantId) {
        const grant = db
          .prepare('SELECT id, status, expires_at, can_remote_screen, can_ghost_session, device_ids_json FROM guest_access_grants WHERE id = ?')
          .get(consumed.grantId) as any;
        if (grant && grant.status === 'active' && grant.expires_at && new Date(grant.expires_at).getTime() > Date.now()) {
          try {
            const allowedIds: string[] = JSON.parse(grant.device_ids_json || '[]');
            const modeAllowed = sess.mode === 'ghost' ? Boolean(grant.can_ghost_session) : Boolean(grant.can_remote_screen);
            if (allowedIds.includes(sess.deviceId) && modeAllowed) {
              authorizedGuest = true;
              authorizedGuestGrantId = String(grant.id);
              authorizedGuestCanGhost = Boolean(grant.can_ghost_session);
              authorizedGuestCanScreen = Boolean(grant.can_remote_screen);
            }
          } catch {}
        }
      }
    }

    if ((!authedUser || !sessionTokenHash) && !authorizedGuest) {
      try {
        socket.close(1008, 'Authentication required');
      } catch {}
      return;
    }

    if (authedUser) {
      const dev = db
        .prepare('SELECT tenant_id, device_scope FROM devices WHERE id = ?')
        .get(sess.deviceId) as { tenant_id?: string | null; device_scope?: string | null } | undefined;
      const ownerAllowed =
        isSuperAdminRole(authedUser.role) || !sess.ownerUserId || sess.ownerUserId === authedUser.id;
      if (
        !dev ||
        !isTechnicianOrAbove(authedUser.role) ||
        !hasUserPermission(authedUser, 'remote:connect') ||
        !canUserAccessTenant(authedUser, resolveEffectiveDeviceTenantId(dev)) ||
        !ownerAllowed ||
        (sess.mode === 'ghost' && !isSuperAdminRole(authedUser.role) && !hasUserPermission(authedUser, 'remote:unattended'))
      ) {
        try {
          socket.close(1008, 'Forbidden');
        } catch {}
        return;
      }
    } else if (authorizedGuest) {
      if (
        (sess.guestGrantId && sess.guestGrantId !== authorizedGuestGrantId) ||
        (!sess.guestGrantId && sess.ownerUserId)
      ) {
        try {
          socket.close(1008, 'Forbidden');
        } catch {}
        return;
      }
    }

    let isGhostPermitted = authedUser
      ? (isSuperAdminRole(authedUser.role) || hasUserPermission(authedUser, 'remote:unattended'))
      : authorizedGuestCanGhost;
    let isViewOnlySession =
      sess.mode === 'view_only' ||
      query.viewOnly === '1' ||
      query.viewOnly === 'true' ||
      query.mode === 'view_only' ||
      (authedUser
        ? !hasUserPermission(authedUser, 'remote:connect')
        : (sess.mode !== 'ghost' && !authorizedGuestCanScreen));

    if (!mediaHub.attachViewer(sessionId, socket)) {
      try {
        socket.close(1008, 'Session unavailable');
      } catch {}
      return;
    }

    const mediaAuthTimer = setInterval(() => {
      try {
        const activeSession = mediaHub.getSession(sessionId);
        if (!activeSession || activeSession.closing) {
          socket.close(1008, 'Media session closed');
          return;
        }
        if (sessionTokenHash) {
          const liveUser = isSessionTokenActive(sessionTokenHash);
          const dev = db
            .prepare('SELECT tenant_id, device_scope FROM devices WHERE id = ?')
            .get(activeSession.deviceId) as { tenant_id?: string | null; device_scope?: string | null } | undefined;
          const ghostDenied =
            activeSession.mode === 'ghost' &&
            Boolean(liveUser) &&
            !isSuperAdminRole(liveUser!.role) &&
            !hasUserPermission(liveUser!, 'remote:unattended');
          const ownerStillAllowed =
            Boolean(liveUser) &&
            (isSuperAdminRole(liveUser!.role) ||
              !activeSession.ownerUserId ||
              activeSession.ownerUserId === liveUser!.id);
          if (
            !liveUser ||
            !dev ||
            !isTechnicianOrAbove(liveUser.role) ||
            !hasUserPermission(liveUser, 'remote:connect') ||
            !canUserAccessTenant(liveUser, resolveEffectiveDeviceTenantId(dev)) ||
            !ownerStillAllowed ||
            ghostDenied
          ) {
            socket.close(1008, 'Session expired or revoked');
            return;
          }
          isGhostPermitted = isSuperAdminRole(liveUser.role) || hasUserPermission(liveUser, 'remote:unattended');
          isViewOnlySession =
            activeSession.mode === 'view_only' ||
            query.viewOnly === '1' ||
            query.viewOnly === 'true' ||
            query.mode === 'view_only' ||
            !hasUserPermission(liveUser, 'remote:connect');
        } else if (authorizedGuestGrantId) {
          const grant = db
            .prepare('SELECT status, expires_at, can_remote_screen, can_ghost_session, device_ids_json FROM guest_access_grants WHERE id = ?')
            .get(authorizedGuestGrantId) as
            | {
                status?: string;
                expires_at?: string;
                can_remote_screen?: number;
                can_ghost_session?: number;
                device_ids_json?: string;
              }
            | undefined;
          let guestStillValid = false;
          if (grant && grant.status === 'active' && grant.expires_at && new Date(grant.expires_at).getTime() > Date.now()) {
            try {
              const allowedIds: string[] = JSON.parse(grant.device_ids_json || '[]');
              const modeAllowed =
                activeSession.mode === 'ghost' ? Boolean(grant.can_ghost_session) : Boolean(grant.can_remote_screen);
              guestStillValid = allowedIds.includes(activeSession.deviceId) && modeAllowed;
            } catch {
              guestStillValid = false;
            }
          }
          if (!guestStillValid) {
            socket.close(1008, 'Guest access expired or revoked');
            return;
          }
          isGhostPermitted = Boolean(grant?.can_ghost_session);
          isViewOnlySession =
            activeSession.mode === 'view_only' ||
            query.viewOnly === '1' ||
            query.viewOnly === 'true' ||
            query.mode === 'view_only' ||
            (activeSession.mode !== 'ghost' && !grant?.can_remote_screen);
        }
      } catch {}
    }, 20_000);
    mediaAuthTimer.unref();

    socket.on('message', (raw: Buffer | string) => {
      try {
        const activeSession = mediaHub.getSession(sessionId);
        if (!activeSession || activeSession.closing) return;
        const viewOnlyEffective = Boolean(isViewOnlySession || activeSession.mode === 'view_only');
        mediaHub.forwardViewerMessage(sessionId, raw, {
          isGuest: Boolean(authorizedGuest),
          viewOnly: viewOnlyEffective,
          isGhostPermitted: Boolean(isGhostPermitted),
          actor: authedUser?.username,
          viewerSocket: socket
        });
      } catch {}
    });

    const cleanup = () => {
      clearInterval(mediaAuthTimer);
      mediaHub.detachViewer(sessionId, socket);
    };
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  });

  // ============================================================================
  // Intel AMT / vPro Hardware KVM & Serial-Over-LAN Bridges (/ws/amt-kvm, /ws/amt-sol)
  // ============================================================================
  const authorizeAmtWs = (
    rawSocket: any,
    req: any,
    mode: AmtWsMode
  ): { socket: any; deviceId: string; sessionTokenHash: string } | null => {
    const socket = (rawSocket as any).socket || rawSocket;
    if (!isAllowedCorsOrigin(req.headers.origin as string | undefined, resolveEffectiveRequestHost(req), resolveExpectedCorsProto(req))) {
      try {
        socket.close(1008, 'Cross-origin WebSocket rejected');
      } catch {}
      return null;
    }

    if (!isModuleEnabled('intel_amt')) {
      try {
        socket.close(1008, 'Intel AMT module is disabled');
      } catch {}
      return null;
    }

    const params = (req.params || {}) as { deviceId?: string };
    const deviceId = String(params.deviceId || '').trim();
    const query = (req.query || {}) as Record<string, string>;
    const authCtx = extractAuthContext(req);
    const ticketAuth = !authCtx && query.ticket ? extractWsTicketAuth(query.ticket) : null;
    if (authCtx?.mfaEnrollmentOnly || ticketAuth?.mfaEnrollmentOnly) {
      try {
        socket.close(1008, 'MFA enrollment confirmation required');
      } catch {}
      return null;
    }
    const authedUser = authCtx?.user || ticketAuth?.user || null;
    const sessionTokenHash = authCtx?.tokenHash || ticketAuth?.sessionTokenHash || '';
    if (!authedUser || !sessionTokenHash || !isTechnicianOrAbove(authedUser.role) || !hasUserPermission(authedUser, 'remote:connect')) {
      try {
        socket.close(1008, 'Authentication required');
      } catch {}
      return null;
    }
    const dev = db
      .prepare('SELECT tenant_id, device_scope, lifecycle_state FROM devices WHERE id = ?')
      .get(deviceId) as { tenant_id?: string | null; device_scope?: string | null; lifecycle_state?: string | null } | undefined;
    if (!dev || !canUserAccessTenant(authedUser, resolveEffectiveDeviceTenantId(dev))) {
      try {
        socket.close(1008, 'Device unavailable');
      } catch {}
      return null;
    }
    if (String(dev.lifecycle_state || 'active').toLowerCase() === 'archived') {
      try {
        socket.close(1008, 'Device is archived');
      } catch {}
      return null;
    }

    const amtToken = String(query.amtToken || '').trim();
    if (amtToken) {
      if (!consumeAmtWsToken(amtToken, deviceId, mode, authedUser.id)) {
        try {
          socket.close(1008, 'Invalid or expired AMT session authorization token');
        } catch {}
        return null;
      }
    } else {
      let consentRequired = true;
      try {
        consentRequired = resolveDeviceRemoteConsentPolicy(deviceId, 'screen').required;
      } catch {
        consentRequired = true;
      }
      if (consentRequired) {
        try {
          socket.close(1008, 'Remote user consent is required before connecting to Intel AMT');
        } catch {}
        return null;
      }
    }

    try {
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Intel vPro Out-of-Band Session Initiated', ?)
      `).run(
        `aud-amt-ws-${crypto.randomUUID()}`,
        authedUser.username,
        deviceId,
        `Opened /ws/${mode === 'amt_kvm' ? 'amt-kvm' : 'amt-sol'} WebSocket session (${amtToken ? 'token-authorized' : 'no-consent-required'}).`
      );
    } catch {}

    return {
      socket,
      deviceId,
      sessionTokenHash
    };
  };

  const attachAmtSessionWatchdog = (socket: any, deviceId: string, sessionTokenHash: string) => {
    const timer = setInterval(() => {
      try {
        const liveUser = isSessionTokenActive(sessionTokenHash);
        const dev = db
          .prepare('SELECT tenant_id, device_scope FROM devices WHERE id = ?')
          .get(deviceId) as { tenant_id?: string | null; device_scope?: string | null } | undefined;
        if (
          !liveUser ||
          !dev ||
          !isTechnicianOrAbove(liveUser.role) ||
          !hasUserPermission(liveUser, 'remote:connect') ||
          !canUserAccessTenant(liveUser, resolveEffectiveDeviceTenantId(dev))
        ) {
          socket.close(1008, 'Session expired or revoked');
        }
      } catch {}
    }, 20_000);
    timer.unref();
    const stopTimer = () => clearInterval(timer);
    socket.on('close', stopTimer);
    socket.on('error', stopTimer);
  };

  server.get('/ws/amt-kvm/:deviceId', { websocket: true }, (rawSocket, req) => {
    const ctx = authorizeAmtWs(rawSocket, req, 'amt_kvm');
    if (!ctx) return;
    attachAmtSessionWatchdog(ctx.socket, ctx.deviceId, ctx.sessionTokenHash);
    void handleAmtKvmWebSocket(ctx.socket, ctx.deviceId);
  });

  server.get('/ws/amt-sol/:deviceId', { websocket: true }, (rawSocket, req) => {
    const ctx = authorizeAmtWs(rawSocket, req, 'amt_sol');
    if (!ctx) return;
    attachAmtSessionWatchdog(ctx.socket, ctx.deviceId, ctx.sessionTokenHash);
    void handleAmtSolWebSocket(ctx.socket, ctx.deviceId);
  });

  // ============================================================================
  // Register REST API Routes
  // ============================================================================
  await registerApiRoutes(server);

  // ============================================================================
  // Serve Frontend Bundle & HTML5 SPA Fallback (Docker & Bare-Metal)
  // ============================================================================
  const FRONTEND_CANDIDATES = [
    path.resolve(__dirname, '../../frontend/dist'),
    path.resolve(__dirname, '../frontend/dist'),
    path.resolve(process.cwd(), 'frontend/dist')
  ];
  const FRONTEND_DIST = FRONTEND_CANDIDATES.find((p) => fs.existsSync(p)) || FRONTEND_CANDIDATES[0];

  server.setNotFoundHandler((req, reply) => {
    const pathname = (req.raw.url || '/').split('?')[0];

    // Never serve HTML for unknown /api, /scim, /ws, or /branding paths
    if (
      pathname === '/api' ||
      pathname.startsWith('/api/') ||
      pathname === '/scim' ||
      pathname.startsWith('/scim/') ||
      pathname === '/ws' ||
      pathname.startsWith('/ws/') ||
      pathname.startsWith('/branding/')
    ) {
      return reply.status(404).send({ error: 'Endpoint Not Found' });
    }

    if ((req.method === 'GET' || req.method === 'HEAD') && fs.existsSync(FRONTEND_DIST)) {
      const requestedFile = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      if (sendVerifiedStaticFile(FRONTEND_DIST, requestedFile, req, reply)) {
        return;
      }

      // SPA route fallback (e.g., /remote, /guest/:id, /temporarysession) when pathname has no file extension
      if (!path.extname(pathname)) {
        if (sendVerifiedStaticFile(FRONTEND_DIST, 'index.html', req, reply)) {
          return;
        }
      }
    }

    return reply.status(404).send({ error: 'Endpoint Not Found' });
  });

  // Start periodic background tasks & opt-in Intel AMT MPS listener (if configured + enabled)
  startScheduler();
  amtMpsServer.syncFromDatabase();

  const PORT = parseInt(process.env.PORT || '8080', 10);
  const HOST = process.env.HOST || '0.0.0.0';

  const gracefulShutdown = async (signal: string) => {
    console.log(`\n[Vitrine RMM] Received ${signal} — shutting down cleanly...`);
    stopScheduler();
    amtMpsServer.stop();
    await mediaHub.shutdown();
    agentSocketHub.shutdown();
    try {
      await server.close();
    } catch {
      // Ignore
    }
    closeDatabase();
    process.exit(0);
  };

  process.once('SIGINT', () => void gracefulShutdown('SIGINT'));
  process.once('SIGTERM', () => void gracefulShutdown('SIGTERM'));

  try {
    await server.listen({ port: PORT, host: HOST });
    systemUpdaterService.markPostRestartHealthy();
    console.log(`\n🔮 Vitrine RMM v${APP_VERSION} control plane listening on http://${HOST}:${PORT}`);
    try {
      if (!hasConfiguredAdminUser()) {
        const setupCode = ensureSetupCode();
        const publicUrl = process.env.VITRINE_PUBLIC_URL || `http://<this-server>:${PORT}`;
        console.log(renderSetupCodeBanner(setupCode, publicUrl));
      } else {
        clearSetupCode();
      }
    } catch (setupErr) {
      console.error('[Vitrine RMM] Could not prepare the first-run setup code:', setupErr);
    }
  } catch (err) {
    server.log.error(err);
    const bootAttempts = Number(bootWatchdog.data?.bootAttempts || 0);
    let autoRollbackEnabled = true;
    try {
      const sRow = db.prepare('SELECT update_auto_rollback FROM settings WHERE id = 1').get() as
        | { update_auto_rollback?: number }
        | undefined;
      autoRollbackEnabled = sRow?.update_auto_rollback !== 0;
    } catch {}
    if (bootWatchdog.active && bootAttempts >= 2 && autoRollbackEnabled) {
      try {
        await systemUpdaterService.executeRollback({
          backupId: bootWatchdog.data?.backupId || undefined,
          backupFilePath: bootWatchdog.data?.backupFilePath || undefined,
          backupSha256: bootWatchdog.data?.backupSha256 || undefined,
          backupPassphraseEnc: bootWatchdog.data?.backupPassphraseEnc || undefined,
          targetCommit: bootWatchdog.data?.fromCommit,
          actorUsername: 'watchdog'
        });
      } catch (rbErr) {
        server.log.error(rbErr);
      }
    }
    process.exit(1);
  }
}

const isDirectEntrypoint = (() => {
  try {
    if (!process.argv[1]) return false;
    return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
  } catch {
    return false;
  }
})();

if (isDirectEntrypoint && process.env.VITRINE_DISABLE_AUTOSTART !== 'true') {
  startServer();
}
