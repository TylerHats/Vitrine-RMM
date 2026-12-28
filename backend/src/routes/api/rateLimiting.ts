import crypto from 'crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import rateLimit, { type RateLimitPluginOptions } from '@fastify/rate-limit';

type VerifiedAgentDeviceResolver = (rawToken: string) => string | null;
type VerifiedUserIdResolver = (req: FastifyRequest) => string | null;

let resolveVerifiedAgentDeviceId: VerifiedAgentDeviceResolver | null = null;
let resolveVerifiedUserId: VerifiedUserIdResolver | null = null;

export function configureRateLimitKeyResolvers(resolvers: {
  resolveVerifiedAgentDeviceId?: VerifiedAgentDeviceResolver | null;
  resolveVerifiedUserId?: VerifiedUserIdResolver | null;
}): void {
  if (resolvers.resolveVerifiedAgentDeviceId !== undefined) {
    resolveVerifiedAgentDeviceId = resolvers.resolveVerifiedAgentDeviceId;
  }
  if (resolvers.resolveVerifiedUserId !== undefined) {
    resolveVerifiedUserId = resolvers.resolveVerifiedUserId;
  }
}

const rateLimitedInstances = new WeakSet<FastifyInstance>();

/**
 * Mark a Fastify instance as having global rate limiting attached so calling
 * registration from both server startup and registerApiRoutes stays idempotent.
 */
export function claimRateLimitRegistration(server: FastifyInstance): boolean {
  if (rateLimitedInstances.has(server)) return false;
  rateLimitedInstances.add(server);
  return true;
}

function parsePositiveIntEnv(envName: string, fallback: number): number {
  const raw = process.env[envName];
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function shortHash(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex').slice(0, 24);
}

function normalizeBucketPath(rawUrl?: string): string {
  const pathOnly = String(rawUrl || '/').split('?')[0] || '/';
  const collapsed = pathOnly.replace(/\/{2,}/g, '/');
  try {
    return decodeURIComponent(collapsed).toLowerCase();
  } catch {
    return collapsed.toLowerCase();
  }
}

// Keep extractCookieToken removed via unused cleanup if no longer referenced

type RateBucket = 'agent' | 'strict' | 'api' | 'web';

function resolveVerifiedDeviceBucketKey(req: FastifyRequest, ip: string): string {
  const rawTok = String(req.headers['x-vitrine-agent-token'] || '').trim();
  if (rawTok && resolveVerifiedAgentDeviceId) {
    try {
      const devId = resolveVerifiedAgentDeviceId(rawTok);
      if (devId) return `agent:dev:${devId}`;
    } catch {
      // Fallback to IP if resolver fails
    }
  }
  return `agent:ip:${ip}`;
}

function classifyRateBucket(req: FastifyRequest): RateBucket {
  const p = normalizeBucketPath(req.raw?.url || req.url);
  const method = String(req.method || 'GET').toUpperCase();

  if (
    p === '/api/health' ||
    p.startsWith('/api/proxy-tls/') ||
    p === '/ws/agent' ||
    p === '/api/agent/checkin' ||
    p === '/api/agent/telemetry' ||
    p === '/api/agent/tasks' ||
    p.startsWith('/api/agent/tasks/') ||
    p === '/api/agent/task-result' ||
    p === '/api/agent/enroll' ||
    p === '/api/agent/laps-escrow' ||
    p === '/api/agent/filevault-escrow' ||
    p === '/api/agent/banner-ack' ||
    p === '/api/agent/quicksupport/promote' ||
    p === '/api/agent/update-check' ||
    p === '/api/agent/ota-manifest' ||
    p.startsWith('/api/agent/ota-binary/') ||
    p.startsWith('/api/agent/ota/') ||
    p === '/api/agent/chat' ||
    p === '/api/agent/binary' ||
    p === '/api/agent/mesh-binary' ||
    p === '/api/agent/deploy' ||
    p === '/api/agent/download' ||
    p.startsWith('/api/agent/files') ||
    p.startsWith('/api/agent/consent') ||
    p.startsWith('/api/agent/ws')
  ) {
    return 'agent';
  }

  if (
    p === '/api/auth/login' ||
    p === '/api/auth/login/verify-mfa' ||
    p.startsWith('/api/auth/passkey/login/') ||
    p.startsWith('/api/auth/passkey/step-up/') ||
    p === '/api/auth/setup-initial-admin' ||
    p.startsWith('/api/auth/password-reset/') ||
    p === '/api/auth/mfa' ||
    p === '/api/auth/verify-mfa' ||
    p === '/api/auth/mfa-setup' ||
    p === '/api/auth/mfa/enroll' ||
    p === '/api/auth/oidc/login' ||
    p === '/api/auth/oidc/callback' ||
    p === '/api/auth/oidc/step-up' ||
    (p === '/api/quicksupport/sessions' && method === 'POST') ||
    p.startsWith('/api/guest-portal/') ||
    p.startsWith('/api/guest/')
  ) {
    return 'strict';
  }

  if (p.startsWith('/api/') || p === '/api') {
    return 'api';
  }

  return 'web';
}

/**
 * Tiered Fastify global rate-limiter configuration:
 * - agent: high fleet throughput keyed by hashed agent token (falls back to IP)
 * - strict: low per-IP burst cap for auth, password-reset, guest, and QuickSupport session creation
 * - api: generous UI/API bucket keyed by session cookie / API key / bearer token (falls back to IP)
 * - web: static assets, branding images, and WebSocket upgrade endpoints keyed by IP
 */
export function buildGlobalRateLimitOptions(): RateLimitPluginOptions {
  return {
    global: true,
    timeWindow: '1 minute',
    skipOnError: true,
    addHeaders: {
      'x-ratelimit-limit': true,
      'x-ratelimit-remaining': true,
      'x-ratelimit-reset': true,
      'retry-after': true
    },
    addHeadersOnExceeding: {
      'x-ratelimit-limit': true,
      'x-ratelimit-remaining': true,
      'x-ratelimit-reset': true
    },
    keyGenerator: (req: FastifyRequest) => {
      const bucket = classifyRateBucket(req);
      const ip = String(req.ip || 'unknown');

      if (bucket === 'agent') {
        return resolveVerifiedDeviceBucketKey(req, ip);
      }

      if (bucket === 'strict') {
        const p = normalizeBucketPath(req.raw?.url || req.url);
        const strictGroup = p.startsWith('/api/auth/')
          ? 'auth'
          : p.startsWith('/api/guest-portal/') || p.startsWith('/api/guest/')
            ? 'guest'
            : 'qs';
        return `strict:${strictGroup}:${ip}`;
      }

      if (bucket === 'api') {
        try {
          const userId = req.auth?.user?.id || resolveVerifiedUserId?.(req) || null;
          if (userId) {
            return `api:user:${shortHash(userId)}`;
          }
        } catch {
          // Fall back to IP bucket on auth lookup errors
        }
        return `api:ip:${ip}`;
      }

      return `web:ip:${ip}`;
    },
    max: (req: FastifyRequest) => {
      const bucket = classifyRateBucket(req);
      if (bucket === 'agent') return parsePositiveIntEnv('VITRINE_RATE_LIMIT_MAX_AGENT', 1200);
      if (bucket === 'strict') return parsePositiveIntEnv('VITRINE_RATE_LIMIT_MAX_STRICT', 30);
      if (bucket === 'api') return parsePositiveIntEnv('VITRINE_RATE_LIMIT_MAX_API', 400);
      return parsePositiveIntEnv('VITRINE_RATE_LIMIT_MAX_WEB', 300);
    },
    errorResponseBuilder: (_req, context) => ({
      statusCode: 429,
      error: `Too many requests. Please wait ${Math.max(1, Math.ceil(context.ttl / 1000))}s before trying again.`,
      retryAfterSec: Math.max(1, Math.ceil(context.ttl / 1000))
    })
  };
}

/**
 * Registers @fastify/rate-limit AND attaches an instance-level onRequest hook so
 * unauthenticated 401 / forbidden 403 / disabled-module responses rejected inside
 * registerGlobalAuthHook are still throttled before auth and body parsing.
 * @fastify/rate-limit marks req[rateLimitRan] = true to avoid double-counting.
 */
export async function registerGlobalRateLimiting(server: FastifyInstance): Promise<void> {
  if (!claimRateLimitRegistration(server)) return;
  await server.register(rateLimit, buildGlobalRateLimitOptions());
  const limiterHook = server.rateLimit();
  server.addHook('onRequest', async (request, reply) => {
    if (request.method === 'OPTIONS') return;
    return limiterHook.call(server, request, reply);
  });
}
