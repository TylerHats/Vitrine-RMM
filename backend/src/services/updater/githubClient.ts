import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { APP_VERSION, DATA_DIR_PATH } from '../../db/index.js';
import { safeOutboundFetch } from '../vault/index.js';

export interface GitHubCatalogError {
  kind: 'rate_limit' | 'network' | 'http_error';
  message: string;
  resetAt: string | null;
  status: number | null;
  authenticated: boolean;
}

export interface GitHubRateLimitInfo {
  limit: number | null;
  remaining: number | null;
  resetAt: string | null;
  authenticated: boolean;
}

export interface GitHubFetchResult<T = any> {
  ok: boolean;
  status: number | null;
  notModified: boolean;
  data: T | null;
  error: GitHubCatalogError | null;
  rateLimit: GitHubRateLimitInfo;
}

interface HttpCacheEntry {
  etag: string;
  data: unknown;
  savedAtMs: number;
}

const MAX_CACHE_ENTRIES = 32;
const MAX_PERSIST_ENTRY_BYTES = 1024 * 1024;

let cacheHydrated = false;
const httpEtagCache = new Map<string, HttpCacheEntry>();

export function getConfiguredGitHubToken(): string {
  return String(process.env.VITRINE_GITHUB_TOKEN || process.env.GITHUB_TOKEN || '').trim();
}

export function resetGitHubHttpCacheForTesting(): void {
  httpEtagCache.clear();
  cacheHydrated = false;
}

function getHttpCacheFilePath(): string {
  return path.join(DATA_DIR_PATH, 'agent-slots', 'github-http-cache.json');
}

function hydrateCacheFromDisk(): void {
  if (cacheHydrated) return;
  cacheHydrated = true;
  try {
    const filePath = getHttpCacheFilePath();
    if (!fs.existsSync(filePath)) return;
    if (fs.lstatSync(filePath).isSymbolicLink()) return;
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
    for (const [url, entry] of Object.entries(raw as Record<string, any>)) {
      if (
        typeof url === 'string' &&
        entry &&
        typeof entry.etag === 'string' &&
        entry.etag.trim() &&
        entry.data !== undefined &&
        typeof entry.savedAtMs === 'number'
      ) {
        httpEtagCache.set(url, {
          etag: entry.etag,
          data: entry.data,
          savedAtMs: entry.savedAtMs
        });
      }
      if (httpEtagCache.size >= MAX_CACHE_ENTRIES) break;
    }
  } catch {
    // Ignore corrupt or unreadable cache file
  }
}

function persistCacheToDisk(): void {
  try {
    const filePath = getHttpCacheFilePath();
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (fs.existsSync(filePath) && fs.lstatSync(filePath).isSymbolicLink()) {
      return;
    }

    const obj: Record<string, HttpCacheEntry> = {};
    for (const [url, entry] of httpEtagCache.entries()) {
      const serialized = JSON.stringify(entry);
      if (serialized && Buffer.byteLength(serialized, 'utf8') <= MAX_PERSIST_ENTRY_BYTES) {
        obj[url] = entry;
      }
    }

    const tmpPath = path.join(dir, `.github-http-cache.tmp.${crypto.randomUUID().slice(0, 8)}`);
    fs.writeFileSync(tmpPath, JSON.stringify(obj), { mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
  } catch {
    // Best-effort persistence only
  }
}

function evictOldestIfNeeded(): void {
  while (httpEtagCache.size >= MAX_CACHE_ENTRIES) {
    let oldestKey: string | null = null;
    let oldestMs = Infinity;
    for (const [k, v] of httpEtagCache.entries()) {
      if (v.savedAtMs < oldestMs) {
        oldestMs = v.savedAtMs;
        oldestKey = k;
      }
    }
    if (oldestKey === null) break;
    httpEtagCache.delete(oldestKey);
  }
}

function firstHeaderValue(headers: Record<string, string | string[] | undefined>, name: string): string | null {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return v[0] ?? null;
      return typeof v === 'string' ? v : null;
    }
  }
  return null;
}

function parseRateLimitHeaders(
  headers: Record<string, string | string[] | undefined>,
  authenticated: boolean
): GitHubRateLimitInfo {
  const limitRaw = firstHeaderValue(headers, 'x-ratelimit-limit');
  const remainingRaw = firstHeaderValue(headers, 'x-ratelimit-remaining');
  const resetRaw = firstHeaderValue(headers, 'x-ratelimit-reset');
  const retryAfterRaw = firstHeaderValue(headers, 'retry-after');

  const limit = limitRaw !== null && /^\d+$/.test(limitRaw.trim()) ? Number(limitRaw.trim()) : null;
  const remaining = remainingRaw !== null && /^\d+$/.test(remainingRaw.trim()) ? Number(remainingRaw.trim()) : null;

  let resetAt: string | null = null;
  if (resetRaw !== null && /^\d+$/.test(resetRaw.trim())) {
    const secs = Number(resetRaw.trim());
    if (Number.isFinite(secs) && secs > 0) {
      resetAt = new Date(secs * 1000).toISOString();
    }
  } else if (retryAfterRaw !== null && /^\d+$/.test(retryAfterRaw.trim())) {
    const secs = Number(retryAfterRaw.trim());
    if (Number.isFinite(secs) && secs >= 0) {
      resetAt = new Date(Date.now() + secs * 1000).toISOString();
    }
  }

  return { limit, remaining, resetAt, authenticated };
}

function isApiGitHubHost(urlStr: string): boolean {
  try {
    return new URL(urlStr).hostname.toLowerCase() === 'api.github.com';
  } catch {
    return false;
  }
}

export async function fetchGitHubJson<T = any>(
  urlStr: string,
  opts?: {
    maxBytes?: number;
    timeoutMs?: number;
    maxRedirects?: number;
    persistCache?: boolean;
    allowLoopback?: boolean;
  }
): Promise<GitHubFetchResult<T>> {
  hydrateCacheFromDisk();

  const token = getConfiguredGitHubToken();
  const canAttachToken = Boolean(token && isApiGitHubHost(urlStr));
  const cached = httpEtagCache.get(urlStr);

  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': `Vitrine-RMM/${APP_VERSION}`
  };
  if (canAttachToken) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (cached?.etag) {
    headers['If-None-Match'] = cached.etag;
  }

  let res;
  try {
    res = await safeOutboundFetch(urlStr, {
      method: 'GET',
      timeoutMs: opts?.timeoutMs ?? 10_000,
      maxBytes: opts?.maxBytes ?? 512 * 1024,
      maxRedirects: opts?.maxRedirects ?? 5,
      headers,
      allowLoopback: opts?.allowLoopback
    });
  } catch (err: any) {
    return {
      ok: false,
      status: null,
      notModified: false,
      data: null,
      error: {
        kind: 'network',
        message: err?.message || 'Network error contacting GitHub',
        resetAt: null,
        status: null,
        authenticated: canAttachToken
      },
      rateLimit: {
        limit: null,
        remaining: null,
        resetAt: null,
        authenticated: canAttachToken
      }
    };
  }

  const rateLimit = parseRateLimitHeaders(res.headers || {}, canAttachToken);

  if (res.status === 304 && cached) {
    cached.savedAtMs = Date.now();
    httpEtagCache.set(urlStr, cached);
    if (opts?.persistCache !== false) {
      persistCacheToDisk();
    }
    return {
      ok: true,
      status: 304,
      notModified: true,
      data: cached.data as T,
      error: null,
      rateLimit
    };
  }

  if (res.ok) {
    let data: T;
    try {
      data = JSON.parse(res.bodyBuffer.toString('utf8')) as T;
    } catch {
      return {
        ok: false,
        status: res.status,
        notModified: false,
        data: null,
        error: {
          kind: 'http_error',
          message: `GitHub API returned invalid JSON (HTTP ${res.status})`,
          resetAt: null,
          status: res.status,
          authenticated: canAttachToken
        },
        rateLimit
      };
    }

    const etag = firstHeaderValue(res.headers || {}, 'etag');
    if (etag && etag.trim()) {
      if (!httpEtagCache.has(urlStr)) {
        evictOldestIfNeeded();
      }
      httpEtagCache.set(urlStr, {
        etag: etag.trim(),
        data,
        savedAtMs: Date.now()
      });
      if (opts?.persistCache !== false) {
        persistCacheToDisk();
      }
    }

    return {
      ok: true,
      status: res.status,
      notModified: false,
      data,
      error: null,
      rateLimit
    };
  }

  const retryAfter = firstHeaderValue(res.headers || {}, 'retry-after');
  const bodySnippet = res.bodyBuffer ? res.bodyBuffer.toString('utf8', 0, Math.min(res.bodyBuffer.length, 512)) : '';
  const isRateLimited =
    (res.status === 403 || res.status === 429) &&
    (rateLimit.remaining === 0 || Boolean(retryAfter) || /rate limit/i.test(bodySnippet));

  if (isRateLimited) {
    const resetSuffix = rateLimit.resetAt ? ` (resets at ${rateLimit.resetAt})` : '';
    return {
      ok: false,
      status: res.status,
      notModified: false,
      data: null,
      error: {
        kind: 'rate_limit',
        message: `GitHub API rate limit exceeded${resetSuffix}`,
        resetAt: rateLimit.resetAt,
        status: res.status,
        authenticated: canAttachToken
      },
      rateLimit
    };
  }

  return {
    ok: false,
    status: res.status,
    notModified: false,
    data: null,
    error: {
      kind: 'http_error',
      message: `GitHub API returned HTTP ${res.status}`,
      resetAt: null,
      status: res.status,
      authenticated: canAttachToken
    },
    rateLimit
  };
}
