
export const API_BASE = '/api';

export class ApiError extends Error {
  public status: number;
  public code?: string;
  public payload?: unknown;

  constructor(message: string, status: number, code?: string, payload?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.payload = payload;
  }
}

export function getStoredSessionToken(): string | null {
  return null;
}

export function setStoredSessionToken(token: string | null = null): void {
  void token;
  try {
    sessionStorage.removeItem('vitrine_session_token');
  } catch {
    // Ignore storage errors
  }
}

const guestMemoryTokens = new Map<string, string>();

export function getStoredGuestToken(grantId: string): string | null {
  const mem = guestMemoryTokens.get(grantId);
  if (mem) return mem;
  try {
    return sessionStorage.getItem(`vitrine_guest_token_${grantId}`);
  } catch {
    return null;
  }
}

export function setStoredGuestToken(grantId: string, token: string | null): void {
  if (token) {
    guestMemoryTokens.set(grantId, token);
  } else {
    guestMemoryTokens.delete(grantId);
  }
  try {
    if (token) {
      sessionStorage.setItem(`vitrine_guest_token_${grantId}`, token);
    } else {
      sessionStorage.removeItem(`vitrine_guest_token_${grantId}`);
    }
  } catch {
    // Ignore
  }
}

export async function requestJson<T>(
  path: string,
  options: RequestInit & {
    returnErrorPayload?: boolean;
    guestGrantId?: string;
    suppressAuthEvent?: boolean;
    suppressMfaEvent?: boolean;
    timeoutMs?: number;
  } = {}
): Promise<T> {
  const {
    returnErrorPayload,
    guestGrantId,
    suppressAuthEvent,
    suppressMfaEvent,
    timeoutMs,
    headers: customHeaders,
    signal: callerSignal,
    ...fetchOpts
  } = options;
  const method = String(fetchOpts.method || 'GET').toUpperCase();
  const headers: Record<string, string> = {
    ...(customHeaders as Record<string, string>)
  };

  if (method !== 'GET' && method !== 'HEAD') {
    headers['X-Vitrine-CSRF'] = '1';
  }

  if (fetchOpts.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  if (guestGrantId) {
    const guestTok = getStoredGuestToken(guestGrantId);
    if (guestTok) {
      headers['x-vitrine-guest-token'] = guestTok;
    }
  }

  let abortController: AbortController | null = null;
  let onCallerAbort: (() => void) | null = null;
  let timeoutId: ReturnType<typeof setTimeout> | null = null;
  let timedOut = false;
  let signal = callerSignal;

  if (timeoutMs && timeoutMs > 0) {
    abortController = new AbortController();
    onCallerAbort = () => abortController?.abort();
    if (callerSignal) {
      if (callerSignal.aborted) {
        abortController.abort();
      } else {
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
    }
    timeoutId = setTimeout(() => {
      timedOut = true;
      abortController?.abort();
    }, timeoutMs);
    signal = abortController.signal;
  }

  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...fetchOpts,
      cache: fetchOpts.cache ?? 'no-store',
      signal,
      credentials: 'include',
      headers
    });
  } catch (err: unknown) {
    if (timedOut) {
      const timeoutMsg = 'Request timed out waiting for the Vitrine server. Please try again.';
      if (returnErrorPayload) {
        return {
          success: false,
          error: timeoutMsg,
          code: 'REQUEST_TIMEOUT'
        } as T;
      }
      throw new ApiError(timeoutMsg, 408, 'REQUEST_TIMEOUT');
    }
    throw err;
  } finally {
    if (timeoutId !== null) clearTimeout(timeoutId);
    if (onCallerAbort && callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }

  const text = await res.text();
  let rawParsed: unknown = null;
  if (text) {
    try {
      rawParsed = JSON.parse(text);
    } catch {
      rawParsed = { error: text };
    }
  }
  const parsedObj =
    rawParsed && !Array.isArray(rawParsed) && typeof rawParsed === 'object'
      ? (rawParsed as Record<string, unknown>)
      : null;

  if (!res.ok) {
    const errCode = typeof parsedObj?.code === 'string' ? parsedObj.code : undefined;
    const errMsg =
      (typeof parsedObj?.error === 'string' && parsedObj.error) ||
      (typeof parsedObj?.message === 'string' && parsedObj.message) ||
      `HTTP ${res.status} ${res.statusText}`;

    if (res.status === 401 && errCode === 'AUTH_REQUIRED' && !suppressAuthEvent) {
      setStoredSessionToken(null);
      window.dispatchEvent(new CustomEvent('vitrine:auth-expired'));
    }

    if (res.status === 403 && errCode === 'MFA_REQUIRED' && !suppressMfaEvent) {
      window.dispatchEvent(new CustomEvent('vitrine:mfa-required', { detail: parsedObj }));
    }

    if (res.status === 503 && parsedObj?.maintenance === true) {
      window.dispatchEvent(
        new CustomEvent('vitrine:maintenance', {
          detail: parsedObj.updateProgress || { active: true }
        })
      );
    }

    if (returnErrorPayload) {
      return {
        success: false,
        error: errMsg,
        code: errCode,
        mfaRequired: errCode === 'MFA_REQUIRED',
        ...(parsedObj || {})
      } as T;
    }

    throw new ApiError(errMsg, res.status, errCode, rawParsed);
  }

  return rawParsed as T;
}

export async function requestBackgroundToolJson<T>(path: string, fallbackError: string): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    cache: 'no-store'
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }

  const parsedObj = parsed && !Array.isArray(parsed) && typeof parsed === 'object'
    ? (parsed as Record<string, unknown>)
    : null;

  if (!res.ok) {
    const errCode = typeof parsedObj?.code === 'string' ? parsedObj.code : undefined;
    const errMsg =
      (typeof parsedObj?.error === 'string' && parsedObj.error) ||
      (typeof parsedObj?.message === 'string' && parsedObj.message) ||
      `HTTP ${res.status} ${res.statusText}`;
    if (res.status === 401 && errCode === 'AUTH_REQUIRED') {
      setStoredSessionToken(null);
      window.dispatchEvent(new CustomEvent('vitrine:auth-expired'));
    }
    throw new ApiError(errMsg, res.status, errCode, parsed);
  }

  const toolStatus = (res.headers.get('X-Vitrine-Tool-Status') || '').toLowerCase();
  const toolError = res.headers.get('X-Vitrine-Tool-Error');
  const isEmptyResult =
    (Array.isArray(parsed) && parsed.length === 0) ||
    (parsedObj !== null &&
      Array.isArray(parsedObj.subkeys) &&
      parsedObj.subkeys.length === 0 &&
      Array.isArray(parsedObj.values) &&
      parsedObj.values.length === 0);

  if ((toolStatus === 'error' || toolStatus === 'offline' || toolStatus === 'disconnected') && isEmptyResult) {
    throw new Error(toolError || fallbackError);
  }

  return parsed as T;
}
