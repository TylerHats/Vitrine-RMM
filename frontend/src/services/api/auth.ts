import type {
  AuthStatusResponse,
  AuthUser,
  PublicPortalConfig,
  ActiveAuthSession,
  UserPreferences
} from '../../types/index.js';
import { setStoredSessionToken, requestJson } from './client.js';

export async function fetchAuthStatus(): Promise<AuthStatusResponse> {
  return requestJson<AuthStatusResponse>('/auth/status', { suppressAuthEvent: true });
}

export async function fetchUserPreferences(): Promise<{ success: boolean; preferences: UserPreferences }> {
  return requestJson<{ success: boolean; preferences: UserPreferences }>('/auth/preferences');
}

export async function saveUserPreferences(
  prefs: Partial<UserPreferences>
): Promise<{ success: boolean; preferences: UserPreferences; error?: string }> {
  return requestJson<{ success: boolean; preferences: UserPreferences; error?: string }>('/auth/preferences', {
    method: 'PUT',
    body: JSON.stringify(prefs),
    returnErrorPayload: true
  });
}

export async function setupInitialSuperAdmin(data: {
  username: string;
  email: string;
  password: string;
  setupCode: string;
}): Promise<{
  success: boolean;
  user?: AuthUser;
  token?: string;
  expiresAt?: string;
  totpSecret?: string;
  otpAuthUri?: string;
  qrSvg?: string | null;
  recoveryCodes?: string[];
  error?: string;
}> {
  const res = await requestJson<{
    success: boolean;
    user?: AuthUser;
    token?: string;
    expiresAt?: string;
    totpSecret?: string;
    otpAuthUri?: string;
    qrSvg?: string | null;
    recoveryCodes?: string[];
    error?: string;
  }>('/auth/setup-initial-admin', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
  setStoredSessionToken(null);
  return res;
}

export async function loginWithPassword(data: {
  username: string;
  password: string;
}): Promise<{
  success: boolean;
  mfaRequired?: boolean;
  mfaChallengeToken?: string;
  username?: string;
  message?: string;
  user?: AuthUser;
  token?: string;
  expiresAt?: string;
  error?: string;
  retryAfterSec?: number;
}> {
  const res = await requestJson<{
    success: boolean;
    mfaRequired?: boolean;
    mfaChallengeToken?: string;
    username?: string;
    message?: string;
    user?: AuthUser;
    token?: string;
    expiresAt?: string;
    error?: string;
    retryAfterSec?: number;
  }>('/auth/login', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
  setStoredSessionToken(null);
  return res;
}

export async function verifyLoginMfa(
  mfaChallengeToken: string,
  code: string
): Promise<{
  success: boolean;
  user?: AuthUser;
  token?: string;
  expiresAt?: string;
  usedRecoveryCode?: boolean;
  error?: string;
  retryAfterSec?: number;
}> {
  const res = await requestJson<{
    success: boolean;
    user?: AuthUser;
    token?: string;
    expiresAt?: string;
    usedRecoveryCode?: boolean;
    error?: string;
    retryAfterSec?: number;
  }>('/auth/login/verify-mfa', {
    method: 'POST',
    body: JSON.stringify({ mfaChallengeToken, code }),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
  setStoredSessionToken(null);
  return res;
}

export async function logoutSession(): Promise<{ success: boolean }> {
  try {
    const res = await requestJson<{ success: boolean }>('/auth/logout', {
      method: 'POST',
      suppressAuthEvent: true
    });
    return res;
  } finally {
    setStoredSessionToken(null);
  }
}

export async function fetchMfaEnrollment(): Promise<{
  totpEnabled: boolean;
  confirmed?: boolean;
  secretRedacted?: boolean;
  secretBase32: string | null;
  otpAuthUri: string | null;
  qrSvg?: string | null;
  qrCodeSvg?: string | null;
  remainingRecoveryCodes: number;
}> {
  return requestJson('/auth/mfa/enroll');
}

export async function fetchWsTicket(): Promise<{ success: boolean; ticket?: string; expiresInSeconds?: number }> {
  return requestJson('/auth/ws-ticket', { returnErrorPayload: true, suppressAuthEvent: true });
}

export async function fetchGuestWsTicket(
  grantId: string
): Promise<{ success: boolean; ticket?: string; expiresInSeconds?: number; error?: string }> {
  return requestJson(`/guest-portal/${encodeURIComponent(grantId)}/ws-ticket`, {
    guestGrantId: grantId,
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export async function fetchActiveSessions(): Promise<{
  success: boolean;
  sessions: ActiveAuthSession[];
  currentSessionPrefix?: string | null;
}> {
  return requestJson('/auth/sessions');
}

export async function revokeActiveSession(prefix: string): Promise<{ success: boolean }> {
  return requestJson(`/auth/sessions/${encodeURIComponent(prefix)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function regenerateMfaRecoveryCodes(code: string): Promise<{
  success: boolean;
  recoveryCodes?: string[];
  error?: string;
}> {
  return requestJson('/auth/mfa/regenerate-recovery-codes', {
    method: 'POST',
    body: JSON.stringify({ code }),
    returnErrorPayload: true
  });
}

export async function verifyMfa(
  code: string,
  secretType?: string,
  deviceId?: string,
  options?: { totpOnly?: boolean }
): Promise<{
  success: boolean;
  method?: string;
  verifiedUntil?: string;
  totpConfirmed?: boolean;
  error?: string;
}> {
  return requestJson('/auth/verify-mfa', {
    method: 'POST',
    body: JSON.stringify({
      code,
      secretType,
      deviceId,
      ...(options?.totpOnly ? { totpOnly: true } : {})
    }),
    returnErrorPayload: true
  });
}

export async function testOidcDiscovery(data?: {
  issuerUrl?: string;
  clientId?: string;
  customDomain?: string;
}): Promise<{
  success: boolean;
  reachable?: boolean;
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userinfoEndpoint?: string;
  expectedRedirectUri?: string;
  clientIdValid?: boolean;
  redirectUriValid?: boolean;
  clientCheckStatus?: 'verified' | 'invalid_client_id' | 'invalid_redirect_uri' | 'error' | 'skipped' | 'inconclusive';
  warning?: string;
  error?: string;
}> {
  return requestJson('/auth/oidc/test', {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
}

export async function fetchPublicPortalConfig(): Promise<PublicPortalConfig> {
  return requestJson<PublicPortalConfig>('/public/portal-config', { suppressAuthEvent: true });
}

export async function fetchSystemHealth(): Promise<{
  status: string;
  version: string;
  uptime: number;
  meshBridge: { connected: boolean; configured: boolean; activeTunnels: number };
}> {
  return requestJson('/health', { suppressAuthEvent: true });
}

export async function getPasskeyLoginOptions(identifier?: string): Promise<{
  success: boolean;
  challengeId?: string;
  options?: import('../../utils/webauthn.js').PasskeyAuthenticationOptionsJson;
  error?: string;
}> {
  return requestJson('/auth/passkey/login/options', {
    method: 'POST',
    body: JSON.stringify(identifier ? { identifier } : {}),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export async function verifyPasskeyLogin(
  challengeId: string,
  response: Record<string, unknown>
): Promise<{
  success: boolean;
  user?: AuthUser;
  mfaVerified?: boolean;
  authMethod?: 'passkey';
  error?: string;
}> {
  const res = await requestJson<{
    success: boolean;
    user?: AuthUser;
    mfaVerified?: boolean;
    authMethod?: 'passkey';
    error?: string;
  }>('/auth/passkey/login/verify', {
    method: 'POST',
    body: JSON.stringify({ challengeId, response }),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
  setStoredSessionToken(null);
  return res;
}

export async function listPasskeys(): Promise<{
  success: boolean;
  enabled: boolean;
  credentials: import('../../types/index.js').UserPasskey[];
}> {
  return requestJson('/auth/passkey/credentials');
}

export async function getPasskeyRegisterOptions(): Promise<{
  success: boolean;
  challengeId?: string;
  options?: import('../../utils/webauthn.js').PasskeyRegistrationOptionsJson;
  error?: string;
}> {
  return requestJson('/auth/passkey/register/options', {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function verifyPasskeyRegister(
  challengeId: string,
  response: Record<string, unknown>,
  name?: string
): Promise<{
  success: boolean;
  credential?: import('../../types/index.js').UserPasskey;
  error?: string;
}> {
  return requestJson('/auth/passkey/register/verify', {
    method: 'POST',
    body: JSON.stringify({ challengeId, response, name }),
    returnErrorPayload: true
  });
}

export async function renamePasskey(id: string, name: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/auth/passkey/credentials/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ name }),
    returnErrorPayload: true
  });
}

export async function deletePasskey(id: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/auth/passkey/credentials/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function getPasskeyStepUpOptions(): Promise<{
  success: boolean;
  challengeId?: string;
  options?: import('../../utils/webauthn.js').PasskeyAuthenticationOptionsJson;
  error?: string;
}> {
  return requestJson('/auth/passkey/step-up/options', {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function verifyPasskeyStepUp(
  challengeId: string,
  response: Record<string, unknown>
): Promise<{
  success: boolean;
  mfaVerified?: boolean;
  mfaVerifiedUntil?: string;
  error?: string;
}> {
  return requestJson('/auth/passkey/step-up/verify', {
    method: 'POST',
    body: JSON.stringify({ challengeId, response }),
    returnErrorPayload: true
  });
}
