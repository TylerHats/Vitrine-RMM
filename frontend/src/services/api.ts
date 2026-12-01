import {
  Device,
  Tenant,
  Policy,
  Patch,
  ScriptItem,
  SelfHealingMonitor,
  Settings,
  ProcessItem,
  ServiceItem,
  CustomFieldDefinition,
  MaintenanceWindow,
  ChatMessage,
  SessionRecording,
  OemWarranty,
  EventLogItem,
  LapsCredential,
  AppNotification,
  HardwareHistoryItem,
  NetworkHistoryItem,
  SmartGroup,
  SoftwareItem,
  GuestAccessGrant,
  RbacUser,
  RemediationLog,
  DeviceNote,
  NetworkAppliance,
  WakeOnLanResult,
  RemoteSessionDescriptor,
  MeshServer,
  MeshDiscoveryResult,
  LocalMeshCentralDetection,
  SigningStageReport,
  QuickSupportSession,
  SystemBackupItem,
  BackupCompatibilityReport,
  UpdaterStatus,
  BreakGlassRecoveryEntry,
  AuthStatusResponse,
  AuthUser,
  PublicPortalConfig,
  ScheduledAutomation,
  SoftwarePackage,
  SoftwareDeployment,
  KbBlacklistEntry,
  AlertIncident,
  NotificationChannel,
  DocumentationArticle,
  PsaIntegration,
  PsaTimeEntry,
  BackupPolicy,
  DeviceBackupJob,
  CustomRole,
  ScopedApiKey,
  ActiveAuthSession,
  AuditLogRecord,
  TelemetryHistoryResponse,
  DeviceHardwareDetails,
  DeviceQueryRequest,
  DeviceFilterOptions,
  PsaTicketNote,
  ItflowClientRecord,
  ItflowLocationRecord,
  ItflowTenantMappingSuggestion,
  GlobalSearchResponse
} from '../types/index.js';

const API_BASE = '/api';

export class ApiError extends Error {
  public status: number;
  public code?: string;
  public payload?: any;

  constructor(message: string, status: number, code?: string, payload?: any) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.payload = payload;
  }
}

// Cookie-only session auth (`HttpOnly` `vitrine_session` cookie).
// Never persist raw session bearer tokens in DOM Web Storage (XSS exfiltration mitigation).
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

async function requestJson<T>(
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
  let timeoutId: ReturnType<typeof setTimeout> | null = null;
  let timedOut = false;
  let signal = callerSignal;

  if (timeoutMs && timeoutMs > 0) {
    abortController = new AbortController();
    const onCallerAbort = () => abortController?.abort();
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
      signal,
      credentials: 'include',
      headers
    });
  } catch (err: any) {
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
  }

  const text = await res.text();
  let parsed: any = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }

  if (!res.ok) {
    const errCode = parsed?.code;
    const errMsg = parsed?.error || parsed?.message || `HTTP ${res.status} ${res.statusText}`;

    if (res.status === 401 && errCode === 'AUTH_REQUIRED' && !suppressAuthEvent) {
      setStoredSessionToken(null);
      window.dispatchEvent(new CustomEvent('vitrine:auth-expired'));
    }

    if (res.status === 403 && errCode === 'MFA_REQUIRED' && !suppressMfaEvent) {
      window.dispatchEvent(new CustomEvent('vitrine:mfa-required', { detail: parsed }));
    }

    if (returnErrorPayload) {
      return {
        success: false,
        error: errMsg,
        code: errCode,
        mfaRequired: errCode === 'MFA_REQUIRED',
        ...(parsed && typeof parsed === 'object' ? parsed : {})
      } as T;
    }

    throw new ApiError(errMsg, res.status, errCode, parsed);
  }

  return parsed as T;
}

async function requestBackgroundToolJson<T>(path: string, fallbackError: string): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include'
  });

  const text = await res.text();
  let parsed: any = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }

  if (!res.ok) {
    const errCode = parsed?.code;
    const errMsg = parsed?.error || parsed?.message || `HTTP ${res.status} ${res.statusText}`;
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
    (parsed &&
      !Array.isArray(parsed) &&
      typeof parsed === 'object' &&
      Array.isArray(parsed.subkeys) &&
      parsed.subkeys.length === 0 &&
      Array.isArray(parsed.values) &&
      parsed.values.length === 0);

  if ((toolStatus === 'error' || toolStatus === 'offline' || toolStatus === 'disconnected') && isEmptyResult) {
    throw new Error(toolError || fallbackError);
  }

  return parsed as T;
}

// ============================================================================
// Authentication, First-Run Bootstrap, Step-Up MFA & Public Portal Config
// ============================================================================
export async function fetchAuthStatus(): Promise<AuthStatusResponse> {
  return requestJson<AuthStatusResponse>('/auth/status', { suppressAuthEvent: true });
}

export async function setupInitialSuperAdmin(data: {
  username: string;
  email: string;
  password: string;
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
  const res = await requestJson<any>('/auth/setup-initial-admin', {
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
  const res = await requestJson<any>('/auth/login', {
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
  const res = await requestJson<any>('/auth/login/verify-mfa', {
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
}): Promise<{
  success: boolean;
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userinfoEndpoint?: string;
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

// ============================================================================
// Settings, Branding Logo Upload & Lab Demo Seeding
// ============================================================================
export async function fetchSettings(): Promise<Settings> {
  return requestJson<Settings>('/settings');
}

export async function updateSettings(
  settings: Partial<Settings>
): Promise<{ success: boolean; settings: Settings; mfaRequired?: boolean; error?: string }> {
  return requestJson('/settings', {
    method: 'POST',
    body: JSON.stringify(settings),
    returnErrorPayload: true
  });
}

export async function uploadBrandLogo(
  filename: string,
  base64Data: string
): Promise<{ success: boolean; brand_logo_url?: string; error?: string }> {
  return requestJson('/settings/logo', {
    method: 'POST',
    body: JSON.stringify({ filename, base64Data }),
    returnErrorPayload: true
  });
}

export async function seedDemoLabData(): Promise<{ success: boolean }> {
  return requestJson('/demo/seed', { method: 'POST', returnErrorPayload: true });
}

// ============================================================================
// Tenants, Devices, BitLocker Escrow, LAPS & Background Endpoint Tools
// ============================================================================
export async function fetchTenants(): Promise<Tenant[]> {
  return requestJson<Tenant[]>('/tenants');
}

export async function createTenant(data: {
  name: string;
  contact_email?: string;
  site_name?: string;
  subnet?: string;
}): Promise<{ success: boolean; id: string; siteId: string; error?: string }> {
  return requestJson('/tenants', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateTenant(
  id: string,
  data: { name?: string; contact_email?: string; offline_auto_archive_days?: number }
): Promise<{ success: boolean; tenant?: Tenant; error?: string }> {
  return requestJson(`/tenants/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteTenant(
  id: string,
  action: 'uninstall' | 'move_to_unassigned' = 'move_to_unassigned'
): Promise<{ success: boolean; action: string; error?: string }> {
  return requestJson(`/tenants/${encodeURIComponent(id)}?action=${action}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function createSite(data: {
  tenant_id: string;
  name: string;
  subnet: string;
}): Promise<{ success: boolean; id: string; error?: string }> {
  return requestJson('/sites', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchDevices(): Promise<Device[]> {
  return requestJson<Device[]>('/devices');
}

export async function fetchDeviceFilterOptions(): Promise<DeviceFilterOptions> {
  return requestJson<DeviceFilterOptions>('/devices/filter-options');
}

export async function queryDevices(req: DeviceQueryRequest): Promise<{ devices: Device[]; totalCount: number }> {
  return requestJson<{ devices: Device[]; totalCount: number }>('/devices/query', {
    method: 'POST',
    body: JSON.stringify(req)
  });
}

export async function fetchDevice(id: string): Promise<Device> {
  return requestJson<Device>(`/devices/${encodeURIComponent(id)}`);
}

export async function revealDeviceBitlockerKey(id: string): Promise<{
  success: boolean;
  bitlocker_key?: string | null;
  bitlocker_status?: string;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(id)}/bitlocker`, {
    returnErrorPayload: true
  });
}

export async function toggleQuarantine(
  id: string,
  quarantine: boolean
): Promise<{ success: boolean; quarantined: boolean; status?: Device['status']; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(id)}/quarantine`, {
    method: 'POST',
    body: JSON.stringify({ quarantine }),
    returnErrorPayload: true
  });
}

export async function fetchLapsPassword(
  id: string,
  reveal: boolean
): Promise<LapsCredential & { mfaRequired?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(id)}/laps?reveal=${reveal}`, {
    returnErrorPayload: true
  });
}

export async function rotateLapsPassword(
  id: string,
  reveal = false
): Promise<LapsCredential & { mfaRequired?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(id)}/laps/rotate`, {
    method: 'POST',
    body: JSON.stringify({ reveal }),
    returnErrorPayload: true
  });
}

export async function fetchDeviceConsentStatus(id: string): Promise<{
  requireConsent: boolean;
  skippedReason?: string | null;
  matchedRole?: string | null;
  timeoutSec: number;
  timeoutAction: 'allow' | 'deny' | string;
  skipWhenLocked?: boolean;
  skipRoles?: string[];
  autoLockOnDisconnect: boolean;
  bypassedDueToLockScreen: boolean;
  bypassedByRole?: boolean;
  screenLocked?: boolean;
  atLoginScreen?: boolean;
}> {
  return requestJson(`/devices/${encodeURIComponent(id)}/consent-status`);
}

export async function requestRemoteConsent(
  deviceId: string,
  mode: 'interactive' | 'screen' | 'ghost' | 'amt_kvm' = 'interactive',
  reason?: string
): Promise<{
  success: boolean;
  requestId: string;
  status: 'pending' | 'approved' | 'denied' | 'timed_out' | 'auto_skipped';
  required: boolean;
  skippedReason?: string | null;
  timeoutSec: number;
  timeoutAction: 'allow' | 'deny';
  expiresAt?: string | null;
  liveDispatched?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/remote-consent/request`, {
    method: 'POST',
    body: JSON.stringify({ mode, reason }),
    returnErrorPayload: true
  });
}

export async function pollRemoteConsentStatus(
  deviceId: string,
  requestId: string
): Promise<{
  success: boolean;
  requestId: string;
  status: 'pending' | 'approved' | 'denied' | 'timed_out' | 'auto_skipped';
  decisionReason?: string | null;
  respondedBy?: string | null;
  remainingSeconds?: number;
  timeoutAction?: 'allow' | 'deny';
  error?: string;
}> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/remote-consent/${encodeURIComponent(requestId)}`,
    { returnErrorPayload: true }
  );
}

export async function cancelRemoteConsentRequest(
  deviceId: string,
  requestId: string
): Promise<{ success: boolean }> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/remote-consent/${encodeURIComponent(requestId)}/cancel`,
    {
      method: 'POST',
      body: JSON.stringify({}),
      returnErrorPayload: true
    }
  );
}

export async function fetchProcesses(deviceId: string): Promise<ProcessItem[]> {
  return requestBackgroundToolJson<ProcessItem[]>(
    `/devices/${encodeURIComponent(deviceId)}/processes`,
    'Failed to query live process list from endpoint.'
  );
}

export async function killProcess(deviceId: string, pid: number): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/processes/${pid}/kill`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function fetchServices(deviceId: string): Promise<ServiceItem[]> {
  return requestBackgroundToolJson<ServiceItem[]>(
    `/devices/${encodeURIComponent(deviceId)}/services`,
    'Failed to query live services from endpoint.'
  );
}

export async function manageService(
  deviceId: string,
  name: string,
  action: 'start' | 'stop' | 'restart'
): Promise<{ success: boolean; error?: string }> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/services/${encodeURIComponent(name)}/${action}`,
    { method: 'POST', returnErrorPayload: true }
  );
}

export async function fetchRegistry(
  deviceId: string,
  regPath?: string
): Promise<{ subkeys: string[]; values: Array<{ path: string; name: string; type: string; value: string }> }> {
  return requestBackgroundToolJson(
    `/devices/${encodeURIComponent(deviceId)}/registry?path=${encodeURIComponent(regPath || '')}`,
    'Failed to browse live endpoint registry/configuration path.'
  );
}

export async function setRegistryValue(
  deviceId: string,
  data: { path: string; name: string; type: string; value: string }
): Promise<{
  success: boolean;
  subkeys: string[];
  values: Array<{ path: string; name: string; type: string; value: string }>;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/registry`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteRegistryValue(
  deviceId: string,
  regPath: string,
  name: string
): Promise<{
  success: boolean;
  subkeys: string[];
  values: Array<{ path: string; name: string; type: string; value: string }>;
}> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/registry?path=${encodeURIComponent(regPath)}&name=${encodeURIComponent(name)}`,
    { method: 'DELETE', returnErrorPayload: true }
  );
}

export async function fetchScheduledTasks(deviceId: string): Promise<
  Array<{
    name: string;
    path: string;
    state: string;
    lastRunTime: string;
    nextRunTime: string;
    lastResult: string;
  }>
> {
  return requestBackgroundToolJson(
    `/devices/${encodeURIComponent(deviceId)}/tasks`,
    'Failed to query scheduled tasks from endpoint.'
  );
}

export async function manageScheduledTask(
  deviceId: string,
  name: string,
  action: 'run' | 'enable' | 'disable'
): Promise<{
  success: boolean;
  tasks: Array<{
    name: string;
    path: string;
    state: string;
    lastRunTime: string;
    nextRunTime: string;
    lastResult: string;
  }>;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/tasks`, {
    method: 'POST',
    body: JSON.stringify({ name, action }),
    returnErrorPayload: true
  });
}

export async function fetchFiles(
  deviceId: string,
  dirPath?: string
): Promise<
  Array<{
    name: string;
    path: string;
    size: number;
    isDirectory: boolean;
    modified: string;
    permissions: string;
  }>
> {
  return requestBackgroundToolJson(
    `/devices/${encodeURIComponent(deviceId)}/files?path=${encodeURIComponent(dirPath || '')}`,
    'Failed to list remote directory.'
  );
}

export async function manageRemoteFile(
  deviceId: string,
  data: {
    path: string;
    action: 'mkdir' | 'delete' | 'upload';
    name: string;
    size?: number;
    contentBase64?: string;
  }
): Promise<{
  success: boolean;
  files: Array<{
    name: string;
    path: string;
    size: number;
    isDirectory: boolean;
    modified: string;
    permissions: string;
  }>;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/files`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export function getRemoteFileDownloadUrl(deviceId: string, filePath: string): string {
  return `${API_BASE}/devices/${encodeURIComponent(deviceId)}/files/download?path=${encodeURIComponent(filePath)}`;
}

export async function fetchEventLogs(
  deviceId: string,
  channel = 'System',
  level = 'all',
  limit = 50
): Promise<EventLogItem[]> {
  return requestBackgroundToolJson(
    `/devices/${encodeURIComponent(deviceId)}/eventlogs?channel=${encodeURIComponent(channel)}&level=${encodeURIComponent(level)}&limit=${limit}`,
    'Failed to query live event logs from endpoint.'
  );
}

// ============================================================================
// Policies, Patches, Scripts, Self-Healing, PSA & QBR
// ============================================================================
export async function fetchPolicies(): Promise<Policy[]> {
  return requestJson<Policy[]>('/policies');
}

export async function fetchEffectiveDevicePolicy(deviceId: string): Promise<Record<string, any>> {
  return requestJson<Record<string, any>>(`/policies/effective/${encodeURIComponent(deviceId)}`);
}

export async function createPolicy(
  policy: Partial<Policy>
): Promise<{ success: boolean; policy: Policy; mfaRequired?: boolean; error?: string }> {
  return requestJson('/policies', {
    method: 'POST',
    body: JSON.stringify(policy),
    returnErrorPayload: true
  });
}

export async function updatePolicy(
  id: string,
  updates: Partial<Policy>
): Promise<{ success: boolean; policy: Policy; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/policies/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function deletePolicy(id: string): Promise<{ success: boolean; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/policies/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function evaluatePolicyConditions(): Promise<{
  success: boolean;
  evaluatedDevices: number;
  evaluatedAppliances: number;
  triggeredConditions: Array<{
    entityName: string;
    conditionId: string;
    label: string;
    detail: string;
    severity: string;
    channelsDispatched: string[];
  }>;
  webUiNotificationsCreated: number;
  emailsDispatched: number;
  psaTicketsCreated: number;
}> {
  return requestJson('/policies/evaluate-conditions', { method: 'POST' });
}

export async function fetchPatches(): Promise<Patch[]> {
  return requestJson<Patch[]>('/patches');
}

export async function scanPatches(
  deviceIds?: string[]
): Promise<{ success: boolean; patches: Patch[]; error?: string }> {
  return requestJson('/patches/scan', {
    method: 'POST',
    body: JSON.stringify(deviceIds ? { deviceIds } : {}),
    returnErrorPayload: true
  });
}

export async function approvePatch(
  patchId: string
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/patches/${encodeURIComponent(patchId)}/approve`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function approvePatchesBulk(
  patchIds: string[]
): Promise<{ success: boolean; approvedCount: number; error?: string }> {
  return requestJson('/patches/approve-bulk', {
    method: 'POST',
    body: JSON.stringify({ patchIds }),
    returnErrorPayload: true
  });
}

export async function rollbackPatch(
  patchId: string
): Promise<{ success: boolean; message: string; error?: string }> {
  return requestJson(`/patches/${encodeURIComponent(patchId)}/rollback`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function fetchScripts(tenantId?: string): Promise<ScriptItem[]> {
  const url = tenantId ? `/scripts?tenantId=${encodeURIComponent(tenantId)}` : '/scripts';
  return requestJson<ScriptItem[]>(url);
}

export async function createScript(
  script: Partial<ScriptItem>
): Promise<{ success: boolean; id: string; mfaRequired?: boolean; error?: string }> {
  return requestJson('/scripts', {
    method: 'POST',
    body: JSON.stringify(script),
    returnErrorPayload: true
  });
}

export async function updateScript(
  id: string,
  updates: Partial<ScriptItem>
): Promise<{ success: boolean; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/scripts/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function deleteScript(id: string): Promise<{ success: boolean; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/scripts/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function runScript(
  scriptId: string,
  deviceIds: string[],
  options?: { params?: Record<string, string>; runAs?: 'system' | 'user'; smartGroupId?: string }
): Promise<{
  success: boolean;
  dispatchedCount: number;
  executionId: string;
  results?: Array<{ deviceId: string; hostname: string; status: string; output: string }>;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(`/scripts/${encodeURIComponent(scriptId)}/run`, {
    method: 'POST',
    body: JSON.stringify({
      deviceIds,
      params: options?.params,
      runAs: options?.runAs,
      ...(options?.smartGroupId ? { smartGroupId: options.smartGroupId } : {})
    }),
    returnErrorPayload: true
  });
}

export async function fetchScriptExecutions(scriptId?: string): Promise<any[]> {
  const q = scriptId ? `?scriptId=${encodeURIComponent(scriptId)}` : '';
  const rows = await requestJson<any[]>(`/scripts/executions${q}`);
  if (!Array.isArray(rows)) return [];
  return scriptId
    ? rows.filter((r) => r.script_id === scriptId || r.scriptId === scriptId)
    : rows;
}

export async function fetchSelfHealing(): Promise<SelfHealingMonitor[]> {
  return requestJson<SelfHealingMonitor[]>('/self-healing');
}

export async function fetchRemediationLogs(): Promise<RemediationLog[]> {
  return requestJson<RemediationLog[]>('/self-healing/logs');
}

export async function createSelfHealingMonitor(data: {
  name: string;
  condition_type: string;
  condition_value: string;
  remediation_script_id: string;
  cooldown_min?: number;
  alert_on_failure?: boolean;
}): Promise<{ success: boolean; monitor: SelfHealingMonitor; error?: string }> {
  return requestJson('/self-healing', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateSelfHealingMonitor(
  id: string,
  updates: Partial<SelfHealingMonitor>
): Promise<{ success: boolean; monitor: SelfHealingMonitor }> {
  return requestJson(`/self-healing/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function deleteSelfHealingMonitor(id: string): Promise<{ success: boolean }> {
  return requestJson(`/self-healing/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function evaluateSelfHealingMonitors(): Promise<{
  success: boolean;
  evaluatedMonitors: number;
  evaluatedDevices: number;
  remediationsTriggered: number;
  logs: RemediationLog[];
}> {
  return requestJson('/self-healing/evaluate', { method: 'POST' });
}

export async function fetchPsaTickets(): Promise<
  Array<{
    id: string;
    ticket_number: string;
    title: string;
    description?: string;
    client_name: string;
    device_id: string;
    status: string;
    priority: string;
    external_provider?: string | null;
    external_ticket_id?: string | null;
    external_client_id?: number | null;
    external_asset_id?: number | null;
    created_at: string;
    updated_at?: string | null;
  }>
> {
  return requestJson('/psa/tickets');
}

export async function createPsaTicket(data: {
  title: string;
  description?: string;
  client_name: string;
  device_id?: string;
  priority?: string;
}): Promise<{ success: boolean; id: string; ticketNumber: string; error?: string }> {
  return requestJson('/psa/tickets', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updatePsaTicket(
  id: string,
  updates: {
    title?: string;
    description?: string;
    status?: string;
    priority?: string;
    note?: string;
    note_type?: 'Internal' | 'Public';
    time_worked_sec?: number;
  }
): Promise<{ success: boolean; ticket?: any }> {
  return requestJson(`/psa/tickets/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function fetchPsaTicketNotes(ticketId: string): Promise<PsaTicketNote[]> {
  return requestJson(`/psa/tickets/${encodeURIComponent(ticketId)}/notes`);
}

export async function addPsaTicketNote(
  ticketId: string,
  data: {
    body: string;
    note_type?: 'Internal' | 'Public';
    time_worked_sec?: number;
    status?: string;
  }
): Promise<{ success: boolean; note: PsaTicketNote; syncedExternal?: boolean; error?: string }> {
  return requestJson(`/psa/tickets/${encodeURIComponent(ticketId)}/notes`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

// ============================================================================
// Guided ITFlow PSA & Asset Sync API
// ============================================================================
export async function fetchItflowStatus(): Promise<{
  enabled: boolean;
  setupCompleted: boolean;
  url: string;
  apiBase: string;
  hasApiKey: boolean;
  maskedApiKey: string;
  syncIntervalMin: number;
  lastAssetSyncAt: string | null;
  lastAssetSyncSummary: string | null;
  allowSelfSigned: boolean;
  options: Record<string, any>;
  mappings: Array<{
    tenant_id: string;
    tenant_name: string;
    tenant_contact_email?: string;
    itflow_client_id: number | null;
    itflow_client_name: string | null;
    itflow_default_location_id: number | null;
    sync_enabled: boolean;
    auto_created: boolean;
    last_synced_at?: string | null;
    device_count: number;
    synced_asset_count: number;
  }>;
  siteMappings: any[];
}> {
  return requestJson('/itflow/status');
}

export async function testItflowConnection(data: {
  url?: string;
  apiKey?: string;
  allowSelfSigned?: boolean;
}): Promise<{
  ok: boolean;
  apiBase?: string;
  clientCount?: number;
  sampleClients?: Array<{ client_id: number; client_name: string }>;
  message: string;
}> {
  return requestJson('/itflow/test', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function discoverItflowClients(data?: {
  url?: string;
  apiKey?: string;
  allowSelfSigned?: boolean;
}): Promise<{
  success: boolean;
  clients: ItflowClientRecord[];
  locations: ItflowLocationRecord[];
  suggestions: ItflowTenantMappingSuggestion[];
  error?: string;
}> {
  return requestJson('/itflow/discover', {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
}

export async function saveItflowConfig(data: {
  url?: string;
  apiKey?: string;
  enabled?: boolean;
  setupCompleted?: boolean;
  syncIntervalMin?: number;
  options?: Record<string, any>;
}): Promise<{ success: boolean; config?: any; error?: string }> {
  return requestJson('/itflow/config', {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchItflowRemappingImpact(tenantId: string): Promise<{
  tenantId: string;
  currentClientId: number | null;
  currentClientName: string | null;
  syncEnabled: boolean;
  syncedAssetCount: number;
  sampleHostnames: string[];
}> {
  return requestJson(`/itflow/remapping-impact/${encodeURIComponent(tenantId)}`);
}

export async function applyItflowMappings(data: {
  assignments: any[];
  url?: string;
  apiKey?: string;
  allowSelfSigned?: boolean;
  markSetupCompleted?: boolean;
  triggerInitialSync?: boolean;
}): Promise<{
  success: boolean;
  mappingResult?: any;
  syncResult?: any;
  error?: string;
}> {
  return requestJson('/itflow/mappings', {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function triggerItflowAssetSync(data?: {
  force?: boolean;
  tenantId?: string;
}): Promise<{
  success: boolean;
  totalEligible: number;
  created: number;
  updated: number;
  skipped: number;
  failed: number;
  error?: string;
}> {
  return requestJson('/itflow/sync-assets', {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
}

export async function triggerItflowTicketPull(localTicketId?: string): Promise<{
  success: boolean;
  checked: number;
  updatedTickets: number;
  importedNotes: number;
  errors: string[];
  error?: string;
}> {
  return requestJson('/itflow/sync-tickets', {
    method: 'POST',
    body: JSON.stringify(localTicketId ? { localTicketId } : {}),
    returnErrorPayload: true
  });
}

export async function syncSingleDeviceToItflow(deviceId: string): Promise<{
  success: boolean;
  ok?: boolean;
  action?: 'created' | 'updated' | 'skipped' | 'failed';
  assetId?: number;
  error?: string;
  itflow?: import('../types/index.js').DeviceItflowStatus;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/itflow-sync`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function fetchDeviceDetail(deviceId: string): Promise<import('../types/index.js').Device> {
  return requestJson<import('../types/index.js').Device>(`/devices/${encodeURIComponent(deviceId)}`);
}

export async function testSmtp(data: {
  host: string;
  port: number;
  user?: string;
  pass?: string;
  from: string;
  to?: string;
  verifyOnly?: boolean;
}): Promise<{
  success: boolean;
  mode?: 'verify' | 'send';
  recipient?: string;
  latencyMs?: number;
  message: string;
  error?: string;
}> {
  return requestJson('/smtp/test', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchQbrReport(tenantId?: string): Promise<{
  tenantName?: string;
  reportDate: string;
  quarter: string;
  fleetHealthScore: number;
  totalManagedEndpoints: number;
  endpointAvailability: string;
  patchCompliance: string;
  encryptionCompliance: string;
  edrProtectionRate: string;
  quarantinedEndpoints: number;
  remediationsAutomated: number;
  ticketsSynchronized: number;
}> {
  const q = tenantId && tenantId !== 'all' ? `?tenant_id=${encodeURIComponent(tenantId)}` : '';
  return requestJson(`/reports/qbr${q}`);
}

// ============================================================================
// Custom Fields, Maintenance Windows, Chat, Recordings, Warranty & History
// ============================================================================
export async function fetchCustomFields(): Promise<CustomFieldDefinition[]> {
  return requestJson<CustomFieldDefinition[]>('/custom-fields');
}

export async function saveCustomField(
  def: Partial<CustomFieldDefinition>
): Promise<{ success: boolean; id: string; error?: string }> {
  return requestJson('/custom-fields', {
    method: 'POST',
    body: JSON.stringify(def),
    returnErrorPayload: true
  });
}

export async function updateCustomField(
  id: string,
  data: { label?: string; category?: string; field_type?: string; scope?: string; options?: string | null; description?: string }
): Promise<{ success: boolean; field?: CustomFieldDefinition; error?: string }> {
  return requestJson(`/custom-fields/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteCustomField(id: string): Promise<{ success: boolean }> {
  return requestJson(`/custom-fields/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchDeviceCustomFields(deviceId: string): Promise<CustomFieldDefinition[]> {
  const rows = await requestJson<any[]>(`/devices/${encodeURIComponent(deviceId)}/custom-fields`);
  return rows.map((r) => ({
    id: r.field_id || r.id,
    key: r.key,
    label: r.label,
    category: r.category,
    field_type: r.field_type,
    scope: r.scope,
    options: r.options,
    description: r.description,
    current_value: r.value ?? r.current_value ?? '',
    value_updated_at: r.updated_at ?? r.value_updated_at ?? null,
    has_secret: Boolean(r.has_secret),
    revealed: Boolean(r.revealed)
  }));
}

export async function revealDeviceSecretCustomFields(
  deviceId: string,
  fieldId?: string
): Promise<{
  success: boolean;
  fields?: CustomFieldDefinition[];
  mfaRequired?: boolean;
  error?: string;
}> {
  const qs = fieldId ? `?reveal=true&fieldId=${encodeURIComponent(fieldId)}` : '?reveal=true';
  const res = await requestJson<any>(
    `/devices/${encodeURIComponent(deviceId)}/custom-fields${qs}`,
    { returnErrorPayload: true }
  );
  if (!Array.isArray(res)) {
    return {
      success: false,
      mfaRequired: Boolean(res?.mfaRequired),
      error: res?.error || 'Two-factor authentication verification is required.'
    };
  }
  return {
    success: true,
    fields: res.map((r) => ({
      id: r.field_id || r.id,
      key: r.key,
      label: r.label,
      category: r.category,
      field_type: r.field_type,
      scope: r.scope,
      options: r.options,
      description: r.description,
      current_value: r.value ?? r.current_value ?? '',
      value_updated_at: r.updated_at ?? r.value_updated_at ?? null,
      has_secret: Boolean(r.has_secret),
      revealed: Boolean(r.revealed)
    }))
  };
}

export async function saveDeviceCustomFields(
  deviceId: string,
  fields: Record<string, string>
): Promise<{ success: boolean }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/custom-fields`, {
    method: 'POST',
    body: JSON.stringify({ values: fields }),
    returnErrorPayload: true
  });
}

export async function fetchMaintenanceWindows(): Promise<MaintenanceWindow[]> {
  return requestJson<MaintenanceWindow[]>('/maintenance-windows');
}

export async function createMaintenanceWindow(
  win: Partial<MaintenanceWindow> & { durationMinutes?: number }
): Promise<{ success: boolean; id: string; error?: string }> {
  return requestJson('/maintenance-windows', {
    method: 'POST',
    body: JSON.stringify(win),
    returnErrorPayload: true
  });
}

export async function updateMaintenanceWindow(
  id: string,
  win: Partial<MaintenanceWindow> & { durationMinutes?: number }
): Promise<{ success: boolean; window?: MaintenanceWindow; error?: string }> {
  return requestJson(`/maintenance-windows/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(win),
    returnErrorPayload: true
  });
}

export async function deleteMaintenanceWindow(id: string): Promise<{ success: boolean }> {
  return requestJson(`/maintenance-windows/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function toggleDeviceMaintenance(
  deviceId: string,
  active: boolean,
  minutes = 60
): Promise<{ success: boolean; active: boolean; maintenanceUntil: string | null }> {
  const res = await requestJson<any>(`/devices/${encodeURIComponent(deviceId)}/maintenance`, {
    method: 'POST',
    body: JSON.stringify({ enabled: active, durationMinutes: minutes }),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    active: Boolean(res.maintenance_active),
    maintenanceUntil: res.maintenance_until || null
  };
}

export async function fetchChatMessages(deviceId: string): Promise<ChatMessage[]> {
  return requestJson<ChatMessage[]>(`/devices/${encodeURIComponent(deviceId)}/chat`);
}

export async function sendChatMessage(
  deviceId: string,
  message: string,
  sender?: string,
  senderRole: 'technician' | 'end_user' = 'technician'
): Promise<{ success: boolean; id?: string; timestamp?: string }> {
  const res = await requestJson<any>(`/devices/${encodeURIComponent(deviceId)}/chat`, {
    method: 'POST',
    body: JSON.stringify({ message, sender, sender_role: senderRole }),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    id: res.message?.id,
    timestamp: res.message?.created_at
  };
}

export async function fetchRecordings(deviceId?: string): Promise<SessionRecording[]> {
  const q = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : '';
  return requestJson<SessionRecording[]>(`/recordings${q}`);
}

export async function saveRecording(
  recording: Partial<SessionRecording>
): Promise<{ success: boolean; id: string }> {
  const res = await requestJson<any>('/recordings', {
    method: 'POST',
    body: JSON.stringify(recording),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    id: res.recording?.id || ''
  };
}

export function getRecordingDownloadUrl(
  recordingId: string,
  mode?: 'inline' | 'attachment'
): string {
  const base = `${API_BASE}/recordings/${encodeURIComponent(recordingId)}/download`;
  return mode ? `${base}?format=${encodeURIComponent(mode)}` : base;
}

export async function deleteRecording(recordingId: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/recordings/${encodeURIComponent(recordingId)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchWarranty(deviceId: string): Promise<OemWarranty | null> {
  return requestJson<OemWarranty | null>(`/devices/${encodeURIComponent(deviceId)}/warranty`);
}

export async function triggerWarrantyLookup(
  deviceId: string
): Promise<{ success: boolean; warranty: OemWarranty; provider?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/warranty/lookup`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function updateManualWarranty(
  deviceId: string,
  data: {
    manufacturer?: string | null;
    serial_number?: string | null;
    purchase_date?: string | null;
    warranty_expiration?: string | null;
    service_level?: string | null;
    status?: string | null;
    notes?: string | null;
  }
): Promise<{ success: boolean; warranty: OemWarranty; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/warranty`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchNotifications(): Promise<AppNotification[]> {
  return requestJson<AppNotification[]>('/notifications');
}

export async function markNotificationRead(id: string): Promise<{ success: boolean }> {
  return requestJson(`/notifications/${encodeURIComponent(id)}/read`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function executeNotificationAction(
  id: string,
  action: string,
  tenantId?: string
): Promise<{ success: boolean; message?: string; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/notifications/${encodeURIComponent(id)}/action`, {
    method: 'POST',
    body: JSON.stringify({ action, tenantId }),
    returnErrorPayload: true
  });
}

export async function syncMeshCentral(): Promise<{
  success: boolean;
  imported: number;
  updated: number;
  unmappedMeshGroups: number;
  conflicts: Array<{ meshGroupId: string; meshGroupName: string; tenantId: string; deviceCount: number }>;
  message: string;
}> {
  return requestJson('/meshcentral/sync', { method: 'POST', returnErrorPayload: true });
}

export async function fetchHardwareHistory(deviceId: string): Promise<HardwareHistoryItem[]> {
  return requestJson<HardwareHistoryItem[]>(`/devices/${encodeURIComponent(deviceId)}/hardware-history`);
}

export async function acknowledgeHardwareDrift(
  deviceId: string,
  histId: string
): Promise<{ success: boolean; error?: string }> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/hardware-history/${encodeURIComponent(histId)}/ack`,
    { method: 'POST', body: JSON.stringify({}), returnErrorPayload: true }
  );
}

export async function fetchNetworkHistory(deviceId: string): Promise<NetworkHistoryItem[]> {
  return requestJson<NetworkHistoryItem[]>(`/devices/${encodeURIComponent(deviceId)}/network-history`);
}

export async function fetchSmartGroups(): Promise<SmartGroup[]> {
  return requestJson<SmartGroup[]>('/smart-groups');
}

export async function createSmartGroup(
  group: Partial<SmartGroup>
): Promise<{ success: boolean; id: string; matchedCount?: number; matchedDeviceIds?: string[] }> {
  return requestJson('/smart-groups', {
    method: 'POST',
    body: JSON.stringify(group),
    returnErrorPayload: true
  });
}

export async function updateSmartGroup(
  id: string,
  group: Partial<SmartGroup>
): Promise<{ success: boolean; id: string; matchedCount?: number; matchedDeviceIds?: string[] }> {
  return requestJson(`/smart-groups/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(group),
    returnErrorPayload: true
  });
}

export async function fetchSmartGroupDevices(id: string): Promise<Device[]> {
  return requestJson<Device[]>(`/smart-groups/${encodeURIComponent(id)}/devices`);
}

export async function deleteSmartGroup(id: string): Promise<{ success: boolean }> {
  return requestJson(`/smart-groups/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchDeviceSoftware(deviceId: string): Promise<SoftwareItem[]> {
  return requestJson<SoftwareItem[]>(`/devices/${encodeURIComponent(deviceId)}/software`);
}

export async function upgradeDeviceSoftware(
  deviceId: string,
  softId: string
): Promise<{ success: boolean }> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/software/${encodeURIComponent(softId)}/upgrade`,
    { method: 'POST', returnErrorPayload: true }
  );
}

// ============================================================================
// Topology, Network Appliances, Virtualization, WoL/AMT & Remote Screen
// ============================================================================
export async function fetchTopology(): Promise<{
  coreSwitch: {
    name: string;
    ip: string;
    ports: Array<{ port: string; vlan: number; speed: string; status: string; lldpNeighbor: string }>;
  };
  discoveredSubnets: Array<{
    subnet: string;
    probeHost: string;
    totalDiscovered: number;
    unmanaged: number;
  }>;
}> {
  return requestJson('/discovery/topology');
}

export async function triggerTopologyScan(
  subnet?: string,
  probeHost?: string
): Promise<{ success: boolean }> {
  return requestJson('/discovery/scan', {
    method: 'POST',
    body: JSON.stringify({ subnet, probeHost }),
    returnErrorPayload: true
  });
}

export async function addTopologyPort(data: {
  port: string;
  vlan: number;
  speed: string;
  status: string;
  lldpNeighbor: string;
  switchName?: string;
  switchIp?: string;
}): Promise<{ success: boolean; id: string }> {
  return requestJson('/discovery/ports', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchNetworkAppliances(): Promise<NetworkAppliance[]> {
  return requestJson<NetworkAppliance[]>('/discovery/appliances');
}

export async function createNetworkAppliance(data: {
  name: string;
  appliance_type: string;
  vendor_model: string;
  ip_address: string;
  mac_address?: string;
  snmp_version?: string;
  integration_protocol?: string;
  vendor_api_endpoint?: string;
  vendor_api_token?: string;
  vendor_api_token_masked?: string;
  tenant_id?: string;
  site_id?: string;
  probe_device_id?: string;
  relay_device_id?: string | null;
  redfish_enabled?: boolean;
  redfish_url?: string;
  redfish_username?: string;
  redfish_password?: string;
}): Promise<{ success: boolean; appliance: NetworkAppliance; error?: string }> {
  return requestJson('/discovery/appliances', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function pollNetworkAppliance(
  id: string
): Promise<{ success: boolean; appliance: NetworkAppliance }> {
  return requestJson(`/discovery/appliances/${encodeURIComponent(id)}/poll`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function deleteNetworkAppliance(id: string): Promise<{ success: boolean }> {
  return requestJson(`/discovery/appliances/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchVirtualization(): Promise<
  Array<{
    id: string;
    tenantId?: string | null;
    relayDeviceId?: string | null;
    linkedDeviceId?: string | null;
    name: string;
    hostType: string;
    ipAddress?: string;
    apiPort?: number;
    apiUsername?: string;
    hasApiToken?: boolean;
    status: string;
    cpuUsagePct: number;
    ramUsageGb: number;
    ramTotalGb: number;
    storageFreeTb: number;
    storageTotalTb: number;
    vms: Array<{ vmid: number | string; name: string; status: string; os: string; cpu: number; ramGb: number; lastSnapshot?: string }>;
  }>
> {
  return requestJson('/virtualization/hosts');
}

export async function addVirtualizationHost(data: {
  name: string;
  hostType: string;
  ipAddress?: string;
  apiPort?: number;
  apiUsername?: string;
  apiToken?: string;
  relayDeviceId?: string | null;
  tenantId?: string | null;
  ramTotalGb?: number;
  storageTotalTb?: number;
}): Promise<{ success: boolean; id: string; reachable?: boolean; sync?: any; error?: string }> {
  return requestJson('/virtualization/hosts', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateVirtualizationHost(
  id: string,
  data: { relayDeviceId?: string | null; linkedDeviceId?: string | null; allowSelfSigned?: boolean; name?: string }
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/virtualization/hosts/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function syncVirtualizationHost(id: string): Promise<{
  success: boolean;
  reachable?: boolean;
  source?: string;
  vmCount?: number;
  message?: string;
  error?: string;
}> {
  return requestJson(`/virtualization/hosts/${encodeURIComponent(id)}/sync`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function deleteVirtualizationHost(
  id: string
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/virtualization/hosts/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function manageVmPower(
  hostId: string,
  vmid: number | string,
  action: 'start' | 'stop' | 'reboot' | 'snapshot'
): Promise<{ success: boolean; error?: string }> {
  return requestJson(
    `/virtualization/hosts/${encodeURIComponent(hostId)}/vms/${encodeURIComponent(String(vmid))}/action`,
    {
      method: 'POST',
      body: JSON.stringify({ action }),
      returnErrorPayload: true
    }
  );
}

export async function wakeDeviceOnLan(
  deviceId: string,
  options?: { wakeAndOnline?: boolean; bootTarget?: 'normal' | 'bios_uefi' | 'pxe' }
): Promise<WakeOnLanResult & { error?: string }> {
  const res = await requestJson<any>(`/devices/${encodeURIComponent(deviceId)}/wake-on-lan`, {
    method: 'POST',
    body: JSON.stringify(options || { wakeAndOnline: true, bootTarget: 'normal' }),
    returnErrorPayload: true
  });
  const tiers = Array.isArray(res.tiers) ? res.tiers : [];
  return {
    success: Boolean(res.success),
    targetDeviceId: res.deviceId || deviceId,
    targetHostname: res.hostname || '',
    targetIp: res.targetIp || res.ipAddress || res.ip_address || '',
    targetMac: res.macAddress || '',
    newStatus: res.newStatus,
    verifiedOnline: Boolean(res.verifiedOnline || res.newStatus === 'online'),
    dispatchedRelays: res.peerRelayHost ? [res.peerRelayHost] : [],
    tieredStrategy: {
      tier1_current_subnet_relays: res.peerRelayHost ? 1 : 0,
      tier2_historical_subnets: tiers.some((t: any) => t.tier === 3 && t.status === 'probed') ? 1 : 0,
      tier3_amt_fallback: tiers.some((t: any) => t.tier === 4 && t.status === 'available')
    },
    stages: tiers.map((t: any) => ({
      tier: t.tier,
      name: t.name,
      protocol: t.tier === 2 || t.tier === 3 ? 'Wake-on-LAN' : t.tier === 4 ? 'Intel vPro Power' : t.tier === 5 ? 'Hypervisor Control' : 'Direct Connection',
      relayHost: res.peerRelayHost || 'Server',
      targetEndpoint: res.hostname || deviceId,
      status:
        t.status === 'reachable' || t.status === 'dispatched' || t.status === 'available' || t.status === 'probed'
          ? 'success'
          : t.status === 'offline' || t.status === 'no_online_peer'
            ? 'escalated'
            : 'skipped',
      latencyMs: typeof t.latencyMs === 'number' ? t.latencyMs : 0,
      detail: t.detail
    })),
    confirmationWindowSec: 45,
    verificationMode: 'Agent Heartbeat & Local Network Probe',
    error: res.error
  };
}

export async function enableDeviceWakeOnLan(id: string): Promise<{
  success: boolean;
  actionsApplied?: string[];
  currentStatus?: string;
  error?: string;
}> {
  const res = await requestJson<any>(`/devices/${encodeURIComponent(id)}/enable-wol`, {
    method: 'POST',
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    actionsApplied: ['Enabled NIC Magic Packet Wake', 'Configured OS Power Policy'],
    currentStatus: res.wol_status || 'Enabled',
    error: res.error
  };
}

export async function provisionDeviceAmt(id: string): Promise<{
  success: boolean;
  amtSupported?: boolean;
  provisioningMode?: string;
  nodeDeduplication?: string;
  unlockedCapabilities?: string[];
  error?: string;
}> {
  const res = await requestJson<any>(`/devices/${encodeURIComponent(id)}/provision-amt`, {
    method: 'POST',
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    amtSupported: Boolean(res.amt_provisioned ?? res.amtSupported),
    provisioningMode: res.amt_version || 'CCM TLS',
    nodeDeduplication: 'Merged by SMBIOS UUID & Primary MAC',
    unlockedCapabilities: ['Hardware Power Up/Cycle', 'BIOS/UEFI KVM Redirection'],
    error: res.error
  };
}

export async function negotiateRemoteSession(
  deviceId: string,
  mode: 'kvm' | 'ghost' | 'amt_kvm' | 'amt_sol',
  monitor = 1,
  options?: { consentRequestId?: string; adminBypassConsent?: boolean; bypassReason?: string }
): Promise<RemoteSessionDescriptor> {
  const mappedMode =
    mode === 'amt_kvm'
      ? 'amt_kvm'
      : mode === 'amt_sol'
        ? 'amt_sol'
        : mode === 'ghost'
          ? 'ghost'
          : 'interactive';
  const res = await requestJson<any>(`/devices/${encodeURIComponent(deviceId)}/remote-session`, {
    method: 'POST',
    body: JSON.stringify({
      mode: mappedMode,
      monitor,
      ...(options?.consentRequestId ? { consentRequestId: options.consentRequestId } : {}),
      ...(options?.adminBypassConsent ? { adminBypassConsent: true, bypassReason: options.bypassReason } : {})
    }),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    sessionId: res.sessionId || `rs-${Date.now()}`,
    deviceId: res.deviceId || deviceId,
    hostname: res.hostname || '',
    osType: res.osType || 'windows',
    mode,
    monitor,
    displayDriver:
      res.displayDriver ||
      (mode === 'ghost'
        ? res.ghostArchitecture || 'Ghost Session'
        : mode === 'amt_sol'
          ? 'Intel vPro Serial Console'
          : mode === 'amt_kvm'
            ? 'Intel vPro Hardware KVM'
            : 'Remote Desktop'),
    sessionIsolation: mode === 'ghost' ? 'Ghost Session (User Undisturbed)' : 'Shared Console Session',
    audioPipeline: 'Low-Latency Audio',
    resolution: '1920x1080',
    transport: res.transport,
    nativeWssConnected: Boolean(res.nativeWssConnected),
    mediaWsPath: res.mediaWsPath || null,
    meshRelayUrl: res.meshRelayUrl || null,
    meshBridgeConnected: Boolean(res.meshBridgeConnected),
    shareLinkSource: res.shareLinkSource,
    meshRelayError: res.meshRelayError || res.error || null,
    serverUrl: res.serverUrl || null,
    recordingEnabled: Boolean(res.recordingEnabled),
    visualIndicator: Boolean(res.visualIndicator),
    consentRequired: Boolean(res.consentRequired),
    timeoutSec: typeof res.timeoutSec === 'number' ? res.timeoutSec : undefined,
    timeoutAction: res.timeoutAction,
    userInterference: mode === 'ghost' ? 'None (Ghost Session)' : 'Interactive'
  };
}

export async function lockDeviceScreen(
  deviceId: string
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/lock-screen`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function bypassRemoteConsent(
  deviceId: string
): Promise<{ success: boolean; bypassed?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/remote-session/consent-bypass`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

// ============================================================================
// Device Notes, Guest / Vendor Scoped Portal, Installers & RBAC Users
// ============================================================================
export async function fetchDeviceNotes(deviceId: string): Promise<DeviceNote[]> {
  return requestJson<DeviceNote[]>(`/devices/${encodeURIComponent(deviceId)}/notes`);
}

export async function createDeviceNote(
  deviceId: string,
  data: { author?: string; content: string; is_pinned?: boolean }
): Promise<{ success: boolean; note: DeviceNote; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/notes`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteDeviceNote(
  deviceId: string,
  noteId: string
): Promise<{ success: boolean; error?: string }> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/notes/${encodeURIComponent(noteId)}`,
    { method: 'DELETE', returnErrorPayload: true }
  );
}

export async function fetchGuestGrants(): Promise<GuestAccessGrant[]> {
  return requestJson<GuestAccessGrant[]>('/guest-grants');
}

export async function createGuestGrant(data: {
  vendor_name: string;
  contact_email?: string;
  device_ids: string[];
  duration_hours?: number;
  can_remote_screen?: boolean;
  can_ghost_session?: boolean;
  can_view_telemetry?: boolean;
  can_view_hardware?: boolean;
  can_view_custom_fields?: boolean;
  can_run_scripts?: boolean;
}): Promise<{
  success: boolean;
  id?: string;
  tempUsername?: string;
  tempPassword?: string;
  expiresAt?: string;
  portalUrl?: string;
  error?: string;
}> {
  const res = await requestJson<any>('/guest-grants', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    id: res.grant?.id || res.id,
    tempUsername: res.credentials?.username || res.tempUsername,
    tempPassword: res.credentials?.password || res.tempPassword,
    expiresAt: res.credentials?.expiresAt || res.expiresAt,
    portalUrl: res.credentials?.portalUrl || res.portalUrl,
    error: res.error
  };
}

export async function revokeGuestGrant(id: string): Promise<{ success: boolean }> {
  return requestJson(`/guest-grants/${encodeURIComponent(id)}/revoke`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function fetchGuestPortalMeta(id: string): Promise<{
  id: string;
  vendor_name: string;
  expires_at: string;
  status: string;
  is_expired: boolean;
  brand_name: string;
  brand_logo_url: string;
  primary_color: string;
  theme_mode: 'system' | 'dark' | 'light';
  error?: string;
}> {
  return requestJson(`/guest-portal/${encodeURIComponent(id)}/meta`, {
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export async function authenticateGuestPortal(
  id: string,
  username: string,
  password: string
): Promise<{ success: boolean; guestToken?: string; expiresAt?: string; error?: string }> {
  const res = await requestJson<any>(`/guest-portal/${encodeURIComponent(id)}/auth`, {
    method: 'POST',
    body: JSON.stringify({ username, password }),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
  if (res.success && res.guestToken) {
    setStoredGuestToken(id, res.guestToken);
  }
  return res;
}

export async function fetchGuestPortal(id: string): Promise<{
  success: boolean;
  authRequired?: boolean;
  grant?: {
    id: string;
    vendor_name: string;
    expires_at: string;
    permissions: Record<string, boolean>;
  };
  devices?: Device[];
  error?: string;
}> {
  const res = await requestJson<any>(`/guest-portal/${encodeURIComponent(id)}`, {
    guestGrantId: id,
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
  if (res.code === 'GUEST_AUTH_REQUIRED') {
    return { success: false, authRequired: true, error: res.error };
  }
  if (!res.grant) {
    return { success: false, error: res.error || 'Unable to load guest portal' };
  }
  const g = res.grant;
  return {
    success: true,
    grant: {
      id: g.id,
      vendor_name: g.vendor_name,
      expires_at: g.expires_at,
      permissions: {
        can_remote_screen: Boolean(g.can_remote_screen),
        can_ghost_session: Boolean(g.can_ghost_session),
        can_view_telemetry: Boolean(g.can_view_telemetry),
        can_view_hardware: Boolean(g.can_view_hardware),
        can_view_custom_fields: Boolean(g.can_view_custom_fields),
        can_run_scripts: Boolean(g.can_run_scripts)
      }
    },
    devices: res.devices || []
  };
}

export async function fetchGuestPortalCustomFields(
  grantId: string,
  deviceId: string
): Promise<Array<{ field_id: string; key: string; label: string; category: string; value: string }>> {
  return requestJson(
    `/guest-portal/${encodeURIComponent(grantId)}/custom-fields/${encodeURIComponent(deviceId)}`,
    { guestGrantId: grantId, suppressAuthEvent: true }
  );
}

export async function fetchGuestPortalScripts(grantId: string): Promise<ScriptItem[]> {
  return requestJson(`/guest-portal/${encodeURIComponent(grantId)}/scripts`, {
    guestGrantId: grantId,
    suppressAuthEvent: true
  });
}

export async function runGuestPortalScript(
  grantId: string,
  scriptId: string,
  deviceId: string
): Promise<{ success: boolean; dispatched?: boolean; error?: string }> {
  return requestJson(
    `/guest-portal/${encodeURIComponent(grantId)}/scripts/${encodeURIComponent(scriptId)}/run`,
    {
      method: 'POST',
      body: JSON.stringify({ deviceId }),
      guestGrantId: grantId,
      returnErrorPayload: true,
      suppressAuthEvent: true
    }
  );
}

export async function startGuestPortalRemoteSession(
  grantId: string,
  deviceId: string,
  mode: 'interactive' | 'view_only' | 'ghost'
): Promise<{
  success: boolean;
  sessionId?: string;
  hostname?: string;
  osType?: string;
  meshRelayUrl?: string | null;
  error?: string;
}> {
  return requestJson(`/guest-portal/${encodeURIComponent(grantId)}/remote-session`, {
    method: 'POST',
    body: JSON.stringify({ deviceId, mode }),
    guestGrantId: grantId,
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export async function generateInstaller(data: {
  tenant_id?: string;
  site_id?: string;
  device_role?: string;
  ticket_number?: string;
  technician?: string;
  platform?: 'windows' | 'linux' | 'macos';
  mode?: 'permanent' | 'quicksupport';
  mesh_server_id?: string;
  format?: 'deb' | 'rpm' | 'pkg' | 'sh';
  variant?: 'desktop' | 'headless';
  arch?: 'amd64' | 'arm64';
}): Promise<{
  success: boolean;
  tokenId?: string;
  platform?: string;
  mode?: 'permanent' | 'quicksupport';
  tenantName?: string;
  ticketBound?: string | null;
  packageFormat?: 'deb' | 'rpm' | 'pkg' | 'sh' | 'exe';
  packageVariant?: 'desktop' | 'headless';
  packageArch?: 'amd64' | 'arm64';
  codeSigned?: boolean;
  signingPipeline?: {
    allSigned: boolean;
    strictVerified: boolean;
    stages: SigningStageReport[];
  };
  downloadCommand?: string;
  installerUrl?: string;
  deployUrl?: string;
  quickSupportPublicUrl?: string;
  error?: string;
}> {
  const res = await requestJson<any>('/installers/generate', {
    method: 'POST',
    body: JSON.stringify({ ...data, mode: data.mode || 'permanent' }),
    returnErrorPayload: true
  });
  if (!res.success) return res;
  const resolvedMode: 'permanent' | 'quicksupport' = res.mode || data.mode || 'permanent';
  const downloadEndpoint = `${window.location.origin}${res.downloadUrl}`;
  const deployUrl = res.deployUrl || downloadEndpoint;
  const isWin = (data.platform || 'windows') === 'windows';
  const isQuickSupport = resolvedMode === 'quicksupport';
  const winExeName = isQuickSupport ? 'QuickSupport-VitrineAgent.exe' : 'Install-VitrineAgent.exe';
  const oneLiner = isWin
    ? isQuickSupport
      ? `powershell -NoProfile -Command "$p=Join-Path $env:TEMP '${winExeName}'; Invoke-WebRequest -UseBasicParsing -Uri '${deployUrl}' -OutFile $p; Start-Process -FilePath $p"`
      : `powershell -NoProfile -Command "$p=Join-Path $env:TEMP '${winExeName}'; Invoke-WebRequest -UseBasicParsing -Uri '${deployUrl}' -OutFile $p; Start-Process -FilePath $p -ArgumentList '/S' -Wait; Remove-Item $p -Force -ErrorAction SilentlyContinue"`
    : isQuickSupport
      ? `(command -v curl >/dev/null 2>&1 && curl -fsSL '${deployUrl}' || wget -qO- '${deployUrl}') | bash`
      : `(command -v curl >/dev/null 2>&1 && curl -fsSL '${deployUrl}' || wget -qO- '${deployUrl}') | sudo bash`;
  return {
    success: true,
    tokenId: res.token,
    platform: data.platform || 'windows',
    mode: resolvedMode,
    packageFormat: res.packageFormat,
    packageVariant: res.packageVariant,
    packageArch: res.packageArch,
    ticketBound: data.ticket_number || null,
    codeSigned: Boolean(res.signingPipeline?.allSigned),
    signingPipeline: res.signingPipeline,
    downloadCommand: oneLiner,
    installerUrl: res.downloadUrl,
    deployUrl,
    quickSupportPublicUrl: `${window.location.origin}/remote`
  };
}

export async function fetchUsers(): Promise<RbacUser[]> {
  return requestJson<RbacUser[]>('/users');
}

export async function createUser(data: {
  username: string;
  email: string;
  password?: string;
  role: string;
  custom_role_id?: string | null;
  tenant_id?: string | null;
}): Promise<{ success: boolean; user?: RbacUser; recoveryCodes?: string[]; mfaRequired?: boolean; error?: string }> {
  return requestJson('/users', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateUser(
  id: string,
  data: {
    role?: string;
    custom_role_id?: string | null;
    tenant_id?: string | null;
    email?: string;
    password?: string;
  }
): Promise<{ success: boolean; user?: RbacUser; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/users/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function resetUserMfa(id: string): Promise<{
  success: boolean;
  totpSecret?: string | null;
  qrSvg?: string | null;
  recoveryCodes?: string[];
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(`/users/${encodeURIComponent(id)}/reset-mfa`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function deleteUser(id: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/users/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

// ============================================================================
// Multi-Instance MeshCentral 2, Code Signing, Proxy TLS & QuickSupport
// ============================================================================
export async function fetchMeshServers(): Promise<MeshServer[]> {
  return requestJson<MeshServer[]>('/mesh-servers');
}

export async function createMeshServer(
  data: Partial<MeshServer>
): Promise<{ success: boolean; server: MeshServer; error?: string }> {
  return requestJson('/mesh-servers', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateMeshServer(
  id: string,
  data: Partial<MeshServer>
): Promise<{ success: boolean; server: MeshServer }> {
  return requestJson(`/mesh-servers/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteMeshServer(id: string): Promise<{ success: boolean }> {
  return requestJson(`/mesh-servers/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchLocalMeshCentralStatus(): Promise<LocalMeshCentralDetection> {
  return requestJson<LocalMeshCentralDetection>('/mesh-servers/local-detect');
}

export async function generateMeshCentralLoginToken(data: {
  url: string;
  username: string;
  password: string;
  totp?: string;
  tokenName?: string;
  allowSelfSigned?: boolean;
}): Promise<{
  success: boolean;
  tokenName?: string;
  tokenUser?: string;
  tokenPass?: string;
  combinedToken?: string;
  totpRequired?: boolean;
  error?: string;
}> {
  return requestJson('/mesh-servers/generate-token', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function applyLocalMeshCentralConfig(data: {
  allowFraming?: boolean;
  disableAgentUpdate?: boolean;
}): Promise<{
  success: boolean;
  configPath?: string;
  backupPath?: string;
  applied?: { allowFraming: boolean; disableAgentUpdate: boolean };
  restartHint?: string;
  error?: string;
  mfaRequired?: boolean;
}> {
  return requestJson('/mesh-servers/local-apply-config', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function testDiscoverMeshServer(data: {
  url?: string;
  api_token?: string;
  server_id?: string;
  local_config_path?: string;
  allowSelfSigned?: boolean;
}): Promise<MeshDiscoveryResult & { error?: string }> {
  const res = await requestJson<any>('/mesh-servers/test-discover', {
    method: 'POST',
    body: JSON.stringify({
      id: data.server_id,
      url: data.url,
      api_token: data.api_token,
      local_config_path: data.local_config_path,
      allowSelfSigned: data.allowSelfSigned
    }),
    returnErrorPayload: true
  });
  const groups = Array.isArray(res.groups) ? res.groups : [];
  const agents = Array.isArray(res.agents) ? res.agents : [];
  const authenticated = Boolean(res.authenticated);
  const reachable = Boolean(res.reachable);
  return {
    success: reachable && authenticated,
    reachable,
    authenticated,
    serverUrl: res.serverUrl || data.url || '',
    meshVersion:
      res.source === 'websocket_control_api' || res.source === 'live_ws_control'
        ? 'MeshCentral (Connected)'
        : res.source || 'Probed',
    coexistenceSafe: true,
    tlsVerified: String(res.serverUrl || data.url || '').startsWith('https://'),
    summary: !reachable
      ? res.error || 'Unable to reach MeshCentral server.'
      : !authenticated
        ? res.error || 'MeshCentral server is reachable, but API authentication failed.'
        : `Discovered ${groups.length} group(s) and ${agents.length} device(s).`,
    discoveredGroups: groups.map((g: any) => ({
      meshGroupId: g.meshid,
      name: g.name,
      siteGuess: 'Primary Site',
      agentCount: g.deviceCount || 0,
      onlineCount: agents.filter((a: any) => a.meshId === g.meshid && a.online).length,
      matchedTenantId: null,
      recommendedAction: 'import_as_new_client'
    })),
    discoveredAgents: agents.map((a: any) => ({
      meshNodeId: a.nodeId,
      hostname: a.hostname,
      os: a.osDesc || a.osType,
      ip: a.ipAddress || '',
      groupName: a.meshName || '',
      online: Boolean(a.online),
      companionInstalled: false,
      codeSignedBinary: false
    })),
    error: res.error
  };
}

export async function importFromMeshServer(data: {
  mesh_server_id?: string;
  url?: string;
  api_token?: string;
  allowSelfSigned?: boolean;
  import_new_groups?: boolean;
  auto_deploy_companion?: boolean;
  enforce_laps_on_import?: boolean;
  lock_signed_binary_updates?: boolean;
  selected_group_ids?: string[];
}): Promise<{
  success: boolean;
  importedClients: number;
  importedDevices: number;
  companionsDispatchedOnline: number;
  companionsQueuedOffline: number;
  companionDeployTiming?: 'after_oobe' | 'immediate' | 'disabled';
  meshBridgeConnected?: boolean;
  message: string;
  error?: string;
}> {
  const res = await requestJson<any>('/mesh-servers/import', {
    method: 'POST',
    body: JSON.stringify({
      mesh_server_id: data.mesh_server_id,
      url: data.url,
      api_token: data.api_token,
      allowSelfSigned: data.allowSelfSigned,
      import_new_groups: data.import_new_groups !== false,
      auto_deploy_companion: data.auto_deploy_companion !== false,
      deploy_vitrine_addons: data.auto_deploy_companion !== false,
      enforce_laps_on_import: data.enforce_laps_on_import !== false,
      lock_signed_binary_updates: data.lock_signed_binary_updates !== false,
      selected_group_ids: data.selected_group_ids,
      import_agents: true
    }),
    returnErrorPayload: true
  });
  const clientsCount = Number(res.importedClients || 0);
  const agentsCount = Number(res.importedAgents || 0);
  const dispatched = Number(res.companionsDispatchedOnline || 0);
  const queued = Number(res.companionsQueuedPending || 0);
  const timing = res.companionDeployTiming as 'after_oobe' | 'immediate' | 'disabled' | undefined;
  let msg = `Imported ${clientsCount} client group(s) and synced ${agentsCount} endpoint(s).`;
  if (timing === 'after_oobe' && queued > 0) {
    msg += ` ${queued} companion rollouts queued — will auto-deploy once setup completes.`;
  } else if (dispatched > 0 || queued > 0) {
    msg += ` Companion pushed to ${dispatched} online endpoint(s); ${queued} queued for next check-in.`;
  }
  return {
    success: Boolean(res.success),
    importedClients: clientsCount,
    importedDevices: agentsCount,
    companionsDispatchedOnline: dispatched,
    companionsQueuedOffline: queued,
    companionDeployTiming: timing,
    meshBridgeConnected: Boolean(res.meshBridgeConnected),
    error: res.error,
    message: res.error || msg
  };
}

export async function testCodeSigningPipeline(url?: string): Promise<{
  success: boolean;
  endpoint: string;
  hsmStatus: string;
  certificateSubject?: string;
  timestampServer?: string;
  ms2AutoUpdateProtection: string;
  pipeline: { allSigned: boolean; strictVerified: boolean; stages: SigningStageReport[] };
  error?: string;
}> {
  return requestJson('/code-signing/test', {
    method: 'POST',
    body: JSON.stringify({ url }),
    returnErrorPayload: true
  });
}

export async function testProxyTlsSetup(data: {
  tls_mode?: string;
  reverse_proxy_type?: string;
  custom_domain?: string;
  quicksupport_custom_domain?: string;
}): Promise<{
  success: boolean;
  tlsMode: string;
  proxyType: string;
  checks: Array<{ name: string; status: string; detail: string }>;
}> {
  return requestJson('/proxy-tls/test', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchQuickSupportSessions(): Promise<QuickSupportSession[]> {
  return requestJson<QuickSupportSession[]>('/quicksupport/sessions');
}

export async function createQuickSupportSession(data: {
  client_name?: string;
  tenant_id?: string;
  platform?: 'windows' | 'linux' | 'macos';
  session_code?: string;
}): Promise<{
  success: boolean;
  session: QuickSupportSession;
  signingPipeline: { allSigned: boolean; strictVerified: boolean; stages: SigningStageReport[] };
  downloadUrl: string;
  deployUrl?: string;
  error?: string;
}> {
  return requestJson('/quicksupport/sessions', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export async function elevateRemoteAgent(
  deviceId: string,
  data: {
    credentialSource: 'laps' | 'custom_admin' | 'end_user_uac';
    adminUsername?: string;
    adminPassword?: string;
    elevationAction: 'elevate_temp_session' | 'promote_permanent_service';
  }
): Promise<{
  success: boolean;
  deviceId?: string;
  hostname?: string;
  credentialSource?: string;
  usedAccount?: string;
  newPrivilegeLevel?: string;
  promotedToPermanentService?: boolean;
  mfaRequired?: boolean;
  error?: string;
  message: string;
}> {
  const res = await requestJson<any>(`/devices/${encodeURIComponent(deviceId)}/elevate-agent`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
  return {
    ...res,
    newPrivilegeLevel: res.newPrivilegeLevel || res.privilege_level || (res.success ? 'elevated_admin' : undefined),
    promotedToPermanentService: Boolean(res.promotedToPermanentService)
  };
}

// ============================================================================
// Backups, Offsite Vault, Break-Glass Export, Updater & Offboarding Lifecycle
// ============================================================================
export interface BackupsStateResponse {
  backups: SystemBackupItem[];
  storage: {
    usedBytes: number;
    usedMb: number;
    maxStorageMb: number;
    retentionCount: number;
    currentSoftwareVersion: string;
    currentGitCommit: string;
    currentDbSchemaVersion: number;
    targetSoftwareSchemaVersion: number;
  };
}

export async function fetchSystemBackups(): Promise<BackupsStateResponse> {
  return requestJson<BackupsStateResponse>('/backups');
}

export async function createSystemBackup(data?: {
  triggerType?: 'manual' | 'scheduled' | 'pre-update';
  notes?: string;
}): Promise<{ success: boolean; backup: SystemBackupItem; state?: BackupsStateResponse }> {
  const res = await requestJson<any>('/backups', {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
  if (res.success && !res.state) {
    res.state = await fetchSystemBackups();
  }
  return res;
}

export function getBackupDownloadUrl(id: string): string {
  return `${API_BASE}/backups/${encodeURIComponent(id)}/download`;
}

export async function uploadSystemBackup(data: {
  filename: string;
  base64Data: string;
  passphrase?: string;
  notes?: string;
}): Promise<{
  success: boolean;
  backupId?: string;
  filename?: string;
  compatibility?: BackupCompatibilityReport;
  state?: BackupsStateResponse;
  error?: string;
}> {
  const res = await requestJson<any>('/backups/upload', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
  if (res.success && !res.state) {
    res.state = await fetchSystemBackups();
  }
  return res;
}

export async function restoreSystemBackup(
  id: string,
  resolutionMode?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import',
  passphrase?: string
): Promise<{
  success: boolean;
  mfaRequired?: boolean;
  requiresResolution?: boolean;
  requiresSoftwareUpgrade?: boolean;
  compatibility?: BackupCompatibilityReport;
  migrationsApplied?: boolean;
  preRestoreSafetyBackupId?: string;
  message: string;
  error?: string;
  state?: BackupsStateResponse;
}> {
  const res = await requestJson<any>(`/backups/${encodeURIComponent(id)}/restore`, {
    method: 'POST',
    body: JSON.stringify({ resolutionMode, passphrase }),
    returnErrorPayload: true
  });
  if (res.success && !res.state) {
    res.state = await fetchSystemBackups();
  }
  return res;
}

export async function deleteSystemBackup(
  id: string
): Promise<{ success: boolean; state?: BackupsStateResponse }> {
  const res = await requestJson<any>(`/backups/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
  if (res.success && !res.state) {
    res.state = await fetchSystemBackups();
  }
  return res;
}

export async function syncOffsiteBackups(): Promise<{
  success: boolean;
  provider?: string;
  bucket?: string;
  syncedCount: number;
  failedCount?: number;
  message: string;
  error?: string;
}> {
  return requestJson('/backups/sync-offsite', { method: 'POST', returnErrorPayload: true });
}

export async function revealBackupRecoveryKey(): Promise<{
  success: boolean;
  passphrase?: string;
  encryptionEnabled?: boolean;
  acknowledged?: boolean;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson('/backups/recovery-key', {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true,
    suppressMfaEvent: true,
    timeoutMs: 15000
  });
}

export async function acknowledgeBackupRecoveryKey(): Promise<{
  success: boolean;
  acknowledged?: boolean;
  error?: string;
}> {
  return requestJson('/backups/acknowledge-key', {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true,
    timeoutMs: 15000
  });
}

export async function exportBreakGlassSheet(data?: {
  tenantId?: string;
  includeArchived?: boolean;
}): Promise<{
  success?: boolean;
  mfaRequired?: boolean;
  error?: string;
  generatedAt: string;
  totalEndpoints: number;
  archivedIncludedCount: number;
  entries: BreakGlassRecoveryEntry[];
}> {
  return requestJson('/laps/break-glass-export', {
    method: 'POST',
    body: JSON.stringify(data || { includeArchived: true }),
    returnErrorPayload: true
  });
}

export async function fetchUpdaterStatus(refresh = false): Promise<UpdaterStatus> {
  return requestJson<UpdaterStatus>(`/updater/status${refresh ? '?refresh=true' : ''}`);
}

export async function setUpdaterChannel(channel: 'stable' | 'alpha'): Promise<{
  success: boolean;
  blockedByCommitGuard?: boolean;
  error?: string;
  status?: UpdaterStatus;
}> {
  return requestJson('/updater/channel', {
    method: 'POST',
    body: JSON.stringify({ channel }),
    returnErrorPayload: true
  });
}

export async function executeSystemUpdate(): Promise<{
  success: boolean;
  dockerManaged?: boolean;
  instructions?: string;
  rolledBack: boolean;
  fromVersion?: string;
  toVersion?: string;
  fromCommit?: string;
  toCommit?: string;
  preUpdateBackupId?: string | null;
  errorLog?: string;
  error?: string;
  status: UpdaterStatus;
}> {
  return requestJson('/updater/execute', {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function notifyAdminsOfUpdate(): Promise<{
  success: boolean;
  targetLabel: string;
  notifCreated: boolean;
  ticketCreated: string | null;
  emailDispatched: boolean;
}> {
  return requestJson('/updater/notify', { method: 'POST', returnErrorPayload: true });
}

export async function offboardDevice(
  deviceId: string,
  data?: {
    reason?: string;
    overrideLapsAction?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
    forceImmediateArchive?: boolean;
  }
): Promise<any> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/offboard`, {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
}

export async function forceArchiveDevice(deviceId: string, reason?: string): Promise<any> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/force-archive`, {
    method: 'POST',
    body: JSON.stringify({ reason }),
    returnErrorPayload: true
  });
}

export async function simulateDeviceCheckin(
  deviceId: string,
  triggerType: 'wake_checkin' | 'reinstall_agent' = 'wake_checkin'
): Promise<any> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/simulate-checkin`, {
    method: 'POST',
    body: JSON.stringify({ triggerType }),
    returnErrorPayload: true
  });
}

export async function purgeArchivedDevice(
  deviceId: string
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/archive-purge`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function offboardTenant(
  tenantId: string,
  data: {
    mode: 'archive_client' | 'delete_client_permanently';
    reason?: string;
    overrideLapsAction?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
    forceArchiveOfflineDevices?: boolean;
  }
): Promise<any> {
  return requestJson(`/tenants/${encodeURIComponent(tenantId)}/offboard`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function reactivateTenant(
  tenantId: string
): Promise<{ success: boolean; message: string; error?: string }> {
  return requestJson(`/tenants/${encodeURIComponent(tenantId)}/reactivate`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

// ============================================================================
// NinjaOne Feature Parity API Helpers
// ============================================================================

// 1. Scheduled Automations (Cron Engine)
export async function fetchAutomations(): Promise<ScheduledAutomation[]> {
  return requestJson<ScheduledAutomation[]>('/automations');
}

export async function createAutomation(data: {
  name: string;
  description?: string;
  script_id: string;
  target_type?: string;
  target_id?: string | null;
  cron_expr: string;
  run_as?: 'system' | 'user';
  params?: Record<string, string>;
  missed_run_catchup?: boolean;
  enabled?: boolean;
}): Promise<{ success: boolean; automation?: ScheduledAutomation; error?: string }> {
  return requestJson('/automations', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateAutomation(
  id: string,
  updates: Record<string, any>
): Promise<{ success: boolean; automation?: ScheduledAutomation; error?: string }> {
  return requestJson(`/automations/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function deleteAutomation(id: string): Promise<{ success: boolean }> {
  return requestJson(`/automations/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function runAutomationNow(id: string): Promise<{
  success: boolean;
  targetedDevices?: number;
  succeededCount?: number;
  failedCount?: number;
  error?: string;
}> {
  return requestJson(`/automations/${encodeURIComponent(id)}/run`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

// 2. Software Package Catalog, Deployments & KB Blocklist
export async function fetchSoftwarePackages(): Promise<SoftwarePackage[]> {
  return requestJson<SoftwarePackage[]>('/software-packages');
}

export async function createSoftwarePackage(data: {
  name: string;
  vendor?: string;
  version?: string;
  os_type?: string;
  package_manager?: string;
  package_identifier?: string;
  install_args?: string;
  uninstall_args?: string;
  installer_url?: string;
  sha256_hash?: string;
  category?: string;
  fileBase64?: string;
  filename?: string;
}): Promise<{ success: boolean; package?: SoftwarePackage; error?: string }> {
  return requestJson('/software-packages', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteSoftwarePackage(id: string): Promise<{ success: boolean }> {
  return requestJson(`/software-packages/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function deploySoftwarePackage(
  id: string,
  data: { deviceIds?: string[]; smartGroupId?: string; action?: 'install' | 'upgrade' | 'uninstall' }
): Promise<{ success: boolean; deployedCount?: number; results?: any[]; error?: string }> {
  return requestJson(`/software-packages/${encodeURIComponent(id)}/deploy`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchSoftwareDeployments(deviceId?: string): Promise<SoftwareDeployment[]> {
  const q = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : '';
  return requestJson<SoftwareDeployment[]>(`/software-deployments${q}`);
}

export async function fetchPatchBlacklist(): Promise<KbBlacklistEntry[]> {
  return requestJson<KbBlacklistEntry[]>('/patches/blacklist');
}

export async function addPatchBlacklist(data: {
  kb_or_pkg_id: string;
  platform?: string;
  reason?: string;
  tenant_id?: string | null;
}): Promise<{ success: boolean; entry?: KbBlacklistEntry; error?: string }> {
  return requestJson('/patches/blacklist', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function removePatchBlacklist(id: string): Promise<{ success: boolean }> {
  return requestJson(`/patches/blacklist/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

// 3. Stateful Alert Incident Center & Notification Channels
export async function fetchAlertIncidents(filters?: {
  status?: string;
  severity?: string;
  tenant_id?: string;
}): Promise<AlertIncident[]> {
  const params = new URLSearchParams();
  if (filters?.status) params.set('status', filters.status);
  if (filters?.severity) params.set('severity', filters.severity);
  if (filters?.tenant_id) params.set('tenant_id', filters.tenant_id);
  const qs = params.toString() ? `?${params.toString()}` : '';
  return requestJson<AlertIncident[]>(`/alerts${qs}`);
}

export async function acknowledgeAlertIncident(id: string): Promise<{ success: boolean }> {
  return requestJson(`/alerts/${encodeURIComponent(id)}/acknowledge`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function snoozeAlertIncident(id: string, minutes = 60): Promise<{ success: boolean }> {
  return requestJson(`/alerts/${encodeURIComponent(id)}/snooze`, {
    method: 'POST',
    body: JSON.stringify({ minutes }),
    returnErrorPayload: true
  });
}

export async function resolveAlertIncident(id: string): Promise<{ success: boolean }> {
  return requestJson(`/alerts/${encodeURIComponent(id)}/resolve`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function assignAlertIncident(id: string, assignee: string): Promise<{ success: boolean }> {
  return requestJson(`/alerts/${encodeURIComponent(id)}/assign`, {
    method: 'POST',
    body: JSON.stringify({ assignee }),
    returnErrorPayload: true
  });
}

export async function fetchNotificationChannels(): Promise<NotificationChannel[]> {
  return requestJson<NotificationChannel[]>('/notification-channels');
}

export async function createNotificationChannel(data: {
  name: string;
  channel_type: 'slack' | 'teams' | 'discord' | 'pagerduty' | 'webhook';
  webhook_url?: string;
  signing_secret?: string;
  routing_key?: string;
  min_severity?: string;
  tenant_id?: string | null;
  enabled?: boolean;
}): Promise<{ success: boolean; channel?: NotificationChannel; error?: string }> {
  return requestJson('/notification-channels', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteNotificationChannel(id: string): Promise<{ success: boolean }> {
  return requestJson(`/notification-channels/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function testNotificationChannel(id: string): Promise<{ success: boolean; dispatched?: string[]; error?: string }> {
  return requestJson(`/notification-channels/${encodeURIComponent(id)}/test`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

// 4. MSP Documentation & Runbooks Knowledge Base
export async function fetchDocumentation(filters?: {
  tenant_id?: string;
  category?: string;
  search?: string;
}): Promise<DocumentationArticle[]> {
  const params = new URLSearchParams();
  if (filters?.tenant_id) params.set('tenant_id', filters.tenant_id);
  if (filters?.category) params.set('category', filters.category);
  if (filters?.search) params.set('search', filters.search);
  const qs = params.toString() ? `?${params.toString()}` : '';
  return requestJson<DocumentationArticle[]>(`/documentation${qs}`);
}

export async function createDocumentationArticle(data: {
  tenant_id?: string | null;
  category?: string;
  title: string;
  content_markdown: string;
  tags?: string[];
  is_pinned?: boolean;
  linked_script_id?: string | null;
  secrets?: Array<{ label: string; value: string }>;
}): Promise<{ success: boolean; article?: DocumentationArticle; mfaRequired?: boolean; error?: string }> {
  return requestJson('/documentation', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateDocumentationArticle(
  id: string,
  updates: Record<string, any>
): Promise<{ success: boolean; article?: DocumentationArticle; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/documentation/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function deleteDocumentationArticle(id: string): Promise<{ success: boolean }> {
  return requestJson(`/documentation/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function revealDocumentationSecrets(
  id: string
): Promise<{ success: boolean; secrets?: Array<{ label: string; value: string }>; error?: string; mfaRequired?: boolean }> {
  return requestJson(`/documentation/${encodeURIComponent(id)}/secrets`, {
    returnErrorPayload: true
  });
}

// 5. Multi-PSA Integrations & Technician Time Entries
export async function fetchPsaIntegrations(): Promise<PsaIntegration[]> {
  return requestJson<PsaIntegration[]>('/psa/integrations');
}

export async function createPsaIntegration(data: {
  provider: 'itflow' | 'halopsa' | 'connectwise' | 'autotask' | 'syncro' | 'zammad' | 'generic_webhook';
  name: string;
  base_url: string;
  client_id?: string;
  api_key?: string;
  client_secret?: string;
  default_board?: string;
  auto_sync_tickets?: boolean;
  auto_sync_assets?: boolean;
  auto_close_on_resolve?: boolean;
  enabled?: boolean;
}): Promise<{ success: boolean; integration?: PsaIntegration; error?: string }> {
  return requestJson('/psa/integrations', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function testPsaIntegration(id: string): Promise<{
  success: boolean;
  status?: number;
  message?: string;
  error?: string;
}> {
  return requestJson(`/psa/integrations/${encodeURIComponent(id)}/test`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function deletePsaIntegration(id: string): Promise<{ success: boolean }> {
  return requestJson(`/psa/integrations/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchTicketTimeEntries(ticketId: string): Promise<PsaTimeEntry[]> {
  return requestJson<PsaTimeEntry[]>(`/psa/tickets/${encodeURIComponent(ticketId)}/time-entries`);
}

export async function addTicketTimeEntry(
  ticketId: string,
  data: { minutes_spent: number; billable?: boolean; work_type?: string; notes?: string }
): Promise<{ success: boolean; entry?: PsaTimeEntry; error?: string }> {
  return requestJson(`/psa/tickets/${encodeURIComponent(ticketId)}/time-entries`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteTicketTimeEntry(entryId: string): Promise<{ success: boolean }> {
  return requestJson(`/psa/time-entries/${encodeURIComponent(entryId)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

// 6. Managed Endpoint Security, Backups & MDM Profiles
export async function triggerDeviceSecurityAction(
  deviceId: string,
  action: 'av_quick_scan' | 'av_full_scan' | 'av_update_signatures' | 'enable_disk_encryption' | 'enable_encryption' | 'verify_encryption'
): Promise<{ success: boolean; action: string; live: boolean; output: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/security/action`, {
    method: 'POST',
    body: JSON.stringify({ action }),
    returnErrorPayload: true
  });
}

export const runEndpointSecurityAction = triggerDeviceSecurityAction;

export async function fetchBackupPolicies(): Promise<BackupPolicy[]> {
  return requestJson<BackupPolicy[]>('/backup-policies');
}

export async function createBackupPolicy(data: {
  name: string;
  tenant_id?: string | null;
  engine?: string;
  repository_url: string;
  repository_password?: string;
  schedule_cron?: string;
  retention_days?: number;
}): Promise<{ success: boolean; policy?: BackupPolicy; error?: string }> {
  return requestJson('/backup-policies', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateBackupPolicy(
  id: string,
  data: {
    name?: string;
    engine?: string;
    repository_url?: string;
    repository_password?: string;
    schedule_cron?: string;
    retention_days?: number;
    enabled?: boolean;
  }
): Promise<{ success: boolean; policy?: BackupPolicy; error?: string }> {
  return requestJson(`/backup-policies/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteBackupPolicy(id: string): Promise<{ success: boolean }> {
  return requestJson(`/backup-policies/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchDeviceBackupJobs(deviceId?: string): Promise<DeviceBackupJob[]> {
  const q = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : '';
  return requestJson<DeviceBackupJob[]>(`/backup-jobs${q}`);
}

export async function runDeviceBackupNow(
  deviceId: string,
  policyId?: string
): Promise<{ success: boolean; job?: DeviceBackupJob; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/backup/run`, {
    method: 'POST',
    body: JSON.stringify(policyId ? { policy_id: policyId } : {}),
    returnErrorPayload: true
  });
}

// 7. Custom RBAC Roles, Scoped REST API Keys, Offsite S3 Pull & Audit Explorer
export async function fetchCustomRoles(): Promise<{
  availablePermissions: string[];
  roles: CustomRole[];
}> {
  return requestJson('/roles');
}

export async function createCustomRole(data: {
  name: string;
  description?: string;
  permissions: string[];
}): Promise<{ success: boolean; role?: CustomRole; error?: string }> {
  return requestJson('/roles', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateCustomRole(
  id: string,
  data: { name?: string; description?: string; base_tier?: string; permissions?: string[] }
): Promise<{
  success: boolean;
  role?: CustomRole;
  mfaRequired?: boolean;
  permissionsLocked?: boolean;
  note?: string;
  error?: string;
}> {
  return requestJson(`/roles/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteCustomRole(id: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/roles/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchScopedApiKeys(): Promise<ScopedApiKey[]> {
  return requestJson<ScopedApiKey[]>('/api-keys');
}

export async function createScopedApiKey(data: {
  name: string;
  role?: string;
  scopes: string[];
  tenant_id?: string | null;
  expiresInDays?: number | null;
}): Promise<{
  success: boolean;
  id?: string;
  rawKey?: string;
  keyPrefix?: string;
  expiresAt?: string | null;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson('/api-keys', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function revokeScopedApiKey(id: string): Promise<{ success: boolean }> {
  return requestJson(`/api-keys/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchOffsiteVaultObjects(): Promise<{
  success: boolean;
  objects?: Array<{ key: string; sizeBytes: number; lastModified: string }>;
  error?: string;
}> {
  return requestJson('/backups/offsite', { returnErrorPayload: true });
}

export async function pullOffsiteVaultObject(
  key: string,
  passphrase?: string
): Promise<{ success: boolean; backupId?: string; message?: string; error?: string }> {
  return requestJson('/backups/offsite/pull', {
    method: 'POST',
    body: JSON.stringify({ key, passphrase }),
    returnErrorPayload: true
  });
}

export async function fetchAuditLogs(filters?: {
  search?: string;
  username?: string;
  action?: string;
  limit?: number;
}): Promise<AuditLogRecord[]> {
  const params = new URLSearchParams();
  params.set('format', 'json');
  if (filters?.search) params.set('search', filters.search);
  if (filters?.username) params.set('username', filters.username);
  if (filters?.action) params.set('action', filters.action);
  if (filters?.limit) params.set('limit', String(filters.limit));
  const res = await requestJson<any>(`/audit-logs/export?${params.toString()}`);
  return Array.isArray(res) ? res : Array.isArray(res?.logs) ? res.logs : [];
}

export function getAuditExportUrl(
  format: 'csv' | 'json',
  filters?: { search?: string; username?: string; action?: string }
): string {
  const params = new URLSearchParams();
  params.set('format', format);
  if (filters?.search) params.set('search', filters.search);
  if (filters?.username) params.set('username', filters.username);
  if (filters?.action) params.set('action', filters.action);
  return `${API_BASE}/audit-logs/export?${params.toString()}`;
}

export function getLocalQrSvgUrl(data: string): string {
  return `${API_BASE}/utils/qr.svg?data=${encodeURIComponent(data)}`;
}

export async function uploadPolicyTrayIcon(
  policyId: string,
  filename: string,
  base64Data: string
): Promise<{ success: boolean; tray_icon_url?: string; error?: string }> {
  return requestJson(`/policies/${encodeURIComponent(policyId)}/tray-icon`, {
    method: 'POST',
    body: JSON.stringify({ filename, base64Data }),
    returnErrorPayload: true
  });
}

export async function deployDeviceCompanion(deviceId: string): Promise<{
  success: boolean;
  dispatched?: boolean;
  live?: boolean;
  output?: string;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/deploy-companion`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function syncDeviceHardwareFromMesh(deviceId: string): Promise<{
  success: boolean;
  updated?: boolean;
  fields?: Record<string, unknown>;
  device?: Device;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/sync-hardware`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function fetchDeviceTelemetryHistory(
  deviceId: string,
  range: '1h' | '6h' | '24h' | '7d' | '30d' = '24h'
): Promise<TelemetryHistoryResponse> {
  return requestJson<TelemetryHistoryResponse>(
    `/devices/${encodeURIComponent(deviceId)}/telemetry-history?range=${encodeURIComponent(range)}`
  );
}

export async function sampleDeviceTelemetryNow(
  deviceId: string,
  includeDetailedHardware = false
): Promise<{
  success: boolean;
  sampled: boolean;
  reason?: string | null;
  device?: Device;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/telemetry-sample`, {
    method: 'POST',
    body: JSON.stringify({ includeDetailedHardware, forceHistoryInsert: true }),
    returnErrorPayload: true
  });
}

export async function fetchDeviceHardwareDetails(deviceId: string): Promise<DeviceHardwareDetails> {
  return requestJson<DeviceHardwareDetails>(`/devices/${encodeURIComponent(deviceId)}/hardware`);
}

export async function updateDeviceRole(
  deviceId: string,
  payload: { device_role?: string; auto_detect?: boolean }
): Promise<{
  success: boolean;
  device_role: string;
  device_role_manual: number;
  device?: Device;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/role`, {
    method: 'PATCH',
    body: JSON.stringify(payload)
  });
}

export async function fetchFeatureModules(): Promise<{
  enabled: Record<string, boolean>;
}> {
  return requestJson('/modules');
}

export async function updateFeatureModules(
  enabled: Record<string, boolean>
): Promise<{ success: boolean; enabled?: Record<string, boolean>; error?: string; missingPrerequisites?: string[] }> {
  return requestJson('/modules', {
    method: 'PUT',
    body: JSON.stringify({ enabled }),
    returnErrorPayload: true
  });
}

export async function fetchAmtStatus(): Promise<{
  mps: {
    moduleEnabled: boolean;
    running: boolean;
    port: number;
    fqdn: string;
    connectedCount?: number;
    connectedClients?: number;
    lastError?: string | null;
  };
  prerequisites: {
    amt_mps_fqdn: string;
    amt_mps_port: number;
    hasCert: boolean;
    hasKey: boolean;
    amt_randomize_mebx_passwords: boolean;
  };
}> {
  return requestJson('/amt/status');
}

export async function generateAmtMpsCert(commonName?: string): Promise<{
  success: boolean;
  commonName?: string;
  certPem?: string;
  error?: string;
}> {
  return requestJson('/amt/generate-cert', {
    method: 'POST',
    body: JSON.stringify({ commonName }),
    returnErrorPayload: true
  });
}

export async function provisionDeviceAmtMebx(deviceId: string): Promise<{
  success: boolean;
  hasMebxPassword?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/amt/provision-mebx`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function revealDeviceAmtMebx(deviceId: string): Promise<{
  success?: boolean;
  mebxPassword?: string;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/amt/reveal-mebx`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function dispatchDeviceAmtPower(
  deviceId: string,
  action: 'power_on' | 'hard_off' | 'graceful_off' | 'hard_reset' | 'power_cycle' | 'boot_bios' | 'boot_sol'
): Promise<{ success: boolean; transport?: string; status?: number; detail?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/amt/power`, {
    method: 'POST',
    body: JSON.stringify({ action }),
    returnErrorPayload: true
  });
}

export async function executeDeepGlobalSearch(
  query: string,
  tenantId?: string,
  limit = 50
): Promise<GlobalSearchResponse> {
  const qs = new URLSearchParams({ q: query, limit: String(limit) });
  if (tenantId && tenantId !== 'all') qs.set('tenantId', tenantId);
  return requestJson<GlobalSearchResponse>(`/search?${qs.toString()}`);
}

export async function runLiveTestSign(): Promise<{
  success: boolean;
  durationMs: number;
  signedBytes?: number;
  error?: string;
  detail: string;
}> {
  return requestJson('/signing/test-sign', {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function verifyAuditLogChain(): Promise<import('../types/index.js').AuditVerifyResult & { success: boolean }> {
  return requestJson('/audit-logs/verify');
}

export async function fetchScriptVersions(scriptId: string): Promise<{
  success: boolean;
  scriptId: string;
  versions: import('../types/index.js').ScriptVersionItem[];
}> {
  return requestJson(`/scripts/${encodeURIComponent(scriptId)}/versions`);
}

export async function rollbackScriptVersion(
  scriptId: string,
  versionId: string
): Promise<{
  success: boolean;
  script?: ScriptItem;
  newVersion?: number;
  restoredFromVersion?: number;
  error?: string;
}> {
  return requestJson(`/scripts/${encodeURIComponent(scriptId)}/rollback/${encodeURIComponent(versionId)}`, {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function sendHealthDigestNow(): Promise<{
  success: boolean;
  sent?: boolean;
  recipients?: number;
  error?: string;
}> {
  return requestJson('/smtp/digest-now', {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

// Milestone 3: Native Transport, OTA Self-Update, 2 MiB Chunked Transfers & Expanded Tools
export async function triggerAgentOtaUpdate(deviceId: string): Promise<{
  success: boolean;
  taskId?: string;
  liveDispatched?: boolean;
  version?: string;
  signed?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/ota-update`, {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function fetchProcessTree(deviceId: string): Promise<import('../types/index.js').ProcessTreeItem[]> {
  return requestBackgroundToolJson(`/devices/${encodeURIComponent(deviceId)}/processes-tree`, 'Failed to load process tree.');
}

export async function killProcessTree(deviceId: string, pid: number): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/processes/${pid}/kill-tree`, {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function setServiceStartupType(
  deviceId: string,
  serviceName: string,
  startupType: string
): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/services/${encodeURIComponent(serviceName)}/startup-type`, {
    method: 'POST',
    body: JSON.stringify({ startupType }),
    returnErrorPayload: true
  });
}

export async function searchDeviceRegistry(
  deviceId: string,
  rootPath: string,
  query: string
): Promise<{ matches: Array<{ path: string; name: string; type: string; value: string }> }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/registry/search`, {
    method: 'POST',
    body: JSON.stringify({ rootPath, query, maxResults: 80 }),
    returnErrorPayload: true
  });
}

export async function setRegistryValueFull(
  deviceId: string,
  payload: { path: string; name: string; type: string; value: string }
): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/registry/value-full`, {
    method: 'POST',
    body: JSON.stringify(payload),
    returnErrorPayload: true
  });
}

export async function deleteRegistryKey(deviceId: string, keyPath: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/registry/key?path=${encodeURIComponent(keyPath)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function createDeviceScheduledTask(deviceId: string, body: Record<string, any>): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/tasks/create`, {
    method: 'POST',
    body: JSON.stringify(body),
    returnErrorPayload: true
  });
}

export async function deleteDeviceScheduledTask(deviceId: string, taskName: string): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/tasks/${encodeURIComponent(taskName)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchDeviceStartupItems(deviceId: string): Promise<import('../types/index.js').StartupItem[]> {
  return requestBackgroundToolJson(`/devices/${encodeURIComponent(deviceId)}/startup-items`, 'Failed to load startup programs.');
}

export async function addDeviceStartupItem(
  deviceId: string,
  body: { name: string; command: string; location?: string }
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/startup-items`, {
    method: 'POST',
    body: JSON.stringify(body),
    returnErrorPayload: true
  });
}

export async function removeDeviceStartupItem(
  deviceId: string,
  body: { name: string; registryPath?: string }
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/startup-items`, {
    method: 'DELETE',
    body: JSON.stringify(body),
    returnErrorPayload: true
  });
}

export async function fetchFilePermissions(deviceId: string, filePath: string): Promise<any> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/files/permissions?path=${encodeURIComponent(filePath)}`);
}

export async function updateFilePermissions(deviceId: string, body: Record<string, any>): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/files/permissions`, {
    method: 'POST',
    body: JSON.stringify(body),
    returnErrorPayload: true
  });
}

export function getChunkedFileDownloadUrl(deviceId: string, filePath: string): string {
  return `/api/devices/${encodeURIComponent(deviceId)}/files/chunked-download?path=${encodeURIComponent(filePath)}`;
}

export async function uploadFileChunked(
  deviceId: string,
  directory: string,
  file: File,
  onProgress?: (pct: number) => void
): Promise<{ success: boolean; remotePath?: string; error?: string }> {
  const CHUNK_SIZE = 2 * 1024 * 1024;
  const buf = await file.arrayBuffer();
  let expectedSha256: string | undefined;
  if (window.crypto?.subtle) {
    try {
      const digest = await window.crypto.subtle.digest('SHA-256', buf);
      expectedSha256 = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    } catch {}
  }
  const totalChunks = Math.max(1, Math.ceil(buf.byteLength / CHUNK_SIZE));
  const initRes: any = await requestJson(`/devices/${encodeURIComponent(deviceId)}/files/chunked-upload/init`, {
    method: 'POST',
    body: JSON.stringify({
      directory,
      fileName: file.name,
      totalSize: buf.byteLength,
      totalChunks,
      expectedSha256
    }),
    returnErrorPayload: true
  });
  if (!initRes?.success || !initRes?.uploadId) {
    return { success: false, error: initRes?.error || 'Failed to initialize chunked upload' };
  }
  const uploadId = initRes.uploadId;
  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE;
    const slice = buf.slice(start, Math.min(buf.byteLength, start + CHUNK_SIZE));
    const resp = await fetch(
      `/api/devices/${encodeURIComponent(deviceId)}/files/chunked-upload/chunk?uploadId=${encodeURIComponent(uploadId)}&index=${i}`,
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Vitrine-CSRF': '1'
        },
        body: slice
      }
    );
    if (!resp.ok) {
      const errObj = await resp.json().catch(() => ({}));
      return { success: false, error: errObj?.error || `Chunk ${i + 1}/${totalChunks} upload failed` };
    }
    onProgress?.(Math.round(((i + 1) / totalChunks) * 90));
  }
  const finRes: any = await requestJson(`/devices/${encodeURIComponent(deviceId)}/files/chunked-upload/finalize`, {
    method: 'POST',
    body: JSON.stringify({ uploadId }),
    returnErrorPayload: true
  });
  onProgress?.(100);
  return finRes;
}

export async function fetchRelays(): Promise<import('../types/index.js').RelayConfigurationResponse> {
  return requestJson('/relays');
}

export async function updateTenantRelays(
  tenantId: string,
  data: { primaryRelayDeviceId?: string | null; fallbackRelayDeviceId?: string | null }
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/relays/tenant/${encodeURIComponent(tenantId)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function updateSiteRelays(
  siteId: string,
  data: { primaryRelayDeviceId?: string | null; fallbackRelayDeviceId?: string | null }
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/relays/site/${encodeURIComponent(siteId)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchDeviceRelayAssignments(
  deviceId: string
): Promise<import('../types/index.js').DeviceRelayAssignments> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/relay-assignments`);
}

export async function walkL2Topology(data: {
  tenantId?: string;
  siteId?: string | null;
  relayDeviceId?: string | null;
  switchIp?: string;
  switchName?: string;
  snmpCommunity?: string;
  snmpVersion?: '1' | '2c' | '3';
}): Promise<{
  success: boolean;
  mode: string;
  relayHostname?: string | null;
  failoverUsed?: boolean;
  discoveredPorts: number;
  discoveredLinks: number;
  links: import('../types/index.js').TopologyLink[];
  message?: string;
  error?: string;
}> {
  return requestJson('/discovery/lldp-walk', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function inspectNetworkApplianceRedfish(
  id: string
): Promise<{ success: boolean; snapshot?: Record<string, any>; error?: string }> {
  return requestJson(`/network-appliances/${encodeURIComponent(id)}/redfish/inspect`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function sendDeviceBannerNotice(
  deviceId: string,
  data: {
    bannerType?: 'notice' | 'reboot_prompt';
    title?: string;
    message?: string;
    accentColor?: string;
    headerLabel?: string;
    themeMode?: string;
    openUrlLabel?: string;
    openUrlTarget?: string;
    allowAcknowledge?: boolean;
    allowDismiss?: boolean;
    allowSnooze?: boolean;
    snoozeIntervalsMin?: number[];
    allowRebootNow?: boolean;
    countdownSec?: number;
  }
): Promise<{ success: boolean; noticeId?: string; dispatchedLive?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/send-notice`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchDeviceBannerAcks(deviceId: string): Promise<
  Array<{
    id: string;
    device_id: string;
    notice_id: string;
    banner_type: string;
    action: string;
    snooze_minutes: number;
    acknowledged_by: string;
    created_at: string;
  }>
> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/banner-acks`);
}

export async function dispatchNetworkApplianceRedfishAction(
  id: string,
  data: {
    action: 'power' | 'boot' | 'insert_iso' | 'eject_iso';
    powerOp?: string;
    bootTarget?: string;
    imageUrl?: string;
    systemPath?: string;
  }
): Promise<{ success: boolean; transport?: string; detail?: string; error?: string }> {
  return requestJson(`/network-appliances/${encodeURIComponent(id)}/redfish/action`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function runDeviceDeepTelemetryScan(deviceId: string): Promise<{
  success: boolean;
  osProductKeyCaptured?: boolean;
  smartCount: number;
  driverCount: number;
  avCount: number;
  rebootReasons: string[];
  packagesUpdated: number;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/telemetry/deep-scan`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function fetchDeviceExtendedTelemetry(deviceId: string): Promise<{
  hasOsProductKey: boolean;
  smartDetails: Array<Record<string, any>>;
  avProducts: Array<Record<string, any>>;
  oemDrivers: Array<Record<string, any>>;
  pendingRebootReasons: string[];
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/telemetry/extended`);
}

export async function revealDeviceOsKey(deviceId: string): Promise<{
  success?: boolean;
  osProductKey?: string;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/reveal-os-key`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function uninstallDeviceSoftware(
  deviceId: string,
  softId: string
): Promise<{ success: boolean; dispatchedLive?: boolean; exitCode?: number; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/software/${encodeURIComponent(softId)}/uninstall`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function enforceDeviceDefenderPolicy(
  deviceId: string,
  overrides?: Record<string, any>
): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/defender/apply`, {
    method: 'POST',
    body: JSON.stringify(overrides || {}),
    returnErrorPayload: true
  });
}

export async function fetchShadowItDetections(tenantId?: string): Promise<any[]> {
  const qs = tenantId && tenantId !== 'all' ? `?tenant_id=${encodeURIComponent(tenantId)}` : '';
  return requestJson(`/shadow-it${qs}`);
}

export async function scanShadowIt(tenantId?: string): Promise<{ scannedDevices: number; flaggedCount: number; detections: any[] }> {
  return requestJson('/shadow-it/scan', {
    method: 'POST',
    body: JSON.stringify({ tenant_id: tenantId || null }),
    returnErrorPayload: true
  });
}

export async function updateShadowItStatus(
  id: string,
  status: 'detected' | 'acknowledged' | 'approved' | 'remediated'
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/shadow-it/${encodeURIComponent(id)}/status`, {
    method: 'PUT',
    body: JSON.stringify({ status }),
    returnErrorPayload: true
  });
}

export async function remediateShadowItItem(
  id: string
): Promise<{ success: boolean; output?: string; queued?: boolean; error?: string }> {
  return requestJson(`/shadow-it/${encodeURIComponent(id)}/remediate`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export function getQbrPdfDownloadUrl(tenantId?: string): string {
  const qs = tenantId && tenantId !== 'all' ? `?tenant_id=${encodeURIComponent(tenantId)}` : '';
  return `/api/reports/qbr.pdf${qs}`;
}

export async function fetchQbrSchedules(): Promise<any[]> {
  return requestJson('/reports/qbr/schedules');
}

export async function createQbrSchedule(data: {
  tenant_id?: string;
  recipients_csv: string;
  frequency: 'weekly' | 'monthly' | 'quarterly';
}): Promise<{ success: boolean; schedule?: any; error?: string }> {
  return requestJson('/reports/qbr/schedules', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteQbrSchedule(id: string): Promise<{ success: boolean }> {
  return requestJson(`/reports/qbr/schedules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function sendQbrEmailNow(data: {
  tenant_id?: string;
  recipients?: string;
}): Promise<{ success?: boolean; sentCount?: number; error?: string }> {
  return requestJson('/reports/qbr/send-now', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchBackupStorageTargets(tenantId?: string): Promise<any[]> {
  const qs = tenantId && tenantId !== 'all' ? `?tenant_id=${encodeURIComponent(tenantId)}` : '';
  return requestJson(`/backup-storage-targets${qs}`);
}

export async function createBackupStorageTarget(data: {
  tenant_id?: string | null;
  name: string;
  target_type: 'local' | 'smb' | 'nfs' | 's3' | 'rest';
  endpoint_or_path: string;
  bucket_or_share?: string;
  username?: string;
  secret?: string;
  restic_password: string;
  retention_daily?: number;
  retention_weekly?: number;
}): Promise<{ success: boolean; target?: any; error?: string }> {
  return requestJson('/backup-storage-targets', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteBackupStorageTarget(id: string): Promise<{ success: boolean }> {
  return requestJson(`/backup-storage-targets/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function runDeviceResticBackup(
  deviceId: string,
  data?: { targetId?: string; includePaths?: string[]; excludePaths?: string[] }
): Promise<{ success: boolean; jobId?: string; status?: string; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/backup/restic-run`, {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
}

export async function fetchDeviceResticSnapshots(
  deviceId: string,
  targetId?: string
): Promise<{ targetName?: string; snapshots: any[]; rawOutput?: string; error?: string }> {
  const qs = targetId ? `?targetId=${encodeURIComponent(targetId)}` : '';
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/backup/snapshots${qs}`);
}

export async function restoreDeviceResticSnapshot(
  deviceId: string,
  data: { targetId?: string; snapshotId: string; restorePath: string; includePaths?: string[] }
): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/backup/restore`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function stopNativeRemoteSession(sessionId: string): Promise<{ success: boolean; saved?: boolean; recordingId?: string }> {
  return requestJson(`/remote-sessions/${encodeURIComponent(sessionId)}/stop`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function fetchMigrationProviders(): Promise<any[]> {
  return requestJson('/migrations/providers');
}

export async function scanMigrationProvider(providerId: string, tenantId?: string): Promise<any[]> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/scan`, {
    method: 'POST',
    body: JSON.stringify({ tenantId: tenantId && tenantId !== 'all' ? tenantId : undefined })
  });
}

export async function deployMigrationNativeAgents(providerId: string, deviceIds: string[], vitrineServerUrl?: string): Promise<any[]> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/deploy`, {
    method: 'POST',
    body: JSON.stringify({ deviceIds, vitrineServerUrl })
  });
}

export async function verifyMigrationHealth(providerId: string, deviceIds: string[]): Promise<any[]> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/verify`, {
    method: 'POST',
    body: JSON.stringify({ deviceIds })
  });
}

export interface OemDriverUpdateItem {
  id: string;
  name: string;
  version: string;
  currentVersion?: string;
  category: string;
  urgency: string;
  releaseDate: string;
  rebootRequired: boolean;
  vendor: string;
}

export interface OemDriverUpdatesResponse {
  success?: boolean;
  platform: 'dell' | 'lenovo' | 'hp' | 'lvfs' | 'generic';
  toolStatus: {
    platform: string;
    toolName: string;
    installed: boolean;
    version?: string;
    lastScannedAt?: string;
    message?: string;
  };
  updates: OemDriverUpdateItem[];
  rawOutput?: string;
}

export async function fetchDeviceOemDriverUpdates(deviceId: string): Promise<OemDriverUpdatesResponse> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/oem-drivers/updates`);
}

export async function scanDeviceOemDriverUpdates(
  deviceId: string,
  options?: { autoInstallTool?: boolean }
): Promise<OemDriverUpdatesResponse> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/oem-drivers/scan`, {
    method: 'POST',
    body: JSON.stringify(options || {}),
    returnErrorPayload: true
  });
}

export async function applyDeviceOemDriverUpdates(
  deviceId: string,
  options?: { updateIds?: string[]; includeBios?: boolean; autoReboot?: boolean; autoInstallTool?: boolean }
): Promise<{ success: boolean; platform: string; appliedIds: string[]; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/oem-drivers/apply`, {
    method: 'POST',
    body: JSON.stringify(options || {}),
    returnErrorPayload: true
  });
}

export async function fetchDeviceResticSnapshotFiles(
  deviceId: string,
  snapshotId: string,
  targetId?: string,
  pathPrefix?: string
): Promise<{ success?: boolean; files: Array<{ path: string; name: string; type: string; size?: number; mtime?: string }>; error?: string }> {
  const qs = new URLSearchParams();
  if (targetId) qs.set('targetId', targetId);
  if (pathPrefix) qs.set('pathPrefix', pathPrefix);
  const tail = qs.toString() ? `?${qs.toString()}` : '';
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/backup/snapshots/${encodeURIComponent(snapshotId)}/files${tail}`);
}

export async function triggerThirdPartyAutoPatch(
  deviceId?: string
): Promise<{ success: boolean; processed: number; blacklistedExcluded: number; results: Array<{ deviceId: string; hostname: string; ok: boolean; output: string }>; error?: string }> {
  return requestJson('/patches/third-party-auto', {
    method: 'POST',
    body: JSON.stringify(deviceId ? { deviceId } : {}),
    returnErrorPayload: true
  });
}

export async function uninstallLegacyMigrationAgents(providerId: string, deviceIds: string[]): Promise<any[]> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/uninstall`, {
    method: 'POST',
    body: JSON.stringify({ deviceIds })
  });
}
