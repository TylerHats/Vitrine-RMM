import type {
  Device,
  ScriptItem,
  SessionRecording,
  GuestAccessGrant,
  RemoteSessionDescriptor,
  MeshMigrationQueueItem
} from '../../types/index.js';
import { API_BASE, setStoredGuestToken, requestJson } from './client.js';

export async function fetchRecordings(deviceId?: string): Promise<SessionRecording[]> {
  const q = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : '';
  return requestJson<SessionRecording[]>(`/recordings${q}`);
}

export async function saveRecording(
  recording: Partial<SessionRecording>
): Promise<{ success: boolean; id: string }> {
  const res = await requestJson<{ success?: boolean; recording?: { id?: string } }>('/recordings', {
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
  const res = await requestJson<{
    success?: boolean;
    sessionId?: string;
    deviceId?: string;
    hostname?: string;
    osType?: 'windows' | 'linux' | 'macos';
    displayDriver?: string;
    ghostArchitecture?: string;
    transport?: RemoteSessionDescriptor['transport'];
    nativeWssConnected?: boolean;
    mediaWsPath?: string | null;
    shareLinkSource?: string;
    error?: string | null;
    serverUrl?: string | null;
    recordingEnabled?: boolean;
    visualIndicator?: boolean;
    stealthForTechs?: boolean;
    consentRequired?: boolean;
    timeoutSec?: number;
    timeoutAction?: string;
  }>(`/devices/${encodeURIComponent(deviceId)}/remote-session`, {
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
    transport: res.transport,
    nativeWssConnected: Boolean(res.nativeWssConnected),
    mediaWsPath: res.mediaWsPath || null,
    shareLinkSource: res.shareLinkSource,
    error: res.error || null,
    serverUrl: res.serverUrl || null,
    recordingEnabled: Boolean(res.recordingEnabled),
    visualIndicator: Boolean(res.visualIndicator),
    stealthForTechs: Boolean(res.stealthForTechs),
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
  deviceId: string,
  requestId?: string | null
): Promise<{ success: boolean; bypassed?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/remote-session/consent-bypass`, {
    method: 'POST',
    body: JSON.stringify(requestId ? { requestId } : {}),
    returnErrorPayload: true
  });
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
  const res = await requestJson<{
    success?: boolean;
    grant?: { id?: string };
    id?: string;
    credentials?: { username?: string; password?: string; expiresAt?: string; portalUrl?: string };
    tempUsername?: string;
    tempPassword?: string;
    expiresAt?: string;
    portalUrl?: string;
    error?: string;
  }>('/guest-grants', {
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
  const res = await requestJson<{ success: boolean; guestToken?: string; expiresAt?: string; error?: string }>(
    `/guest-portal/${encodeURIComponent(id)}/auth`,
    {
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
  const res = await requestJson<{
    code?: string;
    error?: string;
    grant?: {
      id: string;
      vendor_name: string;
      expires_at: string;
      can_remote_screen?: number | boolean;
      can_ghost_session?: number | boolean;
      can_view_telemetry?: number | boolean;
      can_view_hardware?: number | boolean;
      can_view_custom_fields?: number | boolean;
      can_run_scripts?: number | boolean;
    };
    devices?: Device[];
  }>(`/guest-portal/${encodeURIComponent(id)}`, {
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
  mode: 'interactive' | 'view_only' | 'ghost',
  consentRequestId?: string
): Promise<{
  success: boolean;
  sessionId?: string;
  hostname?: string;
  osType?: string;
  transport?: RemoteSessionDescriptor['transport'];
  nativeWssConnected?: boolean;
  mediaWsPath?: string | null;
  meshRelayUrl?: string | null;
  shareLinkSource?: string;
  consentRequired?: boolean;
  timeoutSec?: number;
  timeoutAction?: 'allow' | 'deny' | string;
  error?: string;
}> {
  return requestJson(`/guest-portal/${encodeURIComponent(grantId)}/remote-session`, {
    method: 'POST',
    body: JSON.stringify({
      deviceId,
      mode,
      ...(consentRequestId ? { consentRequestId } : {})
    }),
    guestGrantId: grantId,
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export async function requestGuestRemoteConsent(
  grantId: string,
  deviceId: string,
  mode: 'interactive' | 'screen' | 'ghost' | 'view_only' = 'interactive',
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
  const mappedMode = mode === 'ghost' ? 'ghost' : 'screen';
  return requestJson(`/guest-portal/${encodeURIComponent(grantId)}/remote-consent/request`, {
    method: 'POST',
    body: JSON.stringify({ deviceId, mode: mappedMode, reason }),
    guestGrantId: grantId,
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export async function pollGuestRemoteConsent(
  grantId: string,
  requestId: string
): Promise<{
  success: boolean;
  requestId: string;
  status: 'pending' | 'approved' | 'denied' | 'timed_out' | 'auto_skipped';
  decisionReason?: string | null;
  respondedBy?: string | null;
  remainingSeconds?: number;
  remainingSec?: number;
  timeoutAction?: 'allow' | 'deny';
  error?: string;
}> {
  return requestJson(
    `/guest-portal/${encodeURIComponent(grantId)}/remote-consent/${encodeURIComponent(requestId)}`,
    {
      guestGrantId: grantId,
      returnErrorPayload: true,
      suppressAuthEvent: true
    }
  );
}

export interface MeshMigrationConfig {
  url: string;
  hasToken: boolean;
  allowSelfSigned: boolean;
  connected: boolean;
  lastError: string | null;
}

export interface MeshMigrationDiscoveredGroup {
  meshid: string;
  name: string;
  desc?: string;
  deviceCount?: number;
}

export interface MeshMigrationDiscoveredAgent {
  nodeId: string;
  hostname: string;
  meshId: string;
  meshName: string;
  osDesc: string;
  osType: 'windows' | 'linux' | 'macos';
  ipAddress: string;
  online: boolean;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
}

export interface MeshMigrationDiscoveryReport {
  reachable: boolean;
  authenticated: boolean;
  source: string;
  serverUrl: string;
  latencyMs: number;
  error?: string;
  groups: MeshMigrationDiscoveredGroup[];
  agents: MeshMigrationDiscoveredAgent[];
}

export async function fetchMeshMigrationConfig(): Promise<MeshMigrationConfig> {
  return requestJson<MeshMigrationConfig>('/migrations/meshcentral/config');
}

export async function generateMeshMigrationToken(payload: {
  url: string;
  username: string;
  password: string;
  totp?: string;
  tokenName?: string;
  allowSelfSigned?: boolean;
}): Promise<{ success?: boolean; tokenUser?: string; tokenPass?: string; combined?: string; error?: string }> {
  return requestJson('/migrations/meshcentral/generate-token', {
    method: 'POST',
    body: JSON.stringify(payload),
    returnErrorPayload: true
  });
}

export async function testDiscoverMeshMigration(payload: {
  url?: string;
  apiToken?: string;
  allowSelfSigned?: boolean;
}): Promise<MeshMigrationDiscoveryReport> {
  return requestJson<MeshMigrationDiscoveryReport>('/migrations/meshcentral/test-discover', {
    method: 'POST',
    body: JSON.stringify(payload),
    returnErrorPayload: true
  });
}

export interface MeshMigrationGroupMapping {
  mode: 'create' | 'existing' | 'unassigned' | 'skip';
  tenantId?: string;
  newTenantName?: string;
  contactEmail?: string;
}

export async function importMeshMigrationNodes(payload: {
  url?: string;
  apiToken?: string;
  allowSelfSigned?: boolean;
  selectedNodeIds?: string[];
  tenantId?: string;
  groupMappings?: Record<string, MeshMigrationGroupMapping>;
}): Promise<{
  success?: boolean;
  importedCount?: number;
  createdTenants?: number;
  skippedCount?: number;
  totalDiscovered?: number;
  error?: string;
}> {
  return requestJson('/migrations/meshcentral/import', {
    method: 'POST',
    body: JSON.stringify(payload),
    returnErrorPayload: true
  });
}

export async function disconnectMeshMigration(clearCredentials = false): Promise<{ success: boolean; connected: boolean }> {
  return requestJson('/migrations/meshcentral/disconnect', {
    method: 'POST',
    body: JSON.stringify({ clearCredentials }),
    returnErrorPayload: true
  });
}

export type QuickSupportBarPosition =
  | 'top' | 'bottom' | 'left' | 'right' | 'top-left' | 'top-right' | 'bottom-left' | 'bottom-right';

/** Moves the QuickSupport bar on the client's screen (Windows QuickSupport sessions). */
export async function moveQuickSupportBar(
  deviceId: string,
  position: QuickSupportBarPosition
): Promise<{ success: boolean; dispatched?: boolean; error?: string }> {
  return requestJson<{ success: boolean; dispatched?: boolean; error?: string }>(
    `/devices/${encodeURIComponent(deviceId)}/quicksupport-bar`,
    { method: 'POST', body: JSON.stringify({ position }), returnErrorPayload: true }
  );
}

export async function elevateRemoteAgent(
  deviceId: string,
  data: {
    credentialSource: 'laps' | 'custom_admin' | 'end_user_uac';
    adminUsername?: string;
    adminPassword?: string;
    elevationAction: 'elevate_session' | 'elevate_temp_session' | 'promote_permanent_service';
  }
): Promise<{
  success: boolean;
  elevated?: boolean;
  deviceId?: string;
  hostname?: string;
  credentialSource?: string;
  usedAccount?: string;
  privilege_level?: string;
  newPrivilegeLevel?: string;
  elevationAction?: string;
  elevatedUsing?: string;
  promotedToPermanentService?: boolean;
  dispatchedLive?: boolean;
  output?: string;
  mfaRequired?: boolean;
  error?: string;
  message: string;
}> {
  const res = await requestJson<{
    success: boolean;
    elevated?: boolean;
    deviceId?: string;
    hostname?: string;
    credentialSource?: string;
    usedAccount?: string;
    privilege_level?: string;
    newPrivilegeLevel?: string;
    elevationAction?: string;
    elevatedUsing?: string;
    promotedToPermanentService?: boolean;
    dispatchedLive?: boolean;
    output?: string;
    mfaRequired?: boolean;
    error?: string;
    message: string;
  }>(`/devices/${encodeURIComponent(deviceId)}/elevate-agent`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
  const resolvedLevel = res.newPrivilegeLevel || res.privilege_level || (res.elevated ? 'elevated_admin' : undefined);
  return {
    ...res,
    elevated: Boolean(res.elevated),
    privilege_level: resolvedLevel,
    newPrivilegeLevel: resolvedLevel,
    elevationAction: res.elevationAction || data.elevationAction,
    elevatedUsing: res.elevatedUsing || res.credentialSource,
    promotedToPermanentService: Boolean(res.promotedToPermanentService)
  };
}

export async function fetchRelays(
  tenantId?: string
): Promise<import('../../types/index.js').RelayConfigurationResponse> {
  const qs =
    tenantId && tenantId !== 'all' ? `?tenantId=${encodeURIComponent(tenantId)}` : '';
  return requestJson(`/relays${qs}`);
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
): Promise<import('../../types/index.js').DeviceRelayAssignments> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/relay-assignments`);
}

export async function stopNativeRemoteSession(sessionId: string): Promise<{ success: boolean; saved?: boolean; recordingId?: string }> {
  return requestJson(`/remote-sessions/${encodeURIComponent(sessionId)}/stop`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function controlRemoteRecording(
  sessionId: string,
  action: 'start' | 'pause' | 'resume' | 'stop'
): Promise<{
  success: boolean;
  sessionId?: string;
  action?: 'start' | 'pause' | 'resume' | 'stop';
  recordingEnabled?: boolean;
  recordingPaused?: boolean;
  recordingId?: string | null;
  saved?: boolean;
  error?: string;
}> {
  return requestJson(`/remote-sessions/${encodeURIComponent(sessionId)}/recording`, {
    method: 'POST',
    body: JSON.stringify({ action }),
    returnErrorPayload: true
  });
}

export async function fetchMigrationProviders(): Promise<Array<{ id: string; name?: string; [key: string]: unknown }>> {
  return requestJson('/migrations/providers');
}

export async function scanMigrationProvider(providerId: string, tenantId?: string): Promise<Array<Record<string, unknown>>> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/scan`, {
    method: 'POST',
    body: JSON.stringify({ tenantId: tenantId && tenantId !== 'all' ? tenantId : undefined })
  });
}

export async function deployMigrationNativeAgents(providerId: string, deviceIds: string[], vitrineServerUrl?: string): Promise<Array<Record<string, unknown>>> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/deploy`, {
    method: 'POST',
    body: JSON.stringify({ deviceIds, vitrineServerUrl }),
    timeoutMs: 120000
  });
}

export async function verifyMigrationHealth(providerId: string, deviceIds: string[]): Promise<Array<Record<string, unknown>>> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/verify`, {
    method: 'POST',
    body: JSON.stringify({ deviceIds })
  });
}

export async function uninstallLegacyMigrationAgents(providerId: string, deviceIds: string[]): Promise<Array<Record<string, unknown>>> {
  return requestJson(`/migrations/${encodeURIComponent(providerId)}/uninstall`, {
    method: 'POST',
    body: JSON.stringify({ deviceIds })
  });
}

export async function fetchMeshMigrationQueue(): Promise<MeshMigrationQueueItem[]> {
  return requestJson<MeshMigrationQueueItem[]>('/migrations/meshcentral/queue');
}

export async function cancelMeshMigrationQueueItem(
  deviceId: string
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/migrations/meshcentral/queue/${encodeURIComponent(deviceId)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function deleteImportedMeshMigrationDevice(
  deviceId: string
): Promise<{ success: boolean; removed?: boolean; deviceId?: string; hostname?: string; error?: string }> {
  return requestJson(`/migrations/meshcentral/imported/${encodeURIComponent(deviceId)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function refreshMeshMigrationStatus(payload?: {
  url?: string;
  apiToken?: string;
  allowSelfSigned?: boolean;
}): Promise<{
  success: boolean;
  totalDiscovered?: number;
  onlineCount?: number;
  offlineCount?: number;
  updatedCount?: number;
  staleCount?: number;
  triggeredQueueCount?: number;
  error?: string;
}> {
  return requestJson('/migrations/meshcentral/refresh-status', {
    method: 'POST',
    body: JSON.stringify(payload || {}),
    returnErrorPayload: true
  });
}

export async function resyncMeshMigrationEndpoints(payload?: {
  url?: string;
  apiToken?: string;
  allowSelfSigned?: boolean;
}): Promise<{
  success: boolean;
  removedCount?: number;
  removedDeviceIds?: string[];
  removedHostnames?: string[];
  onlineCount?: number;
  offlineCount?: number;
  totalDiscovered?: number;
  error?: string;
}> {
  return requestJson('/migrations/meshcentral/resync', {
    method: 'POST',
    body: JSON.stringify(payload || {}),
    returnErrorPayload: true
  });
}
