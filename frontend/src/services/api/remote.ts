import type {
  Device,
  ScriptItem,
  SessionRecording,
  GuestAccessGrant,
  RemoteSessionDescriptor,
  MeshServer,
  MeshDiscoveryResult,
  LocalMeshCentralDetection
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
    meshRelayUrl?: string | null;
    meshBridgeConnected?: boolean;
    shareLinkSource?: string;
    meshRelayError?: string | null;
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
    meshRelayUrl: res.meshRelayUrl || null,
    meshBridgeConnected: Boolean(res.meshBridgeConnected),
    shareLinkSource: res.shareLinkSource,
    meshRelayError: res.meshRelayError || res.error || null,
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
  deviceId: string
): Promise<{ success: boolean; bypassed?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/remote-session/consent-bypass`, {
    method: 'POST',
    body: JSON.stringify({}),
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
  interface DiscoveredMeshGroupRaw {
    meshid: string;
    name: string;
    deviceCount?: number;
  }
  interface DiscoveredMeshAgentRaw {
    meshId: string;
    online?: boolean;
    nodeId: string;
    hostname: string;
    osDesc?: string;
    osType: string;
    ipAddress?: string;
    meshName?: string;
  }
  const res = await requestJson<{
    groups?: DiscoveredMeshGroupRaw[];
    agents?: DiscoveredMeshAgentRaw[];
    authenticated?: boolean;
    reachable?: boolean;
    serverUrl?: string;
    source?: string;
    error?: string;
  }>('/mesh-servers/test-discover', {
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
    discoveredGroups: groups.map((g) => ({
      meshGroupId: g.meshid,
      name: g.name,
      siteGuess: 'Primary Site',
      agentCount: g.deviceCount || 0,
      onlineCount: agents.filter((a) => a.meshId === g.meshid && a.online).length,
      matchedTenantId: null,
      recommendedAction: 'import_as_new_client'
    })),
    discoveredAgents: agents.map((a) => ({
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
  const res = await requestJson<{
    success?: boolean;
    importedClients?: number;
    importedAgents?: number;
    companionsDispatchedOnline?: number;
    companionsQueuedPending?: number;
    companionDeployTiming?: 'after_oobe' | 'immediate' | 'disabled';
    meshBridgeConnected?: boolean;
    error?: string;
  }>('/mesh-servers/import', {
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

export async function fetchRelays(): Promise<import('../../types/index.js').RelayConfigurationResponse> {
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
    body: JSON.stringify({ deviceIds, vitrineServerUrl })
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
