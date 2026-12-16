import type {
  Tenant,
  Settings,
  AppNotification,
  RbacUser,
  SigningStageReport,
  QuickSupportSession,
  SystemBackupItem,
  BackupCompatibilityReport,
  UpdaterStatus,
  AgentFamily,
  AgentSlotChannel,
  AgentSlotsOverview,
  AgentUpdatePolicy,
  AgentUpdatePreflight,
  AgentFleetUpdateItem,
  BreakGlassRecoveryEntry,
  NotificationChannel,
  CustomRole,
  ScopedApiKey,
  GlobalSearchResponse,
  ApprovalRule,
  ApprovalPeerCounts,
  ApprovalRequest,
  AuditChainAnchor,
  ScriptItem
} from '../../types/index.js';
import { API_BASE, requestJson } from './client.js';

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
  quicksupport_url_path?: string;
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
  tlsPinnedPubKey?: string;
  tlsAllowSelfSigned?: boolean;
  quickSupportPublicUrl?: string;
  error?: string;
}> {
  const res = await requestJson<{
    success: boolean;
    mode?: 'permanent' | 'quicksupport';
    downloadUrl?: string;
    deployUrl?: string;
    token?: string;
    packageFormat?: 'deb' | 'rpm' | 'pkg' | 'sh' | 'exe';
    packageVariant?: 'desktop' | 'headless';
    packageArch?: 'amd64' | 'arm64';
    tlsPinnedPubKey?: string;
    tlsAllowSelfSigned?: boolean;
    signingPipeline?: {
      allSigned: boolean;
      strictVerified: boolean;
      stages: SigningStageReport[];
    };
    error?: string;
  }>('/installers/generate', {
    method: 'POST',
    body: JSON.stringify({ ...data, mode: data.mode || 'permanent' }),
    returnErrorPayload: true
  });
  if (!res.success) return { success: false, error: res.error };
  const resolvedMode: 'permanent' | 'quicksupport' = res.mode || data.mode || 'permanent';
  const downloadEndpoint = `${window.location.origin}${res.downloadUrl}`;
  const deployUrl = res.deployUrl || downloadEndpoint;
  const isWin = (data.platform || 'windows') === 'windows';
  const isQuickSupport = resolvedMode === 'quicksupport';
  const winExeName = isQuickSupport ? 'QuickSupport-VitrineAgent.exe' : 'Install-VitrineAgent.exe';
  const pin = String(res.tlsPinnedPubKey || '').trim();
  const isHttpsDeploy = /^https:\/\//i.test(deployUrl);
  const useTlsPin = Boolean(pin && isHttpsDeploy && /^[A-Za-z0-9+/=;]+$/.test(pin.replace(/^sha256\/\//i, 'sha256//')));
  const pinAllowSelfSigned = Boolean(res.tlsAllowSelfSigned);
  const insecureOpt = pinAllowSelfSigned ? '-k ' : '';
  const oneLiner = isWin
    ? useTlsPin
      ? isQuickSupport
        ? `powershell -NoProfile -Command "$p=Join-Path $env:TEMP '${winExeName}'; curl.exe -fsSL ${insecureOpt}--pinnedpubkey '${pin}' '${deployUrl}' -o $p; if ($LASTEXITCODE -ne 0) { throw 'TLS pin check or download failed' }; Start-Process -FilePath $p"`
        : `powershell -NoProfile -Command "$p=Join-Path $env:TEMP '${winExeName}'; curl.exe -fsSL ${insecureOpt}--pinnedpubkey '${pin}' '${deployUrl}' -o $p; if ($LASTEXITCODE -ne 0) { throw 'TLS pin check or download failed' }; Start-Process -FilePath $p -ArgumentList '/S' -Wait; Remove-Item $p -Force -ErrorAction SilentlyContinue"`
      : isQuickSupport
        ? `powershell -NoProfile -Command "$p=Join-Path $env:TEMP '${winExeName}'; Invoke-WebRequest -UseBasicParsing -Uri '${deployUrl}' -OutFile $p; Start-Process -FilePath $p"`
        : `powershell -NoProfile -Command "$p=Join-Path $env:TEMP '${winExeName}'; Invoke-WebRequest -UseBasicParsing -Uri '${deployUrl}' -OutFile $p; Start-Process -FilePath $p -ArgumentList '/S' -Wait; Remove-Item $p -Force -ErrorAction SilentlyContinue"`
    : useTlsPin
      ? isQuickSupport
        ? `curl -fsSL ${insecureOpt}--pinnedpubkey '${pin}' '${deployUrl}' | bash`
        : `curl -fsSL ${insecureOpt}--pinnedpubkey '${pin}' '${deployUrl}' | sudo bash`
      : isQuickSupport
        ? `(command -v curl >/dev/null 2>&1 && curl -fsSL '${deployUrl}' || wget -qO- '${deployUrl}') | bash`
        : `(command -v curl >/dev/null 2>&1 && curl -fsSL '${deployUrl}' || wget -qO- '${deployUrl}') | sudo bash`;
  const rawQsPath = String(data.quicksupport_url_path || '/remote').trim() || '/remote';
  const normalizedQsPath = rawQsPath.startsWith('/') ? rawQsPath : `/${rawQsPath}`;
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
    tlsPinnedPubKey: pin || undefined,
    tlsAllowSelfSigned: pinAllowSelfSigned,
    quickSupportPublicUrl: `${window.location.origin}${normalizedQsPath}`
  };
}

export async function fetchUsers(): Promise<RbacUser[]> {
  return requestJson<RbacUser[]>('/users');
}

export async function createUser(data: {
  username: string;
  email: string;
  password?: string;
  sendInvite?: boolean;
  role: string;
  custom_role_id?: string | null;
  tenant_id?: string | null;
}): Promise<{ success: boolean; user?: RbacUser; recoveryCodes?: string[]; mfaRequired?: boolean; approvalRequired?: boolean; message?: string; error?: string }> {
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
): Promise<{ success: boolean; user?: RbacUser; mfaRequired?: boolean; approvalRequired?: boolean; message?: string; error?: string }> {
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
  tlsPinnedPubKey?: string;
  tlsAllowSelfSigned?: boolean;
  error?: string;
}> {
  return requestJson('/quicksupport/sessions', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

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
}): Promise<{ success: boolean; backup: SystemBackupItem; state?: BackupsStateResponse; error?: string }> {
  const res = await requestJson<{ success: boolean; backup: SystemBackupItem; state?: BackupsStateResponse; error?: string }>('/backups', {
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
  const res = await requestJson<{
    success: boolean;
    backupId?: string;
    filename?: string;
    compatibility?: BackupCompatibilityReport;
    state?: BackupsStateResponse;
    error?: string;
  }>('/backups/upload', {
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
  const res = await requestJson<{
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
  }>(`/backups/${encodeURIComponent(id)}/restore`, {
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
): Promise<{ success: boolean; state?: BackupsStateResponse; error?: string }> {
  const res = await requestJson<{ success: boolean; state?: BackupsStateResponse; error?: string }>(`/backups/${encodeURIComponent(id)}`, {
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
  mfaRequired?: boolean;
  approvalRequired?: boolean;
  message?: string;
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

export async function rollbackSystemUpdate(data?: {
  backupId?: string;
  targetCommit?: string;
}): Promise<{
  success: boolean;
  mfaRequired?: boolean;
  rolledBackToCommit?: string | null;
  backupRestored?: boolean;
  backupId?: string | null;
  restartScheduled?: boolean;
  error?: string;
  status?: UpdaterStatus;
}> {
  return requestJson('/updater/rollback', {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
}

export async function resignAgentArtifacts(): Promise<{
  success: boolean;
  version?: string;
  builtWindows?: boolean;
  builtPosix?: boolean;
  resignedTemplates?: number;
  resignFailedCount?: number;
  warnings?: string[];
  availablePlatforms?: Record<string, { size: number; signed: boolean; sha256: string }>;
  error?: string;
}> {
  return requestJson('/updater/resign-agents', {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true,
    timeoutMs: 120000
  });
}

export async function fetchAgentUpdatePolicies(): Promise<{ policies: AgentUpdatePolicy[] }> {
  return requestJson('/updater/agent-policies');
}

export async function saveAgentUpdatePolicy(
  policy: Partial<AgentUpdatePolicy> & { scope_tier: 'global' | 'client' | 'site' | 'device'; mode: string }
): Promise<{ success: boolean; policy?: AgentUpdatePolicy; error?: string }> {
  return requestJson('/updater/agent-policies', {
    method: 'PUT',
    body: JSON.stringify(policy),
    returnErrorPayload: true
  });
}

export async function deleteAgentUpdatePolicy(id: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/updater/agent-policies/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchAgentFleetUpdateStatus(): Promise<{ fleet: AgentFleetUpdateItem[] }> {
  return requestJson('/updater/agent-fleet');
}

export async function fetchAgentSlotsStatus(refresh = false): Promise<AgentSlotsOverview> {
  return requestJson(`/updater/agent-slots${refresh ? '?refresh=true' : ''}`);
}

export async function fetchAgentSlotPreflight(
  scope: AgentFamily | 'server',
  opts?: { targetVersion?: string; minSupported?: string }
): Promise<AgentUpdatePreflight> {
  const qs = new URLSearchParams();
  if (opts?.targetVersion) qs.set('targetVersion', opts.targetVersion);
  if (opts?.minSupported) qs.set('minSupported', opts.minSupported);
  const query = qs.toString();
  return requestJson(`/updater/agent-slots/${encodeURIComponent(scope)}/preflight${query ? `?${query}` : ''}`);
}

export async function setAgentSlotChannel(
  family: AgentFamily,
  channel: AgentSlotChannel
): Promise<{ success: boolean; family: AgentFamily; channel: AgentSlotChannel; slotsOverview?: AgentSlotsOverview; error?: string }> {
  return requestJson(`/updater/agent-slots/${encodeURIComponent(family)}/channel`, {
    method: 'POST',
    body: JSON.stringify({ channel }),
    returnErrorPayload: true
  });
}

export async function updateAgentSlot(
  family: AgentFamily,
  opts?: { source?: 'github' | 'local'; channel?: AgentSlotChannel; pushAfterUpdate?: boolean }
): Promise<{
  success: boolean;
  mfaRequired?: boolean;
  slotsOverview?: AgentSlotsOverview;
  pushResult?: { queuedCount: number; liveDispatchedCount: number; skippedCount: number } | null;
  error?: string;
}> {
  return requestJson(`/updater/agent-slots/${encodeURIComponent(family)}/update`, {
    method: 'POST',
    body: JSON.stringify(opts || {}),
    returnErrorPayload: true,
    timeoutMs: 180000
  });
}

export async function uploadAgentSlotBundle(
  family: AgentFamily,
  data: {
    base64Data: string;
    filename?: string;
    version?: string;
    commit?: string;
    minSupportedAgentVersion?: string;
  }
): Promise<{
  success: boolean;
  mfaRequired?: boolean;
  slotsOverview?: AgentSlotsOverview;
  error?: string;
}> {
  return requestJson(`/updater/agent-slots/${encodeURIComponent(family)}/upload`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true,
    timeoutMs: 120000
  });
}

export async function rollbackAgentSlot(
  family: AgentFamily,
  mode: 'previous' | 'bundled' = 'previous'
): Promise<{
  success: boolean;
  mfaRequired?: boolean;
  mode?: 'previous' | 'bundled';
  activeVersion?: string | null;
  slotsOverview?: AgentSlotsOverview;
  error?: string;
}> {
  return requestJson(`/updater/agent-slots/${encodeURIComponent(family)}/rollback`, {
    method: 'POST',
    body: JSON.stringify({ mode }),
    returnErrorPayload: true
  });
}

export async function pushAgentUpdates(data?: {
  scopeTier?: 'all' | 'client' | 'site' | 'device';
  targetId?: string | null;
  deviceIds?: string[];
  osFamily?: AgentFamily;
  force?: boolean;
}): Promise<{
  success: boolean;
  queuedCount: number;
  liveDispatchedCount: number;
  skippedCount: number;
  results: Array<{ deviceId: string; hostname: string; queued: boolean; live?: boolean; reason?: string }>;
  error?: string;
}> {
  return requestJson('/updater/push-agents', {
    method: 'POST',
    body: JSON.stringify(data || { scopeTier: 'all' }),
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
): Promise<{ success: boolean; message: string; archivedCount?: number; deleted?: boolean; error?: string; mfaRequired?: boolean; approvalRequired?: boolean }> {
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

export async function executeDeepGlobalSearch(
  query: string,
  tenantId?: string,
  limit = 50
): Promise<GlobalSearchResponse> {
  const qs = new URLSearchParams({ q: query, limit: String(limit) });
  if (tenantId && tenantId !== 'all') qs.set('tenantId', tenantId);
  return requestJson<GlobalSearchResponse>(`/search?${qs.toString()}`);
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

// ============================================================================
// Dual-Control Approvals, WORM SIEM & External Audit Chain Anchoring
// ============================================================================

export async function fetchApprovalRules(): Promise<{
  success?: boolean;
  rules: ApprovalRule[];
  peerCounts: ApprovalPeerCounts;
  canConfigure: boolean;
}> {
  const res = await requestJson<{
    success?: boolean;
    rules?: ApprovalRule[];
    peerCounts?: ApprovalPeerCounts;
    canConfigure?: boolean;
  }>('/approvals/rules');
  return {
    success: res.success,
    rules: Array.isArray(res?.rules) ? res.rules : [],
    peerCounts: res?.peerCounts || { activeSuperAdmins: 0, activeAdminsAndSuperAdmins: 0 },
    canConfigure: Boolean(res?.canConfigure)
  };
}

export async function updateApprovalRule(
  actionKey: string,
  payload: Partial<ApprovalRule> & {
    approvalRequestId?: string;
    soloSuperAdminBreakGlass?: boolean;
  }
): Promise<{
  success: boolean;
  rule?: ApprovalRule;
  approvalRequired?: boolean;
  approvalRequest?: ApprovalRequest;
  mfaRequired?: boolean;
  message?: string;
  error?: string;
}> {
  return requestJson(`/approvals/rules/${encodeURIComponent(actionKey)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
    returnErrorPayload: true
  });
}

export async function fetchApprovalRequests(status?: string): Promise<{
  requests: ApprovalRequest[];
  pendingCount: number;
  canApprove?: boolean;
}> {
  const qs = status && status !== 'all' ? `?status=${encodeURIComponent(status)}` : '';
  const res = await requestJson<
    | ApprovalRequest[]
    | {
        requests?: ApprovalRequest[];
        pendingCount?: number;
        canApprove?: boolean;
      }
  >(`/approvals/requests${qs}`);
  if (Array.isArray(res)) {
    return {
      requests: res,
      pendingCount: res.filter((r) => r.status === 'pending').length
    };
  }
  const list = Array.isArray(res?.requests) ? res.requests : [];
  return {
    requests: list,
    pendingCount:
      typeof res?.pendingCount === 'number'
        ? res.pendingCount
        : list.filter((r) => r.status === 'pending').length,
    canApprove: res?.canApprove
  };
}

export async function voteApprovalRequest(
  id: string,
  decision: 'approve' | 'reject',
  comment?: string
): Promise<{
  success: boolean;
  request?: ApprovalRequest;
  executed?: boolean;
  executionResult?: unknown;
  mfaRequired?: boolean;
  message?: string;
  error?: string;
}> {
  return requestJson(`/approvals/requests/${encodeURIComponent(id)}/vote`, {
    method: 'POST',
    body: JSON.stringify({
      decision,
      ...(comment && comment.trim() ? { comment: comment.trim() } : {})
    }),
    returnErrorPayload: true
  });
}

export async function cancelApprovalRequest(id: string): Promise<{
  success: boolean;
  request?: ApprovalRequest;
  message?: string;
  error?: string;
}> {
  return requestJson(`/approvals/requests/${encodeURIComponent(id)}/cancel`, {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function testSiemDelivery(payload?: Partial<Settings>): Promise<{
  success: boolean;
  statusCode?: number;
  latencyMs?: number;
  format?: string;
  message?: string;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson('/settings/siem/test', {
    method: 'POST',
    body: JSON.stringify(payload || {}),
    returnErrorPayload: true
  });
}

export async function fetchAuditAnchors(limit = 20): Promise<{
  anchors: AuditChainAnchor[];
  latest: AuditChainAnchor | null;
  enabled?: boolean;
}> {
  const res = await requestJson<
    | AuditChainAnchor[]
    | {
        anchors?: AuditChainAnchor[];
        latest?: AuditChainAnchor | null;
        enabled?: boolean;
      }
  >(`/audit/anchors?limit=${encodeURIComponent(String(limit))}`);
  if (Array.isArray(res)) {
    return {
      anchors: res,
      latest: res[0] ?? null
    };
  }
  const anchors = Array.isArray(res?.anchors) ? res.anchors : [];
  return {
    anchors,
    latest: res?.latest ?? anchors[0] ?? null,
    enabled: res?.enabled
  };
}

export async function triggerAuditChainAnchor(): Promise<{
  success: boolean;
  anchor?: AuditChainAnchor;
  mfaRequired?: boolean;
  message?: string;
  error?: string;
}> {
  return requestJson('/audit/anchor-now', {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function createScript(
  script: Partial<ScriptItem> & { change_note?: string }
): Promise<{
  success: boolean;
  id: string;
  script?: ScriptItem;
  approvalRequired?: boolean;
  approvalRequest?: ApprovalRequest;
  mfaRequired?: boolean;
  message?: string;
  error?: string;
}> {
  return requestJson('/scripts', {
    method: 'POST',
    body: JSON.stringify(script),
    returnErrorPayload: true
  });
}

export async function updateScript(
  id: string,
  updates: Partial<ScriptItem> & {
    change_note?: string;
    approvalRequestId?: string;
    soloSuperAdminBreakGlass?: boolean;
  }
): Promise<{
  success: boolean;
  script?: ScriptItem;
  approvalRequired?: boolean;
  approvalRequest?: ApprovalRequest;
  mfaRequired?: boolean;
  message?: string;
  error?: string;
}> {
  return requestJson(`/scripts/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function runScript(
  scriptId: string,
  deviceIds: string[],
  options?: {
    params?: Record<string, string>;
    runAs?: 'system' | 'user';
    smartGroupId?: string;
    approvalRequestId?: string;
    soloSuperAdminBreakGlass?: boolean;
  }
): Promise<{
  success: boolean;
  dispatchedCount: number;
  executionId: string;
  output?: string;
  results?: Array<{ deviceId: string; hostname: string; status: string; output: string }>;
  executions?: Array<{ executionId: string; deviceId: string; hostname: string; status: string }>;
  running?: boolean;
  approvalRequired?: boolean;
  approvalRequest?: ApprovalRequest;
  message?: string;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(`/scripts/${encodeURIComponent(scriptId)}/run`, {
    method: 'POST',
    body: JSON.stringify({
      deviceIds,
      params: options?.params,
      runAs: options?.runAs,
      ...(options?.smartGroupId ? { smartGroupId: options.smartGroupId } : {}),
      ...(options?.approvalRequestId ? { approvalRequestId: options.approvalRequestId } : {}),
      ...(options?.soloSuperAdminBreakGlass ? { soloSuperAdminBreakGlass: true } : {})
    }),
    returnErrorPayload: true
  });
}
