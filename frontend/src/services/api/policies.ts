import type {
  Policy,
  Patch,
  ScriptItem,
  SelfHealingMonitor,
  CustomFieldDefinition,
  EffectivePolicy,
  MaintenanceWindow,
  SmartGroup,
  RemediationLog,
  ScheduledAutomation,
  SoftwarePackage,
  SoftwareDeployment,
  KbBlacklistEntry,
  AlertIncident
} from '../../types/index.js';
import { requestJson } from './client.js';

export async function fetchPolicies(): Promise<Policy[]> {
  return requestJson<Policy[]>('/policies');
}

export async function fetchEffectiveDevicePolicy(deviceId: string): Promise<EffectivePolicy> {
  return requestJson<EffectivePolicy>(`/policies/effective/${encodeURIComponent(deviceId)}`);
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
  updates: Partial<Policy> & { overridesExplicit?: boolean }
): Promise<{ success: boolean; policy: Policy; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/policies/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function clonePolicy(
  id: string,
  data: {
    name: string;
    tier: 'client' | 'site' | 'role' | 'device';
    target_id: string;
    overrides?: string[];
  }
): Promise<{ success: boolean; id?: string; policy?: Policy; error?: string }> {
  return requestJson(`/policies/${encodeURIComponent(id)}/clone`, {
    method: 'POST',
    body: JSON.stringify(data),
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

export async function fetchPatches(tenantId?: string): Promise<Patch[]> {
  const qs = tenantId && tenantId !== 'all' ? `?tenantId=${encodeURIComponent(tenantId)}` : '';
  return requestJson<Patch[]>(`/patches${qs}`);
}

export async function scanPatches(
  deviceIds?: string[],
  tenantId?: string
): Promise<{
  success: boolean;
  scannedDevices?: number;
  dispatchedProbes?: number;
  queuedOffline?: number;
  discoveredCount?: number;
  patches: Patch[];
  error?: string;
}> {
  return requestJson('/patches/scan', {
    method: 'POST',
    body: JSON.stringify({
      ...(deviceIds && deviceIds.length > 0 ? { deviceIds } : {}),
      ...(tenantId && tenantId !== 'all' ? { tenantId } : {})
    }),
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
  script: Partial<ScriptItem> & { change_note?: string }
): Promise<{
  success: boolean;
  id: string;
  script?: ScriptItem;
  approvalRequired?: boolean;
  approvalRequest?: import('../../types/index.js').ApprovalRequest;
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
  approvalRequest?: import('../../types/index.js').ApprovalRequest;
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

export async function deleteScript(id: string): Promise<{ success: boolean; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/scripts/${encodeURIComponent(id)}`, {
    method: 'DELETE',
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
  approvalRequest?: import('../../types/index.js').ApprovalRequest;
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

export async function fetchScriptExecution(
  executionId: string
): Promise<{ id: string; status: string; finished: boolean; exit_code: number; output: string }> {
  return requestJson(`/scripts/executions/${encodeURIComponent(executionId)}`);
}

export async function fetchScriptExecutions(scriptId?: string): Promise<Array<Record<string, unknown>>> {
  const q = scriptId ? `?scriptId=${encodeURIComponent(scriptId)}` : '';
  const rows = await requestJson<Array<Record<string, unknown>>>(`/scripts/executions${q}`);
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



export async function deleteSmartGroup(id: string): Promise<{ success: boolean }> {
  return requestJson(`/smart-groups/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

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
  updates: Record<string, unknown>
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
): Promise<{ success: boolean; deployedCount?: number; results?: Array<Record<string, unknown>>; error?: string }> {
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

export async function uploadPolicyHoldThemeVideo(
  policyId: string,
  file: File
): Promise<{
  success: boolean;
  videoUrl?: string;
  videoSha256?: string;
  videoFilename?: string;
  sizeBytes?: number;
  blank_screen_theme?: import('../../types/index.js').BlankScreenHoldTheme;
  error?: string;
}> {
  return requestJson(`/policies/${encodeURIComponent(policyId)}/hold-theme-video`, {
    method: 'POST',
    body: file,
    headers: {
      'Content-Type': 'application/octet-stream',
      'X-Filename': encodeURIComponent(file.name)
    },
    returnErrorPayload: true,
    timeoutMs: 90000
  });
}

export async function deletePolicyHoldThemeVideo(
  policyId: string
): Promise<{
  success: boolean;
  blank_screen_theme?: import('../../types/index.js').BlankScreenHoldTheme;
  error?: string;
}> {
  return requestJson(`/policies/${encodeURIComponent(policyId)}/hold-theme-video`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchScriptVersions(scriptId: string): Promise<{
  success: boolean;
  scriptId: string;
  versions: import('../../types/index.js').ScriptVersionItem[];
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

export async function triggerThirdPartyAutoPatch(
  deviceId?: string,
  tenantId?: string
): Promise<{ success: boolean; processed: number; blacklistedExcluded: number; results: Array<{ deviceId: string; hostname: string; ok: boolean; output: string }>; error?: string }> {
  return requestJson('/patches/third-party-auto', {
    method: 'POST',
    body: JSON.stringify({
      ...(deviceId ? { deviceId } : {}),
      ...(tenantId && tenantId !== 'all' ? { tenantId } : {})
    }),
    returnErrorPayload: true
  });
}
