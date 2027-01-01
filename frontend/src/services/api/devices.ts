import type {
  Device,
  ProcessItem,
  ServiceItem,
  CustomFieldDefinition,
  ChatMessage,
  OemWarranty,
  EventLogItem,
  LapsCredential,
  HardwareHistoryItem,
  NetworkHistoryItem,
  SoftwareItem,
  DeviceCveStatus,
  DeviceNote,
  WakeOnLanResult,
  TelemetryHistoryResponse,
  DeviceHardwareDetails,
  DeviceQueryRequest,
  DeviceFilterOptions,
  JitEligibleUser,
  DeviceRebootSchedule
} from '../../types/index.js';
import { API_BASE, requestJson, requestBackgroundToolJson, getStoredSessionToken, setStoredSessionToken } from './client.js';
import { IncrementalSha256 } from './sha256.js';

export const MAX_CHUNKED_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB

export async function fetchDevices(options?: { includeUnattemptedMigrations?: boolean }): Promise<Device[]> {
  const qs = options?.includeUnattemptedMigrations ? '?includeUnattemptedMigrations=true' : '';
  return requestJson<Device[]>(`/devices${qs}`);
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
  volume_keys?: Record<string, string>;
  volumes?: Array<{
    mount: string;
    label?: string;
    bitlockerStatus?: string;
    protectionStatus?: string;
    encryptionPercentage?: number | null;
    hasRecoveryKey?: boolean;
  }>;
  mfaRequired?: boolean;
  approvalRequired?: boolean;
  message?: string;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(id)}/bitlocker`, {
    returnErrorPayload: true
  });
}

export async function toggleQuarantine(
  id: string,
  quarantine: boolean
): Promise<{ success: boolean; quarantined: boolean; queued?: boolean; detail?: string; status?: Device['status']; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(id)}/quarantine`, {
    method: 'POST',
    body: JSON.stringify({ quarantine }),
    returnErrorPayload: true
  });
}

export async function fetchLapsPassword(
  id: string,
  reveal: boolean
): Promise<LapsCredential & { mfaRequired?: boolean; approvalRequired?: boolean; message?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(id)}/laps?reveal=${reveal}`, {
    returnErrorPayload: true
  });
}

export async function rotateLapsPassword(
  id: string,
  reveal = false
): Promise<LapsCredential & { mfaRequired?: boolean; approvalRequired?: boolean; message?: string; error?: string }> {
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

function splitTaskNameAndPath(rawName: string, explicitPath?: string): { name: string; taskPath?: string } {
  const trimmedName = String(rawName || '').trim();
  const trimmedPath = explicitPath !== undefined ? String(explicitPath).trim() : '';
  if (trimmedName.includes('\\')) {
    const idx = trimmedName.lastIndexOf('\\');
    const derivedPath = trimmedName.slice(0, idx + 1) || '\\';
    const baseName = trimmedName.slice(idx + 1) || trimmedName;
    return { name: baseName, taskPath: trimmedPath || derivedPath };
  }
  return trimmedPath ? { name: trimmedName, taskPath: trimmedPath } : { name: trimmedName };
}

export async function manageScheduledTask(
  deviceId: string,
  name: string,
  action: 'run' | 'enable' | 'disable',
  taskPath?: string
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
  const parsed = splitTaskNameAndPath(name, taskPath);
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/tasks`, {
    method: 'POST',
    body: JSON.stringify({
      name: parsed.name,
      action,
      ...(parsed.taskPath ? { taskPath: parsed.taskPath } : {})
    }),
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

export async function fetchDeviceDetail(deviceId: string): Promise<import('../../types/index.js').Device> {
  return requestJson<import('../../types/index.js').Device>(`/devices/${encodeURIComponent(deviceId)}`);
}

interface RawDeviceCustomFieldRow {
  field_id?: string;
  id: string;
  key: string;
  label: string;
  category: string;
  field_type: CustomFieldDefinition['field_type'];
  scope: CustomFieldDefinition['scope'];
  options?: string | null;
  description?: string | null;
  value?: string | null;
  current_value?: string | null;
  updated_at?: string | null;
  value_updated_at?: string | null;
  has_secret?: boolean | number;
  revealed?: boolean | number;
}

export async function fetchDeviceCustomFields(deviceId: string): Promise<CustomFieldDefinition[]> {
  const rows = await requestJson<RawDeviceCustomFieldRow[]>(`/devices/${encodeURIComponent(deviceId)}/custom-fields`);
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
  const res = await requestJson<RawDeviceCustomFieldRow[] | { mfaRequired?: boolean; error?: string }>(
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

export async function toggleDeviceMaintenance(
  deviceId: string,
  active: boolean,
  minutes = 60
): Promise<{ success: boolean; active: boolean; maintenanceUntil: string | null }> {
  const res = await requestJson<{
    success?: boolean;
    maintenance_active?: boolean;
    maintenance_until?: string | null;
  }>(`/devices/${encodeURIComponent(deviceId)}/maintenance`, {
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
): Promise<{ success: boolean; id?: string; timestamp?: string; message?: ChatMessage }> {
  const res = await requestJson<{
    success?: boolean;
    message?: ChatMessage;
  }>(`/devices/${encodeURIComponent(deviceId)}/chat`, {
    method: 'POST',
    body: JSON.stringify({ message, sender, sender_role: senderRole }),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    id: res.message?.id,
    timestamp: res.message?.created_at,
    message: res.message
  };
}

export async function sendChatTyping(
  deviceId: string,
  isTyping: boolean
): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/chat/typing`, {
    method: 'POST',
    body: JSON.stringify({ isTyping }),
    returnErrorPayload: true,
    suppressAuthEvent: true
  });
}

export function getChatAttachmentUrl(deviceId: string, attId: string): string {
  return `${API_BASE}/devices/${encodeURIComponent(deviceId)}/chat/attachments/${encodeURIComponent(attId)}`;
}

export async function fetchChatWindowStatus(deviceId: string): Promise<{ chatWindowOpen: boolean }> {
  return requestJson<{ chatWindowOpen: boolean }>(`/devices/${encodeURIComponent(deviceId)}/chat/status`);
}

export async function clearDeviceChat(deviceId: string): Promise<{
  success: boolean;
  archived: boolean;
  archive?: import('../../types/index.js').ChatArchiveSummary | null;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/chat/clear`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function fetchDeviceChatArchives(deviceId: string): Promise<{
  allowed: boolean;
  minRole: string;
  archives: import('../../types/index.js').ChatArchiveSummary[];
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/chat/archives`);
}

export async function fetchDeviceChatArchiveDetail(
  deviceId: string,
  archiveId: string
): Promise<import('../../types/index.js').ChatArchiveDetail> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/chat/archives/${encodeURIComponent(archiveId)}`);
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + chunkSize)));
  }
  return btoa(parts.join(''));
}

export async function uploadChatAttachment(
  deviceId: string,
  file: File,
  options?: {
    message?: string;
    sender?: string;
    kind?: 'image' | 'file' | 'screenshot';
  }
): Promise<{
  success: boolean;
  message?: ChatMessage;
  id?: string;
  timestamp?: string;
  error?: string;
}> {
  const maxChatAttachmentBytes = 25 * 1024 * 1024;
  if (file.size <= 0) {
    return { success: false, error: 'Cannot send an empty (0-byte) attachment.' };
  }
  if (file.size > maxChatAttachmentBytes) {
    return { success: false, error: 'Attachment exceeds the 25 MiB live chat limit.' };
  }
  const buf = await file.arrayBuffer();
  const base64Data = arrayBufferToBase64(buf);
  const inferredKind: 'image' | 'file' | 'screenshot' =
    options?.kind || (file.type && file.type.startsWith('image/') ? 'image' : 'file');
  const res = await requestJson<{
    success?: boolean;
    message?: ChatMessage;
    error?: string;
  }>(`/devices/${encodeURIComponent(deviceId)}/chat/upload`, {
    method: 'POST',
    body: JSON.stringify({
      filename: file.name,
      mimeType: file.type || 'application/octet-stream',
      size: file.size,
      kind: inferredKind,
      message: options?.message || '',
      sender: options?.sender,
      base64Data
    }),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    message: res.message,
    id: res.message?.id,
    timestamp: res.message?.created_at,
    error: res.error
  };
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

export async function classifyNetworkHistory(
  deviceId: string,
  nhId: string,
  status: 'approved' | 'rejected' | 'unrated',
  rememberRule?: boolean
): Promise<{ success: boolean; item?: NetworkHistoryItem; error?: string }> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/network-history/${encodeURIComponent(nhId)}/classification`,
    {
      method: 'POST',
      body: JSON.stringify({ status, ...(rememberRule !== undefined ? { rememberRule } : {}) }),
      returnErrorPayload: true
    }
  );
}

export async function fetchDeviceSoftware(deviceId: string): Promise<SoftwareItem[]> {
  return requestJson<SoftwareItem[]>(`/devices/${encodeURIComponent(deviceId)}/software`);
}

export async function fetchDeviceCveStatus(deviceId: string): Promise<DeviceCveStatus> {
  return requestJson<DeviceCveStatus>(`/devices/${encodeURIComponent(deviceId)}/software/cve-status`);
}

export async function requestDeviceCveCheck(
  deviceId: string
): Promise<{ queued?: boolean; status?: DeviceCveStatus; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/software/cve-check`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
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

export async function wakeDeviceOnLan(
  deviceId: string,
  options?: { wakeAndOnline?: boolean; bootTarget?: 'normal' | 'bios_uefi' | 'pxe' }
): Promise<WakeOnLanResult & { error?: string }> {
  interface WolTierRaw {
    tier: number;
    name: string;
    status: string;
    latencyMs?: number;
    detail?: string;
  }
  const res = await requestJson<{
    success?: boolean;
    deviceId?: string;
    hostname?: string;
    targetIp?: string;
    ipAddress?: string;
    ip_address?: string;
    macAddress?: string;
    newStatus?: string;
    verifiedOnline?: boolean;
    peerRelayHost?: string;
    tiers?: WolTierRaw[];
    error?: string;
  }>(`/devices/${encodeURIComponent(deviceId)}/wake-on-lan`, {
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
      tier2_historical_subnets: tiers.some((t) => t.tier === 3 && t.status === 'probed') ? 1 : 0,
      tier3_amt_fallback: tiers.some((t) => t.tier === 4 && t.status === 'available')
    },
    stages: tiers.map((t) => ({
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
      detail: t.detail ?? ''
    })),
    confirmationWindowSec: 45,
    verificationMode: 'Agent Heartbeat & Local Network Probe',
    error: res.error
  };
}

export async function enableDeviceWakeOnLan(id: string): Promise<{
  success: boolean;
  queued?: boolean;
  taskId?: string;
  wol_status?: string;
  actionsApplied?: string[];
  currentStatus?: string;
  error?: string;
}> {
  const res = await requestJson<{
    success?: boolean;
    queued?: boolean;
    taskId?: string;
    wol_status?: string;
    error?: string;
  }>(`/devices/${encodeURIComponent(id)}/enable-wol`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
  return {
    success: Boolean(res.success),
    queued: Boolean(res.queued),
    taskId: res.taskId,
    wol_status: res.wol_status,
    actionsApplied: ['Queued Wake-on-LAN NIC & BIOS Configuration'],
    currentStatus: res.wol_status || (res.queued ? 'pending' : 'configured'),
    error: res.error
  };
}

export async function cancelEnableDeviceWakeOnLan(
  deviceId: string,
  taskId: string
): Promise<{ success: boolean; wol_status?: string; error?: string }> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/enable-wol/${encodeURIComponent(taskId)}`,
    { method: 'DELETE', returnErrorPayload: true }
  );
}

export async function provisionDeviceAmt(id: string): Promise<{
  success: boolean;
  amt_supported?: boolean;
  amt_provisioned?: boolean;
  amt_version?: string;
  probeOnly?: boolean;
  queued?: boolean;
  message?: string;
  amtSupported?: boolean;
  amtProvisioned?: boolean;
  provisioningMode?: string;
  error?: string;
}> {
  const res = await requestJson<{
    success?: boolean;
    amt_supported?: boolean;
    amt_provisioned?: boolean;
    amtSupported?: boolean;
    amt_version?: string;
    probeOnly?: boolean;
    queued?: boolean;
    message?: string;
    error?: string;
  }>(`/devices/${encodeURIComponent(id)}/provision-amt`, {
    method: 'POST',
    returnErrorPayload: true
  });
  const supported = Boolean(res.amt_supported ?? res.amtSupported);
  const provisioned = Boolean(res.amt_provisioned);
  return {
    success: Boolean(res.success),
    amt_supported: supported,
    amt_provisioned: provisioned,
    amt_version: res.amt_version || '',
    probeOnly: res.probeOnly !== undefined ? Boolean(res.probeOnly) : !provisioned,
    queued: Boolean(res.queued),
    message: res.message,
    amtSupported: supported,
    amtProvisioned: provisioned,
    provisioningMode: provisioned
      ? res.amt_version
        ? `AMT v${res.amt_version}`
        : 'AMT Provisioned'
      : 'Hardware Probe Only',
    error: res.error
  };
}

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

export async function offboardDevice(
  deviceId: string,
  data?: {
    reason?: string;
    overrideLapsAction?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
    forceImmediateArchive?: boolean;
  }
): Promise<
  | {
      success: true;
      lifecycleState?: 'active' | 'pending_offboard' | 'archived';
      newLifecycleState: 'active' | 'pending_offboard' | 'archived';
      queued?: boolean;
      lapsActionTaken?: string;
      message?: string;
      error?: string;
    }
  | {
      success: false;
      lifecycleState?: 'active' | 'pending_offboard' | 'archived';
      newLifecycleState?: 'active' | 'pending_offboard' | 'archived';
      queued?: boolean;
      approvalRequired?: boolean;
      lapsActionTaken?: string;
      message?: string;
      error?: string;
    }
> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/offboard`, {
    method: 'POST',
    body: JSON.stringify(data || {}),
    returnErrorPayload: true
  });
}

export async function forceArchiveDevice(
  deviceId: string,
  reason?: string
): Promise<{ success: boolean; lifecycleState?: string; message: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/force-archive`, {
    method: 'POST',
    body: JSON.stringify({ reason }),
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


export async function fetchDeviceTelemetryHistory(
  deviceId: string,
  range: '1h' | '6h' | '24h' | '7d' | '30d' | '90d' | '180d' | '360d' = '24h',
  customWindow?: { start: string; end: string } | null
): Promise<TelemetryHistoryResponse> {
  const params = new URLSearchParams({ range });
  if (customWindow?.start && customWindow?.end) {
    params.set('start', customWindow.start);
    params.set('end', customWindow.end);
  }
  return requestJson<TelemetryHistoryResponse>(
    `/devices/${encodeURIComponent(deviceId)}/telemetry-history?${params.toString()}`
  );
}

export async function triggerDevicePowerAction(
  deviceId: string,
  payload: { action: 'reboot' | 'shutdown'; scheduleAt?: string | null; reason?: string }
): Promise<{
  success: boolean;
  scheduled?: boolean;
  dispatched?: boolean;
  taskId?: string;
  automationId?: string;
  runAt?: string;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/power`, {
    method: 'POST',
    body: JSON.stringify(payload),
    returnErrorPayload: true
  });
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

export async function updateDeviceSite(
  deviceId: string,
  siteId: string | null
): Promise<{
  success: boolean;
  site_id: string | null;
  site_name: string | null;
  device?: Device;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/site`, {
    method: 'PATCH',
    body: JSON.stringify({ site_id: siteId })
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
  provisioned?: boolean;
  vaultedOnly?: boolean;
  status?: string;
  hasMebxPassword?: boolean;
  mfaRequired?: boolean;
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

export async function fetchProcessTree(deviceId: string): Promise<import('../../types/index.js').ProcessTreeItem[]> {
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

export async function createDeviceScheduledTask(deviceId: string, body: Record<string, unknown>): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/tasks/create`, {
    method: 'POST',
    body: JSON.stringify(body),
    returnErrorPayload: true
  });
}

export async function updateDeviceScheduledTask(deviceId: string, body: Record<string, unknown>): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/tasks/update`, {
    method: 'PUT',
    body: JSON.stringify(body),
    returnErrorPayload: true
  });
}

export async function deleteDeviceScheduledTask(
  deviceId: string,
  taskName: string,
  taskPath?: string
): Promise<{ success: boolean; output?: string; error?: string }> {
  const parsed = splitTaskNameAndPath(taskName, taskPath);
  const qs = parsed.taskPath ? `?taskPath=${encodeURIComponent(parsed.taskPath)}` : '';
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/tasks/${encodeURIComponent(parsed.name)}${qs}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchDeviceStartupItems(deviceId: string): Promise<import('../../types/index.js').StartupItem[]> {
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

export async function fetchFilePermissions(
  deviceId: string,
  filePath: string
): Promise<Record<string, unknown> & { modeOctal?: string; owner?: string; group?: string; raw?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/files/permissions?path=${encodeURIComponent(filePath)}`);
}

export async function updateFilePermissions(deviceId: string, body: Record<string, unknown>): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/files/permissions`, {
    method: 'POST',
    body: JSON.stringify(body),
    returnErrorPayload: true
  });
}

export function getChunkedFileDownloadUrl(deviceId: string, filePath: string): string {
  return `${API_BASE}/devices/${encodeURIComponent(deviceId)}/files/chunked-download?path=${encodeURIComponent(filePath)}`;
}

export interface ChunkedUploadProgress {
  stage: 'hashing' | 'uploading' | 'assembling' | 'pushing' | 'completed' | 'failed';
  percent: number;
  bytesTransferred: number;
  totalBytes: number;
  speedBps?: number;
  remotePath?: string;
  sha256?: string;
  sha256Verified?: boolean;
  uploadId?: string;
}

export interface ChunkedUploadOptions {
  onProgress?: (pct: number) => void;
  onStageProgress?: (progress: ChunkedUploadProgress) => void;
  signal?: AbortSignal;
  resumeUploadId?: string;
}

export interface ChunkedDownloadProgress {
  bytesReceived: number;
  totalBytes: number;
  percent: number | null;
  speedBps?: number;
}

function buildAuthHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra || {}) };
  const token = getStoredSessionToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(new DOMException('Transfer aborted', 'AbortError'));
  }
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Transfer aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function parseContentDispositionFilename(headerVal: string | null, fallbackPath: string): string {
  if (headerVal) {
    const utf8Match = headerVal.match(/filename\*=UTF-8''([^;]+)/i);
    if (utf8Match?.[1]) {
      try {
        return decodeURIComponent(utf8Match[1].trim());
      } catch {
        // Ignore malformed percent encoding
      }
    }
    const quotedMatch = headerVal.match(/filename="([^"]+)"/i) || headerVal.match(/filename=([^;]+)/i);
    if (quotedMatch?.[1]) {
      return quotedMatch[1].trim();
    }
  }
  const normalized = fallbackPath.replace(/\\/g, '/');
  return normalized.split('/').filter(Boolean).pop() || 'download.bin';
}

export async function downloadFileChunked(
  deviceId: string,
  filePath: string,
  options?: {
    onProgress?: (progress: ChunkedDownloadProgress) => void;
    signal?: AbortSignal;
  }
): Promise<{ success: boolean; blob?: Blob; fileName?: string; bytesReceived?: number; error?: string }> {
  const url = getChunkedFileDownloadUrl(deviceId, filePath);
  const res = await fetch(url, {
    credentials: 'include',
    cache: 'no-store',
    headers: buildAuthHeaders(),
    signal: options?.signal
  });

  const contentType = (res.headers.get('Content-Type') || '').toLowerCase();
  if (!res.ok || contentType.includes('application/json')) {
    const errObj = (await res.json().catch(() => null)) as { code?: string; error?: string; message?: string } | null;
    if (res.status === 401 && errObj?.code === 'AUTH_REQUIRED') {
      setStoredSessionToken(null);
      window.dispatchEvent(new CustomEvent('vitrine:auth-expired'));
    }
    return {
      success: false,
      error: errObj?.error || errObj?.message || `Download failed (HTTP ${res.status} ${res.statusText})`
    };
  }

  const fileName = parseContentDispositionFilename(res.headers.get('Content-Disposition'), filePath);
  const totalHeader = Number(res.headers.get('Content-Length') || 0);
  const totalBytes = Number.isFinite(totalHeader) && totalHeader > 0 ? totalHeader : 0;

  if (!res.body || typeof res.body.getReader !== 'function') {
    const blob = await res.blob();
    options?.onProgress?.({
      bytesReceived: blob.size,
      totalBytes: totalBytes || blob.size,
      percent: 100
    });
    return { success: true, blob, fileName, bytesReceived: blob.size };
  }

  const reader = res.body.getReader();
  const chunks: Array<Uint8Array<ArrayBuffer>> = [];
  let bytesReceived = 0;
  let lastReportAt = Date.now();
  let lastReportBytes = 0;

  try {
    while (true) {
      if (options?.signal?.aborted) {
        await reader.cancel().catch(() => {});
        throw new DOMException('Download aborted', 'AbortError');
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const copy = new Uint8Array(new ArrayBuffer(value.byteLength));
        copy.set(value);
        chunks.push(copy);
        bytesReceived += value.byteLength;
        const now = Date.now();
        const dtSec = (now - lastReportAt) / 1000;
        const speedBps = dtSec >= 0.15 ? (bytesReceived - lastReportBytes) / dtSec : undefined;
        if (dtSec >= 0.15 || (totalBytes > 0 && bytesReceived >= totalBytes)) {
          lastReportAt = now;
          lastReportBytes = bytesReceived;
          options?.onProgress?.({
            bytesReceived,
            totalBytes,
            percent: totalBytes > 0 ? Math.min(100, Math.round((bytesReceived / totalBytes) * 100)) : null,
            speedBps
          });
        }
      }
    }
  } finally {
    reader.releaseLock();
  }

  options?.onProgress?.({
    bytesReceived,
    totalBytes: totalBytes || bytesReceived,
    percent: 100
  });

  const blob = new Blob(chunks, { type: contentType || 'application/octet-stream' });
  return { success: true, blob, fileName, bytesReceived };
}

export async function uploadFileChunked(
  deviceId: string,
  directory: string,
  file: File,
  progressOrOptions?: ((pct: number) => void) | ChunkedUploadOptions
): Promise<{
  success: boolean;
  uploadId?: string;
  remotePath?: string;
  bytes?: number;
  sha256?: string;
  sha256Verified?: boolean;
  error?: string;
}> {
  const opts: ChunkedUploadOptions =
    typeof progressOrOptions === 'function' ? { onProgress: progressOrOptions } : progressOrOptions || {};
  const { onProgress, onStageProgress, signal } = opts;

  const CHUNK_SIZE = 2 * 1024 * 1024;
  const MAX_CHUNK_RETRIES = 3;
  const totalSize = file.size;

  if (totalSize === 0) {
    return { success: false, error: 'Cannot upload an empty (0-byte) file via chunked transfer.' };
  }

  if (signal?.aborted) {
    throw new DOMException('Upload aborted', 'AbortError');
  }

  const totalChunks = Math.max(1, Math.ceil(totalSize / CHUNK_SIZE));
  let expectedSha256: string | undefined;

  // For files <= 64 MiB, lazily hash 2 MiB slices upfront so the server validates SHA-256 before agent push
  if (totalSize <= 64 * 1024 * 1024) {
    const preHasher = new IncrementalSha256();
    for (let i = 0; i < totalChunks; i++) {
      if (signal?.aborted) throw new DOMException('Upload aborted', 'AbortError');
      const start = i * CHUNK_SIZE;
      const end = Math.min(totalSize, start + CHUNK_SIZE);
      const sliceBytes = new Uint8Array(await file.slice(start, end).arrayBuffer());
      preHasher.update(sliceBytes);
      onStageProgress?.({
        stage: 'hashing',
        percent: Math.round(((i + 1) / totalChunks) * 100),
        bytesTransferred: end,
        totalBytes: totalSize
      });
    }
    expectedSha256 = preHasher.digestHex();
  }

  const queryUploadStatus = async (targetUploadId: string): Promise<Set<number> | null> => {
    try {
      const statusRes = await requestJson<{
        success?: boolean;
        receivedChunks?: number[];
      }>(
        `/devices/${encodeURIComponent(deviceId)}/files/chunked-upload/status?uploadId=${encodeURIComponent(targetUploadId)}`,
        { signal, returnErrorPayload: true }
      );
      if (statusRes?.success && Array.isArray(statusRes.receivedChunks)) {
        return new Set(statusRes.receivedChunks);
      }
    } catch {
      // Ignore transient status lookup failures
    }
    return null;
  };

  let uploadId = opts.resumeUploadId || '';
  let receivedChunks = new Set<number>();

  if (uploadId) {
    const existing = await queryUploadStatus(uploadId);
    if (existing) {
      receivedChunks = existing;
    } else {
      uploadId = '';
    }
  }

  if (!uploadId) {
    const initRes = await requestJson<{ success?: boolean; uploadId?: string; error?: string }>(
      `/devices/${encodeURIComponent(deviceId)}/files/chunked-upload/init`,
      {
        method: 'POST',
        body: JSON.stringify({
          directory,
          fileName: file.name,
          totalSize,
          totalChunks,
          ...(expectedSha256 ? { expectedSha256 } : {})
        }),
        signal,
        returnErrorPayload: true
      }
    );
    if (!initRes?.success || !initRes?.uploadId) {
      return { success: false, error: initRes?.error || 'Failed to initialize chunked upload' };
    }
    uploadId = initRes.uploadId;
  }

  const streamHasher = expectedSha256 ? null : new IncrementalSha256();
  let uploadedBytes = 0;
  const uploadStartedAt = Date.now();

  for (let i = 0; i < totalChunks; i++) {
    if (signal?.aborted) {
      throw new DOMException('Upload aborted', 'AbortError');
    }
    const start = i * CHUNK_SIZE;
    const end = Math.min(totalSize, start + CHUNK_SIZE);
    const sliceBlob = file.slice(start, end);

    if (streamHasher) {
      const sliceBytes = new Uint8Array(await sliceBlob.arrayBuffer());
      streamHasher.update(sliceBytes);
    }

    if (receivedChunks.has(i)) {
      uploadedBytes = end;
      const pct = Math.min(100, Math.round((uploadedBytes / totalSize) * 100));
      onProgress?.(Math.round(pct * 0.9));
      onStageProgress?.({
        stage: 'uploading',
        percent: pct,
        bytesTransferred: uploadedBytes,
        totalBytes: totalSize,
        uploadId
      });
      continue;
    }

    let chunkUploaded = false;
    let lastChunkErr = `Chunk ${i + 1}/${totalChunks} upload failed`;

    for (let attempt = 0; attempt <= MAX_CHUNK_RETRIES; attempt++) {
      if (signal?.aborted) {
        throw new DOMException('Upload aborted', 'AbortError');
      }
      if (attempt > 0) {
        const backoffMs = 400 * Math.pow(2, attempt - 1);
        await sleepWithSignal(backoffMs, signal);
        const serverReceived = await queryUploadStatus(uploadId);
        if (serverReceived) {
          receivedChunks = serverReceived;
          if (serverReceived.has(i)) {
            chunkUploaded = true;
            break;
          }
        }
      }

      try {
        const resp = await fetch(
          `${API_BASE}/devices/${encodeURIComponent(deviceId)}/files/chunked-upload/chunk?uploadId=${encodeURIComponent(uploadId)}&index=${i}`,
          {
            method: 'POST',
            credentials: 'include',
            cache: 'no-store',
            signal,
            headers: buildAuthHeaders({
              'Content-Type': 'application/octet-stream',
              'X-Vitrine-CSRF': '1'
            }),
            body: sliceBlob
          }
        );

        if (resp.ok) {
          receivedChunks.add(i);
          chunkUploaded = true;
          break;
        }

        const errObj = (await resp.json().catch(() => ({}))) as { code?: string; error?: string };
        lastChunkErr = errObj?.error || `Chunk ${i + 1}/${totalChunks} upload failed (HTTP ${resp.status})`;
        if (resp.status === 401 && errObj?.code === 'AUTH_REQUIRED') {
          setStoredSessionToken(null);
          window.dispatchEvent(new CustomEvent('vitrine:auth-expired'));
          return { success: false, uploadId, error: lastChunkErr };
        }
        if (resp.status >= 400 && resp.status < 500 && resp.status !== 408 && resp.status !== 429) {
          return { success: false, uploadId, error: lastChunkErr };
        }
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') throw err;
        lastChunkErr = err instanceof Error ? err.message : lastChunkErr;
      }
    }

    if (!chunkUploaded) {
      onStageProgress?.({
        stage: 'failed',
        percent: Math.round((uploadedBytes / totalSize) * 100),
        bytesTransferred: uploadedBytes,
        totalBytes: totalSize,
        uploadId
      });
      return { success: false, uploadId, error: lastChunkErr };
    }

    uploadedBytes = end;
    const elapsedSec = Math.max(0.05, (Date.now() - uploadStartedAt) / 1000);
    const speedBps = uploadedBytes / elapsedSec;
    const stagePct = Math.min(100, Math.round((uploadedBytes / totalSize) * 100));
    onProgress?.(Math.round(stagePct * 0.9));
    onStageProgress?.({
      stage: 'uploading',
      percent: stagePct,
      bytesTransferred: uploadedBytes,
      totalBytes: totalSize,
      speedBps,
      uploadId
    });
  }

  const clientSha256 = expectedSha256 || streamHasher?.digestHex();

  // Poll /transfer-status/:uploadId while /finalize assembles and streams VFT1 frames to the endpoint agent
  let lastStageBytes = 0;
  let lastStageAt = Date.now();
  onStageProgress?.({
    stage: 'assembling',
    percent: 0,
    bytesTransferred: 0,
    totalBytes: totalSize,
    uploadId
  });

  const pollTransferTimer = setInterval(async () => {
    if (signal?.aborted) return;
    try {
      const st = await requestJson<{
        success?: boolean;
        stage?: ChunkedUploadProgress['stage'];
        bytesTransferred?: number;
        totalBytes?: number;
        percent?: number;
        remotePath?: string;
      }>(`/devices/${encodeURIComponent(deviceId)}/files/transfer-status/${encodeURIComponent(uploadId)}`, {
        signal,
        returnErrorPayload: true
      });
      if (!st?.success || !st.stage) return;
      const now = Date.now();
      const bytesNow = Number(st.bytesTransferred || 0);
      const dtSec = Math.max(0.05, (now - lastStageAt) / 1000);
      const speedBps = bytesNow > lastStageBytes ? (bytesNow - lastStageBytes) / dtSec : undefined;
      if (bytesNow >= lastStageBytes) {
        lastStageBytes = bytesNow;
        lastStageAt = now;
      }
      const pct = Number(st.percent || 0);
      if (st.stage === 'pushing' || st.stage === 'assembling') {
        onProgress?.(Math.min(99, 90 + Math.round(pct * 0.09)));
      }
      onStageProgress?.({
        stage: st.stage,
        percent: pct,
        bytesTransferred: bytesNow,
        totalBytes: Number(st.totalBytes || totalSize),
        speedBps,
        remotePath: st.remotePath,
        uploadId
      });
    } catch {
      // Ignore transient poll errors while finalize is running
    }
  }, 400);

  try {
    const finRes = await requestJson<{
      success: boolean;
      uploadId?: string;
      remotePath?: string;
      bytes?: number;
      sha256?: string;
      error?: string;
    }>(`/devices/${encodeURIComponent(deviceId)}/files/chunked-upload/finalize`, {
      method: 'POST',
      body: JSON.stringify({ uploadId }),
      signal,
      returnErrorPayload: true
    });

    if (!finRes?.success) {
      onStageProgress?.({
        stage: 'failed',
        percent: 0,
        bytesTransferred: 0,
        totalBytes: totalSize,
        uploadId
      });
      return {
        success: false,
        uploadId: finRes?.uploadId || uploadId,
        error: finRes?.error || 'Failed finalizing chunked upload'
      };
    }

    const sha256Verified = Boolean(
      clientSha256 && finRes.sha256 && finRes.sha256.toLowerCase() === clientSha256.toLowerCase()
    );
    if (clientSha256 && finRes.sha256 && !sha256Verified) {
      onStageProgress?.({
        stage: 'failed',
        percent: 0,
        bytesTransferred: 0,
        totalBytes: totalSize,
        uploadId
      });
      return {
        success: false,
        uploadId,
        sha256: finRes.sha256,
        sha256Verified: false,
        error: 'SHA-256 verification mismatch between browser upload and server assembly.'
      };
    }

    onProgress?.(100);
    onStageProgress?.({
      stage: 'completed',
      percent: 100,
      bytesTransferred: finRes.bytes ?? totalSize,
      totalBytes: totalSize,
      remotePath: finRes.remotePath,
      sha256: finRes.sha256,
      sha256Verified: clientSha256 ? sha256Verified : Boolean(finRes.sha256),
      uploadId
    });
    return {
      ...finRes,
      uploadId: finRes.uploadId || uploadId,
      sha256Verified: clientSha256 ? sha256Verified : Boolean(finRes.sha256)
    };
  } finally {
    clearInterval(pollTransferTimer);
  }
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

export async function refreshDeviceLiveTelemetry(deviceId: string): Promise<{
  success: boolean;
  device?: Device;
  hardware?: DeviceHardwareDetails;
  extendedTelemetry?: {
    hasOsProductKey: boolean;
    smartDetails: Array<Record<string, unknown>>;
    avProducts: Array<Record<string, unknown>>;
    oemDrivers: Array<Record<string, unknown>>;
    pendingRebootReasons: string[];
  };
  software?: SoftwareItem[];
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/telemetry/live-refresh`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
}

export async function fetchDeviceExtendedTelemetry(deviceId: string): Promise<{
  hasOsProductKey: boolean;
  smartDetails: Array<Record<string, unknown>>;
  avProducts: Array<Record<string, unknown>>;
  oemDrivers: Array<Record<string, unknown>>;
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
  overrides?: Record<string, unknown>
): Promise<{ success: boolean; output?: string; error?: string }> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/defender/apply`, {
    method: 'POST',
    body: JSON.stringify(overrides || {}),
    returnErrorPayload: true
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

export async function getFleetCisSummary(
  tenantId?: string
): Promise<import('../../types/index.js').FleetCisSummary> {
  const qs = tenantId && tenantId !== 'all' ? `?tenant_id=${encodeURIComponent(tenantId)}` : '';
  return requestJson(`/compliance/cis/summary${qs}`);
}

export async function scanFleetCis(
  tenantId?: string
): Promise<{ success: boolean; queuedCount?: number; runIds?: string[]; error?: string }> {
  return requestJson('/compliance/cis/scan-fleet', {
    method: 'POST',
    body: JSON.stringify(tenantId ? { tenant_id: tenantId } : {}),
    returnErrorPayload: true
  });
}

export async function getDeviceCis(
  deviceId: string
): Promise<import('../../types/index.js').DeviceCisResponse> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/cis`);
}

export async function scanDeviceCis(deviceId: string): Promise<{
  success: boolean;
  runId?: string;
  taskId?: string;
  benchmarkId?: string;
  dispatchedLive?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/cis/scan`, {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}

export async function clearDeviceCis(deviceId: string): Promise<{
  success: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/cis`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function fetchJitEligibleUsers(deviceId: string): Promise<{
  success?: boolean;
  users: JitEligibleUser[];
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/jit/eligible-users`, {
    returnErrorPayload: true
  });
}

export async function listDeviceJitGrants(deviceId: string): Promise<{
  success: boolean;
  grants: import('../../types/index.js').JitElevationGrant[];
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/jit-elevation`);
}

export async function requestDeviceJitGrant(
  deviceId: string,
  data: {
    targetUsername: string;
    durationMinutes?: number;
    reason: string;
    approvalRequestId?: string;
    soloSuperAdminBreakGlass?: boolean;
  }
): Promise<{
  success?: boolean;
  grant?: import('../../types/index.js').JitElevationGrant;
  taskId?: string;
  approvalRequired?: boolean;
  approvalRequest?: Record<string, unknown>;
  message?: string;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/jit-elevation`, {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function revokeDeviceJitGrant(
  deviceId: string,
  grantId: string,
  reason?: string
): Promise<{
  success?: boolean;
  grant?: import('../../types/index.js').JitElevationGrant;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson(
    `/devices/${encodeURIComponent(deviceId)}/jit-elevation/${encodeURIComponent(grantId)}/revoke`,
    {
      method: 'POST',
      body: JSON.stringify(reason ? { reason } : {}),
      returnErrorPayload: true
    }
  );
}

export type TaskActivityKind =
  | 'agent_update'
  | 'server_update'
  | 'pending_reboot'
  | 'os_patch'
  | 'software_deploy'
  | 'script'
  | 'scheduled_script'
  | 'remediation'
  | 'backup'
  | 'compliance'
  | 'elevation'
  | 'wol'
  | 'notice'
  | 'offboard'
  | 'remote_task';

export type TaskActivitySeverity = 'critical' | 'high' | 'warning' | 'info' | 'success';

export interface TaskActivityItem {
  id: string;
  source:
    | 'agent_task'
    | 'script_execution'
    | 'backup_job'
    | 'cis_scan'
    | 'system_update'
    | 'software_deployment'
    | 'remediation'
    | 'patch'
    | 'device_condition'
    | 'scheduled_automation';
  sourceLabel?: string;
  category: 'scripts' | 'updates' | 'patches' | 'backups' | 'compliance' | 'remote';
  kind?: TaskActivityKind;
  severity?: TaskActivitySeverity;
  action: string;
  status: 'scheduled' | 'pending' | 'running' | 'completed' | 'failed';
  rawStatus: string;
  taskType?: string | null;
  schedule?: string | null;
  deviceId: string | null;
  hostname: string | null;
  tenantId: string | null;
  tenantName: string | null;
  triggeredBy: string | null;
  createdAt: string;
  startedAt?: string | null;
  completedAt: string | null;
  durationMs?: number | null;
  output: string;
  exitCode: number | null;
}

export interface TaskActivitySummary {
  total: number;
  scheduled?: number;
  pending: number;
  running: number;
  completed: number;
  failed: number;
  byCategory: Record<'scripts' | 'updates' | 'patches' | 'backups' | 'compliance' | 'remote', number>;
}

export async function fetchTaskActivity(params?: {
  id?: string;
  category?: string;
  status?: string;
  tenantId?: string;
  deviceId?: string;
  search?: string;
  limit?: number;
}): Promise<{ items: TaskActivityItem[]; summary: TaskActivitySummary }> {
  const qs = new URLSearchParams();
  if (params?.id) qs.set('id', params.id);
  if (params?.category && params.category !== 'all') qs.set('category', params.category);
  if (params?.status && params.status !== 'all') qs.set('status', params.status);
  if (params?.tenantId && params.tenantId !== 'all') qs.set('tenantId', params.tenantId);
  if (params?.deviceId) qs.set('deviceId', params.deviceId);
  if (params?.search) qs.set('search', params.search);
  if (params?.limit) qs.set('limit', String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return requestJson<{ items: TaskActivityItem[]; summary: TaskActivitySummary }>(`/tasks/activity${suffix}`);
}

export async function cancelDeviceTask(
  deviceId: string,
  taskId: string
): Promise<{ success: boolean; taskId?: string; status?: string; error?: string }> {
  const cleanTaskId = taskId.startsWith('at-') ? taskId.slice(3) : taskId;
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/agent-tasks/${encodeURIComponent(cleanTaskId)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

export async function updateDeviceRebootSchedule(
  id: string,
  schedule: DeviceRebootSchedule | null
): Promise<{
  success: boolean;
  schedule: DeviceRebootSchedule | null;
  next_run_at: string | null;
  last_run_at: string | null;
  summary: string | null;
  device?: Device;
  error?: string;
}> {
  return requestJson(`/devices/${encodeURIComponent(id)}/reboot-schedule`, {
    method: 'PUT',
    body: JSON.stringify(schedule),
    returnErrorPayload: true
  });
}
