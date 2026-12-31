import type {
  NetworkAppliance,
  SigningStageReport,
  DocumentationArticle,
  PsaIntegration,
  PsaTimeEntry,
  BackupPolicy,
  DeviceBackupJob,
  AuditLogRecord,
  PsaTicketNote,
  ItflowClientRecord,
  ItflowLocationRecord,
  ItflowTenantMappingSuggestion
} from '../../types/index.js';
import { API_BASE, requestJson } from './client.js';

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
): Promise<{ success: boolean; ticket?: Record<string, unknown>; error?: string }> {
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
  options: Record<string, unknown>;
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
  siteMappings: Array<Record<string, unknown>>;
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
  allowSelfSigned?: boolean;
  syncIntervalMin?: number;
  options?: Record<string, unknown>;
}): Promise<{ success: boolean; config?: Record<string, unknown>; mfaRequired?: boolean; error?: string }> {
  return requestJson('/itflow/config', {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}


export async function applyItflowMappings(data: {
  assignments: Array<Record<string, unknown>>;
  url?: string;
  apiKey?: string;
  allowSelfSigned?: boolean;
  markSetupCompleted?: boolean;
  triggerInitialSync?: boolean;
}): Promise<{
  success: boolean;
  mappingResult?: { assetsMovedDeletedOld?: number; [key: string]: unknown };
  syncResult?: Record<string, unknown>;
  mfaRequired?: boolean;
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
  itflow?: import('../../types/index.js').DeviceItflowStatus;
}> {
  return requestJson(`/devices/${encodeURIComponent(deviceId)}/itflow-sync`, {
    method: 'POST',
    returnErrorPayload: true
  });
}

export async function testSmtp(data: {
  host: string;
  port: number;
  user?: string;
  pass?: string;
  from: string;
  to?: string;
  tls?: boolean;
  secure?: boolean;
  verifyOnly?: boolean;
}): Promise<{
  success: boolean;
  mode?: 'verify' | 'send';
  recipient?: string;
  latencyMs?: number;
  message: string;
  error?: string;
}> {
  const { secure, tls, ...rest } = data;
  const resolvedTls = tls !== undefined ? tls : secure;
  return requestJson('/smtp/test', {
    method: 'POST',
    body: JSON.stringify({
      ...rest,
      ...(resolvedTls !== undefined ? { tls: Boolean(resolvedTls) } : {})
    }),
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

export async function fetchTopology(tenantId?: string): Promise<{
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
  const qs =
    tenantId && tenantId !== 'all' ? `?tenantId=${encodeURIComponent(tenantId)}` : '';
  return requestJson(`/discovery/topology${qs}`);
}

export async function triggerTopologyScan(
  options?:
    | string
    | {
        subnet?: string;
        probeHost?: string;
        tenantId?: string;
        relayDeviceId?: string;
      },
  probeHost?: string
): Promise<{
  success: boolean;
  discoveredHosts?: unknown[];
  scannedSubnets?: string[];
  mode?: string;
  relayHostname?: string | null;
  message?: string;
  error?: string;
}> {
  const payload =
    typeof options === 'object' && options !== null
      ? options
      : { subnet: options, probeHost };
  return requestJson('/discovery/scan', {
    method: 'POST',
    body: JSON.stringify(payload),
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
  tenantId?: string;
}): Promise<{ success: boolean; id: string; error?: string }> {
  return requestJson('/discovery/ports', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function fetchNetworkAppliances(tenantId?: string): Promise<NetworkAppliance[]> {
  const qs =
    tenantId && tenantId !== 'all' ? `?tenantId=${encodeURIComponent(tenantId)}` : '';
  return requestJson<NetworkAppliance[]>(`/discovery/appliances${qs}`);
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

export async function deleteNetworkAppliance(id: string): Promise<{ success: boolean; error?: string }> {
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
}): Promise<{ success: boolean; id: string; reachable?: boolean; sync?: Record<string, unknown>; error?: string }> {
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

export async function extractProxyTlsPin(urlOrHost?: string): Promise<{
  success: boolean;
  pin?: string;
  subject?: string;
  issuer?: string;
  validTo?: string;
  daysRemaining?: number | null;
  authorized?: boolean;
  host?: string;
  port?: number;
  error?: string;
}> {
  return requestJson('/proxy-tls/extract-pin', {
    method: 'POST',
    body: JSON.stringify({ urlOrHost }),
    returnErrorPayload: true
  });
}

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
  updates: Record<string, unknown>
): Promise<{ success: boolean; article?: DocumentationArticle; mfaRequired?: boolean; error?: string }> {
  return requestJson(`/documentation/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
    returnErrorPayload: true
  });
}

export async function deleteDocumentationArticle(id: string): Promise<{ success: boolean; error?: string }> {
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

export async function deletePsaIntegration(id: string): Promise<{ success: boolean; error?: string }> {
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

export async function deleteTicketTimeEntry(entryId: string): Promise<{ success: boolean; error?: string }> {
  return requestJson(`/psa/time-entries/${encodeURIComponent(entryId)}`, {
    method: 'DELETE',
    returnErrorPayload: true
  });
}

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

export async function deleteBackupPolicy(id: string): Promise<{ success: boolean; error?: string }> {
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
  const res = await requestJson<AuditLogRecord[] | { logs?: AuditLogRecord[] }>(`/audit-logs/export?${params.toString()}`);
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

export async function verifyAuditLogChain(): Promise<import('../../types/index.js').AuditVerifyResult & { success: boolean }> {
  return requestJson('/audit-logs/verify');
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
  links: import('../../types/index.js').TopologyLink[];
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
): Promise<{ success: boolean; snapshot?: Record<string, unknown>; error?: string }> {
  return requestJson(`/network-appliances/${encodeURIComponent(id)}/redfish/inspect`, {
    method: 'POST',
    body: JSON.stringify({}),
    returnErrorPayload: true
  });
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

export async function fetchShadowItDetections(tenantId?: string): Promise<Array<Record<string, unknown>>> {
  const qs = tenantId && tenantId !== 'all' ? `?tenant_id=${encodeURIComponent(tenantId)}` : '';
  return requestJson(`/shadow-it${qs}`);
}

export async function scanShadowIt(tenantId?: string): Promise<{ scannedDevices: number; flaggedCount: number; detections: Array<Record<string, unknown>> }> {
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

export async function fetchQbrSchedules(): Promise<Array<Record<string, unknown>>> {
  return requestJson('/reports/qbr/schedules');
}

export async function createQbrSchedule(data: {
  tenant_id?: string;
  recipients_csv: string;
  frequency: 'weekly' | 'monthly' | 'quarterly';
}): Promise<{ success: boolean; schedule?: Record<string, unknown>; error?: string }> {
  return requestJson('/reports/qbr/schedules', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteQbrSchedule(id: string): Promise<{ success: boolean; error?: string }> {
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

export async function fetchBackupStorageTargets(
  tenantId?: string
): Promise<Array<{ id: string; name?: string; target_type?: string; [key: string]: unknown }>> {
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
}): Promise<{ success: boolean; target?: Record<string, unknown>; error?: string }> {
  return requestJson('/backup-storage-targets', {
    method: 'POST',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function deleteBackupStorageTarget(id: string): Promise<{ success: boolean; error?: string }> {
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
): Promise<{ targetName?: string; snapshots: Array<Record<string, unknown>>; rawOutput?: string; error?: string }> {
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

export async function getScimConfig(): Promise<import('../../types/index.js').ScimConfigResponse> {
  return requestJson('/scim/config');
}

export async function updateScimConfig(data: {
  enabled?: boolean;
  defaultRole?: string;
  defaultTenantId?: string | null;
}): Promise<{
  success: boolean;
  config?: import('../../types/index.js').ScimConfig;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson('/scim/config', {
    method: 'PUT',
    body: JSON.stringify(data),
    returnErrorPayload: true
  });
}

export async function rotateScimToken(): Promise<{
  success: boolean;
  rawToken?: string;
  tokenPrefix?: string;
  createdAt?: string;
  config?: import('../../types/index.js').ScimConfig;
  mfaRequired?: boolean;
  error?: string;
}> {
  return requestJson('/scim/token/rotate', {
    method: 'POST',
    body: '{}',
    returnErrorPayload: true
  });
}
