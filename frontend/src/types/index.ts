export type RebootFrequency =
  | 'daily'
  | 'weekly'
  | 'biweekly'
  | 'monthly'
  | 'quarterly'
  | 'semiannual'
  | 'annually';

export type MonthlyMode = 'day_of_month' | 'nth_weekday';

export interface DeviceRebootSchedule {
  enabled: boolean;
  frequency: RebootFrequency;
  time: string;
  timezone: string;
  dayOfWeek?: number;
  anchorDate?: string;
  monthlyMode?: MonthlyMode;
  dayOfMonth?: number;
  nthWeek?: number;
  nthWeekday?: number;
  monthOfYear?: number;
  skipIfOffline?: boolean;
  onlyIfPendingReboot?: boolean;
}

export interface Device {
  id: string;
  mesh_node_id: string;
  tenant_id: string;
  tenant_name?: string;
  site_id: string;
  site_name?: string;
  hostname: string;
  os_type: 'windows' | 'linux' | 'macos';
  os_version: string;
  os_build: string;
  ip_address: string;
  public_ip?: string;
  public_ipv6?: string;
  mac_address: string;
  status: 'online' | 'offline' | 'isolated' | 'reboot_pending';
  device_role: string;
  device_role_manual?: number | boolean;
  cpu_model: string;
  cpu_cores: number;
  cpu_usage: number;
  ram_total_gb: number;
  ram_used_gb: number;
  disk_total_gb: number;
  disk_free_gb: number;
  smart_status: 'Healthy' | 'Warning' | 'Failing' | 'Unknown';
  bitlocker_status: string;
  bitlocker_key?: string;
  has_bitlocker_key?: boolean;
  manufacturer?: string;
  model?: string;
  wol_supported?: number | boolean;
  wol_status?: string;
  wol_configured_at?: string | null;
  pending_wol_task_id?: string | null;
  latest_wol_task?: {
    id: string;
    status: string;
    stdout?: string | null;
    stderr?: string | null;
    exit_code?: number | null;
    updated_at?: string | null;
  } | null;
  amt_supported?: number | boolean;
  amt_provisioned?: number | boolean;
  amt_version?: string;
  tpm_version: string;
  bios_version: string;
  serial_number: string;
  edr_name: string;
  edr_status: string;
  pending_reboot: number;
  reboot_schedule?: DeviceRebootSchedule | null;
  reboot_schedule_next_run_at?: string | null;
  reboot_schedule_last_run_at?: string | null;
  reboot_schedule_summary?: string | null;
  quarantined: number;
  intel_amt_enabled: number;
  intel_amt_reachable?: number;
  has_amt_mebx_password?: boolean;
  last_seen: string;
  created_at: string;
  enrolled_at?: string;
  policy?: Record<string, unknown>;
  laps?: LapsCredential | null;
  maintenance_until?: string | null;
  maintenance_active?: boolean;
  active_maintenance?: { title?: string; end_time: string } | null;
  warranty?: OemWarranty | null;
  mesh_server_id?: string;
  agent_privilege_mode?: 'standard_user' | 'elevated_admin' | 'system_service';
  agent_privilege_level?: 'standard_user' | 'elevated_admin' | 'system_service';
  companion_installed?: number | boolean;
  companion_deploy_pending?: number | boolean;
  agent_protocol_version?: number;
  mesh_migration_status?: string | null;
  logged_in_user?: string | null;
  agent_code_signed?: number | boolean;
  laps_account?: string;
  net_rx_mbps?: number;
  net_tx_mbps?: number;
  uptime_seconds?: number;
  hardware_details_json?: string;
  ws_connected?: number | boolean;
  agent_transport?: string;
  agent_binary_variant?: string;
  pending_patch_count?: number;
  software_count?: number;
  tags_json?: string;
  lifecycle_state?: 'active' | 'pending_offboard' | 'archived';
  tenant_lifecycle_state?: 'active' | 'pending_offboard' | 'archived';
  offboard_queued_at?: string | null;
  offboarded_at?: string | null;
  offboard_reason?: string | null;
  offboard_trigger_source?: 'explicit_device' | 'client_archived' | 'client_deleted' | null;
  offboard_laps_action_taken?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is' | null;
  resurrected_at?: string | null;
  resurrect_count?: number;
  device_scope?: string;
  itflow?: DeviceItflowStatus;
  cis_score_pct?: number | null;
  cis_last_scan_at?: string | null;
  cis_benchmark_id?: string | null;
  cis_failed_count?: number | null;
}

export interface DeviceItflowStatus {
  enabled: boolean;
  mappingEnabled: boolean;
  itflowClientId: number | null;
  itflowClientName: string | null;
  itflowAssetId: number | null;
  assetUrl: string | null;
  lastSyncedAt: string | null;
  lastError: string | null;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  contact_email: string;
  device_count: number;
  mesh_group_id?: string;
  mesh_server_id?: string;
  lifecycle_state?: 'active' | 'pending_offboard' | 'archived';
  archived_at?: string | null;
  offboard_reason?: string | null;
  offline_auto_archive_days?: number;
  is_system_sandbox?: number | boolean;
  sites?: Site[];
}

export interface Site {
  id: string;
  tenant_id: string;
  name: string;
  subnet: string;
  device_count?: number;
}

export interface ConditionAlertRule {
  conditionId: string;
  label: string;
  category: 'availability' | 'security' | 'hardware_storage' | 'specialty_network';
  enabled: boolean;
  thresholdValue: number;
  thresholdUnit: 'hours' | 'days' | 'percent' | 'cvss' | 'state';
  severity: 'info' | 'warning' | 'critical';
  sustainMinutes?: number;
  notifyWebUi: boolean;
  notifyEmail: boolean;
  createPsaTicket: boolean;
  autoResolveTicket: boolean;
  psaNoteOnUpdate?: boolean;
  psaNoteType?: 'Internal' | 'Public';
  eventIdsCsv?: string;
  eventLogName?: string;
  eventSourceFilter?: string;
  eventLevel?: string;
  customFieldKey?: string;
  customFieldOperator?: 'eq' | 'neq' | 'contains' | 'gt' | 'lt' | 'is_empty' | 'is_not_empty';
  customFieldTargetValue?: string;
  directEmailRecipients?: string[];
  directEmailUserIds?: string[];
}

export type TrayMenuItemType =
  | 'message_support'
  | 'open_url'
  | 'endpoint_status'
  | 'copy_hostname_ip'
  | 'custom_info'
  | 'separator';

export interface TrayMenuItem {
  id: string;
  label: string;
  type: TrayMenuItemType;
  action?: string;
  target?: string;
  enabled?: boolean;
}

export interface BannerConfig {
  title: string;
  body: string;
  accentColor: string;
  headerLabel: string;
  themeMode: 'inherit' | 'dark' | 'light' | 'system';
  openUrlLabel: string;
  openUrlTarget: string;
  allowAcknowledge: boolean;
  allowDismiss: boolean;
  allowSnooze: boolean;
  snoozeIntervalsMin: number[];
  allowRebootNow: boolean;
  countdownSec: number;
}

export interface BlankScreenHoldTheme {
  mode: 'black' | 'branded_message' | 'video';
  title: string;
  message: string;
  backgroundColor: string;
  accentColor: string;
  textColor: string;
  videoUrl?: string;
  videoSha256?: string;
  videoFilename?: string;
  playAudio: boolean;
  loopVideo: boolean;
  showMessageOverlay: boolean;
}

export interface Policy {
  id: string;
  name: string;
  tier: 'global' | 'quicksupport' | 'client' | 'site' | 'role' | 'device';
  target_id: string | null;
  is_active?: number | boolean;
  telemetry_interval_sec?: number;
  require_remote_consent?: number | boolean;
  consent_timeout_sec?: number;
  consent_timeout_action?: 'allow' | 'deny' | string;
  consent_skip_when_locked?: number | boolean;
  consent_skip_roles_json?: string | null;
  consent_skip_roles?: string[];
  auto_lock_on_disconnect?: number | boolean;
  chat_archive_min_role?: string;
  patch_schedule: string;
  patch_reboot_enforcement: string;
  self_healing_enabled: number;
  max_snooze_hours?: number;
  force_reboot_after_snooze?: number;
  final_countdown_sec?: number;
  laps_enabled?: number | boolean;
  laps_auto_create_account?: number | boolean;
  laps_account_name?: string;
  laps_password_mode?: 'random' | 'passphrase' | 'static';
  laps_password_length?: number;
  laps_complexity?: string;
  laps_passphrase_words?: number;
  laps_passphrase_separator?: string;
  laps_static_password?: string;
  laps_rotation_days?: number;
  laps_rotate_on_access?: number | boolean;
  laps_post_access_grace_hours?: number;
  laps_cleanup_old_account_on_rename?: 'disable' | 'delete' | 'keep';
  laps_disable_builtin_sid500_admin?: number | boolean;
  laps_offboard_explicit_device_action?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
  laps_offboard_client_archived_action?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
  laps_offboard_client_deleted_action?: 'remove_account' | 'disable_account' | 'keep_account_rotate_final' | 'keep_account_as_is';
  offboard_offline_auto_archive_days?: number;
  require_mfa_for_secrets?: number | boolean;
  telemetry_history_retention_days?: number;
  hardware_audit_enabled?: number | boolean;
  network_drift_detection_enabled?: number | boolean;
  self_healing_max_hourly_runs?: number;
  self_healing_alert_psa?: number | boolean;
  patch_ring?: 'canary' | 'pilot' | 'production' | string;
  patch_delay_days?: number;
  defender_managed?: number | boolean;
  managed_defender_enabled?: number | boolean;
  bitlocker_enforced?: number | boolean;
  bitlocker_enforcement?: number | boolean;
  backup_policy_id?: string | null;
  overrides?: string[];
  alert_rules?: ConditionAlertRule[];
  alert_rules_json?: string | null;
  tray_brand_name?: string | null;
  tray_icon_url?: string | null;
  tray_theme_mode?: 'inherit' | 'system' | 'dark' | 'light' | null;
  tray_enabled?: number | boolean;
  tray_tooltip?: string | null;
  tray_support_url?: string | null;
  tray_support_phone?: string | null;
  tray_support_email?: string | null;
  tray_menu_items?: TrayMenuItem[];
  tray_menu_items_json?: string | null;
  banner_config?: BannerConfig | null;
  banner_config_json?: string | null;
  blank_screen_theme?: BlankScreenHoldTheme | null;
  blank_screen_theme_json?: string | null;
  companion_auto_deploy?: number | boolean | null;
}

export interface EffectivePolicy {
  inheritanceChain: Array<{ tier: string; name: string }>;
  telemetryIntervalSec: number;
  requireRemoteConsent: boolean;
  consentTimeoutSec: number;
  consentTimeoutAction?: 'allow' | 'deny';
  consentSkipWhenLocked?: boolean;
  consentSkipRoles?: string[];
  autoLockOnDisconnect: boolean;
  bitlockerEnforcement?: boolean;
  patchSchedule: string;
  patchRebootEnforcement?: string;
  maxSnoozeHours?: number;
  forceRebootAfterSnooze?: boolean;
  finalCountdownSec?: number;
  lapsAccountName?: string;
  lapsAutoCreateAccount?: boolean;
  lapsPasswordMode?: 'random' | 'passphrase' | 'static';
  lapsRotationDays?: number;
  lapsCleanupOldAccountOnRename?: 'disable' | 'delete' | 'keep';
  lapsDisableBuiltinSid500Admin?: boolean;
  lapsOffboardExplicitDeviceAction?: string;
  lapsOffboardClientArchivedAction?: string;
  lapsOffboardClientDeletedAction?: string;
  offboardOfflineAutoArchiveDays?: number;
  patchRing?: 'canary' | 'pilot' | 'production';
  patchDelayDays?: number;
  managedDefenderEnabled?: boolean;
  backupPolicyId?: string | null;
  alertRules?: ConditionAlertRule[];
  trayBrandName?: string;
  trayIconUrl?: string;
  trayThemeMode?: 'system' | 'dark' | 'light';
  trayEnabled?: boolean;
  trayTooltip?: string;
  traySupportUrl?: string;
  traySupportPhone?: string;
  traySupportEmail?: string;
  trayMenuItems?: TrayMenuItem[];
  blankScreenTheme?: BlankScreenHoldTheme;
  companionAutoDeploy?: boolean;
  [key: string]: unknown;
}

export interface Patch {
  id: string;
  device_id: string;
  hostname?: string;
  title: string;
  kb_id: string;
  category: string;
  severity: string;
  status: string;
  release_date: string;
  cve_id?: string;
  cvss_score?: number;
}

export interface ScriptParameterDef {
  name: string;
  label?: string;
  type?: 'string' | 'number' | 'boolean' | 'choice' | 'select' | 'secret';
  required?: boolean;
  defaultValue?: string | number | boolean;
  default?: string;
  choices?: string[];
  options?: string[];
}

export type ApprovalMode = 'none' | 'single_super_admin' | 'multi_admin' | 'multi_super_admin';

export interface ScriptItem {
  id: string;
  name: string;
  description: string;
  language: 'powershell' | 'batch' | 'bash' | 'python';
  code: string;
  category: string;
  enabled?: number | boolean;
  required_role?: 'admin' | 'super_admin' | 'msp_super_admin' | 'technician' | 'readonly';
  os_type?: 'windows' | 'linux' | 'macos' | 'any' | 'all';
  default_run_as?: 'system' | 'user';
  parameters_json?: string | null;
  parameters_schema_json?: string | null;
  parameters_schema?: ScriptParameterDef[];
  parameters?: ScriptParameterDef[];
  timeout_sec?: number;
  is_builtin?: number | boolean;
  tenant_id?: string | null;
  custom_field_key?: string | null;
  custom_field_mode?: 'markers' | 'json' | 'regex' | 'raw' | string;
  custom_field_pattern?: string | null;
  approval_mode?: 'inherit' | ApprovalMode;
  approval_required_count?: number;
}

export type Script = ScriptItem;

export interface ScriptVersionItem {
  id: string;
  script_id: string;
  version_number: number;
  name: string;
  language: string;
  code: string;
  change_note?: string;
  created_by?: string;
  created_at: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  totalChecked: number;
  genesisHash: string | null;
  headHash: string | null;
  brokenAtSeq: number | null;
  brokenId: string | null;
  reason?: string;
  verifiedAt: string;
}

export interface AuditChainAnchor {
  id: string;
  seq_num: number;
  head_hash: string;
  total_rows: number;
  destination: string;
  status: 'anchored' | 'succeeded' | 'failed' | 'pending' | string;
  receipt_json?: string | null;
  error_message?: string | null;
  created_by: string;
  created_at: string;
}

export interface ApprovalRule {
  action_key: string;
  label: string;
  description: string;
  category: 'admin_action' | 'super_admin_only' | string;
  enabled: number | boolean;
  approval_mode: ApprovalMode;
  required_approvals: number;
  expiry_minutes: number;
  min_target_count: number;
  updated_by?: string | null;
  updated_at?: string;
}

export interface ApprovalPeerCounts {
  activeSuperAdmins: number;
  activeAdminsAndSuperAdmins?: number;
  activeAdmins?: number;
  totalEligibleAdmins?: number;
}

export interface ApprovalVote {
  userId?: string;
  user_id?: string;
  username: string;
  role?: string;
  decision?: 'approve' | 'reject' | string;
  comment?: string | null;
  decidedAt?: string;
  votedAt?: string;
  voted_at?: string;
  approved_at?: string;
}

export interface ApprovalRequest {
  id: string;
  action_key: string;
  action_label?: string;
  script_id?: string | null;
  target_summary: string;
  payload_json?: string;
  payload_sha256?: string;
  approval_mode: ApprovalMode | string;
  required_approvals: number;
  requester_user_id: string;
  requester_username: string;
  requester_role: string;
  tenant_id?: string | null;
  status: 'pending' | 'approved' | 'rejected' | 'executed' | 'expired' | 'cancelled' | 'failed' | string;
  approvals?: ApprovalVote[];
  approvals_json?: string;
  rejections?: ApprovalVote[];
  execution_result_json?: string | null;
  expires_at: string;
  created_at: string;
  executed_at?: string | null;
}

export interface ProcessTreeItem {
  pid: number;
  ppid: number;
  name: string;
  user: string;
  cpu: number;
  memoryMb: number;
  threads?: number;
  commandLine?: string;
}

export interface StartupItem {
  name: string;
  location: string;
  registryPath: string;
  command: string;
  enabled: boolean;
}

export interface SelfHealingMonitor {
  id: string;
  name: string;
  condition_type: string;
  condition_value: string;
  remediation_script_id: string;
  cooldown_min: number;
  alert_on_failure: number;
  enabled: number;
}

export interface LapsCredential {
  deviceId: string;
  accountName: string;
  previousAccountName?: string | null;
  password?: string;
  previousPassword?: string | null;
  passwordMode?: 'random' | 'passphrase' | 'static';
  autoCreateAccount?: boolean;
  sid500BuiltinDisabled?: boolean;
  cleanupOldAccountAction?: 'disable' | 'delete' | 'keep';
  expiresAt: string;
  lastRotated: string;
  autoRotateScheduled?: boolean;
  rotationPendingOnline?: boolean;
  pendingRotationReason?: string | null;
  pendingAccountName?: string | null;
  provisioned?: boolean;
  verifiedOnEndpoint?: boolean;
  error?: string;
  pushOutput?: string;
  rotationStatus?:
    | 'active'
    | 'rotated_live'
    | 'deferred_until_online'
    | 'skipped_pending_offboard'
    | 'not_provisioned'
    | 'push_failed';
}

export interface HardwareHistoryItem {
  id: string;
  device_id: string;
  change_type: string;
  description: string;
  vendor_id?: string;
  device_id_pci?: string;
  acknowledged?: number | boolean;
  acknowledged_by?: string | null;
  acknowledged_at?: string | null;
  timestamp: string;
}

export interface NetworkHistoryItem {
  id: string;
  device_id: string;
  ssid?: string;
  bssid?: string;
  local_ip?: string | null;
  public_ip?: string | null;
  gateway_ip?: string;
  gateway_mac?: string;
  subnet?: string;
  interface_name?: string;
  connection_type?: 'ethernet' | 'wifi' | 'vpn' | 'unknown' | string | null;
  approval_status?: 'unrated' | 'approved' | 'rejected' | string | null;
  approved_by?: string | null;
  approved_at?: string | null;
  connected_at: string;
  disconnected_at?: string | null;
  is_flagged_drift: number | boolean;
}

export interface ProcessItem {
  pid: number;
  name: string;
  user: string;
  cpu: number;
  memoryMb: number;
  threads: number;
}

export interface ServiceItem {
  name: string;
  displayName: string;
  status: 'Running' | 'Stopped' | 'Paused';
  startType: 'Automatic' | 'Manual' | 'Disabled';
}

export interface Settings {
  id: number;
  is_onboarded: number;
  oobe_completed?: number | boolean;
  brand_name: string;
  brand_logo_url: string;
  primary_color: string;
  glass_blur_level: string;
  custom_domain: string;
  meshcentral_url: string;
  meshcentral_api_token: string;
  meshcentral_allow_self_signed?: number | boolean;
  meshcentral_connected: number;
  smtp_host: string;
  smtp_port: number;
  smtp_user: string;
  smtp_pass: string;
  smtp_from: string;
  smtp_tls?: number | boolean;
  high_priority_email_recipients?: string;
  digest_enabled?: number | boolean;
  digest_schedule?: 'daily' | 'weekly' | string;
  digest_recipients?: string;
  digest_last_sent_at?: string | null;
  itflow_url: string;
  itflow_api_key: string;
  itflow_allow_self_signed?: number | boolean;
  psa_webhook_secret?: string;
  agent_enrollment_secret?: string;
  warranty_dell_client_id?: string;
  warranty_dell_client_secret?: string;
  warranty_dell_configured?: boolean;
  warranty_lenovo_api_key?: string;
  warranty_lenovo_configured?: boolean;
  warranty_hp_api_key?: string;
  warranty_hp_api_secret?: string;
  warranty_hp_configured?: boolean;
  warranty_ms_tenant_id?: string;
  warranty_ms_client_id?: string;
  warranty_ms_client_secret?: string;
  warranty_ms_configured?: boolean;
  cve_nvd_api_key?: string;
  cve_nvd_api_key_configured?: boolean;
  oidc_enabled: number;
  oidc_issuer_url: string;
  oidc_client_id: string;
  oidc_client_secret?: string;
  patch_auto_approve_third_party?: number | boolean;
  patch_canary_delay_days?: number;
  code_signing_url?: string;
  code_signing_api_key?: string;
  code_signing_enabled?: number | boolean;
  code_signing_auth_mode?: 'none' | 'bearer' | 'x_api_key' | 'custom_header';
  code_signing_custom_header?: string;
  code_signing_timeout_ms?: number;
  code_signing_allow_self_signed?: number | boolean;
  code_signing_auto_resign_on_update?: number | boolean;
  code_signing_sign_scripts?: number | boolean;
  code_signing_sign_agents?: number | boolean;
  code_signing_sign_assemblies?: number | boolean;
  code_signing_sign_ms2_binary?: number | boolean;
  code_signing_strict_verify?: number | boolean;
  enabled_modules?: Record<string, boolean>;
  enabled_modules_json?: string | null;
  amt_mps_fqdn?: string;
  amt_mps_port?: number;
  amt_mps_tls_cert_pem?: string;
  amt_mps_tls_key?: string;
  has_amt_mps_tls_key?: boolean;
  amt_randomize_mebx_passwords?: number | boolean;
  installer_download_role?: string;
  installer_require_ticket?: number | boolean;
  installer_gui_style?: 'modern_glass' | 'silent_headless' | 'native_ms2';
  installer_service_name?: string;
  installer_welcome_text?: string;
  session_recording_enabled?: number | boolean;
  session_recording_retention_days?: number;
  session_recording_quality?: string;
  session_recording_visual_indicator?: number | boolean;
  session_recording_stealth_for_techs?: number | boolean;
  session_idle_timeout_min?: number;
  maintenance_auto_clear_hours?: number;
  mesh_sync_enabled?: number | boolean;
  mesh_client_delete_action?: string;
  mesh_external_delete_prompt?: string | number;
  theme_mode?: 'system' | 'dark' | 'light';
  tray_theme_mode?: 'system' | 'dark' | 'light';
  quicksupport_enabled?: number | boolean;
  quicksupport_custom_domain?: string;
  quicksupport_url_path?: string;
  quicksupport_require_tech_code?: number | boolean;
  tls_mode?: 'reverse_proxy' | 'letsencrypt' | 'self_signed';
  reverse_proxy_type?: 'nginx' | 'npm' | 'caddy' | 'traefik' | 'cloudflare';
  letsencrypt_email?: string;
  tls_cert_pin_enabled?: number | boolean;
  tls_cert_pin_sha256?: string;
  tls_cert_pin_backup_sha256?: string;
  update_channel?: 'stable' | 'alpha';
  installed_version?: string;
  installed_commit?: string;
  db_schema_version?: number;
  update_auto_backup?: number | boolean;
  update_auto_rollback?: number | boolean;
  update_auto_push_agents?: number | boolean;
  update_notify_webui?: number | boolean;
  update_notify_email?: number | boolean;
  update_create_psa_ticket?: number | boolean;
  backup_schedule_enabled?: number | boolean;
  backup_schedule_frequency?: 'hourly' | 'daily' | 'weekly';
  backup_schedule_time?: string;
  backup_retention_count?: number;
  backup_max_storage_mb?: number;
  backup_include_branding?: number | boolean;
  backup_include_mesh_config?: number | boolean;
  backup_encryption_enabled?: number | boolean;
  backup_encryption_passphrase?: string;
  backup_key_acknowledged?: number | boolean;
  backup_offsite_enabled?: number | boolean;
  backup_offsite_provider?: 's3' | 'backblaze_b2' | 'b2' | 'minio' | 'sftp' | 'smb' | string;
  backup_offsite_endpoint?: string;
  backup_offsite_region?: string;
  backup_offsite_bucket?: string;
  backup_offsite_access_key?: string;
  backup_offsite_secret_key?: string;
  itflow_enabled?: number | boolean;
  itflow_setup_completed?: number | boolean;
  itflow_sync_interval_min?: number;
  itflow_last_asset_sync_at?: string | null;
  itflow_last_asset_sync_summary?: string | null;
  itflow_config_json?: string;
  siem_enabled?: number | boolean;
  siem_endpoint_url?: string;
  siem_auth_header?: string;
  siem_auth_header_configured?: boolean;
  siem_format?: 'json' | 'cef' | 'splunk_hec';
  siem_allow_self_signed?: number | boolean;
  audit_anchor_enabled?: number | boolean;
  audit_anchor_url?: string;
  audit_anchor_auth?: string;
  audit_anchor_auth_configured?: boolean;
  audit_anchor_interval_min?: number;
  last_audit_anchor_at?: string | null;
  last_audit_anchor_hash?: string | null;
  last_audit_anchor_seq?: number | null;
  last_audit_anchor_status?: string | null;
  passkeys_enabled?: number | boolean;
  h264_streaming_enabled?: number | boolean;
  media_hw_accel_mode?: 'auto' | 'disabled' | 'vaapi' | 'nvenc' | 'qsv';
  media_preferred_codec?: 'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg';
  oidc_stepup_acr_values?: string;
  scim_enabled?: number | boolean;
  scim_token_configured?: boolean;
  scim_token_prefix?: string | null;
  scim_token_created_at?: string | null;
  scim_default_role?: string;
  scim_default_tenant_id?: string | null;
}

export type SystemSettings = Settings;

export interface AppNotification {
  id: string;
  type: string;
  title: string;
  message: string;
  severity: 'info' | 'warning' | 'error' | 'critical' | 'danger';
  actions_json?: string | null;
  is_read: number | boolean;
  created_at: string;
}

export interface CustomFieldDefinition {
  id: string;
  key: string;
  label: string;
  category: string;
  field_type: 'text' | 'number' | 'dropdown' | 'multiselect' | 'secret' | 'date' | 'ip' | 'checkbox' | 'url';
  scope: 'device' | 'tenant' | 'site';
  options?: string | null;
  description?: string | null;
  current_value?: string | null;
  value_updated_at?: string | null;
  has_secret?: boolean;
  revealed?: boolean;
}

export interface MaintenanceWindow {
  id: string;
  device_id?: string | null;
  tenant_id?: string | null;
  title: string;
  start_time: string;
  end_time: string;
  is_active: number;
  suppress_alerts: number;
}

export interface ChatMessage {
  id: string;
  device_id: string;
  sender: string;
  sender_role: 'technician' | 'end_user' | 'system';
  message: string;
  read_status: number;
  created_at: string;
  attachment_name?: string | null;
  attachment_mime?: string | null;
  attachment_size?: number | null;
  attachment_data_path?: string | null;
  attachment_kind?: 'image' | 'file' | 'screenshot' | null;
  attachment_url?: string | null;
}

export interface ChatTypingPreview {
  deviceId: string;
  sender: string;
  text: string;
  active: boolean;
  ts?: number;
}

export interface SessionRecording {
  id: string;
  device_id: string;
  hostname?: string;
  tenant_id?: string | null;
  tenant_name?: string | null;
  technician: string;
  duration_sec: number;
  file_path: string;
  video_path?: string | null;
  mime_type?: string;
  file_size_bytes?: number;
  file_size_mb: number;
  sha256_hash?: string | null;
  is_ghost_session: number | boolean;
  has_video?: boolean;
  video_base64?: string;
  created_at: string;
}

export interface OemWarranty {
  device_id: string;
  serial_number: string;
  manufacturer: string;
  purchase_date?: string | null;
  warranty_expiration?: string | null;
  service_level?: string | null;
  status: string;
  source?: string | null;
  provider?: string | null;
  notes?: string | null;
  vendor?: string | null;
  vendor_display_name?: string | null;
  portal_url?: string | null;
  portal_serial_injected?: boolean;
  lookup_supported?: boolean;
  last_checked: string;
}

export interface EventLogItem {
  id: number;
  timeGenerated: string;
  source: string;
  eventId: number;
  level: 'Critical' | 'Error' | 'Warning' | 'Information';
  channel: string;
  message: string;
}

export interface SmartGroupRule {
  field: string;
  op?: '=' | '!=' | '>' | '<' | '>=' | '<=' | 'contains' | 'not_contains' | string;
  operator?: 'eq' | 'neq' | 'contains' | 'gt' | 'lt' | 'in' | string;
  value: string | number | boolean;
}

export interface SmartGroup {
  id: string;
  name: string;
  description?: string;
  tenant_id?: string | null;
  criteria_json: string;
  criteria?: Record<string, unknown>;
  matchedCount?: number;
  matchedDeviceIds?: string[];
  created_at: string;
}

export interface SoftwareItem {
  id: string;
  device_id: string;
  name: string;
  version: string;
  publisher?: string;
  install_date?: string;
  cve_count: number;
  highest_cvss: number;
  /** CVE IDs (or OSV IDs when no CVE exists), highest CVSS first. */
  cve_list?: string[];
  cve_details?: SoftwareCveDetail[];
  /** checked: OSV.dev was queried (0 CVEs = none known); not_checked: pending or inconclusive; unsupported: no OSV data for this OS. */
  cve_check_status?: 'checked' | 'not_checked' | 'unsupported';
  cve_check_note?: string | null;
  cve_checked_at?: string | null;
  cve_ecosystem?: string | null;
  source_name?: string | null;
  auto_patchable: number | boolean;
  package_manager?: string | null;
  uninstall_command?: string | null;
  available_version?: string | null;
  update_provider?: 'winget' | 'choco' | 'apt' | 'dnf' | 'brew' | 'apk' | 'pacman' | string | null;
  silent_uninstall_supported?: number | boolean;
  cve_source?: 'osv' | 'nvd' | 'osv+nvd' | string | null;
  kev_count?: number;
}

export interface SoftwareCveDetail {
  id: string;
  cves: string[];
  cvss: number | null;
  cvss_version: string | null;
  severity: string | null;
  summary: string;
  kev?: boolean;
  source?: string;
}

export interface DeviceCveStatus {
  enabled: boolean;
  source: 'OSV.dev' | 'NIST NVD + CISA KEV' | 'OSV.dev + NVD' | string;
  supported: boolean;
  osLabel: string;
  ecosystems: string[];
  reason: string | null;
  lastCheckedAt: string | null;
  counts: { checked: number; vulnerable: number; notChecked: number; unsupported: number; total: number };
  queued: boolean;
  running: boolean;
  offline: boolean;
  offlineUntil: string | null;
  lastError: string | null;
  lastResult: { status: string; message: string; finishedAt: string } | null;
}

export interface GuestAccessGrant {
  id: string;
  vendor_name: string;
  contact_email?: string;
  temp_username: string;
  temp_password?: string;
  device_ids: string[];
  can_remote_screen: boolean | number;
  can_ghost_session: boolean | number;
  can_view_telemetry: boolean | number;
  can_view_hardware: boolean | number;
  can_view_custom_fields: boolean | number;
  can_run_scripts: boolean | number;
  expires_at: string;
  created_at: string;
  status: 'active' | 'expired' | 'revoked';
  is_expired?: boolean;
}

export interface RbacUser {
  id: string;
  username: string;
  email: string;
  role: 'super_admin' | 'technician' | 'client_admin' | 'msp_super_admin' | 'senior_tech' | 'support_tech' | 'auditor' | string;
  tenant_id?: string | null;
  tenant_name?: string | null;
  custom_role_id?: string | null;
  custom_role_name?: string | null;
  totp_enabled?: number | boolean;
  totp_confirmed?: boolean;
  has_local_password?: boolean;
  sso_only?: boolean;
  oidc_issuer?: string | null;
  /** 1 when a super admin set the role by hand, so SSO groups do not change it. */
  role_manual?: number | boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface RemediationLog {
  id: string;
  monitor_id: string;
  monitor_name: string;
  device_id: string;
  hostname: string;
  script_id: string;
  status: string;
  output: string;
  executed_at: string;
}

export interface DeviceNote {
  id: string;
  device_id: string;
  author: string;
  content: string;
  is_pinned: number | boolean;
  created_at: string;
}

export type SpecialtyApplianceType =
  | 'firewall'
  | 'switch'
  | 'wap'
  | 'ups'
  | 'nas'
  | 'printer'
  | 'oob_bmc'
  | 'nvr_camera'
  | 'voip_pbx'
  | 'env_sensor'
  | 'pos_kiosk'
  | 'wan_ssl_probe'
  | string;

export interface NetworkAppliance {
  id: string;
  tenant_id: string;
  tenant_name?: string;
  site_id: string;
  site_name?: string;
  name: string;
  appliance_type: SpecialtyApplianceType;
  vendor_model: string;
  ip_address: string;
  public_ip?: string;
  public_ipv6?: string;
  mac_address: string;
  snmp_version: string;
  integration_protocol?: string;
  vendor_api_endpoint?: string | null;
  vendor_api_token_masked?: string | null;
  probe_device_id: string;
  probe_hostname: string;
  status: 'online' | 'warning' | 'critical' | 'offline' | 'Healthy' | 'Warning';
  uptime_days: number;
  latency_ms: number;
  packet_loss_pct: number;
  cpu_pct: number;
  memory_pct: number;
  metrics: Record<string, string | number>;
  alert_summary?: string | null;
  last_polled: string;
  relay_device_id?: string | null;
  redfish_enabled?: number | boolean;
  redfish_url?: string;
  redfish_username?: string;
  has_redfish_password?: boolean;
  redfish_metrics?: {
    model?: string;
    powerState?: string;
    inspectedAt?: string;
    biosVersion?: string;
    cpuCount?: number | string;
    memoryGib?: number | string;
    serialNumber?: string;
    virtualMedia?: { image?: string; inserted?: boolean };
    [key: string]: unknown;
  };
}

export interface TopologyLink {
  id: string;
  tenant_id?: string;
  tenantId?: string;
  source_device_id?: string | null;
  sourceDeviceId?: string | null;
  source_name?: string;
  sourceName?: string;
  source_ip?: string;
  sourceIp?: string;
  source_port?: string;
  sourcePort?: string;
  target_name?: string;
  targetName?: string;
  target_ip?: string;
  targetIp?: string;
  target_mac?: string;
  targetMac?: string;
  target_port?: string;
  targetPort?: string;
  protocol: string;
  vlan?: number | null;
  speed_mbps?: number | null;
  speedMbps?: number | null;
  discovered_via_relay_id?: string | null;
  discoveredViaRelayId?: string | null;
}

export interface RelayDeviceCandidate {
  id: string;
  tenantId: string;
  siteId?: string | null;
  hostname: string;
  osType: string;
  ipAddress: string;
  status: string;
  wsConnected: boolean;
}

export interface RelayConfigurationResponse {
  tenants: Array<{
    id: string;
    name: string;
    primaryRelayDeviceId: string | null;
    fallbackRelayDeviceId: string | null;
    primaryRelay: RelayDeviceCandidate | null;
    fallbackRelay: RelayDeviceCandidate | null;
    resolved: {
      relayDeviceId: string | null;
      hostname?: string;
      slot: string;
      online: boolean;
      failoverUsed: boolean;
    };
  }>;
  sites: Array<{
    id: string;
    tenantId: string;
    name: string;
    subnet: string;
    primaryRelayDeviceId: string | null;
    fallbackRelayDeviceId: string | null;
    primaryRelay: RelayDeviceCandidate | null;
    fallbackRelay: RelayDeviceCandidate | null;
    resolved: {
      relayDeviceId: string | null;
      hostname?: string;
      slot: string;
      online: boolean;
      failoverUsed: boolean;
    };
  }>;
  candidates: RelayDeviceCandidate[];
}

export interface DeviceRelayAssignments {
  deviceId: string;
  isAssigned: boolean;
  bindings: Array<{
    scopeType: 'tenant' | 'site';
    scopeId: string;
    scopeName: string;
    tenantId: string;
    role: 'primary' | 'fallback';
  }>;
  summaryLabel: string;
}

export interface WakeChainStage {
  tier: number;
  name: string;
  protocol: string;
  relayHost: string;
  targetEndpoint: string;
  status: 'success' | 'escalated' | 'skipped';
  latencyMs: number;
  detail: string;
}

export interface WakeOnLanResult {
  success: boolean;
  targetDeviceId?: string;
  targetHostname: string;
  targetIp?: string;
  targetMac: string;
  tenantName?: string;
  siteName?: string;
  newStatus?: string;
  verifiedOnline?: boolean;
  bootTarget?: string;
  tieredStrategy: {
    tier1_current_subnet_relays: number;
    tier2_historical_subnets: number;
    tier3_amt_fallback: boolean;
  };
  dispatchedRelays: string[];
  stages?: WakeChainStage[];
  confirmationWindowSec: number;
  verificationMode: string;
}

export interface RemoteSessionDescriptor {
  success: boolean;
  sessionId: string;
  deviceId: string;
  hostname: string;
  osType: 'windows' | 'linux' | 'macos';
  mode: 'kvm' | 'ghost' | 'amt_kvm' | 'amt_sol';
  monitor: number;
  displayDriver: string;
  sessionIsolation: string;
  /** Not set by the client: there is no audio support, and resolution comes from the stream frames. */
  audioPipeline?: string;
  resolution?: string;
  transport?: 'native_wss' | 'amt_kvm' | 'amt_sol';
  nativeWssConnected?: boolean;
  mediaWsPath?: string | null;
  shareLinkSource?: string;
  error?: string | null;
  serverUrl?: string | null;
  recordingEnabled?: boolean;
  recordingPaused?: boolean;
  recordingId?: string | null;
  visualIndicator?: boolean;
  stealthForTechs?: boolean;
  consentRequired?: boolean;
  timeoutSec?: number;
  timeoutAction?: 'allow' | 'deny' | string;
  displays?: Array<{ index: number; name?: string; width?: number; height?: number; primary?: boolean }>;
  activeMonitorIndex?: number;
  userInterference: string;
}

export interface SigningStageReport {
  stepNumber: number;
  component: string;
  description: string;
  status: 'signed' | 'verified' | 'bypassed' | 'unreachable';
  sha256: string;
  timestampAuthority: string;
  durationMs: number;
}

export interface QuickSupportSession {
  id: string;
  device_id?: string | null;
  session_code: string;
  client_name: string;
  tenant_id?: string;
  mesh_server_id?: string;
  status:
    | 'waiting'
    | 'pending'
    | 'connected'
    | 'active'
    | 'elevated'
    | 'promoted_permanent'
    | 'installed_permanent'
    | 'ended'
    | 'expired'
    | 'closed';
  privilege_level: 'standard_user' | 'elevated_admin' | 'system_service' | 'uac_pending' | 'elevation_pending' | 'pending_offline';
  platform: 'windows' | 'linux' | 'macos';
  hostname?: string;
  username?: string;
  code_signed: number | boolean;
  expires_at: string;
  created_at: string;
}

export interface BackupCompatibilityReport {
  status: 'exact_match' | 'older_db_auto_migratable' | 'newer_db_warning';
  backupSchemaVersion: number;
  targetSoftwareSchemaVersion: number;
  backupAppVersion: string;
  targetAppVersion: string;
  backupGitCommit: string;
  canRestoreCleanly: boolean;
  requiresAdminResolution: boolean;
  message: string;
  resolutionOptions: Array<{
    id: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import' | 'cancel';
    label: string;
    description: string;
    recommended?: boolean;
  }>;
}

export interface SystemBackupItem {
  id: string;
  filename: string;
  file_path: string;
  size_bytes: number;
  trigger_type: 'manual' | 'scheduled' | 'pre-update' | 'pre-restore' | 'uploaded';
  app_version: string;
  git_commit: string;
  db_schema_version: number;
  sha256_hash: string;
  includes_branding: number | boolean;
  includes_mesh_config: number | boolean;
  encrypted?: number | boolean;
  offsite_synced?: number | boolean;
  offsite_location?: string;
  notes?: string;
  created_at: string;
  compatibility?: BackupCompatibilityReport;
}

export interface BreakGlassRecoveryEntry {
  deviceId: string;
  hostname: string;
  tenantName: string;
  siteName: string;
  lifecycleState: string;
  serialNumber: string;
  osVersion: string;
  lapsAccountName: string;
  currentLapsPassword: string;
  previousLapsAccountName: string | null;
  previousLapsPassword: string | null;
  bitlockerRecoveryKey: string;
  bitlockerStatus: string;
  sid500BuiltinDisabled: boolean;
  lastRotated: string;
  offboardedAt: string | null;
}

export interface AgentUpdatePolicy {
  id: string;
  scope_tier: 'global' | 'client' | 'site' | 'device';
  target_id: string | null;
  target_name?: string | null;
  mode: 'auto_immediate' | 'scheduled_window' | 'manual_only' | 'pinned';
  update_tray: boolean;
  auto_rollback: boolean;
  allow_newer_agents: boolean;
  pinned_version: string | null;
  window_days: string[];
  window_start_utc: string;
  window_end_utc: string;
  updated_at?: string;
}

export interface AgentFleetUpdateItem {
  id: string;
  hostname: string;
  tenant_id: string | null;
  tenant_name: string;
  site_id: string | null;
  site_name: string | null;
  os_type: string;
  status: string;
  ws_connected: boolean;
  companion_installed: boolean;
  agent_version: string | null;
  tray_version: string | null;
  protocol_version: number;
  agent_binary_variant: string | null;
  target_version?: string | null;
  compatibility: 'up_to_date' | 'update_available' | 'forward_compat' | 'legacy_compat' | 'unsupported' | 'unknown';
  compatible: boolean;
  update_eligible: boolean;
  artifact_available: boolean;
  effective_policy: AgentUpdatePolicy;
  last_ota_status: string | null;
  last_ota_at: string | null;
  last_ota_error: string | null;
  last_seen: string | null;
}

export type AgentFamily = 'windows' | 'linux' | 'macos';
export type AgentSlotChannel = 'stable' | 'alpha';

export interface AgentReleaseCandidate {
  version: string;
  commit: string | null;
  releaseTag: string;
  publishedAt: string;
  downloadUrl: string;
  sha256Url: string | null;
  minSupportedAgentVersion: string;
  channel: AgentSlotChannel;
}

export interface AgentAtRiskDevice {
  id: string;
  hostname: string;
  tenantName: string;
  osType: string;
  status: string;
  companionVersion: string | null;
  protocolVersion: number;
  riskType: 'below_min_supported' | 'unknown_version' | 'legacy_protocol';
  riskLevel: 'critical' | 'warning';
  reason: string;
}

export interface AgentUpdatePreflight {
  scope: AgentFamily | 'server';
  minSupportedAgentVersion: string;
  targetVersion: string;
  totalDevices: number;
  atRiskCount: number;
  criticalCount: number;
  warningCount: number;
  offlineCount: number;
  unmigratedDevicesCount?: number;
  atRiskDevices: AgentAtRiskDevice[];
}

export interface AgentSlotStatusView {
  family: AgentFamily;
  label: string;
  channel: AgentSlotChannel;
  installedVersion: string | null;
  installedCommit: string | null;
  source: 'slot_github' | 'slot_upload' | 'slot_local' | 'bundled' | 'legacy_cache' | 'missing';
  releaseTag: string | null;
  installedAt: string | null;
  filesCount: number;
  hasOverride: boolean;
  hasRollback: boolean;
  bundledAvailable: boolean;
  canLocalCompile: boolean;
  latestAvailable: AgentReleaseCandidate | null;
  latestReleaseTag: string | null;
  pendingCiBuild: boolean;
  pendingReleaseTag: string | null;
  updateAvailable: boolean;
  alignment?: {
    status:
      | 'no_remote_bundle'
      | 'remote_older_than_installed'
      | 'remote_ahead_of_server'
      | 'update_ready'
      | 'newer_not_matching_server'
      | 'installed_behind_server'
      | 'up_to_date';
    headline: string;
    detail: string;
    matchesServer: boolean;
    remoteVsInstalled: 'newer' | 'same' | 'older' | 'unknown';
    remoteVsServer?: 'ahead' | 'same' | 'behind' | 'unknown';
    canOfferPrimaryUpdate: boolean;
  };
  preflight: AgentUpdatePreflight;
}

export interface GitHubCatalogError {
  kind: 'rate_limit' | 'network' | 'http_error';
  message: string;
  resetAt: string | null;
  status: number | null;
  authenticated: boolean;
}

export interface AgentSlotsOverview {
  deploymentMode: 'docker' | 'bare_metal';
  dockerAgentUpdatesSupported: boolean;
  serverVersion: string;
  serverChannel?: 'stable' | 'alpha';
  serverCommit?: string;
  minSupportedAgentVersion: string;
  upstreamSource: 'github_live' | 'disk_cache' | 'none';
  catalogFetchedAt?: string | null;
  catalogError?: GitHubCatalogError | null;
  slots: Record<AgentFamily, AgentSlotStatusView>;
}

export interface UpdaterStatus {
  channel: 'stable' | 'alpha';
  deploymentMode?: 'docker' | 'bare_metal';
  upstreamSource?: string;
  upstreamError?: GitHubCatalogError | null;
  dockerPullInstructions?: string | null;
  dockerImageRef?: string | null;
  stableMatchesAlpha?: boolean;
  canRollback?: boolean;
  lastCompletedUpdate?: {
    id: string;
    from_version: string;
    to_version: string;
    from_commit: string;
    to_commit: string;
    backup_id?: string | null;
    executed_at: string;
  } | null;
  serverCompatibility?: {
    serverVersion: string;
    protocolVersion: number;
    supportedProtocolVersions: number[];
    minSupportedAgentVersion: string;
  };
  serverPreflight?: AgentUpdatePreflight;
  installedVersion: string;
  installedCommit: string;
  installedSchemaVersion: number;
  targetSoftwareSchemaVersion: number;
  dbNewerThanSoftware: boolean;
  updateAvailable: boolean;
  latestStable: {
    version: string;
    tag: string;
    commitSha: string;
    dockerTag?: string;
    publishedAt: string;
    schemaVersion: number;
    title: string;
    releaseNotes: string;
  };
  latestAlpha: {
    sha: string;
    date: string;
    author: string;
    message: string;
    schemaVersion: number;
  };
  stableReleases: Array<{
    version: string;
    tag: string;
    commitSha: string;
    dockerTag?: string;
    publishedAt: string;
    schemaVersion: number;
    title: string;
    releaseNotes: string;
  }>;
  pendingAlphaCommits: Array<{
    sha: string;
    date: string;
    author: string;
    message: string;
    schemaVersion: number;
  }>;
  allRecentCommits: Array<{
    sha: string;
    date: string;
    author: string;
    message: string;
    schemaVersion: number;
  }>;
  canSwitchAlphaToStable: boolean;
  alphaToStableBlockReason: string | null;
  preferences: {
    autoBackup: boolean;
    autoRollback: boolean;
    autoPushAgents?: boolean;
    notifyWebUi: boolean;
    notifyEmail: boolean;
    createPsaTicket: boolean;
  };
  history: Array<{
    id: string;
    channel: string;
    from_version: string;
    to_version: string;
    from_commit: string;
    to_commit: string;
    status: 'completed' | 'rolled_back' | 'failed';
    backup_id?: string | null;
    error_log?: string | null;
    release_notes?: string | null;
    executed_at: string;
  }>;
}




export interface UserPreferences {
  themeMode: 'system' | 'dark' | 'light';
  remoteQualityMaxWidth: 3840 | 1920 | 1280;
  remoteQualityLevel: 90 | 80 | 75 | 55;
  remoteFps: 60 | 30 | 15 | 8 | 4;
  remoteLockFps: boolean;
  remoteCodec: 'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg';
  remoteCursorStyle: 'crosshair' | 'arrow' | 'dot' | 'none';
  remoteShowRemoteCursor: boolean;
  remoteAutoLockDefault: 'policy' | 'on' | 'off';
}

export interface ChatArchiveSummary {
  id: string;
  device_id: string;
  cleared_by: string;
  cleared_at: string;
  started_at: string | null;
  ended_at: string | null;
  message_count: number;
}

export interface ChatArchiveDetail extends ChatArchiveSummary {
  messages: ChatMessage[];
}

export interface AuthUser {
  id: string;
  username: string;
  email: string;
  role: 'msp_super_admin' | 'super_admin' | 'admin' | 'technician' | 'senior_tech' | 'support_tech' | 'client_admin' | 'auditor' | string;
  tenant_id: string | null;
  totp_enabled: boolean;
  totp_confirmed?: boolean;
  custom_role_id?: string | null;
  custom_role_name?: string | null;
  permissions?: string[];
  preferences?: UserPreferences;
}

export interface AuthStatusResponse {
  initialized: boolean;
  authenticated: boolean;
  user: AuthUser | null;
  mfaVerified: boolean;
  mfaVerifiedUntil: string | null;
  isOnboarded: boolean;
  oidcEnabled: boolean;
  authMethod?: 'password' | 'oidc' | 'passkey' | null;
  mfaEnrollmentOnly?: boolean;
  passkeysEnabled?: boolean;
  userPasskeyCount?: number;
  h264StreamingEnabled?: boolean;
  mediaHwAccelMode?: string;
  mediaPreferredCodec?: string;
  enabled_modules?: Record<string, boolean>;
  branding: {
    brand_name: string;
    brand_logo_url: string;
    primary_color: string;
    theme_mode: 'system' | 'dark' | 'light';
  };
}

export interface PublicPortalConfig {
  brand_name: string;
  brand_logo_url: string;
  primary_color: string;
  glass_blur_level: string;
  theme_mode: 'system' | 'dark' | 'light';
  quicksupport_enabled: boolean;
  quicksupport_url_path: string;
  quicksupport_custom_domain: string;
  quicksupport_brand_name?: string;
  quicksupport_icon_url?: string;
  quicksupport_theme_mode?: 'system' | 'dark' | 'light';
  quicksupport_require_tech_code?: boolean;
  code_signing_enabled: boolean;
  tlsPinnedPubKey?: string;
  tlsAllowSelfSigned?: boolean;
  enabled_modules?: Record<string, boolean>;
}

export interface ScheduledAutomation {
  id: string;
  name: string;
  description: string;
  script_id: string;
  script_name?: string;
  cron_expr?: string;
  cron_expression?: string;
  target_type: 'all' | 'tenant' | 'site' | 'smart_group' | 'device' | string;
  target_id?: string | null;
  run_as: 'system' | 'user';
  params?: Record<string, string>;
  missed_run_catchup?: number | boolean;
  enabled: number | boolean;
  last_run_at?: string | null;
  next_run_at?: string | null;
  last_status?: string | null;
  run_count?: number;
  created_by?: string;
  created_at: string;
}

export interface SoftwarePackage {
  id: string;
  name: string;
  vendor: string;
  version: string;
  platform?: string;
  os_type?: string;
  package_type?: string;
  package_manager?: string;
  package_identifier: string;
  install_args?: string;
  uninstall_args?: string;
  installer_url?: string | null;
  sha256_hash?: string | null;
  category: string;
  is_required_baseline?: number | boolean;
  created_at: string;
}

export interface SoftwareDeployment {
  id: string;
  package_id: string;
  package_name: string;
  device_id: string;
  hostname: string;
  action: 'install' | 'upgrade' | 'uninstall';
  status: string;
  exit_code?: number | null;
  output: string;
  triggered_by: string;
  created_at: string;
  completed_at?: string | null;
}

export interface KbBlacklistEntry {
  id: string;
  kb_or_pkg_id: string;
  kb_id?: string;
  platform: string;
  reason: string;
  tenant_id?: string | null;
  created_by: string;
  created_at: string;
}

export interface AlertIncident {
  id: string;
  tenant_id?: string | null;
  tenant_name?: string | null;
  device_id?: string | null;
  appliance_id?: string | null;
  entity_name: string;
  condition_id: string;
  title: string;
  detail: string;
  severity: 'info' | 'warning' | 'critical' | string;
  status: 'open' | 'acknowledged' | 'snoozed' | 'resolved';
  assigned_to?: string | null;
  acknowledged_by?: string | null;
  snoozed_until?: string | null;
  psa_ticket_id?: string | null;
  psa_ticket_number?: string | null;
  occurrence_count?: number;
  triggered_at: string;
  last_seen_at?: string;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
}

export interface NotificationChannel {
  id: string;
  name: string;
  channel_type: 'slack' | 'teams' | 'discord' | 'pagerduty' | 'webhook';
  webhook_url?: string;
  signing_secret?: string;
  routing_key?: string;
  min_severity: string;
  tenant_id?: string | null;
  events: string[];
  enabled: boolean;
  last_triggered_at?: string | null;
  last_status?: string | null;
  created_at: string;
}

export interface DocumentationArticle {
  id: string;
  tenant_id?: string | null;
  tenant_name?: string | null;
  device_id?: string | null;
  category: string;
  title: string;
  content_markdown: string;
  tags: string[];
  is_pinned: boolean;
  linked_script_id?: string | null;
  linked_script_name?: string | null;
  has_encrypted_secrets?: boolean;
  secrets?: Array<{ label: string; value: string }>;
  version?: number;
  author: string;
  last_edited_by?: string | null;
  updated_at: string;
  created_at: string;
}

export interface PsaIntegration {
  id: string;
  name: string;
  provider: 'itflow' | 'halopsa' | 'connectwise' | 'autotask' | 'syncro' | 'zammad' | 'generic_webhook';
  base_url: string;
  client_id?: string;
  has_api_key?: boolean;
  api_key?: string;
  client_secret?: string;
  default_board: string;
  auto_sync_tickets: boolean;
  auto_sync_assets: boolean;
  auto_close_on_resolve?: number | boolean;
  enabled: boolean;
  last_synced_at?: string | null;
  last_status?: string | null;
  created_at: string;
}

export interface PsaTimeEntry {
  id: string;
  ticket_id: string;
  technician: string;
  minutes_spent?: number;
  minutes?: number;
  billable: number | boolean;
  work_type: string;
  notes: string;
  created_at: string;
}

export interface BackupPolicy {
  id: string;
  name: string;
  tenant_id?: string | null;
  engine: 'restic' | 'borg' | 'vss_wbadmin' | 'timemachine' | string;
  repository_url?: string;
  target_repo?: string;
  schedule_cron: string;
  include_paths_json?: string;
  exclude_paths_json?: string;
  retention_days: number;
  enabled: number | boolean;
  created_at: string;
}

export interface DeviceBackupJob {
  id: string;
  policy_id?: string | null;
  device_id: string;
  hostname?: string;
  engine: string;
  status: string;
  snapshot_id: string;
  bytes_processed?: number;
  output?: string;
  started_at?: string;
  completed_at?: string | null;
}

export interface CustomRole {
  id: string;
  name: string;
  description: string;
  base_tier?: string;
  permissions: string[];
  is_system: boolean;
  created_at: string;
}

export interface ScopedApiKey {
  id: string;
  name: string;
  role: string;
  key_prefix: string;
  scopes: string[];
  tenant_id?: string | null;
  created_by: string;
  expires_at?: string | null;
  last_used_at?: string | null;
  revoked_at?: string | null;
  revoked: boolean;
  created_at: string;
}

export interface ActiveAuthSession {
  sessionPrefix: string;
  userId: string;
  username: string;
  role: string;
  ipAddress: string | null;
  userAgent: string | null;
  mfaVerified: boolean;
  createdAt: string;
  expiresAt: string;
}

export interface AuditLogRecord {
  id: string;
  username: string;
  device_id?: string | null;
  hostname?: string | null;
  action: string;
  details: string;
  timestamp: string;
}

export interface TelemetryVolumeSnapshot {
  mount: string;
  label?: string;
  totalGb: number;
  freeGb: number;
  usedPct: number;
}

export interface TelemetryUptimeSegment {
  state: 'online' | 'offline' | 'no_data';
  start: string;
  end: string;
  durationMs: number;
  actualStart?: string;
  actualEnd?: string;
  actualDurationMs?: number;
}

export interface TelemetryOfflineInterval {
  start: string;
  end: string;
}

export interface TelemetryNicSnapshot {
  name: string;
  mac?: string;
  connected: boolean;
  rxMbps: number;
  txMbps: number;
}

export interface TelemetryKnownNic {
  name: string;
  mac?: string;
  connected?: boolean;
  ipv4?: string;
  ipv6?: string;
}

export interface TelemetryHistoryPoint {
  recorded_at: string;
  cpu_usage: number;
  ram_used_gb: number;
  ram_total_gb: number;
  ram_used_pct: number;
  disk_used_pct: number;
  disk_free_gb: number;
  disk_total_gb: number;
  net_rx_mbps: number;
  net_tx_mbps: number;
  net_total_mbps: number;
  volumes?: TelemetryVolumeSnapshot[];
  nics?: TelemetryNicSnapshot[];
}

export interface TelemetrySeriesStats {
  current: number;
  avg: number;
  max: number;
  min: number;
}

export interface TelemetryHistoryResponse {
  deviceId: string;
  range: string;
  sampleCount: number;
  retentionDays?: number;
  windowStart?: string;
  windowEnd?: string;
  gapThresholdMs?: number;
  uptimePct?: number | null;
  uptimeSegments?: TelemetryUptimeSegment[];
  offlineIntervals?: TelemetryOfflineInterval[];
  knownNics?: TelemetryKnownNic[];
  current: {
    cpu_usage: number;
    ram_used_gb: number;
    ram_total_gb: number;
    ram_used_pct: number;
    disk_free_gb: number;
    disk_total_gb: number;
    disk_used_pct: number;
    net_rx_mbps: number;
    net_tx_mbps: number;
    uptime_seconds: number;
    logged_in_user: string;
    last_seen: string;
  } | null;
  summary: {
    cpu: TelemetrySeriesStats;
    ramPct: TelemetrySeriesStats;
    ramUsedGb: TelemetrySeriesStats;
    diskUsedPct: TelemetrySeriesStats;
    netMbps: TelemetrySeriesStats;
  };
  points: TelemetryHistoryPoint[];
}

export interface DeviceHardwareDetails {
  deviceId: string;
  hostname: string;
  status: string;
  system: {
    manufacturer: string;
    model: string;
    serialNumber: string;
    uuid: string;
    motherboardVendor: string;
    motherboardName: string;
    motherboardSerial: string;
    biosVendor: string;
    biosVersion: string;
    biosDate: string;
    tpmVersion: string;
    chassisType?: number;
    chassisLabel?: string;
    hasBattery?: boolean | null;
    isVirtualMachine?: boolean | null;
    isHypervisorHost?: boolean | null;
    hypervisorVendor?: string;
    osProductType?: string;
  };
  cpu: {
    model: string;
    physicalCores: number | null;
    logicalCores: number;
    maxClockMhz: number | null;
    usagePct: number;
  };
  memory: {
    totalGb: number;
    usedGb: number;
    usedPct: number;
    modules: Array<{
      slot?: string;
      capacityGb?: number;
      speedMhz?: number;
      manufacturer?: string;
      partNumber?: string;
    }>;
  };
  storage: {
    totalGb: number;
    freeGb: number;
    smartStatus: string;
    encryptionStatus: string;
    physicalDisks: Array<{
      name?: string;
      model?: string;
      manufacturer?: string;
      serialNumber?: string;
      firmwareVersion?: string;
      sizeGb?: number;
      interfaceType?: string;
      busType?: string;
      mediaType?: string;
      status?: string;
      operationalStatus?: string;
    }>;
    volumes: Array<{
      mount?: string;
      label?: string;
      filesystem?: string;
      totalGb?: number;
      freeGb?: number;
      usedPct?: number;
      bitlockerStatus?: string;
      protectionStatus?: string;
      encryptionPercentage?: number | null;
      hasRecoveryKey?: boolean;
    }>;
  };
  gpus: Array<{
    name?: string;
    vendor?: string;
    vramMb?: number | null;
    vramUsedMb?: number | null;
    sharedVramUsedMb?: number | null;
    usagePct?: number | null;
    temperatureC?: number | null;
    cores?: number | null;
    driverVersion?: string;
    status?: string;
  }>;
  mediaCapabilities?: {
    online: boolean;
    cpuCores: number;
    videoEncoders: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }>;
    videoDecoders?: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean; backend?: string }>;
    probedAt: string | null;
  };
  network: {
    primaryIp: string;
    primaryMac: string;
    publicIp?: string;
    publicIpv6?: string;
    netRxMbps: number;
    netTxMbps: number;
    adapters: Array<{ name?: string; mac?: string; ipv4?: string; ipv6?: string; connected?: boolean }>;
  };
  os: {
    osType: string;
    osVersion: string;
    osBuild: string;
    uptimeSeconds: number;
    loggedInUser: string;
    pendingReboot: boolean;
    lastSeen: string;
  };
  lastHardwareScanAt?: string | null;
}

export type DeviceFilterOperator =
  | 'contains'
  | 'not_contains'
  | 'is'
  | 'is_not'
  | 'starts_with'
  | 'ends_with'
  | 'gt'
  | 'gte'
  | 'lt'
  | 'lte'
  | 'is_empty'
  | 'is_not_empty';

export interface DeviceFilterRule {
  id?: string;
  field: string;
  operator: DeviceFilterOperator;
  value: string;
}

export interface DeviceFilterOptions {
  roles: string[];
  osVersions: string[];
  users: string[];
  softwareNames: string[];
  customFields: Array<{
    key: string;
    label: string;
    field_type: string;
    options?: string | null;
  }>;
}

export type DeviceSortKey =
  | 'status'
  | 'hostname'
  | 'device_role'
  | 'tenant_name'
  | 'site_name'
  | 'logged_in_user'
  | 'ip_address'
  | 'public_ip'
  | 'os_version'
  | 'cpu_usage'
  | 'ram_used_gb'
  | 'edr_status'
  | 'last_seen';

export interface DeviceQueryRequest {
  tenantId?: string;
  siteId?: string;
  deviceRole?: string;
  status?: string;
  lifecycleState?: string;
  search?: string;
  smartGroupId?: string;
  combinator?: 'AND' | 'OR';
  filters?: Array<{ field: string; operator: string; value: string }>;
  sortBy?: DeviceSortKey;
  sortDir?: 'asc' | 'desc';
}

export interface DevicesPresetFilter {
  tenantId?: string;
  siteId?: string;
  deviceRole?: string;
  status?: string;
  smartGroup?: string;
  lifecycleView?: 'active' | 'pending_offboard' | 'archived';
  extraFilter?: DeviceFilterRule;
}

export interface PsaTicketNote {
  id: string;
  ticket_id: string;
  author: string;
  note_type: 'Internal' | 'Public' | string;
  body: string;
  time_worked_sec: number;
  synced_external: number | boolean;
  external_reply_id?: string | null;
  created_at: string;
}

export interface ItflowClientRecord {
  client_id: number;
  client_name: string;
  client_type?: string;
  client_website?: string;
  client_notes?: string;
  primary_location_name?: string;
  primary_contact_email?: string;
}

export interface ItflowLocationRecord {
  location_id: number;
  location_name: string;
  location_client_id: number;
  location_address?: string;
  location_city?: string;
  location_state?: string;
  location_zip?: string;
  location_primary?: number;
}

export interface ItflowTenantMappingSuggestion {
  tenant_id: string;
  tenant_name: string;
  tenant_contact_email?: string;
  device_count: number;
  sites: Array<{ id: string; name: string }>;
  existing_mapping: {
    itflow_client_id: number | null;
    itflow_client_name: string | null;
    itflow_default_location_id: number | null;
    sync_enabled: boolean;
    synced_asset_count: number;
  } | null;
  suggested_client_id: number | null;
  suggested_client_name: string | null;
  confidence: number;
  match_reason: string;
}

export interface GlobalSearchHit {
  kind: 'device' | 'tenant' | 'site' | 'appliance' | 'vm' | 'ticket' | 'doc';
  id: string;
  title: string;
  subtitle: string;
  status?: string;
  os_type?: string;
  ip_address?: string;
  tenant_id?: string;
  tenant_name?: string;
  site_name?: string;
  matchedField: string;
  matchedValue: string;
  matchType: 'exact' | 'prefix' | 'contains' | 'fuzzy';
  score: number;
}

export interface GlobalSearchResponse {
  query: string;
  exactMatches: GlobalSearchHit[];
  similarMatches: GlobalSearchHit[];
  totalDevicesMatched: number;
  totalEntitiesMatched: number;
}

export interface UserPasskey {
  id: string;
  name: string;
  deviceType: string;
  backedUp: boolean;
  transports: string[];
  lastUsedAt: string | null;
  createdAt: string;
}

export interface ScimConfig {
  enabled: boolean;
  tokenConfigured: boolean;
  tokenPrefix: string;
  tokenCreatedAt: string | null;
  defaultRole: string;
  defaultTenantId: string | null;
  userCount: number;
  disabledUserCount: number;
  groupCount: number;
}

export interface ScimGroupSummary {
  id: string;
  display_name: string;
  external_id: string | null;
  updated_at: string;
  member_count: number;
}

export interface ScimConfigResponse {
  success: boolean;
  config: ScimConfig;
  groups: ScimGroupSummary[];
}

export interface CisCheckResult {
  id: string;
  run_id: string;
  device_id: string;
  control_id: string;
  title: string;
  section: string;
  level: number;
  status: 'pass' | 'fail' | 'warn' | 'na' | string;
  observed_value: string;
  expected_value: string;
  remediation_hint: string;
}

export interface CisScanRun {
  id: string;
  device_id: string;
  benchmark_id: string;
  benchmark_version: string;
  os_family: string;
  status: 'queued' | 'completed' | 'failed' | string;
  total_checks: number;
  passed_checks: number;
  failed_checks: number;
  warn_checks: number;
  skipped_checks?: number;
  score_pct: number | null;
  triggered_by: string;
  started_at: string;
  completed_at: string | null;
  error_message?: string | null;
}

export interface DeviceCisResponse {
  success?: boolean;
  summary: {
    cis_score_pct: number | null;
    cis_last_scan_at: string | null;
    cis_benchmark_id: string | null;
    cis_failed_count: number | null;
  } | null;
  latestRun: CisScanRun | null;
  latestCompletedRun: CisScanRun | null;
  checks: CisCheckResult[];
  history: CisScanRun[];
}

export interface FleetCisSummary {
  success?: boolean;
  totalDevices: number;
  scannedDevices: number;
  averageScorePct: number | null;
  passingDevices: number;
  devices: Array<{
    id: string;
    hostname: string;
    os_type: string;
    tenant_id: string;
    cis_score_pct: number | null;
    cis_last_scan_at: string | null;
    cis_benchmark_id: string | null;
    cis_failed_count: number | null;
  }>;
}

export interface JitElevationGrant {
  id: string;
  device_id: string;
  tenant_id: string;
  target_username: string;
  os_family: string;
  duration_minutes: number;
  reason: string;
  requested_by: string;
  approved_by?: string | null;
  approval_request_id?: string | null;
  status: 'pending_dispatch' | 'active' | 'revoking' | 'revoked' | 'expired' | 'failed' | string;
  was_already_admin?: number | boolean;
  expires_at: string;
  activated_at?: string | null;
  revoked_at?: string | null;
  revoked_by?: string | null;
  revoke_reason?: string | null;
  last_error?: string | null;
  created_at: string;
}

export interface JitEligibleUser {
  username: string;
  fullName?: string;
  uid?: number;
}

export interface MeshMigrationQueueItem {
  device_id: string;
  mesh_node_id: string;
  tenant_id?: string | null;
  hostname?: string;
  os_type?: string;
  status: 'pending_online' | 'deploying' | 'completed' | 'failed' | 'cancelled' | string;
  attempts: number;
  last_attempt_at?: string | null;
  last_error?: string | null;
  created_by?: string | null;
  created_at: string;
  updated_at: string;
}
