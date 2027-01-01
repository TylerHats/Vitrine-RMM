import React, { useState, useEffect, useCallback, useRef } from 'react';
import { ArrowRight, Copy, Sliders, Edit3, X, Clock, KeyRound, ShieldCheck, Database, Zap, Plus, Trash2, Bell, AlertCircle, Upload, Monitor } from 'lucide-react';
import { Policy, Device, Tenant, ConditionAlertRule, BackupPolicy, AuthUser, TrayMenuItem, TrayMenuItemType, BannerConfig, BlankScreenHoldTheme, RbacUser, CustomFieldDefinition, CustomRole } from '../types/index.js';
import {
  fetchPolicies,
  updatePolicy,
  createPolicy,
  clonePolicy,
  deletePolicy,
  evaluatePolicyConditions,
  fetchEffectiveDevicePolicy,
  fetchBackupPolicies,
  uploadPolicyTrayIcon,
  uploadPolicyHoldThemeVideo,
  deletePolicyHoldThemeVideo,
  fetchUsers,
  fetchCustomFields,
  fetchCustomRoles
} from '../services/api.js';
import { hasPermission } from '../utils/permissions.js';
import { sanitizeSafeUrl, sanitizeHttpUrl } from '../utils/urlSafety.js';
import { formatPolicyTier, formatLapsOffboardAction } from '../utils/displayFormatters.js';
import { DEFAULT_ENABLED_MODULES, type EnabledModulesMap } from '../utils/modules.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { MfaChallengeModal } from '../components/MfaChallengeModal.js';
import { IconCropModal } from '../components/IconCropModal.js';
import { SortableTh, useTableSort } from '../utils/tableSort.js';

const POLICY_OVERRIDE_SECTIONS: ReadonlyArray<{
  id: string;
  label: string;
  cols: readonly string[];
}> = [
  { id: 'telemetry_patch', label: 'Telemetry & Patch Window', cols: ['telemetry_interval_sec', 'patch_schedule'] },
  {
    id: 'patch_security_backup',
    label: 'Patch Ring, Security & Backup',
    cols: ['patch_ring', 'patch_delay_days', 'backup_policy_id', 'defender_managed', 'bitlocker_enforced']
  },
  {
    id: 'remote_consent',
    label: 'Remote Access, Consent & Chat Archives',
    cols: [
      'require_remote_consent',
      'consent_timeout_sec',
      'consent_timeout_action',
      'consent_skip_when_locked',
      'consent_skip_roles_json',
      'auto_lock_on_disconnect',
      'chat_archive_min_role'
    ]
  },
  {
    id: 'reboot_snooze',
    label: 'Reboot Snooze & Force Timer',
    cols: ['patch_reboot_enforcement', 'max_snooze_hours', 'force_reboot_after_snooze', 'final_countdown_sec']
  },
  {
    id: 'laps_offboarding',
    label: 'LAPS & Offboarding',
    cols: [
      'laps_enabled',
      'laps_account_name',
      'laps_auto_create_account',
      'laps_password_mode',
      'laps_passphrase_words',
      'laps_passphrase_separator',
      'laps_static_password',
      'laps_password_length',
      'laps_complexity',
      'laps_rotation_days',
      'laps_rotate_on_access',
      'laps_post_access_grace_hours',
      'laps_cleanup_old_account_on_rename',
      'laps_disable_builtin_sid500_admin',
      'laps_offboard_explicit_device_action',
      'laps_offboard_client_archived_action',
      'laps_offboard_client_deleted_action',
      'offboard_offline_auto_archive_days'
    ]
  },
  { id: 'mfa_secrets', label: 'MFA for Secrets', cols: ['require_mfa_for_secrets'] },
  {
    id: 'telemetry_audit',
    label: 'Telemetry Retention & Drift Audit',
    cols: ['telemetry_history_retention_days', 'hardware_audit_enabled', 'network_drift_detection_enabled']
  },
  {
    id: 'self_healing',
    label: 'Self-Healing Circuit Breaker',
    cols: ['self_healing_enabled', 'self_healing_max_hourly_runs', 'self_healing_alert_psa']
  },
  {
    id: 'tray_branding',
    label: 'System Tray & Branding',
    cols: [
      'tray_brand_name',
      'tray_icon_url',
      'tray_theme_mode',
      'tray_enabled',
      'tray_tooltip',
      'tray_support_url',
      'tray_support_phone',
      'tray_support_email',
      'tray_menu_items_json',
      'companion_auto_deploy'
    ]
  },
  { id: 'interactive_banner', label: 'Interactive Banner & Hold Theme', cols: ['banner_config_json', 'blank_screen_theme_json'] },
  { id: 'alert_rules', label: 'Condition Alert Rules', cols: ['alert_rules_json'] }
];

const POLICY_OVERRIDE_COL_TO_SECTION = new Map<string, string>();
for (const sec of POLICY_OVERRIDE_SECTIONS) {
  for (const c of sec.cols) POLICY_OVERRIDE_COL_TO_SECTION.set(c, sec.id);
}

interface PoliciesViewProps {
  devices: Device[];
  tenants?: Tenant[];
  currentUser?: AuthUser | null;
  enabledModules?: EnabledModulesMap;
}

interface InheritanceNode {
  tier: string;
  name: string;
}

interface EffectivePolicy {
  inheritanceChain: InheritanceNode[];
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
  companionAutoDeploy?: boolean;
}

const DEFAULT_TRAY_MENU_ITEMS: TrayMenuItem[] = [
  { id: 'msg-support', label: 'Message IT Support', type: 'message_support', target: '', enabled: true },
  { id: 'tray-support', label: 'Open Support Portal', type: 'open_url', target: '', enabled: true },
  { id: 'copy-info', label: 'Copy Device Name & IP', type: 'copy_hostname_ip', target: '', enabled: true },
  { id: 'sep-1', label: '---', type: 'separator', enabled: true },
  { id: 'status', label: 'Endpoint Status', type: 'endpoint_status', target: '', enabled: true }
];

const VALID_TRAY_ITEM_TYPES = new Set<TrayMenuItemType>([
  'message_support',
  'open_url',
  'endpoint_status',
  'copy_hostname_ip',
  'custom_info',
  'separator'
]);

const LEGACY_TRAY_ACTION_MAP: Record<string, TrayMenuItemType> = {
  open_url: 'open_url',
  open_support_ticket: 'message_support',
  request_remote_help: 'message_support',
  show_device_info: 'endpoint_status',
  copy_hostname: 'copy_hostname_ip',
  custom_message: 'custom_info'
};

function normalizeTrayMenuItem(raw: Partial<TrayMenuItem> & { action?: string }, idx: number): TrayMenuItem {
  const mappedType =
    typeof raw.type === 'string' && VALID_TRAY_ITEM_TYPES.has(raw.type as TrayMenuItemType)
      ? (raw.type as TrayMenuItemType)
      : LEGACY_TRAY_ACTION_MAP[String(raw.action || '')] || 'custom_info';
  return {
    id: String(raw.id || `tray-item-${idx + 1}`),
    label: mappedType === 'separator' ? '---' : String(raw.label || ''),
    type: mappedType,
    ...(raw.target !== undefined ? { target: raw.target } : {}),
    enabled: raw.enabled !== false
  };
}

function parseTrayMenuItemsFromPolicy(p: Policy | null): TrayMenuItem[] | null {
  if (!p) return null;
  if (Array.isArray(p.tray_menu_items)) {
    return p.tray_menu_items.map((item, idx) => normalizeTrayMenuItem(item, idx));
  }
  if (typeof p.tray_menu_items_json === 'string' && p.tray_menu_items_json.trim() !== '') {
    try {
      const parsed = JSON.parse(p.tray_menu_items_json);
      if (Array.isArray(parsed)) {
        return parsed
          .filter((item): item is Partial<TrayMenuItem> & { action?: string } => Boolean(item && typeof item === 'object'))
          .map((item, idx) => normalizeTrayMenuItem(item, idx));
      }
    } catch {
      // Fall back when tray menu JSON is invalid
    }
  }
  return null;
}

function parseDirectEmailsCsv(raw: string): string[] {
  return raw
    .split(/[,;\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseSnoozeCsv(raw: string): number[] {
  return raw
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isFinite(n) && n >= 5);
}

function parseHoldThemeFromPolicy(p: Policy | null): BlankScreenHoldTheme | null {
  if (!p) return null;
  if (p.blank_screen_theme && typeof p.blank_screen_theme === 'object') {
    return p.blank_screen_theme;
  }
  if (typeof p.blank_screen_theme_json === 'string' && p.blank_screen_theme_json.trim() !== '') {
    try {
      const parsed = JSON.parse(p.blank_screen_theme_json);
      if (parsed && typeof parsed === 'object') {
        return parsed as BlankScreenHoldTheme;
      }
    } catch {
      // Ignore malformed hold theme JSON
    }
  }
  return null;
}

export const PoliciesView: React.FC<PoliciesViewProps> = ({
  devices,
  tenants = [],
  currentUser,
  enabledModules = DEFAULT_ENABLED_MODULES
}) => {
  const canWritePolicies = hasPermission(currentUser, 'policies:write');
  const trayIconInputRef = useRef<HTMLInputElement | null>(null);
  const [cropPolicyIconFile, setCropPolicyIconFile] = useState<File | null>(null);
  const [uploadingTrayIcon, setUploadingTrayIcon] = useState(false);
  const [trayIconStatus, setTrayIconStatus] = useState<string | null>(null);
  const holdThemeVideoInputRef = useRef<HTMLInputElement | null>(null);
  const [uploadingHoldVideo, setUploadingHoldVideo] = useState(false);
  const [holdVideoStatus, setHoldVideoStatus] = useState<string | null>(null);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const policySort = useTableSort<'tier' | 'name' | 'telemetry' | 'snooze' | 'reboot'>();
  const [backupPolicies, setBackupPolicies] = useState<BackupPolicy[]>([]);
  const [usersList, setUsersList] = useState<RbacUser[]>([]);
  const [customFieldDefs, setCustomFieldDefs] = useState<CustomFieldDefinition[]>([]);
  const [customRoles, setCustomRoles] = useState<CustomRole[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>(devices[0]?.id || '');
  const [effectivePolicy, setEffectivePolicy] = useState<EffectivePolicy | null>(null);
  const [editingPolicy, setEditingPolicy] = useState<Policy | null>(null);
  const [enabledSections, setEnabledSections] = useState<Record<string, boolean>>({});
  const [cloningPolicy, setCloningPolicy] = useState<Policy | null>(null);
  const [cloneName, setCloneName] = useState('');
  const [cloneTier, setCloneTier] = useState<'client' | 'site' | 'role' | 'device'>('client');
  const [cloneTargetId, setCloneTargetId] = useState('');
  const [cloneBusy, setCloneBusy] = useState(false);
  const [cloneError, setCloneError] = useState<string | null>(null);
  const [directEmailDrafts, setDirectEmailDrafts] = useState<Record<string, string>>({});
  const [snoozeCsvDraft, setSnoozeCsvDraft] = useState<string | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [listNotice, setListNotice] = useState<{ text: string; isError?: boolean } | null>(null);
  const [createPolicyError, setCreatePolicyError] = useState<string | null>(null);
  const [mfaRetryAction, setMfaRetryAction] = useState<'save' | 'create' | null>(null);
  const [evaluatingConditions, setEvaluatingConditions] = useState(false);
  const [evalSummaryMsg, setEvalSummaryMsg] = useState<string | null>(null);

  const handleEvaluateConditionsNow = async () => {
    setEvaluatingConditions(true);
    setEvalSummaryMsg(null);
    try {
      const res = await evaluatePolicyConditions();
      if (res.success) {
        setEvalSummaryMsg(
          `✓ Evaluated ${res.evaluatedDevices} endpoint(s) & ${res.evaluatedAppliances} appliance(s): ${res.triggeredConditions.length} condition(s) matched → ${res.webUiNotificationsCreated} alert(s), ${res.emailsDispatched} email(s), and ${res.psaTicketsCreated} support ticket(s) created.`
        );
      }
    } finally {
      setEvaluatingConditions(false);
    }
  };

  const handleUpdateAlertRule = (index: number, patch: Partial<ConditionAlertRule>) => {
    if (!editingPolicy) return;
    const currentRules = [...(editingPolicy.alert_rules || [])];
    if (!currentRules[index]) return;
    currentRules[index] = { ...currentRules[index], ...patch };
    setEditingPolicy({ ...editingPolicy, alert_rules: currentRules });
  };

  const getEditingTrayItems = (pol: Policy): TrayMenuItem[] => {
    const parsed = parseTrayMenuItemsFromPolicy(pol);
    if (parsed !== null) return parsed;
    return pol.tier === 'global' ? DEFAULT_TRAY_MENU_ITEMS.map((item) => ({ ...item })) : [];
  };

  const handleUpdateTrayMenuItem = (index: number, patch: Partial<TrayMenuItem>) => {
    if (!editingPolicy) return;
    const items = getEditingTrayItems(editingPolicy);
    if (!items[index]) return;
    items[index] = { ...items[index], ...patch };
    setEditingPolicy({ ...editingPolicy, tray_menu_items: items });
  };

  const handleAddTrayMenuItem = () => {
    if (!editingPolicy) return;
    const items = getEditingTrayItems(editingPolicy);
    items.push({
      id: `tray-${Date.now()}`,
      label: 'Custom Support Link',
      type: 'open_url',
      target: editingPolicy.tray_support_url || '',
      enabled: true
    });
    setEditingPolicy({ ...editingPolicy, tray_menu_items: items });
  };

  const handleRemoveTrayMenuItem = (index: number) => {
    if (!editingPolicy) return;
    const items = getEditingTrayItems(editingPolicy).filter((_, i) => i !== index);
    setEditingPolicy({ ...editingPolicy, tray_menu_items: items });
  };

  const DEFAULT_BANNER_CFG: BannerConfig = {
    title: 'IT Maintenance & System Update Notice',
    body: 'Critical security updates have been staged on this endpoint. Save any open work and restart when convenient.',
    accentColor: '#38bdf8',
    headerLabel: 'IT Support Notification',
    themeMode: 'inherit',
    openUrlLabel: 'Open Details',
    openUrlTarget: '',
    allowAcknowledge: true,
    allowDismiss: true,
    allowSnooze: true,
    snoozeIntervalsMin: [15, 30, 60, 120, 240],
    allowRebootNow: true,
    countdownSec: 300
  };
  const getEditingBannerCfg = (pol: Policy): BannerConfig => ({
    ...DEFAULT_BANNER_CFG,
    ...(pol.banner_config || {}),
    snoozeIntervalsMin:
      Array.isArray(pol.banner_config?.snoozeIntervalsMin) && pol.banner_config.snoozeIntervalsMin.length > 0
        ? pol.banner_config.snoozeIntervalsMin
        : DEFAULT_BANNER_CFG.snoozeIntervalsMin
  });
  const handleUpdateBannerCfg = (patch: Partial<BannerConfig>) => {
    if (!editingPolicy) return;
    setEditingPolicy({
      ...editingPolicy,
      banner_config: { ...getEditingBannerCfg(editingPolicy), ...patch }
    });
  };
  const [trayPreviewToast, setTrayPreviewToast] = useState<string | null>(null);
  const [bannerPreviewMode, setBannerPreviewMode] = useState<'notice' | 'reboot_prompt'>('reboot_prompt');

  const DEFAULT_HOLD_THEME: BlankScreenHoldTheme = {
    mode: 'branded_message',
    title: 'Remote Maintenance in Progress',
    message: 'Your IT administrator is currently working on this system. Screen input and display are temporarily hidden.',
    backgroundColor: '#0b1120',
    accentColor: '#3b82f6',
    textColor: '#f8fafc',
    playAudio: false,
    loopVideo: true,
    showMessageOverlay: true
  };
  const getEditingHoldTheme = (pol: Policy): BlankScreenHoldTheme => {
    const existing = parseHoldThemeFromPolicy(pol);
    return {
      ...DEFAULT_HOLD_THEME,
      ...(existing || {})
    };
  };
  const handleUpdateHoldTheme = (patch: Partial<BlankScreenHoldTheme>) => {
    if (!editingPolicy) return;
    const nextTheme: BlankScreenHoldTheme = { ...getEditingHoldTheme(editingPolicy), ...patch };
    const nextOv = Array.from(new Set([...(editingPolicy.overrides || []), 'blank_screen_theme_json']));
    setEditingPolicy({
      ...editingPolicy,
      overrides: nextOv,
      blank_screen_theme: nextTheme,
      blank_screen_theme_json: JSON.stringify(nextTheme)
    });
  };
  const handleClearHoldThemeOverride = () => {
    if (!editingPolicy || editingPolicy.tier === 'global') return;
    setEditingPolicy({
      ...editingPolicy,
      overrides: (editingPolicy.overrides || []).filter((k) => k !== 'blank_screen_theme_json'),
      blank_screen_theme: null,
      blank_screen_theme_json: null
    });
  };
  const handleHoldVideoFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (holdThemeVideoInputRef.current) holdThemeVideoInputRef.current.value = '';
    if (!file || !editingPolicy) return;
    if (file.size > 25 * 1024 * 1024) {
      setHoldVideoStatus('Video clip must be 25 MB or smaller.');
      return;
    }
    setUploadingHoldVideo(true);
    setHoldVideoStatus(null);
    try {
      const res = await uploadPolicyHoldThemeVideo(editingPolicy.id, file);
      if (res.success && res.blank_screen_theme) {
        const nextOv = Array.from(new Set([...(editingPolicy.overrides || []), 'blank_screen_theme_json']));
        setEditingPolicy((prev) =>
          prev
            ? {
                ...prev,
                overrides: nextOv,
                blank_screen_theme: res.blank_screen_theme || prev.blank_screen_theme,
                blank_screen_theme_json: res.blank_screen_theme ? JSON.stringify(res.blank_screen_theme) : prev.blank_screen_theme_json
              }
            : prev
        );
        setHoldVideoStatus(`Uploaded ${res.videoFilename || file.name} (${((res.sizeBytes || file.size) / (1024 * 1024)).toFixed(2)} MB)`);
      } else {
        setHoldVideoStatus(res.error || 'Failed to upload Hold Theme video.');
      }
    } catch {
      setHoldVideoStatus('Failed to upload Hold Theme video.');
    } finally {
      setUploadingHoldVideo(false);
    }
  };
  const handleRemoveHoldVideo = async () => {
    if (!editingPolicy) return;
    setUploadingHoldVideo(true);
    setHoldVideoStatus(null);
    try {
      const res = await deletePolicyHoldThemeVideo(editingPolicy.id);
      if (res.success) {
        setEditingPolicy((prev) =>
          prev
            ? {
                ...prev,
                blank_screen_theme: res.blank_screen_theme || { ...getEditingHoldTheme(prev), mode: 'branded_message', videoUrl: undefined, videoSha256: undefined, videoFilename: undefined },
                blank_screen_theme_json: res.blank_screen_theme ? JSON.stringify(res.blank_screen_theme) : prev.blank_screen_theme_json
              }
            : prev
        );
        setHoldVideoStatus('Removed video clip.');
      } else {
        setHoldVideoStatus(res.error || 'Failed to remove video.');
      }
    } finally {
      setUploadingHoldVideo(false);
    }
  };

  const handleTrayIconFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (trayIconInputRef.current) trayIconInputRef.current.value = '';
    if (!file || !editingPolicy) return;
    setTrayIconStatus(null);
    setCropPolicyIconFile(file);
  };

  const handleTrayIconCropped = async (cropped: { filename: string; base64Data: string }) => {
    setCropPolicyIconFile(null);
    if (!editingPolicy) return;
    setUploadingTrayIcon(true);
    setTrayIconStatus(null);
    try {
      const res = await uploadPolicyTrayIcon(editingPolicy.id, cropped.filename, cropped.base64Data);
      if (res.success && res.tray_icon_url) {
        setEditingPolicy((prev) => (prev ? { ...prev, tray_icon_url: res.tray_icon_url } : prev));
        setTrayIconStatus('Square icon saved for EXE installers & endpoint tray.');
      } else {
        setTrayIconStatus(res.error || 'Failed to upload custom icon.');
      }
    } catch (err: unknown) {
      setTrayIconStatus(err instanceof Error ? err.message : 'Failed to upload custom icon.');
    } finally {
      setUploadingTrayIcon(false);
    }
  };

  // Create Policy Modal
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newPolicyName, setNewPolicyName] = useState('');
  const [newPolicyTier, setNewPolicyTier] = useState<'client' | 'site' | 'role' | 'device'>('client');
  const [newPolicyTargetId, setNewPolicyTargetId] = useState(tenants[0]?.id || '');
  const [pendingDeletePolicy, setPendingDeletePolicy] = useState<Policy | null>(null);
  const [deletingPolicy, setDeletingPolicy] = useState(false);
  const [newPolicyTelemetry, setNewPolicyTelemetry] = useState(15);
  const [newPolicyPatchSchedule, setNewPolicyPatchSchedule] = useState('Sat 03:00 AM');
  const [newPolicyTrayEnabled, setNewPolicyTrayEnabled] = useState(true);
  const [newPolicyAutoDeployCompanion, setNewPolicyAutoDeployCompanion] = useState(true);
  const [newPolicyTrayBrandName, setNewPolicyTrayBrandName] = useState('');
  const [newPolicyIsActive, setNewPolicyIsActive] = useState(false);

  const allSites = tenants.flatMap((t) => t.sites || []);
  const effectiveNewPolicyTargetId =
    newPolicyTier === 'client'
      ? tenants.some((t) => t.id === newPolicyTargetId)
        ? newPolicyTargetId
        : tenants[0]?.id || ''
      : newPolicyTier === 'site'
        ? allSites.some((s) => s.id === newPolicyTargetId)
          ? newPolicyTargetId
          : allSites[0]?.id || ''
        : newPolicyTier === 'device'
          ? devices.some((d) => d.id === newPolicyTargetId)
            ? newPolicyTargetId
            : devices[0]?.id || ''
          : newPolicyTargetId;

  const effectiveSelectedDeviceId = devices.some((d) => d.id === selectedDeviceId)
    ? selectedDeviceId
    : devices[0]?.id || '';

  const canManageBackups = hasPermission(currentUser, 'backups:manage');
  const canManageUsers = hasPermission(currentUser, 'users:manage');

  const loadPolicies = useCallback(() => {
    fetchPolicies().then(setPolicies).catch(() => {});
    if (canManageBackups) {
      fetchBackupPolicies().then(setBackupPolicies).catch(() => {});
    }
    if (canManageUsers) {
      fetchUsers().then(setUsersList).catch(() => {});
    }
    fetchCustomFields().then(setCustomFieldDefs).catch(() => {});
    fetchCustomRoles().then((r) => setCustomRoles(Array.isArray(r.roles) ? r.roles : [])).catch(() => {});
  }, [canManageBackups, canManageUsers]);

  useEffect(() => {
    loadPolicies();
  }, [loadPolicies]);

  const loadEffective = useCallback(() => {
    if (!effectiveSelectedDeviceId) return;
    fetchEffectiveDevicePolicy(effectiveSelectedDeviceId)
      .then((res) => setEffectivePolicy(res as EffectivePolicy))
      .catch(() => {});
  }, [effectiveSelectedDeviceId]);

  useEffect(() => {
    loadEffective();
  }, [loadEffective]);

  const performCreatePolicy = async () => {
    if (!newPolicyName.trim() || !effectiveNewPolicyTargetId.trim()) {
      setCreatePolicyError('Policy name and a valid scope target are required.');
      return;
    }
    setCreatePolicyError(null);
    try {
      const res = await createPolicy({
        name: newPolicyName.trim(),
        tier: newPolicyTier,
        target_id: effectiveNewPolicyTargetId.trim(),
        telemetry_interval_sec: newPolicyTelemetry,
        patch_schedule: newPolicyPatchSchedule,
        tray_enabled: newPolicyTrayEnabled ? 1 : 0,
        companion_auto_deploy: newPolicyAutoDeployCompanion ? 1 : 0,
        tray_brand_name: newPolicyTrayBrandName.trim() || undefined,
        is_active: newPolicyIsActive ? 1 : 0
      });
      if (res.mfaRequired) {
        setMfaRetryAction('create');
        return;
      }
      if (res.success) {
        loadPolicies();
        loadEffective();
        setShowCreateModal(false);
        setNewPolicyName('');
        setNewPolicyTrayBrandName('');
        setNewPolicyIsActive(false);
      } else {
        setCreatePolicyError(res.error || 'Failed to create policy.');
      }
    } catch (err: unknown) {
      setCreatePolicyError(err instanceof Error ? err.message : 'Failed to create policy.');
    }
  };

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    await performCreatePolicy();
  };

  const executeDeletePolicy = async () => {
    if (!pendingDeletePolicy) return;
    setDeletingPolicy(true);
    setListNotice(null);
    try {
      const res = await deletePolicy(pendingDeletePolicy.id);
      if (!res.success) {
        setListNotice({ text: res.error || 'Failed to delete policy.', isError: true });
        return;
      }
      setListNotice({ text: 'Tier policy deleted.' });
      loadPolicies();
      loadEffective();
    } catch (err: unknown) {
      setListNotice({ text: err instanceof Error ? err.message : 'Failed to delete policy.', isError: true });
    } finally {
      setDeletingPolicy(false);
      setPendingDeletePolicy(null);
    }
  };

  const performSavePolicy = async () => {
    if (!editingPolicy) return;
    setPolicyError(null);

    // Commit any pending CSV draft inputs before validation & save
    const committedAlertRules = Array.isArray(editingPolicy.alert_rules)
      ? editingPolicy.alert_rules.map((rule, idx) => {
          const draftKey = rule.conditionId || String(idx);
          const draftRaw = directEmailDrafts[draftKey];
          if (draftRaw !== undefined) {
            return { ...rule, directEmailRecipients: parseDirectEmailsCsv(draftRaw) };
          }
          return rule;
        })
      : editingPolicy.alert_rules;

    let committedBannerCfg = editingPolicy.banner_config;
    if (snoozeCsvDraft !== null) {
      const nums = parseSnoozeCsv(snoozeCsvDraft);
      if (nums.length > 0) {
        committedBannerCfg = { ...getEditingBannerCfg(editingPolicy), snoozeIntervalsMin: nums };
      }
    }

    // Validate & sanitize URLs before saving
    const rawIconUrl = String(editingPolicy.tray_icon_url || '').trim();
    const safeIconUrl = rawIconUrl ? sanitizeSafeUrl(rawIconUrl, true) : '';
    if (rawIconUrl && !safeIconUrl) {
      setPolicyError('Tray Icon URL must be a valid http(s) URL or relative path.');
      return;
    }

    const rawSupportUrl = String(editingPolicy.tray_support_url || '').trim();
    const safeSupportUrl = rawSupportUrl ? sanitizeHttpUrl(rawSupportUrl) : '';
    if (rawSupportUrl && !safeSupportUrl) {
      setPolicyError('Support Portal URL must be a valid http:// or https:// URL.');
      return;
    }

    const isGlobal = editingPolicy.tier === 'global';
    const parsedTrayItems = parseTrayMenuItemsFromPolicy(editingPolicy);
    const rawTrayItemsToSave =
      Array.isArray(editingPolicy.tray_menu_items)
        ? editingPolicy.tray_menu_items
        : isGlobal
          ? parsedTrayItems ?? DEFAULT_TRAY_MENU_ITEMS.map((item) => ({ ...item }))
          : parsedTrayItems ?? undefined;

    let trayItemsToSave = rawTrayItemsToSave;
    if (Array.isArray(rawTrayItemsToSave)) {
      const sanitizedItems: TrayMenuItem[] = [];
      for (let i = 0; i < rawTrayItemsToSave.length; i++) {
        const normalized = normalizeTrayMenuItem(rawTrayItemsToSave[i], i);
        if (normalized.type === 'open_url' && String(normalized.target || '').trim() !== '') {
          const safeTarget = sanitizeHttpUrl(normalized.target);
          if (!safeTarget) {
            setPolicyError(`Tray menu item "${normalized.label || normalized.id}" has an invalid action URL. Use http:// or https://.`);
            return;
          }
          sanitizedItems.push({ ...normalized, target: safeTarget });
        } else {
          sanitizedItems.push(normalized);
        }
      }
      trayItemsToSave = sanitizedItems;
    }

    if (committedBannerCfg && String(committedBannerCfg.openUrlTarget || '').trim() !== '') {
      const safeBannerTarget = sanitizeHttpUrl(committedBannerCfg.openUrlTarget);
      if (!safeBannerTarget) {
        setPolicyError('Banner Action URL must be a valid http:// or https:// URL.');
        return;
      }
      committedBannerCfg = { ...committedBannerCfg, openUrlTarget: safeBannerTarget };
    }

    setSavingPolicy(true);

    try {
      const origPolicy = policies.find((p) => p.id === editingPolicy.id);
      const ovSet = new Set<string>(
        Array.isArray(editingPolicy.overrides) ? editingPolicy.overrides : (origPolicy?.overrides || [])
      );
      if (!isGlobal && origPolicy) {
        const editRec = editingPolicy as unknown as Record<string, unknown>;
        const origRec = origPolicy as unknown as Record<string, unknown>;
        const trackCols = [
          'telemetry_interval_sec',
          'patch_schedule',
          'patch_ring',
          'patch_delay_days',
          'defender_managed',
          'bitlocker_enforced',
          'backup_policy_id',
          'patch_reboot_enforcement',
          'max_snooze_hours',
          'force_reboot_after_snooze',
          'final_countdown_sec',
          'laps_enabled',
          'laps_account_name',
          'laps_auto_create_account',
          'laps_password_mode',
          'laps_passphrase_words',
          'laps_passphrase_separator',
          'laps_password_length',
          'laps_complexity',
          'laps_rotation_days',
          'laps_rotate_on_access',
          'laps_post_access_grace_hours',
          'laps_cleanup_old_account_on_rename',
          'laps_disable_builtin_sid500_admin',
          'laps_offboard_explicit_device_action',
          'laps_offboard_client_archived_action',
          'laps_offboard_client_deleted_action',
          'offboard_offline_auto_archive_days',
          'require_mfa_for_secrets',
          'telemetry_history_retention_days',
          'hardware_audit_enabled',
          'network_drift_detection_enabled',
          'self_healing_max_hourly_runs',
          'self_healing_alert_psa',
          'tray_brand_name',
          'tray_icon_url',
          'tray_theme_mode',
          'tray_enabled',
          'tray_tooltip',
          'tray_support_url',
          'tray_support_phone',
          'tray_support_email',
          'companion_auto_deploy'
        ] as const;
        for (const col of trackCols) {
          if (editRec[col] !== undefined && editRec[col] !== origRec[col]) {
            ovSet.add(col);
          }
        }
        const origTrayItems = parseTrayMenuItemsFromPolicy(origPolicy);
        if (
          trayItemsToSave !== undefined &&
          JSON.stringify(trayItemsToSave) !== JSON.stringify(origTrayItems ?? null)
        ) {
          ovSet.add('tray_menu_items_json');
        }
        const origBannerComparable = origPolicy.banner_config ?? null;
        if (
          committedBannerCfg !== undefined &&
          committedBannerCfg !== null &&
          JSON.stringify(committedBannerCfg) !== JSON.stringify(origBannerComparable)
        ) {
          ovSet.add('banner_config_json');
        }
        const curHoldTheme = editingPolicy.blank_screen_theme;
        if (curHoldTheme === null) {
          ovSet.delete('blank_screen_theme_json');
        } else if (curHoldTheme !== undefined) {
          const origHoldComparable = parseHoldThemeFromPolicy(origPolicy);
          if (JSON.stringify(curHoldTheme) !== JSON.stringify(origHoldComparable)) {
            ovSet.add('blank_screen_theme_json');
          }
        }
        if (
          editRec.laps_static_password !== undefined &&
          String(editRec.laps_static_password || '') !== '' &&
          editRec.laps_static_password !== origRec.laps_static_password
        ) {
          ovSet.add('laps_static_password');
        }
        const inheritConsentCols = [
          'require_remote_consent',
          'consent_timeout_sec',
          'consent_timeout_action',
          'consent_skip_when_locked',
          'consent_skip_roles_json',
          'auto_lock_on_disconnect',
          'chat_archive_min_role'
        ] as const;
        for (const col of inheritConsentCols) {
          if (editRec[col] === undefined || editRec[col] === null) {
            ovSet.delete(col);
          } else {
            ovSet.add(col);
          }
        }
      }

      const isBasePolicy = isGlobal || editingPolicy.tier === 'quicksupport';
      const finalOverrides = isBasePolicy
        ? []
        : Array.from(ovSet).filter((col) => {
            const secId = POLICY_OVERRIDE_COL_TO_SECTION.get(col);
            if (!secId) return true;
            return Boolean(enabledSections[secId]);
          });

      const res = await updatePolicy(editingPolicy.id, {
        name: editingPolicy.name,
        ...(isBasePolicy
          ? {}
          : {
              tier: editingPolicy.tier,
              target_id: editingPolicy.target_id,
              overridesExplicit: true
            }),
        overrides: finalOverrides,
        telemetry_interval_sec: editingPolicy.telemetry_interval_sec,
        require_remote_consent: editingPolicy.require_remote_consent,
        consent_timeout_sec: editingPolicy.consent_timeout_sec,
        consent_timeout_action: editingPolicy.consent_timeout_action,
        consent_skip_when_locked:
          editingPolicy.consent_skip_when_locked === undefined || editingPolicy.consent_skip_when_locked === null
            ? undefined
            : editingPolicy.consent_skip_when_locked
              ? 1
              : 0,
        consent_skip_roles_json: editingPolicy.consent_skip_roles_json,
        auto_lock_on_disconnect: editingPolicy.auto_lock_on_disconnect,
        chat_archive_min_role: editingPolicy.chat_archive_min_role,
        bitlocker_enforced: isGlobal
          ? (editingPolicy.bitlocker_enforced ?? editingPolicy.bitlocker_enforcement ?? 1)
          : (editingPolicy.bitlocker_enforced ?? editingPolicy.bitlocker_enforcement ?? undefined),
        patch_schedule: isGlobal ? (editingPolicy.patch_schedule || '') : (editingPolicy.patch_schedule ?? undefined),
        patch_ring: isGlobal ? (editingPolicy.patch_ring || 'production') : (editingPolicy.patch_ring ?? undefined),
        patch_delay_days: isGlobal ? (editingPolicy.patch_delay_days ?? 0) : (editingPolicy.patch_delay_days ?? undefined),
        defender_managed: isGlobal
          ? (editingPolicy.defender_managed ?? editingPolicy.managed_defender_enabled ?? 1)
          : (editingPolicy.defender_managed ?? editingPolicy.managed_defender_enabled ?? undefined),
        backup_policy_id: isGlobal ? (editingPolicy.backup_policy_id || null) : editingPolicy.backup_policy_id,
        patch_reboot_enforcement: isGlobal
          ? (editingPolicy.patch_reboot_enforcement || '')
          : (editingPolicy.patch_reboot_enforcement ?? undefined),
        max_snooze_hours: editingPolicy.max_snooze_hours,
        force_reboot_after_snooze: editingPolicy.force_reboot_after_snooze,
        final_countdown_sec: editingPolicy.final_countdown_sec,
        laps_enabled: editingPolicy.laps_enabled,
        laps_account_name: editingPolicy.laps_account_name,
        laps_auto_create_account: editingPolicy.laps_auto_create_account,
        laps_password_mode: editingPolicy.laps_password_mode,
        laps_passphrase_words: editingPolicy.laps_passphrase_words,
        laps_passphrase_separator: editingPolicy.laps_passphrase_separator,
        laps_static_password: editingPolicy.laps_static_password,
        laps_password_length: editingPolicy.laps_password_length,
        laps_complexity: editingPolicy.laps_complexity,
        laps_rotation_days: editingPolicy.laps_rotation_days,
        laps_rotate_on_access: editingPolicy.laps_rotate_on_access,
        laps_post_access_grace_hours: editingPolicy.laps_post_access_grace_hours,
        laps_cleanup_old_account_on_rename: editingPolicy.laps_cleanup_old_account_on_rename,
        laps_disable_builtin_sid500_admin: editingPolicy.laps_disable_builtin_sid500_admin,
        laps_offboard_explicit_device_action: editingPolicy.laps_offboard_explicit_device_action,
        laps_offboard_client_archived_action: editingPolicy.laps_offboard_client_archived_action,
        laps_offboard_client_deleted_action: editingPolicy.laps_offboard_client_deleted_action,
        offboard_offline_auto_archive_days: editingPolicy.offboard_offline_auto_archive_days,
        require_mfa_for_secrets: editingPolicy.require_mfa_for_secrets,
        telemetry_history_retention_days: editingPolicy.telemetry_history_retention_days,
        hardware_audit_enabled: editingPolicy.hardware_audit_enabled,
        network_drift_detection_enabled: editingPolicy.network_drift_detection_enabled,
        self_healing_max_hourly_runs: editingPolicy.self_healing_max_hourly_runs,
        self_healing_alert_psa: editingPolicy.self_healing_alert_psa,
        alert_rules: committedAlertRules,
        tray_brand_name: editingPolicy.tray_brand_name ?? undefined,
        tray_icon_url: editingPolicy.tray_icon_url !== undefined ? safeIconUrl || '' : undefined,
        tray_theme_mode: editingPolicy.tray_theme_mode ?? undefined,
        tray_enabled:
          editingPolicy.tray_enabled === undefined || editingPolicy.tray_enabled === null
            ? undefined
            : editingPolicy.tray_enabled
              ? 1
              : 0,
        tray_tooltip: editingPolicy.tray_tooltip ?? undefined,
        tray_support_url: editingPolicy.tray_support_url !== undefined ? safeSupportUrl || '' : undefined,
        tray_support_phone: editingPolicy.tray_support_phone ?? undefined,
        tray_support_email: editingPolicy.tray_support_email ?? undefined,
        tray_menu_items: isGlobal || ovSet.has('tray_menu_items_json') ? trayItemsToSave : undefined,
        banner_config: isGlobal || ovSet.has('banner_config_json') ? (committedBannerCfg ?? undefined) : undefined,
        blank_screen_theme:
          isGlobal || ovSet.has('blank_screen_theme_json')
            ? getEditingHoldTheme(editingPolicy)
            : editingPolicy.blank_screen_theme === null
              ? null
              : undefined,
        companion_auto_deploy:
          editingPolicy.companion_auto_deploy === undefined || editingPolicy.companion_auto_deploy === null
            ? undefined
            : editingPolicy.companion_auto_deploy
              ? 1
              : 0
      });
      if (res.mfaRequired) {
        setMfaRetryAction('save');
        return;
      }
      if (!res.success) {
        setPolicyError(res.error || 'Failed to update policy.');
        return;
      }
      loadPolicies();
      loadEffective();
      setEditingPolicy(null);
      setEnabledSections({});
      setDirectEmailDrafts({});
      setSnoozeCsvDraft(null);
    } catch (err: unknown) {
      setPolicyError(err instanceof Error ? err.message : 'Failed to update policy.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const getPolicyTargetLabel = (p: Policy): string => {
    if (p.tier === 'global') return 'All Devices (Base)';
    if (p.tier === 'quicksupport') return 'QuickSupport Sandbox';
    if (!p.target_id) return 'Unassigned';
    if (p.tier === 'client') return tenants.find((t) => t.id === p.target_id)?.name || p.target_id;
    if (p.tier === 'site') return allSites.find((s) => s.id === p.target_id)?.name || p.target_id;
    if (p.tier === 'device') return devices.find((d) => d.id === p.target_id)?.hostname || p.target_id;
    return p.target_id;
  };

  const handleOpenCloneModal = (p: Policy) => {
    setCloningPolicy(p);
    setCloneName(`${p.name} (Copy)`);
    const nextTier: 'client' | 'site' | 'role' | 'device' =
      p.tier === 'client' || p.tier === 'site' || p.tier === 'role' || p.tier === 'device'
        ? p.tier
        : 'client';
    setCloneTier(nextTier);
    if (nextTier === 'client') setCloneTargetId(tenants[0]?.id || '');
    else if (nextTier === 'site') setCloneTargetId(allSites[0]?.id || '');
    else if (nextTier === 'device') setCloneTargetId(devices[0]?.id || '');
    else setCloneTargetId('Workstation');
    setCloneError(null);
  };

  const handleConfirmClone = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cloningPolicy) return;
    if (!cloneName.trim() || !cloneTargetId.trim()) {
      setCloneError('Policy name and target scope are required.');
      return;
    }
    setCloneBusy(true);
    setCloneError(null);
    try {
      const res = await clonePolicy(cloningPolicy.id, {
        name: cloneName.trim(),
        tier: cloneTier,
        target_id: cloneTargetId.trim()
      });
      if (!res.success) {
        setCloneError(res.error || 'Failed to clone policy.');
        return;
      }
      setListNotice({ text: `✓ Cloned "${cloningPolicy.name}" to "${cloneName.trim()}".` });
      setCloningPolicy(null);
      loadPolicies();
      loadEffective();
    } catch (err: unknown) {
      setCloneError(err instanceof Error ? err.message : 'Failed to clone policy.');
    } finally {
      setCloneBusy(false);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    await performSavePolicy();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }} id="policies-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700 }}>
            Hierarchical Policy Inheritance &amp; Reboot Governance
          </h2>
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Hierarchical policies cascading from Global &rarr; Client &rarr; Site &rarr; Device Role &rarr; Specific Device for patching, reboot notifications, security, and remote access
          </span>
        </div>
        {canWritePolicies && (
          <div style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap' }}>
            <button
              className="btn-glass"
              style={{ borderColor: 'rgba(56, 189, 248, 0.45)', color: 'var(--primary)' }}
              disabled={evaluatingConditions}
              onClick={handleEvaluateConditionsNow}
            >
              <Bell size={15} />{' '}
              {evaluatingConditions ? 'Evaluating Policies...' : 'Evaluate Fleet Conditions & Dispatch Alerts'}
            </button>
            <button
              className="btn-glass btn-primary"
              onClick={() => {
                setCreatePolicyError(null);
                setShowCreateModal(true);
              }}
            >
              <Plus size={16} /> Create Tier Policy
            </button>
          </div>
        )}
      </div>

      {evalSummaryMsg && (
        <div
          className="glass-card"
          style={{
            padding: '0.8rem 1.25rem',
            background: 'rgba(56, 189, 248, 0.12)',
            borderColor: 'rgba(56, 189, 248, 0.35)',
            color: 'var(--primary)',
            fontSize: '0.84rem'
          }}
        >
          {evalSummaryMsg}
        </div>
      )}

      {/* Inheritance Architecture Diagram */}
      <div className="glass-card" style={{ background: 'var(--glass-bg)' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-around', flexWrap: 'wrap', gap: '1rem' }}>
          <div style={{ textAlign: 'center' }}>
            <div className="status-pill status-online" style={{ fontSize: '0.78rem', marginBottom: '0.5rem' }}>Tier 1: Global</div>
            <div style={{ fontWeight: 600 }}>MSP Default Baseline</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Applies to all tenants</div>
          </div>
          <ArrowRight size={20} color="var(--primary)" />
          <div style={{ textAlign: 'center' }}>
            <div className="status-pill status-reboot" style={{ fontSize: '0.78rem', marginBottom: '0.5rem' }}>Tier 2: Client</div>
            <div style={{ fontWeight: 600 }}>Tenant Specific Rules</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Overrides Global settings</div>
          </div>
          <ArrowRight size={20} color="var(--primary)" />
          <div style={{ textAlign: 'center' }}>
            <div className="status-pill status-isolated" style={{ fontSize: '0.78rem', marginBottom: '0.5rem', background: 'rgba(59, 130, 246, 0.15)', color: 'var(--accent-info)' }}>Tier 3: Site</div>
            <div style={{ fontWeight: 600 }}>Branch / Subnet Rules</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Overrides Client tier</div>
          </div>
          <ArrowRight size={20} color="var(--primary)" />
          <div style={{ textAlign: 'center' }}>
            <div className="status-pill status-isolated" style={{ fontSize: '0.78rem', marginBottom: '0.5rem', background: 'rgba(168, 85, 247, 0.15)', color: 'var(--secondary)' }}>Tier 4: Role</div>
            <div style={{ fontWeight: 600 }}>Device Role (DC/Server/POS)</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Overrides Site tier</div>
          </div>
          <ArrowRight size={20} color="var(--primary)" />
          <div style={{ textAlign: 'center' }}>
            <div className="status-pill status-info" style={{ fontSize: '0.78rem', marginBottom: '0.5rem' }}>Tier 5: Device</div>
            <div style={{ fontWeight: 600 }}>Endpoint Override</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Highest precedence</div>
          </div>
        </div>
      </div>

      {/* Interactive Simulator */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: '1.5rem' }}>
        {/* Policy Definitions List */}
        <div className="glass-card" style={{ padding: 0, overflow: 'hidden' }}>
          <div style={{ padding: '1.25rem 1.5rem', borderBottom: '1px solid var(--glass-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Defined Tier Policies ({policies.length})</h3>
          </div>
          <div className="table-wrapper" style={{ border: 'none', borderRadius: 0 }}>
            <table className="glass-table">
              <thead>
                <tr>
                  <SortableTh label="Tier" columnKey="tier" activeKey={policySort.sortKey} direction={policySort.sortDir} onSort={policySort.toggleSort} />
                  <SortableTh label="Policy Name" columnKey="name" activeKey={policySort.sortKey} direction={policySort.sortDir} onSort={policySort.toggleSort} />
                  <SortableTh label="Telemetry" columnKey="telemetry" activeKey={policySort.sortKey} direction={policySort.sortDir} onSort={policySort.toggleSort} />
                  <SortableTh label="Max Snooze" columnKey="snooze" activeKey={policySort.sortKey} direction={policySort.sortDir} onSort={policySort.toggleSort} />
                  <SortableTh label="Forced Reboot" columnKey="reboot" activeKey={policySort.sortKey} direction={policySort.sortDir} onSort={policySort.toggleSort} />
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {policySort.sortItems(policies, (p, key) => {
                  switch (key) {
                    case 'tier': return p.tier || '';
                    case 'name': return p.name || '';
                    case 'telemetry': return Number(p.telemetry_interval_sec ?? 0);
                    case 'snooze': return Number(p.max_snooze_hours ?? 0);
                    case 'reboot': return p.force_reboot_after_snooze ? Number(p.final_countdown_sec ?? 300) : -1;
                  }
                }).map((p) => {
                  const isBase = p.tier === 'global' || p.tier === 'quicksupport';
                  const ovSetRow = new Set(p.overrides || []);
                  const overriddenSecCount = isBase
                    ? POLICY_OVERRIDE_SECTIONS.length
                    : POLICY_OVERRIDE_SECTIONS.filter((sec) => sec.cols.some((c) => ovSetRow.has(c))).length;
                  const ovTelemetry = isBase || ovSetRow.has('telemetry_interval_sec');
                  const ovSnooze = isBase || ovSetRow.has('max_snooze_hours');
                  const ovForceReboot = isBase || ovSetRow.has('force_reboot_after_snooze') || ovSetRow.has('final_countdown_sec');
                  const isPolicyActive = isBase || Number(p.is_active ?? 1) !== 0;
                  return (
                  <tr key={p.id} style={{ opacity: isPolicyActive ? 1 : 0.72 }}>
                    <td>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', alignItems: 'flex-start' }}>
                        <span
                          className="status-pill status-online"
                          style={{
                            fontSize: '0.7rem',
                            background: p.tier === 'quicksupport' ? 'rgba(16, 185, 129, 0.16)' : undefined,
                            color: p.tier === 'quicksupport' ? 'var(--accent-success)' : undefined
                          }}
                        >
                          {formatPolicyTier(p.tier)}
                        </span>
                        {!isBase && (
                          <button
                            type="button"
                            disabled={!canWritePolicies}
                            title={isPolicyActive ? 'Click to deactivate policy (save as Draft)' : 'Click to activate policy'}
                            onClick={async () => {
                              const nextActive = isPolicyActive ? 0 : 1;
                              try {
                                const res = await updatePolicy(p.id, { is_active: nextActive });
                                if (res.success !== false) {
                                  loadPolicies();
                                  loadEffective();
                                  setListNotice({
                                    text: `Policy "${p.name}" ${nextActive ? 'activated' : 'paused as Draft'}.`,
                                    isError: false
                                  });
                                } else {
                                  setListNotice({ text: res.error || 'Failed to update policy status.', isError: true });
                                }
                              } catch (err: unknown) {
                                setListNotice({ text: err instanceof Error ? err.message : 'Failed to update policy status.', isError: true });
                              }
                            }}
                            className={`status-pill ${isPolicyActive ? 'status-online' : 'status-offline'}`}
                            style={{ fontSize: '0.62rem', padding: '0.06rem 0.42rem', cursor: canWritePolicies ? 'pointer' : 'default', border: 'none' }}
                          >
                            {isPolicyActive ? 'Active' : 'Draft (Off)'}
                          </button>
                        )}
                      </div>
                    </td>
                    <td>
                      <div><strong>{p.name}</strong></div>
                      <div style={{ fontSize: '0.71rem', color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                        <span>{getPolicyTargetLabel(p)}</span>
                        {!isBase && (
                          <span style={{ opacity: 0.85 }}>
                            • {overriddenSecCount === 0 ? 'Inherits All' : `${overriddenSecCount}/${POLICY_OVERRIDE_SECTIONS.length} overridden`}
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      {ovTelemetry ? `${p.telemetry_interval_sec}s` : <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>Inherited</span>}
                    </td>
                    <td>
                      {ovSnooze ? (
                        <span style={{ fontWeight: 600, color: 'var(--primary)' }}>
                          {p.max_snooze_hours ?? 8}h Max
                        </span>
                      ) : (
                        <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>Inherited</span>
                      )}
                    </td>
                    <td>
                      {!ovForceReboot ? (
                        <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Inherited</span>
                      ) : p.force_reboot_after_snooze ? (
                        <span style={{ fontSize: '0.72rem', padding: '0.15rem 0.45rem', borderRadius: '4px', background: 'rgba(239, 68, 68, 0.2)', color: 'var(--accent-danger)', whiteSpace: 'nowrap', display: 'inline-block' }}>
                          {p.final_countdown_sec ?? 300}s Timer
                        </span>
                      ) : (
                        <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Disabled</span>
                      )}
                    </td>
                    <td>
                      {canWritePolicies ? (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                          <button
                            className="btn-glass"
                            onClick={() => {
                              setPolicyError(null);
                              setDirectEmailDrafts({});
                              setSnoozeCsvDraft(null);
                              const ov = new Set(p.overrides || []);
                              const initSecs: Record<string, boolean> = {};
                              for (const sec of POLICY_OVERRIDE_SECTIONS) {
                                initSecs[sec.id] = isBase || sec.cols.some((c) => ov.has(c));
                              }
                              setEnabledSections(initSecs);
                              setEditingPolicy(
                                p.tier === 'global'
                                  ? p
                                  : {
                                      ...p,
                                      require_remote_consent: ov.has('require_remote_consent') ? p.require_remote_consent : undefined,
                                      consent_timeout_sec: ov.has('consent_timeout_sec') ? p.consent_timeout_sec : undefined,
                                      consent_timeout_action: ov.has('consent_timeout_action') ? p.consent_timeout_action : undefined,
                                      consent_skip_when_locked: ov.has('consent_skip_when_locked') ? p.consent_skip_when_locked : undefined,
                                      consent_skip_roles_json: ov.has('consent_skip_roles_json') ? p.consent_skip_roles_json : undefined,
                                      consent_skip_roles: ov.has('consent_skip_roles_json') ? p.consent_skip_roles : undefined,
                                      auto_lock_on_disconnect: ov.has('auto_lock_on_disconnect') ? p.auto_lock_on_disconnect : undefined
                                    }
                              );
                            }}
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                          >
                            <Edit3 size={12} />
                            <span>Edit</span>
                          </button>
                          <button
                            className="btn-glass btn-icon"
                            title="Clone Policy to Another Target"
                            style={{ padding: '0.2rem 0.4rem' }}
                            onClick={() => handleOpenCloneModal(p)}
                          >
                            <Copy size={12} />
                          </button>
                          {p.tier !== 'global' && p.tier !== 'quicksupport' && (
                            <button
                              className="btn-glass btn-icon"
                              title="Delete Tier Policy"
                              style={{ padding: '0.2rem 0.4rem' }}
                              onClick={() => setPendingDeletePolicy(p)}
                            >
                              <Trash2 size={12} color="var(--accent-danger)" />
                            </button>
                          )}
                        </div>
                      ) : (
                        <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Read-only</span>
                      )}
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {listNotice && (
            <div
              style={{
                marginTop: '0.75rem',
                padding: '0.65rem 0.9rem',
                borderRadius: '8px',
                fontSize: '0.8rem',
                background: listNotice.isError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${listNotice.isError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                color: listNotice.isError ? 'var(--accent-danger)' : 'var(--accent-success)'
              }}
            >
              {listNotice.text}
            </div>
          )}
        </div>

        {/* Live Resolved Policy Inspector */}
        <div className="glass-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '0.5rem', margin: 0 }}>
              <Sliders size={18} color="var(--primary)" />
              <span>Effective Device Policy Inspector</span>
            </h3>
            <select
              className="glass-select"
              style={{ width: '200px' }}
              value={effectiveSelectedDeviceId}
              onChange={(e) => setSelectedDeviceId(e.target.value)}
              disabled={devices.length === 0}
            >
              {devices.length === 0 ? (
                <option value="">No endpoints enrolled</option>
              ) : (
                devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname} ({d.device_role})
                  </option>
                ))
              )}
            </select>
          </div>

          {devices.length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem', padding: '1rem 0' }}>
              No endpoints enrolled yet. Enroll a managed endpoint to inspect its live effective inherited policy cascade.
            </div>
          ) : effectivePolicy ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ background: 'rgba(0, 242, 254, 0.08)', padding: '0.85rem 1rem', borderRadius: '8px', border: '1px solid rgba(0, 242, 254, 0.2)' }}>
                <div style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--primary)', marginBottom: '0.35rem' }}>
                  ACTIVE INHERITANCE CHAIN
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', fontSize: '0.78rem' }}>
                  {effectivePolicy.inheritanceChain.map((node: InheritanceNode, idx: number) => (
                    <React.Fragment key={idx}>
                      <span style={{ background: 'rgba(255, 255, 255, 0.1)', padding: '0.2rem 0.5rem', borderRadius: '4px' }}>
                        [{formatPolicyTier(node.tier)}] {node.name}
                      </span>
                      {idx < effectivePolicy.inheritanceChain.length - 1 && <ArrowRight size={12} color="var(--text-dim)" />}
                    </React.Fragment>
                  ))}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem', fontSize: '0.85rem' }}>
                <div className="glass-card" style={{ padding: '0.85rem' }}>
                  <div style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>Telemetry Rate</div>
                  <div style={{ fontWeight: 600, fontSize: '1.05rem', color: 'var(--primary)' }}>
                    Every {effectivePolicy.telemetryIntervalSec} seconds
                  </div>
                </div>

                <div className="glass-card" style={{ padding: '0.85rem' }}>
                  <div style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>Remote Consent Rule</div>
                  <div style={{ fontWeight: 600, fontSize: '1.05rem', color: effectivePolicy.requireRemoteConsent ? 'var(--accent-warning)' : 'var(--accent-success)' }}>
                    {effectivePolicy.requireRemoteConsent
                      ? `Prompt (${effectivePolicy.consentTimeoutSec}s -> ${effectivePolicy.consentTimeoutAction === 'allow' ? 'Auto-Allow' : 'Deny'})`
                      : 'Instant Connect'}
                  </div>
                  {effectivePolicy.requireRemoteConsent && (
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.25rem' }}>
                      When Locked: <strong>{effectivePolicy.consentSkipWhenLocked !== false ? 'Skip Prompt' : 'Prompt'}</strong> • Skip Roles:{' '}
                      <strong>
                        {effectivePolicy.consentSkipRoles && effectivePolicy.consentSkipRoles.length > 0
                          ? effectivePolicy.consentSkipRoles.join(', ')
                          : 'None'}
                      </strong>
                    </div>
                  )}
                </div>

                <div className="glass-card" style={{ padding: '0.85rem' }}>
                  <div style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>Max Tray Snooze Timeout</div>
                  <div style={{ fontWeight: 600, fontSize: '1.05rem', color: 'var(--primary)' }}>
                    {effectivePolicy.maxSnoozeHours ?? 8} Hours Limit
                  </div>
                </div>

                <div className="glass-card" style={{ padding: '0.85rem' }}>
                  <div style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>Forced Reboot Banner</div>
                  <div style={{ fontWeight: 600, fontSize: '1.05rem', color: effectivePolicy.forceRebootAfterSnooze ? 'var(--accent-danger)' : 'var(--text-dim)' }}>
                    {effectivePolicy.forceRebootAfterSnooze ? `Active (${effectivePolicy.finalCountdownSec ?? 300}s timer)` : 'Disabled'}
                  </div>
                </div>

                <div className="glass-card" style={{ padding: '0.85rem', gridColumn: 'span 2' }}>
                  <div style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>Patch Ring &amp; Reboot Enforcement Rule</div>
                  <div style={{ fontWeight: 600, fontSize: '0.92rem', marginTop: '0.15rem' }}>
                    Ring: <span style={{ color: 'var(--primary)' }}>{(effectivePolicy.patchRing || 'production').toUpperCase()}</span>{' '}
                    ({effectivePolicy.patchDelayDays ?? 0}d delay) • {effectivePolicy.patchRebootEnforcement || 'Standard Window'}
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
                    Managed AV/Defender: <strong>{effectivePolicy.managedDefenderEnabled !== false ? 'Enforced' : 'Monitor Only'}</strong> •{' '}
                    Disk Encryption: <strong>{effectivePolicy.bitlockerEnforcement ? 'Enforced (TPM Escrow)' : 'Audit Only'}</strong>
                  </div>
                </div>

                <div className="glass-card" style={{ padding: '0.85rem', gridColumn: 'span 2', borderColor: 'rgba(245, 158, 11, 0.3)' }}>
                  <div style={{ color: 'var(--accent-warning)', fontSize: '0.75rem', fontWeight: 600 }}>Resolved Local Admin (LAPS) &amp; Offboarding Rules</div>
                  <div style={{ fontWeight: 600, fontSize: '0.86rem', marginTop: '0.2rem' }}>
                    Account: <code>{effectivePolicy.lapsAccountName || 'VitrineAdmin'}</code> • Mode:{' '}
                    <span style={{ color: 'var(--primary)' }}>{(effectivePolicy.lapsPasswordMode || 'random').toUpperCase()}</span> •{' '}
                    Built-in Admin Hardening: <span style={{ color: effectivePolicy.lapsDisableBuiltinSid500Admin !== false ? 'var(--accent-success)' : 'var(--text-muted)' }}>
                      {effectivePolicy.lapsDisableBuiltinSid500Admin !== false ? 'Disabled' : 'Unchanged'}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)', marginTop: '0.3rem' }}>
                    Offboard Rules — Device: <strong>{formatLapsOffboardAction(effectivePolicy.lapsOffboardExplicitDeviceAction || 'remove_account')}</strong> • Client Archive:{' '}
                    <strong>{formatLapsOffboardAction(effectivePolicy.lapsOffboardClientArchivedAction || 'keep_account_rotate_final')}</strong> • Client Delete:{' '}
                    <strong>{formatLapsOffboardAction(effectivePolicy.lapsOffboardClientDeletedAction || 'remove_account')}</strong> • Offline Auto-Archive:{' '}
                    <strong>{effectivePolicy.offboardOfflineAutoArchiveDays ?? 14}d</strong>
                  </div>
                </div>

                <div className="glass-card" style={{ padding: '0.85rem', gridColumn: 'span 2', borderColor: 'rgba(0, 242, 254, 0.3)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                    <div>
                      <div style={{ color: 'var(--primary)', fontSize: '0.75rem', fontWeight: 600 }}>Resolved Endpoint Companion &amp; Tray Branding</div>
                      <div style={{ fontWeight: 600, fontSize: '0.86rem', marginTop: '0.2rem' }}>
                        Tray UI: <span style={{ color: effectivePolicy.trayEnabled !== false ? 'var(--accent-success)' : 'var(--text-muted)' }}>
                          {effectivePolicy.trayEnabled !== false ? 'Visible' : 'Hidden (Service Only)'}
                        </span> • Brand Label: <code>{effectivePolicy.trayBrandName || 'Vitrine RMM'}</code> • Auto-Deploy:{' '}
                        <strong>{effectivePolicy.companionAutoDeploy !== false ? 'Enabled' : 'Manual'}</strong>
                      </div>
                      <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: '0.25rem' }}>
                        Theme: <code>{effectivePolicy.trayThemeMode || 'system'}</code> • Menu Items:{' '}
                        <strong>{Array.isArray(effectivePolicy.trayMenuItems) ? effectivePolicy.trayMenuItems.filter((m) => m.enabled !== false).length : 0}</strong>{' '}
                        {effectivePolicy.traySupportUrl ? `• Portal: ${effectivePolicy.traySupportUrl}` : ''}
                      </div>
                    </div>
                    {(() => {
                      const safeEffIcon = sanitizeSafeUrl(effectivePolicy.trayIconUrl, true);
                      return safeEffIcon ? (
                        <img
                          src={safeEffIcon}
                          alt="Effective Tray Icon"
                          style={{ height: '32px', width: '32px', borderRadius: '6px', objectFit: 'contain', background: 'var(--surface-panel)', padding: '2px' }}
                        />
                      ) : null;
                    })()}
                  </div>
                </div>

                {effectivePolicy.alertRules && effectivePolicy.alertRules.length > 0 && (
                  <div className="glass-card" style={{ padding: '0.85rem', gridColumn: 'span 2', borderColor: 'rgba(56, 189, 248, 0.3)' }}>
                    <div style={{ color: 'var(--primary)', fontSize: '0.75rem', fontWeight: 600, marginBottom: '0.45rem' }}>
                      Resolved 4-Tier Condition &amp; State Notification Routing ({effectivePolicy.alertRules.filter((r) => r.enabled).length} Active Watchdogs)
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', maxHeight: '175px', overflowY: 'auto' }}>
                      {effectivePolicy.alertRules
                        .filter((r) => r.enabled)
                        .map((r) => (
                          <div
                            key={r.conditionId}
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              fontSize: '0.74rem',
                              padding: '0.3rem 0.5rem',
                              borderRadius: '6px',
                              background: 'var(--surface-panel-muted)'
                            }}
                          >
                            <span>
                              <strong>{r.label}</strong>{' '}
                              {r.thresholdUnit !== 'state' && (
                                <code style={{ color: 'var(--accent-warning)' }}>
                                  ({r.thresholdValue} {r.thresholdUnit})
                                </code>
                              )}
                            </span>
                            <div style={{ display: 'flex', gap: '0.3rem' }}>
                              {r.notifyWebUi && <span className="status-pill status-online" style={{ fontSize: '0.62rem' }}>Web UI</span>}
                              {r.notifyEmail && <span className="status-pill status-reboot" style={{ fontSize: '0.62rem' }}>Email</span>}
                              {r.createPsaTicket && (
                                <span className="status-pill status-isolated" style={{ fontSize: '0.62rem' }}>Ticket</span>
                              )}
                            </div>
                          </div>
                        ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div>Loading effective policy cascade...</div>
          )}
        </div>
      </div>

      {/* Create Tier Policy Modal */}
      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div className="glass-modal" style={{ maxWidth: '480px', padding: '1.5rem' }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Create Hierarchical Tier Policy</h3>
              <button className="btn-glass btn-icon" onClick={() => setShowCreateModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleCreatePolicy} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div>
                <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  Policy Name
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  placeholder="e.g. Executive Laptops High-Security Policy"
                  value={newPolicyName}
                  onChange={(e) => setNewPolicyName(e.target.value)}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Hierarchy Tier
                  </label>
                  <select
                    className="glass-select"
                    value={newPolicyTier}
                    onChange={(e) => {
                      const tier = e.target.value as 'client' | 'site' | 'role' | 'device';
                      setNewPolicyTier(tier);
                      if (tier === 'client') setNewPolicyTargetId(tenants[0]?.id || '');
                      else if (tier === 'site') {
                        setNewPolicyTargetId(allSites[0]?.id || '');
                      } else if (tier === 'device') {
                        setNewPolicyTargetId(devices[0]?.id || '');
                      } else setNewPolicyTargetId('Workstation');
                    }}
                  >
                    <option value="client">Tier 2: Client Tenant</option>
                    <option value="site">Tier 3: Site Location</option>
                    <option value="role">Tier 4: Device Role</option>
                    <option value="device">Tier 5: Specific Device</option>
                  </select>
                </div>

                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Target Scope ({newPolicyTier})
                  </label>
                  {newPolicyTier === 'client' ? (
                    <select
                      className="glass-select"
                      value={effectiveNewPolicyTargetId}
                      onChange={(e) => setNewPolicyTargetId(e.target.value)}
                    >
                      {tenants.length === 0 ? (
                        <option value="">No client organizations available</option>
                      ) : (
                        tenants.map((t) => (
                          <option key={t.id} value={t.id}>{t.name}</option>
                        ))
                      )}
                    </select>
                  ) : newPolicyTier === 'site' ? (
                    <select
                      className="glass-select"
                      value={effectiveNewPolicyTargetId}
                      onChange={(e) => setNewPolicyTargetId(e.target.value)}
                    >
                      {allSites.length === 0 ? (
                        <option value="">No sites available</option>
                      ) : (
                        allSites.map((s) => (
                          <option key={s.id} value={s.id}>{s.name} ({s.subnet})</option>
                        ))
                      )}
                    </select>
                  ) : newPolicyTier === 'device' ? (
                    <select
                      className="glass-select"
                      value={effectiveNewPolicyTargetId}
                      onChange={(e) => setNewPolicyTargetId(e.target.value)}
                    >
                      {devices.length === 0 ? (
                        <option value="">No endpoints enrolled</option>
                      ) : (
                        devices.map((d) => (
                          <option key={d.id} value={d.id}>
                            {d.hostname} ({d.tenant_name || 'Unassigned'})
                          </option>
                        ))
                      )}
                    </select>
                  ) : (
                    <input
                      type="text"
                      className="glass-input"
                      placeholder="e.g. Workstation or Domain Controller"
                      value={newPolicyTargetId}
                      onChange={(e) => setNewPolicyTargetId(e.target.value)}
                    />
                  )}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Telemetry Interval (Sec)
                  </label>
                  <input
                    type="number"
                    min={5}
                    max={3600}
                    className="glass-input"
                    value={newPolicyTelemetry}
                    onChange={(e) => setNewPolicyTelemetry(Number(e.target.value))}
                  />
                </div>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Patch Window
                  </label>
                  <input
                    type="text"
                    className="glass-input"
                    value={newPolicyPatchSchedule}
                    onChange={(e) => setNewPolicyPatchSchedule(e.target.value)}
                  />
                </div>
              </div>

              <div style={{ background: 'rgba(56, 189, 248, 0.06)', border: '1px solid rgba(56, 189, 248, 0.25)', borderRadius: '8px', padding: '0.75rem', display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--primary)' }}>
                  Companion Agent &amp; System Tray Defaults
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={newPolicyTrayEnabled}
                    onChange={(e) => setNewPolicyTrayEnabled(e.target.checked)}
                  />
                  <span>Show Endpoint System Tray Icon &amp; Support Menu</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={newPolicyAutoDeployCompanion}
                    onChange={(e) => setNewPolicyAutoDeployCompanion(e.target.checked)}
                  />
                  <span>Auto-deploy Vitrine Companion on eligible devices in this scope</span>
                </label>
                <div>
                  <label style={{ fontSize: '0.74rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                    Tray Brand Label Override (optional)
                  </label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="Inherit Global Brand Name"
                    value={newPolicyTrayBrandName}
                    onChange={(e) => setNewPolicyTrayBrandName(e.target.value)}
                  />
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer', marginTop: '0.15rem', color: newPolicyIsActive ? 'var(--accent-success)' : 'var(--text-muted)' }}>
                  <input
                    type="checkbox"
                    checked={newPolicyIsActive}
                    onChange={(e) => setNewPolicyIsActive(e.target.checked)}
                  />
                  <span>Activate policy immediately (leave unchecked to save as Draft)</span>
                </label>
              </div>

              {createPolicyError && (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                    padding: '0.65rem 0.85rem',
                    borderRadius: '8px',
                    background: 'rgba(239, 68, 68, 0.14)',
                    border: '1px solid rgba(239, 68, 68, 0.35)',
                    color: 'var(--accent-danger)',
                    fontSize: '0.78rem'
                  }}
                >
                  <AlertCircle size={15} style={{ flexShrink: 0 }} />
                  <span>{createPolicyError}</span>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-glass" onClick={() => setShowCreateModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-glass btn-primary" disabled={!effectiveNewPolicyTargetId.trim()}>
                  Create Policy
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Edit Policy Modal */}
      {editingPolicy && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0, 0, 0, 0.75)',
            backdropFilter: 'blur(8px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
            padding: '1.5rem'
          }}
          onClick={() => setEditingPolicy(null)}
        >
          <div
            className="glass-card"
            style={{
              width: '100%',
              maxWidth: '780px',
              maxHeight: '90vh',
              overflowY: 'auto',
              display: 'flex',
              flexDirection: 'column',
              gap: '1.25rem',
              padding: '1.75rem',
              border: '1px solid var(--glass-border)',
              boxShadow: '0 25px 50px -12px rgba(15, 23, 42, 0.35)'
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Edit3 size={18} color="var(--primary)" />
                <h3 style={{ fontSize: '1.25rem', fontWeight: 700, margin: 0 }}>
                  Configure Policy: {editingPolicy.name}
                </h3>
              </div>
              <button
                onClick={() => setEditingPolicy(null)}
                style={{ background: 'none', border: 'none', color: 'var(--text-dim)', cursor: 'pointer' }}
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleSavePolicy} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>
                <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                  Policy Name
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  value={editingPolicy.name}
                  onChange={(e) => setEditingPolicy({ ...editingPolicy, name: e.target.value })}
                />
              </div>

              {editingPolicy.tier !== 'global' && editingPolicy.tier !== 'quicksupport' && (
                <>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                    <div>
                      <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                        Hierarchy Tier
                      </label>
                      <select
                        className="glass-select"
                        value={editingPolicy.tier}
                        onChange={(e) => {
                          const tier = e.target.value as 'client' | 'site' | 'role' | 'device';
                          const nextTarget =
                            tier === 'client'
                              ? tenants[0]?.id || ''
                              : tier === 'site'
                                ? allSites[0]?.id || ''
                                : tier === 'device'
                                  ? devices[0]?.id || ''
                                  : 'Workstation';
                          setEditingPolicy({ ...editingPolicy, tier, target_id: nextTarget });
                        }}
                      >
                        <option value="client">Tier 2: Client Tenant</option>
                        <option value="site">Tier 3: Site Location</option>
                        <option value="role">Tier 4: Device Role</option>
                        <option value="device">Tier 5: Specific Device</option>
                      </select>
                    </div>
                    <div>
                      <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                        Target Scope ({editingPolicy.tier})
                      </label>
                      {editingPolicy.tier === 'client' ? (
                        <select
                          className="glass-select"
                          value={editingPolicy.target_id || ''}
                          onChange={(e) => setEditingPolicy({ ...editingPolicy, target_id: e.target.value })}
                        >
                          {tenants.map((t) => (
                            <option key={t.id} value={t.id}>{t.name}</option>
                          ))}
                        </select>
                      ) : editingPolicy.tier === 'site' ? (
                        <select
                          className="glass-select"
                          value={editingPolicy.target_id || ''}
                          onChange={(e) => setEditingPolicy({ ...editingPolicy, target_id: e.target.value })}
                        >
                          {allSites.map((s) => (
                            <option key={s.id} value={s.id}>{s.name} ({s.subnet})</option>
                          ))}
                        </select>
                      ) : editingPolicy.tier === 'device' ? (
                        <select
                          className="glass-select"
                          value={editingPolicy.target_id || ''}
                          onChange={(e) => setEditingPolicy({ ...editingPolicy, target_id: e.target.value })}
                        >
                          {devices.map((d) => (
                            <option key={d.id} value={d.id}>{d.hostname} ({d.tenant_name || 'Unassigned'})</option>
                          ))}
                        </select>
                      ) : (
                        <input
                          type="text"
                          className="glass-input"
                          value={editingPolicy.target_id || ''}
                          onChange={(e) => setEditingPolicy({ ...editingPolicy, target_id: e.target.value })}
                        />
                      )}
                    </div>
                  </div>

                  <div style={{ background: 'rgba(148, 163, 184, 0.06)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.85rem 1rem', display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem' }}>
                      <span style={{ fontSize: '0.82rem', fontWeight: 700, color: 'var(--text-main)' }}>
                        Section Overrides (Only checked sections appear below; unchecked climb parent chain)
                      </span>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.76rem', fontWeight: 600, cursor: 'pointer', color: Number(editingPolicy.is_active ?? 1) !== 0 ? 'var(--accent-success)' : 'var(--accent-warning)' }}>
                        <input
                          type="checkbox"
                          checked={Number(editingPolicy.is_active ?? 1) !== 0}
                          onChange={(e) => setEditingPolicy({ ...editingPolicy, is_active: e.target.checked ? 1 : 0 })}
                        />
                        <span>{Number(editingPolicy.is_active ?? 1) !== 0 ? 'Policy Active' : 'Draft (Inactive)'}</span>
                      </label>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.4rem' }}>
                      {POLICY_OVERRIDE_SECTIONS.map((sec) => {
                        const checked = Boolean(enabledSections[sec.id]);
                        return (
                          <label
                            key={sec.id}
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              gap: '0.45rem',
                              padding: '0.32rem 0.5rem',
                              borderRadius: '6px',
                              border: `1px solid ${checked ? 'rgba(56, 189, 248, 0.45)' : 'var(--glass-border)'}`,
                              background: checked ? 'rgba(56, 189, 248, 0.1)' : 'transparent',
                              fontSize: '0.74rem',
                              color: checked ? 'var(--text-main)' : 'var(--text-dim)',
                              cursor: 'pointer'
                            }}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) => {
                                const on = e.target.checked;
                                setEnabledSections((prev) => ({ ...prev, [sec.id]: on }));
                                const curOv = new Set(editingPolicy.overrides || []);
                                if (on) sec.cols.forEach((c) => curOv.add(c));
                                else sec.cols.forEach((c) => curOv.delete(c));
                                setEditingPolicy({ ...editingPolicy, overrides: Array.from(curOv) });
                              }}
                            />
                            <span>{sec.label}</span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                  {!POLICY_OVERRIDE_SECTIONS.some((s) => enabledSections[s.id]) && (
                    <div style={{ padding: '0.7rem 0.9rem', borderRadius: '8px', background: 'rgba(148, 163, 184, 0.08)', border: '1px solid var(--glass-border)', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                      No override sections selected. This policy will inherit all settings from its parent tier until you check one or more sections above.
                    </div>
                  )}
                </>
              )}

              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.telemetry_patch) && (
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Telemetry Interval (Seconds)
                  </label>
                  <input
                    type="number"
                    min={5}
                    max={3600}
                    className="glass-input"
                    value={editingPolicy.telemetry_interval_sec}
                    onChange={(e) => setEditingPolicy({ ...editingPolicy, telemetry_interval_sec: Number(e.target.value) })}
                  />
                </div>

                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Patch Schedule Window
                  </label>
                  <input
                    type="text"
                    className="glass-input"
                    value={editingPolicy.patch_schedule || ''}
                    onChange={(e) => setEditingPolicy({ ...editingPolicy, patch_schedule: e.target.value })}
                  />
                </div>
              </div>
              )}

              {/* NinjaOne Parity: Patch Deployment Rings, Managed Endpoint Security & Backup Bindings */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.patch_security_backup) && (
              <div style={{ background: 'rgba(56, 189, 248, 0.05)', border: '1px solid rgba(56, 189, 248, 0.22)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--primary)' }}>
                  Patch Ring Rollout, Endpoint Security &amp; Backup Bindings
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Patch Deployment Ring
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.patch_ring || 'production'}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, patch_ring: e.target.value as Policy['patch_ring'] })}
                    >
                      <option value="canary">Ring 0 — Canary / Internal IT (0d delay)</option>
                      <option value="pilot">Ring 1 — Pilot Champions</option>
                      <option value="production">Ring 2 — Broad Production Fleet</option>
                    </select>
                  </div>
                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Ring Deferral Delay (Days post-release)
                    </label>
                    <input
                      type="number"
                      min={0}
                      max={60}
                      className="glass-input"
                      value={editingPolicy.patch_delay_days ?? 0}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, patch_delay_days: Number(e.target.value) })}
                    />
                  </div>
                </div>
                {enabledModules.backups && (
                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Endpoint Backup Policy
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.backup_policy_id || ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, backup_policy_id: e.target.value || null })}
                    >
                      <option value="">-- Inherit / Unbound --</option>
                      {backupPolicies.map((bp) => (
                        <option key={bp.id} value={bp.id}>
                          {bp.name} ({bp.engine})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <div style={{ display: 'flex', gap: '1.25rem', flexWrap: 'wrap', fontSize: '0.8rem' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.defender_managed ?? editingPolicy.managed_defender_enabled ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, defender_managed: e.target.checked ? 1 : 0, managed_defender_enabled: e.target.checked ? 1 : 0 })}
                    />
                    <span>Enforce Managed Defender / ClamAV Real-Time Protection</span>
                  </label>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.bitlocker_enforced ?? editingPolicy.bitlocker_enforcement ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, bitlocker_enforced: e.target.checked ? 1 : 0, bitlocker_enforcement: e.target.checked ? 1 : 0 })}
                    />
                    <span>Enforce BitLocker / FileVault / LUKS Volume Encryption &amp; Escrow</span>
                  </label>
                </div>
              </div>
              )}

              {/* Remote Session Privacy Consent & Auto-Lock Controls */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.remote_consent) && (
              <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                  Remote Control Privacy Consent &amp; Session Security
                </div>
                <div className="grid-2" style={{ gap: '0.85rem' }}>
                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      End-User Consent Prompt
                    </label>
                    <select
                      className="glass-select"
                      value={
                        editingPolicy.require_remote_consent === undefined || editingPolicy.require_remote_consent === null
                          ? ''
                          : editingPolicy.require_remote_consent
                            ? '1'
                            : '0'
                      }
                      onChange={(e) => {
                        const nextVal = e.target.value === '' ? undefined : Number(e.target.value);
                        const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'require_remote_consent');
                        if (nextVal !== undefined) nextOv.push('require_remote_consent');
                        setEditingPolicy({
                          ...editingPolicy,
                          require_remote_consent: nextVal,
                          overrides: nextOv
                        });
                      }}
                    >
                      {editingPolicy.tier !== 'global' && <option value="">Inherit from Parent Tier</option>}
                      <option value="1">Require User Approval Prompt</option>
                      <option value="0">Instant Connect (No Prompt)</option>
                    </select>
                  </div>

                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Consent Prompt Timeout (Seconds)
                    </label>
                    <input
                      type="number"
                      min={5}
                      max={300}
                      className="glass-input"
                      placeholder={editingPolicy.tier === 'global' ? '30' : 'Inherit'}
                      value={editingPolicy.consent_timeout_sec ?? ''}
                      onChange={(e) => {
                        const nextVal = e.target.value === '' ? undefined : Number(e.target.value);
                        const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'consent_timeout_sec');
                        if (nextVal !== undefined) nextOv.push('consent_timeout_sec');
                        setEditingPolicy({
                          ...editingPolicy,
                          consent_timeout_sec: nextVal,
                          overrides: nextOv
                        });
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Action If Consent Times Out
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.consent_timeout_action ?? ''}
                      onChange={(e) => {
                        const nextVal = (e.target.value || undefined) as 'allow' | 'deny' | undefined;
                        const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'consent_timeout_action');
                        if (nextVal !== undefined) nextOv.push('consent_timeout_action');
                        setEditingPolicy({
                          ...editingPolicy,
                          consent_timeout_action: nextVal,
                          overrides: nextOv
                        });
                      }}
                    >
                      {editingPolicy.tier !== 'global' && <option value="">Inherit from Parent Tier</option>}
                      <option value="deny">Deny Remote Session</option>
                      <option value="allow">Auto-Allow After Countdown</option>
                    </select>
                  </div>

                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Auto-Lock Workstation on Disconnect
                    </label>
                    <select
                      className="glass-select"
                      value={
                        editingPolicy.auto_lock_on_disconnect === undefined || editingPolicy.auto_lock_on_disconnect === null
                          ? ''
                          : editingPolicy.auto_lock_on_disconnect
                            ? '1'
                            : '0'
                      }
                      onChange={(e) => {
                        const nextVal = e.target.value === '' ? undefined : Number(e.target.value);
                        const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'auto_lock_on_disconnect');
                        if (nextVal !== undefined) nextOv.push('auto_lock_on_disconnect');
                        setEditingPolicy({
                          ...editingPolicy,
                          auto_lock_on_disconnect: nextVal,
                          overrides: nextOv
                        });
                      }}
                    >
                      {editingPolicy.tier !== 'global' && <option value="">Inherit from Parent Tier</option>}
                      <option value="1">Auto-Lock Screen on Disconnect</option>
                      <option value="0">Leave Session Unlocked</option>
                    </select>
                  </div>

                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Live Chat Archive Log Access
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.chat_archive_min_role || (editingPolicy.tier === 'global' ? 'technician' : '')}
                      onChange={(e) => {
                        const nextVal = e.target.value === '' ? undefined : e.target.value;
                        const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'chat_archive_min_role');
                        if (nextVal !== undefined) nextOv.push('chat_archive_min_role');
                        setEditingPolicy({
                          ...editingPolicy,
                          chat_archive_min_role: nextVal,
                          overrides: nextOv
                        });
                      }}
                    >
                      {editingPolicy.tier !== 'global' && <option value="">Inherit from Parent Tier</option>}
                      <option value="technician">Technicians &amp; Admins (Default)</option>
                      <option value="admin">Admins &amp; Super Admins Only</option>
                      <option value="super_admin">Super Admins Only</option>
                      {customRoles.map((r) => (
                        <option key={r.id} value={`role:${r.id}`}>
                          Custom Role: {r.name} (+ Super Admins)
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label style={{ fontSize: '0.76rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      When Locked or at Sign-In Screen
                    </label>
                    <select
                      className="glass-select"
                      value={
                        editingPolicy.consent_skip_when_locked === undefined || editingPolicy.consent_skip_when_locked === null
                          ? ''
                          : editingPolicy.consent_skip_when_locked
                            ? '1'
                            : '0'
                      }
                      onChange={(e) => {
                        const nextVal = e.target.value === '' ? undefined : Number(e.target.value);
                        const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'consent_skip_when_locked');
                        if (nextVal !== undefined) nextOv.push('consent_skip_when_locked');
                        setEditingPolicy({
                          ...editingPolicy,
                          consent_skip_when_locked: nextVal,
                          overrides: nextOv
                        });
                      }}
                    >
                      {editingPolicy.tier !== 'global' && <option value="">Inherit from Parent Tier</option>}
                      <option value="1">Skip Prompt When Locked or at Sign-In</option>
                      <option value="0">Always Prompt Even If Locked</option>
                    </select>
                  </div>

                  <div style={{ gridColumn: '1 / -1', marginTop: '0.25rem' }}>
                    {(() => {
                      const isGlobalTier = editingPolicy.tier === 'global';
                      const ovSet = new Set(editingPolicy.overrides || []);
                      const isOverridingRoles =
                        isGlobalTier ||
                        ovSet.has('consent_skip_roles_json') ||
                        editingPolicy.consent_skip_roles_json !== undefined;
                      const activeRoles: string[] = (() => {
                        if (typeof editingPolicy.consent_skip_roles_json === 'string' && editingPolicy.consent_skip_roles_json.trim()) {
                          try {
                            const parsed = JSON.parse(editingPolicy.consent_skip_roles_json);
                            if (Array.isArray(parsed)) return parsed.map((r) => String(r).trim()).filter(Boolean);
                          } catch {
                            // fall through
                          }
                        }
                        if (Array.isArray(editingPolicy.consent_skip_roles)) {
                          return editingPolicy.consent_skip_roles.map((r) => String(r).trim()).filter(Boolean);
                        }
                        return ['Server', 'Domain Controller'];
                      })();
                      const standardRoles = ['Server', 'Domain Controller', 'Workstation', 'Laptop', 'Virtual Machine'];
                      const allDisplayedRoles = Array.from(new Set([...standardRoles, ...activeRoles]));
                      const applyRoles = (nextRoles: string[]) => {
                        const cleaned = Array.from(new Set(nextRoles.map((r) => r.trim()).filter(Boolean)));
                        const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'consent_skip_roles_json');
                        if (!isGlobalTier) nextOv.push('consent_skip_roles_json');
                        setEditingPolicy({
                          ...editingPolicy,
                          consent_skip_roles_json: JSON.stringify(cleaned),
                          consent_skip_roles: cleaned,
                          overrides: nextOv
                        });
                      };
                      return (
                        <div style={{ padding: '0.75rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.05)', border: '1px solid var(--glass-border)' }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.45rem' }}>
                            <div>
                              <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-main)' }}>
                                Skip Consent Prompt by Device Role
                              </div>
                              <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                                Endpoints matching these roles allow unattended connections without prompting (Ghost Sessions always connect unprompted).
                              </div>
                            </div>
                            {!isGlobalTier && (
                              <select
                                className="glass-select"
                                style={{ width: 'auto', fontSize: '0.74rem', padding: '0.25rem 0.5rem' }}
                                value={isOverridingRoles ? 'override' : 'inherit'}
                                onChange={(e) => {
                                  const nextOv = (editingPolicy.overrides || []).filter((c) => c !== 'consent_skip_roles_json');
                                  if (e.target.value === 'inherit') {
                                    setEditingPolicy({
                                      ...editingPolicy,
                                      consent_skip_roles_json: undefined,
                                      consent_skip_roles: undefined,
                                      overrides: nextOv
                                    });
                                  } else {
                                    nextOv.push('consent_skip_roles_json');
                                    setEditingPolicy({
                                      ...editingPolicy,
                                      consent_skip_roles_json: JSON.stringify(activeRoles),
                                      consent_skip_roles: activeRoles,
                                      overrides: nextOv
                                    });
                                  }
                                }}
                              >
                                <option value="inherit">Inherit from Parent Tier</option>
                                <option value="override">Override Skip Roles</option>
                              </select>
                            )}
                          </div>
                          {isOverridingRoles && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem' }}>
                                {allDisplayedRoles.map((roleName) => {
                                  const checked = activeRoles.some((r) => r.toLowerCase() === roleName.toLowerCase());
                                  return (
                                    <label
                                      key={roleName}
                                      style={{
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '0.35rem',
                                        padding: '0.28rem 0.6rem',
                                        borderRadius: '999px',
                                        fontSize: '0.74rem',
                                        cursor: 'pointer',
                                        background: checked ? 'rgba(56, 189, 248, 0.16)' : 'rgba(148, 163, 184, 0.08)',
                                        border: `1px solid ${checked ? 'rgba(56, 189, 248, 0.45)' : 'var(--glass-border)'}`,
                                        color: checked ? 'var(--primary)' : 'var(--text-muted)'
                                      }}
                                    >
                                      <input
                                        type="checkbox"
                                        checked={checked}
                                        onChange={(e) => {
                                          if (e.target.checked) {
                                            applyRoles([...activeRoles, roleName]);
                                          } else {
                                            applyRoles(activeRoles.filter((r) => r.toLowerCase() !== roleName.toLowerCase()));
                                          }
                                        }}
                                      />
                                      <span>{roleName}</span>
                                    </label>
                                  );
                                })}
                              </div>
                              <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center' }}>
                                <input
                                  type="text"
                                  className="glass-input"
                                  style={{ fontSize: '0.74rem', padding: '0.3rem 0.55rem', maxWidth: '280px' }}
                                  placeholder="Add custom role & press Enter (e.g. Kiosk)"
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                      e.preventDefault();
                                      const val = e.currentTarget.value.trim();
                                      if (val) {
                                        applyRoles([...activeRoles, val]);
                                        e.currentTarget.value = '';
                                      }
                                    }
                                  }}
                                />
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })()}
                  </div>
                </div>
              </div>
              )}

              {/* Update Reminder & Reboot Controls */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.reboot_snooze) && (
              <>
              <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  <Clock size={16} color="var(--primary)" />
                  <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                    Tray Update Reminder &amp; Reboot Snooze Policy
                  </span>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                  <div>
                    <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Maximum Snooze Duration (Hours)
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.max_snooze_hours ?? 8}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, max_snooze_hours: Number(e.target.value) })}
                    >
                      <option value={1}>1 Hour (Strict)</option>
                      <option value={2}>2 Hours</option>
                      <option value={4}>4 Hours</option>
                      <option value={8}>8 Hours (Standard Business Day)</option>
                      <option value={12}>12 Hours</option>
                      <option value={24}>24 Hours (1 Day)</option>
                    </select>
                    <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)', marginTop: '0.2rem', display: 'block' }}>
                      Cumulative snooze allowed before forced reboot sequence engages.
                    </span>
                  </div>

                  <div>
                    <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Final Transparent Countdown (Seconds)
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.final_countdown_sec ?? 300}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, final_countdown_sec: Number(e.target.value) })}
                    >
                      <option value={60}>60 Seconds (1 Minute)</option>
                      <option value={180}>180 Seconds (3 Minutes)</option>
                      <option value={300}>300 Seconds (5 Minutes - Default)</option>
                      <option value={600}>600 Seconds (10 Minutes)</option>
                    </select>
                    <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)', marginTop: '0.2rem', display: 'block' }}>
                      Timer displayed on bottom-left transparent HUD before shutdown.
                    </span>
                  </div>
                </div>

                <div style={{ marginTop: '0.25rem' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.force_reboot_after_snooze)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, force_reboot_after_snooze: e.target.checked ? 1 : 0 })}
                    />
                    <span>Force Reboot when Maximum Snooze Timeout is reached</span>
                  </label>
                </div>
              </div>

              <div>
                <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                  Patch Reboot Enforcement Description
                </label>
                <input
                  type="text"
                  className="glass-input"
                  value={editingPolicy.patch_reboot_enforcement || ''}
                  onChange={(e) => setEditingPolicy({ ...editingPolicy, patch_reboot_enforcement: e.target.value })}
                />
              </div>
              </>
              )}

              {/* LAPS & Local Administrator Governance (never applies to QuickSupport, which does not touch local accounts) */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.laps_offboarding) && (
              String(editingPolicy.tier || '').toLowerCase() === 'quicksupport' ? (
                <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', fontSize: '0.82rem', color: 'var(--text-dim)' }}>
                  QuickSupport sessions never create or change local accounts, so LAPS settings do not apply here. Set them on Global, Client, Location, or Role policies for installed agents.
                </div>
              ) : (
              <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  <KeyRound size={16} color="var(--accent-warning)" />
                  <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                    Automated Local Administrator (LAPS) Vault &amp; Endpoint Account Governance
                  </span>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                  <div>
                    <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Local Admin Account Name (Supports Template Tokens)
                    </label>
                    <input
                      type="text"
                      className="glass-input"
                      placeholder="e.g. VitrineAdmin or {ClientSlug}Admin"
                      value={editingPolicy.laps_account_name ?? ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_account_name: e.target.value })}
                    />
                    <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)', marginTop: '0.2rem', display: 'block' }}>
                      Tokens: <code>{'{ClientSlug}'}</code>, <code>{'{SiteSlug}'}</code>, <code>{'{Role}'}</code> (e.g. <code>{'{ClientSlug}Admin'}</code>)
                    </span>
                  </div>

                  <div>
                    <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Password Generation Mode
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.laps_password_mode || 'random'}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_password_mode: e.target.value as 'random' | 'passphrase' | 'static' })}
                    >
                      <option value="random">Random High-Entropy Characters</option>
                      <option value="passphrase">Human-Readable Diceware Passphrase</option>
                      <option value="static">Static Emergency Admin Password</option>
                    </select>
                  </div>
                </div>

                {(editingPolicy.laps_password_mode || 'random') === 'random' && (
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                    <div>
                      <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                        Random Password Length
                      </label>
                      <select
                        className="glass-select"
                        value={editingPolicy.laps_password_length ?? 24}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_password_length: Number(e.target.value) })}
                      >
                        <option value={16}>16 Characters</option>
                        <option value={20}>20 Characters</option>
                        <option value={24}>24 Characters (Standard)</option>
                        <option value={32}>32 Characters (High Security)</option>
                      </select>
                    </div>
                    <div>
                      <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                        Character Complexity
                      </label>
                      <select
                        className="glass-select"
                        value={editingPolicy.laps_complexity || 'alphanumeric_symbols'}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_complexity: e.target.value })}
                      >
                        <option value="alphanumeric_symbols">Upper + Lower + Numbers + Symbols</option>
                        <option value="alphanumeric">Alphanumeric Only (No Symbols)</option>
                      </select>
                    </div>
                  </div>
                )}

                {editingPolicy.laps_password_mode === 'passphrase' && (
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                    <div>
                      <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                        Passphrase Word Count
                      </label>
                      <select
                        className="glass-select"
                        value={editingPolicy.laps_passphrase_words ?? 4}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_passphrase_words: Number(e.target.value) })}
                      >
                        <option value={3}>3 Words + Number</option>
                        <option value={4}>4 Words + Number (Recommended)</option>
                        <option value={5}>5 Words + Number</option>
                        <option value={6}>6 Words + Number (Max Entropy)</option>
                      </select>
                    </div>
                    <div>
                      <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                        Word Separator
                      </label>
                      <select
                        className="glass-select"
                        value={editingPolicy.laps_passphrase_separator || '-'}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_passphrase_separator: e.target.value })}
                      >
                        <option value="-">Hyphen (-) e.g. Cobalt-Falcon-84!</option>
                        <option value=".">Period (.) e.g. Cobalt.Falcon.84!</option>
                        <option value="_">Underscore (_) e.g. Cobalt_Falcon_84!</option>
                      </select>
                    </div>
                  </div>
                )}

                {editingPolicy.laps_password_mode === 'static' && (
                  <div>
                    <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Static Local Admin Password (Per Client / Site / Role Tier)
                    </label>
                    <input
                      type="password"
                      className="glass-input"
                      placeholder="Enter static fallback local admin password..."
                      value={editingPolicy.laps_static_password || ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_static_password: e.target.value })}
                    />
                  </div>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                  <div>
                    <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Rotation Frequency (Days)
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.laps_rotation_days ?? 30}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_rotation_days: Number(e.target.value) })}
                    >
                      <option value={1}>1 Day (Daily)</option>
                      <option value={7}>7 Days (Weekly)</option>
                      <option value={14}>14 Days (Bi-weekly)</option>
                      <option value={30}>30 Days (Monthly - Recommended)</option>
                      <option value={60}>60 Days</option>
                      <option value={90}>90 Days (Quarterly)</option>
                    </select>
                  </div>

                  <div>
                    <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Post-Access Rotation Grace Window (Hours)
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.laps_post_access_grace_hours ?? 2}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_post_access_grace_hours: Number(e.target.value) })}
                    >
                      <option value={1}>1 Hour</option>
                      <option value={2}>2 Hours (Recommended)</option>
                      <option value={4}>4 Hours</option>
                      <option value={8}>8 Hours</option>
                    </select>
                  </div>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginTop: '0.25rem' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.laps_enabled ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_enabled: e.target.checked ? 1 : 0 })}
                    />
                    <span>Enable Automated LAPS for endpoints bound to this policy</span>
                  </label>

                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.laps_auto_create_account ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_auto_create_account: e.target.checked ? 1 : 0 })}
                    />
                    <span>Ensure &amp; Auto-Create Managed Local Admin Account on Endpoint PCs (Add to Administrators / sudoers &amp; keep enabled)</span>
                  </label>

                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.laps_rotate_on_access ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_rotate_on_access: e.target.checked ? 1 : 0 })}
                    />
                    <span>Automatically rotate password after technician reveals/accesses it</span>
                  </label>

                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.laps_disable_builtin_sid500_admin ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_disable_builtin_sid500_admin: e.target.checked ? 1 : 0 })}
                    />
                    <span>Harden Endpoint: Automatically disable the default built-in local Administrator account once managed LAPS access is active</span>
                  </label>
                </div>

                {/* Old Account Cleanup on Username Rename + 4-Tier Offboarding Local Admin Governance */}
                <div style={{ marginTop: '0.5rem', paddingTop: '0.75rem', borderTop: '1px solid var(--border-color)', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                  <div style={{ fontSize: '0.82rem', fontWeight: 700, color: 'var(--accent-warning)' }}>
                    Account Rename Cleanup &amp; 4-Tier Offboarding Local Admin Rules
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                    <div>
                      <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.3rem' }}>
                        Previous Managed Account on Rename
                      </label>
                      <select
                        className="glass-select"
                        value={editingPolicy.laps_cleanup_old_account_on_rename || 'disable'}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_cleanup_old_account_on_rename: e.target.value as Policy['laps_cleanup_old_account_on_rename'] })}
                      >
                        <option value="disable">Disable Old Managed Account (Safe Default)</option>
                        <option value="delete">Delete Old Managed Account Completely</option>
                        <option value="keep">Leave Old Managed Account Untouched</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.3rem' }}>
                        Offline Pending-Offboard Auto-Archive (Days)
                      </label>
                      <select
                        className="glass-select"
                        value={editingPolicy.offboard_offline_auto_archive_days ?? 14}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, offboard_offline_auto_archive_days: Number(e.target.value) })}
                      >
                        <option value={3}>3 Days Offline &rarr; Move to Archive</option>
                        <option value={7}>7 Days Offline &rarr; Move to Archive</option>
                        <option value={14}>14 Days Offline &rarr; Move to Archive (Default)</option>
                        <option value={30}>30 Days Offline &rarr; Move to Archive</option>
                        <option value={60}>60 Days Offline &rarr; Move to Archive</option>
                      </select>
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.75rem' }}>
                    <div>
                      <label style={{ fontSize: '0.73rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.3rem' }}>
                        Explicit Device Removal
                      </label>
                      <select
                        className="glass-select"
                        style={{ fontSize: '0.76rem' }}
                        value={editingPolicy.laps_offboard_explicit_device_action || 'remove_account'}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_offboard_explicit_device_action: e.target.value as Policy['laps_offboard_explicit_device_action'] })}
                      >
                        <option value="remove_account">Remove Local Admin Account</option>
                        <option value="disable_account">Disable Local Admin Account</option>
                        <option value="keep_account_rotate_final">Keep Account &amp; Rotate Final Password</option>
                        <option value="keep_account_as_is">Keep Local Admin Account As-Is</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ fontSize: '0.73rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.3rem' }}>
                        Client Archived
                      </label>
                      <select
                        className="glass-select"
                        style={{ fontSize: '0.76rem' }}
                        value={editingPolicy.laps_offboard_client_archived_action || 'keep_account_rotate_final'}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_offboard_client_archived_action: e.target.value as Policy['laps_offboard_client_archived_action'] })}
                      >
                        <option value="keep_account_rotate_final">Keep Account &amp; Rotate Final Password</option>
                        <option value="remove_account">Remove Local Admin Account</option>
                        <option value="disable_account">Disable Local Admin Account</option>
                        <option value="keep_account_as_is">Keep Local Admin Account As-Is</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ fontSize: '0.73rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.3rem' }}>
                        Client Deleted
                      </label>
                      <select
                        className="glass-select"
                        style={{ fontSize: '0.76rem' }}
                        value={editingPolicy.laps_offboard_client_deleted_action || 'remove_account'}
                        onChange={(e) => setEditingPolicy({ ...editingPolicy, laps_offboard_client_deleted_action: e.target.value as Policy['laps_offboard_client_deleted_action'] })}
                      >
                        <option value="remove_account">Remove Local Admin Account</option>
                        <option value="disable_account">Disable Local Admin Account</option>
                        <option value="keep_account_rotate_final">Keep Account &amp; Rotate Final Password</option>
                        <option value="keep_account_as_is">Keep Local Admin Account As-Is</option>
                      </select>
                    </div>
                  </div>
                </div>
              </div>
              ))}

              {/* Security Verification */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.mfa_secrets) && (
              <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  <ShieldCheck size={16} color="var(--accent-success)" />
                  <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                    Sensitive Data Protection
                  </span>
                </div>

                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(editingPolicy.require_mfa_for_secrets ?? 1)}
                    onChange={(e) => setEditingPolicy({ ...editingPolicy, require_mfa_for_secrets: e.target.checked ? 1 : 0 })}
                  />
                  <span>Require two-factor authentication to reveal Local Admin passwords, BitLocker keys, and encrypted fields</span>
                </label>
              </div>
              )}

              {/* Telemetry & Audit Retention */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.telemetry_audit) && (
              <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  <Database size={16} color="var(--primary)" />
                  <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                    Telemetry History Retention &amp; Hardware/Network Watchdogs
                  </span>
                </div>

                <div>
                  <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Performance History Storage Retention (Days)
                  </label>
                  <select
                    className="glass-select"
                    value={editingPolicy.telemetry_history_retention_days ?? 90}
                    onChange={(e) => setEditingPolicy({ ...editingPolicy, telemetry_history_retention_days: Number(e.target.value) })}
                  >
                    <option value={30}>30 Days</option>
                    <option value={60}>60 Days</option>
                    <option value={90}>90 Days (Quarterly Standard)</option>
                    <option value={180}>180 Days (Half Year)</option>
                    <option value={365}>365 Days (1 Full Year)</option>
                  </select>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.hardware_audit_enabled ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, hardware_audit_enabled: e.target.checked ? 1 : 0 })}
                    />
                    <span>Track and audit hardware alterations (RAM upgrades, disk swaps, GPU changes) with PCI vendor decoding</span>
                  </label>

                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={Boolean(editingPolicy.network_drift_detection_enabled ?? 1)}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, network_drift_detection_enabled: e.target.checked ? 1 : 0 })}
                    />
                    <span>Log network transitions and alert on unauthorized/rogue corporate subnet drift</span>
                  </label>
                </div>
              </div>
              )}

              {/* Self-Healing Circuit Breaker */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.self_healing) && (
              <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  <Zap size={16} color="#a855f7" />
                  <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                    Automated Self-Healing Circuit Breakers &amp; Ticketing
                  </span>
                </div>

                <div>
                  <label style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Max Remediation Runs Per Hour (Flap Breaker)
                  </label>
                  <select
                    className="glass-select"
                    value={editingPolicy.self_healing_max_hourly_runs ?? 3}
                    onChange={(e) => setEditingPolicy({ ...editingPolicy, self_healing_max_hourly_runs: Number(e.target.value) })}
                  >
                    <option value={1}>1 Run / Hour (Conservative)</option>
                    <option value={3}>3 Runs / Hour (Recommended Default)</option>
                    <option value={5}>5 Runs / Hour</option>
                    <option value={10}>10 Runs / Hour</option>
                  </select>
                </div>

                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                  <input
                    type="checkbox"
                    checked={Boolean(editingPolicy.self_healing_alert_psa ?? 1)}
                    onChange={(e) => setEditingPolicy({ ...editingPolicy, self_healing_alert_psa: e.target.checked ? 1 : 0 })}
                  />
                  <span>Automatically open High-Priority Support Ticket when self-healing triggers</span>
                </label>
              </div>
              )}

              {/* Companion Agent Tray Branding, Icon Override & Popup Menu Customizer */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.tray_branding) && (
              <div style={{ background: 'rgba(0, 242, 254, 0.04)', border: '1px solid rgba(0, 242, 254, 0.25)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                    <Monitor size={16} color="var(--primary)" />
                    <span style={{ fontWeight: 700, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                      Companion Agent Tray Branding &amp; Interactive Menu
                    </span>
                  </div>
                  <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                    Pushed live over WSS (or next check-in) • Manage agent version rollouts in Settings → Updates &amp; System Backups
                  </span>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={editingPolicy.tray_enabled !== 0 && editingPolicy.tray_enabled !== false}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, tray_enabled: e.target.checked ? 1 : 0 })}
                    />
                    <span>Enable Endpoint System Tray Icon &amp; Support Menu (uncheck on headless servers to run service-only)</span>
                  </label>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                    <input
                      type="checkbox"
                      checked={editingPolicy.companion_auto_deploy !== 0 && editingPolicy.companion_auto_deploy !== false}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, companion_auto_deploy: e.target.checked ? 1 : 0 })}
                    />
                    <span>Auto-deploy Vitrine Companion &amp; Tray onto online devices in this tier</span>
                  </label>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                  <div>
                    <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Tray Brand / Company Label Override
                    </label>
                    <input
                      type="text"
                      className="glass-input"
                      placeholder="Inherit Global Brand Name"
                      value={editingPolicy.tray_brand_name || ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, tray_brand_name: e.target.value })}
                    />
                  </div>
                  <div>
                    <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Tray &amp; Notification Theme
                    </label>
                    <select
                      className="glass-select"
                      value={editingPolicy.tray_theme_mode || 'inherit'}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, tray_theme_mode: e.target.value as Policy['tray_theme_mode'] })}
                    >
                      <option value="inherit">Inherit Parent / Global Theme</option>
                      <option value="system">Follow Operating System Theme</option>
                      <option value="dark">Dark</option>
                      <option value="light">Light</option>
                    </select>
                  </div>
                </div>

                {/* Custom Tray Icon Upload */}
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.85rem', padding: '0.65rem 0.85rem', background: 'var(--surface-panel-muted)', borderRadius: '6px', border: '1px solid var(--glass-border)', flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                    {(() => {
                      const safeEditIcon = sanitizeSafeUrl(editingPolicy.tray_icon_url, true);
                      return safeEditIcon ? (
                        <img
                          src={safeEditIcon}
                          alt="Tray Icon"
                          style={{ height: '32px', width: '32px', borderRadius: '6px', objectFit: 'contain', background: 'var(--surface-panel)', padding: '2px' }}
                        />
                      ) : (
                        <div style={{ height: '32px', width: '32px', borderRadius: '6px', background: 'var(--surface-panel)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '0.65rem', color: 'var(--text-dim)' }}>
                          Auto
                        </div>
                      );
                    })()}
                    <div>
                      <div style={{ fontSize: '0.78rem', fontWeight: 600 }}>Custom Tier EXE &amp; Tray Icon (PNG / JPEG / WebP / ICO)</div>
                      <div style={{ fontSize: '0.71rem', color: trayIconStatus ? 'var(--accent-success)' : 'var(--text-dim)' }}>
                        {trayIconStatus || (editingPolicy.tray_icon_url ? `Embedded in EXEs & Tray: ${editingPolicy.tray_icon_url}` : 'Inheriting global or parent tier logo')}
                      </div>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center' }}>
                    <input
                      ref={trayIconInputRef}
                      type="file"
                      accept="image/png,image/jpeg,image/webp,image/x-icon,.ico"
                      style={{ display: 'none' }}
                      onChange={handleTrayIconFileSelect}
                    />
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem' }}
                      disabled={uploadingTrayIcon}
                      onClick={() => trayIconInputRef.current?.click()}
                    >
                      <Upload size={12} /> {uploadingTrayIcon ? 'Uploading...' : 'Crop & Upload Icon'}
                    </button>
                    {editingPolicy.tray_icon_url && (
                      <button
                        type="button"
                        className="btn-glass btn-danger"
                        style={{ fontSize: '0.72rem', padding: '0.28rem 0.55rem' }}
                        onClick={() => setEditingPolicy({ ...editingPolicy, tray_icon_url: '' })}
                      >
                        Clear
                      </button>
                    )}
                  </div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                  <div>
                    <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Hover Tooltip Text
                    </label>
                    <input
                      type="text"
                      className="glass-input"
                      placeholder="Protected by Enterprise IT Support"
                      value={editingPolicy.tray_tooltip || ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, tray_tooltip: e.target.value })}
                    />
                  </div>
                  <div>
                    <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Support Portal URL
                    </label>
                    <input
                      type="url"
                      className="glass-input"
                      placeholder="https://support.yourdomain.com"
                      value={editingPolicy.tray_support_url || ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, tray_support_url: e.target.value })}
                    />
                  </div>
                  <div>
                    <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Helpdesk Phone Number
                    </label>
                    <input
                      type="text"
                      className="glass-input"
                      placeholder="+1 (800) 555-0199"
                      value={editingPolicy.tray_support_phone || ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, tray_support_phone: e.target.value })}
                    />
                  </div>
                  <div>
                    <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Helpdesk Support Email
                    </label>
                    <input
                      type="email"
                      className="glass-input"
                      placeholder="helpdesk@yourdomain.com"
                      value={editingPolicy.tray_support_email || ''}
                      onChange={(e) => setEditingPolicy({ ...editingPolicy, tray_support_email: e.target.value })}
                    />
                  </div>
                </div>

                {/* Interactive Popup Menu Builder + Live Taskbar Tray Preview */}
                <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.75rem', display: 'grid', gridTemplateColumns: 'minmax(0, 1.35fr) minmax(260px, 0.9fr)', gap: '1rem', alignItems: 'start' }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--text-main)' }}>
                        Popup Context Menu Actions ({getEditingTrayItems(editingPolicy).length})
                      </span>
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.72rem', padding: '0.22rem 0.55rem' }}
                        onClick={handleAddTrayMenuItem}
                      >
                        <Plus size={12} /> Add Menu Item
                      </button>
                    </div>

                    {getEditingTrayItems(editingPolicy).map((item, idx) => (
                      <div
                        key={item.id || idx}
                        style={{
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.4rem',
                          padding: '0.55rem',
                          borderRadius: '6px',
                          background: 'var(--surface-panel-muted)',
                          border: '1px solid var(--border-color)'
                        }}
                      >
                        <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center' }}>
                          <input
                            type="checkbox"
                            checked={item.enabled !== false}
                            onChange={(e) => handleUpdateTrayMenuItem(idx, { enabled: e.target.checked })}
                            title="Enable menu item"
                          />
                          <input
                            type="text"
                            className="glass-input"
                            style={{ flex: 1, minWidth: 0, padding: '0.32rem 0.5rem', fontSize: '0.76rem' }}
                            placeholder="Menu Label"
                            value={item.label}
                            onChange={(e) => handleUpdateTrayMenuItem(idx, { label: e.target.value })}
                          />
                          <button
                            type="button"
                            className="btn-glass btn-danger btn-icon"
                            style={{ padding: '0.28rem', flexShrink: 0 }}
                            onClick={() => handleRemoveTrayMenuItem(idx)}
                            title="Remove menu item"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: item.type === 'separator' ? '1fr' : '1.05fr 1.15fr', gap: '0.45rem' }}>
                          <select
                            className="glass-select"
                            style={{ width: '100%', minWidth: 0, padding: '0.32rem 0.5rem', fontSize: '0.74rem' }}
                            value={item.type}
                            onChange={(e) => handleUpdateTrayMenuItem(idx, { type: e.target.value as TrayMenuItemType })}
                          >
                            <option value="message_support">Message IT Support</option>
                            <option value="open_url">Open URL / Portal</option>
                            <option value="endpoint_status">Show Endpoint Status</option>
                            <option value="copy_hostname_ip">Copy Device Name &amp; IP</option>
                            <option value="custom_info">Custom Info / Notice</option>
                            <option value="separator">Divider Separator (---)</option>
                          </select>
                          {item.type !== 'separator' && (
                            <input
                              type="text"
                              className="glass-input"
                              style={{ width: '100%', minWidth: 0, padding: '0.32rem 0.5rem', fontSize: '0.74rem' }}
                              placeholder={
                                item.type === 'open_url'
                                  ? 'https://... (or Support URL)'
                                  : item.type === 'custom_info'
                                    ? 'Notice text / subtitle...'
                                    : 'Optional note or email'
                              }
                              value={item.target || ''}
                              onChange={(e) => handleUpdateTrayMenuItem(idx, { target: e.target.value })}
                            />
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Live Visual Tray Menu Preview */}
                  {(() => {
                    const isDarkPreview = editingPolicy.tray_theme_mode !== 'light';
                    const brandLabel = editingPolicy.tray_brand_name?.trim() || 'Vitrine RMM Support';
                    const bgCol = isDarkPreview ? '#0f172a' : '#f8fafc';
                    const cardCol = isDarkPreview ? '#1e293b' : '#ffffff';
                    const txtCol = isDarkPreview ? '#f1f5f9' : '#0f172a';
                    const mutCol = isDarkPreview ? '#94a3b8' : '#64748b';
                    const brdCol = isDarkPreview ? 'rgba(148,163,184,0.22)' : 'rgba(15,23,42,0.12)';
                    const visibleItems = getEditingTrayItems(editingPolicy).filter((it) => it.enabled !== false);
                    return (
                      <div style={{ padding: '0.75rem', borderRadius: '10px', background: bgCol, border: `1px solid ${brdCol}`, display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span style={{ fontSize: '0.68rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em', color: mutCol }}>
                            Live Endpoint Tray Preview
                          </span>
                          <span style={{ fontSize: '0.65rem', color: '#34d399' }}>● Connected</span>
                        </div>
                        <div style={{ borderRadius: '8px', background: cardCol, border: `1px solid ${brdCol}`, boxShadow: '0 10px 25px rgba(0,0,0,0.28)', overflow: 'hidden', color: txtCol }}>
                          <div style={{ padding: '0.55rem 0.7rem', borderBottom: `1px solid ${brdCol}`, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            {(() => {
                              const safePreviewIcon = sanitizeSafeUrl(editingPolicy.tray_icon_url, true);
                              return safePreviewIcon ? (
                                <img src={safePreviewIcon} alt="Brand" style={{ width: 20, height: 20, borderRadius: 4, objectFit: 'contain' }} />
                              ) : (
                                <div style={{ width: 20, height: 20, borderRadius: 4, background: 'linear-gradient(135deg,#00f2fe,#4facfe)', color: '#0f172a', fontWeight: 800, fontSize: '0.72rem', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                                  {brandLabel.slice(0, 1).toUpperCase()}
                                </div>
                              );
                            })()}
                            <div style={{ minWidth: 0 }}>
                              <div style={{ fontSize: '0.76rem', fontWeight: 700, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{brandLabel}</div>
                              <div style={{ fontSize: '0.64rem', color: mutCol, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                {editingPolicy.tray_tooltip || 'Protected & Managed Endpoint'}
                              </div>
                            </div>
                          </div>
                          {(editingPolicy.tray_support_phone || editingPolicy.tray_support_email) && (
                            <div style={{ padding: '0.3rem 0.7rem', fontSize: '0.64rem', color: mutCol, borderBottom: `1px solid ${brdCol}` }}>
                              {editingPolicy.tray_support_phone ? `${editingPolicy.tray_support_phone} ` : ''}
                              {editingPolicy.tray_support_email ? `• ${editingPolicy.tray_support_email}` : ''}
                            </div>
                          )}
                          <div style={{ padding: '0.25rem 0', display: 'flex', flexDirection: 'column' }}>
                            {visibleItems.map((it, i) =>
                              it.type === 'separator' ? (
                                <div key={it.id || i} style={{ margin: '0.25rem 0.5rem', borderTop: `1px solid ${brdCol}` }} />
                              ) : (
                                <button
                                  key={it.id || i}
                                  type="button"
                                  onClick={() => setTrayPreviewToast(`Clicked "${it.label || it.type}" (${it.type})`)}
                                  style={{
                                    textAlign: 'left',
                                    background: 'transparent',
                                    border: 'none',
                                    color: txtCol,
                                    padding: '0.35rem 0.75rem',
                                    fontSize: '0.73rem',
                                    cursor: 'pointer'
                                  }}
                                >
                                  {it.label || it.type}
                                </button>
                              )
                            )}
                            {visibleItems.length === 0 && (
                              <div style={{ padding: '0.45rem 0.75rem', fontSize: '0.7rem', color: mutCol }}>No enabled menu items</div>
                            )}
                          </div>
                        </div>
                        {trayPreviewToast && (
                          <div style={{ fontSize: '0.67rem', color: '#38bdf8' }}>{trayPreviewToast}</div>
                        )}
                      </div>
                    );
                  })()}
                </div>
              </div>
              )}

              {/* Visual Dynamic Notice & Reboot Banner Editor */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.interactive_banner) && (() => {
                const bCfg = getEditingBannerCfg(editingPolicy);
                const snoozeText = snoozeCsvDraft ?? bCfg.snoozeIntervalsMin.join(', ');
                const isDarkBanner = bCfg.themeMode !== 'light';
                return (
                  <div style={{ background: 'rgba(139, 92, 246, 0.05)', border: '1px solid rgba(139, 92, 246, 0.28)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                      <div>
                        <span style={{ fontWeight: 700, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                          Visual Dynamic Notice &amp; Reboot Banner Designer
                        </span>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                          Customize interactive end-user notifications and forced/snoozable reboot prompts across Windows, macOS, and Linux
                        </div>
                      </div>
                      <div style={{ display: 'flex', gap: '0.35rem' }}>
                        <button
                          type="button"
                          className={`btn-glass ${bannerPreviewMode === 'notice' ? 'btn-primary' : ''}`}
                          style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
                          onClick={() => setBannerPreviewMode('notice')}
                        >
                          Notice Mode
                        </button>
                        <button
                          type="button"
                          className={`btn-glass ${bannerPreviewMode === 'reboot_prompt' ? 'btn-primary' : ''}`}
                          style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
                          onClick={() => setBannerPreviewMode('reboot_prompt')}
                        >
                          Reboot Prompt Mode
                        </button>
                      </div>
                    </div>

                    <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.2fr) minmax(290px, 1fr)', gap: '1rem', alignItems: 'start' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', minWidth: 0 }}>
                        <input
                          type="text"
                          className="glass-input"
                          style={{ fontSize: '0.76rem', width: '100%' }}
                          placeholder="Header Label (e.g. IT Support Notification)"
                          value={bCfg.headerLabel}
                          onChange={(e) => handleUpdateBannerCfg({ headerLabel: e.target.value })}
                        />
                        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                          <span style={{ fontSize: '0.73rem', color: 'var(--text-dim)', whiteSpace: 'nowrap' }}>Accent</span>
                          <input
                            type="color"
                            value={bCfg.accentColor}
                            onChange={(e) => handleUpdateBannerCfg({ accentColor: e.target.value })}
                            style={{ width: 34, height: 32, border: 'none', background: 'transparent', cursor: 'pointer', flexShrink: 0 }}
                            title="Banner Accent Color"
                          />
                          <select
                            className="glass-select"
                            style={{ fontSize: '0.74rem', flex: 1, minWidth: 0 }}
                            value={bCfg.themeMode}
                            onChange={(e) => handleUpdateBannerCfg({ themeMode: e.target.value as BannerConfig['themeMode'] })}
                          >
                            <option value="inherit">Inherit Theme</option>
                            <option value="dark">Dark Mode</option>
                            <option value="light">Light Mode</option>
                            <option value="system">OS Match</option>
                          </select>
                        </div>
                        <input
                          type="text"
                          className="glass-input"
                          style={{ fontSize: '0.78rem', fontWeight: 600 }}
                          placeholder="Banner Headline"
                          value={bCfg.title}
                          onChange={(e) => handleUpdateBannerCfg({ title: e.target.value })}
                        />
                        <textarea
                          className="glass-input"
                          rows={2}
                          style={{ fontSize: '0.75rem', resize: 'vertical' }}
                          placeholder="Banner message body..."
                          value={bCfg.body}
                          onChange={(e) => handleUpdateBannerCfg({ body: e.target.value })}
                        />
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.4fr', gap: '0.5rem' }}>
                          <input
                            type="text"
                            className="glass-input"
                            style={{ fontSize: '0.74rem' }}
                            placeholder="Button Label (Open Details)"
                            value={bCfg.openUrlLabel}
                            onChange={(e) => handleUpdateBannerCfg({ openUrlLabel: e.target.value })}
                          />
                          <input
                            type="text"
                            className="glass-input"
                            style={{ fontSize: '0.74rem' }}
                            placeholder="Optional Action URL (https://...)"
                            value={bCfg.openUrlTarget}
                            onChange={(e) => handleUpdateBannerCfg({ openUrlTarget: e.target.value })}
                          />
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                          <div>
                            <label style={{ fontSize: '0.68rem', color: 'var(--text-dim)', display: 'block' }}>Snooze Options (Minutes CSV)</label>
                            <input
                              type="text"
                              className="glass-input"
                              style={{ fontSize: '0.74rem' }}
                              value={snoozeText}
                              onChange={(e) => setSnoozeCsvDraft(e.target.value)}
                              onBlur={() => {
                                if (snoozeCsvDraft !== null) {
                                  const nums = parseSnoozeCsv(snoozeCsvDraft);
                                  if (nums.length > 0) handleUpdateBannerCfg({ snoozeIntervalsMin: nums });
                                  setSnoozeCsvDraft(null);
                                }
                              }}
                            />
                          </div>
                          <div>
                            <label style={{ fontSize: '0.68rem', color: 'var(--text-dim)', display: 'block' }}>Reboot Countdown (Seconds)</label>
                            <input
                              type="number"
                              min={0}
                              max={3600}
                              className="glass-input"
                              style={{ fontSize: '0.74rem' }}
                              value={bCfg.countdownSec}
                              onChange={(e) => handleUpdateBannerCfg({ countdownSec: Number(e.target.value) || 0 })}
                            />
                          </div>
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.75rem', fontSize: '0.74rem' }}>
                          <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                            <input type="checkbox" checked={bCfg.allowAcknowledge} onChange={(e) => handleUpdateBannerCfg({ allowAcknowledge: e.target.checked })} />
                            Acknowledge Button
                          </label>
                          <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                            <input type="checkbox" checked={bCfg.allowDismiss} onChange={(e) => handleUpdateBannerCfg({ allowDismiss: e.target.checked })} />
                            Dismiss Button
                          </label>
                          <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                            <input type="checkbox" checked={bCfg.allowSnooze} onChange={(e) => handleUpdateBannerCfg({ allowSnooze: e.target.checked })} />
                            Snooze Dropdown
                          </label>
                          <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                            <input type="checkbox" checked={bCfg.allowRebootNow} onChange={(e) => handleUpdateBannerCfg({ allowRebootNow: e.target.checked })} />
                            Reboot Now
                          </label>
                        </div>
                      </div>

                      {/* Real-Time Desktop Modal Preview */}
                      <div
                        style={{
                          borderRadius: '10px',
                          background: isDarkBanner ? '#0f172a' : '#ffffff',
                          color: isDarkBanner ? '#f8fafc' : '#0f172a',
                          border: `1px solid ${isDarkBanner ? 'rgba(148,163,184,0.28)' : 'rgba(15,23,42,0.15)'}`,
                          overflow: 'hidden',
                          boxShadow: '0 14px 32px rgba(0,0,0,0.3)'
                        }}
                      >
                        <div style={{ height: '5px', background: bCfg.accentColor }} />
                        <div style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                          <div style={{ fontSize: '0.68rem', fontWeight: 700, color: bCfg.accentColor, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                            {bCfg.headerLabel}
                          </div>
                          <div style={{ fontSize: '0.92rem', fontWeight: 700 }}>{bCfg.title}</div>
                          <div
                            style={{
                              fontSize: '0.75rem',
                              lineHeight: 1.45,
                              padding: '0.6rem',
                              borderRadius: '6px',
                              background: isDarkBanner ? 'rgba(255,255,255,0.04)' : '#f1f5f9',
                              color: isDarkBanner ? '#cbd5e1' : '#334155'
                            }}
                          >
                            {bCfg.body}
                          </div>
                          {bannerPreviewMode === 'reboot_prompt' && bCfg.countdownSec > 0 && (
                            <div style={{ fontSize: '0.72rem', fontWeight: 600, color: bCfg.accentColor }}>
                              Scheduled countdown: {Math.floor(bCfg.countdownSec / 60)}m {bCfg.countdownSec % 60}s
                            </div>
                          )}
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem', paddingTop: '0.3rem' }}>
                            <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center', flexWrap: 'wrap' }}>
                              {Boolean(sanitizeHttpUrl(bCfg.openUrlTarget)) && (
                                <span style={{ padding: '0.25rem 0.55rem', borderRadius: '5px', fontSize: '0.7rem', border: `1px solid ${bCfg.accentColor}`, color: bCfg.accentColor }}>
                                  {bCfg.openUrlLabel || 'Open URL'}
                                </span>
                              )}
                              {bCfg.allowSnooze && (
                                <div style={{ display: 'flex', gap: '0.25rem', alignItems: 'center' }}>
                                  <select style={{ fontSize: '0.68rem', padding: '0.2rem 0.35rem', borderRadius: '4px', background: isDarkBanner ? '#1e293b' : '#e2e8f0', color: 'inherit', border: 'none' }}>
                                    {bCfg.snoozeIntervalsMin.map((m) => (
                                      <option key={m} value={m}>{m >= 60 && m % 60 === 0 ? `${m / 60} hr` : `${m} min`}</option>
                                    ))}
                                  </select>
                                  <span style={{ padding: '0.24rem 0.5rem', borderRadius: '5px', fontSize: '0.7rem', background: isDarkBanner ? '#334155' : '#cbd5e1' }}>
                                    Snooze
                                  </span>
                                </div>
                              )}
                            </div>
                            <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                              {bCfg.allowDismiss && (
                                <span style={{ padding: '0.24rem 0.5rem', borderRadius: '5px', fontSize: '0.7rem', background: isDarkBanner ? '#1e293b' : '#e2e8f0' }}>
                                  Dismiss
                                </span>
                              )}
                              {bCfg.allowAcknowledge && (
                                <span style={{ padding: '0.24rem 0.55rem', borderRadius: '5px', fontSize: '0.7rem', background: bCfg.accentColor, color: '#0f172a', fontWeight: 700 }}>
                                  Acknowledge
                                </span>
                              )}
                              {bannerPreviewMode === 'reboot_prompt' && bCfg.allowRebootNow && (
                                <span style={{ padding: '0.24rem 0.55rem', borderRadius: '5px', fontSize: '0.7rem', background: '#ef4444', color: '#ffffff', fontWeight: 700 }}>
                                  Reboot Now
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })()}

              {/* Screen Blanking & Hold Theme Designer */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.interactive_banner) && (() => {
                const isGlobalTier = editingPolicy.tier === 'global';
                const hasCustomHoldTheme =
                  isGlobalTier ||
                  Boolean(editingPolicy.blank_screen_theme) ||
                  (Array.isArray(editingPolicy.overrides) && editingPolicy.overrides.includes('blank_screen_theme_json'));
                const hTheme = getEditingHoldTheme(editingPolicy);
                const safeVideoSrc = sanitizeSafeUrl(hTheme.videoUrl, true);
                return (
                  <div style={{ background: 'rgba(14, 165, 233, 0.05)', border: '1px solid rgba(14, 165, 233, 0.28)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                      <div>
                        <span style={{ fontWeight: 700, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                          Screen Blanking &amp; Hold Theme ({editingPolicy.tier.toUpperCase()} Level)
                        </span>
                        <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                          Choose what end users see when a technician enables Blank Screen during interactive remote support (solid black, branded card, or looping MP4/WebM clip).
                        </div>
                      </div>
                      {!isGlobalTier && (
                        <div style={{ display: 'flex', gap: '0.35rem' }}>
                          {hasCustomHoldTheme ? (
                            <button
                              type="button"
                              className="btn-glass"
                              style={{ fontSize: '0.71rem', padding: '0.22rem 0.55rem' }}
                              onClick={handleClearHoldThemeOverride}
                            >
                              Reset to Inherit
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn-glass btn-primary"
                              style={{ fontSize: '0.71rem', padding: '0.22rem 0.55rem' }}
                              onClick={() => handleUpdateHoldTheme({})}
                            >
                              Customize at This Tier
                            </button>
                          )}
                        </div>
                      )}
                    </div>

                    {!hasCustomHoldTheme ? (
                      <div style={{ fontSize: '0.76rem', color: 'var(--text-dim)', padding: '0.55rem 0.75rem', background: 'var(--glass-bg)', borderRadius: '6px' }}>
                        Inheriting Hold Theme from parent policy tier. Click &ldquo;Customize at This Tier&rdquo; to set a client/site/role-specific Hold Theme or video clip.
                      </div>
                    ) : (
                      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.2fr) minmax(0, 1fr)', gap: '0.9rem' }}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                          <div>
                            <label className="form-label" style={{ fontSize: '0.68rem', marginBottom: '0.2rem' }}>Hold Theme Mode</label>
                            <select
                              id="hold-theme-mode-select"
                              className="glass-select"
                              style={{ fontSize: '0.76rem' }}
                              value={hTheme.mode}
                              onChange={(e) => handleUpdateHoldTheme({ mode: e.target.value as BlankScreenHoldTheme['mode'] })}
                            >
                              <option value="black">Solid Black Screen</option>
                              <option value="branded_message">Branded Maintenance Card</option>
                              <option value="video">Video Clip (MP4 / WebM up to 25 MB)</option>
                            </select>
                          </div>

                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.45rem' }}>
                            <label style={{ fontSize: '0.68rem', color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                              <input
                                type="color"
                                value={hTheme.backgroundColor || '#0b1120'}
                                onChange={(e) => handleUpdateHoldTheme({ backgroundColor: e.target.value })}
                                style={{ width: 28, height: 26, border: 'none', background: 'transparent', cursor: 'pointer' }}
                              />
                              <span>Background</span>
                            </label>
                            <label style={{ fontSize: '0.68rem', color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                              <input
                                type="color"
                                value={hTheme.accentColor || '#3b82f6'}
                                onChange={(e) => handleUpdateHoldTheme({ accentColor: e.target.value })}
                                style={{ width: 28, height: 26, border: 'none', background: 'transparent', cursor: 'pointer' }}
                              />
                              <span>Accent</span>
                            </label>
                            <label style={{ fontSize: '0.68rem', color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                              <input
                                type="color"
                                value={hTheme.textColor || '#f8fafc'}
                                onChange={(e) => handleUpdateHoldTheme({ textColor: e.target.value })}
                                style={{ width: 28, height: 26, border: 'none', background: 'transparent', cursor: 'pointer' }}
                              />
                              <span>Text</span>
                            </label>
                          </div>

                          <input
                            id="hold-theme-title-input"
                            type="text"
                            className="glass-input"
                            style={{ fontSize: '0.78rem', fontWeight: 600 }}
                            placeholder="Hold Screen Headline"
                            value={hTheme.title}
                            onChange={(e) => handleUpdateHoldTheme({ title: e.target.value })}
                          />
                          <textarea
                            id="hold-theme-message-input"
                            className="glass-input"
                            rows={2}
                            style={{ fontSize: '0.75rem', resize: 'vertical' }}
                            placeholder="Message displayed to user while screen is blanked..."
                            value={hTheme.message}
                            onChange={(e) => handleUpdateHoldTheme({ message: e.target.value })}
                          />

                          {hTheme.mode === 'video' && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', padding: '0.55rem', borderRadius: '6px', background: 'rgba(15, 23, 42, 0.35)', border: '1px solid var(--border-color)' }}>
                              <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center', flexWrap: 'wrap' }}>
                                <input
                                  ref={holdThemeVideoInputRef}
                                  type="file"
                                  accept="video/mp4,video/webm,.mp4,.webm"
                                  style={{ display: 'none' }}
                                  onChange={handleHoldVideoFileSelect}
                                />
                                <button
                                  type="button"
                                  id="hold-theme-upload-video-btn"
                                  className="btn-glass"
                                  disabled={uploadingHoldVideo}
                                  style={{ fontSize: '0.73rem', padding: '0.26rem 0.6rem' }}
                                  onClick={() => holdThemeVideoInputRef.current?.click()}
                                >
                                  <Upload size={12} />
                                  <span>{uploadingHoldVideo ? 'Uploading...' : hTheme.videoUrl ? 'Replace Video' : 'Upload MP4 / WebM'}</span>
                                </button>
                                {hTheme.videoUrl && (
                                  <button
                                    type="button"
                                    className="btn-glass"
                                    disabled={uploadingHoldVideo}
                                    style={{ fontSize: '0.73rem', padding: '0.26rem 0.6rem', color: '#f87171' }}
                                    onClick={handleRemoveHoldVideo}
                                  >
                                    <Trash2 size={12} />
                                    <span>Remove</span>
                                  </button>
                                )}
                                <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                                  {holdVideoStatus || (hTheme.videoFilename ? `Active clip: ${hTheme.videoFilename}` : 'Max 25 MB (MP4 / WebM)')}
                                </span>
                              </div>
                              <div style={{ display: 'flex', gap: '0.85rem', flexWrap: 'wrap', fontSize: '0.73rem', color: 'var(--text-main)' }}>
                                <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                                  <input
                                    type="checkbox"
                                    checked={hTheme.playAudio}
                                    onChange={(e) => handleUpdateHoldTheme({ playAudio: e.target.checked })}
                                  />
                                  <span>Play Audio</span>
                                </label>
                                <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                                  <input
                                    type="checkbox"
                                    checked={hTheme.loopVideo}
                                    onChange={(e) => handleUpdateHoldTheme({ loopVideo: e.target.checked })}
                                  />
                                  <span>Loop Clip</span>
                                </label>
                                <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                                  <input
                                    type="checkbox"
                                    checked={hTheme.showMessageOverlay}
                                    onChange={(e) => handleUpdateHoldTheme({ showMessageOverlay: e.target.checked })}
                                  />
                                  <span>Show Message Overlay</span>
                                </label>
                              </div>
                            </div>
                          )}
                        </div>

                        {/* Live Hold Theme Preview */}
                        <div
                          style={{
                            borderRadius: '8px',
                            background: hTheme.mode === 'black' ? '#000000' : hTheme.backgroundColor || '#0b1120',
                            color: hTheme.textColor || '#f8fafc',
                            border: `1px solid ${hTheme.accentColor || '#3b82f6'}`,
                            minHeight: '190px',
                            display: 'flex',
                            flexDirection: 'column',
                            alignItems: 'center',
                            justifyContent: 'center',
                            padding: '0.75rem',
                            position: 'relative',
                            overflow: 'hidden'
                          }}
                        >
                          {hTheme.mode === 'black' ? (
                            <span style={{ fontSize: '0.72rem', color: '#64748b' }}>Solid black screen shown to local user</span>
                          ) : hTheme.mode === 'video' && safeVideoSrc ? (
                            <>
                              <video
                                key={safeVideoSrc}
                                src={safeVideoSrc}
                                controls
                                muted={!hTheme.playAudio}
                                loop={hTheme.loopVideo}
                                style={{ width: '100%', maxHeight: '155px', borderRadius: '6px', background: '#000' }}
                              />
                              {hTheme.showMessageOverlay && (
                                <div style={{ marginTop: '0.45rem', padding: '0.35rem 0.65rem', borderRadius: '6px', background: 'rgba(0,0,0,0.65)', borderTop: `2px solid ${hTheme.accentColor}`, textAlign: 'center', width: '100%' }}>
                                  <div style={{ fontSize: '0.75rem', fontWeight: 700 }}>{hTheme.title}</div>
                                  <div style={{ fontSize: '0.67rem', opacity: 0.9 }}>{hTheme.message}</div>
                                </div>
                              )}
                            </>
                          ) : (
                            <div style={{ borderTop: `4px solid ${hTheme.accentColor || '#3b82f6'}`, padding: '0.85rem', textAlign: 'center', width: '100%' }}>
                              <div style={{ fontSize: '0.92rem', fontWeight: 700, marginBottom: '0.35rem' }}>{hTheme.title}</div>
                              <div style={{ fontSize: '0.74rem', opacity: 0.9, lineHeight: 1.45 }}>{hTheme.message}</div>
                              {hTheme.mode === 'video' && !safeVideoSrc && (
                                <div style={{ marginTop: '0.5rem', fontSize: '0.68rem', color: hTheme.accentColor }}>
                                  (Upload an MP4/WebM clip to enable video playback — card shown as fallback)
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* 4-Tier Condition & State Notification Routing Matrix (Web UI, Email, Direct PSA Ticket) */}
              {(editingPolicy.tier === 'global' || editingPolicy.tier === 'quicksupport' || enabledSections.alert_rules) && editingPolicy.alert_rules && editingPolicy.alert_rules.length > 0 && (
                <div style={{ background: 'rgba(56, 189, 248, 0.04)', border: '1px solid rgba(56, 189, 248, 0.25)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                      <Bell size={16} color="var(--primary)" />
                      <span style={{ fontWeight: 700, fontSize: '0.9rem', color: 'var(--text-main)' }}>
                        Per-Tier Condition &amp; State Notification Matrix ({editingPolicy.tier.toUpperCase()} Level)
                      </span>
                    </div>
                    <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                      Configure thresholds &amp; independent Web UI, Email, and Support Ticket routing per state
                    </span>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '320px', overflowY: 'auto', paddingRight: '0.25rem' }}>
                    {editingPolicy.alert_rules.map((rule, idx) => (
                      <div
                        key={rule.conditionId}
                        style={{
                          padding: '0.6rem 0.75rem',
                          borderRadius: '6px',
                          background: rule.enabled ? 'var(--glass-bg)' : 'rgba(148, 163, 184, 0.06)',
                          border: '1px solid var(--border-color)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.45rem'
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', fontWeight: 600, cursor: 'pointer', color: rule.enabled ? 'var(--text-main)' : 'var(--text-dim)' }}>
                            <input
                              type="checkbox"
                              checked={rule.enabled}
                              onChange={(e) => handleUpdateAlertRule(idx, { enabled: e.target.checked })}
                            />
                            <span>{rule.label}</span>
                          </label>

                          {rule.thresholdUnit !== 'state' && (
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                              <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>Threshold:</span>
                              <input
                                type="number"
                                step={rule.thresholdUnit === 'cvss' ? 0.1 : 1}
                                min={1}
                                className="glass-input"
                                style={{ width: '68px', padding: '0.2rem 0.4rem', fontSize: '0.75rem' }}
                                value={rule.thresholdValue}
                                onChange={(e) => handleUpdateAlertRule(idx, { thresholdValue: Number(e.target.value) })}
                              />
                              {rule.conditionId === 'endpoint_offline' ? (
                                <select
                                  className="glass-select"
                                  style={{ width: 'auto', padding: '0.2rem 0.45rem', fontSize: '0.73rem' }}
                                  value={rule.thresholdUnit}
                                  onChange={(e) => handleUpdateAlertRule(idx, { thresholdUnit: e.target.value as ConditionAlertRule['thresholdUnit'] })}
                                >
                                  <option value="days">Days Offline</option>
                                  <option value="hours">Hours Offline</option>
                                </select>
                              ) : (
                                <span style={{ fontSize: '0.72rem', color: 'var(--primary)' }}>{rule.thresholdUnit}</span>
                              )}
                              {(rule.conditionId === 'disk_free_low' || rule.conditionId === 'cpu_ram_sustained') && (
                                <label
                                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.28rem', fontSize: '0.7rem', color: 'var(--text-muted)', marginLeft: '0.4rem' }}
                                  title="Minutes the threshold must remain breached before firing an alert or ticket (prevents false alerts from single-sample glitches)"
                                >
                                  <span>Sustain</span>
                                  <input
                                    type="number"
                                    min={0}
                                    max={1440}
                                    className="glass-input"
                                    style={{ width: '56px', padding: '0.18rem 0.35rem', fontSize: '0.72rem' }}
                                    value={rule.sustainMinutes ?? 15}
                                    onChange={(e) => handleUpdateAlertRule(idx, { sustainMinutes: Math.max(0, Math.min(1440, Number(e.target.value) || 0)) })}
                                  />
                                  <span>min</span>
                                </label>
                              )}
                            </div>
                          )}
                        </div>

                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.6rem', fontSize: '0.73rem', color: 'var(--text-muted)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem', flexWrap: 'wrap' }}>
                            <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={rule.notifyWebUi}
                                onChange={(e) => handleUpdateAlertRule(idx, { notifyWebUi: e.target.checked })}
                              />
                              <span>Web UI Alert</span>
                            </label>
                            <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={rule.notifyEmail}
                                onChange={(e) => handleUpdateAlertRule(idx, { notifyEmail: e.target.checked })}
                              />
                              <span>Email Notification</span>
                            </label>
                            <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={rule.createPsaTicket}
                                onChange={(e) => handleUpdateAlertRule(idx, { createPsaTicket: e.target.checked })}
                              />
                              <span style={{ color: rule.createPsaTicket ? 'var(--accent-warning)' : undefined }}>Create Support Ticket</span>
                            </label>
                            <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={rule.psaNoteOnUpdate !== false}
                                onChange={(e) => handleUpdateAlertRule(idx, { psaNoteOnUpdate: e.target.checked })}
                              />
                              <span>Add PSA Update Notes</span>
                            </label>
                            <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={rule.autoResolveTicket}
                                onChange={(e) => handleUpdateAlertRule(idx, { autoResolveTicket: e.target.checked })}
                              />
                              <span>Auto-Close Ticket on Recovery</span>
                            </label>
                          </div>

                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                            <select
                              className="glass-select"
                              style={{ width: 'auto', padding: '0.15rem 0.45rem', fontSize: '0.7rem' }}
                              value={rule.psaNoteType || 'Internal'}
                              onChange={(e) => handleUpdateAlertRule(idx, { psaNoteType: e.target.value as 'Internal' | 'Public' })}
                              title="ITFlow / PSA automated note visibility"
                            >
                              <option value="Internal">Note: Internal</option>
                              <option value="Public">Note: Public</option>
                            </select>
                            <select
                              className="glass-select"
                              style={{ width: 'auto', padding: '0.15rem 0.45rem', fontSize: '0.7rem' }}
                              value={rule.severity}
                              onChange={(e) => handleUpdateAlertRule(idx, { severity: e.target.value as ConditionAlertRule['severity'] })}
                            >
                              <option value="info">Severity: Info</option>
                              <option value="warning">Severity: Warning</option>
                              <option value="critical">Severity: Critical</option>
                            </select>
                          </div>
                        </div>

                        {rule.notifyEmail && (
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem', marginTop: '0.25rem', paddingTop: '0.35rem', borderTop: '1px dashed var(--border-color)' }}>
                            <input
                              type="text"
                              className="glass-input"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              placeholder="Direct email recipients (comma-separated, optional)"
                              value={directEmailDrafts[rule.conditionId || String(idx)] ?? (rule.directEmailRecipients || []).join(', ')}
                              onChange={(e) => {
                                const key = rule.conditionId || String(idx);
                                setDirectEmailDrafts((prev) => ({ ...prev, [key]: e.target.value }));
                              }}
                              onBlur={() => {
                                const key = rule.conditionId || String(idx);
                                const raw = directEmailDrafts[key];
                                if (raw !== undefined) {
                                  handleUpdateAlertRule(idx, { directEmailRecipients: parseDirectEmailsCsv(raw) });
                                  setDirectEmailDrafts((prev) => {
                                    const next = { ...prev };
                                    delete next[key];
                                    return next;
                                  });
                                }
                              }}
                            />
                            <select
                              className="glass-select"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              value=""
                              onChange={(e) => {
                                const uid = e.target.value;
                                if (!uid) return;
                                const cur = new Set(rule.directEmailUserIds || []);
                                if (cur.has(uid)) cur.delete(uid);
                                else cur.add(uid);
                                handleUpdateAlertRule(idx, { directEmailUserIds: Array.from(cur) });
                              }}
                            >
                              <option value="">
                                {rule.directEmailUserIds?.length
                                  ? `Tagged Direct Users (${rule.directEmailUserIds.length}): Toggle...`
                                  : 'Add Specific Vitrine User Email...'}
                              </option>
                              {usersList.map((u) => {
                                const picked = (rule.directEmailUserIds || []).includes(u.id);
                                return (
                                  <option key={u.id} value={u.id}>
                                    {picked ? '✓ ' : ''}{u.username} ({u.email})
                                  </option>
                                );
                              })}
                            </select>
                          </div>
                        )}

                        {rule.conditionId.startsWith('event_log_match') && (
                          <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.8fr 1fr 0.7fr', gap: '0.4rem', marginTop: '0.2rem' }}>
                            <input
                              type="text"
                              className="glass-input"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              placeholder="Event IDs CSV (e.g. 4625,7034,41,6008)"
                              value={rule.eventIdsCsv ?? ''}
                              onChange={(e) => handleUpdateAlertRule(idx, { eventIdsCsv: e.target.value })}
                            />
                            <select
                              className="glass-select"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              value={rule.eventLogName ?? 'System'}
                              onChange={(e) => handleUpdateAlertRule(idx, { eventLogName: e.target.value })}
                            >
                              <option value="">Any Log</option>
                              <option value="System">System</option>
                              <option value="Application">Application</option>
                              <option value="Security">Security</option>
                            </select>
                            <input
                              type="text"
                              className="glass-input"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              placeholder="Source filter (optional)"
                              value={rule.eventSourceFilter ?? ''}
                              onChange={(e) => handleUpdateAlertRule(idx, { eventSourceFilter: e.target.value })}
                            />
                            <select
                              className="glass-select"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              value={rule.eventLevel ?? ''}
                              onChange={(e) => handleUpdateAlertRule(idx, { eventLevel: e.target.value })}
                            >
                              <option value="">Any Level</option>
                              <option value="Error">Error</option>
                              <option value="AuditFailure">Audit Failure</option>
                              <option value="Critical">Critical</option>
                            </select>
                          </div>
                        )}

                        {rule.conditionId.startsWith('custom_field_match') && (
                          <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.7fr 1.1fr', gap: '0.4rem', marginTop: '0.2rem' }}>
                            <select
                              className="glass-select"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              value={rule.customFieldKey ?? ''}
                              onChange={(e) => handleUpdateAlertRule(idx, { customFieldKey: e.target.value })}
                            >
                              <option value="">Select Custom Field...</option>
                              {customFieldDefs.map((cf) => (
                                <option key={cf.id} value={cf.key}>
                                  {cf.label} ({cf.key})
                                </option>
                              ))}
                            </select>
                            <select
                              className="glass-select"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              value={rule.customFieldOperator ?? 'eq'}
                              onChange={(e) => handleUpdateAlertRule(idx, { customFieldOperator: e.target.value as ConditionAlertRule['customFieldOperator'] })}
                            >
                              <option value="eq">Equals</option>
                              <option value="neq">Not Equals</option>
                              <option value="contains">Contains</option>
                              <option value="gt">&gt; Numeric</option>
                              <option value="lt">&lt; Numeric</option>
                              <option value="is_empty">Is Empty</option>
                              <option value="is_not_empty">Is Set</option>
                            </select>
                            <input
                              type="text"
                              className="glass-input"
                              style={{ padding: '0.25rem 0.45rem', fontSize: '0.71rem' }}
                              placeholder="Target match value..."
                              value={rule.customFieldTargetValue ?? ''}
                              onChange={(e) => handleUpdateAlertRule(idx, { customFieldTargetValue: e.target.value })}
                            />
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {policyError && (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.55rem',
                    padding: '0.75rem 1rem',
                    borderRadius: '8px',
                    background: 'rgba(239, 68, 68, 0.14)',
                    border: '1px solid rgba(239, 68, 68, 0.35)',
                    color: 'var(--accent-danger)',
                    fontSize: '0.82rem'
                  }}
                >
                  <AlertCircle size={16} style={{ flexShrink: 0 }} />
                  <span>{policyError}</span>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.75rem' }}>
                <button
                  type="button"
                  className="btn-glass"
                  onClick={() => setEditingPolicy(null)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingPolicy}
                  className="btn-glass btn-primary"
                >
                  {savingPolicy ? 'Saving Changes...' : 'Save Policy'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <MfaChallengeModal
        isOpen={Boolean(mfaRetryAction)}
        onClose={() => setMfaRetryAction(null)}
        onSuccess={() => {
          const action = mfaRetryAction;
          setMfaRetryAction(null);
          if (action === 'save') {
            performSavePolicy();
          } else if (action === 'create') {
            performCreatePolicy();
          }
        }}
        title="Verify Identity: Security Policy Changes"
        description="Enter your 6-digit authenticator code or a recovery code to update security and local administrator policies."
        secretType="policy_governance"
      />

      <ConfirmActionModal
        isOpen={Boolean(pendingDeletePolicy)}
        onClose={() => {
          if (!deletingPolicy) setPendingDeletePolicy(null);
        }}
        onConfirm={executeDeletePolicy}
        title={`Delete Tier Policy "${pendingDeletePolicy?.name || ''}"`}
        description="Delete this tier policy? Endpoints inheriting it will revert to parent policy tiers."
        confirmLabel="Delete Policy"
        variant="danger"
        loading={deletingPolicy}
      />

      <IconCropModal
        isOpen={Boolean(cropPolicyIconFile)}
        file={cropPolicyIconFile}
        title="Crop Custom Tier EXE & Tray Icon"
        onCancel={() => setCropPolicyIconFile(null)}
        onConfirm={handleTrayIconCropped}
      />

      {cloningPolicy && (
        <div
          className="modal-overlay"
          style={{ position: 'fixed', inset: 0, background: 'rgba(2, 6, 23, 0.72)', zIndex: 1100, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '1rem' }}
          onClick={() => { if (!cloneBusy) setCloningPolicy(null); }}
        >
          <div
            className="glass-modal"
            style={{ width: '100%', maxWidth: '480px', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Copy size={17} color="var(--primary)" />
                <h3 style={{ margin: 0, fontSize: '1.08rem', fontWeight: 700 }}>Clone Policy</h3>
              </div>
              <button type="button" className="btn-glass btn-icon" onClick={() => setCloningPolicy(null)} disabled={cloneBusy}>
                <X size={16} />
              </button>
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
              Cloning from <strong>{cloningPolicy.name}</strong> ({formatPolicyTier(cloningPolicy.tier)}).
            </div>
            {cloneError && (
              <div style={{ padding: '0.6rem 0.8rem', borderRadius: '8px', background: 'rgba(239, 68, 68, 0.14)', border: '1px solid rgba(239, 68, 68, 0.35)', color: 'var(--accent-danger)', fontSize: '0.78rem' }}>
                {cloneError}
              </div>
            )}
            <form onSubmit={handleConfirmClone} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div>
                <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  New Policy Name
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  value={cloneName}
                  onChange={(e) => setCloneName(e.target.value)}
                />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Target Tier
                  </label>
                  <select
                    className="glass-select"
                    value={cloneTier}
                    onChange={(e) => {
                      const tier = e.target.value as 'client' | 'site' | 'role' | 'device';
                      setCloneTier(tier);
                      if (tier === 'client') setCloneTargetId(tenants[0]?.id || '');
                      else if (tier === 'site') setCloneTargetId(allSites[0]?.id || '');
                      else if (tier === 'device') setCloneTargetId(devices[0]?.id || '');
                      else setCloneTargetId('Workstation');
                    }}
                  >
                    <option value="client">Tier 2: Client Tenant</option>
                    <option value="site">Tier 3: Site Location</option>
                    <option value="role">Tier 4: Device Role</option>
                    <option value="device">Tier 5: Specific Device</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Target Scope ({cloneTier})
                  </label>
                  {cloneTier === 'client' ? (
                    <select className="glass-select" value={cloneTargetId} onChange={(e) => setCloneTargetId(e.target.value)}>
                      {tenants.map((t) => (
                        <option key={t.id} value={t.id}>{t.name}</option>
                      ))}
                    </select>
                  ) : cloneTier === 'site' ? (
                    <select className="glass-select" value={cloneTargetId} onChange={(e) => setCloneTargetId(e.target.value)}>
                      {allSites.map((s) => (
                        <option key={s.id} value={s.id}>{s.name} ({s.subnet})</option>
                      ))}
                    </select>
                  ) : cloneTier === 'device' ? (
                    <select className="glass-select" value={cloneTargetId} onChange={(e) => setCloneTargetId(e.target.value)}>
                      {devices.map((d) => (
                        <option key={d.id} value={d.id}>{d.hostname}</option>
                      ))}
                    </select>
                  ) : (
                    <input type="text" className="glass-input" value={cloneTargetId} onChange={(e) => setCloneTargetId(e.target.value)} />
                  )}
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.25rem' }}>
                <button type="button" className="btn-glass" onClick={() => setCloningPolicy(null)} disabled={cloneBusy}>
                  Cancel
                </button>
                <button type="submit" className="btn-glass btn-primary" disabled={cloneBusy}>
                  {cloneBusy ? 'Cloning...' : 'Create Clone'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
